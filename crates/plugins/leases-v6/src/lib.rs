#![warn(
    missing_debug_implementations,
    rust_2018_idioms,
    unreachable_pub,
    non_snake_case,
    non_upper_case_globals
)]
#![deny(rustdoc::broken_intra_doc_links)]

//! DHCPv6 stateful address assignment (IA_NA) — RFC 8415.
//!
//! Runs after [`message_type::MsgType`] on the v6 server. `MsgType` sets the
//! response message type (Advertise for a plain Solicit, Reply for Request or a
//! Rapid-Commit Solicit); this plugin allocates an address for each IA_NA the
//! client requested and fills in the IA_NA / IAADDR options.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, SystemTime},
};

use dora_core::{
    dhcproto::v6::{
        self, DhcpOption, DhcpOptions, IAAddr, IANA, IAPD, IAPrefix, MessageType, OptionCode,
        Status, StatusCode,
    },
    prelude::*,
    tracing::warn,
};

use config::{
    DhcpConfig,
    reservations::RuntimeReservations,
    v6::{NetRange, Network, PdPool},
};
use ip_manager::{IpManager, IpState, Storage};
use ipnet::Ipv6Net;
use message_type::{MatchedClasses, MsgType};
use register_derive::Register;

/// how long an offered-but-uncommitted (Advertise) binding is held before it can
/// be reclaimed, so Solicit-only clients can't exhaust the pool by never sending
/// a Request. Committed leases persist for their full valid lifetime.
const OFFER_WINDOW: Duration = Duration::from_secs(60);

/// A DUID is a 2 byte type code and at most 128 bytes (RFC 8415 §11.1).
const MAX_DUID_LEN: usize = 130;

/// Upper bound on how many IA_NA / IA_PD options we will process from a single
/// client message. A legitimate client asks for one, or a small handful; a
/// crafted relayed datagram can pack thousands of distinct IAIDs (~16 bytes
/// each in a 64 KB datagram), and processing each one drives a pool reservation
/// plus DB round-trips. Capping bounds the per-packet work (and the mirrored
/// response size) so one message can't drain the pool or amplify DB load.
/// Options beyond the cap are ignored.
const MAX_IAS_PER_MSG: usize = 8;

#[derive(Register)]
#[register(msg(v6::Message))]
#[register(plugin(MsgType))]
pub struct LeasesV6<S>
where
    S: Storage,
{
    cfg: Arc<DhcpConfig>,
    ip_mgr: Arc<IpManager<S>>,
    /// runtime (API-managed) reservations; a match on the client DUID pins the
    /// reserved IA_NA address / IA_PD prefix, overriding pool allocation. Empty
    /// unless the binary wires in the shared handle via
    /// [`LeasesV6::with_reservations`].
    reservations: RuntimeReservations,
}

impl<S: Storage> fmt::Debug for LeasesV6<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeasesV6").finish()
    }
}

impl<S: Storage> LeasesV6<S> {
    pub fn new(cfg: Arc<DhcpConfig>, ip_mgr: Arc<IpManager<S>>) -> Self {
        Self {
            cfg,
            ip_mgr,
            reservations: RuntimeReservations::new(),
        }
    }

    /// Attach the shared runtime-reservation store so a DUID match assigns the
    /// reserved address/prefix instead of allocating from the pool.
    pub fn with_reservations(mut self, reservations: RuntimeReservations) -> Self {
        self.reservations = reservations;
        self
    }
}

#[async_trait]
impl<S> Plugin<v6::Message> for LeasesV6<S>
where
    S: Storage + Send + Sync + 'static,
{
    #[instrument(level = "debug", skip_all)]
    async fn handle(&self, ctx: &mut MsgContext<v6::Message>) -> Result<Action> {
        let meta = ctx.meta();
        let msg_type = ctx.msg().msg_type();

        // only the stateful IA_NA exchanges are ours; anything else (e.g.
        // InformationRequest, answered by MsgType) continues down the chain.
        if !matches!(
            msg_type,
            MessageType::Solicit
                | MessageType::Request
                | MessageType::Renew
                | MessageType::Rebind
                | MessageType::Confirm
                | MessageType::Release
                | MessageType::Decline
        ) {
            return Ok(Action::Continue);
        }

        // client DUID (opt 1, mandatory), requested IA_NAs (opt 3) and IA_PDs (opt 25)
        let (duid, ianas, iapds) = match extract_client(ctx.msg()) {
            Some(v) => v,
            None => {
                debug!("v6 message has no Client Identifier; not responding");
                return Ok(Action::NoResponse);
            }
        };

        // Relayed messages select the subnet by the relay's link-address (RFC
        // 8415 §13.1). A relay may leave the link-address unspecified (LDRA, RFC
        // 6221) or present one we don't serve; in those cases fall back to the
        // receiving interface, as for a directly-received message.
        let client_link = ctx
            .relay()
            .and_then(|c| c.client_link())
            .filter(|l| !l.is_unspecified());
        let network = client_link
            .and_then(|link| self.cfg.v6().get_network_by_addr(link))
            .or_else(|| self.cfg.v6().get_network(meta.ifindex));
        let network = match network {
            Some(net) => net,
            None => {
                warn!(
                    ifindex = meta.ifindex,
                    ?client_link,
                    "no v6 network for interface / relay link"
                );
                return Ok(Action::NoResponse);
            }
        };

        match msg_type {
            MessageType::Solicit | MessageType::Request => {
                self.assign(ctx, msg_type, &duid, &ianas, &iapds, network)
                    .await
            }
            MessageType::Renew | MessageType::Rebind => {
                self.renew(ctx, msg_type, &duid, &ianas, &iapds, network)
                    .await
            }
            // Confirm/Decline apply to addresses, not delegated prefixes
            MessageType::Confirm => self.confirm(ctx, &ianas, network).await,
            MessageType::Release => self.release(ctx, &duid, &ianas, &iapds, network).await,
            MessageType::Decline => self.decline(ctx, &duid, &ianas, network).await,
            _ => Ok(Action::Continue),
        }
    }
}

impl<S> LeasesV6<S>
where
    S: Storage + Send + Sync + 'static,
{
    /// Solicit -> Advertise (offer) / Request or Rapid-Commit Solicit -> Reply
    /// (commit): assign an address for each requested IA_NA.
    async fn assign(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        msg_type: MessageType,
        duid: &[u8],
        ianas: &[IANA],
        iapds: &[IAPD],
        network: &Network,
    ) -> Result<Action> {
        // MsgType already set the response type: a Reply means commit (Request,
        // or a Rapid-Commit Solicit); a plain Solicit gives an Advertise (offer).
        let commit = match msg_type {
            MessageType::Solicit => {
                matches!(
                    ctx.resp_msg().map(|m| m.msg_type()),
                    Some(MessageType::Reply)
                )
            }
            _ => true,
        };
        let state = if commit {
            IpState::Lease
        } else {
            IpState::Reserve
        };

        // A runtime reservation for this DUID pins a specific IA_NA address (and
        // optional IA_PD prefix), overriding pool allocation. A reservation
        // reserves a single address/prefix, so it applies to the first IA of
        // each kind; any further IAs fall back to the pool.
        let reserved = self.reservations.lookup_v6(duid);
        let mut reserved_addr = reserved.as_ref().map(|r| r.ip);
        let mut reserved_prefix = reserved.as_ref().and_then(|r| r.prefix);

        let mut ia_opts = Vec::with_capacity(ianas.len() + iapds.len());
        // IA_NA: assign an address per IA (with that pool's lifetimes)
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            match self
                .allocate(network, duid, &id, state, reserved_addr.take())
                .await
            {
                Some((addr, preferred, valid)) => {
                    debug!(?addr, iaid = iana.id, commit, "assigned v6 address");
                    ia_opts.push(iana_with_addr(iana.id, addr, preferred, valid));
                }
                None => {
                    warn!(iaid = iana.id, "no v6 address available for IA_NA");
                    ia_opts.push(iana_no_addrs(iana.id));
                }
            }
        }
        // IA_PD: delegate a prefix per IA (with that pool's lifetimes)
        let others = self.reservations.prefixes_reserved_for_others(duid);
        let mut exhausted = false;
        for iapd in iapds {
            let id = binding_id(duid, iapd.id);
            match self
                .allocate_prefix(
                    network,
                    &id,
                    state,
                    reserved_prefix.take(),
                    &others,
                    &mut exhausted,
                )
                .await
            {
                Some((prefix, plen, preferred, valid)) => {
                    debug!(?prefix, plen, iaid = iapd.id, commit, "delegated v6 prefix");
                    ia_opts.push(iapd_with_prefix(iapd.id, prefix, plen, preferred, valid));
                }
                None => {
                    warn!(iaid = iapd.id, "no v6 prefix available for IA_PD");
                    ia_opts.push(iapd_no_prefix(iapd.id));
                }
            }
        }
        self.write_response(ctx, network, ia_opts)
    }

    /// Renew (unicast) / Rebind (any server): extend the client's existing
    /// bindings. RFC 8415 §18.3.4 / §18.3.5. Unknown bindings get NoBinding;
    /// a Rebind that matches nothing stays silent.
    ///
    /// Note: a runtime reservation created for a client that is actively renewing
    /// a *different* dynamic address takes effect on its next full Solicit/Request
    /// exchange (reboot, lease expiry, or link change), not mid-renewal — renew
    /// only extends the address the client already holds, matching how host
    /// reservations conventionally apply.
    async fn renew(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        msg_type: MessageType,
        duid: &[u8],
        ianas: &[IANA],
        iapds: &[IAPD],
        network: &Network,
    ) -> Result<Action> {
        let mut ia_opts = Vec::with_capacity(ianas.len() + iapds.len());
        let mut any_extended = false;
        let is_renew = msg_type == MessageType::Renew;

        // IA_NA: extend addresses (with that pool's lifetimes)
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            let mut extended = None;
            for addr in iana_addrs(iana) {
                // Only extend an address that belongs to the client's current
                // link; renewing an off-link address would keep the client using
                // an unroutable address (RFC 8415 §18.3.4/§18.3.5).
                // Nor one that has since been reserved for another client.
                if network.range(addr).is_none()
                    || self.reservations.is_reserved_for_other_v6(addr, duid)
                {
                    continue;
                }
                let (preferred, valid) = na_lifetimes(network, addr);
                let expires_at = SystemTime::now() + valid;
                if let Ok(Some(IpAddr::V6(ip))) =
                    self.ip_mgr.renew(IpAddr::V6(addr), &id, expires_at).await
                {
                    extended = Some((ip, preferred, valid));
                    break;
                }
            }
            match extended {
                Some((addr, preferred, valid)) => {
                    any_extended = true;
                    debug!(?addr, iaid = iana.id, "extended v6 lease");
                    ia_opts.push(iana_with_addr(iana.id, addr, preferred, valid));
                }
                // Renew: reply NoBinding for an IA we don't have (§18.3.4).
                // Rebind: omit the IA entirely — NoBinding is not valid there
                // (§18.3.5); the client keeps trying other servers.
                None if is_renew => ia_opts.push(iana_status(
                    iana.id,
                    Status::NoBinding,
                    "no binding for this IA",
                )),
                None => {}
            }
        }

        // IA_PD: extend delegated prefixes (with that pool's lifetimes)
        let others = self.reservations.prefixes_reserved_for_others(duid);
        for iapd in iapds {
            let id = binding_id(duid, iapd.id);
            let mut extended = None;
            for (prefix, plen) in iapd_prefixes(iapd) {
                // only extend a prefix delegated from one of this network's pools
                if !pd_on_link(network, prefix, plen) || overlaps(&others, prefix, plen) {
                    continue;
                }
                let (preferred, valid) = pd_lifetimes(network, prefix);
                let expires_at = SystemTime::now() + valid;
                if let Ok(Some(IpAddr::V6(ip))) = self
                    .ip_mgr
                    .renew_pd(IpAddr::V6(prefix), plen, &id, expires_at)
                    .await
                {
                    extended = Some((ip, plen, preferred, valid));
                    break;
                }
            }
            match extended {
                Some((prefix, plen, preferred, valid)) => {
                    any_extended = true;
                    debug!(?prefix, plen, iaid = iapd.id, "extended v6 prefix");
                    ia_opts.push(iapd_with_prefix(iapd.id, prefix, plen, preferred, valid));
                }
                None if is_renew => ia_opts.push(iapd_status(
                    iapd.id,
                    Status::NoBinding,
                    "no binding for this IA_PD",
                )),
                None => {}
            }
        }

        // A Rebind that matches no binding must not be answered (let another
        // server reply). Renew always answers.
        if !is_renew && !any_extended {
            debug!("Rebind matched no bindings; not responding");
            return Ok(Action::NoResponse);
        }
        self.write_response(ctx, network, ia_opts)
    }

    /// Confirm: tell the client whether its addresses are still on-link.
    /// RFC 8415 §18.3.3 — no leases are changed.
    async fn confirm(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        ianas: &[IANA],
        network: &Network,
    ) -> Result<Action> {
        let addrs: Vec<Ipv6Addr> = ianas.iter().flat_map(iana_addrs).collect();
        // MUST NOT respond if the client sent no addresses to check
        if addrs.is_empty() {
            debug!("Confirm with no addresses; not responding");
            return Ok(Action::NoResponse);
        }
        let subnet = network.full_subnet();
        let (status, msg) = if addrs.iter().all(|a| subnet.contains(a)) {
            (Status::Success, "all addresses on-link")
        } else {
            (Status::NotOnLink, "address not on-link")
        };
        self.write_response(ctx, network, vec![status_code(status, msg)])
    }

    /// Release: free the client's addresses. RFC 8415 §18.3.7.
    async fn release(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        duid: &[u8],
        ianas: &[IANA],
        iapds: &[IAPD],
        network: &Network,
    ) -> Result<Action> {
        // For each IA the server has no binding for, the Reply must include that
        // IA with a NoBinding status; the Reply also carries a top-level Success
        // (RFC 8415 §18.3.7).
        let mut ia_opts = Vec::new();
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            let mut released = false;
            for addr in iana_addrs(iana) {
                match self.ip_mgr.release_ip(IpAddr::V6(addr), &id).await {
                    Ok(Some(_)) => released = true,
                    Ok(None) => {}
                    Err(err) => debug!(?err, ?addr, "error releasing v6 address"),
                }
            }
            if !released {
                ia_opts.push(iana_status(
                    iana.id,
                    Status::NoBinding,
                    "no binding for this IA",
                ));
            }
        }
        for iapd in iapds {
            let id = binding_id(duid, iapd.id);
            let mut released = false;
            for (prefix, plen) in iapd_prefixes(iapd) {
                match self.ip_mgr.release_pd(IpAddr::V6(prefix), plen, &id).await {
                    Ok(Some(_)) => released = true,
                    Ok(None) => {}
                    Err(err) => debug!(?err, ?prefix, "error releasing v6 prefix"),
                }
            }
            if !released {
                ia_opts.push(iapd_status(
                    iapd.id,
                    Status::NoBinding,
                    "no binding for this IA_PD",
                ));
            }
        }
        ia_opts.push(status_code(Status::Success, "released"));
        self.write_response(ctx, network, ia_opts)
    }

    /// Decline: the client found an address already in use; put it on probation.
    /// RFC 8415 §18.3.8.
    async fn decline(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        duid: &[u8],
        ianas: &[IANA],
        network: &Network,
    ) -> Result<Action> {
        let expires_at = SystemTime::now() + network.probation_period();
        // per-IA NoBinding for IAs with no binding, plus a top-level Success
        // (RFC 8415 §18.3.8)
        let mut ia_opts = Vec::new();
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            let mut declined = false;
            for addr in iana_addrs(iana) {
                match self
                    .ip_mgr
                    .probate_ip(IpAddr::V6(addr), &id, expires_at)
                    .await
                {
                    Ok(()) => declined = true,
                    Err(err) => debug!(?err, ?addr, "error probating declined v6 address"),
                }
            }
            if !declined {
                ia_opts.push(iana_status(
                    iana.id,
                    Status::NoBinding,
                    "no binding for this IA",
                ));
            }
        }
        ia_opts.push(status_code(Status::Success, "declined"));
        self.write_response(ctx, network, ia_opts)
    }

    /// allocate the first available address across the network's IA_NA pools for
    /// this binding id, reusing the client's existing address if it already has
    /// one (reserve_first matches on the id). Returns the address with the
    /// allocating range's (preferred, valid) lifetimes.
    async fn allocate(
        &self,
        network: &Network,
        duid: &[u8],
        id: &[u8],
        state: IpState,
        reserved: Option<Ipv6Addr>,
    ) -> Option<(Ipv6Addr, Duration, Duration)> {
        // A runtime reservation pins a specific address, overriding both the
        // reuse arm and pool allocation. The address is validated in-range at
        // create time, so `network.range` finds it and supplies lifetimes; if a
        // later config change moved it out of range, fall back to normal alloc.
        if let Some(addr) = reserved {
            if let Some(range) = network.range(addr) {
                let (preferred, valid) = range_lifetimes(range);
                let expires_at = SystemTime::now() + db_ttl(state, valid);
                // note the client's current binding (if any) *before* pinning the
                // reserved address, so we can release a stale one afterward
                let prev = self.ip_mgr.lookup_id_v6(id).await.ok();
                match self
                    .ip_mgr
                    .try_ip(
                        IpAddr::V6(addr),
                        IpAddr::V6(network.subnet()),
                        id,
                        expires_at,
                        network,
                        Some(state),
                    )
                    .await
                {
                    Ok(_) => {
                        // release a prior different binding so it doesn't leak
                        if let Some(IpAddr::V6(prev)) = prev
                            && prev != addr
                        {
                            let _ = self.ip_mgr.release_ip(IpAddr::V6(prev), id).await;
                        }
                        return Some((addr, preferred, valid));
                    }
                    Err(err) => debug!(?err, "could not pin reserved v6 address; falling back"),
                }
            } else {
                warn!(
                    ?addr,
                    "reserved v6 address is outside all ranges; falling back"
                );
            }
        }

        // Reuse an existing binding anywhere in this network first. The per-range
        // reserve loop below matches the client id globally, so on a multi-range
        // network it would find (and then delete) a lease held in a *different*
        // range; reusing up front keeps the client's address stable.
        let existing = self.ip_mgr.lookup_id_v6(id).await;
        if let Ok(IpAddr::V6(existing)) = existing
            && self.reservations.is_reserved_for_other_v6(existing, duid)
        {
            // reserved for another client since: give it up and allocate anew
            let _ = self.ip_mgr.release_ip(IpAddr::V6(existing), id).await;
        } else if let Ok(IpAddr::V6(existing)) = existing
            && let Some(range) = network.range(existing)
        {
            let (preferred, valid) = range_lifetimes(range);
            if state == IpState::Lease {
                // Request / Rapid-Commit: commit to a full-lifetime lease.
                let expires_at = SystemTime::now() + valid;
                if self
                    .ip_mgr
                    .try_ip(
                        IpAddr::V6(existing),
                        IpAddr::V6(network.subnet()),
                        id,
                        expires_at,
                        network,
                        Some(IpState::Lease),
                    )
                    .await
                    .is_ok()
                {
                    return Some((existing, preferred, valid));
                }
            } else {
                // Plain Solicit: re-advertise the existing binding without
                // mutating it — never demote a committed lease to a short offer.
                return Some((existing, preferred, valid));
            }
        }
        for range in network.ranges() {
            let (preferred, valid) = range_lifetimes(range);
            let expires_at = SystemTime::now() + db_ttl(state, valid);
            match self
                .ip_mgr
                .reserve_first_except(
                    range,
                    network,
                    id,
                    expires_at,
                    Some(state),
                    self.reservations
                        .reserved_in(range.start().into()..=range.end().into()),
                )
                .await
            {
                Ok(IpAddr::V6(ip)) => return Some((ip, preferred, valid)),
                Ok(IpAddr::V4(_)) => continue, // never for a v6 range
                Err(err) => {
                    debug!(?err, "v6 range could not allocate an address, trying next");
                    continue;
                }
            }
        }
        None
    }

    /// delegate a prefix from the network's pd_pools for this binding id. Returns
    /// the prefix with the allocating pool's (preferred, valid) lifetimes.
    /// `exhausted` is set once the pools turn out to be full, so that further
    /// IA_PDs of the same message don't scan them again.
    async fn allocate_prefix(
        &self,
        network: &Network,
        id: &[u8],
        state: IpState,
        reserved: Option<(Ipv6Addr, u8)>,
        others: &[Ipv6Net],
        exhausted: &mut bool,
    ) -> Option<(Ipv6Addr, u8, Duration, Duration)> {
        let subnet = IpAddr::V6(network.subnet());
        // A runtime reservation pins a specific delegated prefix, overriding pool
        // delegation — but only if it lives in one of this network's pd_pools and
        // isn't held by another client (reserve_pd never steals a live binding).
        if let Some((base, len)) = reserved {
            if let Some(pool) = network
                .pd_pools()
                .iter()
                .find(|p| p.delegated_len() == len && p.prefix().contains(&base))
            {
                let (preferred, valid) = pool_lifetimes(pool);
                let expires_at = SystemTime::now() + db_ttl(state, valid);
                match self
                    .ip_mgr
                    .reserve_pd(base, len, subnet, id, expires_at, state)
                    .await
                {
                    Ok(Some((prefix, plen))) => return Some((prefix, plen, preferred, valid)),
                    Ok(None) => debug!(?base, "reserved prefix in use; falling back"),
                    Err(err) => debug!(?err, "could not pin reserved prefix; falling back"),
                }
            } else {
                warn!(
                    ?base,
                    len, "reserved v6 prefix is outside all pd_pools; falling back"
                );
            }
        }

        // Reuse the client's existing delegation from whichever pool holds it, so
        // a multi-pool network keeps the prefix stable (the per-pool loop below
        // returns on the first pool and would otherwise hand out a fresh prefix).
        let existing = self.ip_mgr.lookup_id_pd(id).await;
        if let Ok(Some((IpAddr::V6(existing), len))) = existing
            && overlaps(others, existing, len)
        {
            // reserved for another client since: give it up and delegate anew
            let _ = self.ip_mgr.release_pd(IpAddr::V6(existing), len, id).await;
        } else if let Ok(Some((IpAddr::V6(existing), len))) = existing
            && let Some(pool) = network
                .pd_pools()
                .iter()
                .find(|p| p.delegated_len() == len && p.prefix().contains(&existing))
        {
            let (preferred, valid) = pool_lifetimes(pool);
            if state == IpState::Lease {
                // commit the existing prefix to a full-lifetime lease
                let expires_at = SystemTime::now() + valid;
                if let Ok(Some((prefix, plen))) = self
                    .ip_mgr
                    .allocate_pd(pool, subnet, id, expires_at, IpState::Lease, others)
                    .await
                {
                    return Some((prefix, plen, preferred, valid));
                }
            } else {
                // Solicit: re-advertise the existing delegation without mutating it
                return Some((existing, len, preferred, valid));
            }
        }
        if *exhausted {
            return None;
        }
        for pool in network.pd_pools() {
            let (preferred, valid) = pool_lifetimes(pool);
            let expires_at = SystemTime::now() + db_ttl(state, valid);
            match self
                .ip_mgr
                .allocate_pd(pool, subnet, id, expires_at, state, others)
                .await
            {
                Ok(Some((prefix, plen))) => return Some((prefix, plen, preferred, valid)),
                Ok(None) => continue,
                Err(err) => {
                    debug!(?err, "pd pool could not delegate a prefix, trying next");
                    continue;
                }
            }
        }
        *exhausted = true;
        None
    }

    /// write the built options onto the MsgType-provided response, copy the
    /// client id + ORO-requested options, and respond.
    fn write_response(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        network: &Network,
        opts: Vec<DhcpOption>,
    ) -> Result<Action> {
        let resp = ctx
            .resp_msg_mut()
            .context("v6 response must be set by MsgType before leases-v6 runs")?;
        for opt in opts {
            resp.opts_mut().insert(opt);
        }
        // merge matched v6 client-class options under the network options
        // (explicit config wins; class options fill in unset codes)
        let matched = ctx.get_local::<MatchedClasses>().map(|m| m.0.to_owned());
        let opts = self
            .cfg
            .v6()
            .collect_opts(network.opts(), matched.as_deref());
        ctx.populate_opts(&opts);
        Ok(Action::Respond)
    }
}

/// binding identity for a DHCPv6 IA: the client DUID followed by the 4-byte IAID.
fn binding_id(duid: &[u8], iaid: u32) -> Vec<u8> {
    let mut id = Vec::with_capacity(duid.len() + 4);
    id.extend_from_slice(duid);
    id.extend_from_slice(&iaid.to_be_bytes());
    id
}

/// build an IA_NA (opt 3) carrying a single assigned address (IAADDR, opt 5).
fn iana_with_addr(iaid: u32, addr: Ipv6Addr, preferred: Duration, valid: Duration) -> DhcpOption {
    let mut opts = DhcpOptions::new();
    opts.insert(DhcpOption::IAAddr(IAAddr {
        addr,
        preferred_life: preferred.as_secs() as u32,
        valid_life: valid.as_secs() as u32,
        opts: DhcpOptions::new(),
    }));
    DhcpOption::IANA(IANA {
        id: iaid,
        // T1/T2 from the PREFERRED lifetime so the client renews before the
        // address is deprecated, at the RFC 8415 §21.4 recommended 0.5 / 0.8.
        t1: (preferred.as_secs() / 2) as u32,
        t2: (preferred.as_secs() * 4 / 5) as u32,
        opts,
    })
}

/// build an IA_NA (opt 3) carrying only a status code (e.g. NoAddrsAvail,
/// NoBinding). RFC 8415 §21.13.
fn iana_status(iaid: u32, status: Status, msg: &str) -> DhcpOption {
    let mut opts = DhcpOptions::new();
    opts.insert(status_code(status, msg));
    DhcpOption::IANA(IANA {
        id: iaid,
        t1: 0,
        t2: 0,
        opts,
    })
}

/// build an IA_NA (opt 3) carrying a NoAddrsAvail status (RFC 8415 §18.3.1).
fn iana_no_addrs(iaid: u32) -> DhcpOption {
    iana_status(iaid, Status::NoAddrsAvail, "no addresses available")
}

/// a top-level Status Code option (opt 13).
fn status_code(status: Status, msg: &str) -> DhcpOption {
    DhcpOption::StatusCode(StatusCode {
        status,
        msg: msg.to_owned(),
    })
}

/// pull the mandatory client DUID (opt 1), the requested IA_NAs (opt 3) and
/// IA_PDs (opt 25) from a request. Returns `None` if there is no valid Client
/// Identifier.
fn extract_client(msg: &v6::Message) -> Option<(Vec<u8>, Vec<IANA>, Vec<IAPD>)> {
    let opts = msg.opts();
    let duid = match opts.get(OptionCode::ClientId) {
        // it is stored with every lease
        Some(DhcpOption::ClientId(d)) if d.len() <= MAX_DUID_LEN => d.clone(),
        _ => return None,
    };
    let ianas: Vec<IANA> = opts
        .get_all(OptionCode::IANA)
        .map(|os| {
            os.iter()
                .filter_map(|o| match o {
                    DhcpOption::IANA(iana) => Some(iana.clone()),
                    _ => None,
                })
                // bound per-message work; see MAX_IAS_PER_MSG
                .take(MAX_IAS_PER_MSG)
                .collect()
        })
        .unwrap_or_default();
    let iapds: Vec<IAPD> = opts
        .get_all(OptionCode::IAPD)
        .map(|os| {
            os.iter()
                .filter_map(|o| match o {
                    DhcpOption::IAPD(iapd) => Some(iapd.clone()),
                    _ => None,
                })
                .take(MAX_IAS_PER_MSG)
                .collect()
        })
        .unwrap_or_default();
    if ianas.len() == MAX_IAS_PER_MSG || iapds.len() == MAX_IAS_PER_MSG {
        warn!(
            ia_na = ianas.len(),
            ia_pd = iapds.len(),
            cap = MAX_IAS_PER_MSG,
            "client message hit the per-message IA cap; extra IA options ignored"
        );
    }
    Some((duid, ianas, iapds))
}

/// the (preferred, valid) lifetimes configured at the network level.
fn lifetimes(network: &Network) -> (Duration, Duration) {
    (
        network.preferred().determine_lease(None).0,
        network.valid().determine_lease(None).0,
    )
}

/// the (preferred, valid) lifetimes for an IA_NA address pool.
fn range_lifetimes(range: &NetRange) -> (Duration, Duration) {
    (
        range.preferred().determine_lease(None).0,
        range.valid().determine_lease(None).0,
    )
}

/// the (preferred, valid) lifetimes for an IA_PD prefix pool.
fn pool_lifetimes(pool: &PdPool) -> (Duration, Duration) {
    (
        pool.preferred().determine_lease(None).0,
        pool.valid().determine_lease(None).0,
    )
}

/// DB reservation time-to-live: the full valid lifetime for a committed lease,
/// but only a short offer window (capped at valid) for an offered reservation so
/// an un-Requested address is reclaimed quickly.
fn db_ttl(state: IpState, valid: Duration) -> Duration {
    if state == IpState::Lease {
        valid
    } else {
        OFFER_WINDOW.min(valid)
    }
}

/// (preferred, valid) for an IA_NA address: the containing range's lifetimes if
/// the address falls in a configured range, else the network default.
fn na_lifetimes(network: &Network, addr: Ipv6Addr) -> (Duration, Duration) {
    match network.range(addr) {
        Some(r) => range_lifetimes(r),
        None => lifetimes(network),
    }
}

/// (preferred, valid) for a delegated prefix: the containing pd_pool's lifetimes
/// if the prefix falls in a configured pool, else the network default.
fn pd_lifetimes(network: &Network, prefix: Ipv6Addr) -> (Duration, Duration) {
    for pool in network.pd_pools() {
        if pool.prefix().contains(&prefix) {
            return pool_lifetimes(pool);
        }
    }
    lifetimes(network)
}

/// whether `prefix` (of length `plen`) is delegated from one of the network's
/// pd_pools — i.e. is appropriate for the client's current link.
fn pd_on_link(network: &Network, prefix: Ipv6Addr, plen: u8) -> bool {
    network
        .pd_pools()
        .iter()
        .any(|p| p.delegated_len() == plen && p.prefix().contains(&prefix))
}

/// whether `prefix`/`plen` shares addresses with any of `nets`
fn overlaps(nets: &[Ipv6Net], prefix: Ipv6Addr, plen: u8) -> bool {
    Ipv6Net::new(prefix, plen).is_ok_and(|p| nets.iter().any(|n| n.contains(&p) || p.contains(n)))
}

/// the addresses a client listed inside an IA_NA (its IAADDR sub-options).
fn iana_addrs(iana: &IANA) -> Vec<Ipv6Addr> {
    iana.opts
        .get_all(OptionCode::IAAddr)
        .map(|os| {
            os.iter()
                .filter_map(|o| match o {
                    DhcpOption::IAAddr(a) => Some(a.addr),
                    _ => None,
                })
                // bound per-IA work; a single IA can also carry many IAADDRs
                .take(MAX_IAS_PER_MSG)
                .collect()
        })
        .unwrap_or_default()
}

/// build an IA_PD (opt 25) carrying a single delegated prefix (IAPREFIX, opt 26).
fn iapd_with_prefix(
    iaid: u32,
    prefix: Ipv6Addr,
    prefix_len: u8,
    preferred: Duration,
    valid: Duration,
) -> DhcpOption {
    let mut opts = DhcpOptions::new();
    opts.insert(DhcpOption::IAPrefix(IAPrefix {
        prefix_ip: prefix,
        prefix_len,
        preferred_lifetime: preferred.as_secs() as u32,
        valid_lifetime: valid.as_secs() as u32,
        opts: DhcpOptions::new(),
    }));
    DhcpOption::IAPD(IAPD {
        id: iaid,
        // T1/T2 from the PREFERRED lifetime at the §21.4 recommended 0.5 / 0.8
        t1: (preferred.as_secs() / 2) as u32,
        t2: (preferred.as_secs() * 4 / 5) as u32,
        opts,
    })
}

/// build an IA_PD (opt 25) carrying only a status code (NoPrefixAvail, NoBinding).
fn iapd_status(iaid: u32, status: Status, msg: &str) -> DhcpOption {
    let mut opts = DhcpOptions::new();
    opts.insert(status_code(status, msg));
    DhcpOption::IAPD(IAPD {
        id: iaid,
        t1: 0,
        t2: 0,
        opts,
    })
}

/// build an IA_PD (opt 25) carrying a NoPrefixAvail status (RFC 8415 §18.3.1).
fn iapd_no_prefix(iaid: u32) -> DhcpOption {
    iapd_status(iaid, Status::NoPrefixAvail, "no prefixes available")
}

/// the prefixes a client listed inside an IA_PD (its IAPREFIX sub-options).
fn iapd_prefixes(iapd: &IAPD) -> Vec<(Ipv6Addr, u8)> {
    iapd.opts
        .get_all(OptionCode::IAPrefix)
        .map(|os| {
            os.iter()
                .filter_map(|o| match o {
                    DhcpOption::IAPrefix(p) => Some((p.prefix_ip, p.prefix_len)),
                    _ => None,
                })
                .take(MAX_IAS_PER_MSG)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_binding_id_is_duid_plus_iaid() {
        // DUID bytes followed by the 4-byte big-endian IAID
        let id = binding_id(&[0xaa, 0xbb], 0x0102_0304);
        assert_eq!(id, vec![0xaa, 0xbb, 0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn test_iana_with_addr_carries_iaaddr_and_times() {
        let addr: Ipv6Addr = "2001:db8:1::100".parse().unwrap();
        let opt = iana_with_addr(
            42,
            addr,
            Duration::from_secs(1800), // preferred
            Duration::from_secs(3600), // valid
        );
        let DhcpOption::IANA(iana) = opt else {
            panic!("expected IANA");
        };
        assert_eq!(iana.id, 42);
        // T1/T2 derive from the PREFERRED lifetime (1800), not valid (3600)
        assert_eq!(iana.t1, 900); // 0.5 * preferred
        assert_eq!(iana.t2, 1440); // 0.8 * preferred

        let Some(DhcpOption::IAAddr(a)) = iana.opts.get(OptionCode::IAAddr) else {
            panic!("IA_NA must contain an IAADDR");
        };
        assert_eq!(a.addr, addr);
        assert_eq!(a.preferred_life, 1800);
        assert_eq!(a.valid_life, 3600);
    }

    #[test]
    fn test_iana_no_addrs_has_status_code() {
        let DhcpOption::IANA(iana) = iana_no_addrs(7) else {
            panic!("expected IANA");
        };
        assert_eq!(iana.id, 7);
        let Some(DhcpOption::StatusCode(sc)) = iana.opts.get(OptionCode::StatusCode) else {
            panic!("empty IA_NA must carry a StatusCode");
        };
        assert_eq!(sc.status, Status::NoAddrsAvail);
    }

    #[test]
    fn test_iana_addrs_round_trips() {
        // the addresses inside an IA_NA are read back out by iana_addrs
        let addr: Ipv6Addr = "2001:db8::9".parse().unwrap();
        let DhcpOption::IANA(iana) =
            iana_with_addr(1, addr, Duration::from_secs(10), Duration::from_secs(20))
        else {
            panic!("expected IANA");
        };
        assert_eq!(iana_addrs(&iana), vec![addr]);
    }

    #[test]
    fn test_iana_status_carries_nobinding() {
        let DhcpOption::IANA(iana) = iana_status(3, Status::NoBinding, "gone") else {
            panic!("expected IANA");
        };
        let Some(DhcpOption::StatusCode(sc)) = iana.opts.get(OptionCode::StatusCode) else {
            panic!("expected StatusCode");
        };
        assert_eq!(sc.status, Status::NoBinding);
    }

    #[test]
    fn test_status_code_is_top_level() {
        let DhcpOption::StatusCode(sc) = status_code(Status::Success, "ok") else {
            panic!("expected StatusCode");
        };
        assert_eq!(sc.status, Status::Success);
    }

    #[test]
    fn test_iapd_with_prefix_round_trips() {
        let prefix: Ipv6Addr = "2001:db8:100::".parse().unwrap();
        let DhcpOption::IAPD(iapd) = iapd_with_prefix(
            5,
            prefix,
            64,
            Duration::from_secs(1800),
            Duration::from_secs(3600),
        ) else {
            panic!("expected IA_PD");
        };
        assert_eq!(iapd.id, 5);
        // T1/T2 from the PREFERRED lifetime (1800): 0.5 / 0.8
        assert_eq!(iapd.t1, 900);
        assert_eq!(iapd.t2, 1440);
        let Some(DhcpOption::IAPrefix(p)) = iapd.opts.get(OptionCode::IAPrefix) else {
            panic!("IA_PD must contain an IAPREFIX");
        };
        assert_eq!(p.prefix_ip, prefix);
        assert_eq!(p.prefix_len, 64);
        assert_eq!(p.valid_lifetime, 3600);
        // and iapd_prefixes reads it back
        assert_eq!(iapd_prefixes(&iapd), vec![(prefix, 64)]);
    }

    #[test]
    fn test_iapd_no_prefix_has_status() {
        let DhcpOption::IAPD(iapd) = iapd_no_prefix(9) else {
            panic!("expected IA_PD");
        };
        let Some(DhcpOption::StatusCode(sc)) = iapd.opts.get(OptionCode::StatusCode) else {
            panic!("empty IA_PD must carry a StatusCode");
        };
        assert_eq!(sc.status, Status::NoPrefixAvail);
    }

    // A runtime reservation for a DUID pins the reserved in-range IA_NA address
    // and persists the binding, so renewals (which read the stored binding) keep
    // honoring it.
    #[tokio::test]
    async fn test_reserved_v6_address_is_pinned_and_persisted() -> anyhow::Result<()> {
        use config::reservations::{ResMatch, RuntimeReservation, RuntimeReservations};
        use ip_manager::testing::new_test_store;

        let cfg = Arc::new(DhcpConfig::parse_str(include_str!(
            "../../../libs/config/sample/config_v6_pools.yaml"
        ))?);
        let ip_mgr = Arc::new(IpManager::new(new_test_store().await?)?);

        let duid = vec![0x00u8, 0x01, 0x02, 0x03];
        let reserved: Ipv6Addr = "2001:db8:1::120".parse()?; // in range, not excluded
        let store = RuntimeReservations::new();
        store
            .insert(
                RuntimeReservation {
                    ip: IpAddr::V6(reserved),
                    prefix: None,
                    network: None,
                    match_: ResMatch::V6Duid(duid.clone()),
                    options: Default::default(),
                    class: None,
                    lease_time: None,
                },
                false,
            )
            .unwrap();

        let plugin = LeasesV6::new(Arc::clone(&cfg), Arc::clone(&ip_mgr)).with_reservations(store);
        let (_subnet, network) = cfg.v6().get_first().expect("a v6 network");
        let id = binding_id(&duid, 1);

        // allocation honors the reservation instead of picking from the pool
        let got = plugin
            .allocate(network, &duid, &id, IpState::Lease, Some(reserved))
            .await;
        assert_eq!(got.map(|(ip, _, _)| ip), Some(reserved));

        // the binding is persisted so RENEW/REBIND find it
        assert_eq!(
            ip_mgr.lookup_id_v6(&id).await.ok(),
            Some(IpAddr::V6(reserved))
        );
        Ok(())
    }

    /// Reserved addresses and prefixes are never given to other clients, and a
    /// binding older than the reservation is given up.
    #[tokio::test]
    async fn test_reserved_v6_resources_are_kept_from_other_clients() -> anyhow::Result<()> {
        use config::reservations::{ResMatch, RuntimeReservation};
        use ip_manager::testing::new_test_store;

        let cfg = Arc::new(DhcpConfig::parse_str(include_str!(
            "../../../libs/config/sample/config_v6_pools.yaml"
        ))?);
        let (_subnet, network) = cfg.v6().get_first().expect("a v6 network");
        let ip_mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let store = RuntimeReservations::new();
        let plugin = LeasesV6::new(Arc::clone(&cfg), ip_mgr).with_reservations(store.clone());
        let (owner, other) = ([0u8, 1], [0u8, 2]);
        let (owner_id, other_id) = (binding_id(&owner, 1), binding_id(&other, 1));
        let lease = IpState::Lease;
        let mut full = false;

        // the other client holds the first address and prefix of the pools ...
        let addr = plugin.allocate(network, &other, &other_id, lease, None);
        let addr = addr.await.unwrap().0;
        let prefix = plugin.allocate_prefix(network, &other_id, lease, None, &[], &mut full);
        let (prefix, plen, ..) = prefix.await.unwrap();

        // ... which are then reserved
        store
            .insert(
                RuntimeReservation {
                    ip: IpAddr::V6(addr),
                    prefix: Some((prefix, plen)),
                    network: None,
                    match_: ResMatch::V6Duid(owner.to_vec()),
                    options: Default::default(),
                    class: None,
                    lease_time: None,
                },
                false,
            )
            .unwrap();
        let others = store.prefixes_reserved_for_others(&other);
        assert_eq!(others, [Ipv6Net::new(prefix, plen)?]);
        assert!(store.prefixes_reserved_for_others(&owner).is_empty());

        let got = plugin.allocate(network, &other, &other_id, lease, None);
        assert_ne!(got.await.unwrap().0, addr);
        let got = plugin.allocate_prefix(network, &other_id, lease, None, &others, &mut full);
        assert_ne!(got.await.unwrap().0, prefix);

        // and the owner gets the address
        let got = plugin.allocate(network, &owner, &owner_id, lease, Some(addr));
        assert_eq!(got.await.unwrap().0, addr);
        Ok(())
    }
}
