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
use ip_manager::{IpError, IpManager, IpState, State, Storage};
use ipnet::Ipv6Net;
use message_type::{MAX_DUID_LEN, MatchedClasses, MsgType};
use register_derive::Register;

/// how long an offered-but-uncommitted (Advertise) binding is held before it can
/// be reclaimed, so Solicit-only clients can't exhaust the pool by never sending
/// a Request. Committed leases persist for their full valid lifetime.
const OFFER_WINDOW: Duration = Duration::from_secs(60);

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

/// Settle which server identifier to use, for the DHCPv6 server to call before it
/// shares `cfg`. A DUID must not change (RFC 8415 §11): one that is configured or
/// read from a file stays as it is, and one that was only generated gives way to
/// the one in storage, which all servers of the same database use. If that can't
/// be read, the server must not start.
pub async fn init_server_id<S: Storage>(
    cfg: &mut Arc<DhcpConfig>,
    ip_mgr: &IpManager<S>,
) -> Result<()> {
    let Some(candidate) = cfg.v6().generated_server_id() else {
        return cfg.v6().persist_server_id();
    };
    let duid = ip_mgr
        .server_duid_or_insert(candidate)
        .await
        .context("can not get the server identifier from storage")?;
    Arc::make_mut(cfg)
        .v6_mut()
        .context("config has no v6 section")?
        .set_server_id(&duid)
        .context("can not use the server identifier from storage")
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

        let link = ctx.client_link();
        let networks = self.cfg.v6().networks_for_link(link, meta.ifindex);
        if networks.is_empty() {
            warn!(
                ifindex = meta.ifindex,
                ?link,
                "no v6 network for interface / relay link"
            );
            return Ok(Action::NoResponse);
        }
        let networks = networks.as_slice();

        match msg_type {
            MessageType::Solicit | MessageType::Request => {
                self.assign(ctx, msg_type, &duid, &ianas, &iapds, networks)
                    .await
            }
            MessageType::Renew | MessageType::Rebind => {
                self.renew(ctx, msg_type, &duid, &ianas, &iapds, networks)
                    .await
            }
            // Confirm/Decline apply to addresses, not delegated prefixes
            MessageType::Confirm => self.confirm(ctx, &ianas, networks).await,
            MessageType::Release => self.release(ctx, &duid, &ianas, &iapds, networks).await,
            MessageType::Decline => self.decline(ctx, &duid, &ianas, networks).await,
            _ => Ok(Action::Continue),
        }
    }
}

/// `networks` are always all networks on the client's link, at least one.
///
/// If storage fails, so does the whole message, and the client gets no response
/// and retries: a status code would tell it something about its bindings that we
/// don't know. What was already written for other IAs belongs to the same client,
/// and handling the message again leads to the same bindings.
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
        networks: &[&Network],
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
        // the network of the first lease, whose options the client gets
        let mut leased = None;
        // IA_NA: assign an address per IA (with that pool's lifetimes)
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            match self
                .allocate(networks, duid, &id, state, reserved_addr.take())
                .await?
            {
                Some((addr, preferred, valid, network)) => {
                    debug!(?addr, iaid = iana.id, commit, "assigned v6 address");
                    leased.get_or_insert(network);
                    ia_opts.push(iana_with_addr(iana.id, addr, preferred, valid));
                }
                None => {
                    warn!(iaid = iana.id, "no v6 address available for IA_NA");
                    ia_opts.push(iana_no_addrs(iana.id));
                }
            }
        }
        // IA_PD: delegate a prefix per IA (with that pool's lifetimes)
        let prefixes = self.reserved_prefixes(duid);
        let mut exhausted = false;
        for iapd in iapds {
            let id = binding_id(duid, iapd.id);
            match self
                .allocate_prefix(
                    networks,
                    &id,
                    state,
                    reserved_prefix.take(),
                    &prefixes,
                    &mut exhausted,
                )
                .await?
            {
                Some((prefix, plen, preferred, valid, network)) => {
                    debug!(?prefix, plen, iaid = iapd.id, commit, "delegated v6 prefix");
                    leased.get_or_insert(network);
                    ia_opts.push(iapd_with_prefix(iapd.id, prefix, plen, preferred, valid));
                }
                None => {
                    warn!(iaid = iapd.id, "no v6 prefix available for IA_PD");
                    ia_opts.push(iapd_no_prefix(iapd.id));
                }
            }
        }
        self.write_response(ctx, leased.unwrap_or(networks[0]), ia_opts)
    }

    /// Renew (unicast) / Rebind (any server): extend the client's existing
    /// bindings. RFC 8415 §18.3.4 / §18.3.5. A lease that is not appropriate for
    /// the link by our config goes back with lifetimes of 0, so that the client
    /// stops using it. One that is on-link but outside the pools, or reserved for
    /// another client, is just not extended. Unknown bindings get NoBinding; a
    /// Rebind for which there is nothing to return stays silent.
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
        networks: &[&Network],
    ) -> Result<Action> {
        let mut ia_opts = Vec::with_capacity(ianas.len() + iapds.len());
        // the network of the first lease, whose options the client gets
        let mut leased = None;
        let is_renew = msg_type == MessageType::Renew;

        for iana in ianas {
            let (opts, network) = self.renew_addrs(duid, iana, networks, is_renew).await?;
            leased = leased.or(network);
            if opts.iter().next().is_some() {
                ia_opts.push(iana_with(iana.id, opts));
            }
        }
        let prefixes = self.reserved_prefixes(duid);
        for iapd in iapds {
            let (opts, network) = self
                .renew_prefixes(duid, iapd, networks, &prefixes, is_renew)
                .await?;
            leased = leased.or(network);
            if opts.iter().next().is_some() {
                ia_opts.push(iapd_with(iapd.id, opts));
            }
        }

        // A Rebind without any IA to return must not be answered (§18.3.5), so
        // that another server can. Renew always answers.
        if !is_renew && ia_opts.is_empty() {
            debug!("Rebind matched no bindings; not responding");
            return Ok(Action::NoResponse);
        }
        self.write_response(ctx, leased.unwrap_or(networks[0]), ia_opts)
    }

    /// Extend the address of an IA_NA (with that pool's lifetimes). Returns the
    /// options for the IA in the reply, and the network of the extended lease.
    async fn renew_addrs<'a>(
        &self,
        duid: &[u8],
        iana: &IANA,
        networks: &[&'a Network],
        is_renew: bool,
    ) -> Result<(DhcpOptions, Option<&'a Network>)> {
        let id = binding_id(duid, iana.id);
        let mut opts = DhcpOptions::new();
        let mut leased = None;
        let mut unknown = false;
        for addr in iana_addrs(iana) {
            if !addr.is_unspecified() && network_of(networks, addr).is_none() {
                debug!(?addr, iaid = iana.id, "v6 lease is off-link");
                opts.insert(ia_addr(addr, Duration::ZERO, Duration::ZERO));
                continue;
            }
            if leased.is_none()
                && !self.reservations.is_reserved_for_other_v6(addr, duid)
                && let Some((network, range)) = range_of(networks, addr)
            {
                let (preferred, valid) = range_lifetimes(range);
                let expires_at = SystemTime::now() + valid;
                if self
                    .ip_mgr
                    .renew(IpAddr::V6(addr), &id, expires_at)
                    .await?
                    .is_some()
                {
                    debug!(?addr, iaid = iana.id, "extended v6 lease");
                    opts.insert(ia_addr(addr, preferred, valid));
                    leased = Some(network);
                    continue;
                }
            }
            unknown = true;
        }
        // Renew: reply NoBinding for an IA we don't have (§18.3.4).
        // Rebind: omit it; the client keeps trying other servers.
        if is_renew && leased.is_none() && (unknown || opts.iter().next().is_none()) {
            opts.insert(status_code(Status::NoBinding, "no binding for this IA"));
        }
        Ok((opts, leased))
    }

    /// Extend the delegated prefix of an IA_PD, as [`Self::renew_addrs`] does for
    /// addresses.
    async fn renew_prefixes<'a>(
        &self,
        duid: &[u8],
        iapd: &IAPD,
        networks: &[&'a Network],
        prefixes: &ReservedPrefixes,
        is_renew: bool,
    ) -> Result<(DhcpOptions, Option<&'a Network>)> {
        let pools: Vec<Ipv6Net> = networks
            .iter()
            .flat_map(|network| network.pd_pools())
            .map(PdPool::prefix)
            .collect();
        let id = binding_id(duid, iapd.id);
        let mut opts = DhcpOptions::new();
        let mut leased = None;
        let mut unknown = false;
        for (prefix, plen) in iapd_prefixes(iapd) {
            // Another server may have delegated a prefix in a Rebind, so we
            // must know it. `::` only hints at a length (§18.3.4).
            if !prefix.is_unspecified()
                && plen <= 128
                && !overlaps(&pools, prefix, plen)
                && (is_renew
                    || held_prefixes(&self.ip_mgr.held_pd(&id).await?)
                        .any(|held| held == (prefix, plen)))
            {
                debug!(?prefix, plen, iaid = iapd.id, "v6 prefix is off-link");
                opts.insert(ia_prefix(prefix, plen, Duration::ZERO, Duration::ZERO));
                continue;
            }
            if leased.is_none()
                && !overlaps(&prefixes.others, prefix, plen)
                && let Some((network, pool)) = prefixes.pool_of(networks, prefix, plen)
            {
                let (preferred, valid) = pool_lifetimes(pool);
                let expires_at = SystemTime::now() + valid;
                if self
                    .ip_mgr
                    .renew_pd(IpAddr::V6(prefix), plen, &id, expires_at)
                    .await?
                    .is_some()
                {
                    debug!(?prefix, plen, iaid = iapd.id, "extended v6 prefix");
                    opts.insert(ia_prefix(prefix, plen, preferred, valid));
                    leased = Some(network);
                    continue;
                }
            }
            unknown = true;
        }
        if is_renew && leased.is_none() && (unknown || opts.iter().next().is_none()) {
            opts.insert(status_code(Status::NoBinding, "no binding for this IA_PD"));
        }
        Ok((opts, leased))
    }

    /// Confirm: tell the client whether its addresses are still on-link.
    /// RFC 8415 §18.3.3 — no leases are changed.
    async fn confirm(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        ianas: &[IANA],
        networks: &[&Network],
    ) -> Result<Action> {
        let addrs: Vec<Ipv6Addr> = ianas.iter().flat_map(iana_addrs).collect();
        // MUST NOT respond if the client sent no addresses to check
        let Some(first) = addrs.first() else {
            debug!("Confirm with no addresses; not responding");
            return Ok(Action::NoResponse);
        };
        let network = network_of(networks, *first).unwrap_or(networks[0]);
        let on_link = |addr: &Ipv6Addr| network_of(networks, *addr).is_some();
        let (status, msg) = if addrs.iter().all(on_link) {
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
        networks: &[&Network],
    ) -> Result<Action> {
        // For each IA the server has no binding for, the Reply must include that
        // IA with a NoBinding status; the Reply also carries a top-level Success
        // (RFC 8415 §18.3.7).
        let mut ia_opts = Vec::new();
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            let mut released = false;
            for addr in iana_addrs(iana) {
                released |= self
                    .ip_mgr
                    .release_ip(IpAddr::V6(addr), &id)
                    .await?
                    .is_some();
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
                released |= self
                    .ip_mgr
                    .release_pd(IpAddr::V6(prefix), plen, &id)
                    .await?
                    .is_some();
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
        self.write_response(ctx, networks[0], ia_opts)
    }

    /// Decline: the client found an address already in use; put it on probation.
    /// RFC 8415 §18.3.8.
    async fn decline(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        duid: &[u8],
        ianas: &[IANA],
        networks: &[&Network],
    ) -> Result<Action> {
        // per-IA NoBinding for IAs with no binding, plus a top-level Success
        // (RFC 8415 §18.3.8)
        let mut ia_opts = Vec::new();
        for iana in ianas {
            let id = binding_id(duid, iana.id);
            let mut declined = false;
            for addr in iana_addrs(iana) {
                let network = network_of(networks, addr).unwrap_or(networks[0]);
                let expires_at = SystemTime::now() + network.probation_period();
                let probated = self
                    .ip_mgr
                    .probate_ip(IpAddr::V6(addr), &id, expires_at)
                    .await;
                declined |= unless_storage_failed(probated)?.is_some();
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
        self.write_response(ctx, networks[0], ia_opts)
    }

    /// The delegated prefixes reserved for this client and for others.
    fn reserved_prefixes(&self, duid: &[u8]) -> ReservedPrefixes {
        ReservedPrefixes {
            own: self.reservations.lookup_v6(duid).and_then(|res| res.prefix),
            others: self.reservations.prefixes_reserved_for_others(duid),
        }
    }

    /// allocate the first available address across the networks' IA_NA pools for
    /// this binding id, reusing the client's existing address if it already has
    /// one (reserve_first matches on the id). Returns the address with the
    /// allocating range's (preferred, valid) lifetimes and network.
    ///
    /// An Advertise only offers (RFC 8415 §18.3.9): unless `state` is a lease,
    /// those the client has stay as they are.
    async fn allocate<'a>(
        &self,
        networks: &[&'a Network],
        duid: &[u8],
        id: &[u8],
        state: IpState,
        reserved: Option<Ipv6Addr>,
    ) -> Result<Option<(Ipv6Addr, Duration, Duration, &'a Network)>> {
        let commit = state == IpState::Lease;
        // on any link; the client may have moved
        let held = self.ip_mgr.held_v6(id).await?;
        // A runtime reservation pins a specific address, overriding both the
        // reuse arm and pool allocation. The address is validated in-range at
        // create time, so `range_of` finds it and supplies lifetimes; if a
        // later config change moved it out of range, fall back to normal alloc.
        if let Some(addr) = reserved {
            if let Some((network, range)) = range_of(networks, addr) {
                let (preferred, valid) = range_lifetimes(range);
                if !commit && is_leased(&held, addr, None) {
                    return Ok(Some((addr, preferred, valid, network)));
                }
                let expires_at = SystemTime::now() + db_ttl(state, valid);
                let pinned = self
                    .ip_mgr
                    .try_ip(
                        IpAddr::V6(addr),
                        IpAddr::V6(network.subnet()),
                        id,
                        expires_at,
                        network,
                        Some(state),
                    )
                    .await;
                if unless_storage_failed(pinned)?.is_some() {
                    if commit {
                        let replaced = held_addrs(&held).filter(|prev| *prev != addr);
                        self.release_on_link(networks, replaced, id).await?;
                    }
                    return Ok(Some((addr, preferred, valid, network)));
                }
                debug!(?addr, "could not pin reserved v6 address; falling back");
            } else {
                warn!(
                    ?addr,
                    "reserved v6 address is outside all ranges; falling back"
                );
            }
        }

        // Reuse an existing binding anywhere on this link first. The reserve loop
        // below prefers the client's own address only within each range, and stops
        // at the first range that has a free one; reusing up front keeps the
        // client's address stable.
        let (for_others, usable): (Vec<_>, Vec<_>) = held_addrs(&held)
            .partition(|held| self.reservations.is_reserved_for_other_v6(*held, duid));
        if commit {
            // reserved for another client since: give it up and allocate anew
            for addr in for_others {
                self.ip_mgr.release_ip(IpAddr::V6(addr), id).await?;
            }
        }
        let existing = usable
            .into_iter()
            .find_map(|held| Some((held, range_of(networks, held)?)));
        if let Some((existing, (network, range))) = existing {
            let (preferred, valid) = range_lifetimes(range);
            if commit {
                // Request / Rapid-Commit: commit to a full-lifetime lease.
                let expires_at = SystemTime::now() + valid;
                let committed = self
                    .ip_mgr
                    .try_ip(
                        IpAddr::V6(existing),
                        IpAddr::V6(network.subnet()),
                        id,
                        expires_at,
                        network,
                        Some(IpState::Lease),
                    )
                    .await;
                if unless_storage_failed(committed)?.is_some() {
                    return Ok(Some((existing, preferred, valid, network)));
                }
            } else {
                // Plain Solicit: re-advertise the existing binding without
                // mutating it — never demote a committed lease to a short offer.
                return Ok(Some((existing, preferred, valid, network)));
            }
        }
        self.allocate_from_ranges(networks, id, state).await
    }

    /// Release addresses the client no longer needs, so that they don't leak. Those
    /// of other links stay.
    async fn release_on_link(
        &self,
        networks: &[&Network],
        addrs: impl Iterator<Item = Ipv6Addr>,
        id: &[u8],
    ) -> Result<()> {
        for addr in addrs {
            if network_of(networks, addr).is_some() {
                self.ip_mgr.release_ip(IpAddr::V6(addr), id).await?;
            }
        }
        Ok(())
    }

    /// The first available address of the networks' ranges, for [`Self::allocate`].
    async fn allocate_from_ranges<'a>(
        &self,
        networks: &[&'a Network],
        id: &[u8],
        state: IpState,
    ) -> Result<Option<(Ipv6Addr, Duration, Duration, &'a Network)>> {
        for &network in networks {
            for range in network.ranges() {
                let (preferred, valid) = range_lifetimes(range);
                let expires_at = SystemTime::now() + db_ttl(state, valid);
                let reserved = self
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
                    .await;
                // never a v4 address for a v6 range
                if let Some(IpAddr::V6(ip)) = unless_storage_failed(reserved)? {
                    return Ok(Some((ip, preferred, valid, network)));
                }
            }
        }
        Ok(None)
    }

    /// delegate a prefix from the networks' pd_pools for this binding id. Returns
    /// the prefix with the allocating pool's (preferred, valid) lifetimes and
    /// network.
    /// `exhausted` is set once the pools turn out to be full, so that further
    /// IA_PDs of the same message don't scan them again.
    ///
    /// As in [`Self::allocate`], only a lease changes those the client has.
    async fn allocate_prefix<'a>(
        &self,
        networks: &[&'a Network],
        id: &[u8],
        state: IpState,
        reserved: Option<(Ipv6Addr, u8)>,
        prefixes: &ReservedPrefixes,
        exhausted: &mut bool,
    ) -> Result<Option<(Ipv6Addr, u8, Duration, Duration, &'a Network)>> {
        let commit = state == IpState::Lease;
        let others = &prefixes.others;
        // on any link; the client may have moved
        let held = self.ip_mgr.held_pd(id).await?;
        // A runtime reservation pins a specific delegated prefix, overriding pool
        // delegation and `except` — but only if it lives in one of this link's
        // pd_pools and isn't held by another client (reserve_pd never steals a live
        // binding).
        if let Some((base, len)) = reserved {
            if let Some((network, pool)) = prefixes.pool_of(networks, base, len) {
                let (preferred, valid) = pool_lifetimes(pool);
                if !commit && is_leased(&held, base, Some(len)) {
                    return Ok(Some((base, len, preferred, valid, network)));
                }
                let expires_at = SystemTime::now() + db_ttl(state, valid);
                let subnet = IpAddr::V6(network.subnet());
                if let Some((prefix, plen)) = self
                    .ip_mgr
                    .reserve_pd(base, len, subnet, id, expires_at, state)
                    .await?
                {
                    return Ok(Some((prefix, plen, preferred, valid, network)));
                }
                debug!(?base, "reserved prefix in use; falling back");
            } else {
                warn!(
                    ?base,
                    len, "reserved v6 prefix is outside all pd_pools; falling back"
                );
            }
        }

        // Reuse the client's existing delegation from whichever pool holds it, so
        // a multi-pool link keeps the prefix stable (the per-pool loop below
        // returns on the first pool and would otherwise hand out a fresh prefix).
        let (for_others, usable): (Vec<_>, Vec<_>) =
            held_prefixes(&held).partition(|(held, len)| overlaps(others, *held, *len));
        if commit {
            // reserved for another client since: give it up and delegate anew
            for (prefix, len) in for_others {
                self.ip_mgr.release_pd(IpAddr::V6(prefix), len, id).await?;
            }
        }
        let existing = usable
            .into_iter()
            .find_map(|(held, len)| Some((held, len, prefixes.pool_of(networks, held, len)?)));
        if let Some((existing, len, (network, pool))) = existing {
            let (preferred, valid) = pool_lifetimes(pool);
            if commit {
                // commit the existing prefix to a full-lifetime lease
                let expires_at = SystemTime::now() + valid;
                let subnet = IpAddr::V6(network.subnet());
                if let Some((prefix, plen)) = self
                    .ip_mgr
                    .reserve_pd(existing, len, subnet, id, expires_at, IpState::Lease)
                    .await?
                {
                    return Ok(Some((prefix, plen, preferred, valid, network)));
                }
            } else {
                // Solicit: re-advertise the existing delegation without mutating it
                return Ok(Some((existing, len, preferred, valid, network)));
            }
        }
        if *exhausted {
            return Ok(None);
        }
        for &network in networks {
            for pool in network.pd_pools() {
                let (preferred, valid) = pool_lifetimes(pool);
                let expires_at = SystemTime::now() + db_ttl(state, valid);
                let subnet = IpAddr::V6(network.subnet());
                if let Some((prefix, plen)) = self
                    .ip_mgr
                    .allocate_pd(pool, subnet, id, expires_at, state, others)
                    .await?
                {
                    return Ok(Some((prefix, plen, preferred, valid, network)));
                }
            }
        }
        *exhausted = true;
        Ok(None)
    }

    /// write the built options onto the MsgType-provided response, copy the
    /// client id + ORO-requested options, and respond.
    fn write_response(
        &self,
        ctx: &mut MsgContext<v6::Message>,
        network: &Network,
        mut opts: Vec<DhcpOption>,
    ) -> Result<Action> {
        set_renewal_times(&mut opts);
        let resp = ctx
            .resp_msg_mut()
            .context("v6 response must be set by MsgType before leases-v6 runs")?;
        for opt in opts {
            resp.opts_mut().insert(opt);
        }
        // merge the options of matched v6 client classes over the network options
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

/// The result of a storage call, or `None` if it was refused, e.g. because the
/// address is taken. An error means that storage failed, so that we don't know.
fn unless_storage_failed<T, E>(res: Result<T, IpError<E>>) -> Result<Option<T>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    match res {
        Ok(res) => Ok(Some(res)),
        Err(err @ IpError::DbError(_)) => Err(err.into()),
        Err(err) => {
            debug!(%err, "no v6 binding");
            Ok(None)
        }
    }
}

/// Set T1 and T2, which MUST be the same in all IAs of a message (RFC 8415
/// §18.3.2, §18.3.4, §18.3.5): the recommended 0.5 and 0.8 times the shortest
/// preferred lifetime (§21.4) of the leases in them. Without any lease they are 0.
fn set_renewal_times(opts: &mut [DhcpOption]) {
    let preferred = opts
        .iter()
        .filter_map(|opt| match opt {
            DhcpOption::IANA(ia) => Some(&ia.opts),
            DhcpOption::IAPD(ia) => Some(&ia.opts),
            _ => None,
        })
        .flat_map(|opts| opts.iter())
        .filter_map(|opt| match opt {
            DhcpOption::IAAddr(a) if a.valid_life > 0 => Some(a.preferred_life),
            DhcpOption::IAPrefix(p) if p.valid_lifetime > 0 => Some(p.preferred_lifetime),
            _ => None,
        })
        .min()
        .unwrap_or(0);
    let times = (preferred / 2, (u64::from(preferred) * 4 / 5) as u32);
    for opt in opts {
        match opt {
            DhcpOption::IANA(ia) => (ia.t1, ia.t2) = times,
            DhcpOption::IAPD(ia) => (ia.t1, ia.t2) = times,
            _ => {}
        }
    }
}

/// build an IA_NA (opt 3). T1 and T2 follow in [`set_renewal_times`].
fn iana_with(iaid: u32, opts: DhcpOptions) -> DhcpOption {
    DhcpOption::IANA(IANA {
        id: iaid,
        t1: 0,
        t2: 0,
        opts,
    })
}

/// build an IAADDR (opt 5).
fn ia_addr(addr: Ipv6Addr, preferred: Duration, valid: Duration) -> DhcpOption {
    DhcpOption::IAAddr(IAAddr {
        addr,
        preferred_life: preferred.as_secs() as u32,
        valid_life: valid.as_secs() as u32,
        opts: DhcpOptions::new(),
    })
}

/// build an IA_NA (opt 3) carrying a single assigned address (IAADDR, opt 5).
fn iana_with_addr(iaid: u32, addr: Ipv6Addr, preferred: Duration, valid: Duration) -> DhcpOption {
    iana_with(
        iaid,
        [ia_addr(addr, preferred, valid)].into_iter().collect(),
    )
}

/// build an IA_NA (opt 3) carrying only a status code (e.g. NoAddrsAvail,
/// NoBinding). RFC 8415 §21.13.
fn iana_status(iaid: u32, status: Status, msg: &str) -> DhcpOption {
    iana_with(iaid, [status_code(status, msg)].into_iter().collect())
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

/// the network `addr` is on, i.e. the one with the longest prefix, if any
fn network_of<'a>(networks: &[&'a Network], addr: Ipv6Addr) -> Option<&'a Network> {
    networks
        .iter()
        .copied()
        .filter(|network| network.full_subnet().contains(&addr))
        .max_by_key(|network| network.full_subnet().prefix_len())
}

/// the IA_NA pool that contains `addr` (and doesn't exclude it), and its network
fn range_of<'a>(networks: &[&'a Network], addr: Ipv6Addr) -> Option<(&'a Network, &'a NetRange)> {
    networks
        .iter()
        .find_map(|network| Some((*network, network.range(addr)?)))
}

/// The delegated prefixes that are reserved, as one client sees them.
struct ReservedPrefixes {
    /// reserved for the client itself
    own: Option<(Ipv6Addr, u8)>,
    /// reserved for other clients
    others: Vec<Ipv6Net>,
}

impl ReservedPrefixes {
    /// The IA_PD pool that delegates `prefix` (of length `plen`) and doesn't exclude
    /// it, and its network. The client's own reservation counts more than an
    /// exclusion.
    fn pool_of<'a>(
        &self,
        networks: &[&'a Network],
        prefix: Ipv6Addr,
        plen: u8,
    ) -> Option<(&'a Network, &'a PdPool)> {
        let own = self.own == Some((prefix, plen));
        networks.iter().find_map(|network| {
            let pool = network.pd_pools().iter().find(|p| {
                p.delegated_len() == plen
                    && p.prefix().contains(&prefix)
                    && (own || !p.is_excluded(prefix))
            })?;
            Some((*network, pool))
        })
    }
}

/// the addresses in `held`
fn held_addrs(held: &[State]) -> impl Iterator<Item = Ipv6Addr> {
    held.iter().filter_map(|state| match state.as_ref().ip() {
        IpAddr::V6(ip) => Some(ip),
        IpAddr::V4(_) => None,
    })
}

/// the prefixes in `held`, with their lengths
fn held_prefixes(held: &[State]) -> impl Iterator<Item = (Ipv6Addr, u8)> {
    held.iter().filter_map(|state| {
        let info = state.as_ref();
        match (info.ip(), info.delegated_len()) {
            (IpAddr::V6(prefix), Some(len)) => Some((prefix, len)),
            _ => None,
        }
    })
}

/// whether `held` has a lease, not just an offer, of this address or prefix
fn is_leased(held: &[State], ip: Ipv6Addr, len: Option<u8>) -> bool {
    held.iter().any(|state| {
        matches!(state, State::Leased(info)
            if info.ip() == IpAddr::V6(ip) && info.delegated_len() == len)
    })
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

/// build an IA_PD (opt 25). T1 and T2 follow in [`set_renewal_times`].
fn iapd_with(iaid: u32, opts: DhcpOptions) -> DhcpOption {
    DhcpOption::IAPD(IAPD {
        id: iaid,
        t1: 0,
        t2: 0,
        opts,
    })
}

/// build an IAPREFIX (opt 26).
fn ia_prefix(prefix: Ipv6Addr, prefix_len: u8, preferred: Duration, valid: Duration) -> DhcpOption {
    DhcpOption::IAPrefix(IAPrefix {
        prefix_ip: prefix,
        prefix_len,
        preferred_lifetime: preferred.as_secs() as u32,
        valid_lifetime: valid.as_secs() as u32,
        opts: DhcpOptions::new(),
    })
}

/// build an IA_PD (opt 25) carrying a single delegated prefix (IAPREFIX, opt 26).
fn iapd_with_prefix(
    iaid: u32,
    prefix: Ipv6Addr,
    prefix_len: u8,
    preferred: Duration,
    valid: Duration,
) -> DhcpOption {
    let prefix = ia_prefix(prefix, prefix_len, preferred, valid);
    iapd_with(iaid, [prefix].into_iter().collect())
}

/// build an IA_PD (opt 25) carrying only a status code (NoPrefixAvail, NoBinding).
fn iapd_status(iaid: u32, status: Status, msg: &str) -> DhcpOption {
    iapd_with(iaid, [status_code(status, msg)].into_iter().collect())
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
        let mut opts = [opt];
        set_renewal_times(&mut opts);
        let [DhcpOption::IANA(iana)] = opts else {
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
        let mut opts = [iapd_with_prefix(
            5,
            prefix,
            64,
            Duration::from_secs(1800),
            Duration::from_secs(3600),
        )];
        set_renewal_times(&mut opts);
        let [DhcpOption::IAPD(iapd)] = opts else {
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
            .allocate(&[network], &duid, &id, IpState::Lease, Some(reserved))
            .await?;
        assert_eq!(got.map(|(ip, ..)| ip), Some(reserved));

        // the binding is persisted so RENEW/REBIND find it
        assert_eq!(
            held_addrs(&ip_mgr.held_v6(&id).await?).collect::<Vec<_>>(),
            [reserved]
        );
        Ok(())
    }

    /// Reserved addresses and prefixes are never given to other clients, and a
    /// binding older than the reservation is given up.
    #[tokio::test]
    async fn test_reserved_v6_resources_are_kept_from_other_clients() -> anyhow::Result<()> {
        let cfg = Arc::new(DhcpConfig::parse_str(include_str!(
            "../../../libs/config/sample/config_v6_pools.yaml"
        ))?);
        let (_subnet, network) = cfg.v6().get_first().expect("a v6 network");
        let networks = [network];
        let ip_mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let store = RuntimeReservations::new();
        let plugin = LeasesV6::new(Arc::clone(&cfg), ip_mgr).with_reservations(store.clone());
        let (owner, other) = ([0u8, 1], [0u8, 2]);
        let (owner_id, other_id) = (binding_id(&owner, 1), binding_id(&other, 1));
        let lease = IpState::Lease;
        let mut full = false;

        // the other client holds the first address and prefix of the pools ...
        let addr = plugin.allocate(&networks, &other, &other_id, lease, None);
        let addr = addr.await?.unwrap().0;
        let none = plugin.reserved_prefixes(&other);
        let prefix = plugin.allocate_prefix(&networks, &other_id, lease, None, &none, &mut full);
        let (prefix, plen, ..) = prefix.await?.unwrap();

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
        let others = plugin.reserved_prefixes(&other);
        assert_eq!(others.others, [Ipv6Net::new(prefix, plen)?]);
        assert!(store.prefixes_reserved_for_others(&owner).is_empty());

        let got = plugin.allocate(&networks, &other, &other_id, lease, None);
        assert_ne!(got.await?.unwrap().0, addr);
        let got = plugin.allocate_prefix(&networks, &other_id, lease, None, &others, &mut full);
        assert_ne!(got.await?.unwrap().0, prefix);

        // and the owner gets the address
        let got = plugin.allocate(&networks, &owner, &owner_id, lease, Some(addr));
        assert_eq!(got.await?.unwrap().0, addr);
        Ok(())
    }

    use MessageType as T;
    use config::reservations::{ResMatch, RuntimeReservation};
    use dora_core::{
        dhcproto::{Encodable, v6::ORO},
        pnet,
        server::{msg::SerialMsg, state::State},
        unix_udp_sock::RecvMeta,
    };
    use ip_manager::testing::{TestStore, new_test_store};

    const DUID: [u8; 4] = [0, 2, 0xaa, 0xbb];
    const OTHER_DUID: [u8; 4] = [0, 2, 0xcc, 0xdd];

    /// How a message gets here.
    #[derive(Debug, Clone, Copy)]
    enum Via {
        /// from a client on the interface's link, by multicast
        Direct,
        /// from this address, sent to a unicast address of the server
        Unicast(&'static str),
        /// from a relay agent with this link-address
        Relay(&'static str),
    }

    /// Two networks on the link of the interface (A `2001:db8:1::/64` and B
    /// `fd00:1::/64`) and one behind a relay agent (C `2001:db8:3::/64`), each
    /// with two addresses, two prefixes, lifetimes and DNS server of its own. An
    /// address of A is excluded.
    const CONFIG: &str = "
v6:
    server_id: { type: LL, identifier: 'fe80::1', persist: false }
    networks:
        fd00:1::/64:
            interfaces: [ IFACE ]
            probation_period: 5000
            config: { lease_time: { default: 7000 }, preferred_time: { default: 4000 } }
            options:
                values:
                    12: { type: ip, value: '2001:db8::1' }
                    23: { type: ip_list, value: [ 'fd00:1::53' ] }
            ranges:
                - { start: 'fd00:1::100', end: 'fd00:1::101', options: { values: {} } }
            pd_pools:
                - { prefix: 'fd00:100::/63', delegated_len: 64 }
        2001:db8:1::/64:
            interfaces: [ IFACE ]
            probation_period: 500
            config: { lease_time: { default: 3000 }, preferred_time: { default: 2000 } }
            options:
                values:
                    23: { type: ip_list, value: [ '2001:db8:1::53' ] }
            ranges:
                - start: 2001:db8:1::100
                  end: 2001:db8:1::102
                  except: [ '2001:db8:1::101' ]
                  options: { values: {} }
            pd_pools:
                - prefix: 2001:db8:100::/63
                  delegated_len: 64
                  config: { lease_time: { default: 900 }, preferred_time: { default: 500 } }
        2001:db8:3::/64:
            config: { lease_time: { default: 6000 }, preferred_time: { default: 6000 } }
            options:
                values:
                    12: { type: ip, value: '2001:db8::1' }
                    23: { type: ip_list, value: [ '2001:db8:3::53' ] }
            ranges:
                - { start: '2001:db8:3::100', end: '2001:db8:3::101', options: { values: {} } }
            pd_pools:
                - { prefix: '2001:db8:300::/63', delegated_len: 64 }
";

    /// The server's plugins on a store of their own.
    struct Dora {
        cfg: Arc<DhcpConfig>,
        store: TestStore,
        ip_mgr: Arc<IpManager<TestStore>>,
        reservations: RuntimeReservations,
        ifindex: u32,
    }

    impl Dora {
        async fn new() -> Result<Self> {
            Self::with_config(CONFIG).await
        }

        /// `IFACE` in the config stands for an interface of this host.
        async fn with_config(config: &str) -> Result<Self> {
            let int = pnet::datalink::interfaces()
                .into_iter()
                .find(|int| {
                    int.is_up()
                        && int.ips.iter().any(
                            |ip| matches!(ip.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local()),
                        )
                })
                .context("this test needs an interface with a link-local address")?;
            let store = new_test_store().await?;
            Ok(Self {
                cfg: Arc::new(DhcpConfig::parse_str(config.replace("IFACE", &int.name))?),
                ip_mgr: Arc::new(IpManager::new(store.clone())?),
                store,
                reservations: RuntimeReservations::new(),
                ifindex: int.index,
            })
        }

        /// The response to a message with these IAs, if there is one.
        async fn handle(
            &self,
            duid: &[u8],
            msg_type: MessageType,
            via: Via,
            ias: &[DhcpOption],
        ) -> Result<Option<v6::Message>> {
            let mut msg = v6::Message::new(msg_type);
            msg.opts_mut().insert(DhcpOption::ClientId(duid.to_vec()));
            msg.opts_mut().insert(DhcpOption::ORO(ORO {
                opts: vec![OptionCode::DomainNameServers],
            }));
            if matches!(msg_type, T::Request | T::Renew | T::Release | T::Decline) {
                msg.opts_mut()
                    .insert(DhcpOption::ServerId(self.cfg.v6().server_id().to_vec()));
            }
            // `insert` puts an option before those with the same code
            for ia in ias.iter().rev() {
                msg.opts_mut().insert(ia.clone());
            }
            let mut bytes = msg.to_vec()?;
            let (mut src, mut dst) = ("fe80::5", "ff02::1:2");
            match via {
                Via::Direct => {}
                Via::Unicast(addr) => (src, dst) = (addr, "2001:db8::1"),
                Via::Relay(link) => {
                    let mut relay =
                        v6::RelayMessage::new(T::RelayForw, 0, link.parse()?, "fe80::5".parse()?);
                    relay.opts_mut().insert(DhcpOption::RelayMsg(bytes));
                    bytes = relay.to_vec()?;
                    (src, dst) = ("2001:db8:9::1", "2001:db8::1");
                }
            }
            let addr = (src.parse::<Ipv6Addr>()?, 546).into();
            let meta = RecvMeta {
                addr,
                ifindex: self.ifindex,
                dst_ip: Some(dst.parse()?),
                ..RecvMeta::default()
            };
            let mut ctx = MsgContext::new(
                SerialMsg::new(bytes.into(), addr),
                meta,
                Arc::new(State::new(10)),
            )?;
            if MsgType::new(Arc::clone(&self.cfg))?
                .handle(&mut ctx)
                .await?
                != Action::Continue
            {
                return Ok(None);
            }
            let plugin = LeasesV6::new(Arc::clone(&self.cfg), Arc::clone(&self.ip_mgr))
                .with_reservations(self.reservations.clone());
            Ok(match plugin.handle(&mut ctx).await? {
                Action::Respond => ctx.resp_msg_take(),
                _ => None,
            })
        }

        /// A summary of the response of `handle` to a client on the link of A and B.
        async fn direct(&self, msg_type: MessageType, ias: &[DhcpOption]) -> Result<String> {
            Ok(summary(
                self.handle(&DUID, msg_type, Via::Direct, ias).await?,
            ))
        }

        /// Give a client a lease of an address or a prefix, as another request did.
        async fn lease(&self, duid: &[u8], iaid: u32, lease: &str) -> Result<()> {
            let (ip, len) = parse_lease(lease);
            let expires_at = SystemTime::now() + Duration::from_secs(100);
            let id = binding_id(duid, iaid);
            let subnet = IpAddr::V6(ip);
            if len == 128 {
                self.store
                    .insert(ip.into(), subnet, &id, expires_at, Some(IpState::Lease))
                    .await?;
            } else {
                self.ip_mgr
                    .reserve_pd(ip, len, subnet, &id, expires_at, IpState::Lease)
                    .await?
                    .context("prefix is taken")?;
            }
            Ok(())
        }

        /// Who has the lease, and for how many seconds, in steps of 100.
        async fn stored(&self, lease: &str) -> Result<Option<(Option<Vec<u8>>, u64)>> {
            let (ip, len) = parse_lease(lease);
            let state = match len {
                128 => self.store.get(ip.into()).await?,
                _ => self.store.get_pd(ip.into(), len).await?,
            };
            Ok(state.map(|state| {
                let info = state.as_ref();
                let left = info
                    .expires_at()
                    .duration_since(SystemTime::now())
                    .unwrap_or_default();
                let left = (left.as_secs_f64() / 100.0).round() as u64 * 100;
                (info.id().map(<[u8]>::to_vec), left)
            }))
        }

        /// Whether it is a lease, not only an offer.
        async fn leased(&self, lease: &str) -> Result<bool> {
            let (ip, len) = parse_lease(lease);
            let state = match len {
                128 => self.store.get(ip.into()).await?,
                _ => self.store.get_pd(ip.into(), len).await?,
            };
            Ok(matches!(state, Some(ip_manager::State::Leased(_))))
        }

        fn reserve(&self, duid: &[u8], ip: &str, prefix: Option<&str>) {
            self.reservations
                .insert(
                    RuntimeReservation {
                        ip: ip.parse().unwrap(),
                        prefix: prefix.map(parse_lease),
                        network: None,
                        match_: ResMatch::V6Duid(duid.to_vec()),
                        options: Default::default(),
                        class: None,
                        lease_time: None,
                    },
                    false,
                )
                .unwrap();
        }
    }

    /// `address` or `prefix/length`
    fn parse_lease(lease: &str) -> (Ipv6Addr, u8) {
        let (ip, len) = lease.split_once('/').unwrap_or((lease, "128"));
        (ip.parse().unwrap(), len.parse().unwrap())
    }

    /// an IA_NA as a client sends it
    fn na(iaid: u32, addrs: &[&str]) -> DhcpOption {
        let secs = Duration::from_secs(100);
        let addrs = addrs
            .iter()
            .map(|addr| ia_addr(addr.parse().unwrap(), secs, secs));
        iana_with(iaid, addrs.collect())
    }

    /// an IA_PD as a client sends it
    fn pd(iaid: u32, prefixes: &[&str]) -> DhcpOption {
        let secs = Duration::from_secs(100);
        let prefixes = prefixes.iter().map(|prefix| {
            let (prefix, len) = parse_lease(prefix);
            ia_prefix(prefix, len, secs, secs)
        });
        iapd_with(iaid, prefixes.collect())
    }

    /// The IAs of a response with T1 and T2, and what is in them: leases with
    /// their preferred and valid lifetime, sorted, and status codes. Then a
    /// status code of the message, and the DNS server.
    fn summary(msg: Option<v6::Message>) -> String {
        let Some(msg) = msg else {
            return "none".into();
        };
        let name = |status| match status {
            Status::Success => "Success",
            Status::NoAddrsAvail => "NoAddrsAvail",
            Status::NoBinding => "NoBinding",
            Status::NotOnLink => "NotOnLink",
            Status::NoPrefixAvail => "NoPrefixAvail",
            _ => panic!("unexpected {status:?}"),
        };
        let list = |opts: &DhcpOptions| {
            let mut list: Vec<_> = opts
                .iter()
                .map(|opt| match opt {
                    DhcpOption::IAAddr(a) => {
                        format!(" {}={}/{}", a.addr, a.preferred_life, a.valid_life)
                    }
                    DhcpOption::IAPrefix(p) => format!(
                        " {}/{}={}/{}",
                        p.prefix_ip, p.prefix_len, p.preferred_lifetime, p.valid_lifetime
                    ),
                    DhcpOption::StatusCode(code) => format!(" {}", name(code.status)),
                    opt => panic!("unexpected {opt:?}"),
                })
                .collect();
            list.sort();
            list.concat()
        };
        let mut parts: Vec<_> = msg
            .opts()
            .iter()
            .filter_map(|opt| match opt {
                DhcpOption::IANA(ia) => {
                    Some(format!("NA{} {}/{}{}", ia.id, ia.t1, ia.t2, list(&ia.opts)))
                }
                DhcpOption::IAPD(ia) => {
                    Some(format!("PD{} {}/{}{}", ia.id, ia.t1, ia.t2, list(&ia.opts)))
                }
                DhcpOption::StatusCode(code) => Some(name(code.status).to_owned()),
                DhcpOption::DomainNameServers(ips) => Some(format!("dns {}", ips[0])),
                _ => None,
            })
            .collect();
        parts.sort();
        parts.join(", ")
    }

    /// A lease that is not appropriate for the client's link goes back with zero
    /// lifetimes (RFC 8415 §18.3.4).
    #[tokio::test]
    async fn renew_off_link() -> Result<()> {
        let dora = Dora::new().await?;
        dora.lease(&DUID, 1, "2001:db8:1::100").await?;
        for (ias, expected) in [
            // renumbered: the client lost its only address
            (
                vec![na(9, &["2001:db8:99::1"])],
                "NA9 0/0 2001:db8:99::1=0/0, dns 2001:db8:1::53",
            ),
            // next to one that is extended
            (
                vec![na(1, &["2001:db8:99::1", "2001:db8:1::100"])],
                "NA1 1000/1600 2001:db8:1::100=2000/3000 2001:db8:99::1=0/0, dns 2001:db8:1::53",
            ),
            // next to one that is on-link but unknown
            (
                vec![na(9, &["2001:db8:99::1", "2001:db8:1::102"])],
                "NA9 0/0 2001:db8:99::1=0/0 NoBinding, dns 2001:db8:1::53",
            ),
            (
                vec![pd(9, &["2001:db8:300::/64"])],
                "PD9 0/0 2001:db8:300::/64=0/0, dns 2001:db8:1::53",
            ),
            // a hint for the length of the prefix, an impossible length, and no
            // lease at all
            (
                vec![
                    pd(7, &["::/56"]),
                    pd(8, &["2001:db8:300::/129"]),
                    na(9, &[]),
                ],
                "NA9 0/0 NoBinding, PD7 0/0 NoBinding, PD8 0/0 NoBinding, dns 2001:db8:1::53",
            ),
        ] {
            assert_eq!(dora.direct(T::Renew, &ias).await?, expected, "{ias:?}");
        }
        Ok(())
    }

    /// The same for Rebind (RFC 8415 §18.3.5). Another server may have delegated a
    /// prefix, so that it is only withdrawn if it is ours.
    #[tokio::test]
    async fn rebind_off_link() -> Result<()> {
        let dora = Dora::new().await?;
        dora.lease(&DUID, 1, "2001:db8:300::/64").await?;
        dora.lease(&OTHER_DUID, 1, "2001:db8:300:1::/64").await?;
        for (ias, expected) in [
            (
                vec![na(9, &["2001:db8:99::1"])],
                "NA9 0/0 2001:db8:99::1=0/0, dns 2001:db8:1::53",
            ),
            (
                vec![pd(1, &["2001:db8:300::/64"])],
                "PD1 0/0 2001:db8:300::/64=0/0, dns 2001:db8:1::53",
            ),
            // unknown, and somebody else's
            (vec![pd(2, &["2001:db8:300::/64"])], "none"),
            (vec![pd(1, &["2001:db8:300:1::/64"])], "none"),
            (vec![pd(1, &["2001:db8:999::/64"])], "none"),
            // on-link but unknown
            (vec![na(9, &["2001:db8:1::100"])], "none"),
            (vec![na(9, &[])], "none"),
        ] {
            assert_eq!(dora.direct(T::Rebind, &ias).await?, expected, "{ias:?}");
        }
        // nothing is freed or extended
        let id = Some(binding_id(&DUID, 1));
        assert_eq!(dora.stored("2001:db8:300::/64").await?, Some((id, 100)));
        let id = Some(binding_id(&OTHER_DUID, 1));
        assert_eq!(dora.stored("2001:db8:300:1::/64").await?, Some((id, 100)));
        Ok(())
    }

    /// An on-link lease that is not extended is not withdrawn either: one outside
    /// the pools, reserved for another client, or held by one.
    #[tokio::test]
    async fn on_link_leases_are_not_zeroed() -> Result<()> {
        let dora = Dora::new().await?;
        dora.reserve(&OTHER_DUID, "2001:db8:1::100", Some("2001:db8:100::/64"));
        dora.lease(&DUID, 1, "2001:db8:1::100").await?;
        dora.lease(&DUID, 1, "2001:db8:1::101").await?;
        dora.lease(&DUID, 1, "2001:db8:1::999").await?;
        dora.lease(&DUID, 1, "2001:db8:100::/64").await?;
        dora.lease(&DUID, 1, "2001:db8:100:1:8000::/65").await?;
        dora.lease(&OTHER_DUID, 1, "fd00:1::100").await?;
        dora.lease(&OTHER_DUID, 1, "fd00:100::/64").await?;
        for (addr, why) in [
            ("2001:db8:1::100", "reserved for another client"),
            ("2001:db8:1::101", "excluded"),
            ("2001:db8:1::999", "outside the pools"),
            ("fd00:1::100", "held by another client"),
        ] {
            let ia = [na(1, &[addr])];
            let renew = dora.direct(T::Renew, &ia).await?;
            assert_eq!(renew, "NA1 0/0 NoBinding, dns 2001:db8:1::53", "{why}");
            assert_eq!(dora.direct(T::Rebind, &ia).await?, "none", "{why}");
            assert_eq!(dora.stored(addr).await?.unwrap().1, 100, "{why}");
        }
        for (prefix, why) in [
            ("2001:db8:100::/64", "reserved for another client"),
            ("2001:db8:100:1:8000::/65", "not of the delegated length"),
            ("fd00:100::/64", "held by another client"),
        ] {
            let ia = [pd(1, &[prefix])];
            let renew = dora.direct(T::Renew, &ia).await?;
            assert_eq!(renew, "PD1 0/0 NoBinding, dns 2001:db8:1::53", "{why}");
            assert_eq!(dora.direct(T::Rebind, &ia).await?, "none", "{why}");
            assert_eq!(dora.stored(prefix).await?.unwrap().1, 100, "{why}");
        }
        Ok(())
    }

    /// T1 and T2 are the same in all IAs of a message, and those of the lease with
    /// the shortest preferred lifetime (RFC 8415 §18.3.2, §18.3.4, §18.3.5).
    #[tokio::test]
    async fn t1_t2_equal_across_ias() -> Result<()> {
        let dora = Dora::new().await?;
        let dns = "dns 2001:db8:1::53";
        // the third address is one of the second network, and there is no fifth
        let ias = [
            na(1, &[]),
            na(2, &[]),
            na(3, &[]),
            na(4, &[]),
            na(5, &[]),
            pd(1, &[]),
        ];
        for msg_type in [T::Solicit, T::Request] {
            assert_eq!(
                dora.direct(msg_type, &ias).await?,
                format!(
                    "NA1 250/400 2001:db8:1::100=2000/3000, \
                     NA2 250/400 2001:db8:1::102=2000/3000, \
                     NA3 250/400 fd00:1::100=4000/7000, \
                     NA4 250/400 fd00:1::101=4000/7000, \
                     NA5 250/400 NoAddrsAvail, \
                     PD1 250/400 2001:db8:100::/64=500/900, {dns}"
                )
            );
        }
        // also in those with only a status code or zero lifetimes
        let ias = [
            na(3, &["fd00:1::100"]),
            na(6, &["2001:db8:99::1"]),
            na(7, &["2001:db8:1::100"]),
            pd(1, &["2001:db8:100::/64"]),
        ];
        let leases = "NA3 250/400 fd00:1::100=4000/7000, NA6 250/400 2001:db8:99::1=0/0";
        let prefix = "PD1 250/400 2001:db8:100::/64=500/900";
        assert_eq!(
            dora.direct(T::Renew, &ias).await?,
            format!("{leases}, NA7 250/400 NoBinding, {prefix}, dns fd00:1::53")
        );
        assert_eq!(
            dora.direct(T::Rebind, &ias).await?,
            format!("{leases}, {prefix}, dns fd00:1::53")
        );
        Ok(())
    }

    /// Every network of the link counts, with its own lifetimes and options.
    #[tokio::test]
    async fn every_network_of_the_link_is_used() -> Result<()> {
        type Ia = fn(u32, &[&str]) -> DhcpOption;
        for (name, ia, a, b, c) in [
            (
                "NA1",
                na as Ia,
                "2001:db8:1::102",
                "fd00:1::101",
                "2001:db8:3::100",
            ),
            (
                "PD1",
                pd as Ia,
                "2001:db8:100:1::/64",
                "fd00:100:0:1::/64",
                "2001:db8:300::/64",
            ),
        ] {
            let dora = Dora::new().await?;
            let id = Some(binding_id(&DUID, 1));
            // a lease in the second network is kept and extended
            dora.lease(&DUID, 1, b).await?;
            let expected = format!("{name} 2000/3200 {b}=4000/7000, dns fd00:1::53");
            for msg_type in [T::Solicit, T::Request, T::Renew, T::Rebind] {
                let got = dora.direct(msg_type, &[ia(1, &[b])]).await?;
                assert_eq!(got, expected, "{msg_type:?}");
            }
            assert_eq!(dora.stored(b).await?, Some((id.clone(), 7000)));
            // Also behind a relay agent on that link. If it names another network,
            // the lease is off-link, as the interface has no address in either.
            let off_link = format!("{name} 0/0 {b}=0/0, dns 2001:db8:1::53");
            for (link, expected) in [
                ("fd00:1::1", &expected),
                ("::", &expected),
                ("2001:db8:1::1", &off_link),
            ] {
                let ias = [ia(1, &[b])];
                let got = dora.handle(&DUID, T::Renew, Via::Relay(link), &ias);
                assert_eq!(&summary(got.await?), expected, "{link}");
            }
            // released, it is free for others
            let released = "Success, dns 2001:db8:1::53";
            assert_eq!(dora.direct(T::Release, &[ia(1, &[b])]).await?, released);
            dora.lease(&DUID, 1, a).await?;
            assert_eq!(dora.direct(T::Release, &[ia(1, &[a])]).await?, released);
            // but another client can't release it
            dora.lease(&OTHER_DUID, 1, c).await?;
            assert_eq!(
                dora.direct(T::Release, &[ia(1, &[c])]).await?,
                format!("{name} 0/0 NoBinding, {released}")
            );
            assert_eq!(dora.stored(c).await?.unwrap().1, 100);
        }
        Ok(())
    }

    /// A reservation counts in whichever network of the link it is, and keeps the
    /// address from other clients there.
    #[tokio::test]
    async fn reservation_in_the_second_network() -> Result<()> {
        let dora = Dora::new().await?;
        dora.reserve(&DUID, "fd00:1::100", Some("fd00:100::/64"));
        let ias = [na(1, &[]), pd(1, &[])];
        assert_eq!(
            dora.direct(T::Request, &ias).await?,
            "NA1 2000/3200 fd00:1::100=4000/7000, \
             PD1 2000/3200 fd00:100::/64=4000/7000, dns fd00:1::53"
        );
        // the others get what is left, without the excluded and reserved ones
        let ias: Vec<_> = (1..=4).flat_map(|i| [na(i, &[]), pd(i, &[])]).collect();
        dora.direct(
            T::Release,
            &[na(1, &["fd00:1::100"]), pd(1, &["fd00:100::/64"])],
        )
        .await?;
        let got = dora.handle(&OTHER_DUID, T::Request, Via::Direct, &ias);
        assert_eq!(
            summary(got.await?),
            "NA1 250/400 2001:db8:1::100=2000/3000, \
             NA2 250/400 2001:db8:1::102=2000/3000, \
             NA3 250/400 fd00:1::101=4000/7000, \
             NA4 250/400 NoAddrsAvail, \
             PD1 250/400 2001:db8:100::/64=500/900, \
             PD2 250/400 2001:db8:100:1::/64=500/900, \
             PD3 250/400 fd00:100:0:1::/64=4000/7000, \
             PD4 250/400 NoPrefixAvail, dns 2001:db8:1::53"
        );
        Ok(())
    }

    /// An Advertise commits nothing (RFC 8415 §18.3.9): the leases a client has when
    /// it sends a Solicit stay as they are, also if something is reserved for it.
    #[tokio::test]
    async fn solicit_leaves_the_leases_alone() -> Result<()> {
        let (addr, prefix) = ("fd00:1::100", "fd00:100::/64");
        let ias = [na(1, &[]), pd(1, &[])];
        let answer = "NA1 2000/3200 fd00:1::100=4000/7000, \
                      PD1 2000/3200 fd00:100::/64=4000/7000, dns fd00:1::53";
        let id = Some(binding_id(&DUID, 1));

        // it has what is reserved
        let dora = Dora::new().await?;
        dora.reserve(&DUID, addr, Some(prefix));
        for lease in [addr, prefix] {
            dora.lease(&DUID, 1, lease).await?;
        }
        assert_eq!(dora.direct(T::Solicit, &ias).await?, answer);
        for lease in [addr, prefix] {
            assert!(dora.leased(lease).await?, "{lease}");
            assert_eq!(dora.stored(lease).await?, Some((id.clone(), 100)));
        }

        // it has others: they are replaced when it requests what it was offered
        let dora = Dora::new().await?;
        dora.reserve(&DUID, addr, Some(prefix));
        let old = ["2001:db8:1::100", "2001:db8:100::/64"];
        for lease in old {
            dora.lease(&DUID, 1, lease).await?;
        }
        for _ in 0..2 {
            assert_eq!(dora.direct(T::Solicit, &ias).await?, answer);
            for lease in old {
                assert!(dora.leased(lease).await?, "{lease}");
                assert_eq!(dora.stored(lease).await?, Some((id.clone(), 100)));
            }
            assert!(!dora.leased(addr).await? && !dora.leased(prefix).await?);
        }
        assert_eq!(dora.direct(T::Request, &ias).await?, answer);
        assert!(dora.leased(addr).await? && dora.leased(prefix).await?);
        assert_eq!(dora.stored(old[0]).await?, Some((None, 0)));
        Ok(())
    }

    /// The search for a free address can come upon a lease the client was given since
    /// its leases were looked up: that is what it is offered then.
    #[tokio::test]
    async fn offer_from_the_ranges_keeps_the_lease() -> Result<()> {
        let dora = Dora::new().await?;
        let plugin = LeasesV6::new(Arc::clone(&dora.cfg), Arc::clone(&dora.ip_mgr));
        let (addr, id) = ("2001:db8:1::100", binding_id(&DUID, 1));
        let network = dora.cfg.v6().get_network_by_addr(addr.parse()?);
        let network = network.context("network")?;
        let expires_at = SystemTime::now() + Duration::from_secs(3000);
        let ip: IpAddr = addr.parse()?;
        dora.ip_mgr
            .try_ip(ip, ip, &id, expires_at, network, Some(IpState::Lease))
            .await?;
        let got = plugin
            .allocate_from_ranges(&[network], &id, IpState::Reserve)
            .await?;
        assert_eq!(got.map(|(ip, ..)| IpAddr::V6(ip)), Some(ip));
        assert!(dora.leased(addr).await?);
        assert_eq!(dora.stored(addr).await?, Some((Some(id), 3000)));
        Ok(())
    }

    /// A client that comes back after its lease expired gets its address again, not
    /// one that expired before it.
    #[tokio::test]
    async fn expired_address_goes_back_to_its_client() -> Result<()> {
        let dora = Dora::new().await?;
        for (duid, addr, ago) in [
            (OTHER_DUID, "2001:db8:3::100", 200),
            (DUID, "2001:db8:3::101", 10),
        ] {
            let (ip, expired) = (addr.parse()?, SystemTime::now() - Duration::from_secs(ago));
            let id = binding_id(&duid, 1);
            dora.store
                .insert(ip, ip, &id, expired, Some(IpState::Lease))
                .await?;
        }
        let via = Via::Relay("2001:db8:3::1");
        let new_client = [0, 2, 0xee, 0xff];
        for (duid, expected) in [(DUID, "2001:db8:3::101="), (new_client, "2001:db8:3::100=")] {
            for msg_type in [T::Solicit, T::Request] {
                let resp = dora.handle(&duid, msg_type, via, &[na(1, &[])]).await?;
                let answer = summary(resp);
                assert!(answer.contains(expected), "{msg_type:?}: {answer}");
            }
        }
        Ok(())
    }

    /// A client's Solicit that is handled at the same time as its Request doesn't
    /// change the leases it gets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn solicit_and_request_at_once() -> Result<()> {
        for reserved in [false, true] {
            let dora = Arc::new(Dora::new().await?);
            if reserved {
                dora.reserve(&DUID, "fd00:1::100", Some("fd00:100::/64"));
            }
            for round in 0..20 {
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let send = |msg_type| {
                    let (dora, barrier) = (Arc::clone(&dora), Arc::clone(&barrier));
                    tokio::spawn(async move {
                        barrier.wait().await;
                        let ias = [na(1, &[]), pd(1, &[])];
                        dora.handle(&DUID, msg_type, Via::Direct, &ias).await
                    })
                };
                let (solicit, request) = (send(T::Solicit), send(T::Request));
                // one that isn't answered, because both added the same entry, is
                // sent again
                let _ = solicit.await?;
                let reply = match request.await? {
                    Ok(reply) => reply,
                    Err(_) => {
                        let ias = [na(1, &[]), pd(1, &[])];
                        dora.handle(&DUID, T::Request, Via::Direct, &ias).await?
                    }
                };
                let what = format!("reserved: {reserved}, round {round}");
                let leases = leases(&reply.context("no reply")?);
                assert_eq!(leases.len(), 2, "{what}");
                let id = binding_id(&DUID, 1);
                for (lease, valid) in &leases {
                    assert!(dora.leased(lease).await?, "{what}: {lease}");
                    let stored = dora.stored(lease).await?;
                    assert_eq!(stored, Some((Some(id.clone()), *valid)), "{what}: {lease}");
                }
                let renew = [na(1, &[&leases[0].0]), pd(1, &[&leases[1].0])];
                let renewed = dora.handle(&DUID, T::Renew, Via::Direct, &renew).await?;
                assert_eq!(
                    self::leases(&renewed.context("no reply")?),
                    leases,
                    "{what}"
                );

                // the next round starts without any
                for held in dora.ip_mgr.held_v6(&id).await? {
                    dora.ip_mgr.release_ip(held.as_ref().ip(), &id).await?;
                }
                for held in dora.ip_mgr.held_pd(&id).await? {
                    let info = held.as_ref();
                    let len = info.delegated_len().context("a prefix")?;
                    dora.ip_mgr.release_pd(info.ip(), len, &id).await?;
                }
            }
        }
        Ok(())
    }

    /// The address and then the prefix in a message, with their valid lifetimes.
    fn leases(msg: &v6::Message) -> Vec<(String, u64)> {
        let ias = [OptionCode::IANA, OptionCode::IAPD];
        ias.into_iter()
            .filter_map(|code| msg.opts().get(code))
            .flat_map(|ia| match ia {
                DhcpOption::IANA(ia) => ia.opts.iter(),
                DhcpOption::IAPD(ia) => ia.opts.iter(),
                opt => panic!("unexpected {opt:?}"),
            })
            .filter_map(|opt| match opt {
                DhcpOption::IAAddr(a) => Some((a.addr.to_string(), a.valid_life.into())),
                DhcpOption::IAPrefix(p) => Some((
                    format!("{}/{}", p.prefix_ip, p.prefix_len),
                    p.valid_lifetime.into(),
                )),
                _ => None,
            })
            .collect()
    }

    /// A Solicit with Rapid Commit is a commit (RFC 8415 §18.3.1): the client gets the
    /// address reserved for it, and the older one on this link is released.
    #[tokio::test]
    async fn rapid_commit_replaces_the_older_lease() -> Result<()> {
        let config = CONFIG.replacen("v6:\n", "v6:\n    rapid_commit: true\n", 1);
        let dora = Dora::with_config(&config).await?;
        let (old, reserved) = ("2001:db8:1::100", "fd00:1::100");
        dora.lease(&DUID, 1, old).await?;
        dora.reserve(&DUID, reserved, None);
        let opts = [na(1, &[]), DhcpOption::RapidCommit];
        let reply = dora.handle(&DUID, T::Solicit, Via::Direct, &opts).await?;
        assert_eq!(reply.as_ref().map(v6::Message::msg_type), Some(T::Reply));
        assert_eq!(
            summary(reply),
            "NA1 2000/3200 fd00:1::100=4000/7000, dns fd00:1::53"
        );
        assert!(dora.leased(reserved).await?);
        assert_eq!(dora.stored(old).await?, Some((None, 0)));
        Ok(())
    }

    /// A client that is given shorter lifetimes is told so. In storage its leases keep
    /// their end, since the client may still rely on it (RFC 8415 §18.2.5).
    #[tokio::test]
    async fn shorter_lifetimes_keep_the_stored_end() -> Result<()> {
        let config = CONFIG.replacen("v6:\n", "v6:\n    rapid_commit: true\n", 1);
        for reserved in [false, true] {
            let long = Dora::with_config(&config).await?;
            // all lifetimes are a tenth
            let short = Dora {
                store: long.store.clone(),
                ip_mgr: Arc::clone(&long.ip_mgr),
                reservations: long.reservations.clone(),
                ..Dora::with_config(&config.replace("0 }", " }")).await?
            };
            if reserved {
                long.reserve(&DUID, "fd00:1::100", Some("fd00:100::/64"));
            }
            for msg_type in [T::Request, T::Solicit, T::Renew, T::Rebind] {
                let what = format!("{msg_type:?} {reserved}");
                let ias = [na(1, &[]), pd(1, &[])];
                let reply = long.handle(&DUID, T::Request, Via::Direct, &ias).await?;
                let told = leases(&reply.context("no reply")?);
                let [(addr, valid), (prefix, pd_valid)] = &told[..] else {
                    panic!("{what}: {told:?}");
                };

                let mut opts = vec![na(1, &[addr]), pd(1, &[prefix])];
                if msg_type == T::Solicit {
                    opts.push(DhcpOption::RapidCommit);
                }
                let reply = short.handle(&DUID, msg_type, Via::Direct, &opts).await?;
                let shorter = [(addr.clone(), valid / 10), (prefix.clone(), pd_valid / 10)];
                assert_eq!(leases(&reply.context("no reply")?), shorter, "{what}");
                let id = binding_id(&DUID, 1);
                for (lease, valid) in &told {
                    assert!(short.leased(lease).await?, "{what}: {lease}");
                    let stored = short.stored(lease).await?;
                    assert_eq!(stored, Some((Some(id.clone()), *valid)), "{what}: {lease}");
                }

                let ias = [na(1, &[addr]), pd(1, &[prefix])];
                short.handle(&DUID, T::Release, Via::Direct, &ias).await?;
                assert_eq!(short.stored(addr).await?, Some((None, 0)), "{what}");
                assert_eq!(short.stored(prefix).await?, None, "{what}");
            }
        }
        Ok(())
    }

    /// A Solicit leaves leases alone also if they have been reserved for another
    /// client since.
    #[tokio::test]
    async fn solicit_does_not_give_up_leases() -> Result<()> {
        let dora = Dora::new().await?;
        let old = ["2001:db8:1::100", "2001:db8:100::/64"];
        for lease in old {
            dora.lease(&DUID, 1, lease).await?;
        }
        dora.reserve(&OTHER_DUID, old[0], Some(old[1]));
        let ias = [na(1, &[]), pd(1, &[])];
        let answer = "NA1 250/400 2001:db8:1::102=2000/3000, \
                      PD1 250/400 2001:db8:100:1::/64=500/900, dns 2001:db8:1::53";
        assert_eq!(dora.direct(T::Solicit, &ias).await?, answer);
        for lease in old {
            assert!(dora.leased(lease).await?, "{lease}");
        }
        assert_eq!(dora.direct(T::Request, &ias).await?, answer);
        assert_eq!(dora.stored(old[0]).await?, Some((None, 0)));
        assert_eq!(dora.stored(old[1]).await?, None);
        Ok(())
    }

    /// Of several leases a client has, the one on its link counts (RFC 8415
    /// §18.3.2), and a lease before an offer.
    #[tokio::test]
    async fn lease_on_the_current_link_is_used() -> Result<()> {
        for (ia, other_link, offered, current) in [
            (
                na(1, &[]),
                "2001:db8:3::100",
                "2001:db8:1::102",
                "NA1 2000/3200 fd00:1::101=4000/7000, dns fd00:1::53",
            ),
            (
                pd(1, &[]),
                "2001:db8:300::/64",
                "2001:db8:100:1::/64",
                "PD1 2000/3200 fd00:100:0:1::/64=4000/7000, dns fd00:1::53",
            ),
        ] {
            let dora = Dora::new().await?;
            dora.lease(&DUID, 1, other_link).await?;
            let id = binding_id(&DUID, 1);
            let soon = SystemTime::now() + Duration::from_secs(50);
            let (ip, len) = parse_lease(offered);
            let ip = IpAddr::V6(ip);
            if len == 128 {
                dora.lease(&DUID, 1, "fd00:1::101").await?;
                dora.store.insert(ip, ip, &id, soon, None).await?;
            } else {
                dora.lease(&DUID, 1, "fd00:100:0:1::/64").await?;
                dora.store.upsert_pd(ip, len, ip, &id, soon, None).await?;
            }
            for msg_type in [T::Solicit, T::Request] {
                let got = dora.direct(msg_type, std::slice::from_ref(&ia)).await?;
                assert_eq!(got, current, "{msg_type:?}");
            }
            // on the other link it still has the other one
            assert_eq!(dora.stored(other_link).await?, Some((Some(id), 100)));
            let via = Via::Relay("2001:db8:3::1");
            let got = summary(dora.handle(&DUID, T::Solicit, via, &[ia]).await?);
            let other_link = other_link.trim_end_matches("/64");
            assert!(got.contains(other_link), "{got}");
        }
        Ok(())
    }

    /// A Rebind withdraws every prefix we delegated to the client on another link,
    /// not only the first.
    #[tokio::test]
    async fn rebind_of_several_off_link_prefixes() -> Result<()> {
        let dora = Dora::new().await?;
        for prefix in ["2001:db8:300::/64", "2001:db8:300:1::/64"] {
            dora.lease(&DUID, 1, prefix).await?;
            let ia = [pd(1, &[prefix])];
            assert_eq!(
                dora.direct(T::Rebind, &ia).await?,
                format!("PD1 0/0 {prefix}=0/0, dns 2001:db8:1::53")
            );
        }
        Ok(())
    }

    /// A prefix is not extended or offered again once a part of it is excluded, like
    /// an excluded address, unless it is reserved for the client.
    #[tokio::test]
    async fn excluded_prefix_is_not_extended() -> Result<()> {
        let config = CONFIG.replace(
            "prefix: 2001:db8:100::/63\n",
            "prefix: 2001:db8:100::/63\n                  except: [ '2001:db8:100:0:5::/80' ]\n",
        );
        assert_ne!(config, CONFIG);
        let dora = Dora::with_config(&config).await?;
        let (excluded, dns) = ("2001:db8:100::/64", "dns 2001:db8:1::53");
        dora.lease(&DUID, 1, excluded).await?;
        let ia = [pd(1, &[excluded])];
        let next = format!("PD1 250/400 2001:db8:100:1::/64=500/900, {dns}");
        for (msg_type, expected) in [
            (T::Renew, &format!("PD1 0/0 NoBinding, {dns}")),
            (T::Rebind, &"none".to_owned()),
            (T::Solicit, &next),
            (T::Request, &next),
        ] {
            assert_eq!(&dora.direct(msg_type, &ia).await?, expected, "{msg_type:?}");
        }
        let id = Some(binding_id(&DUID, 1));
        assert_eq!(dora.stored(excluded).await?, Some((id, 100)));

        let dora = Dora::with_config(&config).await?;
        dora.reserve(&DUID, "2001:db8:1::100", Some(excluded));
        let kept = format!("PD1 250/400 {excluded}=500/900, {dns}");
        for msg_type in [T::Solicit, T::Request, T::Renew, T::Rebind] {
            assert_eq!(dora.direct(msg_type, &ia).await?, kept, "{msg_type:?}");
        }
        Ok(())
    }

    /// Addresses of all networks of the link are on-link (RFC 8415 §18.3.3).
    #[tokio::test]
    async fn confirm_with_two_prefixes() -> Result<()> {
        let dora = Dora::new().await?;
        let (ab, c) = (Via::Direct, Via::Relay("2001:db8:3::1"));
        for (via, addrs, expected) in [
            (ab, &["2001:db8:1::9"][..], "Success, dns 2001:db8:1::53"),
            (ab, &["fd00:1::9"], "Success, dns fd00:1::53"),
            (ab, &["2001:db8:1::9", "fd00:1::9"], "Success"),
            (ab, &["2001:db8:1::9", "2001:db8:3::9"], "NotOnLink"),
            (ab, &[], "none"),
            (Via::Relay("fd00:1::1"), &["fd00:1::9"], "Success"),
            (Via::Relay("fd00:1::1"), &["2001:db8:1::9"], "NotOnLink"),
            (c, &["2001:db8:3::9"], "Success, dns 2001:db8:3::53"),
            (c, &["2001:db8:1::9"], "NotOnLink, dns 2001:db8:3::53"),
        ] {
            let got = dora.handle(&DUID, T::Confirm, via, &[na(1, addrs)]).await?;
            let got = summary(got);
            assert!(got.starts_with(expected), "{via:?} {addrs:?} {got}");
        }
        Ok(())
    }

    /// Of two nested networks, a client on the interface's link is on the inner one
    /// if the interface's address is in both, with a relay agent and without. The
    /// link-local address is the only one that is sure to be there.
    #[tokio::test]
    async fn nested_networks() -> Result<()> {
        let network = |subnet: &str, start: &str| {
            format!(
                "
        '{subnet}':
            config: {{ lease_time: {{ default: 3000 }}, preferred_time: {{ default: 2000 }} }}
            options: {{ values: {{}} }}
            ranges:
                - {{ start: '{start}', end: '{start}', options: {{ values: {{}} }} }}
"
            )
        };
        let (outer, inner) = ("fe80:0:0:5::100", "fe80::100");
        let config = format!(
            "
v6:
    server_id: {{ type: LL, identifier: 'fe80::1', persist: false }}
    networks:{}{}",
            network("fe80::/10", outer),
            network("fe80::/64", inner)
        );
        for via in [Via::Direct, Via::Relay("::"), Via::Relay("fe80::9")] {
            let dora = Dora::with_config(&config).await?;
            for (msg_type, ia, expected) in [
                (T::Confirm, na(1, &[inner]), "Success"),
                (T::Confirm, na(1, &[outer]), "NotOnLink"),
                (T::Solicit, na(1, &[]), "NA1 1000/1600 fe80::100=2000/3000"),
            ] {
                let got = summary(dora.handle(&DUID, msg_type, via, &[ia]).await?);
                assert_eq!(got, expected, "{msg_type:?} {via:?}");
            }
        }
        Ok(())
    }

    /// Two links behind relay agents stay two links if the messages from both
    /// arrive on the same interface and the networks say so with `interfaces`
    /// (RFC 8415 §13.1): an address of the one is off-link on the other.
    #[tokio::test]
    async fn relayed_links_on_one_interface() -> Result<()> {
        let network = |id: u8, interfaces: &str| {
            format!(
                "
        2001:db8:{id}::/64:
            {interfaces}
            config: {{ lease_time: {{ default: 3000 }}, preferred_time: {{ default: 2000 }} }}
            options: {{ values: {{}} }}
            ranges:
                - {{ start: '2001:db8:{id}::100', end: '2001:db8:{id}::101', options: {{ values: {{}} }} }}
"
            )
        };
        for interfaces in ["", "interfaces: [ IFACE ]"] {
            let dora = Dora::with_config(&format!(
                "
v6:
    server_id: {{ type: LL, identifier: 'fe80::1', persist: false }}
    networks:{}{}",
                network(2, interfaces),
                network(3, interfaces)
            ))
            .await?;
            let ours = "2001:db8:2::100";
            dora.lease(&DUID, 1, ours).await?;
            dora.lease(&OTHER_DUID, 1, "2001:db8:3::100").await?;
            dora.lease(&OTHER_DUID, 2, "2001:db8:3::101").await?;
            // the client has moved from the first link to the second
            let zero = format!("NA1 0/0 {ours}=0/0");
            for (msg_type, ia, expected) in [
                (T::Confirm, na(1, &[ours]), "NotOnLink"),
                (T::Renew, na(1, &[ours]), &zero),
                (T::Rebind, na(1, &[ours]), &zero),
                (T::Solicit, na(9, &[]), "NA9 0/0 NoAddrsAvail"),
            ] {
                let via = Via::Relay("2001:db8:3::1");
                let got = summary(dora.handle(&DUID, msg_type, via, &[ia]).await?);
                assert_eq!(got, expected, "{msg_type:?} {interfaces}");
            }
        }
        Ok(())
    }

    /// A declined address is out of use for the time its own network says.
    #[tokio::test]
    async fn decline_in_the_second_network() -> Result<()> {
        let dora = Dora::new().await?;
        dora.lease(&DUID, 1, "2001:db8:1::100").await?;
        dora.lease(&DUID, 2, "fd00:1::100").await?;
        dora.lease(&OTHER_DUID, 3, "fd00:1::101").await?;
        let ias = [
            na(1, &["2001:db8:1::100"]),
            na(2, &["fd00:1::100"]),
            na(3, &["fd00:1::101"]),
        ];
        assert_eq!(
            dora.direct(T::Decline, &ias).await?,
            "NA3 0/0 NoBinding, Success, dns 2001:db8:1::53"
        );
        assert_eq!(dora.stored("2001:db8:1::100").await?, Some((None, 500)));
        assert_eq!(dora.stored("fd00:1::100").await?, Some((None, 5000)));
        let other = Some(binding_id(&OTHER_DUID, 3));
        assert_eq!(dora.stored("fd00:1::101").await?, Some((other, 100)));
        Ok(())
    }

    /// The link is that of the relay agent, not of the interface, and if we don't
    /// serve it there is nothing to say (RFC 8415 §13.1, §18.3.3).
    #[tokio::test]
    async fn unknown_relay_link_is_not_answered() -> Result<()> {
        let dora = Dora::new().await?;
        dora.lease(&DUID, 1, "2001:db8:1::100").await?;
        let ias = [na(1, &["2001:db8:1::100"])];
        for msg_type in [
            T::Solicit,
            T::Request,
            T::Confirm,
            T::Renew,
            T::Rebind,
            T::Release,
            T::Decline,
        ] {
            let unknown = Via::Relay("2001:db8:99::1");
            let got = dora.handle(&DUID, msg_type, unknown, &ias).await?;
            assert_eq!(summary(got), "none", "{msg_type:?}");
        }
        let id = Some(binding_id(&DUID, 1));
        assert_eq!(dora.stored("2001:db8:1::100").await?, Some((id, 100)));

        let ia = [na(2, &[])];
        for (link, expected) in [
            (
                "2001:db8:3::1",
                "NA2 3000/4800 2001:db8:3::100=6000/6000, dns 2001:db8:3::53",
            ),
            // it doesn't say (RFC 6221)
            (
                "::",
                "NA2 1000/1600 2001:db8:1::102=2000/3000, dns 2001:db8:1::53",
            ),
        ] {
            let got = dora.handle(&OTHER_DUID, T::Solicit, Via::Relay(link), &ia);
            assert_eq!(summary(got.await?), expected, "{link}");
        }
        Ok(())
    }

    /// A client that may use unicast is on the link of its source address, so its
    /// leases there are not off-link (RFC 8415 §13.1).
    #[tokio::test]
    async fn unicast_client_is_on_the_link_of_its_address() -> Result<()> {
        let dora = Dora::new().await?;
        dora.lease(&DUID, 1, "2001:db8:3::100").await?;
        for (src, expected) in [
            (
                "2001:db8:3::100",
                "NA1 3000/4800 2001:db8:3::100=6000/6000, dns 2001:db8:3::53",
            ),
            ("2001:db8:99::1", "none"),
            ("fe80::5", "NA1 0/0 2001:db8:3::100=0/0, dns 2001:db8:1::53"),
        ] {
            let ias = [na(1, &["2001:db8:3::100"])];
            let got = dora.handle(&DUID, T::Renew, Via::Unicast(src), &ias);
            assert_eq!(summary(got.await?), expected, "{src}");
        }
        Ok(())
    }

    /// The order of the networks is fixed, so all servers offer the same.
    #[tokio::test]
    async fn selection_is_deterministic() -> Result<()> {
        for _ in 0..5 {
            let dora = Dora::new().await?;
            assert_eq!(
                dora.direct(T::Solicit, &[na(1, &[]), pd(1, &[])]).await?,
                "NA1 250/400 2001:db8:1::100=2000/3000, \
                 PD1 250/400 2001:db8:100::/64=500/900, dns 2001:db8:1::53"
            );
        }
        Ok(())
    }

    /// Without storage we know nothing about bindings, so there is no response
    /// with a status code, which would make the client give them up.
    #[tokio::test]
    async fn storage_error_is_not_answered() -> Result<()> {
        let dora = Dora::new().await?;
        dora.reserve(&OTHER_DUID, "2001:db8:1::102", Some("2001:db8:100:1::/64"));
        dora.store.fail_for_test().await;
        for duid in [DUID, OTHER_DUID] {
            for ia in [na(1, &["2001:db8:1::100"]), pd(1, &["2001:db8:100::/64"])] {
                for msg_type in [
                    T::Solicit,
                    T::Request,
                    T::Renew,
                    T::Rebind,
                    T::Release,
                    T::Decline,
                ] {
                    if msg_type == T::Decline && matches!(ia, DhcpOption::IAPD(_)) {
                        continue;
                    }
                    let off_link = na(2, &["2001:db8:99::1"]);
                    let ias = [off_link, ia.clone()];
                    let got = dora.handle(&duid, msg_type, Via::Direct, &ias).await;
                    assert!(got.is_err(), "{msg_type:?} {ia:?} {got:?}");
                }
            }
        }
        // a Confirm needs no storage
        let got = dora
            .direct(T::Confirm, &[na(1, &["2001:db8:1::9"])])
            .await?;
        assert_eq!(got, "Success, dns 2001:db8:1::53");
        Ok(())
    }

    fn config_without_server_id() -> Result<Arc<DhcpConfig>> {
        let cfg = DhcpConfig::parse_str("v6: { networks: {} }")?;
        cfg.v6()
            .generated_server_id()
            .context("this test needs a host without a server identifier file")?;
        Ok(Arc::new(cfg))
    }

    /// A generated server identifier is kept in storage: servers that start at the
    /// same time agree on one, and it survives a restart (RFC 8415 §11).
    #[tokio::test]
    async fn generated_server_id_is_shared_and_stable() -> Result<()> {
        let ip_mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        // it contains the time in seconds
        let mut first = config_without_server_id()?;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut second = config_without_server_id()?;
        assert_ne!(first.v6().server_id(), second.v6().server_id());

        let candidates = [&first, &second].map(|cfg| cfg.v6().server_id().to_vec());
        let shared = Arc::clone(&second);
        let (a, b) = tokio::join!(
            init_server_id(&mut first, &ip_mgr),
            init_server_id(&mut second, &ip_mgr)
        );
        a.and(b)?;
        assert_eq!(first.v6().server_id(), second.v6().server_id());
        assert!(candidates.iter().any(|id| id == first.v6().server_id()));
        // a config that was already shared is not changed
        assert_eq!(shared.v6().server_id(), candidates[1]);

        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut restarted = config_without_server_id()?;
        init_server_id(&mut restarted, &ip_mgr).await?;
        assert_eq!(restarted.v6().server_id(), first.v6().server_id());
        Ok(())
    }

    /// Without storage a server must not start with an identifier of its own, but
    /// a configured one doesn't need it.
    #[tokio::test]
    async fn server_id_without_storage() -> Result<()> {
        let store = new_test_store().await?;
        let ip_mgr = IpManager::new(store.clone())?;
        store.fail_for_test().await;
        let mut generated = config_without_server_id()?;
        assert!(init_server_id(&mut generated, &ip_mgr).await.is_err());

        let mut configured = Arc::new(DhcpConfig::parse_str(include_str!(
            "../../../libs/config/sample/config_v6_pools.yaml"
        ))?);
        let id = configured.v6().server_id().to_vec();
        init_server_id(&mut configured, &ip_mgr).await?;
        assert_eq!(configured.v6().server_id(), id);
        Ok(())
    }
}
