#![warn(
    missing_debug_implementations,
    // missing_docs, // we shall remove thee, someday!
    rust_2018_idioms,
    unreachable_pub,
    non_snake_case,
    non_upper_case_globals
)]
#![deny(rustdoc::broken_intra_doc_links)]
#![allow(clippy::cognitive_complexity, clippy::too_many_arguments)]

/// How long an offered address is held for the client's REQUEST.
// TODO: configurable?
const OFFER_TIME: Duration = Duration::from_secs(60);
/// BOOTP addresses are forever.
// TODO: we should probably set the expiry time to NULL but for now, 3360 days (about 9
// years) in the future
const BOOTP_TIME: Duration = Duration::from_secs(60 * 60 * 24 * 7 * 12 * 40);
/// How often DNS records of expired leases are looked for, and how many are
/// removed at a time.
const DNS_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const DNS_SWEEP_LIMIT: usize = 32;

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr},
    ops::RangeInclusive,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant, SystemTime},
};

use client_protection::RenewThreshold;
use ddns::{Cleanup, DdnsUpdate, Update, dhcid::DhcId};
use dora_core::{
    chrono::{DateTime, SecondsFormat, Utc},
    dhcproto::v4::{DhcpOption, DhcpOptions, Message, MessageType, OptionCode},
    metrics,
    prelude::*,
    tracing::warn,
};
use message_type::MatchedClasses;
use register_derive::Register;
use static_addr::{MatchedReservation, StaticAddr};

use config::{
    DhcpConfig,
    reservations::RuntimeReservations,
    v4::{NetRange, Network},
};
use ip_manager::{DnsRecord, IpError, IpManager, IpState, State, Storage};

mod reserved;
use reserved::{ClientIds, ReservedClient, held_ids};

/// How an address is given to a client.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Grant {
    /// OFFER: held until the client requests it
    Offer,
    /// ACK: a lease at once, to a DISCOVER only with Rapid Commit (RFC 4039)
    Lease,
    /// BOOTREPLY: a lease without an end
    Bootp,
}

impl Grant {
    fn state(self) -> Option<IpState> {
        match self {
            Grant::Offer => None,
            Grant::Lease | Grant::Bootp => Some(IpState::Lease),
        }
    }

    /// The end to store for a client told `lease`. An entry that is a lease already may
    /// keep a later one (RFC 2131 §3.3).
    fn expires_at(self, lease: Duration) -> SystemTime {
        SystemTime::now()
            + match self {
                Grant::Offer => OFFER_TIME,
                Grant::Lease => lease,
                Grant::Bootp => BOOTP_TIME,
            }
    }
}

#[derive(Register)]
#[register(msg(Message))]
#[register(plugin(StaticAddr))]
pub struct Leases<S>
where
    S: Storage,
{
    cfg: Arc<DhcpConfig>,
    ddns: DdnsUpdate,
    ip_mgr: Arc<IpManager<S>>,
    renew_cache: Option<RenewThreshold<Vec<u8>>>,
    /// runtime (API-managed) reservations, whose addresses are kept out of the
    /// dynamic pool. Empty unless wired in via [`Leases::with_reservations`].
    reservations: RuntimeReservations,
    /// when DNS records of expired leases were last looked for
    dns_sweep: Mutex<Option<Instant>>,
}

impl<S> fmt::Debug for Leases<S>
where
    S: Storage,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Leases").field("cfg", &self.cfg).finish()
    }
}

impl<S> Leases<S>
where
    S: Storage,
{
    pub fn new(cfg: Arc<DhcpConfig>, ip_mgr: Arc<IpManager<S>>) -> Self {
        Self {
            renew_cache: cfg.v4().cache_threshold().map(RenewThreshold::new),
            ip_mgr,
            cfg,
            ddns: DdnsUpdate::new(),
            reservations: RuntimeReservations::new(),
            dns_sweep: Mutex::new(None),
        }
    }

    /// Attach the shared runtime-reservation store, so an address reserved
    /// through the API is not leased to another client.
    pub fn with_reservations(mut self, reservations: RuntimeReservations) -> Self {
        self.reservations = reservations;
        self
    }

    /// Whether `ip` is reserved, and so not for the pool. The client it is
    /// reserved for gets it through [`ReservedClient`].
    fn is_reserved(&self, network: &Network, ip: Ipv4Addr) -> bool {
        network.is_reserved(ip) || self.reservations.contains("v4", ip.into())
    }

    /// Remaining lease time if `id` is renewing `addr` within the threshold.
    /// Bound to `addr` so the fast path can only reuse the exact binding the
    /// client was granted, never hand out an address it doesn't hold.
    pub fn cache_threshold(&self, id: &[u8], addr: Ipv4Addr) -> Option<Duration> {
        self.renew_cache
            .as_ref()
            .and_then(|cache| cache.threshold(id, addr.into()))
    }

    /// The time left of the lease the renew cache remembers, if `id` still has
    /// it: it may have ended through another server or the management API since.
    async fn cached_lease(&self, id: &[u8], addr: Ipv4Addr) -> Result<Option<Duration>> {
        let Some(cached) = self.cache_threshold(id, addr) else {
            return Ok(None);
        };
        let stored = match self.ip_mgr.get(addr.into()).await? {
            Some(State::Leased(info)) if info.id() == Some(id) => {
                info.expires_at().duration_since(SystemTime::now()).ok()
            }
            _ => None,
        };
        if stored.is_none() {
            self.cache_remove(id);
        }
        // expiry times are stored in whole seconds, rounded down
        Ok(stored.map(|stored| cached.min(stored + Duration::from_secs(1))))
    }

    pub fn cache_remove(&self, id: &[u8]) {
        self.renew_cache
            .as_ref()
            .and_then(|cache| cache.remove(&id.to_vec()));
    }
    pub fn cache_insert(&self, id: &[u8], addr: Ipv4Addr, lease_time: Duration) {
        self.renew_cache
            .as_ref()
            // TODO: try to remove to_vec?
            .and_then(|cache| {
                let old = cache.insert(id.to_vec(), addr.into(), lease_time);
                trace!(?old, ?id, ?addr, "replacing old renewal time");
                old
            });
    }

    fn set_lease(
        &self,
        ctx: &mut MsgContext<Message>,
        (lease, t1, t2): (Duration, Duration, Duration),
        ip: Ipv4Addr,
        expires_at: SystemTime,
        classes: Option<&[String]>,
        opts: &DhcpOptions,
    ) -> Result<()> {
        ctx.resp_msg_mut()
            .context("response message must be set before leases is run")?
            .set_yiaddr(ip);
        ctx.populate_opts_lease(&self.cfg.v4().collect_opts(opts, classes), lease, t1, t2);
        ctx.set_local(ExpiresAt(expires_at));
        Ok(())
    }
}

#[async_trait]
impl<S> Plugin<Message> for Leases<S>
where
    S: Storage + Send + Sync + 'static,
{
    #[instrument(level = "debug", skip_all)]
    async fn handle(&self, ctx: &mut MsgContext<Message>) -> Result<Action> {
        let reservation = ctx.remove_local::<MatchedReservation>();
        let req = ctx.msg();

        let client_id = self.cfg.v4().client_id(req).to_vec(); // to_vec required b/c of borrowck error
        let subnet = ctx.subnet()?;
        // look up that subnet from our config
        let network = self.cfg.v4().network(subnet);
        let classes = ctx.get_local::<MatchedClasses>().map(|c| c.0.to_owned());
        let resp_has_yiaddr = matches!(ctx.resp_msg(), Some(msg) if !msg.yiaddr().is_unspecified());
        let rapid_commit =
            ctx.msg().opts().get(OptionCode::RapidCommit).is_some() && self.cfg.v4().rapid_commit();
        let bootp = self.cfg.v4().bootp_enabled();
        let ids = ClientIds {
            client_id: client_id.clone(),
            chaddr: req.chaddr().to_vec(),
        };
        let reserved = reservation
            .as_ref()
            .map(|MatchedReservation(res)| ReservedClient::new(res, &ids));

        match (req.opts().msg_type(), network) {
            // if yiaddr is set, then a previous plugin has already given the message an IP
            (Some(MessageType::Discover), _) if resp_has_yiaddr => {
                return Ok(Action::Continue);
            }
            (Some(MessageType::Discover), Some(net)) if let Some(client) = &reserved => {
                self.reserved_discover(ctx, client, net, classes, rapid_commit)
                    .await
            }
            // giaddr has matched one of our configured subnets
            (Some(MessageType::Discover), Some(net)) => {
                self.discover(ctx, &client_id, net, classes, rapid_commit)
                    .await
            }
            // a previous plugin already assigned an address; leave that ACK alone
            // rather than run it through the lease state machine.
            (Some(MessageType::Request), _) if resp_has_yiaddr => Ok(Action::Continue),
            (Some(MessageType::Request), Some(net)) => {
                self.answer_request(ctx, &ids, reserved.as_ref(), net, classes)
                    .await
            }
            (Some(MessageType::Release), _) => self.release(ctx, &ids).await,
            (Some(MessageType::Decline), Some(net)) => self.decline(ctx, &ids, net).await,
            (None, Some(net)) if bootp && bootp_is_elsewhere(req, net) => {
                debug!(ciaddr = ?req.ciaddr(), "BOOTP client has an address of another network");
                Ok(Action::NoResponse)
            }
            // if BOOTP enabled and no msg type
            (None, Some(net)) if bootp && let Some(client) = &reserved => {
                self.reserved_bootp(ctx, client, net, classes).await
            }
            (_, Some(net)) if bootp => self.bootp(ctx, &client_id, net, classes).await,
            _ => {
                debug!(?subnet, giaddr = ?req.giaddr(), "message type or subnet did not match");
                // NoResponse means no other plugin gets to try to send a message
                Ok(Action::NoResponse)
            }
        }
    }
}

impl<S> Leases<S>
where
    S: Storage,
{
    async fn bootp(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<Vec<String>>,
    ) -> Result<Action> {
        let classes = classes.as_deref();
        let ids = held_ids(ctx.msg(), client_id);
        let resp = match self.current_lease(&ids, network, classes).await {
            Some((ip, range, _, id))
                if self
                    .ip_mgr
                    .renew(ip.into(), &id, Grant::Bootp.expires_at(Duration::ZERO))
                    .await?
                    .is_some() =>
            {
                self.granted(ctx, client_id, network, classes, ip, range, Grant::Bootp)
                    .await
            }
            _ => {
                self.first_available(ctx, client_id, network, classes, Grant::Bootp)
                    .await
            }
        };
        ctx.filter_dhcp_opts();

        resp
    }

    /// uses requested ip from client, or the first available IP in the range
    async fn first_available(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<&[String]>,
        grant: Grant,
    ) -> Result<Action> {
        // requested ip included in message, try to reserve
        if let Some(ip) = ctx.requested_ip() {
            // within our range. `range` makes sure IP is not in exclude list
            if let Some(range) = network.range(ip, classes)
                && !self.is_reserved(network, ip)
            {
                let lease = range.lease().determine_lease(ctx.requested_lease_time()).0;
                let expires_at = grant.expires_at(lease);
                match self
                    .ip_mgr
                    .try_ip(
                        ip.into(),
                        network.subnet().into(),
                        client_id,
                        expires_at,
                        network,
                        grant.state(),
                    )
                    .await
                {
                    Ok(_) => {
                        debug!(
                            ?ip,
                            ?client_id,
                            expires_at = %print_time(expires_at),
                            range = ?range.addrs(),
                            subnet = ?network.subnet(),
                           "reserved IP for client-- sending offer"
                        );
                        return self
                            .granted(ctx, client_id, network, classes, ip, range, grant)
                            .await;
                    }
                    // address in use from ping or cannot reserve this ip
                    // try to assign an IP
                    Err(err) => {
                        debug!(
                            ?err,
                            "could not assign requested IP, attempting to get new one"
                        );
                    }
                }
            }
        }
        // no requested IP, so find the next available
        for range in network.ranges_with_class(classes) {
            let lease = range.lease().determine_lease(ctx.requested_lease_time()).0;
            let expires_at = grant.expires_at(lease);
            match self
                .ip_mgr
                .reserve_first_except(
                    range,
                    network,
                    client_id,
                    expires_at,
                    grant.state(),
                    self.reservations
                        .reserved_in(range.start().into()..=range.end().into()),
                )
                .await
            {
                Ok(IpAddr::V4(ip)) => {
                    debug!(
                        ?ip,
                        ?client_id,
                        expires_at = %print_time(expires_at),
                        range = ?range.addrs(),
                        subnet = ?network.subnet(),
                        "reserved IP for client-- sending offer"
                    );
                    return self
                        .granted(ctx, client_id, network, classes, ip, range, grant)
                        .await;
                }
                Err(IpError::DbError(err)) => {
                    // log database error and try next IP
                    error!(?err);
                }
                _ => {
                    // all other errors try next
                }
            }
        }
        warn!(
            "leases plugin did not assign ip, check configuration or try clearing leases table. submit bugs to: github.com/bluecatengineering/dora"
        );
        Ok(Action::NoResponse)
    }

    async fn discover(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<Vec<String>>,
        rapid_commit: bool,
    ) -> Result<Action> {
        let classes = classes.as_deref();
        // A client that has a lease is offered that address (RFC 2131 §4.3.1).
        // Its entry stays a lease: anyone can send a DISCOVER in its name, and
        // turning the lease into an offer would let it expire within a minute.
        let ids = held_ids(ctx.msg(), client_id);
        if let Some((ip, range, expires_at, id)) = self.current_lease(&ids, network, classes).await
        {
            if rapid_commit {
                if self
                    .commit_lease(ctx, client_id, network, classes, ip, range, false)
                    .await?
                {
                    return Ok(Action::Continue);
                }
            } else {
                // but it must last until the REQUEST
                let offered_until = Grant::Offer.expires_at(Duration::ZERO);
                let held = expires_at >= offered_until
                    || self.ip_mgr.hold(ip, &id, offered_until).await?.is_some();
                if held {
                    debug!(?ip, ?client_id, "client has a lease-- offering it again");
                    return self
                        .granted(ctx, client_id, network, classes, ip, range, Grant::Offer)
                        .await;
                }
            }
        }
        let grant = if rapid_commit {
            Grant::Lease
        } else {
            Grant::Offer
        };
        self.first_available(ctx, client_id, network, classes, grant)
            .await
    }

    /// The address leased to `client_id` in `network`, if the client may still
    /// have it, with its range and expiry.
    async fn current_lease<'a>(
        &self,
        ids: &[Vec<u8>],
        network: &'a Network,
        classes: Option<&[String]>,
    ) -> Option<(Ipv4Addr, &'a NetRange, SystemTime, Vec<u8>)> {
        for id in ids {
            let held = match self.ip_mgr.held_in_range(subnet_range(network), id).await {
                Ok(held) => held,
                Err(err) => {
                    error!(?err, "failed to look up the client's lease");
                    return None;
                }
            };
            let lease = held.into_iter().find_map(|state| match state {
                State::Leased(info) => match info.ip() {
                    IpAddr::V4(ip) if !self.is_reserved(network, ip) => {
                        let range = network.range(ip, classes)?;
                        Some((ip, range, info.expires_at(), id.clone()))
                    }
                    _ => None,
                },
                _ => None,
            });
            if lease.is_some() {
                return lease;
            }
        }
        None
    }

    /// `client_id` now has `ip` in storage: fill in the response, and give up
    /// whatever else it holds.
    async fn granted(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<&[String]>,
        ip: Ipv4Addr,
        range: &NetRange,
        grant: Grant,
    ) -> Result<Action> {
        let lease = range.lease().determine_lease(ctx.requested_lease_time());
        let expires_at = grant.expires_at(lease.0);
        self.set_lease(ctx, lease, ip, expires_at, classes, range.opts())?;
        self.release_others(client_id, network, ip, grant != Grant::Offer)
            .await;
        if grant == Grant::Lease {
            self.cache_insert(client_id, ip, lease.0);
            self.update_dns(ctx, range.opts(), classes, ip, lease.0)
                .await;
        }
        Ok(Action::Continue)
    }

    /// One client id gets one address per network. Otherwise a client could
    /// collect the whole pool by asking for one address after another.
    async fn release_others(&self, id: &[u8], network: &Network, keep: Ipv4Addr, leases: bool) {
        match self
            .ip_mgr
            .release_others(subnet_range(network), id, keep, leases)
            .await
        {
            Ok(released) => {
                for ip in released {
                    debug!(?ip, ?id, "released the client's previous address");
                    self.forget_dns(ip).await;
                }
            }
            // the entries expire anyway
            Err(err) => error!(?err, "failed to release the client's other addresses"),
        }
    }

    /// Register the client's name in DNS, replacing the records of the previous
    /// lease of `ip` if they were different. The domain name is the one the client is
    /// told, so `opts` and `classes` are those of [`Self::set_lease`].
    async fn update_dns(
        &self,
        ctx: &mut MsgContext<Message>,
        opts: &DhcpOptions,
        classes: Option<&[String]>,
        ip: Ipv4Addr,
        lease: Duration,
    ) {
        let cfg = self.cfg.v4().ddns();
        let dhcid = dhcid(self.cfg.v4(), ctx.msg());
        let opts = self.cfg.v4().collect_opts(opts, classes);
        let update = match self.ddns.prepare(ctx, dhcid, cfg, &opts, lease) {
            Ok(update) => update,
            // the reason for not updating has been logged already
            Err(ddns::DdnsError::NoUpdate) => None,
            Err(err) => {
                error!(?err, "error during ddns update");
                None
            }
        };
        if cfg.is_some() {
            self.replace_dns(ip, update).await;
            self.sweep_dns().await;
        }
    }

    /// The lease of `ip` has ended: remove its DNS records.
    async fn forget_dns(&self, ip: Ipv4Addr) {
        if self.cfg.v4().ddns().is_some() {
            self.replace_dns(ip, None).await;
        }
    }

    async fn replace_dns(&self, ip: Ipv4Addr, update: Option<Update>) {
        // remembered before anything is sent, so that a record that made it to
        // the DNS server is never unknown to us
        let previous = match self
            .ip_mgr
            .swap_dns_record(ip, update.as_ref().map(dns_record))
            .await
        {
            Ok(previous) => previous,
            Err(err) => {
                error!(?err, "failed to store the DNS record of a lease");
                None
            }
        };
        self.submit_dns(ip, previous.and_then(cleanup), update);
    }

    fn submit_dns(&self, ip: Ipv4Addr, cleanup: Option<Cleanup>, update: Option<Update>) {
        if let Some(cfg) = self.cfg.v4().ddns()
            && let Err(err) = self.ddns.submit(cfg, ip, cleanup, update)
        {
            error!(?err, "error during ddns update");
        }
    }

    /// Now and then, remove the DNS records of leases that expired.
    async fn sweep_dns(&self) {
        {
            let mut last = self
                .dns_sweep
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if last.is_some_and(|last| last.elapsed() < DNS_SWEEP_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        match self.ip_mgr.take_stale_dns_records(DNS_SWEEP_LIMIT).await {
            Ok(stale) => {
                for (ip, record) in stale {
                    self.submit_dns(ip, cleanup(record), None);
                }
            }
            Err(err) => error!(?err, "failed to look up DNS records of expired leases"),
        }
    }

    /// Whether the message can only extend a lease: the sender claims an address of
    /// `network` in `ciaddr`, no relay agent forwarded the message, and `network` is not
    /// on the link of the interface it was received on. A renewal through a router looks
    /// like that, and so does the broadcast of a client on that link which has an address
    /// of another one. Nothing except a lease shows that the sender is on that network.
    fn extends_only(&self, ctx: &MsgContext<Message>, network: &Network) -> Result<bool> {
        let by_ciaddr = ctx.selected_subnet()?.source == SubnetSource::Ciaddr;
        Ok(by_ciaddr && !self.cfg.v4().is_on_link(ctx.meta().ifindex, network))
    }

    /// Whether the message names another network than `network`, the one it was assigned
    /// to, by something that didn't count: link selection without a relay agent, or else
    /// option 118. The other network need not be configured here. With link selection
    /// that counts, option 118 never does (RFC 3527 §3).
    fn names_another_network(&self, ctx: &MsgContext<Message>, network: &Network) -> Result<bool> {
        let selected = ctx.selected_subnet()?;
        if selected.source == SubnetSource::LinkSelection {
            return Ok(false);
        }
        let named = selected.ignored_link.or(selected.ignored_selection);
        Ok(named.is_some_and(|ip| {
            let named = self.cfg.v4().network(ip);
            named.is_none_or(|named| named.full_subnet() != network.full_subnet())
        }))
    }

    /// Answer a DHCPREQUEST from a client with a reservation or without.
    async fn answer_request(
        &self,
        ctx: &mut MsgContext<Message>,
        ids: &ClientIds,
        reserved: Option<&ReservedClient<'_>>,
        network: &Network,
        classes: Option<Vec<String>>,
    ) -> Result<Action> {
        let action = if let Some(client) = reserved {
            self.reserved_request(ctx, client, network, classes).await?
        } else if let Some(action) = self
            .renew_without_relay_info(ctx, ids, network, classes.as_deref())
            .await?
        {
            action
        } else {
            self.request(ctx, &ids.client_id, network, classes).await?
        };
        if action == Action::NoResponse && self.extends_only(ctx, network)? {
            metrics::DHCPV4_DIRECT_RENEWAL_UNANSWERED.inc();
            debug!(ciaddr = ?ctx.msg().ciaddr(), "renewal from another link is not answered");
        }
        Ok(action)
    }

    /// Handle a DHCPREQUEST, dispatching on the RFC 2131 §4.3.2 client state.
    /// Each state has distinct response rules; most importantly an INIT-REBOOT
    /// for a client we have no record of MUST be answered with silence, not a
    /// NAK, so non-communicating servers can coexist on one wire.
    async fn request(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<Vec<String>>,
    ) -> Result<Action> {
        let classes = classes.as_deref();
        // An address reserved for another client is never granted, not even as
        // the renewal of a lease older than the reservation. For the exception
        // that isn't one, see `renew_without_relay_info`.
        if let Some(ip) = ctx.request_state().address()
            && self.is_reserved(network, ip)
        {
            return self.nak_or_silent(ctx, network, "address is reserved for another client");
        }
        match ctx.request_state() {
            // Responding to our DHCPOFFER: commit the offered address (creating
            // the lease if needed), or NAK if we can't honor it.
            RequestState::Selecting { requested } => {
                self.request_lease(ctx, client_id, network, classes, requested, true)
                    .await
            }
            // Extending a lease (unicast renew or broadcast rebind): extend an
            // existing binding, or NAK/stay-silent if we can't. Authoritative
            // servers still (re)create the lease so clients survive a server
            // restart, except for one that isn't on the network as far as the
            // server can tell: it is served again once a relay agent forwards its
            // broadcast.
            RequestState::Renewing { ciaddr } | RequestState::Rebinding { ciaddr } => {
                // The client moved here from another link, as the relay agent (or
                // subnet selection) shows, where its address is of no use (RFC 2131
                // §4.3.2: check `ciaddr` for correctness)
                if !network.full_subnet().contains(&ciaddr) {
                    return self.nak_or_silent(ctx, network, "address is on the wrong network");
                }
                let create = !self.extends_only(ctx, network)?;
                self.request_lease(ctx, client_id, network, classes, ciaddr, create)
                    .await
            }
            // Verifying a cached address after reboot. Wrong network -> NAK;
            // right network but unknown client -> stay silent (never create).
            RequestState::InitReboot { requested } => {
                self.request_init_reboot(ctx, client_id, network, classes, requested)
                    .await
            }
            // Malformed: no determinable requested address.
            RequestState::Unknown => {
                self.nak_or_silent(ctx, network, "DHCPREQUEST with no requested IP")
            }
        }
    }

    /// SELECTING / RENEWING / REBINDING: commit or extend the lease for `ip`,
    /// creating a fresh binding when authoritative, if `create` is set.
    ///
    /// - no pool serves `ip` -> stay silent. We can't build a proper ACK without
    ///   a range, and a client renewing a still-valid address that now falls
    ///   outside the configured pools (a shrunk or class-scoped range) must not
    ///   be actively NAKed off it; it keeps the lease until T2 and rebinds.
    /// - in a pool but unleasable -> NAK (or silent, per `authoritative`).
    async fn request_lease(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<&[String]>,
        ip: Ipv4Addr,
        create: bool,
    ) -> Result<Action> {
        let Some(range) = network.range(ip, classes) else {
            debug!(?ip, "requested IP is not in any range; no response");
            return Ok(Action::NoResponse);
        };
        if self
            .commit_lease(ctx, client_id, network, classes, ip, range, create)
            .await?
        {
            Ok(Action::Continue)
        } else {
            self.nak_or_silent(ctx, network, "requested IP could not be leased")
        }
    }

    /// INIT-REBOOT: verify a client's cached address (RFC 2131 §4.3.2).
    /// - address on the wrong network -> NAK (we positively know it's wrong)
    /// - right network, existing binding -> ACK (extend)
    /// - right network, no record of the client -> stay silent (MUST NOT NAK)
    ///
    /// Never creates a new lease: INIT-REBOOT only verifies an existing one.
    async fn request_init_reboot(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<&[String]>,
        requested: Ipv4Addr,
    ) -> Result<Action> {
        if !network.full_subnet().contains(&requested) {
            // client applied its old address to a different link
            return self.nak_or_silent(ctx, network, "INIT-REBOOT address is on the wrong network");
        }
        match network.range(requested, classes) {
            Some(range)
                if self
                    .commit_lease(ctx, client_id, network, classes, requested, range, false)
                    .await? =>
            {
                Ok(Action::Continue)
            }
            // on-link but we have no binding for this client: RFC 2131 requires
            // silence so non-communicating servers can share a wire.
            _ => {
                debug!(
                    ?requested,
                    "INIT-REBOOT with no matching lease; staying silent"
                );
                Ok(Action::NoResponse)
            }
        }
    }

    /// Commit (or extend) the lease for `ip`, which is known to be in `range`,
    /// and populate the response. `create` selects create-or-extend
    /// ([`IpManager::try_lease`]) vs extend-only ([`IpManager::renew`]).
    /// Returns whether the lease was granted; `false` means the caller should
    /// NAK or stay silent.
    ///
    /// [`IpManager::try_lease`]: ip_manager::IpManager::try_lease
    /// [`IpManager::renew`]: ip_manager::IpManager::renew
    async fn commit_lease(
        &self,
        ctx: &mut MsgContext<Message>,
        client_id: &[u8],
        network: &Network,
        classes: Option<&[String]>,
        ip: Ipv4Addr,
        range: &NetRange,
        create: bool,
    ) -> Result<bool> {
        // renew-threshold fast path: reuse the outstanding lease as-is. This is
        // the hot renew path (a client re-requesting the address it holds) and
        // applies to every request state, including INIT-REBOOT renews, except
        // SELECTING: that ACK SHOULD NOT conflict with the OFFER (RFC 2131 §3.1
        // step 4), which had the full lease time. Keyed by (client_id, ip) so it
        // only fires when the client re-requests the exact address it was granted
        // -- otherwise a client with any valid cache entry could be ACKed an
        // in-pool address it doesn't own.
        if !matches!(ctx.request_state(), RequestState::Selecting { .. })
            && let Some(remaining) = self.cached_lease(client_id, ip).await?
        {
            metrics::RENEW_CACHE_HIT.inc();
            let lease = (
                remaining,
                config::renew(remaining),
                config::rebind(remaining),
            );
            let expires_at = SystemTime::now() + lease.0;
            debug!(
                ?ip,
                ?client_id,
                range = ?range.addrs(),
                subnet = ?network.subnet(),
                "reusing LEASE. client is renewing inside of the renew threshold"
            );
            self.set_lease(ctx, lease, ip, expires_at, classes, range.opts())?;
            return Ok(true);
        }

        let lease = range.lease().determine_lease(ctx.requested_lease_time());
        let expires_at = SystemTime::now() + lease.0;

        let granted = if create {
            match self
                .ip_mgr
                .try_lease(ip.into(), client_id, expires_at, network)
                .await
            {
                Ok(_) => true,
                Err(err @ IpError::AddrInUse(_)) => {
                    debug!(?err, "can't give out lease");
                    false
                }
                // storage says nothing about the address: neither ACK nor NAK
                Err(err) => return Err(err).context("failed to store a lease"),
            }
        } else {
            // extend-only: confirm an existing binding without inserting one
            self.ip_mgr
                .renew(ip.into(), client_id, expires_at)
                .await
                .context("failed to look up lease for renewal")?
                .is_some()
        };
        if !granted && !self.take_over(ctx, client_id, ip, expires_at).await? {
            return Ok(false);
        }

        debug!(
            ?ip,
            ?client_id,
            expires_at = %print_time(expires_at),
            range = ?range.addrs(),
            subnet = ?network.subnet(),
            "sending LEASE"
        );
        self.set_lease(ctx, lease, ip, expires_at, classes, range.opts())?;
        // insert lease into cache, bound to the address we just granted
        self.cache_insert(client_id, ip, lease.0);

        self.release_others(client_id, network, ip, true).await;
        self.update_dns(ctx, range.opts(), classes, ip, lease.0)
            .await;
        Ok(true)
    }

    /// Extend the client's own lease of `ip` if it is stored under the key of a
    /// reservation, and keep it under `client_id` from then on. That is so if the
    /// address was reserved for the client when it got it, but isn't any more. The
    /// lease of a client with another identifier is not touched, also if both have
    /// the same hardware address (RFC 2131 §4.2). Never creates a lease.
    async fn take_over(
        &self,
        ctx: &MsgContext<Message>,
        client_id: &[u8],
        ip: Ipv4Addr,
        expires_at: SystemTime,
    ) -> Result<bool> {
        let ids = ClientIds {
            client_id: client_id.to_vec(),
            chaddr: ctx.msg().chaddr().to_vec(),
        };
        let current = self.ip_mgr.get(ip.into()).await?;
        // an offer is no lease
        let Some(State::Leased(info)) = &current else {
            return Ok(false);
        };
        let Some(id) = ids.held_as(info) else {
            return Ok(false);
        };
        if info.expires_at() <= SystemTime::now() {
            return Ok(false);
        }
        let renewed = self.ip_mgr.renew_as(ip.into(), id, expires_at, client_id);
        let renewed = renewed.await.context("failed to take over a lease")?;
        Ok(renewed.is_some())
    }

    /// NAK when authoritative (tell the client to restart), otherwise stay
    /// silent so we don't interfere with another server on the wire.
    fn nak_or_silent(
        &self,
        ctx: &mut MsgContext<Message>,
        network: &Network,
        reason: &str,
    ) -> Result<Action> {
        if network.authoritative() {
            self.nak(ctx, network, reason)
        } else {
            debug!(%reason, "not authoritative -> no response");
            Ok(Action::NoResponse)
        }
    }

    /// NAK, unless the client may be entitled to its address all the same:
    /// - A renewal that can only extend a lease gets no NAK, because the client could
    ///   have one that was lost here. Sent by unicast, it comes through a router, and
    ///   the NAK wouldn't reach the client. At the rebinding time it broadcasts, and the
    ///   relay agent shows where it is. A broadcast without a relay agent comes from the
    ///   server's own link, but that link can carry a second subnet whose relay agent
    ///   forwards the same broadcast: the NAK would arrive before the ACK.
    /// - If the message names another network by an option that didn't count, the client
    ///   may have got its address there, from this server or another one. Its lease is
    ///   good until it ends (an exception to RFC 3011 §2, by which the message would be
    ///   treated as if it had no option 118).
    fn nak(
        &self,
        ctx: &mut MsgContext<Message>,
        network: &Network,
        reason: &str,
    ) -> Result<Action> {
        let names_another = self.names_another_network(ctx, network)?;
        if names_another || self.extends_only(ctx, network)? {
            debug!(%reason, names_another, "network of the client is uncertain -> no response");
            return Ok(Action::NoResponse);
        }
        debug!(%reason, "NAK");
        ctx.update_resp_msg(MessageType::Nak)
            .context("failed to set msg type")?;
        Ok(Action::Respond)
    }

    async fn release(&self, ctx: &mut MsgContext<Message>, ids: &ClientIds) -> Result<Action> {
        let ip = ctx.msg().ciaddr();
        let current = self.ip_mgr.get(ip.into()).await?;
        if let Some(id) = current.as_ref().and_then(|s| ids.held_as(s.as_ref()))
            && let Some(info) = self.ip_mgr.release_ip(ip.into(), id).await?
        {
            self.cache_remove(&ids.client_id);
            self.forget_dns(ip).await;
            debug!(?info, "released ip");
            return Ok(Action::NoResponse);
        }
        debug!(?ip, ?ids, "ip not found in storage");
        // release has no response
        Ok(Action::NoResponse)
    }

    /// A DECLINE never gets an answer. One that names no address, or none that the
    /// client holds, changes nothing. That is no error: only storage can fail here.
    async fn decline(
        &self,
        ctx: &mut MsgContext<Message>,
        ids: &ClientIds,
        network: &Network,
    ) -> Result<Action> {
        let Some(DhcpOption::RequestedIpAddress(declined_ip)) =
            ctx.msg().opts().get(OptionCode::RequestedIpAddress)
        else {
            debug!("DECLINE has no option 50 (requested IP)");
            return Ok(Action::NoResponse);
        };
        let declined_ip = *declined_ip;
        let expires_at = SystemTime::now() + network.probation_period();
        let current = self.ip_mgr.get(declined_ip.into()).await?;
        let Some(id) = current
            .as_ref()
            .and_then(|state| ids.held_as(state.as_ref()))
        else {
            debug!(?declined_ip, "client doesn't hold the declined address");
            return Ok(Action::NoResponse);
        };
        match self
            .ip_mgr
            .probate_ip(declined_ip.into(), id, expires_at)
            .await
        {
            Ok(()) => {}
            Err(IpError::AddrInUse(_)) => {
                debug!(
                    ?declined_ip,
                    "client's entry for the declined address has ended"
                );
                return Ok(Action::NoResponse);
            }
            Err(err) => return Err(err).context("failed to store a declined address"),
        }
        if self.is_reserved(network, declined_ip) {
            // RFC 2131 §4.3.3: SHOULD notify the administrator
            warn!(
                ?declined_ip,
                "client declined a reserved address: another host may be using it"
            );
        }
        self.forget_dns(declined_ip).await;
        // IP is declined, remove from cache. The renew cache is keyed by
        // client_id (opt 61 when present), NOT chaddr -- using chaddr here left
        // the entry in place whenever the two differ, so a just-probated address
        // could still be re-ACKed via the fast path.
        self.cache_remove(&ids.client_id);
        debug!(
            ?declined_ip,
            expires_at = %print_time(expires_at),
            "added declined IP with probation set"
        );
        Ok(Action::Continue)
    }
}

/// Whether a BOOTP request that no relay agent forwarded has a `ciaddr` outside
/// `network`, that of the interface. The client MAY fill in an address that it
/// remembers or was configured with, and SHOULD adopt the one in the reply (RFC 1542
/// §3.3), which would be of the wrong network.
fn bootp_is_elsewhere(req: &Message, network: &Network) -> bool {
    let ciaddr = req.ciaddr();
    req.giaddr().is_unspecified() && !ciaddr.is_unspecified() && !network.owns(ciaddr)
}

/// The addresses of `network`, which its ranges are part of.
fn subnet_range(network: &Network) -> RangeInclusive<Ipv4Addr> {
    let subnet = network.full_subnet();
    subnet.network()..=subnet.broadcast()
}

fn dns_record(update: &Update) -> DnsRecord {
    let (dhcid_type, dhcid) = update.duid.as_parts();
    DnsRecord {
        name: update.domain.to_ascii(),
        dhcid_type,
        dhcid: dhcid.to_vec(),
        forward: update.forward,
    }
}

fn cleanup(record: DnsRecord) -> Option<Cleanup> {
    let cleanup = Cleanup::from_parts(
        &record.name,
        record.dhcid_type,
        record.dhcid,
        record.forward,
    );
    if cleanup.is_none() {
        error!(name = ?record.name, "unusable DNS record in storage");
    }
    cleanup
}

/// The end of the lease as the client is told, or of the offer or BOOTP entry. The one in
/// storage can be later.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Ord, PartialOrd, Hash)]
pub struct ExpiresAt(pub SystemTime);

fn print_time(expires_at: SystemTime) -> String {
    DateTime::<Utc>::from(expires_at).to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// If a usable opt 61 (client id) exists return that, otherwise return `chaddr` from the message
/// header.
pub fn dhcid(cfg: &config::v4::Config, msg: &Message) -> DhcId {
    match cfg.client_identifier(msg) {
        Some(id) => DhcId::client_id(id),
        None => DhcId::chaddr(msg.chaddr()),
    }
}

#[cfg(test)]
mod tests {
    use dora_core::dhcproto::v4;
    use ip_manager::testing::{TestStore, new_test_store};
    use tracing_test::traced_test;

    use super::*;

    #[test]
    fn test_time_print() {
        assert_eq!(
            print_time(SystemTime::UNIX_EPOCH),
            "1970-01-01T00:00:00Z".to_owned()
        );
    }

    static SAMPLE_YAML: &str = include_str!("../../../libs/config/sample/config.yaml");

    #[tokio::test]
    #[traced_test]
    async fn test_request() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        // println!("{cfg:#?}");
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let leases = Leases::new(Arc::new(cfg.clone()), mgr);
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        leases.handle(&mut ctx).await?;

        // no requested IP put in message, NAK
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Nak)
        );
        Ok(())
    }

    /// The renew cache of one server must not confirm a lease that has been
    /// released, or given to another client, through another one.
    #[tokio::test]
    async fn renew_cache_does_not_outlive_the_lease() -> Result<()> {
        let cfg = Arc::new(DhcpConfig::parse_str(SAMPLE_YAML)?);
        assert!(cfg.v4().cache_threshold().is_some());
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let leases = Leases::new(cfg, mgr.clone());
        let ip = Ipv4Addr::new(192, 168, 0, 100);
        let network = leases.cfg.v4().network(ip).context("network")?;
        let hour = Duration::from_secs(3600);

        // cached, but in no way stored
        leases.cache_insert(b"a", ip, hour);
        assert_eq!(leases.cached_lease(b"a", ip).await?, None);
        assert_eq!(leases.cache_threshold(b"a", ip), None, "forgotten");

        // stored as well, with less time left
        let stored = std::time::Instant::now();
        mgr.try_lease(ip.into(), b"a", SystemTime::now() + hour / 2, network)
            .await?;
        leases.cache_insert(b"a", ip, hour);
        let left = leases.cached_lease(b"a", ip).await?.context("cached")?;
        assert!(left <= hour / 2 + Duration::from_secs(1), "{left:?}");
        assert!(left > hour / 3, "{left:?}");

        // storing the lease in whole seconds doesn't shorten it
        leases.cache_insert(b"a", ip, hour / 2);
        let left = leases.cached_lease(b"a", ip).await?.context("cached")?;
        let elapsed = stored.elapsed();
        assert!(left + elapsed >= hour / 2, "{left:?} after {elapsed:?}");

        // someone else's
        leases.cache_insert(b"b", ip, hour);
        assert_eq!(leases.cached_lease(b"b", ip).await?, None);

        // released
        mgr.release_ip(ip.into(), b"a").await?;
        assert_eq!(leases.cached_lease(b"a", ip).await?, None);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_discover() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let leases = Leases::new(Arc::new(cfg.clone()), mgr);
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Offer)); // ack is set in msg type plugin

        leases.handle(&mut ctx).await?;
        debug!(?ctx);
        // requested IP, OFFER
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Offer)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100)
        );
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_release() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let mgr = IpManager::new(new_test_store().await?)?;
        let leases = Leases::new(Arc::new(cfg.clone()), Arc::new(mgr));
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Offer)); // ack is set in msg type plugin

        leases.handle(&mut ctx).await?;
        debug!(?ctx);
        // requested IP, OFFER
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Offer)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100)
        );

        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Ack)); // ack is set in msg type plugin

        leases.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100)
        );

        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Release, // set release
        )?;
        ctx.msg_mut().set_ciaddr(Ipv4Addr::new(192, 168, 0, 100));
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Ack)); // ack is set in msg type plugin

        leases.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );

        Ok(())
    }

    /// build a DHCPREQUEST context on the 192.168.0.0/24 link (selected by the
    /// `giaddr` that blank_ctx sets) with a preset Ack response.
    fn request_ctx() -> Result<MsgContext<Message>> {
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Ack));
        Ok(ctx)
    }

    async fn new_leases() -> Result<Leases<TestStore>> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        Ok(Leases::new(Arc::new(cfg), mgr))
    }

    /// INIT-REBOOT (opt 50, no server-id, ciaddr 0) for an in-range address we
    /// have no record of MUST be answered with silence, not a NAK (RFC 2131
    /// §4.3.2 — coexistence of non-communicating servers).
    #[tokio::test]
    #[traced_test]
    async fn test_request_init_reboot_unknown_is_silent() -> Result<()> {
        let leases = new_leases().await?;
        let mut ctx = request_ctx()?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));

        let action = leases.handle(&mut ctx).await?;
        assert!(
            matches!(action, Action::NoResponse),
            "unknown INIT-REBOOT client must get no response"
        );
        // the pre-set Ack must not have been turned into a NAK
        assert!(
            !ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Nak)
        );
        Ok(())
    }

    /// INIT-REBOOT for an address that isn't on this link -> the client moved
    /// networks, so NAK (we positively know the address is wrong).
    #[tokio::test]
    #[traced_test]
    async fn test_request_init_reboot_wrong_network_naks() -> Result<()> {
        let leases = new_leases().await?;
        let mut ctx = request_ctx()?;
        // 172.16.0.5 is not within the selected 192.168.0.0/24 subnet
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("172.16.0.5".parse()?));

        let action = leases.handle(&mut ctx).await?;
        assert!(matches!(action, Action::Respond));
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Nak),
            "wrong-network INIT-REBOOT must NAK"
        );
        Ok(())
    }

    /// INIT-REBOOT for an address we DO hold a binding for -> ACK (extend). Here
    /// the binding is established by a prior DISCOVER reservation.
    #[tokio::test]
    #[traced_test]
    async fn test_request_init_reboot_known_acks() -> Result<()> {
        let leases = new_leases().await?;
        // DISCOVER reserves 192.168.0.100 for this client
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Offer));
        leases.handle(&mut ctx).await?;

        // INIT-REBOOT for the same address -> extend -> ACK
        let mut ctx = request_ctx()?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        leases.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100)
        );
        Ok(())
    }

    /// RENEWING (ciaddr set, no server-id) extends an existing lease -> ACK.
    #[tokio::test]
    #[traced_test]
    async fn test_request_renewing_acks() -> Result<()> {
        let leases = new_leases().await?;
        // establish a lease via DISCOVER reservation
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Offer));
        leases.handle(&mut ctx).await?;

        // RENEW: ciaddr carries the client's current address (no opt 50/server-id)
        let mut ctx = request_ctx()?;
        ctx.msg_mut().set_ciaddr(Ipv4Addr::new(192, 168, 0, 100));
        leases.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100)
        );
        Ok(())
    }

    /// A REQUEST whose response already carries a yiaddr (assigned by an earlier
    /// plugin) is left untouched: it must not run through the lease state
    /// machine, even though it looks like SELECTING for an out-of-range IP.
    #[tokio::test]
    #[traced_test]
    async fn test_request_preassigned_yiaddr_is_kept() -> Result<()> {
        let leases = new_leases().await?;
        let mut ctx = request_ctx()?;
        // simulate a plugin having already assigned the address
        ctx.resp_msg_mut()
            .unwrap()
            .set_yiaddr(Ipv4Addr::new(192, 168, 2, 170));
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.2.170".parse()?));
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::ServerIdentifier("192.168.0.1".parse()?));

        let action = leases.handle(&mut ctx).await?;
        assert!(matches!(action, Action::Continue));
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 2, 170)
        );
        Ok(())
    }

    /// SELECTING (server-id present) commits the offered address, creating the
    /// lease when authoritative even without a prior reservation -> ACK.
    #[tokio::test]
    #[traced_test]
    async fn test_request_selecting_acks() -> Result<()> {
        let leases = new_leases().await?;
        let mut ctx = request_ctx()?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        // server-id present -> SELECTING
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::ServerIdentifier("192.168.0.1".parse()?));
        leases.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100)
        );
        Ok(())
    }

    /// A REQUEST carrying a server-id is SELECTING even if it (non-conformantly)
    /// also left a stale ciaddr set: the requested address must come from opt 50,
    /// not ciaddr.
    #[tokio::test]
    #[traced_test]
    async fn test_request_server_id_is_selecting_despite_ciaddr() -> Result<()> {
        let leases = new_leases().await?;
        let mut ctx = request_ctx()?;
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::ServerIdentifier("192.168.0.1".parse()?));
        // the address we actually offered
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.100".parse()?));
        // a stale ciaddr that is out of any pool; must be ignored for SELECTING
        ctx.msg_mut().set_ciaddr(Ipv4Addr::new(192, 168, 0, 77));

        leases.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        assert_eq!(
            ctx.resp_msg().unwrap().yiaddr(),
            Ipv4Addr::new(192, 168, 0, 100),
            "SELECTING must commit the opt-50 address, not ciaddr"
        );
        Ok(())
    }

    /// A REQUEST for an address in no configured pool (e.g. a shrunk or
    /// class-scoped range) stays silent rather than actively NAKing a client
    /// that may still hold a valid lease.
    #[tokio::test]
    #[traced_test]
    async fn test_request_out_of_range_is_silent() -> Result<()> {
        let leases = new_leases().await?;
        let mut ctx = request_ctx()?;
        // .60 is on-link (192.168.0.0/24) but outside the .100-.150 pool
        ctx.msg_mut().set_ciaddr(Ipv4Addr::new(192, 168, 0, 60));

        let action = leases.handle(&mut ctx).await?;
        assert!(matches!(action, Action::NoResponse));
        assert!(
            !ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Nak),
            "an out-of-pool request must not be NAKed"
        );
        Ok(())
    }

    /// A client that renews an address of another link has moved and learns that it
    /// has to start over (RFC 2131 §4.3.2), if the server is authoritative.
    #[tokio::test]
    #[traced_test]
    async fn test_request_renewing_wrong_network_naks() -> Result<()> {
        for authoritative in [true, false] {
            let cfg = DhcpConfig::parse_str(format!(
                "
v4:
    networks:
        192.168.0.0/24:
            authoritative: {authoritative}
            ranges:
                - {{ start: 192.168.0.100, end: 192.168.0.150, options: {{ values: {{}} }} }}
"
            ))?;
            let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
            let leases = Leases::new(Arc::new(cfg), mgr);
            for dst in ["192.168.0.1", "255.255.255.255"] {
                let mut ctx = message_type::util::blank_ctx(
                    format!("{dst}:67").parse()?,
                    "192.168.0.1".parse()?,
                    "192.168.0.1".parse()?,
                    v4::MessageType::Request,
                )?;
                ctx.msg_mut().set_ciaddr(Ipv4Addr::new(172, 16, 0, 5));
                let action = leases.handle(&mut ctx).await?;
                let resp = ctx.resp_msg().unwrap();
                let nak = resp.opts().has_msg_type(v4::MessageType::Nak);
                assert_eq!(nak, authoritative, "{dst}");
                assert_eq!(action == Action::Respond, authoritative, "{dst}");
            }
        }
        Ok(())
    }

    /// The DHCID of a client that sends an empty option 61 is that of its hardware
    /// address, like its lease.
    #[test]
    fn dhcid_without_a_usable_client_id() {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let mut msg = Message::default();
        msg.set_chaddr(&[2, 0, 0, 0, 0, 1]);
        let without = dhcid(cfg.v4(), &msg);
        msg.opts_mut()
            .insert(v4::DhcpOption::ClientIdentifier(vec![]));
        let empty = dhcid(cfg.v4(), &msg);
        assert_eq!(empty.as_parts(), without.as_parts());
        assert_eq!(empty.as_parts().1, [2, 0, 0, 0, 0, 1]);
    }

    /// Send a message from the client `id` and return the response.
    async fn send<S: Storage>(
        leases: &Leases<S>,
        id: u8,
        msg_type: v4::MessageType,
        requested: Option<&str>,
        opts: Vec<v4::DhcpOption>,
    ) -> Result<Message> {
        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            msg_type,
        )?;
        let msg = ctx.msg_mut();
        msg.set_chaddr(&[2, 0, 0, 0, 0, id]);
        if let Some(ip) = requested {
            msg.opts_mut()
                .insert(v4::DhcpOption::RequestedIpAddress(ip.parse()?));
        }
        if msg_type == v4::MessageType::Request {
            msg.opts_mut()
                .insert(v4::DhcpOption::ServerIdentifier("192.168.0.1".parse()?));
        }
        for opt in opts {
            msg.opts_mut().insert(opt);
        }
        ctx.resp_msg_mut()
            .unwrap()
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Ack));
        leases.handle(&mut ctx).await?;
        Ok(ctx.resp_msg().unwrap().clone())
    }

    fn remaining(state: &State) -> Duration {
        state
            .as_ref()
            .expires_at()
            .duration_since(SystemTime::now())
            .unwrap_or_default()
    }

    /// A DISCOVER in the name of a client with a lease offers that address and
    /// leaves the lease as it is.
    #[tokio::test]
    #[traced_test]
    async fn test_discover_keeps_the_lease() -> Result<()> {
        const DISCOVER: v4::MessageType = v4::MessageType::Discover;
        const REQUEST: v4::MessageType = v4::MessageType::Request;
        let leases = new_leases().await?;
        send(&leases, 1, REQUEST, Some("192.168.0.120"), vec![]).await?;
        let ip = "192.168.0.120".parse()?;
        let before = leases.ip_mgr.get(ip).await?.unwrap();
        assert!(matches!(before, State::Leased(_)));
        assert!(remaining(&before) > OFFER_TIME);

        for requested in [None, Some("192.168.0.130")] {
            let offer = send(&leases, 1, DISCOVER, requested, vec![]).await?;
            assert_eq!(IpAddr::V4(offer.yiaddr()), ip);
        }
        let after = leases.ip_mgr.get(ip).await?.unwrap();
        assert!(matches!(after, State::Leased(_)));
        assert_eq!(after.as_ref().expires_at(), before.as_ref().expires_at());
        // another client gets another address
        let offer = send(&leases, 2, DISCOVER, Some("192.168.0.120"), vec![]).await?;
        assert_ne!(IpAddr::V4(offer.yiaddr()), ip);
        Ok(())
    }

    /// The client's lease was not found, but it is there by the time an address is
    /// picked for the offer: the client is offered that one, for the configured time,
    /// and nothing about the lease changes.
    #[tokio::test]
    #[traced_test]
    async fn offer_from_the_ranges_keeps_the_lease() -> Result<()> {
        const REQUEST: v4::MessageType = v4::MessageType::Request;
        let yaml = SAMPLE_YAML.replacen(
            "v4:\n",
            "v4:\n    ddns: { forward: [], reverse: [], tsig_keys: {} }\n",
            1,
        );
        let cfg = DhcpConfig::parse_str(yaml).unwrap();
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let leases = Leases::new(Arc::new(cfg), mgr);
        let (ip, id) = (Ipv4Addr::new(192, 168, 0, 120), [2, 0, 0, 0, 0, 1]);
        let name = v4::fqdn::ClientFQDN::new(
            v4::fqdn::FqdnFlags::default().set_s(true),
            "pc1.example.com.".parse().unwrap(),
        );
        let name = vec![v4::DhcpOption::ClientFQDN(name)];
        let ack = send(&leases, 1, REQUEST, Some("192.168.0.120"), name).await?;
        assert!(ack.opts().has_msg_type(v4::MessageType::Ack));
        let before = leases.ip_mgr.get(ip.into()).await?;
        assert!(matches!(before, Some(State::Leased(_))));

        let network = leases.cfg.v4().network(ip).context("network")?;
        for requested in [None, Some(ip)] {
            let mut ctx = message_type::util::blank_ctx(
                "192.168.0.1:67".parse()?,
                "192.168.0.1".parse()?,
                "192.168.0.1".parse()?,
                v4::MessageType::Discover,
            )?;
            if let Some(ip) = requested {
                let opts = ctx.msg_mut().opts_mut();
                opts.insert(v4::DhcpOption::RequestedIpAddress(ip));
            }
            leases
                .first_available(&mut ctx, &id, network, None, Grant::Offer)
                .await?;
            let offer = ctx.resp_msg().unwrap();
            assert_eq!(offer.yiaddr(), ip, "{requested:?}");
            assert_eq!(
                offer.opts().get(OptionCode::AddressLeaseTime),
                Some(&v4::DhcpOption::AddressLeaseTime(3600)),
                "{requested:?}"
            );
            assert_eq!(leases.ip_mgr.get(ip.into()).await?, before);
        }
        // it can still be renewed from the cache, and has its name in DNS
        assert!(leases.cached_lease(&id, ip).await?.is_some());
        let stale = leases.ip_mgr.take_stale_dns_records(10).await?;
        assert!(stale.is_empty(), "{stale:?}");
        let record = leases.ip_mgr.swap_dns_record(ip, None).await?;
        assert!(record.is_some());
        Ok(())
    }

    /// A client that comes back after its lease expired is offered its address again,
    /// whatever else has expired. New clients get those that expired first.
    #[tokio::test]
    #[traced_test]
    async fn offer_of_expired_addresses() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let store = new_test_store().await?;
        let mgr = Arc::new(IpManager::new(store.clone())?);
        let leases = Leases::new(Arc::new(cfg), mgr);
        for (ip, id, ago) in [
            ("192.168.0.110", 8, 200),
            ("192.168.0.120", 1, 10),
            ("192.168.0.130", 9, 300),
        ] {
            let expired = SystemTime::now() - Duration::from_secs(ago);
            let (ip, net) = (ip.parse()?, "192.168.0.0".parse()?);
            let id = [2, 0, 0, 0, 0, id];
            store
                .insert(ip, net, &id, expired, Some(IpState::Lease))
                .await?;
        }
        // twice, as a client that got no answer would
        for (id, expected) in [
            (1, "192.168.0.120"),
            (1, "192.168.0.120"),
            (2, "192.168.0.130"),
            (3, "192.168.0.110"),
        ] {
            let offer = send(&leases, id, v4::MessageType::Discover, None, vec![]).await?;
            assert_eq!(offer.yiaddr(), expected.parse::<Ipv4Addr>()?, "{id}");
        }
        Ok(())
    }

    /// One client id can't collect addresses by asking for one after another.
    #[tokio::test]
    #[traced_test]
    async fn test_one_address_per_client() -> Result<()> {
        const DISCOVER: v4::MessageType = v4::MessageType::Discover;
        const REQUEST: v4::MessageType = v4::MessageType::Request;
        let leases = new_leases().await?;
        let held = async |leased: bool| -> Result<Vec<IpAddr>> {
            let range = Ipv4Addr::new(192, 168, 0, 0)..=Ipv4Addr::new(192, 168, 0, 255);
            Ok(leases
                .ip_mgr
                .held_in_range(range, &[2, 0, 0, 0, 0, 1])
                .await?
                .iter()
                .filter(|state| matches!(state, State::Leased(_)) == leased)
                .map(|state| state.as_ref().ip())
                .collect())
        };
        for ip in ["192.168.0.110", "192.168.0.111", "192.168.0.112"] {
            send(&leases, 1, DISCOVER, Some(ip), vec![]).await?;
            assert_eq!(held(false).await?, [ip.parse::<IpAddr>()?]);
        }
        for ip in ["192.168.0.120", "192.168.0.121", "192.168.0.122"] {
            send(&leases, 1, REQUEST, Some(ip), vec![]).await?;
            assert_eq!(held(true).await?, [ip.parse::<IpAddr>()?]);
            assert!(held(false).await?.is_empty());
        }
        Ok(())
    }

    /// Rapid Commit answers with a lease, so the entry lasts as long as the
    /// client is told, also when it already has the lease.
    #[tokio::test]
    #[traced_test]
    async fn test_rapid_commit_stores_the_lease_time() -> Result<()> {
        const DISCOVER: v4::MessageType = v4::MessageType::Discover;
        let yaml = SAMPLE_YAML.replacen("v4:\n", "v4:\n    rapid_commit: true\n", 1);
        let cfg = DhcpConfig::parse_str(yaml).unwrap();
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let leases = Leases::new(Arc::new(cfg), mgr);
        for _ in 0..2 {
            let ack = send(
                &leases,
                1,
                DISCOVER,
                Some("192.168.0.120"),
                vec![v4::DhcpOption::RapidCommit],
            )
            .await?;
            let Some(v4::DhcpOption::AddressLeaseTime(told)) =
                ack.opts().get(OptionCode::AddressLeaseTime)
            else {
                panic!("no lease time in {ack:?}");
            };
            let state = leases.ip_mgr.get(ack.yiaddr().into()).await?.unwrap();
            assert!(matches!(state, State::Leased(_)));
            let stored = remaining(&state).as_secs();
            assert!(stored + 5 >= u64::from(*told), "{stored} < {told}");
        }
        Ok(())
    }

    /// Option 61 set to another client's hardware address is not that client.
    #[tokio::test]
    #[traced_test]
    async fn test_client_id_is_not_a_hardware_address() -> Result<()> {
        const DISCOVER: v4::MessageType = v4::MessageType::Discover;
        const REQUEST: v4::MessageType = v4::MessageType::Request;
        let leases = new_leases().await?;
        send(&leases, 1, REQUEST, Some("192.168.0.120"), vec![]).await?;
        let as_first = || vec![v4::DhcpOption::ClientIdentifier(vec![2, 0, 0, 0, 0, 1])];
        let offer = send(&leases, 9, DISCOVER, None, as_first()).await?;
        assert_ne!(offer.yiaddr(), Ipv4Addr::new(192, 168, 0, 120));
        let nak = send(&leases, 9, REQUEST, Some("192.168.0.120"), as_first()).await?;
        assert!(nak.opts().has_msg_type(v4::MessageType::Nak));
        // its own address is fine, with or without the option
        let ack = send(&leases, 1, REQUEST, Some("192.168.0.120"), as_first()).await?;
        assert!(ack.opts().has_msg_type(v4::MessageType::Ack));
        Ok(())
    }

    /// The name of a lease is remembered and forgotten with it.
    #[tokio::test]
    #[traced_test]
    async fn test_dns_record_follows_the_lease() -> Result<()> {
        const REQUEST: v4::MessageType = v4::MessageType::Request;
        let yaml = SAMPLE_YAML.replacen(
            "v4:\n",
            "v4:\n    ddns: { forward: [], reverse: [], tsig_keys: {} }\n",
            1,
        );
        let cfg = DhcpConfig::parse_str(yaml).unwrap();
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let leases = Leases::new(Arc::new(cfg), mgr);
        let name = |name: &str| {
            let fqdn = v4::fqdn::ClientFQDN::new(
                v4::fqdn::FqdnFlags::default().set_s(true),
                name.parse().unwrap(),
            );
            vec![v4::DhcpOption::ClientFQDN(fqdn)]
        };
        let ip = "192.168.0.120";
        let record = async |ip: &str| -> Result<Option<String>> {
            let ip = ip.parse()?;
            let record = leases.ip_mgr.swap_dns_record(ip, None).await?;
            leases.ip_mgr.swap_dns_record(ip, record.clone()).await?;
            Ok(record.map(|record| record.name))
        };
        let first = send(&leases, 1, REQUEST, Some(ip), name("pc1.example.com.")).await?;
        assert!(first.opts().has_msg_type(v4::MessageType::Ack));
        let stored = record(ip).await?.expect("the name is remembered");
        assert!(stored.starts_with("pc1."), "{stored}");
        // it moves with the client
        let next = "192.168.0.121";
        send(&leases, 1, REQUEST, Some(next), name("pc1.example.com.")).await?;
        assert_eq!(record(ip).await?, None);
        assert!(record(next).await?.is_some());

        let mut ctx = message_type::util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Release,
        )?;
        ctx.msg_mut().set_chaddr(&[2, 0, 0, 0, 0, 1]);
        ctx.msg_mut().set_ciaddr(next.parse::<Ipv4Addr>()?);
        leases.handle(&mut ctx).await?;
        assert_eq!(record(next).await?, None);
        Ok(())
    }

    /// An address reserved in the config or through the API is not offered or
    /// leased to a client it isn't reserved for, however it is asked for.
    #[tokio::test]
    #[traced_test]
    async fn test_reserved_address_is_not_leased_to_others() -> Result<()> {
        use config::{
            reservations::{ResMatch, RuntimeReservation},
            wire::v4::Condition,
        };
        // put the configured reservation (.160) inside the range (.100-.150)
        let yaml = SAMPLE_YAML.replace("ip: 192.168.0.160", "ip: 192.168.0.100");
        let cfg = DhcpConfig::parse_str(yaml).unwrap();
        let mgr = Arc::new(IpManager::new(new_test_store().await?)?);
        let store = RuntimeReservations::new();
        store
            .insert(
                RuntimeReservation {
                    ip: "192.168.0.101".parse()?,
                    prefix: None,
                    network: None,
                    match_: ResMatch::V4(Condition::Mac("02:00:00:00:00:01".parse().unwrap())),
                    options: Default::default(),
                    class: None,
                    lease_time: None,
                },
                false,
            )
            .unwrap();
        let leases = Leases::new(Arc::new(cfg), mgr).with_reservations(store);

        for reserved in ["192.168.0.100", "192.168.0.101"] {
            let reserved: Ipv4Addr = reserved.parse()?;
            // SELECTING -> NAK
            let mut ctx = request_ctx()?;
            let opts = ctx.msg_mut().opts_mut();
            opts.insert(v4::DhcpOption::RequestedIpAddress(reserved));
            opts.insert(v4::DhcpOption::ServerIdentifier("192.168.0.1".parse()?));
            leases.handle(&mut ctx).await?;
            let resp = ctx.resp_msg().unwrap();
            assert!(resp.opts().has_msg_type(v4::MessageType::Nak));

            // DISCOVER asking for it -> the first unreserved address
            let mut ctx = message_type::util::blank_ctx(
                "192.168.0.1:67".parse()?,
                "192.168.0.1".parse()?,
                "192.168.0.1".parse()?,
                v4::MessageType::Discover,
            )?;
            ctx.msg_mut()
                .opts_mut()
                .insert(v4::DhcpOption::RequestedIpAddress(reserved));
            leases.handle(&mut ctx).await?;
            assert_eq!(
                ctx.resp_msg().unwrap().yiaddr(),
                Ipv4Addr::new(192, 168, 0, 102)
            );
        }
        Ok(())
    }
}
