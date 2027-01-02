//! Clients with a reservation, as matched by `StaticAddr`.
//!
//! A reserved address is claimed in storage like any other before it is offered
//! or acknowledged: while another client's lease of it runs, it must not be
//! reallocated (RFC 2131 §2.2, §3.1), and the client gets one from the pool.

use std::time::{Duration, SystemTime};

use config::{
    v4::{Network, Reserved, reserved_key},
    wire::v4::Condition,
};
use dora_core::{
    dhcproto::v4::{DhcpOption, Message, OptionCode},
    prelude::*,
    tracing::warn,
};
use ip_manager::{ClientInfo, IpError, State, Storage};

use super::{Grant, Leases};

/// What identifies the client that sent a message. An address from the pool is
/// stored under the client identifier, a reserved one under
/// [`Reserved::lease_key`] of the reservation that applied when the client got it,
/// and that can have changed or gone since.
#[derive(Debug, Clone)]
pub(crate) struct ClientIds {
    /// the hardware address if the client sent no identifier
    pub(crate) client_id: Vec<u8>,
    pub(crate) chaddr: Vec<u8>,
}

impl ClientIds {
    /// Whether an address stored under `id` is this client's: under its client
    /// identifier, for a reservation that all clients on its hardware address
    /// match, or for one on option 82 that this client matched.
    fn owns(&self, id: &[u8]) -> bool {
        id == self.client_id
            || !self.chaddr.is_empty() && id == reserved_key(&self.chaddr)
            || !self.client_id.is_empty() && id.starts_with(&reserved_key(&self.client_id))
    }

    /// What the client holds an address under, if `info` is its entry.
    pub(crate) fn held_as<'a>(&self, info: &'a ClientInfo) -> Option<&'a [u8]> {
        info.id().filter(|id| self.owns(id))
    }
}

/// What to look for if any address will do that `client_id`, the sender of `msg`,
/// has. For a client that sends no client identifier that includes an address
/// that was reserved for all clients on its hardware address.
pub(crate) fn held_ids(msg: &Message, client_id: &[u8]) -> Vec<Vec<u8>> {
    let mut ids = vec![client_id.to_vec()];
    if !client_id.is_empty() && client_id == msg.chaddr() {
        ids.push(reserved_key(client_id));
    }
    ids
}

/// A client and the reservation that applies to it.
pub(crate) struct ReservedClient<'a> {
    res: &'a Reserved,
    /// what the reserved address is stored under, [`Reserved::lease_key`]
    key: Vec<u8>,
    /// whether the reservation is for a hardware address or client identifier
    by_id: bool,
    ids: &'a ClientIds,
}

impl<'a> ReservedClient<'a> {
    pub(crate) fn new(res: &'a Reserved, ids: &'a ClientIds) -> Self {
        let by_id = match res.condition() {
            Condition::Mac(_) => true,
            condition => matches!(
                condition.match_option(),
                Some(DhcpOption::ClientIdentifier(_))
            ),
        };
        Self {
            res,
            key: res.lease_key(&ids.chaddr, &ids.client_id),
            by_id,
            ids,
        }
    }

    /// The identifier the client has the address under now, stored as `state`, or
    /// may have by the time it is claimed, if that isn't the key.
    fn also<'b>(&'b self, state: Option<&'b State>) -> Option<&'b [u8]> {
        let id = state
            .and_then(|state| self.ids.held_as(state.as_ref()))
            .unwrap_or(&self.ids.client_id);
        (id != self.key).then_some(id)
    }

    fn holds(&self, info: &ClientInfo) -> bool {
        self.ids.held_as(info).is_some()
    }

    /// Whether the reserved address, stored as `state`, is free for this client.
    fn may_claim(&self, state: Option<&State>) -> bool {
        state
            .map(State::as_ref)
            .is_none_or(|info| self.holds(info) || info.expires_at() < SystemTime::now())
    }

    /// The end to store for a client told `lease`, see [`Grant::expires_at`].
    ///
    /// Any device can send the option a reservation matches on, so with BOOTP too
    /// the address is only kept for the lease time then. The client doesn't renew,
    /// but the address stays out of the pool, and at its next boot the client gets
    /// it again, whether the entry has expired or not.
    fn expires_at(&self, grant: Grant, lease: Duration) -> SystemTime {
        match grant {
            Grant::Bootp if !self.by_id => Grant::Lease,
            grant => grant,
        }
        .expires_at(lease)
    }
}

impl<S> Leases<S>
where
    S: Storage,
{
    /// Offer the reserved address, or lease it at once with Rapid Commit. As long
    /// as another client has it, the client is served from the pool.
    pub(crate) async fn reserved_discover(
        &self,
        ctx: &mut MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        classes: Option<Vec<String>>,
        rapid_commit: bool,
    ) -> Result<Action> {
        let grant = if rapid_commit {
            Grant::Lease
        } else {
            Grant::Offer
        };
        if self.hold_reserved(ctx, client, network, grant).await? {
            self.grant_reserved(ctx, client, network, classes.as_deref(), grant)
                .await
        } else {
            self.discover(ctx, &client.ids.client_id, network, classes, rapid_commit)
                .await
        }
    }

    pub(crate) async fn reserved_bootp(
        &self,
        ctx: &mut MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        classes: Option<Vec<String>>,
    ) -> Result<Action> {
        let current = self.ip_mgr.get(client.res.ip().into()).await?;
        if !self
            .claim_reserved(ctx, client, network, Grant::Bootp, current.as_ref())
            .await?
        {
            return self
                .bootp(ctx, &client.ids.client_id, network, classes)
                .await;
        }
        let action = self
            .grant_reserved(ctx, client, network, classes.as_deref(), Grant::Bootp)
            .await;
        // remove options that aren't allowed in a BOOTP response
        ctx.filter_dhcp_opts();
        action
    }

    /// Answer a DHCPREQUEST. The reservation is a record of the client and of its
    /// address, so INIT-REBOOT needs no lease for a reply (RFC 2131 §4.3.2), and a
    /// client that got the address before it was stored keeps it.
    pub(crate) async fn reserved_request(
        &self,
        ctx: &mut MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        classes: Option<Vec<String>>,
    ) -> Result<Action> {
        let ip = client.res.ip();
        let requested = ctx.request_state().address();
        let current = self.ip_mgr.get(ip.into()).await?;
        if requested == Some(ip) {
            if self.extends_only(ctx, network)? {
                return self
                    .extend_reserved(ctx, client, network, classes.as_deref(), current.as_ref())
                    .await;
            }
            if self
                .claim_reserved(ctx, client, network, Grant::Lease, current.as_ref())
                .await?
            {
                return self
                    .grant_reserved(ctx, client, network, classes.as_deref(), Grant::Lease)
                    .await;
            }
        } else if !client.may_claim(current.as_ref()) {
            // it has to do with an address from the pool for now
            debug!(?ip, "reserved address is in use by another client");
            return self
                .request(ctx, &client.ids.client_id, network, classes)
                .await;
        }
        debug!(?requested, reserved = ?ip, "client has a reservation");
        self.nak(ctx, network, "client can't have this address")
    }

    /// Extend the client's own entry for the reserved address, last seen in storage as
    /// `current`, for a renewal that can't create one, see [`Leases::extends_only`].
    async fn extend_reserved(
        &self,
        ctx: &mut MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        classes: Option<&[String]>,
        current: Option<&State>,
    ) -> Result<Action> {
        let ip = client.res.ip();
        let Some(id) = current.and_then(|state| client.ids.held_as(state.as_ref())) else {
            debug!(?ip, "client has no lease of its reserved address to extend");
            return Ok(Action::NoResponse);
        };
        let (lease, ..) = client
            .res
            .lease()
            .determine_lease(ctx.requested_lease_time());
        let expires_at = client.expires_at(Grant::Lease, lease);
        // only if it is still running and still this client's
        let renewed = self
            .ip_mgr
            .renew_as(ip.into(), id, expires_at, &client.key)
            .await
            .context("failed to extend the lease of a reserved address")?;
        if renewed.is_none() {
            debug!(?ip, "lease of the reserved address has ended");
            return Ok(Action::NoResponse);
        }
        self.grant_reserved(ctx, client, network, classes, Grant::Lease)
            .await
    }

    /// Extend the lease of a client whose reservation matches on option 82 but
    /// whose message lacks it: a renewal goes to the server directly, and not every
    /// relay agent adds the option to it (RFC 3046 §2.1, §2.2). `None` if the
    /// message is anything else.
    ///
    /// Without the option nothing shows that the reservation is for this client,
    /// except that it has a running lease of the address which was given out for
    /// that very reservation: see [`Reserved::relay_key`].
    pub(crate) async fn renew_without_relay_info(
        &self,
        ctx: &mut MsgContext<Message>,
        ids: &ClientIds,
        network: &Network,
        classes: Option<&[String]>,
    ) -> Result<Option<Action>> {
        let (RequestState::Renewing { ciaddr: ip } | RequestState::Rebinding { ciaddr: ip }) =
            ctx.request_state()
        else {
            return Ok(None);
        };
        let opts = ctx.msg().opts();
        if opts.contains(OptionCode::RelayAgentInformation) || !self.is_reserved(network, ip) {
            return Ok(None);
        }
        let Some(State::Leased(info)) = self.ip_mgr.get(ip.into()).await? else {
            return Ok(None);
        };
        let configured = network.get_reservations().filter(|res| res.ip() == ip);
        let Some(res) = self
            .reservations
            .reserved_v4(network, ip)
            .into_iter()
            .chain(configured.cloned())
            .filter(|res| res.match_class(classes))
            .find(|res| {
                let key = res.relay_key(&ids.client_id);
                key.is_some_and(|key| info.id() == Some(&key[..]))
            })
        else {
            return Ok(None);
        };
        let client = ReservedClient::new(&res, ids);
        let (lease, ..) = res.lease().determine_lease(ctx.requested_lease_time());
        let expires_at = client.expires_at(Grant::Lease, lease);
        // only if it is still running and still this client's
        let renewed = self.ip_mgr.renew(ip.into(), &client.key, expires_at);
        if renewed.await?.is_none() {
            return Ok(None);
        }
        self.grant_reserved(ctx, &client, network, classes, Grant::Lease)
            .await
            .map(Some)
    }

    /// Hold the reserved address for the answer to a DISCOVER. Returns `false` if
    /// it is in use by another client.
    async fn hold_reserved(
        &self,
        ctx: &MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        grant: Grant,
    ) -> Result<bool> {
        let ip = client.res.ip();
        let current = self.ip_mgr.get(ip.into()).await?;
        if !client.may_claim(current.as_ref()) {
            debug!(?ip, "reserved address is in use by another client");
            return Ok(false);
        }
        // The client's lease stays one, as in `discover`, but it must last until the
        // REQUEST.
        if grant == Grant::Offer
            && let Some(State::Leased(info)) = &current
            && info.expires_at() > SystemTime::now()
            && let Some(id) = info.id()
        {
            let offered_until = grant.expires_at(Duration::ZERO);
            if info.expires_at() >= offered_until
                || self.ip_mgr.hold(ip, id, offered_until).await?.is_some()
            {
                return Ok(true);
            }
        }
        if !self
            .claim_reserved(ctx, client, network, grant, current.as_ref())
            .await?
        {
            return Ok(false);
        }
        // Probe an address that was last someone else's (RFC 2131 §2.2). Without
        // an entry, the client itself may be using it and would answer.
        let recycled = current.is_some_and(|state| !client.holds(state.as_ref()));
        Ok(!recycled || self.probe_reserved(client, network, grant).await?)
    }

    /// Probe the reserved address, which was just claimed, unless it is offered to a
    /// client that has a lease of it by now. Returns `false` if it is in use.
    async fn probe_reserved(
        &self,
        client: &ReservedClient<'_>,
        network: &Network,
        grant: Grant,
    ) -> Result<bool> {
        // what `claim_reserved` can have found a lease of the client under
        let ids = [&client.key[..], &client.ids.client_id[..]];
        let probed =
            self.ip_mgr
                .ping_check_for(client.res.ip().into(), &ids, grant.state(), network);
        match probed.await {
            Ok(()) => Ok(true),
            // no answer: storage says nothing about the address
            Err(err @ IpError::DbError(_)) => {
                Err(err).context("failed to look up a reserved address")
            }
            Err(err) => {
                warn!(?err, "reserved address is in use by an unknown host");
                Ok(false)
            }
        }
    }

    /// Claim the reserved address, last seen in storage as `current`. Returns
    /// `false` if another client has it.
    async fn claim_reserved(
        &self,
        ctx: &MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        grant: Grant,
        current: Option<&State>,
    ) -> Result<bool> {
        let lease = client.res.lease();
        let (lease, ..) = lease.determine_lease(ctx.requested_lease_time());
        match self
            .ip_mgr
            .claim_ip(
                client.res.ip().into(),
                network.subnet().into(),
                &client.key,
                client.also(current),
                client.expires_at(grant, lease),
                grant.state(),
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(IpError::AddrInUse(_)) => Ok(false),
            // no answer: storage says nothing about the address
            Err(err) => Err(err).context("failed to claim a reserved address"),
        }
    }

    /// The client now has the reserved address in storage: fill in the response,
    /// and give up whatever else it holds.
    async fn grant_reserved(
        &self,
        ctx: &mut MsgContext<Message>,
        client: &ReservedClient<'_>,
        network: &Network,
        classes: Option<&[String]>,
        grant: Grant,
    ) -> Result<Action> {
        let res = client.res;
        let ip = res.ip();
        let lease = res.lease().determine_lease(ctx.requested_lease_time());
        let expires_at = client.expires_at(grant, lease.0);
        debug!(?ip, key = ?client.key, ?grant, "using reserved ip");
        self.set_lease(ctx, lease, ip, expires_at, classes, res.opts())?;
        let client_id = &client.ids.client_id;
        for id in [client_id]
            .into_iter()
            .chain((client.key != *client_id).then_some(&client.key))
        {
            self.release_others(id, network, ip, grant != Grant::Offer)
                .await;
        }
        match grant {
            Grant::Offer => {}
            Grant::Lease => {
                self.update_dns(ctx, res.opts(), classes, ip, lease.0).await;
            }
            // BOOTP clients are not registered, but the previous one may be
            Grant::Bootp => self.forget_dns(ip).await,
        }
        Ok(Action::Continue)
    }
}

#[cfg(test)]
mod tests {
    use config::reservations::{ResMatch, RuntimeReservation};
    use dora_core::dhcproto::v4::{self, MessageType, fqdn};
    use ip_manager::testing::{TestStore, new_test_store};
    use message_type::{MsgType, util::blank_ctx};
    use tracing_test::traced_test;

    use super::*;
    use crate::*;

    type T = MessageType;

    /// .120 is inside the range, .200 and .201 are outside
    static YAML: &str = r#"
v4:
    rapid_commit: true
    bootp_enable: true
    cache_threshold: 50
    ddns: { forward: [], reverse: [], tsig_keys: {} }
    client_classes:
        v4:
            - { name: fleet, assert: "option[60].hex == 'fleet'", options: { values: {} } }
    networks:
        192.168.0.0/24:
            server_id: 192.168.0.1
            probation_period: 2
            options: { values: { 3: { type: ip, value: 192.168.0.254 } } }
            ranges:
                - start: 192.168.0.100
                  end: 192.168.0.150
                  config: { lease_time: { default: 3600 } }
                  options: { values: {} }
            reservations:
                - ip: 192.168.0.120
                  config: { lease_time: { default: 7200 } }
                  options: { values: { 6: { type: ip, value: 192.168.0.53 } } }
                  match: { chaddr: "02:00:00:00:00:01" }
                - ip: 192.168.0.200
                  config: { lease_time: { default: 7200 } }
                  options: { values: {} }
                  match: { chaddr: "02:00:00:00:00:02" }
                - ip: 192.168.0.201
                  config: { lease_time: { default: 7200 } }
                  options: { values: {} }
                  match: { options: { values: { 61: { type: hex, value: "00AABBCC" } } } }
                - ip: 192.168.0.202
                  config: { lease_time: { default: 7200 } }
                  options: { values: {} }
                  class: fleet
                  match: { chaddr: "02:00:00:00:00:04" }
                - ip: 192.168.0.145
                  config: { lease_time: { default: 7200 } }
                  options: { values: { 6: { type: ip, value: 192.168.0.53 } } }
                  match: { options: { values: { 82: { type: hex, value: "0106706f72742037" } } } }
                - ip: 192.168.0.203
                  config: { lease_time: { default: 7200 } }
                  options: { values: {} }
                  match: { options: { values: { 82: { type: hex, value: "0106706f72742038" } } } }
                - ip: 192.168.0.204
                  config: { lease_time: { default: 7200 } }
                  options: { values: {} }
                  match: { options: { values: { 12: { type: str, value: "printer" } } } }
"#;
    /// Every address of this network answers a probe.
    static PROBED_YAML: &str = r#"
v4:
    networks:
        127.0.0.0/24:
            ping_check: true
            server_id: 127.0.0.1
            reservations:
                - ip: 127.0.0.5
                  config: { lease_time: { default: 3600 } }
                  options: { values: {} }
                  match: { chaddr: "02:00:00:00:00:01" }
"#;
    const PROBED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);
    const RESERVED: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 120);
    const OUTSIDE: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 200);
    const BY_CLIENT_ID: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 201);
    /// for what `relayed` adds with `PORT_7`; `PORT_8` has one as well
    const BY_PORT: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 145);
    const PORT_7: &[u8] = b"port 7";
    const PORT_8: &[u8] = b"port 8";
    /// for a client with this host name
    const BY_HOST_NAME: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 204);
    const FOR_CLASS: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 202);
    const HOUR: Duration = Duration::from_secs(3600);
    /// what `Client(9)` is stored under, which has no reservation
    const OTHER: &[u8] = &[2, 0, 0, 0, 0, 9];

    /// The plugins of a DHCPv4 server.
    struct Server {
        msg_type: MsgType,
        static_addr: StaticAddr,
        leases: Leases<TestStore>,
    }

    /// The last byte of the hardware address, and option 61
    #[derive(Clone, Copy)]
    struct Client(u8, Option<&'static [u8]>);

    impl Server {
        fn new(yaml: &str, store: TestStore, reservations: &RuntimeReservations) -> Result<Self> {
            let cfg = Arc::new(DhcpConfig::parse_str(yaml)?);
            let mgr = Arc::new(IpManager::new(store)?);
            Ok(Self {
                msg_type: MsgType::new(cfg.clone())?,
                static_addr: StaticAddr::new(cfg.clone())?.with_reservations(reservations.clone()),
                leases: Leases::new(cfg, mgr).with_reservations(reservations.clone()),
            })
        }

        async fn start() -> Result<Self> {
            Self::new(YAML, new_test_store().await?, &RuntimeReservations::new())
        }

        /// The answer to a message, `None` if there is none.
        async fn send(
            &self,
            Client(mac, id): Client,
            msg_type: Option<T>,
            edit: impl FnOnce(&mut Message),
        ) -> Option<Message> {
            let addr = self.leases.cfg.v4().networks().values().next()?;
            let addr = Ipv4Addr::from(u32::from(addr.subnet()) + 1);
            let mut ctx = blank_ctx((addr, 67).into(), addr, addr, T::Discover).unwrap();
            let msg = ctx.msg_mut();
            msg.set_chaddr(&[2, 0, 0, 0, 0, mac]);
            msg.opts_mut().remove(OptionCode::MessageType);
            if let Some(msg_type) = msg_type {
                msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
            }
            if let Some(id) = id {
                msg.opts_mut()
                    .insert(DhcpOption::ClientIdentifier(id.to_vec()));
            }
            edit(msg);
            let plugins: [&dyn Plugin<Message>; 3] =
                [&self.msg_type, &self.static_addr, &self.leases];
            for plugin in plugins {
                match plugin.handle(&mut ctx).await {
                    Ok(Action::Continue) => {}
                    Ok(Action::Respond) => break,
                    Ok(Action::NoResponse) | Err(_) => return None,
                }
            }
            ctx.resp_msg().cloned()
        }

        async fn discover(&self, client: Client) -> Option<Message> {
            self.send(client, Some(T::Discover), |_| {}).await
        }

        /// The address offered or leased by the answer to a DISCOVER
        async fn offered(&self, client: Client) -> Ipv4Addr {
            let offer = self.discover(client).await.expect("an offer");
            assert!(offer.opts().has_msg_type(T::Offer));
            offer.yiaddr()
        }

        async fn selecting(&self, client: Client, ip: Ipv4Addr) -> Option<Message> {
            self.send(client, Some(T::Request), |msg| {
                let opts = msg.opts_mut();
                opts.insert(DhcpOption::RequestedIpAddress(ip));
                opts.insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
            })
            .await
        }

        /// Get a lease of `ip` through the relay agent, which says that the client
        /// is on `port`.
        async fn lease_on(&self, port: &[u8], client: Client, ip: Ipv4Addr) {
            let offer = self
                .send(client, Some(T::Discover), |msg| relayed(msg, port))
                .await
                .unwrap();
            assert_eq!(offer.yiaddr(), ip);
            let ack = self
                .send(client, Some(T::Request), |msg| {
                    relayed(msg, port);
                    msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    msg.opts_mut()
                        .insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
                })
                .await;
            assert!(acked(&ack, ip));
        }

        async fn expires_at(&self, ip: Ipv4Addr) -> SystemTime {
            self.state(ip).await.unwrap().as_ref().expires_at()
        }

        /// Let the running lease of `ip` end at `expires_at`, also if that is earlier,
        /// which a renewal can't do.
        async fn end_lease(&self, ip: Ipv4Addr, expires_at: SystemTime) {
            let id = self.leased_to(ip).await.unwrap();
            let network = self.state(ip).await.unwrap().as_ref().network();
            let (mgr, ip) = (&self.leases.ip_mgr, ip.into());
            assert!(mgr.release_ip(ip, &id).await.unwrap().is_some());
            let lease = Some(IpState::Lease);
            mgr.claim_ip(ip, network, &id, None, expires_at, lease)
                .await
                .unwrap();
        }

        async fn renewing(&self, client: Client, ip: Ipv4Addr) -> Option<Message> {
            self.send(client, Some(T::Request), |msg| {
                msg.set_ciaddr(ip);
            })
            .await
        }

        async fn release(&self, client: Client, ip: Ipv4Addr) {
            let answer = self
                .send(client, Some(T::Release), |msg| {
                    msg.set_ciaddr(ip);
                })
                .await;
            assert!(answer.is_none());
        }

        async fn decline(&self, client: Client, ip: Ipv4Addr) {
            self.send(client, Some(T::Decline), |msg| {
                msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
            })
            .await;
        }

        async fn state(&self, ip: Ipv4Addr) -> Option<State> {
            self.leases.ip_mgr.get(ip.into()).await.unwrap()
        }

        /// Who has a lease of `ip`
        async fn leased_to(&self, ip: Ipv4Addr) -> Option<Vec<u8>> {
            match self.state(ip).await? {
                State::Leased(info) if info.expires_at() > SystemTime::now() => {
                    info.id().map(<[u8]>::to_vec)
                }
                _ => None,
            }
        }

        /// A lease of `Client(9)`, from before the address was reserved
        async fn lease_to_other(&self, ip: Ipv4Addr, expires_at: SystemTime) {
            self.lease_to(OTHER, ip, expires_at).await;
        }

        async fn lease_to(&self, id: &[u8], ip: Ipv4Addr, expires_at: SystemTime) {
            let network = self.leases.cfg.v4().network(ip).unwrap();
            self.leases
                .ip_mgr
                .try_lease(ip.into(), id, expires_at, network)
                .await
                .unwrap();
        }

        async fn dns_name(&self, ip: Ipv4Addr) -> Option<String> {
            let mgr = &self.leases.ip_mgr;
            let record = mgr.swap_dns_record(ip, None).await.unwrap();
            mgr.swap_dns_record(ip, record.clone()).await.unwrap();
            record.map(|record| record.name)
        }
    }

    fn acked(answer: &Option<Message>, ip: Ipv4Addr) -> bool {
        answer
            .as_ref()
            .is_some_and(|msg| msg.opts().has_msg_type(T::Ack) && msg.yiaddr() == ip)
    }

    fn naked(answer: &Option<Message>) -> bool {
        answer
            .as_ref()
            .is_some_and(|msg| msg.opts().has_msg_type(T::Nak))
    }

    /// What a relay agent adds to a message from a client on `port`.
    fn relayed(msg: &mut Message, port: &[u8]) {
        let mut info = v4::relay::RelayAgentInformation::default();
        info.insert(v4::relay::RelayInfo::AgentCircuitId(port.to_vec()));
        msg.opts_mut()
            .insert(DhcpOption::RelayAgentInformation(info));
    }

    /// A reservation for a client on `port`
    fn port_reservation(port: &[u8], ip: Ipv4Addr) -> RuntimeReservation {
        let port = [&[1, port.len() as u8], port].concat();
        let hex: String = port.iter().map(|byte| format!("{byte:02x}")).collect();
        let opts = format!(
            r#"{{ "options": {{ "values": {{ "82": {{ "type": "hex", "value": "{hex}" }} }} }} }}"#
        );
        RuntimeReservation::from_parts("v4", &ip.to_string(), None, None, &opts, None, None, None)
            .unwrap()
    }

    /// What the lease of an address reserved for the client is stored under.
    fn key(client: u8) -> Vec<u8> {
        reserved_key(&mac(client))
    }

    fn mac(client: u8) -> Vec<u8> {
        vec![2, 0, 0, 0, 0, client]
    }

    fn reservation(mac: &str, ip: Ipv4Addr) -> RuntimeReservation {
        RuntimeReservation {
            ip: ip.into(),
            prefix: None,
            network: None,
            match_: ResMatch::V4(Condition::Mac(mac.parse().unwrap())),
            options: Default::default(),
            class: None,
            lease_time: None,
        }
    }

    fn fqdn(name: &str) -> DhcpOption {
        DhcpOption::ClientFQDN(fqdn::ClientFQDN::new(
            fqdn::FqdnFlags::default().set_s(true),
            name.parse().unwrap(),
        ))
    }

    /// A client whose reservation matches on option 82 renews its lease without
    /// the option (RFC 3046 §2.2), with the options and the lease time of the
    /// reservation, and also releases it without.
    #[tokio::test]
    #[traced_test]
    async fn renewal_without_relay_info() -> Result<()> {
        for id in [None, Some(&b"\0os"[..])] {
            for runtime in [false, true] {
                let reservations = RuntimeReservations::new();
                let server = Server::new(YAML, new_test_store().await?, &reservations)?;
                let (port, ip) = if runtime {
                    let ip = Ipv4Addr::new(192, 168, 0, 210);
                    reservations.load([port_reservation(b"port 9", ip)]);
                    (&b"port 9"[..], ip)
                } else {
                    (PORT_7, BY_PORT)
                };
                let client = Client(5, id);
                server.lease_on(port, client, ip).await;
                let soon = SystemTime::now() + Duration::from_secs(60);
                server.end_lease(ip, soon).await;

                let ack = server.renewing(client, ip).await;
                assert!(acked(&ack, ip), "{id:?} {runtime}");
                let ack = ack.unwrap();
                let opts = ack.opts();
                let lease_time = match opts.get(OptionCode::AddressLeaseTime) {
                    Some(DhcpOption::AddressLeaseTime(time)) => *time,
                    opt => panic!("{opt:?}"),
                };
                let expected = if runtime { 86400 } else { 7200 };
                assert_eq!(lease_time, expected);
                assert!(opts.contains(OptionCode::Router));
                assert_eq!(opts.contains(OptionCode::DomainNameServer), !runtime);
                assert!(server.expires_at(ip).await > SystemTime::now() + HOUR);
                // later on, through the relay agent again
                let ack = server
                    .send(client, Some(T::Request), |msg| {
                        relayed(msg, port);
                        msg.set_ciaddr(ip);
                    })
                    .await;
                assert!(acked(&ack, ip));

                let other = Client(9, id.map(|_| &b"\0other"[..]));
                server.release(other, ip).await;
                assert!(server.leased_to(ip).await.is_some());
                server.release(client, ip).await;
                assert_eq!(server.leased_to(ip).await, None);
            }
        }
        Ok(())
    }

    /// Without option 82 only a running lease that was given out for this very
    /// reservation counts. Anyone else is refused, as for any reserved address.
    #[tokio::test]
    #[traced_test]
    async fn renewal_without_relay_info_needs_the_lease() -> Result<()> {
        let client = Client(5, None);
        // no entry at all, and one from before the reservation
        for older in [None, Some(HOUR)] {
            for id in [None, Some(&b"\0os"[..])] {
                let server = Server::start().await?;
                let client = Client(5, id);
                if let Some(left) = older {
                    let key = id.map_or_else(|| mac(5), <[u8]>::to_vec);
                    let end = SystemTime::now() + left;
                    server.lease_to(&key, BY_PORT, end).await;
                }
                assert!(naked(&server.renewing(client, BY_PORT).await));
                // with the option the client gets it, and then keeps it
                server.lease_on(PORT_7, client, BY_PORT).await;
                assert!(acked(&server.renewing(client, BY_PORT).await, BY_PORT));
            }
        }

        let server = Server::start().await?;
        let request = async |client, port: Option<&[u8]>, edit: fn(&mut Message)| {
            server
                .send(client, Some(T::Request), |msg| {
                    if let Some(port) = port {
                        relayed(msg, port);
                    }
                    edit(msg);
                })
                .await
        };
        let renew = |msg: &mut Message| {
            msg.set_ciaddr(BY_PORT);
        };
        // only an offer
        let offer = server
            .send(client, Some(T::Discover), |msg| relayed(msg, PORT_7))
            .await;
        assert_eq!(offer.unwrap().yiaddr(), BY_PORT);
        assert!(naked(&server.renewing(client, BY_PORT).await));

        server.lease_on(PORT_7, client, BY_PORT).await;
        let end = server.expires_at(BY_PORT).await;
        // another client, also one that calls itself by the key of the entry
        let port_key: &'static [u8] = server.leased_to(BY_PORT).await.unwrap().leak();
        for other in [
            Client(9, None),
            Client(9, Some(b"\0os")),
            Client(9, Some(port_key)),
        ] {
            assert!(naked(&server.renewing(other, BY_PORT).await));
            server.release(other, BY_PORT).await;
        }
        // the client itself on another port, with a reservation and without
        for port in [PORT_8, b"port 5"] {
            assert!(naked(&request(client, Some(port), renew).await));
        }
        // a new request, and not a renewal
        let selecting = |msg: &mut Message| {
            msg.opts_mut()
                .insert(DhcpOption::RequestedIpAddress(BY_PORT));
            msg.opts_mut()
                .insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
        };
        assert!(naked(&request(client, None, selecting).await));
        assert_eq!(server.leased_to(BY_PORT).await.as_deref(), Some(port_key));
        assert_eq!(server.expires_at(BY_PORT).await, end);

        // the lease has ended
        server.end_lease(BY_PORT, SystemTime::now() - HOUR).await;
        assert!(naked(&server.renewing(client, BY_PORT).await));
        Ok(())
    }

    /// The address is reserved for another port while the client has it.
    #[tokio::test]
    #[traced_test]
    async fn renewal_after_the_reservation_moved_to_another_port() -> Result<()> {
        let ip = Ipv4Addr::new(192, 168, 0, 131);
        let reservations = RuntimeReservations::new();
        let server = Server::new(YAML, new_test_store().await?, &reservations)?;
        reservations.load([port_reservation(b"port 1", ip)]);
        let client = Client(5, None);
        server.lease_on(b"port 1", client, ip).await;
        assert!(acked(&server.renewing(client, ip).await, ip));
        reservations.load([port_reservation(b"port 2", ip)]);
        assert!(naked(&server.renewing(client, ip).await));
        Ok(())
    }

    /// A client keeps its lease when the reservation is removed, or changed to its
    /// other identifier, whatever the reservation matched on (RFC 2131 §2.2).
    #[tokio::test]
    #[traced_test]
    async fn lease_outlives_the_reservation() -> Result<()> {
        const ID: &[u8] = b"\0os";
        let ip = Ipv4Addr::new(192, 168, 0, 131);
        let by_mac = || reservation("02:00:00:00:00:05", ip);
        let client = Client(5, Some(ID));
        for reserved in [by_mac(), port_reservation(b"port 1", ip)] {
            for init_reboot in [false, true] {
                let reservations = RuntimeReservations::new();
                let server = Server::new(YAML, new_test_store().await?, &reservations)?;
                reservations.load([reserved.clone()]);
                server.lease_on(b"port 1", client, ip).await;
                assert_ne!(server.leased_to(ip).await.as_deref(), Some(ID));

                reservations.load([]);
                let other = Client(9, Some(b"\0other"));
                assert!(naked(&server.renewing(other, ip).await));
                // for someone else: it is not extended
                reservations.load([reservation("02:00:00:00:00:06", ip)]);
                assert!(naked(&server.renewing(client, ip).await));

                reservations.load([]);
                let ack = server
                    .send(client, Some(T::Request), |msg| {
                        if init_reboot {
                            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                        } else {
                            msg.set_ciaddr(ip);
                        }
                    })
                    .await;
                assert!(acked(&ack, ip), "{reserved:?} {init_reboot}");
                // from now on as any lease from the pool
                assert_eq!(server.leased_to(ip).await.as_deref(), Some(ID));
                assert_eq!(server.offered(client).await, ip);
                assert!(acked(&server.renewing(client, ip).await, ip));
            }
        }

        // from one for the hardware address to one for the client identifier
        let server = Server::start().await?;
        let client = Client(5, Some(&[0, 0xaa, 0xbb, 0xcc]));
        let end = SystemTime::now() + HOUR;
        server.lease_to(&key(5), BY_CLIENT_ID, end).await;
        assert!(acked(
            &server.renewing(client, BY_CLIENT_ID).await,
            BY_CLIENT_ID
        ));
        Ok(())
    }

    /// A lease that is left from a removed reservation can be released.
    #[tokio::test]
    #[traced_test]
    async fn release_after_the_reservation_was_removed() -> Result<()> {
        let ip = Ipv4Addr::new(192, 168, 0, 131);
        let client = Client(5, Some(b"\0os"));
        let reservations = RuntimeReservations::new();
        let server = Server::new(YAML, new_test_store().await?, &reservations)?;
        reservations.load([reservation("02:00:00:00:00:05", ip)]);
        assert!(acked(&server.selecting(client, ip).await, ip));
        reservations.load([]);
        server.release(Client(9, None), ip).await;
        assert!(server.leased_to(ip).await.is_some());
        server.release(client, ip).await;
        assert_eq!(server.leased_to(ip).await, None);
        Ok(())
    }

    /// With BOOTP a reservation that matches on an option other than the client
    /// identifier holds the address for its lease time, and the client gets the
    /// same address at every boot, also after that.
    #[tokio::test]
    #[traced_test]
    async fn bootp_with_a_reservation_for_an_option() -> Result<()> {
        type Edit = fn(&mut Message);
        let host_name: Edit = |msg| {
            msg.opts_mut()
                .insert(DhcpOption::Hostname(b"printer".to_vec()));
        };
        let port: Edit = |msg| relayed(msg, PORT_7);
        for (ip, edit) in [(BY_HOST_NAME, host_name), (BY_PORT, port)] {
            let server = Server::start().await?;
            let client = Client(5, None);
            for _ in 0..2 {
                let reply = server.send(client, None, edit).await.unwrap();
                assert_eq!(reply.yiaddr(), ip);
                assert!(!reply.opts().contains(OptionCode::AddressLeaseTime));
                let left = server
                    .expires_at(ip)
                    .await
                    .duration_since(SystemTime::now())?;
                assert!(left > HOUR && left <= 2 * HOUR, "{left:?}");
                // again before the entry has expired
                let reply = server.send(client, None, edit).await.unwrap();
                assert_eq!(reply.yiaddr(), ip);

                server.end_lease(ip, SystemTime::now() - HOUR).await;
                // nobody else can get it in between
                assert_ne!(server.offered(Client(9, None)).await, ip);
                assert!(naked(&server.selecting(Client(9, None), ip).await));
            }
        }
        // of several options only the first counts, here the host name
        let server = Server::start().await?;
        let ip = Ipv4Addr::new(192, 168, 0, 211);
        let options = r#"{ "options": { "values": {
            "12": { "type": "str", "value": "scanner" },
            "61": { "type": "hex", "value": "00aabbdd" } } } }"#;
        server
            .leases
            .reservations
            .load([RuntimeReservation::from_parts(
                "v4",
                &ip.to_string(),
                None,
                None,
                options,
                None,
                None,
                Some(7200),
            )?]);
        let reply = server
            .send(Client(5, None), None, |msg| {
                msg.opts_mut()
                    .insert(DhcpOption::Hostname(b"scanner".to_vec()));
            })
            .await
            .unwrap();
        assert_eq!(reply.yiaddr(), ip);
        assert!(server.expires_at(ip).await <= SystemTime::now() + 2 * HOUR);

        // a client's own reservation is held for good
        let server = Server::start().await?;
        let by_client_id = Client(5, Some(&[0, 0xaa, 0xbb, 0xcc]));
        for (client, ip) in [(Client(1, None), RESERVED), (by_client_id, BY_CLIENT_ID)] {
            let reply = server.send(client, None, |_| {}).await.unwrap();
            assert_eq!(reply.yiaddr(), ip);
            assert!(server.expires_at(ip).await > SystemTime::now() + BOOTP_TIME / 2);
        }
        Ok(())
    }

    /// Without a domain a partial name can't be completed, so it is not registered
    /// and the client is told so (RFC 4702 §2.3, §4).
    #[tokio::test]
    #[traced_test]
    async fn partial_name_without_a_domain_is_not_registered() -> Result<()> {
        let with_domain = YAML.replace(
            "options: { values: { 3:",
            "options: { values: { 15: { type: str, value: example.com }, 3:",
        );
        for (yaml, registered) in [
            (YAML, None),
            (with_domain.as_str(), Some("printer.example.com.")),
        ] {
            let server = Server::new(yaml, new_test_store().await?, &RuntimeReservations::new())?;
            // in the pool, and reserved
            for (client, ip) in [
                (Client(9, None), Ipv4Addr::new(192, 168, 0, 110)),
                (Client(1, None), RESERVED),
            ] {
                let ack = server
                    .send(client, Some(T::Request), |msg| {
                        msg.opts_mut().insert(fqdn("printer"));
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                        msg.opts_mut()
                            .insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
                    })
                    .await;
                assert!(acked(&ack, ip));
                let ack = ack.unwrap();
                let Some(DhcpOption::ClientFQDN(answer)) = ack.opts().get(OptionCode::ClientFQDN)
                else {
                    panic!("no option 81");
                };
                let flags = answer.flags();
                assert_eq!(
                    (flags.s(), flags.n()),
                    (registered.is_some(), registered.is_none())
                );
                assert_eq!(server.dns_name(ip).await.as_deref(), registered);
            }
        }
        Ok(())
    }

    /// A client that sends a client identifier and one that doesn't are different
    /// clients, also with the same hardware address (RFC 2131 §4.2): neither gets,
    /// extends or ends the other's lease from the pool.
    #[tokio::test]
    #[traced_test]
    async fn lease_belongs_to_the_client_with_that_identifier() -> Result<()> {
        let ip = Ipv4Addr::new(192, 168, 0, 131);
        let (plain, with_id) = (Client(5, None), Client(5, Some(b"\0os")));
        for (holder, other, id) in [(plain, with_id, mac(5)), (with_id, plain, b"\0os".to_vec())] {
            let reservations = RuntimeReservations::new();
            let server = Server::new(YAML, new_test_store().await?, &reservations)?;
            assert!(acked(&server.selecting(holder, ip).await, ip));
            let end = server.expires_at(ip).await;
            // for the pool address, and once it is reserved for the hardware address
            for reserved in [vec![], vec![reservation("02:00:00:00:00:05", ip)]] {
                reservations.load(reserved);
                assert!(naked(&server.renewing(other, ip).await));
                assert!(naked(&server.selecting(other, ip).await));
                let init_reboot = server
                    .send(other, Some(T::Request), |msg| {
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    })
                    .await;
                assert!(!acked(&init_reboot, ip));
                assert_ne!(server.offered(other).await, ip);
                assert_ne!(server.send(other, None, |_| {}).await.unwrap().yiaddr(), ip);
                server.release(other, ip).await;
                server.decline(other, ip).await;
                assert_eq!(server.leased_to(ip).await.as_ref(), Some(&id));
                assert_eq!(server.expires_at(ip).await, end);
            }
            // the holder gets the reservation, and from then on they share it
            for client in [holder, other, holder] {
                assert_eq!(server.offered(client).await, ip);
                assert!(acked(&server.renewing(client, ip).await, ip));
                assert_eq!(server.leased_to(ip).await, Some(key(5)));
            }
        }
        Ok(())
    }

    /// A client without a client identifier is offered the address it has when the
    /// reservation is removed (RFC 2131 §4.3.1).
    #[tokio::test]
    #[traced_test]
    async fn current_address_after_the_reservation_was_removed() -> Result<()> {
        let ip = Ipv4Addr::new(192, 168, 0, 131);
        let client = Client(5, None);
        for bootp in [false, true] {
            let reservations = RuntimeReservations::new();
            let server = Server::new(YAML, new_test_store().await?, &reservations)?;
            reservations.load([reservation("02:00:00:00:00:05", ip)]);
            let msg_type = (!bootp).then_some(T::Discover);
            if bootp {
                let reply = server.send(client, None, |_| {}).await.unwrap();
                assert_eq!(reply.yiaddr(), ip);
            } else {
                assert!(acked(&server.selecting(client, ip).await, ip));
            }
            reservations.load([]);
            let reply = server.send(client, msg_type, |_| {}).await.unwrap();
            assert_eq!(reply.yiaddr(), ip);
            assert!(server.leased_to(ip).await.is_some());

            // another client on the hardware address may still use it
            let next = Ipv4Addr::new(192, 168, 0, 132);
            assert!(acked(&server.selecting(client, next).await, next));
            assert!(server.leased_to(ip).await.is_some());
        }
        Ok(())
    }

    /// A kind of reservation for [`SHARED_IP`]
    struct Kind {
        name: &'static str,
        matches: &'static str,
        class: Option<&'static str>,
        /// what a client adds to its messages to match, besides its identifiers
        edit: fn(&mut Message),
        /// what a client that has the address adds when it renews
        renew: fn(&mut Message),
    }

    const SHARED_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 131);
    const FOR_MAC: &str = r#"{ "chaddr": "02:00:00:00:00:05" }"#;
    const FOR_PORT_7: &str =
        r#"{ "options": { "values": { "82": { "type": "hex", "value": "0106706f72742037" } } } }"#;

    fn in_class(msg: &mut Message) {
        msg.opts_mut()
            .insert(DhcpOption::ClassIdentifier(b"fleet".to_vec()));
    }

    const KINDS: [Kind; 6] = [
        Kind {
            name: "chaddr",
            matches: FOR_MAC,
            class: None,
            edit: |_| {},
            renew: |_| {},
        },
        Kind {
            name: "chaddr with a class",
            matches: FOR_MAC,
            class: Some("fleet"),
            edit: in_class,
            renew: in_class,
        },
        Kind {
            name: "option 12",
            matches: r#"{ "options": { "values": { "12": { "type": "str", "value": "scanner" } } } }"#,
            class: None,
            edit: |msg| {
                msg.opts_mut()
                    .insert(DhcpOption::Hostname(b"scanner".to_vec()));
            },
            renew: |msg| {
                msg.opts_mut()
                    .insert(DhcpOption::Hostname(b"scanner".to_vec()));
            },
        },
        Kind {
            name: "option 61",
            matches: r#"{ "options": { "values": { "61": { "type": "hex", "value": "006f73" } } } }"#,
            class: None,
            edit: |_| {},
            renew: |_| {},
        },
        Kind {
            name: "option 82",
            matches: FOR_PORT_7,
            class: None,
            edit: |msg| relayed(msg, PORT_7),
            renew: |_| {},
        },
        Kind {
            name: "option 82 with a class",
            matches: FOR_PORT_7,
            class: Some("fleet"),
            edit: |msg| {
                relayed(msg, PORT_7);
                in_class(msg);
            },
            renew: in_class,
        },
    ];

    impl Kind {
        fn runtime(&self) -> RuntimeReservation {
            RuntimeReservation::from_parts(
                "v4",
                &SHARED_IP.to_string(),
                None,
                None,
                self.matches,
                None,
                self.class.map(str::to_owned),
                Some(7200),
            )
            .unwrap()
        }

        fn config(&self) -> String {
            let class = self
                .class
                .map(|class| format!("class: {class}, "))
                .unwrap_or_default();
            format!(
                "{YAML}                - {{ ip: {SHARED_IP}, {class}config: {{ lease_time: {{ default: 7200 }} }}, \
                 options: {{ values: {{}} }}, match: {} }}\n",
                self.matches
            )
        }
    }

    impl Server {
        /// Whatever `client` sends, it neither gets `ip` nor changes its entry.
        async fn keeps_off(
            &self,
            client: Client,
            ip: Ipv4Addr,
            edit: fn(&mut Message),
            what: &str,
        ) {
            let holder = self.leased_to(ip).await;
            let expires_at = self.expires_at(ip).await;
            assert!(holder.is_some(), "{what}");
            let server_id = || DhcpOption::ServerIdentifier([192, 168, 0, 1].into());
            type Step<'a> = (&'a str, Option<T>, Box<dyn Fn(&mut Message) + 'a>);
            let steps: [Step<'_>; 10] = [
                ("discover", Some(T::Discover), Box::new(|_| {})),
                (
                    "discover with the address",
                    Some(T::Discover),
                    Box::new(|msg| {
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    }),
                ),
                (
                    "rapid commit",
                    Some(T::Discover),
                    Box::new(|msg| {
                        msg.opts_mut().insert(DhcpOption::RapidCommit);
                    }),
                ),
                (
                    "selecting",
                    Some(T::Request),
                    Box::new(|msg| {
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                        msg.opts_mut().insert(server_id());
                    }),
                ),
                (
                    "init-reboot",
                    Some(T::Request),
                    Box::new(|msg| {
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    }),
                ),
                (
                    "renewing",
                    Some(T::Request),
                    Box::new(|msg| {
                        msg.set_ciaddr(ip);
                    }),
                ),
                ("bootp", None, Box::new(|_| {})),
                (
                    "release",
                    Some(T::Release),
                    Box::new(|msg| {
                        msg.set_ciaddr(ip);
                    }),
                ),
                (
                    "decline",
                    Some(T::Decline),
                    Box::new(|msg| {
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    }),
                ),
                ("discover again", Some(T::Discover), Box::new(|_| {})),
            ];
            for (step, msg_type, change) in steps {
                let answer = self
                    .send(client, msg_type, |msg| {
                        edit(msg);
                        change(msg);
                    })
                    .await;
                if let Some(answer) = &answer {
                    assert_ne!(answer.yiaddr(), ip, "{what}: {step}");
                }
                // it is served from the pool, and takes what it is offered
                if let Some(answer) = answer.filter(|msg| msg.opts().has_msg_type(T::Offer)) {
                    let pool = answer.yiaddr();
                    let ack = self
                        .send(client, Some(T::Request), |msg| {
                            edit(msg);
                            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(pool));
                            msg.opts_mut().insert(server_id());
                        })
                        .await;
                    // NAK if it could have its reserved address by now
                    assert!(acked(&ack, pool), "{what}: {step}");
                }
                assert_eq!(self.leased_to(ip).await, holder, "{what}: {step}");
                assert_eq!(self.expires_at(ip).await, expires_at, "{what}: {step}");
            }
        }
    }

    /// Two clients on one hardware address, one of which has a lease of a reserved
    /// address. The other can't get, extend, move or end it, with the reservation
    /// and after it was removed, whether or not it matches the reservation too. The
    /// exception is a reservation for the hardware address alone: they share it.
    #[tokio::test]
    #[traced_test]
    async fn reserved_lease_belongs_to_the_client_that_got_it() -> Result<()> {
        const OS: Option<&[u8]> = Some(b"\0os");
        for (kind, holder, other, runtime) in KINDS.iter().flat_map(|kind| {
            [(OS, None), (None, OS), (OS, Some(&b"\0other"[..]))]
                .into_iter()
                // the reservation on option 61 is for `OS`
                .filter(|(holder, _)| kind.name != "option 61" || *holder == OS)
                .flat_map(move |(holder, other)| {
                    [false, true].map(|runtime| (kind, holder, other, runtime))
                })
        }) {
            let what = format!("{}: {holder:?}, {other:?}, {runtime}", kind.name);
            let (holder, other) = (Client(5, holder), Client(5, other));
            let store = new_test_store().await?;
            let reservations = RuntimeReservations::new();
            let config = kind.config();
            let yaml = if runtime { YAML } else { &config };
            let mut server = Server::new(yaml, store.clone(), &reservations)?;
            if runtime {
                reservations.load([kind.runtime()]);
            }
            let offer = server.send(holder, Some(T::Discover), kind.edit).await;
            assert_eq!(offer.unwrap().yiaddr(), SHARED_IP, "{what}");
            let ack = server
                .send(holder, Some(T::Request), |msg| {
                    (kind.edit)(msg);
                    msg.opts_mut()
                        .insert(DhcpOption::RequestedIpAddress(SHARED_IP));
                    msg.opts_mut()
                        .insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
                })
                .await;
            assert!(acked(&ack, SHARED_IP), "{what}");
            let renew = async |server: &Server| {
                let ack = server
                    .send(holder, Some(T::Request), |msg| {
                        (kind.renew)(msg);
                        msg.set_ciaddr(SHARED_IP);
                    })
                    .await;
                acked(&ack, SHARED_IP)
            };
            assert!(renew(&server).await, "{what}");

            let shared = kind.name == "chaddr";
            if shared {
                for client in [other, holder] {
                    assert_eq!(server.offered(client).await, SHARED_IP);
                    assert!(acked(&server.renewing(client, SHARED_IP).await, SHARED_IP));
                }
            } else {
                for edit in [|_: &mut Message| {}, kind.edit] {
                    server.keeps_off(other, SHARED_IP, edit, &what).await;
                }
                assert!(renew(&server).await, "{what}");
            }

            // the reservation is removed
            if runtime {
                reservations.load([]);
            } else {
                server = Server::new(YAML, store, &reservations)?;
            }
            if !shared {
                for edit in [|_: &mut Message| {}, kind.edit] {
                    server.keeps_off(other, SHARED_IP, edit, &what).await;
                }
            }
            // the holder keeps it as a lease from the pool
            assert!(renew(&server).await, "{what}");
            for edit in [|_: &mut Message| {}, kind.edit] {
                server.keeps_off(other, SHARED_IP, edit, &what).await;
            }
            assert_eq!(server.offered(holder).await, SHARED_IP, "{what}");
            server.release(holder, SHARED_IP).await;
            assert_eq!(server.leased_to(SHARED_IP).await, None, "{what}");
        }
        Ok(())
    }

    /// The reservation gets a class, or loses it, while its lease runs. The client
    /// that has the lease keeps it, and one outside of the class doesn't end it.
    #[tokio::test]
    #[traced_test]
    async fn class_of_a_reservation_changes() -> Result<()> {
        const OS: Option<&[u8]> = Some(b"\0os");
        let [for_all, for_class, ..] = &KINDS;
        for (holder, other) in [(OS, None), (None, OS)] {
            let (holder, other) = (Client(5, holder), Client(5, other));
            let reservations = RuntimeReservations::new();
            let server = Server::new(YAML, new_test_store().await?, &reservations)?;
            let renew = async || {
                server
                    .send(holder, Some(T::Request), |msg| {
                        in_class(msg);
                        msg.set_ciaddr(SHARED_IP);
                    })
                    .await
            };
            reservations.load([for_all.runtime()]);
            assert!(acked(&server.selecting(holder, SHARED_IP).await, SHARED_IP));
            assert_eq!(server.leased_to(SHARED_IP).await, Some(key(5)));

            // the other one has to take an address from the pool
            reservations.load([for_class.runtime()]);
            let pool = server.offered(other).await;
            assert_ne!(pool, SHARED_IP);
            assert!(acked(&server.selecting(other, pool).await, pool));
            assert_eq!(server.leased_to(SHARED_IP).await, Some(key(5)));
            assert!(acked(&renew().await, SHARED_IP));
            let id = holder.1.map_or_else(|| mac(5), <[u8]>::to_vec);
            assert_eq!(server.leased_to(SHARED_IP).await, Some(id));
            server.keeps_off(other, SHARED_IP, |_| {}, "class").await;

            // they share it again once the one that has it has renewed
            reservations.load([for_all.runtime()]);
            assert_ne!(server.offered(other).await, SHARED_IP);
            assert!(acked(&renew().await, SHARED_IP));
            assert_eq!(server.leased_to(SHARED_IP).await, Some(key(5)));
            assert_eq!(server.offered(other).await, SHARED_IP);
        }
        Ok(())
    }

    /// Without the option, the renewal of an option 82 reservation with a class
    /// still needs the class.
    #[tokio::test]
    #[traced_test]
    async fn renewal_without_relay_info_needs_the_class() -> Result<()> {
        let [.., kind] = &KINDS;
        let reservations = RuntimeReservations::new();
        let server = Server::new(YAML, new_test_store().await?, &reservations)?;
        reservations.load([kind.runtime()]);
        let client = Client(5, None);
        let request = async |edit: fn(&mut Message)| {
            server
                .send(client, Some(T::Request), |msg| {
                    edit(msg);
                    msg.set_ciaddr(SHARED_IP);
                })
                .await
        };
        assert!(acked(&request(kind.edit).await, SHARED_IP));
        assert!(naked(&request(|_| {}).await));
        assert!(acked(&request(in_class).await, SHARED_IP));
        Ok(())
    }

    /// The flags of option 81 in the reply, for each kind of answer. O tells the
    /// client that the server did not follow its S (RFC 4702 §2.1).
    #[tokio::test]
    #[traced_test]
    async fn fqdn_flags_of_the_reply() -> Result<()> {
        const DDNS: &str = "ddns: { forward: [], reverse: [], tsig_keys: {} }";
        let with = |setting: &str| {
            assert!(YAML.contains(DDNS));
            YAML.replace(
                DDNS,
                &DDNS.replace("{ forward", &format!("{{ {setting}forward")),
            )
        };
        let no_ddns = YAML.replace(DDNS, "");
        let disabled = with("enable_updates: false, ");
        let enabled = with("");
        let overriding = with("override_client_updates: true, override_no_updates: true, ");
        let full = "pc1.example.com.";
        // S = 1, O = 2, E = 4, N = 8
        for (yaml, name, sent, expected) in [
            (&no_ddns, full, 0x05, 0x0e),
            (&no_ddns, full, 0x01, 0x0a),
            (&no_ddns, full, 0x04, 0x0c),
            (&no_ddns, full, 0x0c, 0x0c),
            (&disabled, full, 0x05, 0x0e),
            (&disabled, full, 0x04, 0x0c),
            // names that are not registered
            (&enabled, "wpad.example.com.", 0x05, 0x0e),
            (&enabled, "wpad.example.com.", 0x04, 0x0c),
            (&enabled, "pc1", 0x05, 0x0e),
            (&enabled, "", 0x05, 0x0e),
            // as the client wants
            (&enabled, full, 0x05, 0x05),
            (&enabled, full, 0x04, 0x04),
            (&enabled, full, 0x0c, 0x0c),
            // the server registers it all the same
            (&overriding, full, 0x04, 0x07),
            (&overriding, full, 0x0c, 0x07),
        ] {
            let server = Server::new(yaml, new_test_store().await?, &RuntimeReservations::new())?;
            // in the pool, and reserved
            for (client, ip) in [
                (Client(9, None), Ipv4Addr::new(192, 168, 0, 110)),
                (Client(1, None), RESERVED),
            ] {
                let ack = server
                    .send(client, Some(T::Request), |msg| {
                        msg.opts_mut()
                            .insert(DhcpOption::ClientFQDN(fqdn::ClientFQDN::new(
                                fqdn::FqdnFlags::from(sent),
                                name.parse().unwrap(),
                            )));
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                        msg.opts_mut()
                            .insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
                    })
                    .await;
                assert!(acked(&ack, ip));
                let opts = ack.unwrap().opts().clone();
                let Some(DhcpOption::ClientFQDN(answer)) = opts.get(OptionCode::ClientFQDN) else {
                    panic!("no option 81");
                };
                let flags = u8::from(answer.flags());
                assert_eq!(flags, expected, "{name:?} {sent:#04x} {flags:#04x}");
            }
        }
        Ok(())
    }

    /// The offer and the lease of a reserved address are stored, inside and
    /// outside the ranges, and the client gets the options of the reservation.
    #[tokio::test]
    #[traced_test]
    async fn reserved_grant_is_stored() -> Result<()> {
        let server = Server::start().await?;
        for (id, ip) in [(1, RESERVED), (2, OUTSIDE)] {
            let client = Client(id, None);
            assert_eq!(server.offered(client).await, ip);
            let State::Reserved(offer) = server.state(ip).await.unwrap() else {
                panic!("not an offer");
            };
            assert_eq!(offer.id(), Some(&key(id)[..]));
            assert!(offer.expires_at() <= SystemTime::now() + OFFER_TIME);

            let ack = server.selecting(client, ip).await;
            assert!(acked(&ack, ip));
            let ack = ack.unwrap();
            assert_eq!(
                ack.opts().get(OptionCode::AddressLeaseTime),
                Some(&DhcpOption::AddressLeaseTime(7200))
            );
            assert_eq!(
                ack.opts().get(OptionCode::Router),
                Some(&DhcpOption::Router(vec![[192, 168, 0, 254].into()]))
            );
            assert_eq!(
                ack.opts().get(OptionCode::DomainNameServer).is_some(),
                ip == RESERVED
            );
            assert_eq!(server.leased_to(ip).await, Some(key(id)));
            let expires_at = server.state(ip).await.unwrap().into().expires_at();
            assert!(expires_at > SystemTime::now() + 2 * HOUR - Duration::from_secs(10));

            // a DISCOVER leaves the lease as it is
            assert_eq!(server.offered(client).await, ip);
            assert_eq!(server.leased_to(ip).await, Some(key(id)));
            let after = server.state(ip).await.unwrap().into().expires_at();
            assert_eq!(after, expires_at);
        }
        Ok(())
    }

    /// The lease of a client that asks again is only extended if it would end
    /// before the REQUEST.
    #[tokio::test]
    #[traced_test]
    async fn offered_lease_lasts_until_the_request() -> Result<()> {
        let server = Server::start().await?;
        let soon = SystemTime::now() + Duration::from_secs(20);
        server.lease_to(&mac(1), RESERVED, soon).await;
        assert_eq!(server.offered(Client(1, None)).await, RESERVED);
        assert_eq!(server.leased_to(RESERVED).await, Some(mac(1)));
        let expires_at = server.state(RESERVED).await.unwrap().into().expires_at();
        assert!(expires_at > soon + Duration::from_secs(30));
        Ok(())
    }

    /// The client's lease was not found, but it is there by the time the reserved
    /// address is claimed for the offer. It stays as it is, whichever identifier it
    /// is under, until the REQUEST.
    #[tokio::test]
    #[traced_test]
    async fn offer_of_a_reserved_address_keeps_the_lease() -> Result<()> {
        let client = Client(1, None);
        for owner in [key(1), mac(1)] {
            let server = Server::start().await?;
            let network = server.leases.cfg.v4().network(RESERVED).unwrap();
            let res = network.get_reservations().find(|res| res.ip() == RESERVED);
            let ids = ClientIds {
                client_id: mac(1),
                chaddr: mac(1),
            };
            let reserved = ReservedClient::new(res.unwrap(), &ids);
            let addr = Ipv4Addr::new(192, 168, 0, 1);
            let ctx = blank_ctx((addr, 67).into(), addr, addr, T::Discover)?;

            server
                .lease_to(&owner, RESERVED, SystemTime::now() + HOUR)
                .await;
            let before = server.state(RESERVED).await;
            let claimed = server
                .leases
                .claim_reserved(&ctx, &reserved, network, Grant::Offer, None)
                .await?;
            assert!(claimed);
            assert_eq!(server.state(RESERVED).await, before);
            assert_eq!(server.leased_to(RESERVED).await, Some(owner));

            assert!(acked(&server.selecting(client, RESERVED).await, RESERVED));
            assert_eq!(server.leased_to(RESERVED).await, Some(key(1)));
        }
        Ok(())
    }

    /// A client's DISCOVER that is handled at the same time as its REQUEST doesn't
    /// change the lease it gets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn discover_and_request_at_once() -> Result<()> {
        let pool = Ipv4Addr::new(192, 168, 0, 100);
        let soon = Duration::from_secs(20);
        // with a reservation and without
        for (client, ip, lease) in [
            (Client(1, None), RESERVED, 2 * HOUR),
            (Client(9, None), pool, HOUR),
        ] {
            let store = new_test_store().await?;
            let server = Server::new(YAML, store.clone(), &RuntimeReservations::new())?;
            let server = Arc::new(server);
            // a new lease, and one that is about to end
            for (round, renewed) in (0..20).flat_map(|n| [(n, false), (n, true)]) {
                let what = format!("{ip}, round {round}, renewed: {renewed}");
                for entry in store.select_all().await? {
                    store.delete(entry.as_ref().ip()).await?;
                }
                if renewed {
                    let id = if ip == RESERVED { key(1) } else { mac(9) };
                    server.lease_to(&id, ip, SystemTime::now() + soon).await;
                }
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let discover = {
                    let (server, barrier) = (Arc::clone(&server), Arc::clone(&barrier));
                    tokio::spawn(async move {
                        barrier.wait().await;
                        server.discover(client).await
                    })
                };
                let request = {
                    let server = Arc::clone(&server);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        server.selecting(client, ip).await
                    })
                };
                discover.await?;
                let mut ack = request.await?;
                // one that isn't answered, because both added the same entry, is
                // sent again
                if ack.is_none() {
                    ack = server.selecting(client, ip).await;
                }
                assert!(acked(&ack, ip), "{what}: {ack:?}");
                assert!(server.leased_to(ip).await.is_some(), "{what}");
                let left = server
                    .expires_at(ip)
                    .await
                    .duration_since(SystemTime::now())?;
                assert!(left > lease - Duration::from_secs(10), "{what}: {left:?}");
                assert!(acked(&server.renewing(client, ip).await, ip), "{what}");
            }
        }
        Ok(())
    }

    /// While another client has a lease of it, a reserved address is neither
    /// offered nor acknowledged; the client gets it when that lease has ended.
    #[tokio::test]
    #[traced_test]
    async fn reserved_address_waits_for_the_current_lease() -> Result<()> {
        let server = Server::start().await?;
        let (client, other) = (Client(1, None), Client(9, None));
        server
            .lease_to_other(RESERVED, SystemTime::now() + HOUR)
            .await;

        let pool = server.offered(client).await;
        assert_ne!(pool, RESERVED);
        for answer in [
            server.selecting(client, RESERVED).await,
            server.renewing(client, RESERVED).await,
            server
                .send(client, Some(T::Request), |msg| {
                    msg.opts_mut()
                        .insert(DhcpOption::RequestedIpAddress(RESERVED));
                })
                .await,
        ] {
            assert!(naked(&answer));
        }
        let rapid = server
            .send(client, Some(T::Discover), |msg| {
                msg.opts_mut().insert(DhcpOption::RapidCommit);
            })
            .await;
        assert!(acked(&rapid, pool));
        let bootp = server.send(client, None, |_| {}).await.unwrap();
        assert_eq!(bootp.yiaddr(), pool);
        assert!(acked(&server.selecting(client, pool).await, pool));
        assert!(acked(&server.renewing(client, pool).await, pool));
        assert_eq!(server.leased_to(RESERVED).await, Some(OTHER.to_vec()));

        // the other client has to move, which ends its lease
        assert!(naked(&server.renewing(other, RESERVED).await));
        let moved = server.offered(other).await;
        assert!(acked(&server.selecting(other, moved).await, moved));

        // and then the client is sent to its reserved address
        assert!(naked(&server.renewing(client, pool).await));
        assert_eq!(server.offered(client).await, RESERVED);
        assert!(acked(&server.selecting(client, RESERVED).await, RESERVED));
        assert_eq!(server.leased_to(RESERVED).await, Some(key(1)));
        assert_eq!(server.leased_to(pool).await, None);
        Ok(())
    }

    /// Nothing to fall back on: no response, instead of a leased address.
    #[tokio::test]
    #[traced_test]
    async fn network_without_ranges() -> Result<()> {
        let mut yaml = YAML.to_owned();
        let ranges =
            yaml.find("            ranges:").unwrap()..yaml.find("            reser").unwrap();
        yaml.replace_range(ranges, "");
        let server = Server::new(&yaml, new_test_store().await?, &RuntimeReservations::new())?;
        let client = Client(1, None);
        server
            .lease_to_other(RESERVED, SystemTime::now() + HOUR)
            .await;
        assert!(server.discover(client).await.is_none());
        assert!(server.send(client, None, |_| {}).await.is_none());
        assert!(naked(&server.selecting(client, RESERVED).await));

        server.release(Client(9, None), RESERVED).await;
        assert_eq!(server.offered(client).await, RESERVED);
        assert!(acked(&server.selecting(client, RESERVED).await, RESERVED));
        Ok(())
    }

    /// A client that uses its reserved address without an entry in storage, or
    /// next to an expired one of another client, keeps it, whatever it sends.
    #[tokio::test]
    #[traced_test]
    async fn address_in_use_before_it_was_stored() -> Result<()> {
        let client = Client(2, Some(b"\x01os"));
        for expired_entry in [false, true] {
            for state in [
                "renewing",
                "rebinding",
                "init-reboot",
                "selecting",
                "ciaddr",
            ] {
                let server = Server::start().await?;
                if expired_entry {
                    server
                        .lease_to_other(OUTSIDE, SystemTime::now() - HOUR)
                        .await;
                }
                let requested = DhcpOption::RequestedIpAddress(OUTSIDE);
                let server_id = DhcpOption::ServerIdentifier([192, 168, 0, 1].into());
                let ack = server
                    .send(client, Some(T::Request), |msg| match state {
                        "init-reboot" => {
                            msg.opts_mut().insert(requested);
                        }
                        "selecting" => {
                            msg.opts_mut().insert(requested);
                            msg.opts_mut().insert(server_id);
                        }
                        // a renewal that names the server, which it shouldn't
                        "ciaddr" => {
                            msg.set_ciaddr(OUTSIDE);
                            msg.opts_mut().insert(server_id);
                        }
                        _ => {
                            msg.set_ciaddr(OUTSIDE);
                        }
                    })
                    .await;
                assert!(acked(&ack, OUTSIDE), "{state}");
                assert_eq!(server.leased_to(OUTSIDE).await, Some(key(2)), "{state}");
                assert!(acked(&server.renewing(client, OUTSIDE).await, OUTSIDE));
            }
        }
        Ok(())
    }

    /// Boot firmware and the operating system send different client identifiers.
    /// A lease from before the reservation, under one of them, is taken over.
    #[tokio::test]
    #[traced_test]
    async fn one_hardware_address_with_several_client_ids() -> Result<()> {
        let server = Server::start().await?;
        let (firmware, os) = (Client(1, Some(b"\0firmware")), Client(1, Some(b"\0os")));
        server
            .lease_to(b"\0os", RESERVED, SystemTime::now() + HOUR)
            .await;
        // offering it changes nothing
        assert_eq!(server.offered(os).await, RESERVED);
        assert_eq!(server.leased_to(RESERVED).await, Some(b"\0os".to_vec()));
        assert!(acked(&server.renewing(os, RESERVED).await, RESERVED));
        assert_eq!(server.leased_to(RESERVED).await, Some(key(1)));

        for client in [firmware, os, Client(1, None), firmware] {
            assert_eq!(server.offered(client).await, RESERVED);
            assert!(acked(&server.selecting(client, RESERVED).await, RESERVED));
        }
        Ok(())
    }

    /// A reservation for a client identifier follows it to another interface.
    #[tokio::test]
    #[traced_test]
    async fn reservation_for_a_client_id() -> Result<()> {
        const ID: &[u8] = &[0, 0xaa, 0xbb, 0xcc];
        let server = Server::start().await?;
        for interface in [7, 8] {
            let client = Client(interface, Some(ID));
            assert_eq!(server.offered(client).await, BY_CLIENT_ID);
            assert!(acked(
                &server.selecting(client, BY_CLIENT_ID).await,
                BY_CLIENT_ID
            ));
            assert_eq!(server.leased_to(BY_CLIENT_ID).await, Some(ID.to_vec()));
        }
        // without the identifier it is another client
        assert_ne!(server.offered(Client(8, None)).await, BY_CLIENT_ID);
        assert_eq!(server.leased_to(BY_CLIENT_ID).await, Some(ID.to_vec()));
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn rapid_commit_and_bootp_store_a_lease() -> Result<()> {
        let server = Server::start().await?;
        let client = Client(1, None);
        let ack = server
            .send(client, Some(T::Discover), |msg| {
                msg.opts_mut().insert(DhcpOption::RapidCommit);
            })
            .await;
        assert!(acked(&ack, RESERVED));
        assert_eq!(server.leased_to(RESERVED).await, Some(key(1)));
        let expires_at = server.state(RESERVED).await.unwrap().into().expires_at();
        assert!(expires_at > SystemTime::now() + HOUR);

        let reply = server.send(client, None, |_| {}).await.unwrap();
        assert_eq!(reply.yiaddr(), RESERVED);
        for code in [OptionCode::MessageType, OptionCode::AddressLeaseTime] {
            assert!(reply.opts().get(code).is_none());
        }
        assert_eq!(server.leased_to(RESERVED).await, Some(key(1)));
        let expires_at = server.state(RESERVED).await.unwrap().into().expires_at();
        assert!(expires_at > SystemTime::now() + BOOTP_TIME / 2);
        Ok(())
    }

    /// The lease time that the client is told
    fn lease_time(answer: &Option<Message>) -> Duration {
        let opts = answer.as_ref().expect("an answer").opts();
        match opts.get(OptionCode::AddressLeaseTime) {
            Some(DhcpOption::AddressLeaseTime(time)) => Duration::from_secs((*time).into()),
            opt => panic!("{opt:?}"),
        }
    }

    /// A client that is given a shorter lease is told so. In storage the lease keeps its
    /// end, since the client may still rely on it (RFC 2131 §3.2, §3.7).
    #[tokio::test]
    #[traced_test]
    async fn shorter_renewal_keeps_the_stored_end() -> Result<()> {
        type Form = fn(&mut Message, Ipv4Addr);
        const SHORT: Duration = Duration::from_secs(600);
        let messages: [(&str, T, Form); 4] = [
            ("renewal", T::Request, |msg, ip| {
                msg.set_ciaddr(ip);
            }),
            ("reboot", T::Request, |msg, ip| {
                msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
            }),
            ("selecting", T::Request, |msg, ip| {
                msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                msg.opts_mut().insert(server_id());
            }),
            ("rapid commit", T::Discover, |msg, _| {
                msg.opts_mut().insert(DhcpOption::RapidCommit);
            }),
        ];
        for asks in [false, true] {
            let (one, two) = if asks {
                ("default: 3600, min: 600", "default: 7200, min: 600")
            } else {
                ("default: 600", "default: 600")
            };
            let yaml = YAML
                .replace("default: 3600", one)
                .replace("default: 7200", two);
            let (store, reservations) = (new_test_store().await?, RuntimeReservations::new());
            let long = Server::new(YAML, store.clone(), &reservations)?;
            let short = Server::new(&yaml, store, &reservations)?;
            for (n, Routed { client, ip, edit }) in routed_clients().into_iter().enumerate() {
                for (message, msg_type, form) in messages {
                    // without option 82 only a renewal is for the reserved address
                    if n == 4 && message != "renewal" {
                        continue;
                    }
                    let what = format!("{message} {n} {asks}");
                    let ack = long
                        .send(client, Some(T::Request), |msg| {
                            if ip == BY_PORT {
                                relayed(msg, PORT_7);
                            }
                            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                            msg.opts_mut().insert(server_id());
                        })
                        .await;
                    assert!(acked(&ack, ip), "{what}");
                    let (owner, end) = (long.leased_to(ip).await, long.expires_at(ip).await);
                    assert!(end > SystemTime::now() + HOUR / 2, "{what}");

                    let ack = short
                        .send(client, Some(msg_type), |msg| {
                            edit(msg);
                            form(msg, ip);
                            if asks {
                                msg.opts_mut().insert(DhcpOption::AddressLeaseTime(600));
                            }
                        })
                        .await;
                    assert!(acked(&ack, ip), "{what}");
                    assert_eq!(lease_time(&ack), SHORT, "{what}");
                    assert_eq!(short.expires_at(ip).await, end, "{what}");
                    assert_eq!(short.leased_to(ip).await, owner, "{what}");
                    let other = short.selecting(Client(8, None), ip).await;
                    assert!(naked(&other), "{what}");

                    // a renewal, also from the renew cache, promises no more than is stored
                    for server in [&short, &long] {
                        let asked = SystemTime::now();
                        let ack = server
                            .send(client, Some(T::Request), |msg| {
                                edit(msg);
                                msg.set_ciaddr(ip);
                            })
                            .await;
                        assert!(acked(&ack, ip), "{what}");
                        // stored in whole seconds, rounded down; told to the nearest second
                        let stored = server.expires_at(ip).await + Duration::from_millis(1500);
                        assert!(asked + lease_time(&ack) <= stored, "{what}");
                    }
                    let release = short.send(client, Some(T::Release), |msg| {
                        edit(msg);
                        msg.set_ciaddr(ip);
                    });
                    assert!(release.await.is_none(), "{what}");
                    assert_eq!(short.leased_to(ip).await, None, "{what}");
                }
            }
        }
        Ok(())
    }

    /// A BOOTP entry lasts for years, but not once the client has a DHCP lease.
    #[tokio::test]
    #[traced_test]
    async fn dhcp_lease_replaces_a_bootp_entry() -> Result<()> {
        let server = Server::start().await?;
        // from the pool and with a reservation
        for client in [Client(9, None), Client(1, None)] {
            let reply = server.send(client, None, |_| {}).await;
            let ip = reply.expect("a reply").yiaddr();
            assert!(server.expires_at(ip).await > SystemTime::now() + BOOTP_TIME / 2);
            let ack = server.selecting(client, ip).await;
            assert!(acked(&ack, ip), "{ip}");
            let end = server.expires_at(ip).await;
            assert!(end <= SystemTime::now() + lease_time(&ack), "{ip}: {end:?}");
        }
        Ok(())
    }

    /// A DECLINE that names no address, or none that the client holds, gets no answer
    /// and is no error. Nothing changes in storage.
    #[tokio::test]
    #[traced_test]
    async fn decline_without_a_lease_changes_nothing() -> Result<()> {
        let leased = Ipv4Addr::new(192, 168, 0, 131);
        let free = Ipv4Addr::new(192, 168, 0, 132);
        let ended = Ipv4Addr::new(192, 168, 0, 133);
        let server = Server::start().await?;
        let client = Client(5, None);
        server
            .lease_to_other(leased, SystemTime::now() + HOUR)
            .await;
        server
            .lease_to_other(RESERVED, SystemTime::now() + HOUR)
            .await;
        // the client's own, which is still stored
        let past = SystemTime::now() - HOUR;
        server.lease_to(&mac(5), ended, past).await;
        let all = [leased, RESERVED, free, ended];
        let mut before = Vec::new();
        for ip in all {
            before.push(server.state(ip).await);
        }
        assert!(before[2].is_none() && before[3].is_some());

        for declined in [None].into_iter().chain(all.map(Some)) {
            let addr = Ipv4Addr::new(192, 168, 0, 1);
            let mut ctx = blank_ctx((addr, 67).into(), addr, addr, T::Decline)?;
            ctx.msg_mut().set_chaddr(&mac(client.0));
            if let Some(ip) = declined {
                let opts = ctx.msg_mut().opts_mut();
                opts.insert(DhcpOption::RequestedIpAddress(ip));
            }
            let action = server.leases.handle(&mut ctx).await?;
            assert_eq!(action, Action::NoResponse, "{declined:?}");
            for (ip, before) in all.into_iter().zip(&before) {
                assert_eq!(&server.state(ip).await, before, "{declined:?}");
            }
        }
        Ok(())
    }

    /// If storage fails, a DECLINE is an error.
    #[tokio::test]
    #[traced_test]
    async fn decline_reports_a_storage_failure() -> Result<()> {
        let store = new_test_store().await?;
        let server = Server::new(YAML, store.clone(), &RuntimeReservations::new())?;
        store.fail_for_test().await;
        let addr = Ipv4Addr::new(192, 168, 0, 1);
        let mut ctx = blank_ctx((addr, 67).into(), addr, addr, T::Decline)?;
        let opts = ctx.msg_mut().opts_mut();
        opts.insert(DhcpOption::RequestedIpAddress(RESERVED));
        assert!(server.leases.handle(&mut ctx).await.is_err());
        Ok(())
    }

    /// A declined address is not offered again until its probation has ended
    /// (RFC 2131 §4.3.3).
    #[tokio::test]
    #[traced_test]
    async fn declined_reserved_address_is_on_probation() -> Result<()> {
        // a lease from the pool, and one of the reserved address
        for id in [&b"\0os"[..], &key(1)] {
            let server = Server::start().await?;
            let client = Client(1, Some(b"\0os"));
            server
                .lease_to(id, RESERVED, SystemTime::now() + HOUR)
                .await;
            // not by another client
            server.decline(Client(9, None), RESERVED).await;
            assert_eq!(server.leased_to(RESERVED).await, Some(id.to_vec()));

            server.decline(client, RESERVED).await;
            let state = server.state(RESERVED).await;
            assert!(matches!(state, Some(State::Probated(_))), "{state:?}");
            assert!(logs_contain("client declined a reserved address"));
            let pool = server.offered(client).await;
            assert_ne!(pool, RESERVED);
            assert!(acked(&server.selecting(client, pool).await, pool));

            // stored in whole seconds
            tokio::time::sleep(Duration::from_millis(3100)).await;
            assert!(naked(&server.renewing(client, pool).await));
            assert_eq!(server.offered(client).await, RESERVED);
        }
        Ok(())
    }

    /// A client with a reservation can release that address and any other it has
    /// (RFC 2131 §4.3.4), but nobody else's.
    #[tokio::test]
    #[traced_test]
    async fn release_of_a_client_with_a_reservation() -> Result<()> {
        let server = Server::start().await?;
        let client = Client(1, Some(b"\0os"));
        let pool = Ipv4Addr::new(192, 168, 0, 110);
        let end = SystemTime::now() + HOUR;
        server.lease_to(&key(1), RESERVED, end).await;
        server.lease_to(b"\0os", pool, end).await;
        server.lease_to_other(OUTSIDE, end).await;

        for ip in [RESERVED, pool] {
            server.release(Client(9, None), ip).await;
            assert!(server.leased_to(ip).await.is_some());
            server.release(client, ip).await;
            assert_eq!(server.leased_to(ip).await, None);
        }
        server.release(client, OUTSIDE).await;
        assert_eq!(server.leased_to(OUTSIDE).await, Some(OTHER.to_vec()));
        Ok(())
    }

    /// An empty client identifier is not one that all its senders share.
    #[tokio::test]
    #[traced_test]
    async fn clients_with_an_empty_client_id_are_told_apart() -> Result<()> {
        let server = Server::start().await?;
        let (one, other) = (Client(8, Some(b"")), Client(9, Some(b"")));
        let ip = server.offered(one).await;
        assert!(acked(&server.selecting(one, ip).await, ip));
        assert_ne!(server.offered(other).await, ip);
        assert_eq!(server.leased_to(ip).await, Some(mac(8)));
        Ok(())
    }

    /// The ACK that confirms an OFFER has the full lease time, as the OFFER had (RFC
    /// 2131 §3.1 step 4). The renew cache is for renewals.
    #[tokio::test]
    #[traced_test]
    async fn renew_cache_is_not_for_selecting() -> Result<()> {
        let server = Server::start().await?;
        let client = Client(9, None);
        let lease_time = |answer: Option<Message>| match answer
            .expect("an answer")
            .opts()
            .get(OptionCode::AddressLeaseTime)
        {
            Some(DhcpOption::AddressLeaseTime(time)) => *time,
            opt => panic!("{opt:?}"),
        };
        let ip = server.offered(client).await;
        assert_eq!(lease_time(server.selecting(client, ip).await), 3600);
        server.end_lease(ip, SystemTime::now() + HOUR / 2).await;
        assert!(lease_time(server.renewing(client, ip).await) <= 1801);
        assert_eq!(lease_time(server.discover(client).await), 3600);
        assert_eq!(lease_time(server.selecting(client, ip).await), 3600);
        assert!(server.expires_at(ip).await > SystemTime::now() + HOUR / 2 + HOUR / 4);
        Ok(())
    }

    /// The name in DNS has the domain name that the client is told, also if that
    /// comes from its class (RFC 4702 §4).
    #[tokio::test]
    #[traced_test]
    async fn dns_name_has_the_domain_of_the_client_class() -> Result<()> {
        let domain =
            |name| format!("options: {{ values: {{ 15: {{ type: str, value: {name} }} }} }}");
        let yaml = YAML
            .replace(
                "== 'fleet'\", options: { values: {} }",
                &format!("== 'fleet'\", {}", domain("fleet.example.com")),
            )
            .replace(
                "options: { values: { 3: { type: ip, value: 192.168.0.254 } } }",
                &domain("example.com"),
            );
        let server = Server::new(&yaml, new_test_store().await?, &RuntimeReservations::new())?;
        let pool = Ipv4Addr::new(192, 168, 0, 110);
        // from the pool and with a reservation
        for (client, ip) in [(Client(9, None), pool), (Client(1, None), RESERVED)] {
            for (class, expected) in [
                (false, "lap1.example.com"),
                (true, "lap1.fleet.example.com"),
            ] {
                let ack = server
                    .send(client, Some(T::Request), |msg| {
                        let opts = msg.opts_mut();
                        opts.insert(DhcpOption::RequestedIpAddress(ip));
                        opts.insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
                        opts.insert(DhcpOption::Hostname(b"lap1".to_vec()));
                        if class {
                            in_class(msg);
                        }
                    })
                    .await;
                assert!(acked(&ack, ip));
                let ack = ack.unwrap();
                let told = ack.opts().get(OptionCode::DomainName);
                let Some(DhcpOption::DomainName(told)) = told else {
                    panic!("{told:?}");
                };
                assert_eq!(told[..], expected.as_bytes()["lap1.".len()..]);
                let name = server.dns_name(ip).await.expect("a name");
                assert_eq!(name.trim_end_matches('.'), expected);
            }
        }
        Ok(())
    }

    /// If storage fails nothing is known about the address: no OFFER, ACK or NAK.
    #[tokio::test]
    #[traced_test]
    async fn storage_failure_is_not_answered() -> Result<()> {
        let store = new_test_store().await?;
        let server = Server::new(YAML, store.clone(), &RuntimeReservations::new())?;
        store.fail_for_test().await;
        // with a reservation and without
        let pool = Ipv4Addr::new(192, 168, 0, 110);
        for (client, ips) in [
            (Client(1, None), vec![RESERVED, pool]),
            (Client(9, None), vec![pool]),
        ] {
            assert!(server.discover(client).await.is_none());
            assert!(server.send(client, None, |_| {}).await.is_none());
            for ip in ips {
                assert!(server.selecting(client, ip).await.is_none());
                assert!(server.renewing(client, ip).await.is_none());
            }
        }
        Ok(())
    }

    /// The reservation changes, or goes, after the OFFER.
    #[tokio::test]
    #[traced_test]
    async fn reservation_changes_between_offer_and_request() -> Result<()> {
        const NEXT: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 131);
        let first = Ipv4Addr::new(192, 168, 0, 130);
        let client = Client(5, Some(b"\0os"));
        let set = |store: &RuntimeReservations, ip| {
            store.load(vec![reservation("02:00:00:00:00:05", ip)]);
        };
        let reservations = RuntimeReservations::new();
        let server = Server::new(YAML, new_test_store().await?, &reservations)?;
        set(&reservations, first);
        assert_eq!(server.offered(client).await, first);
        set(&reservations, NEXT);
        assert!(naked(&server.selecting(client, first).await));
        assert_eq!(server.offered(client).await, NEXT);

        // removed: what was offered can't be confirmed, so the client starts over
        reservations.load(Vec::new());
        assert!(naked(&server.selecting(client, NEXT).await));
        let pool = server.offered(client).await;
        assert!(acked(&server.selecting(client, pool).await, pool));

        // removed while leased: nobody else gets it before the lease ends
        set(&reservations, NEXT);
        assert_eq!(server.offered(client).await, NEXT);
        assert!(acked(&server.selecting(client, NEXT).await, NEXT));
        reservations.load(Vec::new());
        let offer = server
            .send(Client(9, None), Some(T::Discover), |msg| {
                msg.opts_mut().insert(DhcpOption::RequestedIpAddress(NEXT));
            })
            .await
            .unwrap();
        assert_ne!(offer.yiaddr(), NEXT);
        assert!(naked(&server.selecting(Client(9, None), NEXT).await));
        assert_eq!(server.leased_to(NEXT).await, Some(key(5)));
        Ok(())
    }

    /// A reservation for a client class doesn't apply outside of it.
    #[tokio::test]
    #[traced_test]
    async fn reservation_for_a_client_class() -> Result<()> {
        let server = Server::start().await?;
        let client = Client(4, None);
        assert_ne!(server.offered(client).await, FOR_CLASS);
        assert!(naked(&server.selecting(client, FOR_CLASS).await));
        let offer = server
            .send(client, Some(T::Discover), |msg| {
                msg.opts_mut()
                    .insert(DhcpOption::ClassIdentifier(b"fleet".to_vec()));
            })
            .await
            .unwrap();
        assert_eq!(offer.yiaddr(), FOR_CLASS);
        Ok(())
    }

    /// The renew cache has no say once the client's address is reserved, for it
    /// or for another client.
    #[tokio::test]
    #[traced_test]
    async fn renew_cache_respects_reservations() -> Result<()> {
        let reservations = RuntimeReservations::new();
        let server = Server::new(YAML, new_test_store().await?, &reservations)?;
        let client = Client(5, None);
        let pool = server.offered(client).await;
        assert!(acked(&server.selecting(client, pool).await, pool));
        assert!(
            server.leases.cached_lease(&mac(5), pool).await?.is_some(),
            "cached"
        );
        // for another client
        reservations.load(vec![reservation("02:00:00:00:00:06", pool)]);
        assert!(naked(&server.renewing(client, pool).await));
        // the client has a reservation of its own
        reservations.load(vec![reservation(
            "02:00:00:00:00:05",
            Ipv4Addr::new(192, 168, 0, 140),
        )]);
        assert!(naked(&server.renewing(client, pool).await));
        Ok(())
    }

    /// The name of a client with a reservation is registered, in place of the
    /// one the address had before, and forgotten with the lease.
    #[tokio::test]
    #[traced_test]
    async fn reserved_client_is_registered_in_dns() -> Result<()> {
        let server = Server::start().await?;
        let (client, other) = (Client(5, Some(b"\0os")), Client(9, None));
        let reservations = &server.leases.reservations;
        let request = async |client, ip, name| {
            server
                .send(client, Some(T::Request), |msg| {
                    msg.opts_mut().insert(fqdn(name));
                    msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    msg.opts_mut()
                        .insert(DhcpOption::ServerIdentifier([192, 168, 0, 1].into()));
                })
                .await
        };
        let ip = Ipv4Addr::new(192, 168, 0, 130);
        let first = Ipv4Addr::new(192, 168, 0, 131);
        assert!(acked(&request(other, ip, "old.example.com.").await, ip));
        assert!(acked(
            &request(client, first, "printer.example.com.").await,
            first
        ));
        // ends without a release
        server.end_lease(ip, SystemTime::now() - HOUR).await;
        assert_eq!(server.dns_name(ip).await.unwrap(), "old.example.com.");

        reservations.load(vec![reservation("02:00:00:00:00:05", ip)]);
        let ack = request(client, ip, "printer.example.com.").await;
        assert!(acked(&ack, ip));
        let ack = ack.unwrap();
        // the reply says what was done with the name (RFC 4702 §4)
        let Some(DhcpOption::ClientFQDN(answer)) = ack.opts().get(OptionCode::ClientFQDN) else {
            panic!("no option 81");
        };
        assert!(answer.flags().s());
        assert_eq!(server.dns_name(ip).await.unwrap(), "printer.example.com.");
        assert_eq!(server.dns_name(first).await, None);

        server.release(client, ip).await;
        assert_eq!(server.dns_name(ip).await, None);

        // a BOOTP client is not registered, but takes over the address
        assert!(request(client, ip, "printer.example.com.").await.is_some());
        assert!(server.dns_name(ip).await.is_some());
        assert!(server.send(client, None, |_| {}).await.is_some());
        assert_eq!(server.dns_name(ip).await, None);
        Ok(())
    }

    /// Two servers and two interfaces with one reserved address: one lease.
    #[tokio::test]
    #[traced_test]
    async fn one_address_reserved_for_two_clients() -> Result<()> {
        let store = new_test_store().await?;
        let reservations = RuntimeReservations::new();
        reservations.load(vec![reservation("02:00:00:00:00:05", RESERVED)]);
        let servers = [
            Server::new(YAML, store.clone(), &reservations)?,
            Server::new(YAML, store, &reservations)?,
        ];
        let clients = [Client(1, None), Client(5, None)];
        for _ in 0..10 {
            let (first, second) = tokio::join!(
                servers[0].selecting(clients[0], RESERVED),
                servers[1].selecting(clients[1], RESERVED),
            );
            let won = [acked(&first, RESERVED), acked(&second, RESERVED)];
            assert_eq!(won.iter().filter(|won| **won).count(), 1);
            assert!(naked(&first) || naked(&second));
            let winner = clients[usize::from(won[1])];
            assert_eq!(servers[0].leased_to(RESERVED).await, Some(key(winner.0)));
            servers[0].release(winner, RESERVED).await;
        }
        Ok(())
    }

    /// Only an address that another client had before is probed, and only for a
    /// DISCOVER.
    #[tokio::test]
    #[traced_test]
    async fn recycled_reserved_address_is_probed() -> Result<()> {
        let ended = SystemTime::now() - HOUR;
        let client = Client(1, None);
        for (last, discover, answered) in [
            (None, true, true),
            (Some(mac(1)), true, true),
            (Some(OTHER.to_vec()), true, false),
            (Some(OTHER.to_vec()), false, true),
        ] {
            let server = Server::new(
                PROBED_YAML,
                new_test_store().await?,
                &RuntimeReservations::new(),
            )?;
            if let Some(id) = &last {
                server.lease_to(id, PROBED, ended).await;
            }
            let answer = if discover {
                server.discover(client).await
            } else {
                server.renewing(client, PROBED).await
            };
            assert_eq!(answer.is_some(), answered, "{last:?} {discover}");
            let state = server.state(PROBED).await;
            assert_eq!(matches!(state, Some(State::Probated(_))), !answered);
        }
        Ok(())
    }

    /// The reserved address is good for an offer if the client has a lease of it, under
    /// either identifier, and is probed otherwise. If the entry can't be read, that is
    /// an error and says nothing about the address.
    #[tokio::test]
    #[traced_test]
    async fn offered_reserved_address_is_probed_without_a_lease() -> Result<()> {
        const CLIENT_ID: &[u8] = b"\0os";
        let ids = ClientIds {
            client_id: CLIENT_ID.to_vec(),
            chaddr: mac(1),
        };
        let store = new_test_store().await?;
        let server = Server::new(PROBED_YAML, store.clone(), &RuntimeReservations::new())?;
        let network = server.leases.cfg.v4().network(PROBED).unwrap();
        let res = network.get_reservations().next().unwrap();
        let client = ReservedClient::new(res, &ids);
        let (now, key) = (SystemTime::now(), key(1));
        let (later, ended) = (now + HOUR, now - HOUR);
        let (offer, lease) = (IpState::Reserve, IpState::Lease);
        for (id, state, expires_at, grant, good) in [
            (&key[..], lease, later, Grant::Offer, true),
            (CLIENT_ID, lease, later, Grant::Offer, true),
            (OTHER, lease, later, Grant::Offer, false),
            (&key[..], offer, later, Grant::Offer, false),
            (&key[..], lease, ended, Grant::Offer, false),
            (&key[..], lease, later, Grant::Lease, false),
            (CLIENT_ID, lease, later, Grant::Lease, false),
        ] {
            let what = format!("{id:?} {state:?} {expires_at:?} {grant:?}");
            store.delete(PROBED.into()).await?;
            let subnet = network.subnet().into();
            store
                .insert(PROBED.into(), subnet, id, expires_at, Some(state))
                .await?;
            let before = server.state(PROBED).await;
            let got = server
                .leases
                .probe_reserved(&client, network, grant)
                .await?;
            assert_eq!(got, good, "{what}");
            let after = server.state(PROBED).await;
            if good {
                assert_eq!(after, before, "{what}");
            } else {
                assert!(
                    matches!(after, Some(State::Probated(_))),
                    "{what}: {after:?}"
                );
            }
        }
        // no entry, so nothing that could go on probation
        store.delete(PROBED.into()).await?;
        let probe = || server.leases.probe_reserved(&client, network, Grant::Offer);
        assert!(!probe().await?);

        store.fail_for_test().await;
        assert!(probe().await.is_err());
        Ok(())
    }

    /// INFORM asks for options only: the address is not claimed.
    #[tokio::test]
    #[traced_test]
    async fn inform_is_not_a_claim() -> Result<()> {
        let server = Server::start().await?;
        let ack = server
            .send(Client(1, None), Some(v4::MessageType::Inform), |msg| {
                msg.set_ciaddr(RESERVED);
            })
            .await
            .unwrap();
        assert!(ack.opts().has_msg_type(T::Ack));
        assert!(ack.opts().get(OptionCode::DomainNameServer).is_some());
        assert_eq!(server.state(RESERVED).await, None);
        Ok(())
    }

    /// `YAML` has 192.168.0.0/24, which is not on the link of the interface that the
    /// tests receive on, the loopback interface. 127.0.0.0/24 is.
    fn with_networks(authoritative: bool, key: &str) -> String {
        let network = |net: &str, probation: u32| {
            format!(
                "        {net}.0/24:
            authoritative: {authoritative}
            probation_period: {probation}
            ranges:
                - {{ start: {net}.100, end: {net}.150, config: {{ lease_time: {{ default: 3600 }} }}, options: {{ values: {{}} }} }}
"
            )
        };
        let others = [network("192.168.1", 100_000), network("127.0.0", 1_000)].concat();
        YAML.replacen("v4:\n", &format!("v4:\n    {key}\n"), 1)
            .replacen(
                "            server_id:",
                &format!("            authoritative: {authoritative}\n            server_id:"),
                1,
            )
            .replacen("    networks:\n", &format!("    networks:\n{others}"), 1)
    }

    const RELAY: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 1);
    const POOL: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 110);
    const NEXT_POOL: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 110);
    const ON_LINK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 110);

    fn subnet_selection(ip: [u8; 4]) -> DhcpOption {
        DhcpOption::SubnetSelection(ip.into())
    }

    fn server_id() -> DhcpOption {
        DhcpOption::ServerIdentifier(RELAY)
    }

    impl Server {
        /// The answer to a message from the relay agent at `giaddr`, or directly from
        /// the client if that is unspecified.
        async fn send_from(
            &self,
            giaddr: Ipv4Addr,
            client: Client,
            msg_type: T,
            edit: impl FnOnce(&mut Message),
        ) -> Option<Message> {
            self.send(client, Some(msg_type), |msg| {
                msg.set_giaddr(giaddr);
                edit(msg);
            })
            .await
        }

        /// The answer to a renewal of `ip` that goes past the relay agent.
        async fn renewing_directly(
            &self,
            client: Client,
            ip: Ipv4Addr,
            edit: impl FnOnce(&mut Message),
        ) -> Option<Message> {
            self.send_from(Ipv4Addr::UNSPECIFIED, client, T::Request, |msg| {
                msg.set_ciaddr(ip);
                edit(msg);
            })
            .await
        }

        /// The answer to a renewal of `ip` that the relay agent forwards.
        async fn renewing_relayed(&self, client: Client, ip: Ipv4Addr) -> Option<Message> {
            self.send_from(RELAY, client, T::Request, |msg| {
                msg.set_ciaddr(ip);
            })
            .await
        }

        async fn entries(&self) -> Vec<State> {
            self.leases.ip_mgr.select_all().await.unwrap()
        }
    }

    /// A client that renews from another link
    struct Routed {
        client: Client,
        ip: Ipv4Addr,
        /// what it adds to a renewal
        edit: fn(&mut Message),
    }

    /// A message with `ciaddr` as a renewal, first as it should be. Some clients add the
    /// server identifier or the requested address, which they must not (RFC 2131
    /// §4.3.2).
    const RENEWALS: [fn(&mut Message); 4] = [
        |_| {},
        |msg| {
            msg.opts_mut().insert(server_id());
        },
        |msg| {
            let ip = msg.ciaddr();
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
        },
        |msg| {
            let ip = msg.ciaddr();
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
            msg.opts_mut().insert(server_id());
        },
    ];

    /// From the pool, and with each kind of reservation
    fn routed_clients() -> [Routed; 5] {
        let routed = |client, ip, edit| Routed { client, ip, edit };
        let by_id = Client(3, Some(&[0, 0xaa, 0xbb, 0xcc]));
        [
            routed(Client(9, None), POOL, |_| {}),
            routed(Client(1, Some(b"\0os")), RESERVED, |_| {}),
            routed(by_id, BY_CLIENT_ID, |_| {}),
            routed(Client(5, None), BY_PORT, |msg| relayed(msg, PORT_7)),
            // most relay agents don't see it, so it lacks option 82
            routed(Client(5, None), BY_PORT, |_| {}),
        ]
    }

    /// A renewal goes to the server directly (RFC 2131 §4.4.5), through routers if the
    /// client is on another link. It extends the client's lease, also from the renew
    /// cache and after a restart, whether or not the server is authoritative.
    #[tokio::test]
    #[traced_test]
    async fn direct_renewal_extends_the_lease() -> Result<()> {
        for authoritative in [true, false] {
            let yaml = with_networks(authoritative, "");
            for Routed { client, ip, edit } in routed_clients() {
                let what = format!("{ip} {authoritative}");
                let store = new_test_store().await?;
                let reservations = RuntimeReservations::new();
                let server = Server::new(&yaml, store.clone(), &reservations)?;
                let offer = server
                    .send_from(RELAY, client, T::Discover, |msg| {
                        relayed(msg, if ip == BY_PORT { PORT_7 } else { b"port 1" });
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                    })
                    .await;
                assert_eq!(offer.expect(&what).yiaddr(), ip, "{what}");
                let ack = server
                    .send_from(RELAY, client, T::Request, |msg| {
                        relayed(msg, if ip == BY_PORT { PORT_7 } else { b"port 1" });
                        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                        msg.opts_mut().insert(server_id());
                    })
                    .await;
                assert!(acked(&ack, ip), "{what}");
                let owner = server.leased_to(ip).await;
                assert!(acked(&server.renewing_directly(client, ip, edit).await, ip));

                for (form, renewal) in RENEWALS.into_iter().enumerate() {
                    let soon = SystemTime::now() + Duration::from_secs(60);
                    server.end_lease(ip, soon).await;
                    let restarted = Server::new(&yaml, store.clone(), &reservations)?;
                    let ack = restarted
                        .renewing_directly(client, ip, |msg| {
                            edit(msg);
                            renewal(msg);
                        })
                        .await;
                    assert!(acked(&ack, ip), "{what} {form}");
                    let end = restarted.expires_at(ip).await;
                    assert!(end > SystemTime::now() + HOUR / 2, "{what}");
                    assert_eq!(restarted.leased_to(ip).await, owner, "{what}");
                }
                assert_eq!(server.entries().await.len(), 1, "{what}");
            }
        }
        Ok(())
    }

    /// Without a lease to extend, a renewal from another link gets no answer and
    /// changes nothing. The client broadcasts at its rebinding time, and through the
    /// relay agent it is served.
    #[tokio::test]
    #[traced_test]
    async fn direct_renewal_creates_no_lease() -> Result<()> {
        let (later, ended) = (SystemTime::now() + HOUR, SystemTime::now() - HOUR);
        for authoritative in [true, false] {
            let yaml = with_networks(authoritative, "");
            for Routed { client, ip, edit } in routed_clients() {
                let store = new_test_store().await?;
                let server = Server::new(&yaml, store.clone(), &RuntimeReservations::new())?;
                let own = client.1.map_or_else(|| mac(client.0), <[u8]>::to_vec);
                let other: &[u8] = b"\0other";
                for entry in [
                    None,
                    Some((&own[..], ended, IpState::Lease)),
                    Some((other, later, IpState::Lease)),
                    Some((other, ended, IpState::Lease)),
                    Some((&[], later, IpState::Probate)),
                ] {
                    store.delete(ip.into()).await?;
                    if let Some((id, expires_at, state)) = entry {
                        let subnet = Ipv4Addr::new(192, 168, 0, 0).into();
                        store
                            .insert(ip.into(), subnet, id, expires_at, Some(state))
                            .await?;
                    }
                    let before = server.entries().await;
                    for (form, renewal) in RENEWALS.into_iter().enumerate() {
                        let answer = server
                            .renewing_directly(client, ip, |msg| {
                                edit(msg);
                                renewal(msg);
                            })
                            .await;
                        let what = format!("{ip} {authoritative} {entry:?} {form}");
                        assert!(answer.is_none(), "{what}: {answer:?}");
                        assert_eq!(server.entries().await, before, "{what}");
                    }
                }
            }
        }

        // through the relay agent the lease comes back
        let server = Server::new(
            &with_networks(true, ""),
            new_test_store().await?,
            &RuntimeReservations::new(),
        )?;
        for (client, ip) in [(Client(9, None), POOL), (Client(1, None), RESERVED)] {
            assert!(server.renewing_directly(client, ip, |_| {}).await.is_none());
            assert!(acked(&server.renewing_relayed(client, ip).await, ip));
            let ack = server.renewing_directly(client, ip, |_| {}).await;
            assert!(acked(&ack, ip));
        }
        Ok(())
    }

    /// A client with a reservation that has another address by now is moved when it
    /// broadcasts: a NAK would not reach it on another link.
    #[tokio::test]
    #[traced_test]
    async fn direct_renewal_of_another_address_than_the_reserved_one() -> Result<()> {
        let reservations = RuntimeReservations::new();
        let store = new_test_store().await?;
        let server = Server::new(&with_networks(true, ""), store, &reservations)?;
        let client = Client(9, None);
        assert!(acked(&server.renewing_relayed(client, POOL).await, POOL));
        let before = server.entries().await;
        reservations.load([reservation("02:00:00:00:00:09", OUTSIDE)]);
        let answer = server.renewing_directly(client, POOL, |_| {}).await;
        assert!(answer.is_none());
        assert_eq!(server.entries().await, before);
        assert!(naked(&server.renewing_relayed(client, POOL).await));
        Ok(())
    }

    /// The lease of an address that isn't reserved any more is extended as well, and
    /// moves to the client identifier. Without one there is nothing to move.
    #[tokio::test]
    #[traced_test]
    async fn direct_renewal_after_the_reservation_was_removed() -> Result<()> {
        const ID: &[u8] = b"\0os";
        let store = new_test_store().await?;
        let server = Server::new(
            &with_networks(true, ""),
            store.clone(),
            &RuntimeReservations::new(),
        )?;
        let client = Client(9, Some(ID));
        for (left, extended) in [
            (Some(HOUR), true),
            (Some(Duration::ZERO), false),
            (None, false),
        ] {
            store.delete(POOL.into()).await?;
            if let Some(left) = left {
                let end = SystemTime::now() + left - Duration::from_secs(5);
                let subnet = Ipv4Addr::new(192, 168, 0, 0).into();
                store
                    .insert(POOL.into(), subnet, &key(9), end, Some(IpState::Lease))
                    .await?;
            }
            let before = server.entries().await;
            let answer = server.renewing_directly(client, POOL, |_| {}).await;
            assert_eq!(acked(&answer, POOL), extended, "{left:?}");
            if extended {
                assert_eq!(server.leased_to(POOL).await.as_deref(), Some(ID));
            } else {
                assert!(answer.is_none(), "{left:?}");
                assert_eq!(server.entries().await, before, "{left:?}");
            }
        }
        Ok(())
    }

    /// On the link of the server, and through a relay agent, an authoritative server
    /// gives a client its lease back.
    #[tokio::test]
    #[traced_test]
    async fn renewal_without_an_entry_on_a_known_link() -> Result<()> {
        for authoritative in [true, false] {
            let server = Server::new(
                &with_networks(authoritative, ""),
                new_test_store().await?,
                &RuntimeReservations::new(),
            )?;
            let client = Client(9, None);
            let ack = server.renewing_directly(client, ON_LINK, |_| {}).await;
            assert_eq!(acked(&ack, ON_LINK), authoritative);
            let ack = server.renewing_relayed(client, POOL).await;
            assert_eq!(acked(&ack, POOL), authoritative);
        }
        Ok(())
    }

    /// A client whose address isn't in the network of the relay agent gets a NAK, also
    /// with a reservation there. With option 118 of a requester that isn't listed
    /// there is none, so that its lease lasts until it ends.
    #[tokio::test]
    #[traced_test]
    async fn relayed_renewal_on_the_wrong_network() -> Result<()> {
        let server = Server::new(
            &with_networks(true, ""),
            new_test_store().await?,
            &RuntimeReservations::new(),
        )?;
        for client in [Client(9, None), Client(1, None)] {
            for init_reboot in [false, true] {
                for selection in [false, true] {
                    let answer = server
                        .send_from(RELAY, client, T::Request, |msg| {
                            if init_reboot {
                                let opts = msg.opts_mut();
                                opts.insert(DhcpOption::RequestedIpAddress(NEXT_POOL));
                            } else {
                                msg.set_ciaddr(NEXT_POOL);
                            }
                            if selection {
                                msg.opts_mut().insert(subnet_selection([192, 168, 1, 0]));
                            }
                        })
                        .await;
                    assert_eq!(naked(&answer), !selection, "{init_reboot} {selection}");
                    assert_eq!(answer.is_none(), selection, "{init_reboot} {selection}");
                }
            }
        }
        assert!(server.entries().await.is_empty());
        Ok(())
    }

    /// A requester in `subnet_selection_from` gets an address of the network in option
    /// 118, and the option back in every answer. For any other the network is that of
    /// `giaddr`, and the option isn't returned (RFC 3011 §2).
    #[tokio::test]
    #[traced_test]
    async fn subnet_selection_of_a_requester() -> Result<()> {
        let selection = || subnet_selection([192, 168, 1, 0]);
        for (key, listed) in [
            ("", false),
            ("subnet_selection_from: [192.168.0.2/32]", false),
            ("subnet_selection_from: [192.168.0.1/32]", true),
        ] {
            let server = Server::new(
                &with_networks(true, key),
                new_test_store().await?,
                &RuntimeReservations::new(),
            )?;
            let client = Client(9, None);
            let returned = |answer: &Option<Message>| {
                let opts = answer.as_ref().expect("an answer").opts();
                opts.get(OptionCode::SubnetSelection).cloned()
            };
            let expected = listed.then(selection);
            let offer = server
                .send_from(RELAY, client, T::Discover, |msg| {
                    msg.opts_mut().insert(selection());
                })
                .await;
            assert_eq!(returned(&offer), expected, "{key}");
            let ip = offer.unwrap().yiaddr();
            assert_eq!(ip.octets()[..3], [192, 168, u8::from(listed)], "{key}");
            let ack = server
                .send_from(RELAY, client, T::Request, |msg| {
                    let opts = msg.opts_mut();
                    opts.insert(selection());
                    opts.insert(DhcpOption::RequestedIpAddress(ip));
                    opts.insert(server_id());
                })
                .await;
            assert!(acked(&ack, ip), "{key}");
            assert_eq!(returned(&ack), expected, "{key}");
            assert_eq!(server.entries().await.len(), 1, "{key}");

            // a NAK has the option as well
            if listed {
                let nak = server
                    .send_from(RELAY, client, T::Request, |msg| {
                        msg.set_ciaddr(POOL);
                        msg.opts_mut().insert(selection());
                    })
                    .await;
                assert!(naked(&nak));
                assert_eq!(returned(&nak), expected);
                // no such network: no answer, and no other network instead
                let answer = server
                    .send_from(RELAY, client, T::Discover, |msg| {
                        msg.opts_mut().insert(subnet_selection([172, 16, 0, 0]));
                    })
                    .await;
                assert!(answer.is_none());
            }
        }
        Ok(())
    }

    /// Without a relay agent, a client is served from the network of the interface
    /// (RFC 2131 §4.3.1), whatever else its message has. A switch may have added
    /// option 82 (RFC 3046 §2.1): it is returned, and reservations match on it.
    #[tokio::test]
    #[traced_test]
    async fn network_of_the_interface() -> Result<()> {
        use v4::relay::{RelayAgentInformation, RelayInfo};
        let direct = Ipv4Addr::UNSPECIFIED;
        let reservations = RuntimeReservations::new();
        let by_port = Ipv4Addr::new(127, 0, 0, 200);
        reservations.load([port_reservation(b"port 1", by_port)]);
        let server = Server::new(
            &with_networks(true, "subnet_selection_from: [192.168.0.0/16]"),
            new_test_store().await?,
            &reservations,
        )?;
        let mut link = RelayAgentInformation::default();
        link.insert(RelayInfo::LinkSelection([192, 168, 1, 0].into()));
        let link = DhcpOption::RelayAgentInformation(link);
        let edits: [&dyn Fn(&mut Message); 4] = [
            &|_| {},
            &|msg| {
                msg.set_ciaddr(POOL);
            },
            &|msg| {
                msg.opts_mut().insert(subnet_selection([192, 168, 1, 0]));
            },
            &|msg| {
                msg.opts_mut().insert(link.clone());
            },
        ];
        for (edit, bootp_answered) in edits.into_iter().zip([true, false, true, true]) {
            let offer = server
                .send_from(direct, Client(9, None), T::Discover, edit)
                .await
                .expect("an offer");
            assert_eq!(offer.yiaddr().octets()[..3], [127, 0, 0]);
            assert!(!offer.opts().contains(OptionCode::SubnetSelection));
            let bootp = server
                .send(Client(8, None), None, |msg| {
                    msg.set_giaddr(direct);
                    edit(msg);
                })
                .await;
            assert_eq!(bootp.is_some(), bootp_answered);
            if let Some(reply) = bootp {
                assert_eq!(reply.yiaddr().octets()[..3], [127, 0, 0]);
            }
        }

        let offer = server
            .send_from(direct, Client(7, None), T::Discover, |msg| {
                relayed(msg, b"port 1");
            })
            .await
            .expect("an offer");
        assert_eq!(offer.yiaddr(), by_port);
        assert!(offer.opts().contains(OptionCode::RelayAgentInformation));
        Ok(())
    }

    /// A declined address is on probation for as long as the network of the interface
    /// says, if no relay agent forwarded the message. `ciaddr` is 0 in a DECLINE (RFC
    /// 2131 §4.4.1, table 5), so it isn't looked at.
    #[tokio::test]
    #[traced_test]
    async fn decline_uses_the_network_of_the_interface() -> Result<()> {
        let client = Client(9, None);
        for ciaddr in [Ipv4Addr::UNSPECIFIED, NEXT_POOL] {
            let server = Server::new(
                &with_networks(true, ""),
                new_test_store().await?,
                &RuntimeReservations::new(),
            )?;
            let ack = server.renewing_directly(client, ON_LINK, |_| {}).await;
            assert!(acked(&ack, ON_LINK));
            server
                .send_from(Ipv4Addr::UNSPECIFIED, client, T::Decline, |msg| {
                    msg.set_ciaddr(ciaddr);
                    msg.opts_mut()
                        .insert(DhcpOption::RequestedIpAddress(ON_LINK));
                })
                .await;
            let state = server.state(ON_LINK).await;
            let Some(State::Probated(info)) = state else {
                panic!("{state:?}");
            };
            let left = info.expires_at().duration_since(SystemTime::now())?;
            assert!(left <= Duration::from_secs(1_000), "{left:?}");
            assert!(left > Duration::from_secs(900), "{left:?}");
        }
        Ok(())
    }

    impl Server {
        /// A server with the networks of `with_networks` and an empty storage
        async fn with_networks() -> Result<Self> {
            Self::new(
                &with_networks(true, ""),
                new_test_store().await?,
                &RuntimeReservations::new(),
            )
        }

        /// Whether `client` has the only entry, for `ip`, which lasts about an hour or more.
        async fn has_only(&self, client: Client, ip: Ipv4Addr) -> bool {
            self.entries().await.len() == 1
                && self.leased_to(ip).await == Some(mac(client.0))
                && self.expires_at(ip).await > SystemTime::now() + HOUR / 2
        }
    }

    /// The renew cache remembers a lease that ended in storage since: released, given to
    /// another client, or deleted. A renewal from another link doesn't bring it back.
    #[tokio::test]
    #[traced_test]
    async fn direct_renewal_of_a_cached_lease_that_ended() -> Result<()> {
        let client = Client(9, None);
        for new_owner in [None, Some(&b"\0other"[..])] {
            for released in [false, true] {
                let store = new_test_store().await?;
                let yaml = with_networks(true, "");
                let server = Server::new(&yaml, store.clone(), &RuntimeReservations::new())?;
                assert!(acked(&server.renewing_relayed(client, POOL).await, POOL));
                assert!(server.leases.cache_threshold(&mac(9), POOL).is_some());
                if released {
                    // by another server of the same database
                    let id = mac(9);
                    let released = server.leases.ip_mgr.release_ip(POOL.into(), &id);
                    assert!(released.await?.is_some());
                } else {
                    store.delete(POOL.into()).await?;
                }
                if let Some(id) = new_owner {
                    server.lease_to(id, POOL, SystemTime::now() + HOUR).await;
                }
                let before = server.entries().await;
                for _ in 0..2 {
                    let answer = server.renewing_directly(client, POOL, |_| {}).await;
                    assert!(answer.is_none(), "{new_owner:?} {released}: {answer:?}");
                    assert_eq!(server.entries().await, before, "{new_owner:?} {released}");
                }
            }
        }
        Ok(())
    }

    /// An ordinary client may send option 118 too. It renews its lease with it as without
    /// it: through its relay agent, from another link and on the server's link.
    #[tokio::test]
    #[traced_test]
    async fn option_118_does_not_keep_a_client_from_renewing() -> Result<()> {
        let client = Client(9, None);
        for selected in [[192, 168, 1, 0], [172, 16, 0, 0], [0, 0, 0, 0]] {
            for (giaddr, ip) in [
                (RELAY, POOL),
                (Ipv4Addr::UNSPECIFIED, POOL),
                (Ipv4Addr::UNSPECIFIED, ON_LINK),
            ] {
                let what = format!("{selected:?} {giaddr} {ip}");
                let server = Server::with_networks().await?;
                let soon = SystemTime::now() + Duration::from_secs(60);
                server.lease_to(&mac(9), ip, soon).await;
                let answer = server
                    .send_from(giaddr, client, T::Request, |msg| {
                        msg.set_ciaddr(ip);
                        msg.opts_mut().insert(subnet_selection(selected));
                    })
                    .await;
                assert!(acked(&answer, ip), "{what}");
                let opts = answer.as_ref().unwrap().opts();
                assert!(!opts.contains(OptionCode::SubnetSelection), "{what}");
                assert!(server.has_only(client, ip).await, "{what}");
            }
        }
        Ok(())
    }

    /// The leases of a requester that isn't listed yet last until they end: whatever
    /// DHCPREQUEST it sends, it gets no NAK, and nothing changes in storage. After it was
    /// listed, it goes on renewing them.
    #[tokio::test]
    #[traced_test]
    async fn requester_keeps_its_leases_until_it_is_listed() -> Result<()> {
        let client = Client(9, None);
        let store = new_test_store().await?;
        let server = |key: &str| {
            Server::new(
                &with_networks(true, key),
                store.clone(),
                &RuntimeReservations::new(),
            )
        };
        let listed = "subnet_selection_from: [192.168.0.1/32]";
        let request = async |server: &Server, edit: fn(&mut Message)| {
            server
                .send_from(RELAY, client, T::Request, |msg| {
                    msg.opts_mut().insert(subnet_selection([192, 168, 1, 0]));
                    edit(msg);
                })
                .await
        };
        let renew: fn(&mut Message) = |msg| {
            msg.set_ciaddr(NEXT_POOL);
        };
        let soon = SystemTime::now() + Duration::from_secs(60);
        server(listed)?.lease_to(&mac(9), NEXT_POOL, soon).await;

        let unlisted = server("")?;
        let before = unlisted.entries().await;
        let requests: [fn(&mut Message); 4] = [
            renew,
            // INIT-REBOOT
            |msg| {
                msg.opts_mut()
                    .insert(DhcpOption::RequestedIpAddress(NEXT_POOL));
            },
            // SELECTING
            |msg| {
                msg.opts_mut()
                    .insert(DhcpOption::RequestedIpAddress(NEXT_POOL));
                msg.opts_mut().insert(server_id());
            },
            |msg| {
                msg.set_ciaddr(NEXT_POOL);
                msg.opts_mut().insert(server_id());
            },
        ];
        for (n, edit) in requests.into_iter().enumerate() {
            let answer = request(&unlisted, edit).await;
            assert!(answer.is_none(), "{n}: {answer:?}");
            assert_eq!(unlisted.entries().await, before, "{n}");
        }

        let server = server(listed)?;
        assert!(acked(&request(&server, renew).await, NEXT_POOL));
        assert!(server.has_only(client, NEXT_POOL).await);
        Ok(())
    }

    fn link_selection(ip: [u8; 4]) -> DhcpOption {
        use v4::relay::{RelayAgentInformation, RelayInfo};
        let mut info = RelayAgentInformation::default();
        info.insert(RelayInfo::LinkSelection(ip.into()));
        DhcpOption::RelayAgentInformation(info)
    }

    /// A client on the wrong network gets a NAK. There is none if option 118 was ignored
    /// and names another network than the chosen one, whether that is configured here,
    /// and authoritative, or not. With link selection the option never counts.
    #[tokio::test]
    #[traced_test]
    async fn nak_with_an_ignored_option_118() -> Result<()> {
        let direct = Ipv4Addr::UNSPECIFIED;
        // the one of `NEXT_POOL`
        let named = "        192.168.1.0/24:\n            authoritative: ";
        let yaml = with_networks(true, "");
        let not_authoritative = yaml.replacen(&format!("{named}true"), &format!("{named}false"), 1);
        assert_ne!(yaml, not_authoritative);
        for yaml in [yaml, not_authoritative] {
            let store = new_test_store().await?;
            let server = Server::new(&yaml, store, &RuntimeReservations::new())?;
            for client in [Client(9, None), Client(1, None)] {
                for (giaddr, link, init_reboot, chosen) in [
                    (RELAY, true, true, [192, 168, 0, 0]),
                    (RELAY, true, false, [192, 168, 0, 0]),
                    (RELAY, false, true, [192, 168, 0, 0]),
                    (RELAY, false, false, [192, 168, 0, 0]),
                    // on the server's link. A renewal there is for the network of `ciaddr`.
                    (direct, false, true, [127, 0, 0, 0]),
                ] {
                    for selection in [
                        None,
                        Some([192, 168, 0, 0]),
                        Some([192, 168, 1, 0]),
                        Some([127, 0, 0, 0]),
                        // not configured
                        Some([172, 16, 0, 0]),
                    ] {
                        for ip in [NEXT_POOL, Ipv4Addr::new(172, 16, 0, 5)] {
                            let answer = server
                                .send_from(giaddr, client, T::Request, |msg| {
                                    if !init_reboot {
                                        msg.set_ciaddr(ip);
                                    }
                                    let requested =
                                        init_reboot.then_some(DhcpOption::RequestedIpAddress(ip));
                                    let link = link.then(|| link_selection(chosen));
                                    let selection = selection.map(subnet_selection);
                                    for opt in [requested, link, selection].into_iter().flatten() {
                                        msg.opts_mut().insert(opt);
                                    }
                                })
                                .await;
                            let silent = !link && selection.is_some_and(|named| named != chosen);
                            let what = format!(
                                "{} {giaddr} {link} {init_reboot} {ip} {selection:?}",
                                client.0
                            );
                            assert_eq!(naked(&answer), !silent, "{what}");
                            assert_eq!(answer.is_none(), silent, "{what}");
                        }
                    }
                }
            }
            assert!(server.entries().await.is_empty());
        }
        Ok(())
    }

    /// Link selection counts only with a relay agent. A client that names another network
    /// by it without one gets no NAK, so that it keeps a lease it has there, and its
    /// renewals extend that. Link selection comes before option 118 here too.
    #[tokio::test]
    #[traced_test]
    async fn no_nak_if_link_selection_was_ignored() -> Result<()> {
        const HERE: [u8; 4] = [127, 0, 0, 0];
        const THERE: [u8; 4] = [192, 168, 1, 0];
        const UNKNOWN: [u8; 4] = [172, 16, 0, 0];
        let reservations = RuntimeReservations::new();
        reservations.load([reservation(
            "02:00:00:00:00:07",
            Ipv4Addr::new(127, 0, 0, 200),
        )]);
        let init_reboot: fn(&mut Message, Ipv4Addr) = |msg, ip| {
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
        };
        let selecting: fn(&mut Message, Ipv4Addr) = |msg, ip| {
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
            msg.opts_mut().insert(server_id());
        };
        let renewing: fn(&mut Message, Ipv4Addr) = |msg, ip| {
            msg.set_ciaddr(ip);
        };
        let (pool, reserved) = (Client(9, None), Client(7, None));
        for (link, selection, silent) in [
            (THERE, None, true),
            (UNKNOWN, None, true),
            (HERE, None, false),
            (THERE, Some(HERE), true),
            (HERE, Some(THERE), false),
        ] {
            let store = new_test_store().await?;
            let server = Server::new(&with_networks(true, ""), store, &reservations)?;
            let send = async |client, form: fn(&mut Message, Ipv4Addr), ip| {
                server
                    .send_from(Ipv4Addr::UNSPECIFIED, client, T::Request, |msg| {
                        form(msg, ip);
                        msg.opts_mut().insert(link_selection(link));
                        if let Some(selection) = selection {
                            msg.opts_mut().insert(subnet_selection(selection));
                        }
                    })
                    .await
            };
            // `ON_LINK` is another client's
            let later = SystemTime::now() + HOUR;
            server.lease_to(b"\0other", ON_LINK, later).await;
            for (client, form, ip) in [
                (pool, init_reboot, NEXT_POOL),
                (reserved, init_reboot, NEXT_POOL),
                (reserved, selecting, NEXT_POOL),
                (pool, selecting, ON_LINK),
                (pool, renewing, ON_LINK),
            ] {
                let soon = SystemTime::now() + Duration::from_secs(60);
                server.lease_to(&mac(client.0), NEXT_POOL, soon).await;
                let before = server.entries().await;
                let what = format!("{link:?} {selection:?} {} {ip}", client.0);
                let answer = send(client, form, ip).await;
                assert_eq!(answer.is_none(), silent, "{what}: {answer:?}");
                assert_eq!(naked(&answer), !silent, "{what}: {answer:?}");
                assert_eq!(server.entries().await, before, "{what}");

                let ack = send(client, renewing, NEXT_POOL).await;
                assert!(acked(&ack, NEXT_POOL), "{what}");
                let end = server.expires_at(NEXT_POOL).await;
                assert!(end > SystemTime::now() + HOUR / 2, "{what}");
                server.release(client, NEXT_POOL).await;
            }
        }
        Ok(())
    }

    /// A renewal is one also if it has a server identifier or the client's address in
    /// option 50, from the pool and with a reservation. On the link and through a relay
    /// agent it extends the lease, or gives the client a new one, and from another link
    /// it only extends. If it names another server, it isn't answered.
    #[tokio::test]
    #[traced_test]
    async fn renewal_that_names_the_server() -> Result<()> {
        let direct = Ipv4Addr::UNSPECIFIED;
        let by_link = Ipv4Addr::new(127, 0, 0, 200);
        for (giaddr, client, ip, id, creates) in [
            (direct, Client(9, None), POOL, mac(9), false),
            (direct, Client(1, None), RESERVED, key(1), false),
            (direct, Client(9, None), ON_LINK, mac(9), true),
            (direct, Client(7, None), by_link, key(7), true),
            (RELAY, Client(9, None), POOL, mac(9), true),
            (RELAY, Client(1, None), RESERVED, key(1), true),
        ] {
            for (form, renewal) in RENEWALS.into_iter().enumerate() {
                let what = format!("{giaddr} {ip} {form}");
                let store = new_test_store().await?;
                let reservations = RuntimeReservations::new();
                reservations.load([reservation("02:00:00:00:00:07", by_link)]);
                let server = Server::new(&with_networks(true, ""), store.clone(), &reservations)?;
                let renew = async |edit: fn(&mut Message)| {
                    server
                        .send_from(giaddr, client, T::Request, |msg| {
                            msg.set_ciaddr(ip);
                            renewal(msg);
                            edit(msg);
                        })
                        .await
                };
                // without an entry
                assert_eq!(acked(&renew(|_| {}).await, ip), creates, "{what}");
                assert_eq!(server.entries().await.len(), usize::from(creates), "{what}");

                // with a lease that ends soon, and nothing in the renew cache
                store.delete(ip.into()).await?;
                let soon = SystemTime::now() + Duration::from_secs(60);
                server.lease_to(&id, ip, soon).await;
                server.leases.cache_remove(&mac(client.0));
                let before = server.entries().await;
                let another_server = |msg: &mut Message| {
                    let id = Ipv4Addr::new(192, 0, 2, 1);
                    msg.opts_mut().insert(DhcpOption::ServerIdentifier(id));
                };
                assert!(renew(another_server).await.is_none(), "{what}");
                assert_eq!(server.entries().await, before, "{what}");
                assert!(acked(&renew(|_| {}).await, ip), "{what}");
                assert_eq!(server.entries().await.len(), 1, "{what}");
                assert_eq!(server.leased_to(ip).await.as_ref(), Some(&id), "{what}");
                let end = server.expires_at(ip).await;
                assert!(end > SystemTime::now() + HOUR / 2, "{what}");
            }
        }
        Ok(())
    }

    /// With a server identifier and another requested address than `ciaddr`, a
    /// DHCPREQUEST is the answer to an offer, although `ciaddr` must be 0 then (RFC 2131
    /// §4.3.2): the network is that of the interface. An address in another network gets
    /// no answer, and the leases stay as they are.
    #[tokio::test]
    #[traced_test]
    async fn selecting_with_ciaddr() -> Result<()> {
        let client = Client(9, None);
        for (ciaddr, requested, answered) in [(POOL, ON_LINK, true), (ON_LINK, POOL, false)] {
            let server = Server::with_networks().await?;
            let soon = SystemTime::now() + Duration::from_secs(60);
            server.lease_to(&mac(9), ciaddr, soon).await;
            let before = server.entries().await;
            let answer = server
                .renewing_directly(client, ciaddr, |msg| {
                    let opts = msg.opts_mut();
                    opts.insert(DhcpOption::RequestedIpAddress(requested));
                    opts.insert(server_id());
                })
                .await;
            assert_eq!(acked(&answer, requested), answered, "{answer:?}");
            assert_eq!(answer.is_some(), answered, "{answer:?}");
            if answered {
                assert_eq!(server.leased_to(requested).await, Some(mac(9)));
            } else {
                assert_eq!(server.entries().await, before);
            }
        }
        Ok(())
    }

    /// A BOOTP client may fill in `ciaddr` (RFC 1542 §3.3). Without a relay agent, it is
    /// served from the network of the interface if its address is there. Otherwise it
    /// gets no answer, with a reservation or without, and nothing is stored.
    #[tokio::test]
    #[traced_test]
    async fn bootp_client_with_an_address() -> Result<()> {
        let direct = Ipv4Addr::UNSPECIFIED;
        let by_link = Ipv4Addr::new(127, 0, 0, 200);
        let reservations = RuntimeReservations::new();
        reservations.load([reservation("02:00:00:00:00:07", by_link)]);
        let (pool, reserved) = (Client(9, None), Client(7, None));
        for (giaddr, client, ciaddr, expected) in [
            (direct, pool, ON_LINK, Some(ON_LINK)),
            (direct, reserved, ON_LINK, Some(by_link)),
            (direct, reserved, by_link, Some(by_link)),
            (direct, reserved, direct, Some(by_link)),
            (direct, pool, POOL, None),
            (direct, reserved, POOL, None),
            (direct, pool, Ipv4Addr::new(172, 16, 0, 5), None),
            (RELAY, pool, POOL, Some(POOL)),
            // the relay agent says where the client is
            (RELAY, Client(1, None), NEXT_POOL, Some(RESERVED)),
        ] {
            let store = new_test_store().await?;
            let server = Server::new(&with_networks(true, ""), store, &reservations)?;
            let reply = server
                .send(client, None, |msg| {
                    msg.set_giaddr(giaddr);
                    msg.set_ciaddr(ciaddr);
                })
                .await;
            let what = format!("{giaddr} {} {ciaddr}", client.0);
            assert_eq!(reply.map(|msg| msg.yiaddr()), expected, "{what}");
            let entries = usize::from(expected.is_some());
            assert_eq!(server.entries().await.len(), entries, "{what}");
        }
        Ok(())
    }

    /// Two renewals of one client at once, after its reservation was removed: both are
    /// answered, whichever moves the lease to the client identifier.
    #[tokio::test]
    #[traced_test]
    async fn two_direct_renewals_at_once() -> Result<()> {
        let client = Client(9, None);
        let store = new_test_store().await?;
        for round in 0..20 {
            // two servers, so that the renew cache of one doesn't know about the other
            let reservations = RuntimeReservations::new();
            let yaml = with_networks(true, "");
            let servers = [
                Server::new(&yaml, store.clone(), &reservations)?,
                Server::new(&yaml, store.clone(), &reservations)?,
            ];
            store.delete(POOL.into()).await?;
            let soon = SystemTime::now() + Duration::from_secs(60);
            servers[0].lease_to(&key(9), POOL, soon).await;
            let (a, b) = tokio::join!(
                servers[0].renewing_directly(client, POOL, |_| {}),
                servers[1].renewing_directly(client, POOL, |_| {}),
            );
            assert!(acked(&a, POOL) && acked(&b, POOL), "{round}: {a:?} {b:?}");
            assert!(servers[0].has_only(client, POOL).await, "{round}");
        }
        Ok(())
    }

    /// Renewals from another link that get no answer are counted, also if the address is
    /// in no range.
    #[tokio::test]
    #[traced_test]
    async fn unanswered_direct_renewals_are_counted() -> Result<()> {
        let server = Server::with_networks().await?;
        for ip in [POOL, Ipv4Addr::new(192, 168, 0, 60)] {
            let before = metrics::DHCPV4_DIRECT_RENEWAL_UNANSWERED.get();
            let answer = server.renewing_directly(Client(9, None), ip, |_| {}).await;
            assert!(answer.is_none(), "{ip}");
            // other tests in this process may count as well
            assert!(
                metrics::DHCPV4_DIRECT_RENEWAL_UNANSWERED.get() > before,
                "{ip}"
            );
        }
        assert!(server.entries().await.is_empty());
        Ok(())
    }

    /// The link selection of the relay agent (RFC 3527) says which network a relayed
    /// client is in. If that isn't configured there is no answer, and `giaddr` or option
    /// 118 don't count instead.
    #[tokio::test]
    #[traced_test]
    async fn link_selection_of_the_relay_agent() -> Result<()> {
        use v4::relay::{RelayAgentInformation, RelayInfo};
        for key in ["", "subnet_selection_from: [192.168.0.1/32]"] {
            let server = Server::new(
                &with_networks(true, key),
                new_test_store().await?,
                &RuntimeReservations::new(),
            )?;
            let client = Client(9, None);
            for (link, known) in [([172, 16, 0, 0], false), ([192, 168, 1, 0], true)] {
                let edit = |msg: &mut Message| {
                    let mut info = RelayAgentInformation::default();
                    info.insert(RelayInfo::LinkSelection(link.into()));
                    msg.opts_mut()
                        .insert(DhcpOption::RelayAgentInformation(info));
                    msg.opts_mut().insert(subnet_selection([127, 0, 0, 0]));
                };
                let offer = server.send_from(RELAY, client, T::Discover, edit).await;
                assert_eq!(offer.is_some(), known, "{key} {link:?}");
                assert_eq!(server.entries().await.len(), usize::from(known));
                if let Some(offer) = offer {
                    assert_eq!(offer.yiaddr().octets()[..3], [192, 168, 1]);
                    let returned = offer.opts().contains(OptionCode::SubnetSelection);
                    assert_eq!(returned, !key.is_empty());
                }
            }
        }
        Ok(())
    }
}
