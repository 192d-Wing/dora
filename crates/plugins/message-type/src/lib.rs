#![warn(
    missing_debug_implementations,
    // missing_docs, // we shall remove thee, someday!
    rust_2018_idioms,
    unreachable_pub,
    non_snake_case,
    non_upper_case_globals
)]
#![deny(rustdoc::broken_intra_doc_links)]
#![allow(clippy::cognitive_complexity)]

use client_protection::FloodCache;
use dora_core::{
    dhcproto::{
        v4::{DhcpOption, Message, MessageType, Opcode, OptionCode},
        v6,
    },
    metrics,
    mode::SharedMode,
    prelude::*,
    tracing::warn,
};
use register_derive::Register;
use std::{
    fmt::Debug,
    net::{IpAddr, Ipv4Addr},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use config::{DhcpConfig, client_classes::client_classification::DROP_CLASS, v4::Network};

/// The longest DHCPv4 client identifier (option 61) we take, in bytes.
const MAX_CLIENT_ID_LEN: usize = 255;

/// The longest DHCPv6 client identifier we take: a DUID is a 2 byte type code and
/// at most 128 bytes (RFC 8415 §11.1).
pub const MAX_DUID_LEN: usize = 130;

/// How often to warn that option 118 was ignored: a client can put it into every
/// message.
const SELECTION_WARNING_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Register)]
#[register(msg(Message))]
#[register(msg(v6::Message))]
#[register(plugin())]
pub struct MsgType {
    cfg: Arc<DhcpConfig>,
    flood: Option<FloodCache<Vec<u8>>>,
    /// shared server mode; when the server is draining / in maintenance /
    /// shutting down, new-lease (and, for maintenance, renewal) requests are
    /// dropped here. Defaults to `Normal`; the binary wires in the live handle
    /// via [`MsgType::with_mode`].
    mode: SharedMode,
    /// when it was last warned that option 118 was ignored
    selection_warning: Mutex<Option<Instant>>,
}

impl Debug for MsgType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MsgType")
            .field("cfg", &self.cfg)
            .field("mode", &self.mode.get())
            .finish()
    }
}

impl MsgType {
    pub fn new(cfg: Arc<DhcpConfig>) -> Result<Self> {
        Ok(Self {
            flood: cfg.v4().flood_threshold().map(FloodCache::new),
            cfg,
            mode: SharedMode::default(),
            selection_warning: Mutex::new(None),
        })
    }

    /// Attach the shared server-mode handle so the datapath honors
    /// drain / maintenance / shutting-down modes set via the management API.
    pub fn with_mode(mut self, mode: SharedMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn flood_check(&self, id: &Vec<u8>) -> bool {
        self.flood
            .as_ref()
            .map(|flood| flood.is_allowed(id))
            .unwrap_or(true)
    }

    /// Honor the server mode before doing any work. Drain / maintenance /
    /// shutting-down suppress new lease acquisition; maintenance additionally
    /// suppresses renewals, taking the server fully out of service. New
    /// acquisition is a DISCOVER, a SELECTING / INIT-REBOOT REQUEST or any BOOTP
    /// request; renewals are RENEWING / REBINDING REQUESTs (classified by
    /// `request_state`). Other message types (RELEASE, DECLINE, INFORM) are
    /// always processed.
    fn is_suppressed(&self, ctx: &MsgContext<Message>, msg_type: Option<MessageType>) -> bool {
        let mode = self.mode.get();
        let suppressed = match msg_type {
            // no message type: BOOTP
            Some(MessageType::Discover) | None => mode.suppresses_new_leases(),
            Some(MessageType::Request) => match ctx.request_state() {
                RequestState::Renewing { .. } | RequestState::Rebinding { .. } => {
                    mode.suppresses_renewals()
                }
                // SELECTING, INIT-REBOOT, and malformed/Unknown
                _ => mode.suppresses_new_leases(),
            },
            _ => false,
        };
        if suppressed {
            debug!(?mode, ?msg_type, "server mode suppresses message; dropping");
        }
        suppressed
    }

    /// Option 118 of a sender that may not use it was ignored: count it, and now and
    /// then tell the operator which setting is about it. Only for relayed messages,
    /// because no other sender can be a requester (RFC 3011 §2).
    fn note_ignored_selection(&self, giaddr: Ipv4Addr, selected: &SelectedSubnet) {
        let Some(requested) = selected.ignored_selection else {
            return;
        };
        metrics::DHCPV4_SUBNET_SELECTION_IGNORED.inc();
        debug!(%giaddr, %requested, "ignoring option 118");
        if giaddr.is_unspecified() || !self.selection_warning_is_due() {
            return;
        }
        warn!(
            %giaddr,
            "ignored option 118 (subnet selection) of a relayed message. If this `giaddr` is a \
             device that requests addresses for others, and not a relay agent of ordinary \
             clients, it has to be in `subnet_selection_from`"
        );
    }

    /// Whether the last warning is long enough ago, which starts the time again.
    fn selection_warning_is_due(&self) -> bool {
        let mut last = self
            .selection_warning
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|last| last.elapsed() < SELECTION_WARNING_INTERVAL) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }

    /// Answer a DHCPINFORM with the client's local configuration, whether or not a
    /// range has its address (RFC 2131 §4.3.5). The client already has an address, so
    /// `yiaddr` stays 0 and there is no lease time (`populate_opts`, not
    /// `populate_opts_lease`). The options are those of the range or the reservation
    /// that has the client's address, if it is in `network`, and otherwise those of
    /// `network`.
    fn inform(
        &self,
        ctx: &mut MsgContext<Message>,
        mut resp: Message,
        subnet: Ipv4Addr,
        network: &Network,
        matched: Option<Vec<String>>,
    ) -> Action {
        // a DROP class silences the client entirely -- INFORM included. (The end of
        // `handle` runs this check for other message types.)
        if matched.iter().flatten().any(|class| class == DROP_CLASS) {
            debug!("DROP class matched");
            return Action::NoResponse;
        }
        resp.opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Ack));
        ctx.set_resp_msg(resp);
        let addr = match ctx.msg().ciaddr() {
            ciaddr if ciaddr.is_unspecified() => subnet,
            ciaddr => ciaddr,
        };
        let opts = match network.range(addr, matched.as_deref()) {
            Some(range) => range.opts(),
            None => {
                debug!("INFORM address not in any configured range; answering with local config");
                network
                    .get_reservations()
                    .find(|res| res.ip() == addr)
                    .map_or(network.opts(), |res| res.opts())
            }
        };
        let opts = self.cfg.v4().collect_opts(opts, matched.as_deref());
        ctx.populate_opts(&opts);
        if let Some(classes) = matched {
            ctx.set_local(MatchedClasses(classes));
        }
        Action::Respond
    }
}

#[async_trait]
impl Plugin<Message> for MsgType {
    #[instrument(level = "debug", skip_all)]
    async fn handle(&self, ctx: &mut MsgContext<Message>) -> Result<Action> {
        // set the interface, using data from config
        // MsgType plugin must run first because future plugins use this data
        let meta = ctx.meta();
        let interface = self
            .cfg
            .v4()
            .find_network(meta.ifindex)
            .context("interface message was received on does not exist?")?;
        ctx.set_interface(interface);
        // and the network, which is chosen here for all of them
        let giaddr = ctx.msg().giaddr();
        let selected = ctx.select_subnet(self.cfg.v4().allows_subnet_selection(giaddr))?;
        let subnet = selected.addr;

        let req = ctx.msg();
        let msg_type = req.opts().msg_type();

        debug!(
            opcode = ?req.opcode(),
            msg_type = ?msg_type,
            src_addr = %ctx.src_addr(),
            ?subnet,
            subnet_source = selected.source.as_str(),
            req = %ctx.msg(),
        );

        if !giaddr.is_unspecified() && !self.cfg.v4().is_relay_allowed(giaddr) {
            debug!(%giaddr, "relay agent is not in `allowed_relays`; dropping");
            return Ok(Action::NoResponse);
        }
        self.note_ignored_selection(giaddr, &selected);

        if self.is_suppressed(ctx, msg_type) {
            return Ok(Action::NoResponse);
        }

        let client_id = self.cfg.v4().client_id(req).to_vec(); // to_vec required b/c of borrowck error
        // RFC 2131 §4.2: without either of them there is nothing to tell the client
        // apart by, and all such clients would share one lease. An INFORM is about no
        // lease, and the ACK goes to its `ciaddr` (§4.3.5).
        if client_id.is_empty() && msg_type != Some(MessageType::Inform) {
            debug!("neither a client identifier nor a hardware address; dropping");
            return Ok(Action::NoResponse);
        }
        // an option can't be longer than this, except when a client splits it up
        // (RFC 3396); the id is stored with the lease and in several caches
        if client_id.len() > MAX_CLIENT_ID_LEN {
            debug!(len = client_id.len(), "client id is too long; dropping");
            return Ok(Action::NoResponse);
        }
        if !self.flood_check(&client_id) {
            metrics::FLOOD_THRESHOLD_COUNT.inc();
            debug!(
                ?client_id,
                "client is chatty, engaging rate limit and not responding"
            );
            return Ok(Action::NoResponse);
        }
        // otherwise our interface IP as the id
        let cfg_server_id = self
            .cfg
            .v4()
            .server_id(meta.ifindex, subnet)
            .context("cannot find server_id")?;
        // look up which network the message belongs to
        let network = self.cfg.v4().network(subnet);
        let sname = network.and_then(|net| net.server_name());
        let fname = network.and_then(|net| net.file_name());
        // message that will be returned
        let mut resp = util::new_msg(req, cfg_server_id, sname, fname);

        // determine the server id to use in the response message
        if let Some(server_id) = resp_server_id(self.cfg.v4(), cfg_server_id, req) {
            // add the correct server identifier to response
            resp.opts_mut()
                .insert(DhcpOption::ServerIdentifier(server_id));
        } else {
            debug!(
                ?cfg_server_id,
                "server identifier in msg doesn't match server address or server id override"
            );
            return Ok(Action::NoResponse);
        }
        if req.opcode() == Opcode::BootReply {
            debug!("BootReply not supported");
            return Ok(Action::NoResponse);
        }

        // evaluate client classes
        let matched = util::client_classes(self.cfg.v4(), ctx)?;
        let rapid_commit =
            ctx.msg().opts().get(OptionCode::RapidCommit).is_some() && self.cfg.v4().rapid_commit();

        match msg_type {
            Some(MessageType::Discover) if rapid_commit => {
                resp.opts_mut()
                    .insert(DhcpOption::MessageType(MessageType::Ack));
                // MUST be in this ACK (RFC 4039 §4)
                resp.opts_mut().insert(DhcpOption::RapidCommit);
            }
            Some(MessageType::Discover) => {
                resp.opts_mut()
                    .insert(DhcpOption::MessageType(MessageType::Offer));
            }
            Some(MessageType::Request) => {
                if req.giaddr().is_unspecified() {
                    resp.set_flags(req.flags().set_broadcast());
                }
                resp.opts_mut()
                    .insert(DhcpOption::MessageType(MessageType::Ack));
            }
            Some(MessageType::Release) => {
                resp.opts_mut()
                    .insert(DhcpOption::MessageType(MessageType::Ack));
            }
            Some(MessageType::Inform)
                if let Some(net) = network
                    && net.authoritative() =>
            {
                return Ok(self.inform(ctx, resp, subnet, net, matched));
            }
            Some(MessageType::Decline) => {
                if let Some(DhcpOption::RequestedIpAddress(ip)) =
                    req.opts().get(OptionCode::RequestedIpAddress)
                {
                    debug!(declined_ip = ?ip, "got DECLINE");
                    return Ok(Action::Continue);
                } else {
                    // TODO: is this a real case? AFAIK all declines must include the IP
                    error!("got DECLINE with no option 50 (requested IP)");
                    return Ok(Action::NoResponse);
                }
            }
            None if req.opcode() == Opcode::BootRequest && self.cfg.v4().bootp_enabled() => {
                // No message type but BOOTREQUEST, this is a BOOTP message. It
                // goes through the DROP class check below like any other.
            }
            _ => {
                debug!("unsupported message type");
                return Ok(Action::NoResponse);
            }
        }

        if let Some(classes) = matched {
            if classes.iter().any(|class| class == DROP_CLASS) {
                // contains DROP class, drop packet
                debug!("DROP class matched");
                return Ok(Action::NoResponse);
            }
            ctx.set_local(MatchedClasses(classes));
        }
        ctx.set_resp_msg(resp);
        Ok(Action::Continue)
    }
}

/// The server identifier for the response, or `None` if the message is for
/// another server and must not be processed.
///
/// That is the Server Identifier Override of the relay agent, if there is one
/// (RFC 5107 §4): without `giaddr` the message came from none. Otherwise it is
/// what the client sent, which can be any address of this server (RFC 2131 §4.1),
/// or `cfg_server_id` if it sent none.
fn resp_server_id(
    cfg: &config::v4::Config,
    cfg_server_id: Ipv4Addr,
    req: &Message,
) -> Option<Ipv4Addr> {
    let server_id_override =
        util::get_server_id_override(req.opts()).filter(|_| !req.giaddr().is_unspecified());
    let msg_id = match req.opts().get(OptionCode::ServerIdentifier) {
        Some(DhcpOption::ServerIdentifier(id)) if !id.is_unspecified() => Some(*id),
        _ => None,
    };
    if let Some(id) = msg_id
        && server_id_override != Some(id)
        && !cfg.is_server_id(id)
    {
        return None;
    }
    server_id_override.or(msg_id).or(Some(cfg_server_id))
}

pub mod util {
    use config::{client_classes::client_classification::PacketDetails, v4::Config};

    use super::*;

    pub fn new_msg(
        req: &Message,
        siaddr: Ipv4Addr,
        sname: Option<&str>,
        fname: Option<&str>,
    ) -> Message {
        let mut msg = Message::new_with_id(
            req.xid(),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            siaddr,
            req.giaddr(),
            req.chaddr(),
        );
        msg.set_opcode(Opcode::BootReply)
            .set_htype(req.htype())
            .set_flags(req.flags())
            .set_hops(req.hops());
        // set the sname & fname header fields
        if let Some(sname) = sname {
            msg.set_sname_str(sname);
        }
        if let Some(fname) = fname {
            msg.set_fname_str(fname);
        }
        msg
    }

    pub fn packet_details(cfg: &Config, meta: RecvMeta) -> Result<PacketDetails<'_>> {
        Ok(PacketDetails {
            iface: cfg
                .find_interface(meta.ifindex)
                .context("could not find interface")?
                .name
                .as_str(),
            src: match meta.addr.ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_ip) => {
                    // this error shouldn't happen but we'll cover it anyway
                    return Err(anyhow::anyhow!(
                        "addr recvd an ipv6 address for ipv4 message"
                    ));
                }
            },
            dst: match meta.dst_ip.context("no destination ip on recvd message")? {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_ip) => {
                    return Err(anyhow::anyhow!(
                        "dst_ip recvd an ipv6 address for ipv4 message"
                    ));
                }
            },
            len: meta.len,
        })
    }

    pub fn client_classes(cfg: &Config, ctx: &MsgContext<Message>) -> Result<Option<Vec<String>>> {
        // on an error no class matches. The `DROP` class is taken care of in
        // the evaluation: a packet that can't be evaluated is dropped.
        Ok(cfg
            .eval_client_classes(ctx.msg(), util::packet_details(cfg, ctx.meta())?)
            .and_then(|classes| match classes {
                Ok(classes) => {
                    debug!(matched_classes = ?classes, "matched classes");
                    Some(classes)
                }
                Err(err) => {
                    error!(?err, "error processing client classes");
                    None
                }
            }))
    }

    use std::net::SocketAddr;

    use anyhow::Result;
    use dhcproto::{Encodable, v4};
    use dora_core::server::msg::SerialMsg;
    use unix_udp_sock::RecvMeta;

    /// for testing
    pub fn blank_ctx(
        recv_addr: SocketAddr,
        siaddr: Ipv4Addr,
        giaddr: Ipv4Addr,
        msg_type: v4::MessageType,
    ) -> Result<MsgContext<dhcproto::v4::Message>> {
        let uns = Ipv4Addr::UNSPECIFIED;
        let mut msg = dhcproto::v4::Message::new(uns, uns, siaddr, giaddr, &[1, 2, 3, 4, 5, 6]);
        msg.opts_mut().insert(v4::DhcpOption::MessageType(msg_type));
        msg.opts_mut()
            .insert(v4::DhcpOption::ParameterRequestList(vec![
                v4::OptionCode::SubnetMask,
                v4::OptionCode::Router,
                v4::OptionCode::DomainNameServer,
                v4::OptionCode::DomainName,
            ]));
        let buf = msg.to_vec().unwrap();
        let meta = RecvMeta {
            addr: recv_addr,
            len: buf.len(),
            ifindex: 1,
            // recv addr copied here
            dst_ip: Some(recv_addr.ip()),
            ..RecvMeta::default()
        };
        let resp = crate::util::new_msg(&msg, siaddr, None, None);
        let mut ctx: MsgContext<dhcproto::v4::Message> = MsgContext::new(
            SerialMsg::new(buf.into(), recv_addr),
            meta,
            Arc::new(State::new(10)),
        )?;
        ctx.set_resp_msg(resp);
        Ok(ctx)
    }

    /// Convenience for RFC 5107 compliance. Fetches the ServerIdentifierOverride suboption (11) from
    /// RelayAgentInformation (82) to use in comparisons between the server id and override id.
    pub fn get_server_id_override(opts: &v4::DhcpOptions) -> Option<Ipv4Addr> {
        // fetch the RelayAgentInformation option (option 82)
        if let Some(DhcpOption::RelayAgentInformation(relay_info)) =
            opts.get(OptionCode::RelayAgentInformation)
        {
            // fetch the ServerIdentifierOverride suboption (suboption 11) from the relay information
            let override_info = relay_info.get(v4::relay::RelayCode::ServerIdentifierOverride);
            if let Some(v4::relay::RelayInfo::ServerIdentifierOverride(addr)) = override_info {
                return Some(*addr);
            }
        }
        None
    }
}

#[async_trait]
impl Plugin<v6::Message> for MsgType {
    #[instrument(level = "debug", skip_all)]
    async fn handle(&self, ctx: &mut MsgContext<v6::Message>) -> Result<Action> {
        // message type variants (v6::MessageType is a newtype with associated
        // consts in usg-dhcproto 0.16, so they must be referenced by path)
        use v6::MessageType;
        // set the interface, using data from config
        // MsgType plugin must run first because future plugins use this data
        let meta = ctx.meta();
        // A relayed message identifies the client link via the relay's
        // link-address, not the receiving interface, so its interface link-local
        // is optional. A directly-received message still requires one.
        let interface = self.cfg.v6().get_interface_link_local(meta.ifindex);
        match interface {
            Some(iface) => {
                ctx.set_interface(iface);
            }
            None if ctx.relay().is_none() => {
                return Err(anyhow::anyhow!(
                    "no link-local address on interface {}",
                    meta.ifindex
                ));
            }
            None => {}
        }

        if let Some(global_unicast) = self.cfg.v6().get_interface_global(meta.ifindex) {
            ctx.set_global(global_unicast);
        }

        // `msg_type` is Copy, so take it without holding a borrow of ctx.
        let msg_type = ctx.msg().msg_type();

        // it is stored with every lease, and sent back in every reply
        if let Some(v6::DhcpOption::ClientId(duid)) = ctx.msg().opts().get(v6::OptionCode::ClientId)
            && duid.len() > MAX_DUID_LEN
        {
            debug!(len = duid.len(), "client DUID is too long; dropping");
            return Ok(Action::NoResponse);
        }

        // Honor the server mode first (mirrors the v4 path): drain / maintenance
        // / shutting-down suppress new lease acquisition; maintenance
        // additionally suppresses renewals. SOLICIT and the REQUEST that
        // completes it are new acquisition; RENEW / REBIND are renewals. Other
        // message types (RELEASE, DECLINE, CONFIRM, INFORMATION-REQUEST) are
        // always processed. Doing this before client-class evaluation lets
        // suppressed messages skip that per-packet work.
        let mode = self.mode.get();
        match msg_type {
            MessageType::Solicit | MessageType::Request if mode.suppresses_new_leases() => {
                debug!(
                    ?mode,
                    "server mode suppresses new leases; dropping SOLICIT/REQUEST"
                );
                return Ok(Action::NoResponse);
            }
            MessageType::Renew | MessageType::Rebind if mode.suppresses_renewals() => {
                debug!(
                    ?mode,
                    "server mode suppresses renewals; dropping RENEW/REBIND"
                );
                return Ok(Action::NoResponse);
            }
            _ => {}
        }

        // evaluate v6 client classes once (only for messages we'll actually
        // process) and stash the matched names so leases-v6 and the
        // INFORMATION-REQUEST path can merge their options. Done before `req` is
        // bound so it doesn't hold a borrow of ctx across `set_local`.
        let matched_v6 = match self.cfg.v6().eval_client_classes(ctx.msg()) {
            Some(Ok(classes)) => Some(classes),
            Some(Err(err)) => {
                warn!(?err, "error evaluating v6 client classes");
                None
            }
            None => None,
        };
        if let Some(classes) = &matched_v6 {
            // a DROP class silences the client entirely
            if classes.iter().any(|c| c == DROP_CLASS) {
                debug!("v6 DROP class matched");
                return Ok(Action::NoResponse);
            }
            ctx.set_local(MatchedClasses(classes.clone()));
        }

        let req = ctx.msg();
        // honor Rapid Commit only if the client asked and we are configured for it
        let rapid_commit =
            req.opts().get(v6::OptionCode::RapidCommit).is_some() && self.cfg.v6().rapid_commit();

        debug!(
            ?msg_type,
            ?interface,
            global = ?ctx.global(),
            src_addr = %ctx.src_addr(),
            req = %ctx.msg(),
        );

        // create initial response with reply type
        let mut resp = v6::Message::new_with_id(MessageType::Reply, req.xid());

        let server_id = self.cfg.v6().server_id();
        let req_sid = req.opts().get(v6::OptionCode::ServerId);
        // if the request includes a server id, it must match our server id
        if matches!(req_sid, Some(v6::DhcpOption::ServerId(id)) if *id != server_id) {
            debug!(?server_id, "server identifier in msg doesn't match");
            return Ok(Action::NoResponse);
        }
        // Solicit, Confirm and Rebind MUST NOT carry a Server Identifier; discard if
        // they do (RFC 8415 §16.2 / §16.5 / §16.7)
        if matches!(
            msg_type,
            MessageType::Solicit | MessageType::Confirm | MessageType::Rebind
        ) && req_sid.is_some()
        {
            debug!(
                ?msg_type,
                "discarding message that must not carry a Server Identifier"
            );
            return Ok(Action::NoResponse);
        }
        // and an Information-request MUST NOT carry an IA option (§16.12)
        if msg_type == MessageType::InformationRequest
            && [
                v6::OptionCode::IANA,
                v6::OptionCode::IATA,
                v6::OptionCode::IAPD,
            ]
            .into_iter()
            .any(|ia| req.opts().get(ia).is_some())
        {
            debug!("discarding Information-request that carries an IA option");
            return Ok(Action::NoResponse);
        }
        // add server id to response
        resp.opts_mut()
            .insert(v6::DhcpOption::ServerId(server_id.to_vec()));

        // Clients send to a multicast address. A relay agent may use unicast, and
        // without a known destination we can't tell.
        let unicast = ctx.relay().is_none()
            && matches!(meta.dst_ip, Some(IpAddr::V6(dst)) if !dst.is_multicast());
        // the networks on the client's link
        let link = ctx.client_link();
        let networks = self.cfg.v6().networks_for_link(link, meta.ifindex);

        match msg_type {
            // discard if it has these types but NO server id
            // https://www.rfc-editor.org/rfc/rfc8415#section-16.6
            MessageType::Request
            | MessageType::Renew
            | MessageType::Decline
            | MessageType::Release
                if req_sid.is_none() =>
            {
                return Ok(Action::NoResponse);
            }
            // discard these if sent to a unicast address
            // https://www.rfc-editor.org/rfc/rfc8415#section-16
            MessageType::Solicit
            | MessageType::Confirm
            | MessageType::Rebind
            | MessageType::InformationRequest
                if unicast =>
            {
                debug!(?msg_type, "discarding message sent to a unicast address");
                return Ok(Action::NoResponse);
            }
            // and have the client send these again by multicast, unless it was
            // told that it can use unicast. The reply has no other options.
            // https://www.rfc-editor.org/rfc/rfc8415#section-18.4
            MessageType::Request
            | MessageType::Renew
            | MessageType::Decline
            | MessageType::Release
                if unicast
                    && !networks
                        .iter()
                        .any(|net| net.opts().get(v6::OptionCode::ServerUnicast).is_some()) =>
            {
                // without a Client Identifier it is invalid (§16.4 to §16.9)
                let Some(client_id) = req.opts().get(v6::OptionCode::ClientId) else {
                    return Ok(Action::NoResponse);
                };
                debug!(?msg_type, "message sent to a unicast address");
                resp.opts_mut().insert(client_id.clone());
                resp.opts_mut()
                    .insert(v6::DhcpOption::StatusCode(v6::StatusCode {
                        status: v6::Status::UseMulticast,
                        msg: String::new(),
                    }));
                ctx.set_resp_msg(resp);
                return Ok(Action::Respond);
            }
            MessageType::InformationRequest => {
                let global = self.cfg.v6().global_opts();
                let opts = match networks.first() {
                    Some(net) => Some(net.opts()),
                    // a link we have nothing for (RFC 8415 §13.1)
                    None if link.is_some() && global.is_none() => {
                        debug!(?link, "no v6 network for relay link");
                        return Ok(Action::NoResponse);
                    }
                    // without a network only the global options are left
                    None => global,
                };
                // matched-class options fill in codes not set by config opts
                let opts = self.cfg.v6().collect_opts(
                    opts.unwrap_or(&v6::DhcpOptions::new()),
                    matched_v6.as_deref(),
                );
                ctx.set_resp_msg(resp);
                // also without any options: it adds the Client Identifier, which
                // the Reply MUST have (RFC 8415 §16.10)
                ctx.populate_opts(&opts);
                return Ok(Action::Respond);
            }
            // Solicit: Advertise an address, unless Rapid Commit turns this into a
            // committing Reply. The leases-v6 plugin fills the IA_NA.
            MessageType::Solicit => {
                if rapid_commit {
                    resp.opts_mut().insert(v6::DhcpOption::RapidCommit);
                } else {
                    resp.set_msg_type(MessageType::Advertise);
                }
            }
            // Reply-type exchanges: response stays a Reply; leases-v6 processes
            // the binding (commit / renew / confirm / release / decline).
            MessageType::Request
            | MessageType::Renew
            | MessageType::Rebind
            | MessageType::Confirm
            | MessageType::Release
            | MessageType::Decline => {}
            _ => {
                debug!("currently unsupported message type");
                return Ok(Action::NoResponse);
            }
        }

        ctx.set_resp_msg(resp);
        Ok(Action::Continue)
    }
}

/// a list of matching client classes for this message
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedClasses(pub Vec<String>);

#[cfg(test)]
mod tests {
    use util::get_server_id_override;

    use dora_core::dhcproto::v4::{self, relay};
    use tracing_test::traced_test;

    use super::*;

    static SAMPLE_YAML: &str = include_str!("../../../libs/config/sample/config.yaml");

    #[tokio::test]
    #[traced_test]
    async fn test_request() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg.clone()))?;
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        plugin.handle(&mut ctx).await?;

        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_allowed_relays_are_answered() -> Result<()> {
        for (allowed, giaddr, answered) in [
            ("", "192.168.0.1", true),
            ("[192.168.0.0/30]", "192.168.0.1", true),
            ("[192.168.0.0/30]", "192.168.0.9", false),
            ("[]", "192.168.0.1", false),
            // not relayed
            ("[]", "0.0.0.0", true),
        ] {
            let mut yaml = SAMPLE_YAML.to_owned();
            if !allowed.is_empty() {
                yaml = yaml.replacen("v4:\n", &format!("v4:\n    allowed_relays: {allowed}\n"), 1);
            }
            let plugin = MsgType::new(Arc::new(DhcpConfig::parse_str(yaml)?))?;
            let mut ctx = util::blank_ctx(
                "192.168.0.1:67".parse()?,
                "192.168.0.1".parse()?,
                giaddr.parse()?,
                v4::MessageType::Discover,
            )?;
            let action = plugin.handle(&mut ctx).await?;
            assert_eq!(
                action != Action::NoResponse,
                answered,
                "{allowed:?} {giaddr}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_discover() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg.clone()))?;
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        plugin.handle(&mut ctx).await?;

        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Offer)
        );
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_bootp() -> Result<()> {
        use dora_core::mode::{ServerMode, SharedMode};
        let bootp_ctx = || -> Result<MsgContext<Message>> {
            let mut ctx = util::blank_ctx(
                "192.168.0.1:67".parse()?,
                "192.168.0.1".parse()?,
                "192.168.0.1".parse()?,
                v4::MessageType::Request,
            )?;
            // remove msg type so we're bootp
            ctx.msg_mut().opts_mut().remove(v4::OptionCode::MessageType);
            Ok(ctx)
        };
        // off unless configured
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?;
        let action = plugin.handle(&mut bootp_ctx()?).await?;
        assert!(matches!(action, Action::NoResponse));

        let yaml = SAMPLE_YAML.replacen("v4:\n", "v4:\n    bootp_enable: true\n", 1);
        let cfg = Arc::new(DhcpConfig::parse_str(yaml).unwrap());
        let plugin = MsgType::new(Arc::clone(&cfg))?;
        let mut ctx = bootp_ctx()?;
        assert!(matches!(plugin.handle(&mut ctx).await?, Action::Continue));
        assert!(ctx.resp_msg().unwrap().opts().msg_type().is_none());

        // and it stops with new leases in drain mode
        let plugin = MsgType::new(cfg)?.with_mode(SharedMode::new(ServerMode::Drain));
        let action = plugin.handle(&mut bootp_ctx()?).await?;
        assert!(matches!(action, Action::NoResponse));
        Ok(())
    }

    /// Drain suppresses new leases: a DISCOVER gets no response.
    #[tokio::test]
    #[traced_test]
    async fn test_drain_suppresses_discover() -> Result<()> {
        use dora_core::mode::{ServerMode, SharedMode};
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?.with_mode(SharedMode::new(ServerMode::Drain));
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;
        // NoResponse tells the server runner to send nothing back to the client
        let action = plugin.handle(&mut ctx).await?;
        assert!(matches!(action, Action::NoResponse));
        Ok(())
    }

    /// Drain still allows renewals: a RENEWING REQUEST (ciaddr set, no
    /// server-id) is answered (ACK).
    #[tokio::test]
    #[traced_test]
    async fn test_drain_allows_renewal_request() -> Result<()> {
        use dora_core::mode::{ServerMode, SharedMode};
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?.with_mode(SharedMode::new(ServerMode::Drain));
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        // ciaddr set + no server-id => RENEWING, which drain must still answer
        ctx.msg_mut().set_ciaddr("192.168.0.2".parse::<Ipv4Addr>()?);
        plugin.handle(&mut ctx).await?;
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Ack)
        );
        Ok(())
    }

    /// Drain suppresses a SELECTING REQUEST (new acquisition completing an
    /// offer): no response.
    #[tokio::test]
    #[traced_test]
    async fn test_drain_suppresses_selecting_request() -> Result<()> {
        use dora_core::mode::{ServerMode, SharedMode};
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?.with_mode(SharedMode::new(ServerMode::Drain));
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        // server-id (names us) + requested-ip + ciaddr 0 => SELECTING, a new
        // acquisition that drain must suppress
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::ServerIdentifier("192.168.0.1".parse()?));
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress("192.168.0.2".parse()?));
        let action = plugin.handle(&mut ctx).await?;
        assert!(matches!(action, Action::NoResponse));
        Ok(())
    }

    /// A renewal that names the server is a renewal in drain and maintenance mode too.
    /// If it asks for another address than the client has, it is a new acquisition.
    #[tokio::test]
    #[traced_test]
    async fn mode_and_renewal_with_a_server_id() -> Result<()> {
        use dora_core::mode::{ServerMode, SharedMode};
        let own = Ipv4Addr::new(192, 168, 0, 2);
        let other = Ipv4Addr::new(192, 168, 0, 3);
        for (mode, requested, answered) in [
            (ServerMode::Drain, None, true),
            (ServerMode::Drain, Some(own), true),
            (ServerMode::Drain, Some(other), false),
            (ServerMode::Maintenance, None, false),
            (ServerMode::Maintenance, Some(own), false),
        ] {
            let cfg = DhcpConfig::parse_str(SAMPLE_YAML)?;
            let plugin = MsgType::new(Arc::new(cfg))?.with_mode(SharedMode::new(mode));
            let mut ctx = util::blank_ctx(
                "192.168.0.1:67".parse()?,
                "192.168.0.1".parse()?,
                "192.168.0.1".parse()?,
                v4::MessageType::Request,
            )?;
            let msg = ctx.msg_mut();
            msg.set_ciaddr(own);
            let opts = msg.opts_mut();
            // the `server_id` of a network in the config
            opts.insert(DhcpOption::ServerIdentifier("192.168.1.1".parse()?));
            if let Some(ip) = requested {
                opts.insert(DhcpOption::RequestedIpAddress(ip));
            }
            let action = plugin.handle(&mut ctx).await?;
            let what = format!("{mode:?} {requested:?}");
            assert_eq!(action != Action::NoResponse, answered, "{what}");
        }
        Ok(())
    }

    /// Maintenance takes the server fully out of service: even a REQUEST
    /// (renewal) gets no response.
    #[tokio::test]
    #[traced_test]
    async fn test_maintenance_suppresses_request() -> Result<()> {
        use dora_core::mode::{ServerMode, SharedMode};
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin =
            MsgType::new(Arc::new(cfg))?.with_mode(SharedMode::new(ServerMode::Maintenance));
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Request,
        )?;
        let action = plugin.handle(&mut ctx).await?;
        assert!(matches!(action, Action::NoResponse));
        Ok(())
    }

    /// build an INFORM context: the client already holds `ciaddr` and asks for
    /// local config on the 192.168.0.0/24 link.
    fn inform_ctx(ciaddr: &str) -> Result<MsgContext<Message>> {
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Inform,
        )?;
        ctx.msg_mut().set_ciaddr(ciaddr.parse::<Ipv4Addr>()?);
        Ok(ctx)
    }

    /// INFORM whose address falls in a configured range -> ACK with local
    /// config, yiaddr 0, and no lease time (RFC 2131 §4.3.5).
    #[tokio::test]
    #[traced_test]
    async fn test_inform_in_range_acks() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?;
        let mut ctx = inform_ctx("192.168.0.100")?;

        let action = plugin.handle(&mut ctx).await?;
        assert!(matches!(action, Action::Respond));
        let resp = ctx.resp_msg().unwrap();
        assert!(resp.opts().has_msg_type(v4::MessageType::Ack));
        assert_eq!(resp.yiaddr(), Ipv4Addr::UNSPECIFIED, "INFORM sets yiaddr 0");
        assert!(
            resp.opts().get(v4::OptionCode::AddressLeaseTime).is_none(),
            "INFORM must not return a lease time"
        );
        Ok(())
    }

    /// INFORM whose address is on-link but not in any pool is still answered
    /// with local config (the relaxed gating -- previously suppressed).
    #[tokio::test]
    #[traced_test]
    async fn test_inform_out_of_range_still_acks() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?;
        // 192.168.0.60 is inside 192.168.0.0/24 but outside the .100-.150 range
        let mut ctx = inform_ctx("192.168.0.60")?;

        let action = plugin.handle(&mut ctx).await?;
        assert!(
            matches!(action, Action::Respond),
            "authoritative INFORM must answer regardless of pools"
        );
        let resp = ctx.resp_msg().unwrap();
        assert!(resp.opts().has_msg_type(v4::MessageType::Ack));
        assert_eq!(resp.yiaddr(), Ipv4Addr::UNSPECIFIED);
        assert!(resp.opts().get(v4::OptionCode::AddressLeaseTime).is_none());
        Ok(())
    }

    /// INFORM from outside every range gets the options of its network, those of
    /// its policy, the global ones and the mask (RFC 2131 §4.3.1, §4.3.5).
    #[tokio::test]
    #[traced_test]
    async fn inform_outside_every_range_gets_the_network_options() -> Result<()> {
        use v4::{DhcpOption, OptionCode};
        let cfg = DhcpConfig::parse_str(
            r#"
v4:
    options: { values: { 6: { type: ip, value: 9.9.9.9 }, 15: { type: str, value: global.example } } }
    policies:
        lan: { values: { 3: { type: ip, value: 192.168.0.254 }, 15: { type: str, value: lan.example } } }
    networks:
        192.168.0.0/25:
            policy: lan
            options: { values: { 6: { type: ip, value: 192.168.0.53 } } }
"#,
        )?;
        let plugin = MsgType::new(Arc::new(cfg))?;
        let mut ctx = inform_ctx("192.168.0.60")?;
        let action = plugin.handle(&mut ctx).await?;
        assert!(matches!(action, Action::Respond));
        let opts = ctx.resp_msg().unwrap().opts();
        for (code, expected) in [
            (
                OptionCode::SubnetMask,
                DhcpOption::SubnetMask(Ipv4Addr::new(255, 255, 255, 128)),
            ),
            (
                OptionCode::Router,
                DhcpOption::Router(vec![Ipv4Addr::new(192, 168, 0, 254)]),
            ),
            (
                OptionCode::DomainNameServer,
                DhcpOption::DomainNameServer(vec![Ipv4Addr::new(192, 168, 0, 53)]),
            ),
            (
                OptionCode::DomainName,
                DhcpOption::DomainName(b"lan.example".to_vec()),
            ),
        ] {
            assert_eq!(opts.get(code), Some(&expected));
        }
        Ok(())
    }

    /// An INFORM is answered with the options of the network that was chosen for it.
    /// Those of a range or a reservation are for an address in that network.
    #[tokio::test]
    async fn inform_gets_the_options_of_the_chosen_network() -> Result<()> {
        use v4::{DhcpOption, OptionCode};
        let dns =
            |last| format!("options: {{ values: {{ 6: {{ type: ip, value: 9.9.9.{last} }} }} }}");
        let network = |net: &str, first| {
            format!(
                "
        {net}.0/24:
            {}
            ranges:
                - {{ start: {net}.100, end: {net}.150, {} }}
            reservations:
                - {{ ip: {net}.200, match: {{ chaddr: '02:00:00:00:00:01' }}, {} }}",
                dns(first),
                dns(first + 1),
                dns(first + 2),
            )
        };
        let yaml = format!(
            "v4:\n    networks:{}{}{}\n",
            network("192.168.0", 10),
            network("192.168.1", 20),
            network("127.0.0", 30),
        );
        let plugin = MsgType::new(Arc::new(DhcpConfig::parse_str(yaml)?))?;
        for (giaddr, ciaddr, expected) in [
            // in the network of the relay agent
            ("192.168.0.1", "192.168.0.60", 10),
            ("192.168.0.1", "192.168.0.100", 11),
            ("192.168.0.1", "192.168.0.200", 12),
            // in another one, in none, and without an address
            ("192.168.0.1", "192.168.1.60", 10),
            ("192.168.0.1", "192.168.1.100", 10),
            ("192.168.0.1", "192.168.1.200", 10),
            ("192.168.0.1", "172.16.0.5", 10),
            ("192.168.0.1", "0.0.0.0", 10),
            // directly from the client, which gets the answer at this address
            ("0.0.0.0", "192.168.1.60", 20),
            ("0.0.0.0", "192.168.1.100", 21),
            ("0.0.0.0", "192.168.1.200", 22),
            ("0.0.0.0", "0.0.0.0", 30),
        ] {
            let what = format!("{giaddr} {ciaddr}");
            let mut ctx = inform_ctx(ciaddr)?;
            ctx.msg_mut().set_giaddr(giaddr.parse::<Ipv4Addr>()?);
            assert_eq!(plugin.handle(&mut ctx).await?, Action::Respond, "{what}");
            let opts = ctx.resp_msg().unwrap().opts();
            assert!(opts.has_msg_type(v4::MessageType::Ack), "{what}");
            let expected = DhcpOption::DomainNameServer(vec![[9, 9, 9, expected].into()]);
            let got = opts.get(OptionCode::DomainNameServer);
            assert_eq!(got, Some(&expected), "{what}");
        }
        Ok(())
    }

    /// Option 118 counts for the requesters in the config, and the network is chosen
    /// for all plugins. For others there is a warning now and then, but only if the
    /// message was relayed.
    #[tokio::test]
    #[traced_test]
    async fn requesters_in_the_config_select_the_subnet() -> Result<()> {
        const WARNING: &str = "has to be in `subnet_selection_from`";
        let selection: Ipv4Addr = "192.168.1.0".parse()?;
        let (relay, none): (Ipv4Addr, _) = ("192.168.0.1".parse()?, Ipv4Addr::UNSPECIFIED);
        let loopback: Ipv4Addr = "127.0.0.1".parse()?;
        for (key, giaddr, expected, source) in [
            ("[]", none, loopback, SubnetSource::Interface),
            ("[0.0.0.0/0]", none, loopback, SubnetSource::Interface),
            (
                "[192.168.0.1/32]",
                relay,
                selection,
                SubnetSource::SubnetSelection,
            ),
            ("[192.168.0.2/32]", relay, relay, SubnetSource::Giaddr),
        ] {
            let yaml = SAMPLE_YAML.replacen(
                "v4:\n",
                &format!("v4:\n    subnet_selection_from: {key}\n"),
                1,
            );
            let plugin = MsgType::new(Arc::new(DhcpConfig::parse_str(yaml)?))?;
            assert!(!logs_contain(WARNING), "{key} {giaddr}");
            let mut ctx = relayed_ctx(
                v4::MessageType::Discover,
                [DhcpOption::SubnetSelection(selection)],
            )?;
            ctx.msg_mut().set_giaddr(giaddr);
            plugin.handle(&mut ctx).await?;
            let selected = ctx.selected_subnet()?;
            assert_eq!(
                (selected.addr, selected.source),
                (expected, source),
                "{key}"
            );
            let ignored = source != SubnetSource::SubnetSelection;
            assert_eq!(
                selected.ignored_selection,
                ignored.then_some(selection),
                "{key}"
            );
        }
        assert!(logs_contain(WARNING));
        Ok(())
    }

    /// An ignored option 118 is counted, relayed or not. A requester also has to be in
    /// `allowed_relays`, if that is set: otherwise its messages are dropped, and there is
    /// nothing to say about the option.
    #[tokio::test]
    #[traced_test]
    async fn requester_has_to_be_an_allowed_relay() -> Result<()> {
        let count = || metrics::DHCPV4_SUBNET_SELECTION_IGNORED.get();
        let selection: Ipv4Addr = "192.168.1.0".parse()?;
        for (allowed, giaddr, answered) in [
            ("[192.168.0.1/32]", "192.168.0.1", true),
            ("[192.168.0.2/32]", "192.168.0.1", false),
            // the list is about relay agents
            ("[192.168.0.2/32]", "0.0.0.0", true),
        ] {
            for listed in [false, true] {
                let requesters = if listed { "[192.168.0.1/32]" } else { "[]" };
                let keys = format!(
                    "v4:\n    allowed_relays: {allowed}\n    subnet_selection_from: {requesters}\n"
                );
                let yaml = SAMPLE_YAML.replacen("v4:\n", &keys, 1);
                let plugin = MsgType::new(Arc::new(DhcpConfig::parse_str(yaml)?))?;
                let mut ctx = relayed_ctx(
                    v4::MessageType::Discover,
                    [DhcpOption::SubnetSelection(selection)],
                )?;
                ctx.msg_mut().set_giaddr(giaddr.parse::<Ipv4Addr>()?);
                let before = count();
                let action = plugin.handle(&mut ctx).await?;
                let what = format!("{allowed} {giaddr} {listed}");
                assert_eq!(action != Action::NoResponse, answered, "{what}");
                // other tests in this process may count as well
                if answered && (!listed || giaddr == "0.0.0.0") {
                    assert!(count() > before, "{what}");
                }
                let warned = plugin.selection_warning.lock().unwrap().is_some();
                let relayed = giaddr != "0.0.0.0";
                assert_eq!(warned, answered && !listed && relayed, "{what}");
            }
        }
        Ok(())
    }

    #[test]
    fn ignored_option_is_warned_about_now_and_then() -> Result<()> {
        let plugin = MsgType::new(Arc::new(DhcpConfig::parse_str(SAMPLE_YAML)?))?;
        assert!(plugin.selection_warning_is_due());
        assert!(!plugin.selection_warning_is_due());
        *plugin.selection_warning.lock().unwrap() =
            Instant::now().checked_sub(SELECTION_WARNING_INTERVAL);
        assert!(plugin.selection_warning_is_due());
        assert!(!plugin.selection_warning_is_due());
        Ok(())
    }

    /// A non-authoritative network still ignores INFORM (unchanged gating).
    #[tokio::test]
    #[traced_test]
    async fn test_inform_non_authoritative_ignored() -> Result<()> {
        static NONAUTH_YAML: &str = r#"
v4:
    networks:
        192.168.0.0/24:
            authoritative: false
            ranges:
                - start: 192.168.0.100
                  end: 192.168.0.150
                  config:
                      lease_time:
                          default: 3600
                  options:
                      values: {}
"#;
        let cfg = DhcpConfig::parse_str(NONAUTH_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?;
        let mut ctx = inform_ctx("192.168.0.100")?;

        let action = plugin.handle(&mut ctx).await?;
        assert!(
            matches!(action, Action::NoResponse),
            "non-authoritative network must ignore INFORM"
        );
        Ok(())
    }

    /// A client matched to the DROP class is silenced, INFORM included -- the
    /// relaxed INFORM path must still honor DROP.
    #[tokio::test]
    #[traced_test]
    async fn test_inform_drop_class_ignored() -> Result<()> {
        // blank_ctx uses chaddr 01:02:03:04:05:06, so this DROP assert matches
        static DROP_YAML: &str = r#"
v4:
    networks:
        192.168.0.0/24:
            ranges:
                - start: 192.168.0.100
                  end: 192.168.0.150
                  config:
                      lease_time:
                          default: 3600
                  options:
                      values: {}
    client_classes:
        v4:
            - name: DROP
              assert: "pkt4.mac == 0x010203040506"
              options:
                  values: {}
"#;
        let cfg = DhcpConfig::parse_str(DROP_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg))?;
        let mut ctx = inform_ctx("192.168.0.100")?;

        let action = plugin.handle(&mut ctx).await?;
        assert!(
            matches!(action, Action::NoResponse),
            "DROP-classed client must not get an INFORM ACK"
        );
        Ok(())
    }

    // ensure the server identifier override is written to the response server identifier when they match
    #[tokio::test]
    #[traced_test]
    async fn test_server_id_eq_override() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg.clone()))?;
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;

        let mut relay_info = relay::RelayAgentInformation::default();
        relay_info.insert(relay::RelayInfo::ServerIdentifierOverride(
            "10.0.0.1".parse()?,
        ));
        // assign suboption 11 of DHCP relay info (opt 82)
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RelayAgentInformation(relay_info));
        // assign the same address to the server identifier
        ctx.msg_mut()
            .opts_mut()
            .insert(DhcpOption::ServerIdentifier("10.0.0.1".parse()?));
        plugin.handle(&mut ctx).await?;

        let resp_server_id = ctx
            .resp_msg()
            .unwrap()
            .opts()
            .get(OptionCode::ServerIdentifier);
        let msg_server_id_override = get_server_id_override(ctx.msg().opts());

        // get and compare the Ipv4Addrs from resp_server_id and resp_server_id_override
        if let (Some(&DhcpOption::ServerIdentifier(addr1)), Some(addr2)) =
            (resp_server_id, msg_server_id_override)
        {
            assert_eq!(addr1, addr2);
        } else {
            panic!(
                "Server identifier and server identifier override are not both Ipv4Addrs:\n\nOpt 54 = {:?}\nOpt 82 Subopt 11 = {:?}\n\n",
                resp_server_id, msg_server_id_override
            );
        }
        // ensure we respond with an offer
        assert!(
            ctx.resp_msg()
                .unwrap()
                .opts()
                .has_msg_type(v4::MessageType::Offer)
        );
        Ok(())
    }

    // ensure the server identifier override is not written to the response server identifier when they don't match
    #[tokio::test]
    #[traced_test]
    async fn test_server_id_ne_override() -> Result<()> {
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML).unwrap();
        let plugin = MsgType::new(Arc::new(cfg.clone()))?;
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            v4::MessageType::Discover,
        )?;

        let mut relay_info = relay::RelayAgentInformation::default();
        relay_info.insert(relay::RelayInfo::ServerIdentifierOverride(
            "10.0.0.2".parse()?,
        ));
        // assign suboption 11 of DHCP relay info (opt 82)
        ctx.msg_mut()
            .opts_mut()
            .insert(v4::DhcpOption::RelayAgentInformation(relay_info));
        // assign an address to the server identifier that does not match the override or our address
        ctx.msg_mut()
            .opts_mut()
            .insert(DhcpOption::ServerIdentifier("10.0.0.10".parse()?));
        let res = plugin.handle(&mut ctx).await?;
        // when the the server id in the message matches neither the server id override nor our server
        // id, we must not respond
        assert_eq!(res, Action::NoResponse);
        Ok(())
    }

    /// a message from the relay agent 192.168.0.1 with these options
    fn relayed_ctx(
        msg_type: v4::MessageType,
        opts: impl IntoIterator<Item = DhcpOption>,
    ) -> Result<MsgContext<Message>> {
        let mut ctx = util::blank_ctx(
            "192.168.0.1:67".parse()?,
            "192.168.0.1".parse()?,
            "192.168.0.1".parse()?,
            msg_type,
        )?;
        for opt in opts {
            ctx.msg_mut().opts_mut().insert(opt);
        }
        Ok(ctx)
    }

    /// the server id of the response, `None` if there is no response
    async fn answered_with(
        cfg: &Arc<DhcpConfig>,
        mut ctx: MsgContext<Message>,
    ) -> Result<Option<Ipv4Addr>> {
        // a new one each time, because of the flood protection
        let plugin = MsgType::new(Arc::clone(cfg))?;
        if plugin.handle(&mut ctx).await? == Action::NoResponse {
            return Ok(None);
        }
        match ctx
            .resp_msg()
            .and_then(|resp| resp.opts().get(OptionCode::ServerIdentifier))
        {
            Some(DhcpOption::ServerIdentifier(id)) => Ok(Some(*id)),
            opt => panic!("no server identifier: {opt:?}"),
        }
    }

    /// The Server Identifier Override is what the client gets, also if it sent no
    /// server identifier (RFC 5107 §4).
    #[tokio::test]
    async fn override_used_for_discover_and_renew() -> Result<()> {
        use v4::MessageType as T;
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML)?;
        let own = cfg.v4().find_network(1).context("no loopback")?.ip();
        let cfg = Arc::new(cfg);
        let id: Ipv4Addr = "10.0.0.1".parse()?;
        let mut info = relay::RelayAgentInformation::default();
        info.insert(relay::RelayInfo::ServerIdentifierOverride(id));

        for (msg_type, sent, expected) in [
            (T::Discover, None, Some(id)),
            // RENEWING
            (T::Request, None, Some(id)),
            // SELECTING, also if it has our own address from before
            (T::Request, Some(id), Some(id)),
            (T::Request, Some(own), Some(id)),
            (T::Request, Some("10.0.0.10".parse()?), None),
        ] {
            let ctx = || -> Result<_> {
                let mut ctx = relayed_ctx(
                    msg_type,
                    [DhcpOption::RelayAgentInformation(info.clone())]
                        .into_iter()
                        .chain(sent.map(DhcpOption::ServerIdentifier)),
                )?;
                ctx.msg_mut().set_ciaddr([192, 168, 0, 100]);
                Ok(ctx)
            };
            let answer = answered_with(&cfg, ctx()?).await?;
            assert_eq!(answer, expected, "{msg_type:?} {sent:?}");

            // only a relay agent can override it, and there is none
            let mut direct = ctx()?;
            direct.msg_mut().set_giaddr(Ipv4Addr::UNSPECIFIED);
            let answer = answered_with(&cfg, direct).await?;
            let expected = match sent {
                None => Some(own),
                Some(sent) => (sent == own).then_some(own),
            };
            assert_eq!(answer, expected, "no relay agent: {msg_type:?} {sent:?}");
        }
        Ok(())
    }

    /// All addresses of the server identify it (RFC 2131 §4.1), and the client
    /// gets the one it used.
    #[tokio::test]
    async fn accepts_any_own_server_id() -> Result<()> {
        use v4::MessageType as T;
        let cfg = DhcpConfig::parse_str(SAMPLE_YAML)?;
        let default = cfg.v4().find_network(1).context("no loopback")?.ip();
        // `server_id` of another network, and the addresses of all interfaces
        let mut own = vec!["192.168.1.1".parse()?];
        own.extend(cfg.v4().interfaces().iter().flat_map(|int| {
            int.ips.iter().filter_map(|ip| match ip.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
        }));
        let cfg = Arc::new(cfg);
        for id in own {
            let ctx = relayed_ctx(T::Request, [DhcpOption::ServerIdentifier(id)])?;
            assert_eq!(answered_with(&cfg, ctx).await?, Some(id));
        }
        // none, or an unspecified one
        for opt in [None, Some(Ipv4Addr::UNSPECIFIED)] {
            let ctx = relayed_ctx(T::Request, opt.map(DhcpOption::ServerIdentifier))?;
            assert_eq!(answered_with(&cfg, ctx).await?, Some(default));
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_foreign_server_id() -> Result<()> {
        let cfg = Arc::new(DhcpConfig::parse_str(SAMPLE_YAML)?);
        // in a network of ours, but not our address
        for id in ["192.168.1.2", "192.0.2.1", "255.255.255.255"] {
            let ctx = relayed_ctx(
                v4::MessageType::Request,
                [DhcpOption::ServerIdentifier(id.parse()?)],
            )?;
            assert_eq!(answered_with(&cfg, ctx).await?, None, "{id}");
        }
        // that holds for a renewal as well, with a relay agent and without
        let ciaddr = Ipv4Addr::new(192, 168, 0, 2);
        for direct in [false, true] {
            for requested in [None, Some(ciaddr)] {
                for (id, own) in [("192.0.2.1", false), ("192.168.1.1", true)] {
                    let id: Ipv4Addr = id.parse()?;
                    let opts = [DhcpOption::ServerIdentifier(id)];
                    let requested = requested.map(DhcpOption::RequestedIpAddress);
                    let mut ctx =
                        relayed_ctx(v4::MessageType::Request, opts.into_iter().chain(requested))?;
                    ctx.msg_mut().set_ciaddr(ciaddr);
                    if direct {
                        ctx.msg_mut().set_giaddr(Ipv4Addr::UNSPECIFIED);
                    }
                    let answered = answered_with(&cfg, ctx).await?;
                    assert_eq!(answered, own.then_some(id), "{direct} {id}");
                }
            }
        }
        Ok(())
    }

    /// Without a hardware address and a client identifier that isn't empty, nothing
    /// tells one client from another (RFC 2131 §4.2).
    #[tokio::test]
    async fn messages_without_a_client_identity_are_dropped() -> Result<()> {
        use v4::MessageType as T;
        let yaml = SAMPLE_YAML.replacen("v4:\n", "v4:\n    bootp_enable: true\n", 1);
        let cfg = Arc::new(DhcpConfig::parse_str(yaml)?);
        for msg_type in [Some(T::Discover), Some(T::Request), Some(T::Release), None] {
            for (chaddr, id, served) in [
                (&[][..], None, false),
                (&[], Some(&[][..]), false),
                (&[], Some(&[0, 1]), true),
                (&[2, 0, 0, 0, 0, 1], Some(&[]), true),
                (&[2, 0, 0, 0, 0, 1], None, true),
            ] {
                let id = id.map(|id| DhcpOption::ClientIdentifier(id.to_vec()));
                let mut ctx = relayed_ctx(T::Discover, id)?;
                ctx.msg_mut().set_chaddr(chaddr);
                let opts = ctx.msg_mut().opts_mut();
                opts.remove(OptionCode::MessageType);
                if let Some(msg_type) = msg_type {
                    opts.insert(DhcpOption::MessageType(msg_type));
                }
                let action = MsgType::new(Arc::clone(&cfg))?.handle(&mut ctx).await?;
                let expected = match served {
                    true => Action::Continue,
                    false => Action::NoResponse,
                };
                assert_eq!(action, expected, "{msg_type:?} {}", ctx.msg());
            }
        }

        // an INFORM is answered all the same: it is about no lease (§4.3.5)
        let mut ctx = inform_ctx("192.168.0.60")?;
        ctx.msg_mut().set_chaddr(&[]);
        let action = MsgType::new(cfg)?.handle(&mut ctx).await?;
        assert_eq!(action, Action::Respond);
        assert!(ctx.resp_msg().unwrap().opts().has_msg_type(T::Ack));
        Ok(())
    }

    /// The ACK to a DISCOVER has the Rapid Commit option (RFC 4039 §4), and
    /// nothing else has.
    #[tokio::test]
    async fn rapid_commit_ack_has_the_option() -> Result<()> {
        use v4::MessageType as T;
        let on = SAMPLE_YAML.replacen("v4:\n", "v4:\n    rapid_commit: true\n", 1);
        for (yaml, msg_type, answer, rapid) in [
            (on.as_str(), T::Discover, T::Ack, true),
            (on.as_str(), T::Request, T::Ack, false),
            (SAMPLE_YAML, T::Discover, T::Offer, false),
        ] {
            let plugin = MsgType::new(Arc::new(DhcpConfig::parse_str(yaml)?))?;
            let mut ctx = relayed_ctx(msg_type, [DhcpOption::RapidCommit])?;
            plugin.handle(&mut ctx).await?;
            let opts = ctx.resp_msg().unwrap().opts();
            assert!(opts.has_msg_type(answer));
            assert_eq!(opts.contains(OptionCode::RapidCommit), rapid);
        }
        Ok(())
    }

    const CLIENT_ID: [u8; 4] = [0, 2, 0xaa, 0xbb];

    /// How a DHCPv6 message gets here.
    #[derive(Debug, Clone, Copy)]
    enum Via {
        /// directly, to this destination
        Direct(Option<&'static str>),
        /// directly, from this address to a unicast address
        Unicast(&'static str),
        /// from a relay agent that uses unicast, with this link-address
        Relay(&'static str),
    }

    /// Two networks with their own DNS server, the first on every link of this
    /// host, the second behind a relay agent. `global` are the global options.
    fn v6_config(first: &str, global: &str) -> Result<DhcpConfig> {
        DhcpConfig::parse_str(v6_yaml(first, global))
    }

    fn v6_yaml(first: &str, global: &str) -> String {
        let network = |subnet: &str, dns: &str| {
            format!(
                "
        {subnet}:
            config:
                lease_time:
                    default: 3600
                preferred_time:
                    default: 3600
            options:
                values:
                    23:
                        type: ip_list
                        value: [ {dns} ]"
            )
        };
        format!(
            "
v6:
    server_id:
        type: LL
        identifier: fe80::1
        persist: false
    options:
        values: {global}
    networks:{}{}
",
            network(first, "2001:db8:1::53"),
            network("2001:db8:2::/64", "2001:db8:2::53"),
        )
    }

    fn v6_ctx(
        cfg: &DhcpConfig,
        msg_type: v6::MessageType,
        with_client_id: bool,
        via: Via,
    ) -> Result<MsgContext<v6::Message>> {
        use dora_core::{
            dhcproto::Encodable,
            server::{msg::SerialMsg, state::State},
            unix_udp_sock::RecvMeta,
        };
        use v6::{DhcpOption, MessageType, ORO, OptionCode, RelayMessage};

        // an interface with a link-local address
        let ifindex = cfg
            .v6()
            .interfaces()
            .iter()
            .map(|int| int.index)
            .find(|index| cfg.v6().get_interface_link_local(*index).is_some())
            .context("this test needs an interface with a link-local address")?;
        let mut msg = v6::Message::new(msg_type);
        if with_client_id {
            msg.opts_mut()
                .insert(DhcpOption::ClientId(CLIENT_ID.to_vec()));
        }
        msg.opts_mut().insert(DhcpOption::ORO(ORO {
            opts: vec![OptionCode::DomainNameServers],
        }));
        if matches!(
            msg_type,
            MessageType::Request | MessageType::Renew | MessageType::Release | MessageType::Decline
        ) {
            msg.opts_mut()
                .insert(DhcpOption::ServerId(cfg.v6().server_id().to_vec()));
        }
        let mut src = "fe80::5";
        let (bytes, dst_ip) = match via {
            Via::Direct(dst) => (msg.to_vec()?, dst),
            Via::Unicast(addr) => {
                src = addr;
                (msg.to_vec()?, Some("2001:db8::1"))
            }
            Via::Relay(link) => {
                let mut relay =
                    RelayMessage::new(MessageType::RelayForw, 0, link.parse()?, "fe80::5".parse()?);
                relay.opts_mut().insert(DhcpOption::RelayMsg(msg.to_vec()?));
                (relay.to_vec()?, Some("2001:db8::1"))
            }
        };
        let addr = std::net::SocketAddr::new(src.parse()?, 546);
        let meta = RecvMeta {
            addr,
            ifindex,
            dst_ip: dst_ip.map(str::parse).transpose()?,
            ..RecvMeta::default()
        };
        Ok(MsgContext::new(
            SerialMsg::new(bytes.into(), addr),
            meta,
            Arc::new(State::new(10)),
        )?)
    }

    fn dns_of(ctx: &MsgContext<v6::Message>) -> Option<String> {
        match ctx
            .resp_msg()?
            .opts()
            .get(v6::OptionCode::DomainNameServers)?
        {
            v6::DhcpOption::DomainNameServers(ips) => Some(ips[0].to_string()),
            _ => None,
        }
    }

    const GLOBAL_DNS: &str = "{ 23: { type: ip_list, value: [ 2001:db8::53 ] } }";
    /// a subnet that contains an address of every interface
    const ON_LINK: &str = "fe80::/64";
    const OFF_LINK: &str = "2001:db8:1::/64";

    /// The options are those of the client's link (RFC 8415 §13.1).
    #[tokio::test]
    async fn relayed_inforeq_uses_link_network() -> Result<()> {
        for (first, global, via, dns) in [
            (
                ON_LINK,
                Via::Direct(Some("ff02::1:2")),
                Some("2001:db8:1::53"),
            ),
            (ON_LINK, Via::Relay("2001:db8:2::1"), Some("2001:db8:2::53")),
            // a relay agent that doesn't say which link: that of the interface
            (ON_LINK, Via::Relay("::"), Some("2001:db8:1::53")),
            // a link without a network: global options
            (ON_LINK, Via::Relay("2001:db8:99::1"), Some("2001:db8::53")),
            (
                OFF_LINK,
                Via::Direct(Some("ff02::1:2")),
                Some("2001:db8::53"),
            ),
        ]
        .map(|(first, via, dns)| (first, GLOBAL_DNS, via, dns))
        .into_iter()
        // and if there are none, no response
        .chain([(ON_LINK, "{}", Via::Relay("2001:db8:99::1"), None)])
        {
            let cfg = v6_config(first, global)?;
            let mut ctx = v6_ctx(&cfg, v6::MessageType::InformationRequest, true, via)?;
            let action = MsgType::new(Arc::new(cfg))?.handle(&mut ctx).await?;
            let expected = match dns {
                Some(_) => Action::Respond,
                None => Action::NoResponse,
            };
            assert_eq!(action, expected, "{first} {via:?}");
            assert_eq!(dns_of(&ctx).as_deref(), dns, "{first} {via:?}");
        }
        Ok(())
    }

    /// A Reply has the client's identifier, if it sent one, also if there is no
    /// option for it (RFC 8415 §16.10).
    #[tokio::test]
    async fn inforeq_without_options_echoes_client_id() -> Result<()> {
        for with_client_id in [true, false] {
            let cfg = v6_config(OFF_LINK, "{}")?;
            let mut ctx = v6_ctx(
                &cfg,
                v6::MessageType::InformationRequest,
                with_client_id,
                Via::Direct(Some("ff02::1:2")),
            )?;
            let action = MsgType::new(Arc::new(cfg))?.handle(&mut ctx).await?;
            assert_eq!(action, Action::Respond);
            let opts = ctx.resp_msg().unwrap().opts();
            assert_eq!(
                opts.get(v6::OptionCode::ClientId),
                with_client_id
                    .then(|| v6::DhcpOption::ClientId(CLIENT_ID.to_vec()))
                    .as_ref()
            );
            assert_eq!(opts.iter().count(), 1 + usize::from(with_client_id));
        }
        Ok(())
    }

    /// Messages with an option they must not have are discarded (RFC 8415 §16.2,
    /// §16.12), and so is every message with a client DUID that is too long (§11.1).
    #[tokio::test]
    async fn invalid_v6_messages_are_discarded() -> Result<()> {
        use v6::{DhcpOption as O, MessageType as T};
        let cfg = Arc::new(v6_config(ON_LINK, GLOBAL_DNS)?);
        let handle = async |msg_type, opt: Option<v6::DhcpOption>| -> Result<Action> {
            let mut ctx = v6_ctx(&cfg, msg_type, false, Via::Direct(Some("ff02::1:2")))?;
            let opts = ctx.msg_mut().opts_mut();
            opts.insert(O::ClientId(CLIENT_ID.to_vec()));
            if let Some(opt) = opt {
                if matches!(opt, O::ClientId(_)) {
                    opts.remove(v6::OptionCode::ClientId);
                }
                opts.insert(opt);
            }
            MsgType::new(Arc::clone(&cfg))?.handle(&mut ctx).await
        };
        let server_id = O::ServerId(cfg.v6().server_id().to_vec());
        assert_eq!(handle(T::Solicit, None).await?, Action::Continue);
        let action = handle(T::Solicit, Some(server_id.clone())).await?;
        assert_eq!(action, Action::NoResponse);

        let info = T::InformationRequest;
        assert_eq!(handle(info, None).await?, Action::Respond);
        assert_eq!(handle(info, Some(server_id)).await?, Action::Respond);
        let opts = v6::DhcpOptions::new();
        let (id, t1, t2) = (1, 0, 0);
        for ia in [
            O::IANA(v6::IANA {
                id,
                t1,
                t2,
                opts: opts.clone(),
            }),
            O::IATA(v6::IATA {
                id,
                opts: opts.clone(),
            }),
            O::IAPD(v6::IAPD { id, t1, t2, opts }),
        ] {
            assert_eq!(handle(info, Some(ia)).await?, Action::NoResponse);
        }

        for msg_type in [
            info,
            T::Solicit,
            T::Request,
            T::Confirm,
            T::Renew,
            T::Rebind,
            T::Release,
            T::Decline,
        ] {
            let served = match msg_type {
                T::InformationRequest => Action::Respond,
                _ => Action::Continue,
            };
            for (len, expected) in [(130, served), (131, Action::NoResponse)] {
                let duid = O::ClientId(vec![1; len]);
                let action = handle(msg_type, Some(duid)).await?;
                assert_eq!(action, expected, "{msg_type:?} {len}");
            }
        }
        Ok(())
    }

    /// Whether a client may use unicast is up to the network of its own link, not
    /// that of the interface (RFC 8415 §13.1, §18.4).
    #[tokio::test]
    async fn unicast_is_allowed_by_the_network_of_the_client() -> Result<()> {
        // Server Unicast goes next to the DNS server of one of the networks
        let unicast_on = |dns: &str| {
            let dns = format!("[ {dns} ]");
            let option = " 12: { type: ip, value: 2001:db8::1 }";
            let indent = " ".repeat(19);
            v6_yaml(ON_LINK, "{}").replace(&dns, &format!("{dns}\n{indent}{option}"))
        };
        let (first, second) = (unicast_on("2001:db8:1::53"), unicast_on("2001:db8:2::53"));
        for (yaml, src, served) in [
            (&first, "fe80::5", true),
            (&first, "2001:db8:2::100", false),
            (&second, "fe80::5", false),
            (&second, "2001:db8:2::100", true),
            // no network of ours
            (&first, "2001:db8:99::1", false),
        ] {
            let cfg = DhcpConfig::parse_str(yaml)?;
            let mut ctx = v6_ctx(&cfg, v6::MessageType::Renew, true, Via::Unicast(src))?;
            let action = MsgType::new(Arc::new(cfg))?.handle(&mut ctx).await?;
            let status = ctx.resp_msg().unwrap().opts();
            let status = status.get(v6::OptionCode::StatusCode);
            let expected = match served {
                true => Action::Continue,
                false => Action::Respond,
            };
            assert_eq!(action, expected, "{src} {yaml}");
            assert_eq!(status.is_none(), served, "{src} {yaml}");
        }
        Ok(())
    }

    /// Which messages may be sent to a unicast address (RFC 8415 §16, §18.4).
    #[tokio::test]
    async fn unicast_is_discarded_or_answered_with_use_multicast() -> Result<()> {
        use v6::MessageType as T;
        let unicast_allowed = "{ 12: { type: ip, value: 2001:db8::1 }, 23: { type: ip_list, value: [ 2001:db8::53 ] } }";
        // the rest of the plugins, or this one, answer it
        let served = |t| match t {
            T::InformationRequest => Action::Respond,
            _ => Action::Continue,
        };
        for msg_type in [
            T::Solicit,
            T::Request,
            T::Confirm,
            T::Renew,
            T::Rebind,
            T::Release,
            T::Decline,
            T::InformationRequest,
        ] {
            let discarded = matches!(
                msg_type,
                T::Solicit | T::Confirm | T::Rebind | T::InformationRequest
            );
            for (global, via, with_client_id, served) in [
                ("{}", Via::Direct(Some("ff02::1:2")), true, true),
                ("{}", Via::Direct(Some("ff05::1:3")), true, true),
                ("{}", Via::Direct(None), true, true),
                ("{}", Via::Relay("2001:db8:2::1"), true, true),
                ("{}", Via::Direct(Some("2001:db8::1")), true, false),
                ("{}", Via::Direct(Some("fe80::1")), true, false),
                ("{}", Via::Direct(Some("fe80::1")), false, false),
                // Server Unicast is configured
                (
                    unicast_allowed,
                    Via::Direct(Some("2001:db8::1")),
                    true,
                    !discarded,
                ),
            ]
            .map(|(global, via, id, ok)| (global, via, id, ok.then(|| served(msg_type))))
            {
                let case = format!("{msg_type:?} {via:?} {global} {with_client_id}");
                let cfg = v6_config(ON_LINK, global)?;
                let mut ctx = v6_ctx(&cfg, msg_type, with_client_id, via)?;
                let server_id = cfg.v6().server_id().to_vec();
                let action = MsgType::new(Arc::new(cfg))?.handle(&mut ctx).await?;
                if let Some(served) = served {
                    assert_eq!(action, served, "{case}");
                    let opts = ctx.resp_msg().unwrap().opts();
                    assert!(opts.get(v6::OptionCode::StatusCode).is_none(), "{case}");
                } else if discarded || !with_client_id {
                    assert_eq!(action, Action::NoResponse, "{case}");
                } else {
                    assert_eq!(action, Action::Respond, "{case}");
                    let resp = ctx.resp_msg().unwrap();
                    assert_eq!(resp.msg_type(), T::Reply);
                    assert_eq!(resp.xid(), ctx.msg().xid());
                    // these and no other options
                    let opts: Vec<_> = resp.opts().iter().cloned().collect();
                    assert_eq!(
                        opts,
                        [
                            v6::DhcpOption::ClientId(CLIENT_ID.to_vec()),
                            v6::DhcpOption::ServerId(server_id),
                            v6::DhcpOption::StatusCode(v6::StatusCode {
                                status: v6::Status::UseMulticast,
                                msg: String::new(),
                            }),
                        ],
                        "{case}"
                    );
                }
            }
        }
        Ok(())
    }
}
