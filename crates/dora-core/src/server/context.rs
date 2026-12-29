//! context of current server message
use std::{
    fmt,
    io::{self, Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use dhcproto::{Decodable, Decoder, Encodable, v4, v6};
use pnet::ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use tracing::{error, trace};
use unix_udp_sock::RecvMeta;

use crate::{
    metrics::{self, RECV_TYPE_COUNT, SENT_TYPE_COUNT, V6_RECV_TYPE_COUNT, V6_SENT_TYPE_COUNT},
    server::{
        State, codec_compat,
        msg::SerialMsg,
        relay::{self, RelayChain},
        typemap::TypeMap,
    },
};

/// Server-side message decode that also extracts a DHCPv6 relay wrapper. v4 has
/// no relay concept, so it decodes the message and reports no relay chain.
pub trait ServerDecode: Decodable + Sized {
    /// decode a received datagram into a message plus, for v6, any relay chain
    fn server_decode(bytes: &[u8]) -> io::Result<(Self, Option<RelayChain>)>;
}

impl ServerDecode for v4::Message {
    fn server_decode(bytes: &[u8]) -> io::Result<(Self, Option<RelayChain>)> {
        let mut msg = Self::decode(&mut Decoder::new(bytes))
            .map_err(|op| Error::new(ErrorKind::InvalidData, op))?;
        codec_compat::read_partial_fqdn(&mut msg, bytes);
        Ok((msg, None))
    }
}

/// Most levels of nested DHCPv6 options accepted. Real messages use about four
/// (IA_PD > IAPREFIX > status code).
const V6_MAX_NESTING: usize = 32;

/// Whether decoding `bytes` as DHCPv6 can recurse at most [`V6_MAX_NESTING`]
/// levels.
///
/// `dhcproto` decodes encapsulated options recursively with no depth limit, and
/// a stack overflow aborts the process, so this must hold before it is called.
///
/// The check deliberately does not walk the options: `dhcproto` ignores the
/// declared length of some of them (Preference, Rapid Commit, ...), so a walk by
/// length could be made to see a different structure than the decoder does.
/// Instead every offset that could start an encapsulating option counts as one.
/// The decoder does honour the length of those, so nested ones have extents that
/// lie within each other, and the longest such sequence bounds the recursion.
/// Encapsulated relay messages are sub-slices of `bytes`, so they are covered.
fn v6_nesting_is_bounded(bytes: &[u8]) -> bool {
    // Longest subsequence of extents (by ascending start) whose ends never
    // increase: `ends[n]` is the furthest end of any sequence of n + 1 extents.
    let mut ends: Vec<usize> = Vec::with_capacity(V6_MAX_NESTING);
    for (start, header) in bytes.windows(4).enumerate() {
        let code = u16::from_be_bytes([header[0], header[1]]);
        let end = start + 4 + u16::from_be_bytes([header[2], header[3]]) as usize;
        let encapsulates = matches!(
            v6::OptionCode::from(code),
            v6::OptionCode::IANA
                | v6::OptionCode::IATA
                | v6::OptionCode::IAAddr
                | v6::OptionCode::VendorOpts
                | v6::OptionCode::IAPD
                | v6::OptionCode::IAPrefix
        );
        if !encapsulates || end > bytes.len() {
            continue;
        }
        let depth = ends.partition_point(|&outer| outer >= end);
        if depth == V6_MAX_NESTING {
            return false;
        }
        match ends.get_mut(depth) {
            Some(slot) => *slot = end,
            None => ends.push(end),
        }
    }
    true
}

impl ServerDecode for v6::Message {
    fn server_decode(bytes: &[u8]) -> io::Result<(Self, Option<RelayChain>)> {
        if !v6_nesting_is_bounded(bytes) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "DHCPv6 options nested too deeply",
            ));
        }
        // Relay-forward has a different wire layout than a client message, so
        // unwrap it first; otherwise decode the message directly.
        if let Some((msg, chain)) = relay::unwrap(bytes) {
            return Ok((msg, Some(chain)));
        }
        let msg = Self::decode(&mut Decoder::new(bytes))
            .map_err(|op| Error::new(ErrorKind::InvalidData, op))?;
        Ok((msg, None))
    }
}

/// The RFC 2131 §4.3.2 client state a DHCPREQUEST was generated in. The state is
/// inferred from the server-identifier (opt 54) and requested-ip (opt 50) options
/// and `ciaddr`, see [`MsgContext::request_state`], and determines how the server
/// must respond (notably: an INIT-REBOOT for an unknown client MUST be answered with
/// silence, not a NAK).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Responding to our DHCPOFFER. server-id present (and, validated earlier,
    /// names us), requested-ip set, `ciaddr` zero or another address.
    Selecting {
        /// the address from the requested-ip option (opt 50)
        requested: Ipv4Addr,
    },
    /// Verifying a cached address after a reboot. No server-id, requested-ip set,
    /// `ciaddr` zero.
    InitReboot {
        /// the address from the requested-ip option (opt 50)
        requested: Ipv4Addr,
    },
    /// Extending a lease, unicast to the leasing server. `ciaddr` set.
    Renewing {
        /// the client's current address, from `ciaddr`
        ciaddr: Ipv4Addr,
    },
    /// Extending a lease, broadcast to any server. `ciaddr` set.
    Rebinding {
        /// the client's current address, from `ciaddr`
        ciaddr: Ipv4Addr,
    },
    /// A DHCPREQUEST with no determinable requested address (malformed).
    Unknown,
}

impl RequestState {
    /// The address the client asks for, if it names one
    pub fn address(self) -> Option<Ipv4Addr> {
        match self {
            Self::Selecting { requested: ip }
            | Self::InitReboot { requested: ip }
            | Self::Renewing { ciaddr: ip }
            | Self::Rebinding { ciaddr: ip } => Some(ip),
            Self::Unknown => None,
        }
    }
}

/// What the network of a DHCPv4 message was chosen by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubnetSource {
    /// link selection of the relay agent (option 82, sub-option 5)
    LinkSelection,
    /// option 118 of a requester that may use it
    SubnetSelection,
    /// the address of the relay agent
    Giaddr,
    /// the address the client has
    Ciaddr,
    /// the interface the message was received on
    Interface,
}

impl SubnetSource {
    /// the name for the log
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinkSelection => "link_selection",
            Self::SubnetSelection => "subnet_selection",
            Self::Giaddr => "giaddr",
            Self::Ciaddr => "ciaddr",
            Self::Interface => "interface",
        }
    }
}

/// The network a DHCPv4 message belongs to, see [`MsgContext::select_subnet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedSubnet {
    /// an address in the network
    pub addr: Ipv4Addr,
    /// what `addr` was taken from
    pub source: SubnetSource,
    /// the network in option 118, if the sender may not use the option
    pub ignored_selection: Option<Ipv4Addr>,
    /// the network in the link selection of a message that no relay agent forwarded
    pub ignored_link: Option<Ipv4Addr>,
    /// whether a reply returns option 118
    returns_selection: bool,
}

/// Choose the network of `msg`. `interface` is the address of the interface it was
/// received on, and `allow_subnet_selection` says whether the requester at `giaddr`
/// may use option 118. `None` if only the interface is left and it has no address.
///
/// Relayed, that is with a `giaddr`: the link selection of the relay agent, which
/// has preference (RFC 3527 §3), then option 118, then `giaddr` (RFC 2131 §4.3.1).
///
/// Directly from the client: `ciaddr` where the client has that address, which the
/// server trusts in a renewal (RFC 2131 §4.3.2), otherwise the interface (§4.3.1). A
/// relay agent adds link selection when it sets `giaddr` (RFC 3527 §3), and a
/// requester puts its own address there (RFC 3011 §2), so neither counts without it.
fn choose_subnet(
    msg: &v4::Message,
    interface: Option<Ipv4Addr>,
    allow_subnet_selection: bool,
) -> Option<SelectedSubnet> {
    use dhcproto::v4::{
        DhcpOption, OptionCode,
        relay::{RelayCode, RelayInfo},
    };
    let giaddr = msg.giaddr();
    let relayed = !giaddr.is_unspecified();
    let selection = match msg.opts().get(OptionCode::SubnetSelection) {
        Some(DhcpOption::SubnetSelection(ip)) => Some(*ip),
        _ => None,
    };
    let link = match msg.opts().get(OptionCode::RelayAgentInformation) {
        Some(DhcpOption::RelayAgentInformation(info)) => match info.get(RelayCode::LinkSelection) {
            Some(RelayInfo::LinkSelection(ip)) => Some(*ip),
            _ => None,
        },
        _ => None,
    };
    let (allowed, ignored_selection) = if relayed && allow_subnet_selection {
        (selection, None)
    } else {
        (None, selection)
    };

    let (addr, source) = if relayed {
        link.map(|ip| (ip, SubnetSource::LinkSelection))
            .or_else(|| allowed.map(|ip| (ip, SubnetSource::SubnetSelection)))
            .unwrap_or((giaddr, SubnetSource::Giaddr))
    } else if has_ciaddr(msg) {
        (msg.ciaddr(), SubnetSource::Ciaddr)
    } else {
        (interface?, SubnetSource::Interface)
    };
    Some(SelectedSubnet {
        addr,
        source,
        ignored_selection,
        ignored_link: link.filter(|_| !relayed),
        returns_selection: allowed.is_some(),
    })
}

/// Whether `ciaddr` says which network the client is in: in a renewal (RFC 2131
/// §4.3.2), DHCPINFORM and DHCPRELEASE. Any other DHCP message has 0 there (§4.4.1,
/// table 5). A BOOTP client may fill in an address that it remembers or was
/// configured with (RFC 1542 §3.3), but it asks for one like a DHCPDISCOVER does, so
/// it is served from the network it is on.
fn has_ciaddr(msg: &v4::Message) -> bool {
    match msg.opts().msg_type() {
        Some(v4::MessageType::Request) => renewed_address(msg).is_some(),
        Some(v4::MessageType::Inform | v4::MessageType::Release) => !msg.ciaddr().is_unspecified(),
        _ => false,
    }
}

/// The address whose lease the DHCPREQUEST `msg` extends, if that is what it is for:
/// `ciaddr`, which is 0 in SELECTING and INIT-REBOOT (RFC 2131 §4.3.2).
///
/// A renewing client must send neither a server identifier nor a requested address,
/// but some do. It is still a renewal, unless the client chooses the offer of a
/// server and of another address than the one it has.
fn renewed_address(msg: &v4::Message) -> Option<Ipv4Addr> {
    let ciaddr = msg.ciaddr();
    let selects_other = msg.opts().contains(v4::OptionCode::ServerIdentifier)
        && requested_option(msg).is_some_and(|ip| ip != ciaddr);
    (!ciaddr.is_unspecified() && !selects_other).then_some(ciaddr)
}

/// The address in the requested-ip option (opt 50)
fn requested_option(msg: &v4::Message) -> Option<Ipv4Addr> {
    match msg.opts().get(v4::OptionCode::RequestedIpAddress) {
        Some(v4::DhcpOption::RequestedIpAddress(ip)) => Some(*ip),
        _ => None,
    }
}

/// Context is what will be passed to the [handler] traits and mutated by
/// the plugins to enrich with data.
///
/// [handler]: crate::handler
pub struct MsgContext<T> {
    /// underlying byte message and address. msg.addr will always be the address
    /// we received the message from and that we send packets back to.
    msg_buf: SerialMsg,
    /// address received. This is initially set to the address that the
    /// UDP packet, but can be overridden with `set_src_addr`.
    src_addr: SocketAddr,
    /// address response sent to
    dst_addr: Option<SocketAddr>,
    /// time this context was created
    time: DateTime<Utc>,
    /// decoded from msg
    msg: T,
    /// decoded response msg  -- **CAREFUL** do not call `take()` on this before
    /// logging the query (or we won't have the data for logging)
    resp_msg: Option<T>,
    /// a type map for use by plugins to store values
    type_map: TypeMap,
    /// unique id we assign to each `MsgContext`
    id: usize,
    /// reference to `State`
    state: Arc<State>,
    /// whether the `MsgContext` counts towards `state.live_msgs`
    is_live: bool,
    /// metadata about the packet we received
    meta: RecvMeta,
    /// contains ip/mask/broadcast where we received msg from
    interface: Option<IpNetwork>,
    /// global unicast address
    global: Option<IpNetwork>,
    /// if this v6 message arrived via one or more relay agents, the relay chain
    /// (outermost hop first). `msg` is the unwrapped innermost client message.
    relay: Option<RelayChain>,
}

impl<T: fmt::Debug> fmt::Debug for MsgContext<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MsgContext")
            .field("src_addr", &self.src_addr)
            .field("dst_addr", &self.dst_addr)
            .field("time", &self.time)
            .field("id", &self.id)
            .field("is_live", &self.is_live)
            .field("msg", &self.msg)
            .field("resp_msg", &self.resp_msg)
            .field("interface", &self.interface)
            .finish()
    }
}

impl<T> Drop for MsgContext<T> {
    fn drop(&mut self) {
        if self.is_live {
            self.state.dec_live_msgs();
        }
    }
}

impl<T> MsgContext<T> {
    /// Get the id
    pub fn id(&self) -> usize {
        self.id
    }

    /// Get the `SerialMsg` bytes by shared ref
    pub fn bytes(&self) -> &[u8] {
        self.msg_buf.bytes()
    }
    /// return meta data associated with recv'd packet
    pub fn meta(&self) -> RecvMeta {
        self.meta
    }
    /// the relay chain if this v6 message arrived via one or more relay agents
    /// (outermost hop first); `None` for directly-received or v4 messages
    pub fn relay(&self) -> Option<&RelayChain> {
        self.relay.as_ref()
    }

    /// Get `Serial` message by shared ref
    pub fn msg_buf(&self) -> &SerialMsg {
        &self.msg_buf
    }

    /// Get `SerialMsg` by mutable ref
    pub fn msg_buf_mut(&mut self) -> &mut SerialMsg {
        &mut self.msg_buf
    }

    /// Set the original buffer/address pair that we received for this
    /// `MsgContext`
    pub fn set_msg_buf(&mut self, msg: SerialMsg) {
        self.msg_buf = msg;
    }

    /// Get the `DateTime` that we first created this `MsgContext`
    ///
    /// [`DateTime`]: chrono::DateTime
    pub fn time(&self) -> DateTime<Utc> {
        self.time
    }

    /// Store a value in the current `MsgContext` based on a type.
    /// This value will be available across any step in the lifecycle of a
    /// request
    ///
    /// If this type already exists, it will be returned
    pub fn set_local<U: Send + Sync + 'static>(&mut self, val: U) -> Option<U> {
        self.type_map.insert(val)
    }

    /// Return a value in the current `MsgContext` based on a type, or `None` if
    /// no such value is present.
    pub fn get_local<U: Send + Sync + 'static>(&self) -> Option<&U> {
        self.type_map.get::<U>()
    }

    /// Return a mutable reference to a value in the current `MsgContext` based
    /// on a type, or `None` if no such value is present.
    pub fn get_mut_local<U: Send + Sync + 'static>(&mut self) -> Option<&mut U> {
        self.type_map.get_mut::<U>()
    }

    /// Return a mutable reference to a value in the current `MsgContext`, or
    /// insert a default value if no such value is present.
    /// This requires that the type implement `Default`.
    pub fn get_mut_local_or_default<U: Send + Sync + Default + 'static>(&mut self) -> &mut U {
        if self.type_map.get::<U>().is_none() {
            self.type_map.insert(U::default());
        }
        self.type_map.get_mut::<U>().unwrap()
    }

    /// Removes an item from the type map, returning it.
    ///
    pub fn remove_local<U: Send + Sync + 'static>(&mut self) -> Option<U> {
        self.type_map.remove::<U>()
    }

    /// Return the source address and port.
    ///
    /// This is initially set to the address that the UDP packet
    /// originates from, but can be overridden with `set_src_addr`.
    ///
    pub fn src_addr(&self) -> SocketAddr {
        self.src_addr
    }

    /// Overrides the `src_addr` with a new address/port.
    ///
    pub fn set_src_addr(&mut self, addr: SocketAddr) {
        self.src_addr = addr;
    }

    /// Return the destination address and port IF it has been set.
    ///
    /// `dst_addr` is determined when a response is sent. In dora,
    /// it will most often be the IP of the DHCP relay (giaddr).
    ///
    pub fn dst_addr(&self) -> Option<SocketAddr> {
        self.dst_addr
    }

    /// Overrides the `dst_addr` with a new address/port.
    ///
    pub fn set_dst_addr(&mut self, addr: SocketAddr) {
        self.dst_addr = Some(addr);
    }

    /// Decrement the `state.live_msgs` counter and mark this as not live
    /// This gets done before passing the `MsgContext` to the postresponse
    /// plugins.
    pub fn mark_as_not_live(&mut self) {
        if self.is_live {
            self.state.dec_live_msgs();
            self.is_live = false;
        }
    }
}

impl<T: Encodable + ServerDecode> MsgContext<T> {
    /// Create a `MsgContext` with state. For DHCPv6 this transparently unwraps a
    /// Relay-forward, so `msg` is always the innermost client message and the
    /// relay chain (if any) is recorded for building the Relay-reply.
    pub fn new(msg_buf: SerialMsg, meta: RecvMeta, state: Arc<State>) -> io::Result<Self> {
        let (msg, relay) = T::server_decode(msg_buf.bytes())?;

        Ok(Self {
            msg_buf,
            src_addr: meta.addr,
            meta,
            dst_addr: None,
            time: Utc::now(),
            msg,
            type_map: TypeMap::new(),
            resp_msg: None,
            id: state.inc_id(),
            state,
            is_live: true,
            interface: None,
            global: None,
            relay,
        })
    }
}

impl<T: Encodable + Decodable> MsgContext<T> {
    /// Decode the currently held binary data in `resp_msg` using [`Decoder`] into a message.
    /// A decoded DHCP query.
    ///
    /// [`Decoder`]: dhcproto::decoder::Decoder
    pub fn decode_resp(&mut self, msg: SerialMsg) -> io::Result<()> {
        self.resp_msg = Some({
            let mut decoder = Decoder::new(msg.bytes());
            T::decode(&mut decoder).map_err(|op| io::Error::new(io::ErrorKind::InvalidData, op))?
        });

        Ok(())
    }

    /// Takes the decoded response message, encodes into a `SerialMsg`
    pub fn encode_resp_msg(&mut self) -> io::Result<SerialMsg> {
        let msg = self
            .resp_msg
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "no response message"))?;
        SerialMsg::from_msg(msg, self.msg_buf.addr())
    }

    /// The deserialized contents of `msg`
    pub fn msg(&self) -> &T {
        &self.msg
    }

    /// The mutable deserialized contents of `msg`
    pub fn msg_mut(&mut self) -> &mut T {
        &mut self.msg
    }

    /// The contents of `resp_msg`
    pub fn resp_msg(&self) -> Option<&T> {
        self.resp_msg.as_ref()
    }

    /// sets the resp_msg with a `Message`
    pub fn set_resp_msg(&mut self, msg: T) {
        self.resp_msg = Some(msg);
    }
    /// take response message and replace with None
    pub fn resp_msg_take(&mut self) -> Option<T> {
        self.resp_msg.take()
    }
    /// The mutable deserialized contents of `resp_msg`
    pub fn resp_msg_mut(&mut self) -> Option<&mut T> {
        self.resp_msg.as_mut()
    }
    /// set the interface for the message
    pub fn set_interface<I: Into<IpNetwork>>(&mut self, interface: I) {
        self.interface = Some(interface.into());
    }
    /// set the global unicast address associated with the interface the message was received on
    pub fn set_global<I: Into<IpNetwork>>(&mut self, global: I) {
        self.global = Some(global.into());
    }
}

// v4 specific functions
impl MsgContext<v4::Message> {
    /// get the interface for the message. this should always be set
    pub fn interface(&self) -> Option<Ipv4Network> {
        self.interface.and_then(|int| match int {
            IpNetwork::V4(int) => Some(int),
            _ => None,
        })
    }
    /// determine the response addr based on request. Sets response giaddr
    /// if we are talking to a relay. Injects into ARP cache if response will be
    /// unicast to yiaddr.
    //
    /// From RFC (https://tools.ietf.org/html/rfc2131):
    //
    // 1. If the 'giaddr' field in a DHCP message from a client is non-zero,
    // the server sends any return messages to the 'DHCP server' port on the
    // BOOTP relay agent whose address appears in 'giaddr'.
    //
    // 2. If the 'giaddr' field is zero and the 'ciaddr' field is nonzero,
    // then the server unicasts DHCPOFFER and DHCPACK messages to the address in 'ciaddr'.
    //
    // 3. If 'giaddr' is zero and 'ciaddr' is zero, and the broadcast bit is
    // set, then the server broadcasts DHCPOFFER and DHCPACK messages to
    // 0xffffffff.
    //
    // 4. If the broadcast bit is not set and 'giaddr' is zero and
    // 'ciaddr' is zero, then the server unicasts DHCPOFFER and DHCPACK
    // messages to the client's hardware address and 'yiaddr' address.
    //
    // 5. In all cases, when 'giaddr' is zero, the server broadcasts any NAK
    // messages to 0xffffffff.
    pub fn resp_addr(
        &mut self,
        default_port: bool,
        // device: Option<&str>,
        soc: socket2::SockRef<'_>,
    ) -> SocketAddr {
        let req = self.msg();
        let giaddr = req.giaddr();
        let ciaddr = req.ciaddr();

        let (giaddr_zero, ciaddr_zero, broadcast) = (
            req.giaddr().is_unspecified(),
            req.ciaddr().is_unspecified(),
            req.flags().broadcast(),
        );
        //
        let yiaddr = self.resp_msg().map(|msg| msg.yiaddr());
        let nak = self
            .resp_msg()
            .is_some_and(|msg| msg.opts().has_msg_type(v4::MessageType::Nak));
        // TODO: set siaddr (dnsmasq does this)? ciaddr?

        if !default_port {
            trace!("using non-default port for response");
            // if we are not on the default v4 port, send the response
            // back to the source ip:port as unicast.
            // This is useful for testing
            self.msg_buf().addr()
        } else if !giaddr_zero {
            // relay situation: giaddr nonzero
            // use giaddr
            trace!("responding using giaddr");
            self.resp_msg.as_mut().map(|resp| resp.set_giaddr(giaddr));
            (giaddr, v4::SERVER_PORT).into()
        } else if nak {
            // the client may not be using `ciaddr`, or not be entitled to it
            trace!("broadcasting NAK");
            (Ipv4Addr::BROADCAST, v4::CLIENT_PORT).into()
        } else if !ciaddr_zero {
            // giaddr zero, ciaddr nonzero
            trace!("responding using ciaddr");
            // use ciaddr
            (ciaddr, v4::CLIENT_PORT).into()
        } else if !broadcast && matches!(yiaddr, Some(ip) if !ip.is_unspecified()) {
            // broadcast false and yiaddr exists
            // INJECT yiaddr IN ARP CACHE:
            trace!("responding using yiaddr");
            // create the sockaddr_in for `yiaddr`
            let yiaddr = yiaddr.unwrap();
            let htype = self.msg().htype();
            let chaddr = self.msg().chaddr();

            // use a different socket for arp injection?
            if let Err(err) = super::ioctl::arp_set(soc, yiaddr, htype, chaddr) {
                error!(
                    ?err,
                    "failed to inject into ARP cache-- fall back to broadcast"
                );

                (Ipv4Addr::BROADCAST, v4::CLIENT_PORT).into()
            } else {
                (yiaddr, v4::CLIENT_PORT).into()
            }
        } else {
            // broadcast set & giaddr/ciaddr zero
            // OR
            // otherwise just broadcast
            trace!("use broadcast addr");
            (Ipv4Addr::BROADCAST, v4::CLIENT_PORT).into()
        }
    }

    /// records metrics for recvd DHCP message
    pub fn recv_metrics(&self) -> io::Result<()> {
        metrics::DHCPV4_BYTES_RECV.inc_by(self.bytes().len() as u64);
        match self.msg().opts().msg_type() {
            Some(v4::MessageType::Discover) => {
                RECV_TYPE_COUNT.discover.inc();
            }
            Some(v4::MessageType::Request) => {
                RECV_TYPE_COUNT.request.inc();
            }
            Some(v4::MessageType::Decline) => {
                RECV_TYPE_COUNT.decline.inc();
            }
            Some(v4::MessageType::Release) => {
                RECV_TYPE_COUNT.release.inc();
            }
            Some(v4::MessageType::Offer) => {
                RECV_TYPE_COUNT.offer.inc();
            }
            Some(v4::MessageType::Ack) => {
                RECV_TYPE_COUNT.ack.inc();
            }
            Some(v4::MessageType::Nak) => {
                RECV_TYPE_COUNT.nak.inc();
            }
            Some(v4::MessageType::Inform) => {
                RECV_TYPE_COUNT.inform.inc();
            }
            _ => {
                RECV_TYPE_COUNT.unknown.inc();
            }
        }
        Ok(())
    }

    /// records metrics for sent DHCP message, if there is one: not every message gets
    /// a response
    pub fn sent_metrics(&self, elapsed: Duration) -> io::Result<()> {
        let elapsed = elapsed.as_secs_f64();
        let Some(resp) = self.resp_msg() else {
            return Ok(());
        };
        match resp.opts().msg_type() {
            Some(v4::MessageType::Discover) => {
                SENT_TYPE_COUNT.discover.inc();
            }
            Some(v4::MessageType::Request) => {
                SENT_TYPE_COUNT.request.inc();
            }
            Some(v4::MessageType::Decline) => {
                SENT_TYPE_COUNT.decline.inc();
            }
            Some(v4::MessageType::Release) => {
                SENT_TYPE_COUNT.release.inc();
            }
            Some(v4::MessageType::Offer) => {
                SENT_TYPE_COUNT.offer.inc();
                metrics::DHCPV4_REPLY_DURATION
                    .with_label_values(&["offer"])
                    .observe(elapsed);
            }
            Some(v4::MessageType::Ack) => {
                SENT_TYPE_COUNT.ack.inc();
                metrics::DHCPV4_REPLY_DURATION
                    .with_label_values(&["ack"])
                    .observe(elapsed);
            }
            Some(v4::MessageType::Nak) => {
                SENT_TYPE_COUNT.nak.inc();
                metrics::DHCPV4_REPLY_DURATION
                    .with_label_values(&["nak"])
                    .observe(elapsed);
            }
            Some(v4::MessageType::Inform) => {
                SENT_TYPE_COUNT.inform.inc();
            }
            _ => {
                metrics::DHCPV4_REPLY_DURATION
                    .with_label_values(&["unknown"])
                    .observe(elapsed);
                SENT_TYPE_COUNT.unknown.inc();
            }
        }
        Ok(())
    }

    /// replace `decoded_resp_msg` with a new message type
    /// should clear/update corresponding fields in the msg.
    /// for example, if switched to Nak, yiaddr/siaddr/ciaddr will be cleared
    pub fn update_resp_msg(&mut self, msg_type: v4::MessageType) -> Option<()> {
        let resp = self.resp_msg_mut()?;
        let server_id = resp.opts().get(v4::OptionCode::ServerIdentifier).cloned();

        #[allow(clippy::single_match)]
        match msg_type {
            v4::MessageType::Nak => {
                let giaddr = resp.giaddr();
                resp.clear_addrs();
                resp.clear_fname();
                resp.clear_sname();
                resp.set_giaddr(giaddr);
                if !giaddr.is_unspecified() {
                    // so that the relay agent broadcasts it (RFC 2131 §4.3.2)
                    resp.set_flags(resp.flags().set_broadcast());
                }
                // remove all opts. in the future, we may need to remove exclusively
                // what was added in the param req list, for now we will just remove all
                // and add back server identifier and what must be echoed
                resp.opts_mut().clear();
                // add back the server identifier
                if let Some(server_opt) = server_id {
                    resp.opts_mut().insert(server_opt);
                }
                self.echo_opts()?;
            }
            _ => {
                // TODO: others?
            }
        };
        self.resp_msg_mut()?
            .opts_mut()
            .insert(v4::DhcpOption::MessageType(msg_type));
        Some(())
    }

    /// Copy the options a reply of any type must return unchanged from the
    /// request: Client Identifier (RFC 6842 §3) and Relay Agent Information (RFC
    /// 3046 §2.2). Subnet Selection is returned to a requester that may use it, and
    /// MUST NOT be returned to any other (RFC 3011 §2).
    fn echo_opts(&mut self) -> Option<()> {
        let selected = self.selected_subnet();
        let returns_selection = selected.is_ok_and(|subnet| subnet.returns_selection);
        let resp = self.resp_msg.as_mut()?;
        for code in [
            v4::OptionCode::ClientIdentifier,
            v4::OptionCode::RelayAgentInformation,
        ]
        .into_iter()
        .chain(returns_selection.then_some(v4::OptionCode::SubnetSelection))
        {
            if let Some(opt) = self.msg.opts().get(code) {
                resp.opts_mut().insert(opt.clone());
            }
        }
        Some(())
    }

    /// Look in the `decoded_msg` and see if there was a lease time requested
    pub fn requested_lease_time(&self) -> Option<Duration> {
        if let Some(v4::DhcpOption::AddressLeaseTime(t)) =
            self.msg().opts().get(v4::OptionCode::AddressLeaseTime)
        {
            Some(Duration::from_secs(*t as u64))
        } else {
            None
        }
    }

    /// The Maximum DHCP Message Size (option 57) the client advertised, if any.
    /// Used to bound the encoded response — options that don't fit are spilled
    /// into the `sname`/`file` header fields via option overload. RFC 2132 §9.10.
    /// A smaller value than the legal minimum counts as that minimum, which every
    /// client must accept (RFC 2131 §2).
    pub fn max_message_size(&self) -> Option<usize> {
        const MIN: u16 = 576;
        if let Some(v4::DhcpOption::MaxMessageSize(sz)) =
            self.msg().opts().get(v4::OptionCode::MaxMessageSize)
        {
            Some(usize::from(*sz.max(&MIN)))
        } else {
            None
        }
    }
    /// Determine what the requested IP is
    /// If `ciaddr` is not unspecified, return it, except in a DHCPDISCOVER, where it
    /// has no meaning (RFC 2131 §4.4.1)
    /// else if opts has `RequestedIpAddress`, return it,
    /// otherwise return None, there is no requested IP
    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        let req = self.msg();
        let discover = req.opts().has_msg_type(v4::MessageType::Discover);
        if !discover && !req.ciaddr().is_unspecified() {
            // renew or rebind
            Some(req.ciaddr())
        } else if let Some(v4::DhcpOption::RequestedIpAddress(ip)) =
            // recovering previously used IP
            // this is supposed to be based on matching other client details. Something to
            // add in the future maybe
            req.opts().get(v4::OptionCode::RequestedIpAddress)
        {
            Some(*ip)
        } else {
            None
        }
    }

    /// Classify a DHCPREQUEST into its RFC 2131 §4.3.2 client state so the server
    /// can apply the per-state response rules. Distinguished by the server-id
    /// (opt 54) and requested-ip (opt 50) options and `ciaddr`:
    ///
    /// - `ciaddr` set                 -> RENEWING / REBINDING (address in ciaddr),
    ///   except with a server-id and another address in opt 50
    /// - server-id and opt 50         -> SELECTING (requested address in opt 50)
    /// - no server-id, opt 50         -> INIT-REBOOT
    /// - otherwise                    -> Unknown (malformed)
    ///
    /// The network of a message without a relay agent is chosen by the same rule, so
    /// that a renewal is judged in the network of `ciaddr` and only a renewal is.
    ///
    /// RENEWING vs REBINDING is a best-effort split on the datagram's destination
    /// (a broadcast destination implies REBINDING); the two are handled the same,
    /// so the distinction is informational.
    pub fn request_state(&self) -> RequestState {
        let req = self.msg();
        if let Some(ciaddr) = renewed_address(req) {
            return if self.recvd_broadcast() {
                RequestState::Rebinding { ciaddr }
            } else {
                RequestState::Renewing { ciaddr }
            };
        }
        let names_server = req.opts().contains(v4::OptionCode::ServerIdentifier);
        match requested_option(req) {
            Some(requested) if names_server => RequestState::Selecting { requested },
            Some(requested) => RequestState::InitReboot { requested },
            None => RequestState::Unknown,
        }
    }

    /// Whether the datagram was received to a broadcast destination (used to
    /// distinguish REBINDING from RENEWING). Best-effort: relies on the recv
    /// destination being reported by the platform, defaulting to `false`.
    fn recvd_broadcast(&self) -> bool {
        matches!(self.meta.dst_ip, Some(IpAddr::V4(ip)) if ip.is_broadcast())
    }

    /// Choose the network this message belongs to, for everything that handles it
    /// from here on. `allow_subnet_selection` says whether the requester at `giaddr`
    /// may choose it with option 118, which has to be off unless it is configured
    /// (RFC 3011 §6).
    ///
    /// # Errors
    /// if only the interface could say and it isn't set
    pub fn select_subnet(&mut self, allow_subnet_selection: bool) -> io::Result<SelectedSubnet> {
        let selected = self.choose_subnet(allow_subnet_selection)?;
        self.set_local(selected);
        Ok(selected)
    }

    /// The network chosen by [`Self::select_subnet`]. Before that, the one of a
    /// sender that may not use option 118.
    pub fn selected_subnet(&self) -> io::Result<SelectedSubnet> {
        match self.get_local::<SelectedSubnet>() {
            Some(selected) => Ok(*selected),
            None => self.choose_subnet(false),
        }
    }

    /// An address in the network this message belongs to, see
    /// [`Self::selected_subnet`].
    pub fn subnet(&self) -> io::Result<Ipv4Addr> {
        self.selected_subnet().map(|selected| selected.addr)
    }

    fn choose_subnet(&self, allow_subnet_selection: bool) -> io::Result<SelectedSubnet> {
        let interface = self.interface().map(|int| int.ip());
        choose_subnet(self.msg(), interface, allow_subnet_selection).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "no interface set for MsgContext",
            )
        })
    }

    /// Looks in `decoded_msg` for `DhcpOption::ParameterRequestList` and adds the options of
    /// `param_opts` that are in the list to `decoded_resp_msg`. A client that sends no list gets
    /// a standard set of them.
    ///
    /// Copies over options from request that should be present on response
    /// Also, looks at `interface` and adds subnetmask/broadcast. If provided by `param_opts`
    /// these will be overwritten.
    pub fn populate_opts(&mut self, param_opts: &v4::DhcpOptions) -> Option<()> {
        use dhcproto::v4::{DhcpOption, OptionCode};
        self.echo_opts()?;
        let subnet = self.subnet();
        let resp = self.resp_msg.as_mut()?;
        let requested = match self.msg.opts().get(OptionCode::ParameterRequestList) {
            Some(DhcpOption::ParameterRequestList(requested)) => Some(requested.as_slice()),
            _ => None,
        };

        // if we populate from interface, interface must be on same subnet as packet (local)
        if let Some(IpNetwork::V4(interface)) = self.interface
            && matches!(subnet, Ok(subnet) if interface.contains(subnet))
        {
            resp.opts_mut()
                .insert(DhcpOption::SubnetMask(interface.mask()));
            // if broadcast addr is requested, try to fill from interface
            if requested.is_some_and(|codes| codes.contains(&OptionCode::BroadcastAddr)) {
                resp.opts_mut()
                    .insert(DhcpOption::BroadcastAddr(interface.broadcast()));
            }
        }

        // Router and netmask are sent whether requested or not. There is no
        // router to fall back on: a parameter that isn't configured MUST NOT be
        // sent (RFC 2131 §4.3.1).
        let always = [OptionCode::SubnetMask, OptionCode::Router];
        // BOOTP (no message type) can't ask for options: it also gets the
        // vendor extensions of RFC 1497, options 1 to 18
        let bootp = requested.is_none() && self.msg.opts().msg_type().is_none();
        let rfc1497 = (1..=18).filter(|_| bootp).map(OptionCode::from);
        for code in always
            .iter()
            .chain(requested.unwrap_or(DEFAULT_OPTS))
            .copied()
            .chain(rfc1497)
        {
            // if we have that option, add it to the response
            if let Some(v) = param_opts.get(code) {
                resp.opts_mut().insert(v.clone());
            }
        }
        Some(())
    }

    /// clears DHCP specific options from the response leaving only BOOTP options as defined in RFC 1533
    pub fn filter_dhcp_opts(&mut self) -> Option<()> {
        const DHCP_OPTS: &[v4::OptionCode] = &[
            v4::OptionCode::RequestedIpAddress,
            v4::OptionCode::AddressLeaseTime,
            v4::OptionCode::OptionOverload,
            v4::OptionCode::MessageType,
            v4::OptionCode::ServerIdentifier,
            v4::OptionCode::ParameterRequestList,
            v4::OptionCode::Message,
            v4::OptionCode::MaxMessageSize,
            v4::OptionCode::Renewal,
            v4::OptionCode::Rebinding,
            v4::OptionCode::ClientIdentifier,
        ];
        let resp = self.resp_msg_mut()?;
        for opt in DHCP_OPTS {
            resp.opts_mut().remove(*opt);
        }
        Some(())
    }
    /// Populate the opts with lease times
    /// looks in `decoded_msg` for `DhcpOption::ParameterRequestList` and provides any options
    /// in `decoded_resp_msg` that match both in `opts` and in the param req list
    pub fn populate_opts_lease(
        &mut self,
        param_opts: &v4::DhcpOptions,
        lease: Duration,
        renew: Duration,
        rebind: Duration,
    ) -> Option<()> {
        self.populate_opts(param_opts)?; // add time
        let resp = self.resp_msg.as_mut()?;
        resp.opts_mut()
            .insert(v4::DhcpOption::AddressLeaseTime(whole_seconds(lease)));
        resp.opts_mut()
            .insert(v4::DhcpOption::Renewal(whole_seconds(renew)));
        resp.opts_mut()
            .insert(v4::DhcpOption::Rebinding(whole_seconds(rebind)));
        Some(())
    }
}

/// The options a client gets, if they are configured, without asking for any:
/// parameters of its subnet are not only for those that send a parameter request
/// list (RFC 2131 §4.3.1).
const DEFAULT_OPTS: &[v4::OptionCode] = &[
    v4::OptionCode::SubnetMask,
    v4::OptionCode::Router,
    v4::OptionCode::DomainNameServer,
    v4::OptionCode::Hostname,
    v4::OptionCode::DomainName,
    v4::OptionCode::BroadcastAddr,
    v4::OptionCode::NtpServers,
];

fn whole_seconds(t: Duration) -> u32 {
    if t.subsec_millis() >= 500 {
        t.as_secs() as u32 + 1
    } else {
        t.as_secs() as u32
    }
}

impl MsgContext<v6::Message> {
    /// get the global unicast addr associated with the received interface
    pub fn global(&self) -> Option<Ipv6Network> {
        self.global.and_then(|int| match int {
            IpNetwork::V6(int) => Some(int),
            _ => None,
        })
    }
    /// What identifies the client's link (RFC 8415 §13.1), `None` if that is the
    /// interface the message arrived on. It is the link-address of the relay agent
    /// or, for a client that sent the message directly to a unicast address and so
    /// can be elsewhere, its source address, unless that is link-local.
    pub fn client_link(&self) -> Option<Ipv6Addr> {
        match (self.relay(), self.meta.dst_ip, self.src_addr().ip()) {
            (Some(relay), ..) => relay.client_link(),
            (None, Some(IpAddr::V6(dst)), IpAddr::V6(src))
                if !dst.is_multicast() && !src.is_unicast_link_local() =>
            {
                Some(src)
            }
            _ => None,
        }
    }
    /// get the interface for the message. this should always be set
    pub fn interface(&self) -> Option<Ipv6Network> {
        self.interface.and_then(|int| match int {
            IpNetwork::V6(int) => Some(int),
            _ => None,
        })
    }

    /// get the response address to send the message to
    pub fn resp_addr(
        &mut self,
        default_port: bool,
        // soc: socket2::SockRef<'_>,
    ) -> SocketAddr {
        if !default_port {
            trace!("using non-default port for response");
            self.msg_buf().addr()
        } else {
            let mut src = self.src_addr();
            src.set_port(v6::CLIENT_PORT);
            src
        }
    }

    /// Looks in `decoded_msg` for `DhcpOption::ORO` and provides any options
    /// in `decoded_resp_msg` that are in `param_opts`.
    /// include the client identifier *if it was present* in the original message
    pub fn populate_opts(&mut self, param_opts: &v6::DhcpOptions) -> Option<()> {
        use dhcproto::v6::{DhcpOption, OptionCode};
        let resp = self.resp_msg.as_mut()?;

        // copy client id https://www.rfc-editor.org/rfc/rfc8415.html#section-18.3.9
        if let Some(id) = self.msg.opts().get(OptionCode::ClientId) {
            resp.opts_mut().insert(id.clone());
        }

        if let Some(DhcpOption::ORO(requested)) = self.msg.opts().get(OptionCode::ORO) {
            trace!(?requested, provided = ?param_opts, "requested opts");
            // look in the requested list of params
            for code in &requested.opts {
                // if we have that option, add it to the response -- once: v6
                // options may repeat, so a code requested many times would
                // otherwise multiply the size of the response
                if let Some(v) = param_opts.get(*code)
                    && resp.opts().get(*code).is_none()
                {
                    resp.opts_mut().insert(v.clone());
                }
            }
        }
        Some(())
    }

    /// records metrics for recvd DHCP message
    pub fn recv_metrics(&self) -> io::Result<()> {
        metrics::DHCPV6_BYTES_RECV.inc_by(self.bytes().len() as u64);
        match self.msg().msg_type() {
            v6::MessageType::Solicit => V6_RECV_TYPE_COUNT.solicit.inc(),
            v6::MessageType::Advertise => V6_RECV_TYPE_COUNT.advertise.inc(),
            v6::MessageType::Request => V6_RECV_TYPE_COUNT.request.inc(),
            v6::MessageType::Confirm => V6_RECV_TYPE_COUNT.confirm.inc(),
            v6::MessageType::Renew => V6_RECV_TYPE_COUNT.renew.inc(),
            v6::MessageType::Rebind => V6_RECV_TYPE_COUNT.rebind.inc(),
            v6::MessageType::Reply => V6_RECV_TYPE_COUNT.reply.inc(),
            v6::MessageType::Release => V6_RECV_TYPE_COUNT.release.inc(),
            v6::MessageType::Decline => V6_RECV_TYPE_COUNT.decline.inc(),
            v6::MessageType::Reconfigure => V6_RECV_TYPE_COUNT.reconf.inc(),
            v6::MessageType::InformationRequest => V6_RECV_TYPE_COUNT.inforeq.inc(),
            v6::MessageType::RelayForw => V6_RECV_TYPE_COUNT.relayforw.inc(),
            v6::MessageType::RelayRepl => V6_RECV_TYPE_COUNT.relayrepl.inc(),
            _ => {
                V6_RECV_TYPE_COUNT.unknown.inc();
            }
        }
        Ok(())
    }

    /// records metrics for sent DHCP message, if there is one: not every message gets
    /// a response
    pub fn sent_metrics(&self, elapsed: Duration) -> io::Result<()> {
        let elapsed = elapsed.as_secs_f64();
        let Some(resp) = self.resp_msg() else {
            return Ok(());
        };
        match resp.msg_type() {
            v6::MessageType::Solicit => V6_SENT_TYPE_COUNT.solicit.inc(),
            v6::MessageType::Advertise => {
                V6_SENT_TYPE_COUNT.advertise.inc();
                metrics::DHCPV6_REPLY_DURATION
                    .with_label_values(&["advertise"])
                    .observe(elapsed);
            }
            v6::MessageType::Request => V6_SENT_TYPE_COUNT.request.inc(),
            v6::MessageType::Confirm => {
                V6_SENT_TYPE_COUNT.confirm.inc();
                metrics::DHCPV6_REPLY_DURATION
                    .with_label_values(&["confirm"])
                    .observe(elapsed);
            }
            v6::MessageType::Renew => V6_SENT_TYPE_COUNT.renew.inc(),
            v6::MessageType::Rebind => V6_SENT_TYPE_COUNT.rebind.inc(),
            v6::MessageType::Reply => {
                V6_SENT_TYPE_COUNT.reply.inc();
                metrics::DHCPV6_REPLY_DURATION
                    .with_label_values(&["reply"])
                    .observe(elapsed);
            }
            v6::MessageType::Release => V6_SENT_TYPE_COUNT.release.inc(),
            v6::MessageType::Decline => V6_SENT_TYPE_COUNT.decline.inc(),
            v6::MessageType::Reconfigure => V6_SENT_TYPE_COUNT.reconf.inc(),
            v6::MessageType::InformationRequest => {
                V6_SENT_TYPE_COUNT.inforeq.inc();
                metrics::DHCPV6_REPLY_DURATION
                    .with_label_values(&["inforeq"])
                    .observe(elapsed);
            }
            v6::MessageType::RelayForw => V6_SENT_TYPE_COUNT.relayforw.inc(),
            v6::MessageType::RelayRepl => V6_SENT_TYPE_COUNT.relayrepl.inc(),
            _ => {
                V6_SENT_TYPE_COUNT.unknown.inc();
                metrics::DHCPV6_REPLY_DURATION
                    .with_label_values(&["unknown"])
                    .observe(elapsed);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    /// a Solicit whose options are `levels` of IA_TA, each inside the last
    fn nested_v6(levels: usize) -> Vec<u8> {
        let mut msg = vec![1, 0, 0, 1];
        for level in (0..levels).rev() {
            msg.extend(u16::from(v6::OptionCode::IATA).to_be_bytes());
            msg.extend(((level * 8 + 4) as u16).to_be_bytes());
            msg.extend([0; 4]);
        }
        msg
    }

    #[test]
    fn v6_deep_nesting_is_rejected_not_fatal() {
        // the deepest nesting a UDP datagram can hold
        let deep = nested_v6(8_000);
        assert!(v6::Message::server_decode(&deep).is_err());

        // the same inside a relay-forward
        let mut relayed = vec![u8::from(v6::MessageType::RelayForw), 0];
        relayed.extend([0; 32]);
        relayed.extend(u16::from(v6::OptionCode::RelayMsg).to_be_bytes());
        relayed.extend((deep.len() as u16).to_be_bytes());
        relayed.extend(&deep);
        assert!(v6::Message::server_decode(&relayed).is_err());

        // Rapid Commit consumes no bytes in the decoder whatever length it
        // declares, so nesting can hide behind a bogus one
        let mut hidden = deep[..4].to_vec();
        hidden.extend(u16::from(v6::OptionCode::RapidCommit).to_be_bytes());
        hidden.extend(u16::MAX.to_be_bytes());
        hidden.extend(&deep[4..]);
        assert!(v6::Message::server_decode(&hidden).is_err());
    }

    #[test]
    fn v6_nesting_limit_holds() {
        // the bound must hold in the decoder too: this fits a worker's stack
        assert!(v6::Message::server_decode(&nested_v6(V6_MAX_NESTING - 1)).is_ok());
        assert!(v6::Message::server_decode(&nested_v6(V6_MAX_NESTING + 1)).is_err());
    }

    #[test]
    fn v6_many_sibling_options_are_not_nesting() {
        let mut msg = v6::Message::new(v6::MessageType::Request);
        for id in 0..64 {
            let mut prefix_opts = v6::DhcpOptions::new();
            prefix_opts.insert(v6::DhcpOption::StatusCode(v6::StatusCode {
                status: v6::Status::Success,
                msg: String::new(),
            }));
            let mut opts = v6::DhcpOptions::new();
            opts.insert(v6::DhcpOption::IAPrefix(v6::IAPrefix {
                preferred_lifetime: 3,
                valid_lifetime: 4,
                prefix_len: 56,
                prefix_ip: "2001:db8::3".parse().unwrap(),
                opts: prefix_opts,
            }));
            let (t1, t2) = (3, 4);
            msg.opts_mut()
                .insert(v6::DhcpOption::IAPD(v6::IAPD { id, t1, t2, opts }));
        }
        let (decoded, _) = v6::Message::server_decode(&msg.to_vec().unwrap()).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn v6_repeated_oro_code_is_answered_once() -> anyhow::Result<()> {
        let dns = v6::OptionCode::DomainNameServers;
        let mut msg = v6::Message::new(v6::MessageType::InformationRequest);
        msg.opts_mut().insert(v6::DhcpOption::ORO(v6::ORO {
            opts: vec![dns; 1_000],
        }));
        let mut ctx = MsgContext::<v6::Message>::new(
            SerialMsg::from_msg(&msg, "[fe80::1]:546".parse()?)?,
            RecvMeta::default(),
            Arc::new(State::new(10)),
        )?;
        ctx.set_resp_msg(v6::Message::new(v6::MessageType::Reply));
        let mut params = v6::DhcpOptions::new();
        params.insert(v6::DhcpOption::DomainNameServers(vec![
            "2001:db8::53".parse()?,
        ]));
        ctx.populate_opts(&params).unwrap();
        let resp = ctx.resp_msg().unwrap();
        assert_eq!(resp.opts().iter().count(), 1);
        assert!(resp.opts().get(dns).is_some());
        Ok(())
    }

    fn blank_msg() -> anyhow::Result<(v4::Message, SocketAddr, Arc<State>)> {
        let msg = v4::Message::new(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            &[0, 1, 2, 3, 4, 5],
        );
        let state = Arc::new(State::new(10));
        let addr = "1.2.3.4:67".parse()?;
        Ok((msg, addr, state))
    }

    fn assert_opt(ctx: &MsgContext<v4::Message>, opt: v4::DhcpOption) {
        assert_eq!(
            &opt,
            ctx.resp_msg()
                .unwrap()
                .opts()
                .get(v4::OptionCode::from(&opt))
                .unwrap()
        );
    }

    /// the context for `msg`, with an empty response
    fn v4_ctx(msg: &v4::Message) -> anyhow::Result<MsgContext<v4::Message>> {
        let addr: SocketAddr = "1.2.3.4:67".parse()?;
        let meta = RecvMeta {
            addr,
            ..RecvMeta::default()
        };
        let mut ctx = MsgContext::<v4::Message>::new(
            SerialMsg::from_msg(msg, addr)?,
            meta,
            Arc::new(State::new(10)),
        )?;
        let mut resp = v4::Message::default();
        resp.set_giaddr(msg.giaddr());
        ctx.set_resp_msg(resp);
        Ok(ctx)
    }

    /// a DHCPREQUEST with the options that a reply must return
    fn request_to_echo() -> (v4::Message, [v4::DhcpOption; 3]) {
        use v4::relay::{RelayAgentInformation, RelayInfo};
        let mut info = RelayAgentInformation::default();
        info.insert(RelayInfo::AgentCircuitId(b"ge-0/0/1".to_vec()));
        let echoed = [
            v4::DhcpOption::ClientIdentifier(vec![1, 2, 0, 0, 0, 0, 1]),
            v4::DhcpOption::RelayAgentInformation(info),
            v4::DhcpOption::SubnetSelection([10, 0, 2, 0].into()),
        ];
        let mut msg = v4::Message::default();
        msg.opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Request));
        for opt in &echoed {
            msg.opts_mut().insert(opt.clone());
        }
        (msg, echoed)
    }

    #[test]
    fn nak_echoes_client_id_and_relay_info() -> anyhow::Result<()> {
        let (mut msg, echoed) = request_to_echo();
        msg.set_giaddr([10, 0, 1, 1]);
        let mut ctx = v4_ctx(&msg)?;
        ctx.select_subnet(true)?;
        let opts = ctx.resp_msg_mut().unwrap().opts_mut();
        opts.insert(v4::DhcpOption::ServerIdentifier([10, 0, 0, 1].into()));
        opts.insert(v4::DhcpOption::AddressLeaseTime(60));
        ctx.update_resp_msg(v4::MessageType::Nak).unwrap();

        for opt in echoed {
            assert_opt(&ctx, opt);
        }
        assert_opt(&ctx, v4::DhcpOption::MessageType(v4::MessageType::Nak));
        assert_opt(&ctx, v4::DhcpOption::ServerIdentifier([10, 0, 0, 1].into()));
        assert_eq!(ctx.resp_msg().unwrap().opts().len(), 5);
        Ok(())
    }

    /// Option 118 is returned to a requester that may use it, in every reply, and to
    /// nobody else (RFC 3011 §2).
    #[test]
    fn subnet_selection_is_returned_if_allowed() -> anyhow::Result<()> {
        let (mut msg, [client_id, relay_info, selection]) = request_to_echo();
        for (giaddr, allowed, returned) in [
            ([10, 0, 1, 1], Some(true), true),
            ([10, 0, 1, 1], Some(false), false),
            // no choice was made
            ([10, 0, 1, 1], None, false),
            // no requester
            ([0, 0, 0, 0], Some(true), false),
        ] {
            for nak in [false, true] {
                msg.set_giaddr(giaddr);
                let mut ctx = v4_ctx(&msg)?;
                ctx.set_interface("10.0.0.2/24".parse::<Ipv4Network>()?);
                if let Some(allowed) = allowed {
                    ctx.select_subnet(allowed)?;
                }
                if nak {
                    ctx.update_resp_msg(v4::MessageType::Nak).unwrap();
                } else {
                    ctx.populate_opts(&v4::DhcpOptions::new()).unwrap();
                }
                assert_opt(&ctx, client_id.clone());
                assert_opt(&ctx, relay_info.clone());
                let opts = ctx.resp_msg().unwrap().opts();
                let got = opts.get(v4::OptionCode::SubnetSelection);
                let expected = returned.then_some(&selection);
                assert_eq!(got, expected, "{giaddr:?} {allowed:?} {nak}");
            }
        }
        Ok(())
    }

    #[test]
    fn relayed_nak_sets_broadcast() -> anyhow::Result<()> {
        for (giaddr, broadcast) in [([10, 0, 1, 1], true), ([0, 0, 0, 0], false)] {
            let mut msg = request_to_echo().0;
            msg.set_giaddr(giaddr);
            let mut ctx = v4_ctx(&msg)?;
            ctx.update_resp_msg(v4::MessageType::Nak).unwrap();
            let resp = ctx.resp_msg().unwrap();
            assert_eq!(resp.flags().broadcast(), broadcast, "{giaddr:?}");
            assert_eq!(resp.giaddr(), Ipv4Addr::from(giaddr));
        }
        Ok(())
    }

    /// RFC 2132 §9.10: the minimum legal value is 576
    #[test]
    fn max_message_size_has_a_minimum() -> anyhow::Result<()> {
        for (sent, expected) in [
            (None, None),
            (Some(0), Some(576)),
            (Some(300), Some(576)),
            (Some(575), Some(576)),
            (Some(576), Some(576)),
            (Some(1500), Some(1500)),
            (Some(u16::MAX), Some(65535)),
        ] {
            let mut msg = request_to_echo().0;
            if let Some(size) = sent {
                msg.opts_mut().insert(v4::DhcpOption::MaxMessageSize(size));
            }
            assert_eq!(v4_ctx(&msg)?.max_message_size(), expected);
        }
        Ok(())
    }

    #[test]
    fn nak_to_renewing_client_is_broadcast() -> anyhow::Result<()> {
        use v4::MessageType as T;
        let soc = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let cases: [(T, [u8; 4], &str); 4] = [
            (T::Ack, [0, 0, 0, 0], "10.0.1.50:68"),
            (T::Nak, [0, 0, 0, 0], "255.255.255.255:68"),
            (T::Ack, [10, 0, 1, 1], "10.0.1.1:67"),
            (T::Nak, [10, 0, 1, 1], "10.0.1.1:67"),
        ];
        for (msg_type, giaddr, dst) in cases {
            let mut msg = request_to_echo().0;
            msg.set_giaddr(giaddr).set_ciaddr([10, 0, 1, 50]);
            let mut ctx = v4_ctx(&msg)?;
            ctx.update_resp_msg(msg_type).unwrap();
            let addr = ctx.resp_addr(true, socket2::SockRef::from(&soc));
            assert_eq!(addr, dst.parse()?, "{msg_type:?} {giaddr:?}");
        }
        Ok(())
    }

    /// the option codes in the reply to `msg`, received on 10.0.0.2/24
    fn populated(
        msg: &v4::Message,
        params: &v4::DhcpOptions,
    ) -> anyhow::Result<(Vec<u8>, MsgContext<v4::Message>)> {
        let mut ctx = v4_ctx(msg)?;
        ctx.set_interface("10.0.0.2/24".parse::<Ipv4Network>()?);
        ctx.populate_opts(params).unwrap();
        let resp = ctx.resp_msg().unwrap();
        let codes = resp.opts().iter().map(|(code, _)| (*code).into());
        Ok((codes.collect(), ctx))
    }

    /// options 1 to 19, 28, 42 and 43
    fn many_params() -> v4::DhcpOptions {
        use v4::{DhcpOption, OptionCode, UnknownOption};
        (1..=19)
            .chain([28, 42, 43])
            .map(OptionCode::from)
            .map(|code| DhcpOption::Unknown(UnknownOption::new(code, vec![1])))
            .collect()
    }

    #[test]
    fn no_router_unless_configured() -> anyhow::Result<()> {
        use v4::{DhcpOption, OptionCode};
        let mut msg = v4::Message::default();
        msg.opts_mut()
            .insert(DhcpOption::MessageType(v4::MessageType::Discover));
        msg.opts_mut().insert(DhcpOption::ParameterRequestList(vec![
            OptionCode::SubnetMask,
            OptionCode::Router,
            OptionCode::BroadcastAddr,
        ]));
        // mask and broadcast address are those of the interface
        let (codes, ctx) = populated(&msg, &v4::DhcpOptions::new())?;
        assert_eq!(codes, [1, 28]);
        assert_opt(&ctx, DhcpOption::SubnetMask([255, 255, 255, 0].into()));
        assert_opt(&ctx, DhcpOption::BroadcastAddr([10, 0, 0, 255].into()));

        let mut params = v4::DhcpOptions::new();
        params.insert(DhcpOption::Router(vec![[10, 0, 0, 1].into()]));
        params.insert(DhcpOption::SubnetMask([255, 255, 255, 128].into()));
        let (codes, ctx) = populated(&msg, &params)?;
        assert_eq!(codes, [1, 3, 28]);
        assert_opt(&ctx, DhcpOption::Router(vec![[10, 0, 0, 1].into()]));
        assert_opt(&ctx, DhcpOption::SubnetMask([255, 255, 255, 128].into()));

        // not on the subnet of the interface: nothing is derived from it
        msg.set_giaddr([10, 0, 9, 1]);
        assert!(populated(&msg, &v4::DhcpOptions::new())?.0.is_empty());
        Ok(())
    }

    #[test]
    fn no_prl_sends_standard_set() -> anyhow::Result<()> {
        use v4::{DhcpOption, OptionCode};
        let mut msg = v4::Message::default();
        msg.opts_mut()
            .insert(DhcpOption::MessageType(v4::MessageType::Discover));
        let (codes, _) = populated(&msg, &many_params())?;
        assert_eq!(codes, [1, 3, 6, 12, 15, 28, 42]);
        // only what is configured; the mask is the interface's
        let (codes, _) = populated(&msg, &v4::DhcpOptions::new())?;
        assert_eq!(codes, [1]);
        // a client that has a list gets what is in it
        msg.opts_mut().insert(DhcpOption::ParameterRequestList(vec![
            OptionCode::VendorExtensions,
        ]));
        let (codes, _) = populated(&msg, &many_params())?;
        assert_eq!(codes, [1, 3, 43]);
        Ok(())
    }

    #[test]
    fn bootp_option_set() -> anyhow::Result<()> {
        let (codes, _) = populated(&v4::Message::default(), &many_params())?;
        let rfc1497: Vec<u8> = (1..=18).chain([28, 42]).collect();
        assert_eq!(codes, rfc1497);
        Ok(())
    }

    const GIADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);
    const LINK: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 0);
    const SELECTION: Ipv4Addr = Ipv4Addr::new(10, 0, 3, 0);
    const CIADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 4, 50);
    const REQUESTED: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 50);
    const OWN: Ipv4Addr = Ipv4Addr::new(10, 0, 6, 1);

    /// A kind of message: its type, whether it has `ciaddr`, option 50 and option 54,
    /// and whether `ciaddr` says where the client is if no relay agent does.
    type Kind = (Option<v4::MessageType>, bool, bool, bool, bool);

    fn kinds() -> Vec<Kind> {
        use v4::MessageType as T;
        let (request, inform) = (Some(T::Request), Some(T::Inform));
        vec![
            (Some(T::Discover), false, false, false, false),
            (Some(T::Discover), true, true, false, false),
            // SELECTING
            (request, false, true, true, false),
            (request, true, true, true, false),
            // INIT-REBOOT
            (request, false, true, false, false),
            // RENEWING and REBINDING, also with an option that doesn't belong there
            (request, true, false, false, true),
            (request, true, true, false, true),
            (request, true, false, true, true),
            // without any address
            (request, false, false, false, false),
            (inform, true, false, false, true),
            (inform, false, false, false, false),
            (Some(T::Decline), false, true, true, false),
            (Some(T::Decline), true, true, true, false),
            (Some(T::Release), true, false, true, true),
            (Some(T::Release), false, false, true, false),
            // BOOTP
            (None, false, false, false, false),
            (None, true, false, false, false),
        ]
    }

    fn message((msg_type, ciaddr, requested, server_id, _): Kind) -> v4::Message {
        let mut msg = v4::Message::default();
        if ciaddr {
            msg.set_ciaddr(CIADDR);
        }
        let opts = msg.opts_mut();
        if let Some(msg_type) = msg_type {
            opts.insert(v4::DhcpOption::MessageType(msg_type));
        }
        if requested {
            opts.insert(v4::DhcpOption::RequestedIpAddress(REQUESTED));
        }
        if server_id {
            opts.insert(v4::DhcpOption::ServerIdentifier(OWN));
        }
        msg
    }

    fn insert_link(msg: &mut v4::Message, link: Ipv4Addr) {
        use v4::relay::{RelayAgentInformation, RelayInfo};
        let mut info = RelayAgentInformation::default();
        info.insert(RelayInfo::LinkSelection(link));
        msg.opts_mut()
            .insert(v4::DhcpOption::RelayAgentInformation(info));
    }

    /// Every kind of message, relayed and not, with and without link selection and
    /// option 118, from a requester that may use option 118 and one that may not.
    #[test]
    fn network_of_a_message() {
        use SubnetSource as S;
        for kind in kinds() {
            for case in 0..16u8 {
                let [relayed, link, selection, allowed] =
                    [1, 2, 4, 8].map(|bit: u8| case & bit != 0);
                let mut msg = message(kind);
                if relayed {
                    msg.set_giaddr(GIADDR);
                }
                if link {
                    insert_link(&mut msg, LINK);
                }
                if selection {
                    msg.opts_mut()
                        .insert(v4::DhcpOption::SubnetSelection(SELECTION));
                }
                let (addr, source) = match (relayed, link, selection && allowed) {
                    (true, true, _) => (LINK, S::LinkSelection),
                    (true, false, true) => (SELECTION, S::SubnetSelection),
                    (true, false, false) => (GIADDR, S::Giaddr),
                    (false, ..) if kind.4 => (CIADDR, S::Ciaddr),
                    (false, ..) => (OWN, S::Interface),
                };
                let expected = SelectedSubnet {
                    addr,
                    source,
                    ignored_selection: (selection && !(relayed && allowed)).then_some(SELECTION),
                    ignored_link: (link && !relayed).then_some(LINK),
                    returns_selection: relayed && selection && allowed,
                };
                let what = format!(
                    "{kind:?} relayed: {relayed}, link: {link}, selection: {selection}, \
                     allowed: {allowed}"
                );
                let got = choose_subnet(&msg, Some(OWN), allowed);
                assert_eq!(got, Some(expected), "{what}");
                // the interface is only needed if nothing else says it
                let got = choose_subnet(&msg, None, allowed);
                assert_eq!(got.is_none(), source == S::Interface, "{what}");
            }
        }
    }

    /// An unspecified address is taken as it is, like that of any other network that
    /// isn't configured: the message belongs to none.
    #[test]
    fn unspecified_selection_does_not_fall_back() {
        let any = Ipv4Addr::UNSPECIFIED;
        let mut msg = message((Some(v4::MessageType::Discover), false, false, false, false));
        msg.set_giaddr(GIADDR);
        msg.opts_mut().insert(v4::DhcpOption::SubnetSelection(any));
        let got = choose_subnet(&msg, Some(OWN), true).unwrap();
        assert_eq!((got.addr, got.source), (any, SubnetSource::SubnetSelection));
        let got = choose_subnet(&msg, Some(OWN), false).unwrap();
        assert_eq!((got.addr, got.source), (GIADDR, SubnetSource::Giaddr));
        insert_link(&mut msg, any);
        let got = choose_subnet(&msg, Some(OWN), false).unwrap();
        assert_eq!((got.addr, got.source), (any, SubnetSource::LinkSelection));
    }

    /// The choice is made once. Without one, option 118 doesn't count.
    #[test]
    fn network_is_chosen_once() -> anyhow::Result<()> {
        let mut msg = message((Some(v4::MessageType::Discover), false, false, false, false));
        let mut ctx = v4_ctx(&msg)?;
        assert!(ctx.subnet().is_err());
        assert!(ctx.select_subnet(false).is_err());
        ctx.set_interface("10.0.6.1/24".parse::<Ipv4Network>()?);
        assert_eq!(ctx.subnet()?, OWN);

        msg.set_giaddr(GIADDR);
        msg.opts_mut()
            .insert(v4::DhcpOption::SubnetSelection(SELECTION));
        let mut ctx = v4_ctx(&msg)?;
        assert_eq!(ctx.subnet()?, GIADDR);
        let selected = ctx.select_subnet(true)?;
        assert_eq!(selected.addr, SELECTION);
        assert_eq!(ctx.selected_subnet()?, selected);
        assert_eq!(ctx.subnet()?, SELECTION);
        Ok(())
    }

    /// The state of a DHCPREQUEST and its network without a relay agent follow the same
    /// rule: the network is that of `ciaddr` in a renewal, and that of the interface in
    /// any other. A server identifier or the same address in option 50 is no reason to
    /// see an answer to an offer in a renewal.
    #[test]
    fn state_and_network_of_a_request() -> anyhow::Result<()> {
        let (none, other) = (Ipv4Addr::UNSPECIFIED, REQUESTED);
        let selecting = RequestState::Selecting { requested: other };
        let init_reboot = RequestState::InitReboot { requested: other };
        let renewing = RequestState::Renewing { ciaddr: CIADDR };
        for (ciaddr, requested, server_id, expected) in [
            (none, Some(other), true, selecting),
            (CIADDR, Some(other), true, selecting),
            (none, Some(other), false, init_reboot),
            (CIADDR, None, false, renewing),
            (CIADDR, None, true, renewing),
            (CIADDR, Some(CIADDR), true, renewing),
            (CIADDR, Some(CIADDR), false, renewing),
            (CIADDR, Some(other), false, renewing),
            (none, None, true, RequestState::Unknown),
            (none, None, false, RequestState::Unknown),
        ] {
            let request = Some(v4::MessageType::Request);
            let mut msg = message((request, false, false, server_id, false));
            msg.set_ciaddr(ciaddr);
            if let Some(ip) = requested {
                msg.opts_mut()
                    .insert(v4::DhcpOption::RequestedIpAddress(ip));
            }
            let what = format!("{ciaddr} {requested:?} {server_id}");
            let mut ctx = v4_ctx(&msg)?;
            ctx.set_interface("10.0.6.1/24".parse::<Ipv4Network>()?);
            assert_eq!(ctx.request_state(), expected, "{what}");
            let renewal = expected == renewing;
            let network = if renewal { CIADDR } else { OWN };
            assert_eq!(ctx.subnet()?, network, "{what}");
            let address = match expected {
                RequestState::Unknown => None,
                _ if renewal => Some(CIADDR),
                _ => Some(other),
            };
            assert_eq!(expected.address(), address, "{what}");

            ctx.meta.dst_ip = Some(Ipv4Addr::BROADCAST.into());
            let broadcast = match expected {
                RequestState::Renewing { ciaddr } => RequestState::Rebinding { ciaddr },
                state => state,
            };
            assert_eq!(ctx.request_state(), broadcast, "{what}");
        }
        Ok(())
    }

    /// Not every message gets a response, and that is no error.
    #[test]
    fn sent_metrics_without_a_response() -> anyhow::Result<()> {
        let mut ctx = v4_ctx(&request_to_echo().0)?;
        ctx.update_resp_msg(v4::MessageType::Nak).unwrap();
        // other tests in this process may count as well
        let before = SENT_TYPE_COUNT.nak.get();
        ctx.sent_metrics(Duration::ZERO)?;
        assert!(SENT_TYPE_COUNT.nak.get() > before);
        ctx.resp_msg_take();
        ctx.sent_metrics(Duration::ZERO)?;

        let msg = v6::Message::new(v6::MessageType::Renew);
        let mut ctx = MsgContext::<v6::Message>::new(
            SerialMsg::from_msg(&msg, "[fe80::1]:546".parse()?)?,
            RecvMeta::default(),
            Arc::new(State::new(10)),
        )?;
        ctx.sent_metrics(Duration::ZERO)?;
        ctx.set_resp_msg(v6::Message::new(v6::MessageType::Reply));
        let before = V6_SENT_TYPE_COUNT.reply.get();
        ctx.sent_metrics(Duration::ZERO)?;
        assert!(V6_SENT_TYPE_COUNT.reply.get() > before);
        Ok(())
    }

    /// `ciaddr` is what the client asks for, except in a DISCOVER.
    #[test]
    fn requested_address() -> anyhow::Result<()> {
        use v4::MessageType as T;
        for (msg_type, ciaddr, requested, expected) in [
            (Some(T::Discover), true, true, Some(REQUESTED)),
            (Some(T::Discover), true, false, None),
            (Some(T::Request), true, true, Some(CIADDR)),
            (Some(T::Request), false, true, Some(REQUESTED)),
            (None, true, false, Some(CIADDR)),
        ] {
            let msg = message((msg_type, ciaddr, requested, false, false));
            assert_eq!(v4_ctx(&msg)?.requested_ip(), expected, "{msg_type:?}");
        }
        Ok(())
    }

    // tests that the parameters in `decoded_msg` get fulfilled with a
    // given `opts` and placed in `decoded_resp_msg`
    #[test]
    fn test_param_req_list() -> anyhow::Result<()> {
        let (mut msg, addr, state) = blank_msg()?;
        // opt codes we are requesting
        msg.opts_mut()
            .insert(v4::DhcpOption::ParameterRequestList(vec![
                v4::OptionCode::Router,
            ]));
        // opts used to serve requests
        let mut opts = v4::DhcpOptions::default();
        opts.insert(v4::DhcpOption::Router(vec![[1, 2, 3, 4].into()]));
        opts.insert(v4::DhcpOption::DomainNameServer(vec![[1, 2, 3, 4].into()]));
        let meta = RecvMeta {
            addr,
            ..RecvMeta::default()
        };
        let mut ctx = MsgContext::<v4::Message>::new(
            SerialMsg::new(Bytes::from(msg.to_vec()?), addr),
            meta,
            state,
        )?;
        ctx.resp_msg = Some(v4::Message::new(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            &[1, 2, 3, 4, 5, 6],
        ));
        // parse param req list, supplying opts
        ctx.populate_opts_lease(
            &opts,
            Duration::from_secs(3600),
            Duration::from_secs(3600 / 2),
            Duration::from_secs(3600 - (3600 * 7 / 8)),
        );
        // expect Router to be avail in ctx
        assert_opt(&ctx, v4::DhcpOption::Router(vec![[1, 2, 3, 4].into()]));
        assert_opt(&ctx, v4::DhcpOption::AddressLeaseTime(3600));
        assert_opt(&ctx, v4::DhcpOption::Renewal(3600 / 2));
        assert_opt(&ctx, v4::DhcpOption::Rebinding(3600 - (3600 * 7 / 8)));

        Ok(())
    }

    #[test]
    fn test_relay_agent_resp() -> anyhow::Result<()> {
        let (mut msg, addr, state) = blank_msg()?;

        let mut rinfo = v4::relay::RelayAgentInformation::default();
        rinfo.insert(v4::relay::RelayInfo::LinkSelection([4, 5, 6, 7].into()));
        let backup = rinfo.clone();
        // add relay agent info to received msg
        msg.opts_mut()
            .insert(v4::DhcpOption::RelayAgentInformation(rinfo));
        let meta = RecvMeta {
            addr,
            ..RecvMeta::default()
        };
        let mut ctx = MsgContext::<v4::Message>::new(
            SerialMsg::new(Bytes::from(msg.to_vec()?), addr),
            meta,
            state,
        )?;
        ctx.resp_msg = Some(v4::Message::new(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            &[1, 2, 3, 4, 5, 6],
        ));
        // garbage opts to satisfy fn
        let mut opts = v4::DhcpOptions::default();
        opts.insert(v4::DhcpOption::Router(vec![[1, 2, 3, 4].into()]));
        opts.insert(v4::DhcpOption::DomainNameServer(vec![[1, 2, 3, 4].into()]));
        // parse param req list, supplying opts
        ctx.populate_opts(&opts);

        // expect relay agent to be in resp
        assert_opt(&ctx, v4::DhcpOption::RelayAgentInformation(backup));
        Ok(())
    }

    #[test]
    fn test_take() -> anyhow::Result<()> {
        let (mut msg, addr, state) = blank_msg()?;
        // opt codes we are requesting
        msg.opts_mut()
            .insert(v4::DhcpOption::ParameterRequestList(vec![
                v4::OptionCode::Router,
            ]));
        // opts used to serve requests
        let mut opts = v4::DhcpOptions::default();
        opts.insert(v4::DhcpOption::Router(vec![[1, 2, 3, 4].into()]));
        opts.insert(v4::DhcpOption::DomainNameServer(vec![[1, 2, 3, 4].into()]));
        let meta = RecvMeta {
            addr,
            ..RecvMeta::default()
        };
        let mut ctx = MsgContext::<v4::Message>::new(
            SerialMsg::new(Bytes::from(msg.to_vec()?), addr),
            meta,
            state,
        )?;
        ctx.resp_msg = Some(v4::Message::new(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            &[1, 2, 3, 4, 5, 6],
        ));

        ctx.resp_msg_take();
        assert_eq!(ctx.resp_msg, None);
        Ok(())
    }
}
