//! The relay agent as a whole: roles of the interfaces, rate limits, counters,
//! and what to send where. Sending itself is behind [`Network`]. The part for DHCPv6
//! is in [`crate::relay_v6`]; `State` serves both.

use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    net::Ipv4Addr,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};

use tracing::{debug, info, warn};

use crate::{
    config::{ClientV4, V4},
    counters::{DropReason, InterfaceCounters},
    iface::{HostAddresses, Interface},
    l2,
    limit::TokenBucket,
    option82::{self, Context},
    v4::{self, Delivery, Origin, RxMeta},
};

/// How the relay agent sends. Nothing is queued: what the kernel doesn't take at
/// once is lost, and the client asks again.
pub trait Network {
    /// Port 67 to port 67 of `server`, from `source`, wherever the route leads.
    fn to_server(&self, source: Ipv4Addr, server: Ipv4Addr, message: &[u8]) -> io::Result<()>;
    /// Port 67 to 255.255.255.255, port 68, on one interface.
    fn broadcast(&self, ifindex: u32, source: Ipv4Addr, message: &[u8]) -> io::Result<()>;
    /// A finished IPv4 packet to a hardware address.
    fn frame(&self, ifindex: u32, to: [u8; 6], packet: &[u8]) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// position in the config
    Client(usize),
    Upstream(usize),
}

#[derive(Debug)]
pub(crate) struct Client<L> {
    /// what is true of the interface only while it exists; `None` while it, or our
    /// address on it, is missing
    pub link: Option<L>,
    pub bucket: TokenBucket,
    pub counters: InterfaceCounters,
    /// a failure to send to a client was logged in this interval
    pub warned: bool,
}

#[derive(Debug)]
pub(crate) struct Upstream {
    /// `None` while it is missing
    pub index: Option<u32>,
    pub counters: InterfaceCounters,
}

/// What the relay agent knows of the interfaces, for one protocol. DHCPv4 and DHCPv6
/// each have their own, with limits and counters, so neither can use up those of the
/// other.
#[derive(Debug)]
pub(crate) struct State<L> {
    protocol: &'static str,
    /// in the order of the config
    pub clients: Vec<Client<L>>,
    pub upstream: Vec<Upstream>,
    /// for each server, whether a failure to send to it was logged in this interval
    pub warned_servers: Vec<bool>,
    /// for messages from interfaces that aren't in the config
    other: InterfaceCounters,
    pub roles: HashMap<u32, Role>,
    /// the totals when the counters were last logged, in the order of
    /// [`State::counters`]
    logged: Vec<u64>,
}

impl<L> State<L> {
    /// `clients` are the names of the client interfaces with their rate limits.
    pub fn new<'a>(
        protocol: &'static str,
        clients: impl Iterator<Item = (&'a str, u32)>,
        upstream: &[String],
        servers: usize,
        now: Instant,
    ) -> Self {
        let clients: Vec<_> = clients
            .map(|(name, rate_limit)| Client {
                link: None,
                bucket: TokenBucket::new(rate_limit, now),
                counters: InterfaceCounters::new(name),
                warned: false,
            })
            .collect();
        let upstream: Vec<_> = upstream
            .iter()
            .map(|name| Upstream {
                index: None,
                counters: InterfaceCounters::new(name),
            })
            .collect();
        Self {
            protocol,
            logged: vec![0; clients.len() + upstream.len() + 1],
            warned_servers: vec![false; servers],
            clients,
            upstream,
            other: InterfaceCounters::new("(others)"),
            roles: HashMap::new(),
        }
    }

    /// Take over the current interfaces. `link` tells whether the client interface at
    /// a position can be served, and `changed` is called if that is new.
    pub fn update(
        &mut self,
        interfaces: &[Interface],
        link: impl Fn(usize, &Interface) -> Option<L>,
        changed: impl Fn(usize, bool),
    ) {
        let by_name: HashMap<_, _> = interfaces
            .iter()
            .map(|iface| (iface.name.as_str(), iface))
            .collect();
        self.roles.clear();
        let protocol = self.protocol;
        for (i, upstream) in self.upstream.iter_mut().enumerate() {
            let name = upstream.counters.name();
            let index = by_name.get(name).map(|iface| iface.index);
            if let Some(index) = index {
                self.roles.insert(index, Role::Upstream(i));
            }
            match (upstream.index.is_some(), index.is_some()) {
                (true, false) => warn!(interface = %name, protocol, "upstream interface is gone"),
                (false, true) => {
                    info!(interface = %name, protocol, "accepting replies of servers");
                }
                _ => {}
            }
            upstream.index = index;
        }
        for (i, client) in self.clients.iter_mut().enumerate() {
            let iface = by_name.get(client.counters.name());
            if let Some(iface) = iface {
                self.roles.insert(iface.index, Role::Client(i));
            }
            let link = iface.and_then(|iface| link(i, iface));
            if client.link.is_some() != link.is_some() {
                changed(i, link.is_some());
            }
            client.link = link;
        }
    }

    /// Count and log a message that wasn't forwarded.
    pub fn dropped(&self, ifindex: u32, source: impl std::fmt::Display, reason: DropReason) {
        let counters = match self.roles.get(&ifindex) {
            Some(&Role::Client(i)) => self.clients.get(i).map(|client| &client.counters),
            Some(&Role::Upstream(i)) => self.upstream.get(i).map(|upstream| &upstream.counters),
            None => None,
        };
        let counters = counters.unwrap_or(&self.other);
        counters.count_drop(reason);
        debug!(
            interface = %counters.name(),
            ifindex,
            source = %source,
            reason = reason.name(),
            "dropped a message"
        );
    }

    /// Client interfaces, then upstream interfaces, in the order of the config;
    /// last what arrived on other interfaces.
    pub fn counters(&self) -> impl Iterator<Item = &InterfaceCounters> {
        let clients = self.clients.iter().map(|client| &client.counters);
        let upstream = self.upstream.iter().map(|upstream| &upstream.counters);
        clients.chain(upstream).chain([&self.other])
    }

    /// Log the counters of every interface on which something happened since the
    /// last time. They count from the start of the process. This also begins a new
    /// interval, in which the first failure to send to each server and to the clients
    /// of each interface is logged again.
    pub fn log_counters(&mut self) {
        self.warned_servers.fill(false);
        for client in &mut self.clients {
            client.warned = false;
        }
        let mut logged = std::mem::take(&mut self.logged);
        for (counters, logged) in self.counters().zip(&mut logged) {
            let total = counters.total();
            if total == *logged {
                continue;
            }
            // left out of the line if it is 0, as without the option
            let omitted =
                |counter: &AtomicU64| Some(counter.load(Relaxed)).filter(|&count| count > 0);
            info!(
                interface = %counters.name(),
                requests = counters.requests.load(Relaxed),
                replies = counters.replies.load(Relaxed),
                send_errors = counters.send_errors.load(Relaxed),
                option_82_omitted = omitted(&counters.option_82_omitted),
                option_79_omitted = omitted(&counters.option_79_omitted),
                prefixes_refused = omitted(&counters.prefixes_refused),
                dropped = %counters.drops(),
                "{} counters",
                self.protocol
            );
            *logged = total;
        }
        self.logged = logged;
    }
}

/// What is true of a client interface only while it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    index: u32,
    ethernet: bool,
    /// the address of the subnet that our `giaddr` is in
    subnet: Ipv4Addr,
}

/// A request with option 82, if that is configured and possible, and the address to send it
/// from: the one in `giaddr`, unless that is a downstream relay agent's.
fn for_servers<'a>(
    request: &'a [u8],
    origin: Origin,
    config: &ClientV4,
    context: &Context,
    counters: &InterfaceCounters,
) -> (Cow<'a, [u8]>, Ipv4Addr) {
    if origin == Origin::Client && config.option_82.is_some() {
        if let Some(message) = option82::add(request, config, context) {
            let source = config.link_selection().unwrap_or(config.giaddr);
            return (Cow::Owned(message), source);
        }
        debug!(interface = %config.name, "relaying a message without option 82");
        counters.option_82_omitted.fetch_add(1, Relaxed);
    }
    (Cow::Borrowed(request), config.giaddr)
}

/// The DHCPv4 relay agent.
#[derive(Debug)]
pub struct Relay {
    config: V4,
    state: State<Link>,
    host: HostAddresses,
    /// The smallest MTU of the upstream interfaces, since the route decides which of them
    /// a message leaves by. `None` if one isn't known.
    mtu: Option<usize>,
}

impl Relay {
    /// `interfaces` are those the config was validated with.
    pub fn new(config: V4, interfaces: &[Interface], now: Instant) -> Self {
        let clients = config
            .client_interfaces
            .iter()
            .map(|client| (client.name.as_str(), client.rate_limit));
        let mut relay = Self {
            state: State::new(
                "DHCPv4",
                clients,
                &config.upstream_interfaces,
                config.servers.len(),
                now,
            ),
            config,
            host: HostAddresses::default(),
            mtu: None,
        };
        relay.update_interfaces(interfaces);
        relay
    }

    /// Take over the current interfaces and addresses. An interface that is gone,
    /// or that lost the address the relay uses, isn't served until that is back. With
    /// link selection it needs `upstream_address` too.
    /// Another address is never used instead (RFC 1542 §4.1.1: "use it
    /// consistently").
    pub fn update_interfaces(&mut self, interfaces: &[Interface]) {
        self.host = HostAddresses::new(interfaces);
        let upstream = interfaces
            .iter()
            .filter(|iface| self.config.upstream_interfaces.contains(&iface.name))
            .map(|iface| usize::try_from(iface.mtu?).ok());
        let mtu: Option<Vec<_>> = upstream.collect();
        self.mtu = mtu.and_then(|mtu| mtu.into_iter().min());

        let host = &self.host;
        let clients = &self.config.client_interfaces;
        self.state.update(
            interfaces,
            |i, iface| {
                let client = clients.get(i)?;
                let net = iface.v4.iter().find(|net| net.addr() == client.giaddr)?;
                if client
                    .link_selection()
                    .is_some_and(|addr| !host.is_local(addr))
                {
                    return None;
                }
                Some(Link {
                    index: iface.index,
                    ethernet: iface.ethernet,
                    subnet: net.network(),
                })
            },
            |i, served| {
                let Some(client @ ClientV4 { name, giaddr, .. }) = clients.get(i) else {
                    return;
                };
                // left out without link selection
                let upstream_address = client.link_selection().map(tracing::field::display);
                if served {
                    info!(interface = %name, %giaddr, upstream_address, "relaying DHCPv4");
                } else {
                    warn!(
                        interface = %name,
                        %giaddr,
                        upstream_address,
                        "not relaying: the interface or its address is gone"
                    );
                }
            },
        );
    }

    /// Process the message in `buf`, and send what follows from it.
    pub fn handle(&mut self, buf: &mut [u8], meta: &RxMeta, now: Instant, network: &impl Network) {
        let result = match self.state.roles.get(&meta.ifindex) {
            Some(&Role::Client(i)) => self.request(i, buf, meta, now, network),
            Some(&Role::Upstream(_)) => self.reply(buf, meta, network),
            None => Err(DropReason::UnknownInterface),
        };
        if let Err(reason) = result {
            self.state.dropped(meta.ifindex, meta.source, reason);
        }
    }

    fn request(
        &mut self,
        i: usize,
        buf: &mut [u8],
        meta: &RxMeta,
        now: Instant,
        network: &impl Network,
    ) -> Result<(), DropReason> {
        let (Some(client), Some(config)) = (
            self.state.clients.get_mut(i),
            self.config.client_interfaces.get(i),
        ) else {
            return Err(DropReason::UnknownInterface);
        };
        if !client.bucket.allow(buf.len(), now) {
            return Err(DropReason::RateLimited);
        }
        if meta.truncated {
            return Err(DropReason::Truncated);
        }
        let Some(link) = client.link else {
            return Err(DropReason::InterfaceUnavailable);
        };
        let origin = v4::forward_request(buf, meta, config, &self.config, &self.host)?;
        let context = Context {
            subnet: link.subnet,
            unicast: !self.host.is_broadcast(meta.destination),
            mtu: self.mtu,
        };
        let (message, source) = for_servers(buf, origin, config, &context, &client.counters);

        // "MUST use the same destination (or set of destinations) for all
        // BOOTREQUEST messages it relays from a given client" (RFC 1542 §4.1.1)
        let mut sent = false;
        for (&server, warned) in self
            .config
            .servers
            .iter()
            .zip(&mut self.state.warned_servers)
        {
            // not `?`: the others get it anyway
            match network.to_server(source, server, &message) {
                Ok(()) => sent = true,
                Err(err) => {
                    client.counters.send_errors.fetch_add(1, Relaxed);
                    if !std::mem::replace(warned, true) {
                        warn!(%server, interface = %config.name, %err, "can't send to the server");
                    }
                }
            }
        }
        if sent {
            client.counters.requests.fetch_add(1, Relaxed);
        }
        Ok(())
    }

    fn reply(
        &mut self,
        buf: &[u8],
        meta: &RxMeta,
        network: &impl Network,
    ) -> Result<(), DropReason> {
        if meta.truncated {
            return Err(DropReason::Truncated);
        }
        let reply = v4::forward_reply(buf, meta, &self.config, &self.host)?;
        let (Some(client), Some(config)) = (
            self.state.clients.get_mut(reply.client),
            self.config.client_interfaces.get(reply.client),
        ) else {
            return Err(DropReason::UnknownGiaddr);
        };
        let Some(link) = client.link else {
            return Err(DropReason::InterfaceUnavailable);
        };
        let buf = &*option82::remove(buf, config)?;

        let broadcast = || network.broadcast(link.index, config.giaddr, buf);
        let sent = match reply.delivery {
            Delivery::Unicast { yiaddr, chaddr } if link.ethernet => {
                match l2::reply_packet(config.giaddr, yiaddr, buf) {
                    // Larger than the MTU, which a frame can't be: "If unicasting
                    // is not possible, the reply MAY be sent as a broadcast" (RFC
                    // 1542 §4.1.2). The kernel fragments that one.
                    Some(packet) => match network.frame(link.index, chaddr, &packet) {
                        Err(err) if err.raw_os_error() == Some(libc::EMSGSIZE) => broadcast(),
                        sent => sent,
                    },
                    None => broadcast(),
                }
            }
            _ => broadcast(),
        };
        let counter = match sent {
            Ok(()) => &client.counters.replies,
            Err(err) => {
                if !std::mem::replace(&mut client.warned, true) {
                    warn!(interface = %config.name, %err, "can't send to a client");
                }
                &client.counters.send_errors
            }
        };
        counter.fetch_add(1, Relaxed);
        Ok(())
    }

    /// Client interfaces, then upstream interfaces, in the order of the config;
    /// last what arrived on other interfaces.
    pub fn counters(&self) -> impl Iterator<Item = &InterfaceCounters> {
        self.state.counters()
    }

    /// Log the counters that changed, and begin a new interval for the warnings about
    /// failures to send.
    pub fn log_counters(&mut self) {
        self.state.log_counters();
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
