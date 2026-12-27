//! The relay agent as a whole: roles of the interfaces, rate limits, counters,
//! and what to send where. Sending itself is behind [`Network`].

use std::{
    collections::HashMap, io, net::Ipv4Addr, sync::atomic::Ordering::Relaxed, time::Instant,
};

use tracing::{debug, info, warn};

use crate::{
    config::Config,
    counters::{DropReason, InterfaceCounters},
    iface::{HostAddresses, Interface},
    l2,
    limit::TokenBucket,
    v4::{self, Delivery, RxMeta},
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
enum Role {
    /// position in the config
    Client(usize),
    Upstream(usize),
}

/// What is true of a client interface only while it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    index: u32,
    ethernet: bool,
}

#[derive(Debug)]
struct Client {
    /// `None` while the interface or our address on it is missing
    link: Option<Link>,
    bucket: TokenBucket,
    counters: InterfaceCounters,
    /// a failure to send to a client was logged in this interval
    warned: bool,
}

#[derive(Debug)]
struct Upstream {
    present: bool,
    counters: InterfaceCounters,
}

#[derive(Debug)]
pub struct Relay {
    config: Config,
    clients: Vec<Client>,
    upstream: Vec<Upstream>,
    /// for each server, whether a failure to send to it was logged in this interval
    warned_servers: Vec<bool>,
    /// for messages from interfaces that aren't in the config
    other: InterfaceCounters,
    roles: HashMap<u32, Role>,
    host: HostAddresses,
    /// the totals when the counters were last logged, in the order of
    /// [`Relay::counters`]
    logged: Vec<u64>,
}

impl Relay {
    /// `interfaces` are those the config was validated with.
    pub fn new(config: Config, interfaces: &[Interface], now: Instant) -> Self {
        let clients: Vec<_> = config
            .client_interfaces
            .iter()
            .map(|client| Client {
                link: None,
                bucket: TokenBucket::new(client.rate_limit, now),
                counters: InterfaceCounters::new(&client.name),
                warned: false,
            })
            .collect();
        let upstream: Vec<_> = config
            .upstream_interfaces
            .iter()
            .map(|name| Upstream {
                present: false,
                counters: InterfaceCounters::new(name),
            })
            .collect();
        let mut relay = Self {
            logged: vec![0; clients.len() + upstream.len() + 1],
            warned_servers: vec![false; config.v4.servers.len()],
            config,
            clients,
            upstream,
            other: InterfaceCounters::new("(others)"),
            roles: HashMap::new(),
            host: HostAddresses::default(),
        };
        relay.update_interfaces(interfaces);
        relay
    }

    /// Take over the current interfaces and addresses. An interface that is gone,
    /// or that lost the address the relay uses, isn't served until that is back.
    /// Another address is never used instead (RFC 1542 §4.1.1: "use it
    /// consistently").
    pub fn update_interfaces(&mut self, interfaces: &[Interface]) {
        let by_name: HashMap<_, _> = interfaces
            .iter()
            .map(|iface| (iface.name.as_str(), iface))
            .collect();
        self.host = HostAddresses::new(interfaces);
        self.roles.clear();

        for (i, name) in self.config.upstream_interfaces.iter().enumerate() {
            let iface = by_name.get(name.as_str());
            if let Some(iface) = iface {
                self.roles.insert(iface.index, Role::Upstream(i));
            }
            if let Some(upstream) = self.upstream.get_mut(i) {
                match (upstream.present, iface.is_some()) {
                    (true, false) => warn!(interface = %name, "upstream interface is gone"),
                    (false, true) => info!(interface = %name, "accepting replies of servers"),
                    _ => {}
                }
                upstream.present = iface.is_some();
            }
        }
        for (i, config) in self.config.client_interfaces.iter().enumerate() {
            let iface = by_name.get(config.name.as_str());
            if let Some(iface) = iface {
                self.roles.insert(iface.index, Role::Client(i));
            }
            let link = iface
                .filter(|iface| iface.has_v4(config.giaddr))
                .map(|iface| Link {
                    index: iface.index,
                    ethernet: iface.ethernet,
                });
            if let Some(client) = self.clients.get_mut(i) {
                match (client.link.is_some(), link.is_some()) {
                    (true, false) => warn!(
                        interface = %config.name,
                        giaddr = %config.giaddr,
                        "not relaying: the interface or its address is gone"
                    ),
                    (false, true) => info!(
                        interface = %config.name,
                        giaddr = %config.giaddr,
                        "relaying DHCPv4"
                    ),
                    _ => {}
                }
                client.link = link;
            }
        }
    }

    /// Process the message in `buf`, and send what follows from it.
    pub fn handle(&mut self, buf: &mut [u8], meta: &RxMeta, now: Instant, network: &impl Network) {
        let (result, counters) = match self.roles.get(&meta.ifindex) {
            Some(&Role::Client(i)) => (
                self.request(i, buf, meta, now, network),
                self.clients.get(i).map(|client| &client.counters),
            ),
            Some(&Role::Upstream(i)) => (
                self.reply(buf, meta, network),
                self.upstream.get(i).map(|upstream| &upstream.counters),
            ),
            None => (Err(DropReason::UnknownInterface), None),
        };
        if let Err(reason) = result {
            let counters = counters.unwrap_or(&self.other);
            counters.count_drop(reason);
            debug!(
                interface = %counters.name(),
                ifindex = meta.ifindex,
                source = %meta.source,
                reason = reason.name(),
                "dropped a message"
            );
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
            self.clients.get_mut(i),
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
        if client.link.is_none() {
            return Err(DropReason::InterfaceUnavailable);
        }
        v4::forward_request(buf, meta, config, &self.config.v4, &self.host)?;

        // "MUST use the same destination (or set of destinations) for all
        // BOOTREQUEST messages it relays from a given client" (RFC 1542 §4.1.1)
        let mut sent = false;
        for (&server, warned) in self.config.v4.servers.iter().zip(&mut self.warned_servers) {
            // not `?`: the others get it anyway
            match network.to_server(config.giaddr, server, buf) {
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
            self.clients.get_mut(reply.client),
            self.config.client_interfaces.get(reply.client),
        ) else {
            return Err(DropReason::UnknownGiaddr);
        };
        let Some(link) = client.link else {
            return Err(DropReason::InterfaceUnavailable);
        };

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
            info!(
                interface = %counters.name(),
                requests = counters.requests.load(Relaxed),
                replies = counters.replies.load(Relaxed),
                send_errors = counters.send_errors.load(Relaxed),
                dropped = %counters.drops(),
                "counters"
            );
            *logged = total;
        }
        self.logged = logged;
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
