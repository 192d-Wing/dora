//! The DHCPv6 relay agent as a whole, like [`crate::relay`] for DHCPv4. Sending is
//! behind [`Network`].

use std::{
    collections::HashSet,
    io,
    net::Ipv6Addr,
    sync::atomic::Ordering::Relaxed,
    time::{Instant, SystemTime},
};

use tracing::{debug, info, warn};

use crate::{
    config::{ClientV6, V6},
    counters::{DropReason, InterfaceCounters},
    iface::{AddressV6, HostAddressesV6, Interface},
    link_layer::{Key, Mac, TapLink},
    pd::Pd,
    relay::{Role, State},
    v6::{self, ALL_DHCP_SERVERS, RxMeta},
};

/// Where a message for a client, or for a relay agent on a client link, goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// position in [`V6::client_interfaces`]
    pub client: usize,
    pub ifindex: u32,
    pub source: Ipv6Addr,
    pub address: Ipv6Addr,
    pub port: u16,
}

/// How the relay agent sends, always from port 547. Nothing is queued: what the kernel
/// doesn't take at once is lost, and the client asks again.
pub trait Network {
    /// To port 547 of `server`. With `ifindex` 0 the route decides the interface, and
    /// without `source` the kernel decides the source address.
    fn to_server(
        &self,
        ifindex: u32,
        source: Option<Ipv6Addr>,
        server: Ipv6Addr,
        message: &[u8],
    ) -> io::Result<()>;
    /// On the link of the client interface and no other, whatever the routes are.
    fn to_peer(&self, peer: Peer, message: &[u8]) -> io::Result<()>;
}

/// How the relay agent learns the link-layer address of a client.
pub trait LinkLayer {
    /// Where a message came from on the link of the client interface at this position.
    /// `None` if that isn't certain; relaying never waits for it.
    fn address(&mut self, client: usize, key: &Key, now: Instant) -> Option<Mac>;
}

/// What is true of a client interface only while it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    index: u32,
    /// our link-local address, if there is one
    link_local: Option<Ipv6Addr>,
}

/// The DHCPv6 relay agent.
#[derive(Debug)]
pub struct RelayV6 {
    config: V6,
    state: State<Link>,
    host: HostAddressesV6,
    /// Where every message from a client goes, and by which interface: 0 is that of the
    /// route, `None` one that is missing. As many as `State::warned_servers`.
    destinations: Vec<(Ipv6Addr, Option<u32>)>,
    /// For each client interface, what is needed for option 79 if that is configured and
    /// possible there.
    link_layer: Vec<Option<TapLink>>,
    /// the delegated prefixes, if they are to be known
    pd: Option<Pd>,
}

/// Our link-local address on this interface: always the same one, whatever the order in the
/// kernel is.
fn link_local(iface: &Interface) -> Option<Ipv6Addr> {
    let assigned = iface.v6.iter().filter(|v6| v6.is_assigned());
    let addresses = assigned.map(AddressV6::addr);
    addresses.filter(Ipv6Addr::is_unicast_link_local).min()
}

impl RelayV6 {
    /// `interfaces` are those the config was validated with.
    pub fn new(config: V6, interfaces: &[Interface], now: Instant) -> Self {
        let clients = config
            .client_interfaces
            .iter()
            .map(|client| (client.name.as_str(), client.rate_limit));
        // without servers, it is one multicast address on each upstream interface
        let servers = match config.servers.len() {
            0 => config.upstream_interfaces.len(),
            servers => servers,
        };
        let mut relay = Self {
            state: State::new("DHCPv6", clients, &config.upstream_interfaces, servers, now),
            pd: Pd::new(&config, now, SystemTime::now()),
            config,
            host: HostAddressesV6::default(),
            destinations: Vec::new(),
            link_layer: Vec::new(),
        };
        relay.update_interfaces(interfaces);
        relay
    }

    /// Take over the current interfaces and addresses. An interface that is gone, or
    /// that lost the address in link-address, isn't served until that is back. Another
    /// address is never used instead: it could be of another network.
    pub fn update_interfaces(&mut self, interfaces: &[Interface]) {
        self.host = HostAddressesV6::new(interfaces);
        let clients = &self.config.client_interfaces;
        self.state.update(
            interfaces,
            |i, iface| {
                iface.has_v6(clients.get(i)?.link_address).then(|| Link {
                    index: iface.index,
                    link_local: link_local(iface),
                })
            },
            |i, served| {
                let Some(client) = clients.get(i) else { return };
                let ClientV6 {
                    name, link_address, ..
                } = client;
                if served {
                    info!(interface = %name, %link_address, "relaying DHCPv6");
                } else {
                    warn!(
                        interface = %name,
                        %link_address,
                        "not relaying: the interface or its address is gone"
                    );
                }
            },
        );
        self.link_layer = clients
            .iter()
            .map(|client| {
                let mut ifaces = interfaces.iter();
                let iface = ifaces.find(|iface| iface.name == client.name)?;
                let wanted = client.client_link_layer_address && iface.ethernet;
                wanted.then(|| TapLink {
                    index: iface.index,
                    addresses: [Some(client.link_address), link_local(iface)],
                })
            })
            .collect();
        self.destinations = if self.config.servers.is_empty() {
            // The scope of the address is the site, so no route tells on which of the
            // upstream interfaces the servers are (RFC 9915 §7.1).
            let upstream = self.state.upstream.iter();
            upstream
                .map(|upstream| (ALL_DHCP_SERVERS, upstream.index))
                .collect()
        } else {
            let servers = self.config.servers.iter();
            servers.map(|&server| (server, Some(0))).collect()
        };
    }

    /// The names of the client interfaces, in the order of the config, with their indexes
    /// if they exist, whether they can be served or not.
    pub fn client_links(&self) -> Vec<(&str, Option<u32>)> {
        let clients = self.config.client_interfaces.iter();
        let mut links: Vec<_> = clients.map(|c| (c.name.as_str(), None)).collect();
        for (&index, role) in &self.state.roles {
            if let Role::Client(i) = role
                && let Some(link) = links.get_mut(*i)
            {
                link.1 = Some(index);
            }
        }
        links
    }

    /// The names of the client interfaces, in the order of the config, with where to listen
    /// if link-layer addresses are needed there.
    pub fn link_layer_links(&self) -> Vec<(&str, Option<TapLink>)> {
        let clients = self.config.client_interfaces.iter();
        let names = clients.map(|client| client.name.as_str());
        names.zip(self.link_layer.iter().copied()).collect()
    }

    /// The indexes of the client interfaces that exist, whether they can be served or
    /// not.
    pub fn client_indexes(&self) -> HashSet<u32> {
        let links = self.client_links().into_iter();
        links.filter_map(|(_, index)| index).collect()
    }

    /// Process `message`, and send what follows from it.
    pub fn handle(
        &mut self,
        message: &[u8],
        meta: &RxMeta,
        now: Instant,
        network: &impl Network,
        link_layer: &mut impl LinkLayer,
    ) {
        let result = match self.state.roles.get(&meta.ifindex) {
            Some(&Role::Client(i)) => self.request(i, message, meta, now, network, link_layer),
            Some(&Role::Upstream(_)) => self.reply(message, meta, now, network),
            None => Err(DropReason::UnknownInterface),
        };
        if let Err(reason) = result {
            self.state.dropped(meta.ifindex, meta.source, reason);
        }
    }

    fn request(
        &mut self,
        i: usize,
        message: &[u8],
        meta: &RxMeta,
        now: Instant,
        network: &impl Network,
        link_layer: &mut impl LinkLayer,
    ) -> Result<(), DropReason> {
        let (Some(client), Some(config)) = (
            self.state.clients.get_mut(i),
            self.config.client_interfaces.get(i),
        ) else {
            return Err(DropReason::UnknownInterface);
        };
        if !client.bucket.allow(message.len(), now) {
            return Err(DropReason::RateLimited);
        }
        if meta.truncated {
            return Err(DropReason::Truncated);
        }
        if client.link.is_none() {
            return Err(DropReason::InterfaceUnavailable);
        }
        let (mut omitted, mut mac) = (false, None);
        let relayed = v6::forward_request(message, meta, config, &self.host, || {
            // The tap doesn't see such a message. What it has would be of another frame.
            let key = Key::of_message(meta.source, meta.destination, message);
            let key = key.filter(|_| !meta.extended);
            mac = key.and_then(|key| link_layer.address(i, &key, now));
            omitted = mac.is_none();
            mac
        })?;
        if omitted {
            debug!(interface = %config.name, "relaying a message without option 79");
            client.counters.option_79_omitted.fetch_add(1, Relaxed);
        }

        let mut sent = false;
        let warned = &mut self.state.warned_servers;
        for (&(server, ifindex), warned) in self.destinations.iter().zip(warned) {
            // an upstream interface that is gone; that was logged
            let Some(ifindex) = ifindex else { continue };
            // not `?`: the others get it anyway
            match network.to_server(ifindex, self.config.source_address, server, &relayed) {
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
        if let Some(pd) = &mut self.pd {
            pd.request(i, meta.source, message, mac, now);
        }
        Ok(())
    }

    fn reply(
        &mut self,
        message: &[u8],
        meta: &RxMeta,
        now: Instant,
        network: &impl Network,
    ) -> Result<(), DropReason> {
        if meta.truncated {
            return Err(DropReason::Truncated);
        }
        let reply = v6::forward_reply(message, meta, &self.config, &self.host)?;
        let (Some(client), Some(config)) = (
            self.state.clients.get_mut(reply.client),
            self.config.client_interfaces.get(reply.client),
        ) else {
            return Err(DropReason::UnknownLink);
        };
        let Some(link) = client.link else {
            return Err(DropReason::InterfaceUnavailable);
        };
        let peer = Peer {
            client: reply.client,
            ifindex: link.index,
            // Another relay agent may be some hops away, or accept replies only from
            // the address it sends to. That isn't the link-local one.
            source: link
                .link_local
                .filter(|_| reply.peer.is_unicast_link_local())
                .unwrap_or(config.link_address),
            address: reply.peer,
            port: reply.port,
        };
        let counter = match network.to_peer(peer, reply.message) {
            Ok(()) => {
                if let Some(pd) = &mut self.pd {
                    pd.reply(reply.client, reply.peer, reply.message, now);
                }
                &client.counters.replies
            }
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

    /// The delegated prefixes, if the config has prefix delegation.
    pub fn pd(&mut self) -> Option<&mut Pd> {
        self.pd.as_mut()
    }

    /// Client interfaces, then upstream interfaces, in the order of the config;
    /// last what arrived on other interfaces.
    pub fn counters(&self) -> impl Iterator<Item = &InterfaceCounters> {
        self.state.counters()
    }

    /// Log the counters that changed, and begin a new interval for the warnings about
    /// failures to send.
    pub fn log_counters(&mut self) {
        if let Some(pd) = &self.pd {
            for (i, client) in self.state.clients.iter().enumerate() {
                let refused = &client.counters.prefixes_refused;
                refused.store(pd.refused(i), Relaxed);
            }
        }
        self.state.log_counters();
    }
}

#[cfg(test)]
#[path = "relay_v6_tests.rs"]
mod tests;
