//! The config file and its validation against the interfaces of this host.
//!
//! Validation fails closed: whatever could not work as written is an error, with
//! the path of the key.

use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Component, Path, PathBuf},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::{
    iface::{
        AddressV6, HostAddresses, Interface, addresses_v6, is_global_v6, is_unicast, is_unicast_v6,
    },
    option82,
};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("the config can't be read: {0}")]
    Parse(#[from] yaml_serde::Error),
    #[error("{key}: {reason}")]
    Invalid { key: String, reason: String },
}

fn invalid<T>(key: impl Into<String>, reason: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid {
        key: key.into(),
        reason: reason.into(),
    })
}

/// The types of the config file. Unknown keys are refused, so that no setting is
/// silently without effect.
pub mod wire {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        path::PathBuf,
    };

    use ipnet::{Ipv4Net, Ipv6Net};
    use serde::{Deserialize, Deserializer, de::Error};

    /// For a section whose presence switches something on. Without this, one that is
    /// there but empty would count as absent, and silently switch nothing on.
    fn section<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        match Option::deserialize(deserializer)? {
            Some(section) => Ok(Some(section)),
            None => Err(D::Error::custom(
                "`v4`, `v6`, `option_82`, `prefix_delegation` or `routes` is empty; leave it out, or write `{}` for \
                 the defaults",
            )),
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Config {
        /// Where the servers are reached. Replies are accepted here only.
        pub upstream_interfaces: Vec<String>,
        /// Needed if an interface has `v4`, and refused if none has. The same for `v6`.
        #[serde(default, deserialize_with = "section")]
        pub v4: Option<V4>,
        #[serde(default, deserialize_with = "section")]
        pub v6: Option<V6>,
        pub client_interfaces: Vec<ClientInterface>,
        /// Needed if an interface has `prefix_delegation`, and refused if none has.
        #[serde(default, deserialize_with = "section")]
        pub prefix_delegation: Option<PrefixDelegation>,
    }

    /// Which prefix is delegated to whom: what is the same for all interfaces.
    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PrefixDelegation {
        /// The bindings, for the next start.
        #[serde(default = "default_state_file")]
        pub state_file: PathBuf,
        /// Unix socket for `dora-relay bindings`.
        #[serde(default = "default_control_socket")]
        pub control_socket: PathBuf,
        /// On all interfaces together.
        #[serde(default = "default_max_bindings")]
        pub max_bindings: usize,
        #[serde(default)]
        pub next_hop_change: NextHopChange,
        /// Install a route for each binding. Needs `CAP_NET_ADMIN`.
        #[serde(default, deserialize_with = "section")]
        pub routes: Option<Routes>,
        /// Drop packets from client links whose source isn't delegated or on-link there. This
        /// and the next one need `nft` and `CAP_NET_ADMIN`. Default: on with `routes`.
        pub ingress_filter: Option<bool>,
        /// Drop packets for a delegated prefix that its client sends back. Default: the same.
        pub loop_filter: Option<bool>,
        /// Destinations that `loop_filter` ignores.
        #[serde(default)]
        pub loop_filter_exclude: Vec<Ipv6Net>,
    }

    /// Where the routes for delegated prefixes are installed, and how they are recognized.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Routes {
        #[serde(default = "default_table")]
        pub table: u32,
        /// The number that says who made a route. No other program may use it.
        #[serde(default = "default_protocol")]
        pub protocol: u8,
        #[serde(default = "default_metric")]
        pub metric: u32,
    }

    /// What to do when a server confirms a prefix for another client address than the one that
    /// has it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum NextHopChange {
        /// Move it if the old one doesn't answer; needs `CAP_NET_RAW`.
        #[default]
        Probe,
        /// Move it.
        Follow,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct V4 {
        /// Every request goes to each of them.
        pub servers: Vec<Server>,
        /// Address of this host that servers answer to, instead of that on the client link,
        /// for interfaces with `link_selection`.
        pub upstream_address: Option<Ipv4Addr>,
        /// Requests with a higher `hops` are dropped.
        #[serde(default = "default_max_hops")]
        pub max_hops: u8,
        #[serde(default)]
        pub client_reply: ClientReply,
        /// Accept client messages of less than 300 bytes. Replies may always be
        /// shorter.
        #[serde(default)]
        pub accept_short_messages: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Server {
        pub address: Ipv4Addr,
        /// Source addresses of its replies. Default: `address`.
        pub reply_from: Option<Vec<Ipv4Net>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct V6 {
        /// Every message goes to each of them. Default: ff05::1:3 on every upstream
        /// interface.
        pub servers: Option<Vec<ServerV6>>,
        /// Source addresses of replies if `servers` is left out; needed then.
        #[serde(default)]
        pub reply_from: Vec<Ipv6Net>,
        /// Source address of what is sent to the servers. Default: the kernel's choice.
        pub source_address: Option<Ipv6Addr>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ServerV6 {
        pub address: Ipv6Addr,
        /// Source addresses of its replies. Default: `address`.
        pub reply_from: Option<Vec<Ipv6Net>>,
    }

    /// How replies without the broadcast flag are sent.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum ClientReply {
        /// to `yiaddr` and `chaddr`; needs `CAP_NET_RAW`
        #[default]
        Unicast,
        Broadcast,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientInterface {
        pub name: String,
        /// Relay agents are on this link, or devices that add option 82 or relay
        /// DHCPv6 (LDRAs).
        #[serde(default)]
        pub downstream_relays: bool,
        /// Client messages per second, for each protocol by itself. One counts once
        /// for each started 1500 bytes.
        #[serde(default = "default_rate_limit")]
        pub rate_limit: u32,
        /// Relay DHCPv4. At least one of the two protocols is needed.
        #[serde(default, deserialize_with = "section")]
        pub v4: Option<ClientV4>,
        /// Relay DHCPv6.
        #[serde(default, deserialize_with = "section")]
        pub v6: Option<ClientV6>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientV4 {
        /// Default: the interface's only IPv4 address.
        pub giaddr: Option<Ipv4Addr>,
        /// Tell the servers with option 82 where a request comes from (RFC 3046).
        #[serde(default, deserialize_with = "section")]
        pub option_82: Option<Option82>,
        /// Tell them the client's subnet in option 82, so that `giaddr` can be
        /// `upstream_address` (RFC 3527).
        #[serde(default)]
        pub link_selection: bool,
        /// Have clients renew through the relay agent (RFC 5107).
        #[serde(default)]
        pub server_id_override: bool,
    }

    /// What option 82 has in it.
    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Option82 {
        /// Identifies the interface. Default: its name.
        pub circuit_id: Option<CircuitId>,
        /// Default: none.
        pub remote_id: Option<Identifier>,
        /// Whether the client sent the message by unicast (RFC 5010).
        #[serde(default = "default_relay_flags")]
        pub relay_flags: bool,
        /// Larger packets are relayed without the option. In bytes, with the IP and UDP
        /// headers. Default: the smallest MTU of the upstream interfaces.
        pub max_packet_size: Option<u16>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(
        untagged,
        expecting = "expected `circuit_id` to be a string, {hex: \"0102\"}, or false for none"
    )]
    pub enum CircuitId {
        /// `true` is the default
        Enabled(bool),
        Identifier(Identifier),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientV6 {
        /// Default: the interface's only GUA or ULA.
        pub link_address: Option<Ipv6Addr>,
        /// Default: the name of the interface.
        pub interface_id: Option<Identifier>,
        /// Identifies who is at the other end of the link (RFC 4649). Default: none.
        pub remote_id: Option<RemoteId>,
        /// Identifies the subscriber (RFC 4580). Default: none.
        pub subscriber_id: Option<Identifier>,
        /// Tell the servers the link-layer address of the client (RFC 6939); needs
        /// `CAP_NET_RAW`.
        #[serde(default = "default_client_link_layer_address")]
        pub client_link_layer_address: bool,
        /// Learn which prefixes are delegated to clients on this link (RFC 8987).
        #[serde(default, deserialize_with = "section")]
        pub prefix_delegation: Option<ClientPrefixDelegation>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientPrefixDelegation {
        /// Prefixes outside of these get no binding.
        pub allowed: Vec<AllowedPrefix>,
        /// On this interface.
        #[serde(default = "default_interface_bindings")]
        pub max_bindings: usize,
        /// Of one client identifier on this interface.
        #[serde(default = "default_client_bindings")]
        pub max_bindings_per_client: usize,
        /// More prefixes from which clients on this link may send, for `ingress_filter`.
        #[serde(default)]
        pub allowed_sources: Vec<Ipv6Net>,
    }

    /// Delegated prefixes have to be in `prefix`, with a length in this range.
    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct AllowedPrefix {
        pub prefix: Ipv6Net,
        pub min_length: u8,
        pub max_length: u8,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RemoteId {
        /// Number that IANA assigned to whoever defines what `id` is.
        pub enterprise: u32,
        pub id: Identifier,
    }

    /// An identifier that is sent to the servers.
    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(
        untagged,
        expecting = "expected an identifier (`interface_id`, `remote_id`, `subscriber_id`) to be a string, or {hex: \"0102\"}"
    )]
    pub enum Identifier {
        Text(String),
        Hex(Hex),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Hex {
        pub hex: String,
    }

    // RFC 1542 §4.1.1
    fn default_max_hops() -> u8 {
        4
    }

    fn default_rate_limit() -> u32 {
        1000
    }

    fn default_relay_flags() -> bool {
        true
    }

    fn default_state_file() -> PathBuf {
        "/var/lib/dora-relay/bindings.json".into()
    }

    // the table "main"
    fn default_table() -> u32 {
        254
    }

    fn default_protocol() -> u8 {
        87
    }

    // what Linux gives to an IPv6 route without one
    fn default_metric() -> u32 {
        1024
    }

    fn default_control_socket() -> PathBuf {
        "/run/dora-relay/control.sock".into()
    }

    fn default_max_bindings() -> usize {
        4096
    }

    fn default_interface_bindings() -> usize {
        64
    }

    // "RECOMMENDED that delegating relays support at least 8 active delegated leases per
    // client device and use this as the default limit" (RFC 8987 §4.1, G-7)
    fn default_client_bindings() -> usize {
        8
    }

    // "SHOULD" (RFC 9915 §19.1.1)
    fn default_client_link_layer_address() -> bool {
        true
    }
}

pub use wire::{AllowedPrefix, ClientReply, NextHopChange, Routes};

/// A config that passed validation. Each protocol has a part of its own, complete in
/// itself, and at least one is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub v4: Option<V4>,
    pub v6: Option<V6>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V4 {
    pub upstream_interfaces: Vec<String>,
    pub servers: Vec<Ipv4Addr>,
    /// `reply_from` of all servers
    pub reply_from: Vec<Ipv4Net>,
    /// `giaddr` for link selection. No client interface has it as its own.
    pub upstream_address: Option<Ipv4Addr>,
    pub max_hops: u8,
    pub client_reply: ClientReply,
    pub accept_short_messages: bool,
    /// those with `v4`
    pub client_interfaces: Vec<ClientV4>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientV4 {
    pub name: String,
    pub downstream_relays: bool,
    pub rate_limit: u32,
    /// Our address on this link, and on no other. It identifies the link to the
    /// server, and to us in the server's reply.
    pub giaddr: Ipv4Addr,
    pub option_82: Option<Option82>,
}

impl ClientV4 {
    /// The `giaddr` of requests with link selection, if that is used.
    pub fn link_selection(&self) -> Option<Ipv4Addr> {
        self.option_82.as_ref()?.link_selection
    }
}

/// What option 82 has in it: 1 to 255 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Option82 {
    /// No other interface has the same.
    pub circuit_id: Option<Vec<u8>>,
    pub remote_id: Option<Vec<u8>>,
    pub relay_flags: bool,
    /// [`V4::upstream_address`], if link selection is used. There is a circuit ID then.
    pub link_selection: Option<Ipv4Addr>,
    pub server_id_override: bool,
    pub max_packet_size: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V6 {
    pub upstream_interfaces: Vec<String>,
    /// if empty: [`crate::v6::ALL_DHCP_SERVERS`] on every upstream interface
    pub servers: Vec<Ipv6Addr>,
    /// `reply_from` of all servers
    pub reply_from: Vec<Ipv6Net>,
    pub source_address: Option<Ipv6Addr>,
    /// those with `v6`
    pub client_interfaces: Vec<ClientV6>,
    /// there if a client interface has it
    pub prefix_delegation: Option<PrefixDelegation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixDelegation {
    pub state_file: PathBuf,
    pub control_socket: PathBuf,
    pub max_bindings: usize,
    pub next_hop_change: NextHopChange,
    pub routes: Option<Routes>,
    pub ingress_filter: bool,
    pub loop_filter: bool,
    pub loop_filter_exclude: Vec<Ipv6Net>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPrefixDelegation {
    /// None overlaps another one, on whatever interface.
    pub allowed: Vec<AllowedPrefix>,
    pub max_bindings: usize,
    pub max_bindings_per_client: usize,
    pub allowed_sources: Vec<Ipv6Net>,
}

impl AllowedPrefix {
    pub fn has(&self, prefix: Ipv6Net) -> bool {
        self.prefix.contains(&prefix)
            && (self.min_length..=self.max_length).contains(&prefix.prefix_len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientV6 {
    pub name: String,
    pub downstream_relays: bool,
    pub rate_limit: u32,
    /// Our address on this link, and on no other. The server selects the network of
    /// the client by it.
    pub link_address: Ipv6Addr,
    /// Identifies this interface to us in the server's reply, and is the same after a
    /// restart (RFC 9915 §21.18).
    pub interface_id: Vec<u8>,
    /// The data of option 37: enterprise number and remote-id. No other interface has the
    /// same.
    pub remote_id: Option<Vec<u8>>,
    pub subscriber_id: Option<Vec<u8>>,
    pub client_link_layer_address: bool,
    pub prefix_delegation: Option<ClientPrefixDelegation>,
}

const MAX_UPSTREAM_INTERFACES: usize = 8;
const MAX_CLIENT_INTERFACES: usize = 1024;
pub const MAX_SERVERS: usize = 8;
/// "MUST silently discard BOOTREQUEST messages whose 'hops' field exceeds the
/// value 16" (RFC 1542 §4.1.1)
const MAX_HOPS: u8 = 16;
const MAX_RATE_LIMIT: u32 = 100_000;
const MIN_REPLY_FROM: u8 = 24;
const MIN_REPLY_FROM_V6: u8 = 48;
/// For each server, and for `v6.reply_from`. The list is searched for every message from
/// upstream.
const MAX_REPLY_FROM: usize = 16;
const MAX_IDENTIFIER: usize = 128;
/// For each interface. The list is searched for every delegated prefix.
const MAX_ALLOWED: usize = 16;
/// Of delegated prefixes, on all interfaces.
pub const MAX_BINDINGS: usize = 16_384;
/// Of a delegated prefix: a longer one can't have a network for hosts.
const MAX_DELEGATED_LENGTH: u8 = 64;
const MAX_BINDINGS_PER_CLIENT: usize = 256;
/// Of `allowed_sources` for each interface, and of `loop_filter_exclude`.
const MAX_FILTER_PREFIXES: usize = 16;
/// What fits into `sun_path`, with a 0 at the end
const MAX_SOCKET_PATH: usize = 107;
/// 300 bytes of DHCP with the IP and UDP headers
const MIN_PACKET_SIZE: u16 = 328;

impl V4 {
    /// Whether the MTU of the upstream interfaces limits a message.
    pub fn needs_mtu(&self) -> bool {
        let mut options = self
            .client_interfaces
            .iter()
            .filter_map(|c| c.option_82.as_ref());
        options.any(|option_82| option_82.max_packet_size.is_none())
    }
}

impl Config {
    /// Parse a config file and validate it against the interfaces of this host.
    pub fn new(yaml: &str, interfaces: &[Interface]) -> Result<Self, ConfigError> {
        wire::Config::parse(yaml)?.validate(interfaces)
    }

    /// What probably won't work, though it could: servers that are on a link where
    /// no replies are accepted. A more specific route may lead to them through an
    /// upstream interface, which the addresses of this host don't tell. DHCPv6
    /// servers that are told a source address they can't reach. And what works only with
    /// servers that support it, which the relay agent can't find out.
    pub fn warnings(&self, interfaces: &[Interface]) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(v4) = &self.v4 {
            let servers = v4.servers.iter().map(|&addr| Ipv4Net::from(addr).into());
            let reply_from = v4.reply_from.iter().map(|&net| net.into());
            warn_elsewhere(
                &mut warnings,
                ("v4.servers", servers.collect(), reply_from.collect()),
                &v4.upstream_interfaces,
                interfaces,
            );
            warn_server_support(&mut warnings, v4);
        }
        if let Some(v6) = &self.v6 {
            let key = if v6.servers.is_empty() {
                "v6"
            } else {
                "v6.servers"
            };
            let servers = v6.servers.iter().map(|&addr| Ipv6Net::from(addr).into());
            let reply_from = v6.reply_from.iter().map(|&net| net.into());
            warn_elsewhere(
                &mut warnings,
                (key, servers.collect(), reply_from.collect()),
                &v6.upstream_interfaces,
                interfaces,
            );
            warn_link_layer(&mut warnings, v6, interfaces);
            warn_bindings(&mut warnings, v6);
            warn_routes(&mut warnings, v6, interfaces);
            warn_filters(&mut warnings, v6, interfaces);
            // "must have an address of sufficient scope to be reachable by the servers"
            // (RFC 9915 §7.1). The kernel takes one of the outgoing interface.
            let upstream = v6.upstream_interfaces.iter();
            let without_address = upstream.filter(|&name| {
                let mut ifaces = interfaces.iter().filter(|iface| iface.name == *name);
                let usable = |v6: &AddressV6| is_global_v6(v6.addr()) && !v6.is_duplicate();
                !ifaces.any(|iface| iface.v6.iter().any(usable))
            });
            if v6.servers.is_empty() && v6.source_address.is_none() {
                warnings.extend(without_address.map(|name| {
                    format!(
                        "v6.source_address: {name:?} has no global or unique local IPv6 \
                         address, so only servers on its link can answer"
                    )
                }));
            }
        }
        warnings
    }
}

/// The part of [`Config::warnings`] for one protocol: its key, the addresses of its
/// servers and their `reply_from`.
fn warn_elsewhere(
    warnings: &mut Vec<String>,
    (key, servers, reply_from): (&str, Vec<IpNet>, Vec<IpNet>),
    upstream_interfaces: &[String],
    interfaces: &[Interface],
) {
    // the interface that `net` is on, if that isn't an upstream one
    let elsewhere = |net: &IpNet| {
        let (_, upstream, name) = interfaces
            .iter()
            .flat_map(|iface| {
                let v4 = iface.v4.iter().map(|&net| IpNet::from(net));
                let v6 = iface.v6.iter().map(|v6| IpNet::from(v6.net));
                v4.chain(v6).map(move |subnet| (iface, subnet))
            })
            .filter(|(_, subnet)| subnet.contains(net))
            .map(|(iface, subnet)| {
                let upstream = upstream_interfaces.contains(&iface.name);
                (subnet.prefix_len(), upstream, &iface.name)
            })
            .max()?;
        (!upstream).then_some(name)
    };
    let addresses = servers.iter().map(|net| ("address", net));
    let reply_from = reply_from
        .iter()
        // the default, or the same again
        .filter(|net| !servers.contains(net))
        .map(|net| ("reply_from", net));
    for (kind, net) in addresses.chain(reply_from) {
        if let Some(name) = elsewhere(net) {
            let value = if kind == "address" {
                net.addr().to_string()
            } else {
                net.to_string()
            };
            warnings.push(format!(
                "{key}: {kind} {value} is on the link of {name:?}, which is not an upstream \
                 interface; replies from there are dropped, unless a more specific route goes \
                 through an upstream interface"
            ));
        }
    }
}

/// The part of [`Config::warnings`] about option 79.
fn warn_link_layer(warnings: &mut Vec<String>, v6: &V6, interfaces: &[Interface]) {
    let clients = v6.client_interfaces.iter();
    for client in clients.filter(|client| client.client_link_layer_address) {
        let mut ifaces = interfaces.iter().filter(|iface| iface.name == client.name);
        if ifaces.any(|iface| !iface.ethernet) {
            warnings.push(format!(
                "client_link_layer_address on {}: the interface isn't Ethernet, so option 79 is \
                 not sent",
                client.name
            ));
        }
    }
}

/// The part of [`Config::warnings`] about the limits of delegated prefixes.
fn warn_bindings(warnings: &mut Vec<String>, v6: &V6) {
    let Some(general) = &v6.prefix_delegation else {
        return;
    };
    let clients = v6.client_interfaces.iter();
    let limits = clients.filter_map(|client| client.prefix_delegation.as_ref());
    // at most 1024 interfaces with MAX_BINDINGS each
    let sum: usize = limits.map(|limits| limits.max_bindings).sum();
    if sum > general.max_bindings {
        warnings.push(format!(
            "prefix_delegation.max_bindings is {}, but those of the interfaces add up to {sum}: \
             clients on some interfaces can use up the room of others",
            general.max_bindings
        ));
    }
}

/// The part of [`Config::warnings`] about the routes for delegated prefixes.
fn warn_routes(warnings: &mut Vec<String>, v6: &V6, interfaces: &[Interface]) {
    let general = v6.prefix_delegation.as_ref();
    if general.and_then(|general| general.routes).is_none() {
        return;
    }
    let clients = v6.client_interfaces.iter();
    let pools = clients.filter_map(|client| client.prefix_delegation.as_ref());
    for pool in pools.flat_map(|pd| &pd.allowed) {
        for iface in interfaces {
            let nets = iface.v6.iter().map(|v6| v6.net.trunc());
            if let Some(net) = nets.into_iter().find(|net| net.contains(&pool.prefix)) {
                warnings.push(format!(
                    "prefix_delegation.routes: {} is in the network {net} of {}. A route for a \
                     delegated prefix there takes the packets for hosts of that network",
                    pool.prefix, iface.name
                ));
            }
        }
    }
}

/// The part of [`Config::warnings`] about the filters for delegated prefixes.
fn warn_filters(warnings: &mut Vec<String>, v6: &V6, interfaces: &[Interface]) {
    let Some(general) = &v6.prefix_delegation else {
        return;
    };
    if !general.loop_filter && !general.loop_filter_exclude.is_empty() {
        warnings.push(
            "prefix_delegation.loop_filter_exclude has no effect without `loop_filter`".to_owned(),
        );
    }
    let clients = v6.client_interfaces.iter();
    let clients: Vec<_> = clients
        .filter_map(|client| Some((client, client.prefix_delegation.as_ref()?)))
        .collect();
    let pools: Vec<_> = clients.iter().flat_map(|(_, pd)| &pd.allowed).collect();
    for (client, pd) in &clients {
        let name = &client.name;
        let iface = interfaces.iter().find(|iface| iface.name == *name);
        if general.ingress_filter {
            let on_link = iface.into_iter().flat_map(|iface| &iface.v6);
            let on_link = on_link.map(|v6| v6.net.trunc());
            let sources = on_link.chain(pd.allowed_sources.iter().copied());
            warn_sources(warnings, name, sources, &pools);
            if client.downstream_relays && pd.allowed_sources.is_empty() {
                warnings.push(format!(
                    "prefix_delegation.ingress_filter drops what networks and delegated prefixes \
                     behind downstream relay agents on {name} send, unless `allowed_sources` has \
                     them"
                ));
            }
        } else if !pd.allowed_sources.is_empty() {
            warnings.push(format!(
                "allowed_sources on {name} has no effect without `prefix_delegation.ingress_filter`"
            ));
        }
        let ethernet = iface.is_some_and(|iface| iface.ethernet);
        let point_to_point = iface.is_some_and(|iface| iface.point_to_point);
        let known = ethernet && client.client_link_layer_address;
        if general.loop_filter && !point_to_point && !known {
            warnings.push(format!(
                "prefix_delegation.loop_filter has no effect on {name}: it needs an Ethernet \
                 interface with `client_link_layer_address`, or a point-to-point one"
            ));
        }
    }
}

/// What is always permitted on an interface, but overlaps what can be delegated.
fn warn_sources(
    warnings: &mut Vec<String>,
    name: &str,
    sources: impl Iterator<Item = Ipv6Net>,
    pools: &[&AllowedPrefix],
) {
    for source in sources {
        let mut pools = pools.iter().map(|pool| pool.prefix);
        if let Some(pool) = pools.find(|pool| pool.contains(&source) || source.contains(pool)) {
            warnings.push(format!(
                "prefix_delegation.ingress_filter: {source} is always permitted on {name}, and \
                 with it prefixes of {pool} that are not delegated there"
            ));
        }
    }
}

/// The names of the client interfaces for whose option 82 this is true.
fn names_with(v4: &V4, has: impl Fn(&Option82) -> bool) -> Option<String> {
    let clients = v4.client_interfaces.iter();
    let clients = clients.filter(|client| client.option_82.as_ref().is_some_and(&has));
    let names: Vec<_> = clients.map(|client| client.name.as_str()).collect();
    (!names.is_empty()).then(|| names.join(", "))
}

/// The part of [`Config::warnings`] about option 82.
fn warn_server_support(warnings: &mut Vec<String>, v4: &V4) {
    // "It is important to ensure, using administrative techniques, that any relay agent
    // employing this sub-option is directed to only send packets to a server that supports
    // this sub-option" (RFC 3527 §3); RFC 5107 §4 is similar
    if let Some(names) = names_with(v4, |option_82| option_82.link_selection.is_some()) {
        warnings.push(format!(
            "link_selection on {names}: every DHCPv4 server has to support it (RFC 3527) and to \
             return option 82; others give clients addresses of the wrong network, or none"
        ));
    }
    if let Some(names) = names_with(v4, |option_82| option_82.server_id_override) {
        warnings.push(format!(
            "server_id_override on {names}: every DHCPv4 server has to support it (RFC 5107)"
        ));
        if v4.servers.len() > 1 {
            warnings.push(format!(
                "server_id_override on {names}: the {} servers have to share their leases, since \
                 none can tell any more which of them a client chose",
                v4.servers.len()
            ));
        }
        // Without the override, these go to the server directly.
        if !v4.accept_short_messages {
            warnings.push(format!(
                "v4.accept_short_messages: is `false`, so with server_id_override on {names}, \
                 renewals and releases of clients that send less than 300 bytes are dropped; `true` \
                 relays them"
            ));
        }
    }
}

fn check_count(key: &str, count: usize, max: usize) -> Result<(), ConfigError> {
    if (1..=max).contains(&count) {
        Ok(())
    } else {
        invalid(key, format!("needs 1 to {max} entries, has {count}"))
    }
}

/// The interface called `name`, if it can be relayed from or to.
fn find<'a>(
    key: &str,
    name: &str,
    interfaces: &'a [Interface],
) -> Result<&'a Interface, ConfigError> {
    match interfaces.iter().find(|iface| iface.name == name) {
        None => invalid(key, format!("this host has no interface {name:?}")),
        Some(iface) if iface.loopback => invalid(key, format!("{name:?} is a loopback interface")),
        Some(iface) => Ok(iface),
    }
}

impl wire::Config {
    pub fn parse(yaml: &str) -> Result<Self, ConfigError> {
        Ok(yaml_serde::from_str(yaml)?)
    }

    pub fn validate(self, interfaces: &[Interface]) -> Result<Config, ConfigError> {
        let host = HostAddresses::new(interfaces);
        let mut names = HashSet::new();

        check_count(
            "upstream_interfaces",
            self.upstream_interfaces.len(),
            MAX_UPSTREAM_INTERFACES,
        )?;
        for (i, name) in self.upstream_interfaces.iter().enumerate() {
            let key = format!("upstream_interfaces[{i}]");
            find(&key, name, interfaces)?;
            if !names.insert(name.clone()) {
                return invalid(key, format!("{name:?} is listed twice"));
            }
        }

        let mut v4 = match self.v4 {
            Some(v4) => Some(v4.validate(&self.upstream_interfaces, &host)?),
            None => None,
        };
        let host_v6 = addresses_v6(interfaces);
        let mut v6 = match self.v6 {
            Some(v6) => Some(v6.validate(&self.upstream_interfaces, &host_v6)?),
            None => None,
        };

        check_count(
            "client_interfaces",
            self.client_interfaces.len(),
            MAX_CLIENT_INTERFACES,
        )?;
        for (i, client) in self.client_interfaces.into_iter().enumerate() {
            let key = format!("client_interfaces[{i}]");
            if !names.insert(client.name.clone()) {
                return invalid(
                    format!("{key}.name"),
                    format!(
                        "{:?} is listed twice, or is an upstream interface too",
                        client.name
                    ),
                );
            }
            client.validate(&key, interfaces, &host, (v4.as_mut(), v6.as_mut()))?;
        }

        // settings that nothing uses: perhaps they were forgotten on an interface
        if v4
            .as_ref()
            .is_some_and(|v4| v4.client_interfaces.is_empty())
        {
            return invalid("v4", "no client interface has `v4`");
        }
        if let Some(v4) = &v4 {
            v4.check_upstream_address(&host)?;
        }
        if v6
            .as_ref()
            .is_some_and(|v6| v6.client_interfaces.is_empty())
        {
            return invalid("v6", "no client interface has `v6`");
        }
        check_prefix_delegation(self.prefix_delegation, v6.as_mut())?;
        Ok(Config { v4, v6 })
    }
}

impl wire::ClientInterface {
    /// Add it to the protocols it relays, `None` if one has no servers.
    fn validate(
        self,
        key: &str,
        interfaces: &[Interface],
        host: &HostAddresses,
        (v4, v6): (Option<&mut V4>, Option<&mut V6>),
    ) -> Result<(), ConfigError> {
        let iface = find(&format!("{key}.name"), &self.name, interfaces)?;
        if !(1..=MAX_RATE_LIMIT).contains(&self.rate_limit) {
            return invalid(
                format!("{key}.rate_limit"),
                format!("must be 1 to {MAX_RATE_LIMIT}"),
            );
        }
        if self.v4.is_none() && self.v6.is_none() {
            return invalid(
                key,
                "has neither `v4` nor `v6`, so nothing would be relayed; `v4: {}` has the \
                 defaults",
            );
        }
        if let Some(wire) = self.v4 {
            let Some(v4) = v4 else {
                return invalid(format!("{key}.v4"), "needs `v4` with the servers");
            };
            let key = format!("{key}.v4");
            v4.client_interfaces.push(ClientV4 {
                giaddr: v4.giaddr(&format!("{key}.giaddr"), wire.giaddr, iface, host)?,
                option_82: wire.option_82(&key, &self.name, self.downstream_relays, v4)?,
                name: self.name.clone(),
                downstream_relays: self.downstream_relays,
                rate_limit: self.rate_limit,
            });
        }
        if let Some(wire) = self.v6 {
            let Some(v6) = v6 else {
                return invalid(format!("{key}.v6"), "needs `v6` with the servers");
            };
            let key = format!("{key}.v6");
            let subscriber_id = wire.subscriber_id;
            let subscriber_id = subscriber_id.map(|id| id.bytes(&format!("{key}.subscriber_id")));
            v6.client_interfaces.push(ClientV6 {
                link_address: v6.link_address(&key, wire.link_address, iface)?,
                interface_id: v6.interface_id(&key, wire.interface_id, &self.name)?,
                remote_id: v6.remote_id(&key, wire.remote_id)?,
                subscriber_id: subscriber_id.transpose()?,
                client_link_layer_address: wire.client_link_layer_address,
                prefix_delegation: v6.client_prefixes(&key, wire.prefix_delegation, interfaces)?,
                name: self.name,
                downstream_relays: self.downstream_relays,
                rate_limit: self.rate_limit,
            });
        }
        Ok(())
    }
}

impl V4 {
    /// [`giaddr`], if none of the interfaces before has the same.
    fn giaddr(
        &self,
        key: &str,
        configured: Option<Ipv4Addr>,
        iface: &Interface,
        host: &HostAddresses,
    ) -> Result<Ipv4Addr, ConfigError> {
        let giaddr = giaddr(key, configured, iface, host)?;
        // a reply to it could not be assigned to one of the interfaces
        if self.client_interfaces.iter().any(|c| c.giaddr == giaddr) {
            return invalid(key, format!("{giaddr} is used by another interface"));
        }
        Ok(giaddr)
    }
}

impl V4 {
    /// Whether servers can answer to it, it is used, and it can't be taken for the `giaddr`
    /// of a client interface.
    fn check_upstream_address(&self, host: &HostAddresses) -> Result<(), ConfigError> {
        let Some(address) = self.upstream_address else {
            return Ok(());
        };
        let key = "v4.upstream_address";
        if !can_be_giaddr(address, host) {
            return invalid(key, format!("{address} can't be used as giaddr"));
        }
        if !host.is_local(address) {
            return invalid(key, format!("{address} is not an address of this host"));
        }
        let clients = &self.client_interfaces;
        if clients.iter().all(|c| c.link_selection().is_none()) {
            return invalid(key, "no client interface has `link_selection`");
        }
        // which link a reply to it is for would not be clear
        if let Some(client) = clients.iter().find(|c| c.giaddr == address) {
            let name = &client.name;
            return invalid(key, format!("{address} is the `giaddr` of {name:?}"));
        }
        Ok(())
    }

    /// An error if one of the interfaces before has the same circuit ID or remote ID: a
    /// reply could not be assigned to one of them, or an identifier would not be unique.
    fn check_unique(&self, key: &str, option_82: &Option82) -> Result<(), ConfigError> {
        for client in &self.client_interfaces {
            let Some(other) = &client.option_82 else {
                continue;
            };
            for (name, ours, theirs) in [
                ("circuit_id", &option_82.circuit_id, &other.circuit_id),
                ("remote_id", &option_82.remote_id, &other.remote_id),
            ] {
                if ours.is_some() && ours == theirs {
                    let reason = format!("is the same as that of {:?}", client.name);
                    return invalid(format!("{key}.{name}"), reason);
                }
            }
        }
        Ok(())
    }
}

impl wire::ClientV4 {
    /// An error if a setting is on without another one that it needs.
    fn check_needs(&self, key: &str, v4: &V4) -> Result<(), ConfigError> {
        for (name, set) in [
            ("link_selection", self.link_selection),
            ("server_id_override", self.server_id_override),
        ] {
            if set && self.option_82.is_none() {
                let reason = "needs `option_82`, which it is a part of";
                return invalid(format!("{key}.{name}"), reason);
            }
        }
        if self.link_selection && v4.upstream_address.is_none() {
            return invalid(
                format!("{key}.link_selection"),
                "needs `v4.upstream_address`",
            );
        }
        Ok(())
    }

    /// What option 82 has in it on the interface `name`, `None` if it isn't added. `v4`
    /// has the interfaces before.
    fn option_82(
        self,
        key: &str,
        name: &str,
        downstream_relays: bool,
        v4: &V4,
    ) -> Result<Option<Option82>, ConfigError> {
        self.check_needs(key, v4)?;
        let link_selection_key = format!("{key}.link_selection");
        let Some(wire) = self.option_82 else {
            return Ok(None);
        };
        let key = format!("{key}.option_82");
        let circuit_id = match wire.circuit_id {
            None | Some(wire::CircuitId::Enabled(true)) => Some(name.as_bytes().to_vec()),
            Some(wire::CircuitId::Enabled(false)) => None,
            Some(wire::CircuitId::Identifier(id)) => Some(id.bytes(&format!("{key}.circuit_id"))?),
        };
        let remote_id = wire
            .remote_id
            .map(|id| id.bytes(&format!("{key}.remote_id")));
        if wire
            .max_packet_size
            .is_some_and(|size| size < MIN_PACKET_SIZE)
        {
            let reason = format!("must be {MIN_PACKET_SIZE} to {}", u16::MAX);
            return invalid(format!("{key}.max_packet_size"), reason);
        }
        // the reply is assigned to the interface by it
        if self.link_selection && circuit_id.is_none() {
            return invalid(link_selection_key, "needs a `circuit_id` in `option_82`");
        }
        if downstream_relays && circuit_id.is_none() {
            return invalid(
                format!("{key}.circuit_id"),
                "is needed with `downstream_relays`, to tell our option 82 in a reply from that \
                 of another device",
            );
        }
        let option_82 = Option82 {
            circuit_id,
            remote_id: remote_id.transpose()?,
            relay_flags: wire.relay_flags,
            link_selection: v4.upstream_address.filter(|_| self.link_selection),
            server_id_override: self.server_id_override,
            max_packet_size: wire.max_packet_size,
        };
        match option82::encoded_len(&option_82) {
            0 => return invalid(key, "has nothing in it"),
            1..=255 => {}
            len => return invalid(key, format!("would have {len} bytes, more than 255")),
        }
        v4.check_unique(&key, &option_82)?;
        Ok(Some(option_82))
    }
}

impl V6 {
    /// [`link_address`], if none of the interfaces before has the same.
    fn link_address(
        &self,
        key: &str,
        configured: Option<Ipv6Addr>,
        iface: &Interface,
    ) -> Result<Ipv6Addr, ConfigError> {
        let key = format!("{key}.link_address");
        let link_address = link_address(&key, configured, iface)?;
        let mut others = self.client_interfaces.iter();
        if others.any(|c| c.link_address == link_address) {
            return invalid(key, format!("{link_address} is used by another interface"));
        }
        Ok(link_address)
    }

    /// The configured one or the name, if none of the interfaces before has the same.
    fn interface_id(
        &self,
        key: &str,
        configured: Option<wire::Identifier>,
        name: &str,
    ) -> Result<Vec<u8>, ConfigError> {
        let key = format!("{key}.interface_id");
        let interface_id = match configured {
            Some(identifier) => identifier.bytes(&key)?,
            None => name.as_bytes().to_vec(),
        };
        let mut others = self.client_interfaces.iter();
        if let Some(other) = others.find(|c| c.interface_id == interface_id) {
            return invalid(key, format!("is the same as that of {:?}", other.name));
        }
        Ok(interface_id)
    }

    /// The data of option 37, if none of the interfaces before has the same: "the octet
    /// sequence of enterprise-number followed by remote-id must be globally unique" (RFC
    /// 4649 §3).
    fn remote_id(
        &self,
        key: &str,
        configured: Option<wire::RemoteId>,
    ) -> Result<Option<Vec<u8>>, ConfigError> {
        let Some(wire::RemoteId { enterprise, id }) = configured else {
            return Ok(None);
        };
        let key = format!("{key}.remote_id");
        // the first and the last number are reserved (RFC 9371 §3)
        if matches!(enterprise, 0 | u32::MAX) {
            let reason = "must be a number that IANA assigned to an organization";
            return invalid(format!("{key}.enterprise"), reason);
        }
        let id = id.bytes(&format!("{key}.id"))?;
        let remote_id = Some([&enterprise.to_be_bytes()[..], &id].concat());
        let mut others = self.client_interfaces.iter();
        if let Some(other) = others.find(|c| c.remote_id == remote_id) {
            return invalid(key, format!("is the same as that of {:?}", other.name));
        }
        Ok(remote_id)
    }
}

impl V6 {
    /// The limits for delegated prefixes on one interface. No prefix may be possible that is
    /// in use already: by this host, by a server, or for clients of an interface before.
    fn client_prefixes(
        &self,
        key: &str,
        wire: Option<wire::ClientPrefixDelegation>,
        interfaces: &[Interface],
    ) -> Result<Option<ClientPrefixDelegation>, ConfigError> {
        let Some(wire) = wire else {
            return Ok(None);
        };
        let key = format!("{key}.prefix_delegation");
        check_count(&format!("{key}.allowed"), wire.allowed.len(), MAX_ALLOWED)?;
        check_limit(&key, wire.max_bindings, MAX_BINDINGS)?;
        let per_client = wire.max_bindings_per_client;
        if !(1..=MAX_BINDINGS_PER_CLIENT).contains(&per_client) {
            return invalid(
                format!("{key}.max_bindings_per_client"),
                format!("must be 1 to {MAX_BINDINGS_PER_CLIENT}"),
            );
        }
        check_prefixes(&format!("{key}.allowed_sources"), &wire.allowed_sources)?;
        let others = self.client_interfaces.iter();
        let others = others.filter_map(|client| client.prefix_delegation.as_ref());
        let others: Vec<_> = others.flat_map(|pd| &pd.allowed).collect();
        for (i, allowed) in wire.allowed.iter().enumerate() {
            let key = format!("{key}.allowed[{i}]");
            allowed.check(&key)?;
            let prefix = allowed.prefix;
            let before = wire.allowed.iter().take(i);
            let mut before = before.chain(others.iter().copied());
            if let Some(other) = before
                .find(|other| other.prefix.contains(&prefix) || prefix.contains(&other.prefix))
            {
                return invalid(key, format!("{prefix} overlaps {}", other.prefix));
            }
            if let Some(server) = self.servers.iter().find(|server| prefix.contains(*server)) {
                return invalid(key, format!("{prefix} contains the server {server}"));
            }
            let mut on_link = interfaces
                .iter()
                .flat_map(|iface| iface.v6.iter().map(move |v6| (&iface.name, v6.net)));
            if let Some((name, net)) = on_link.find(|(_, net)| prefix.contains(&net.addr())) {
                return invalid(key, format!("{prefix} contains {net} of {name:?}"));
            }
        }
        Ok(Some(ClientPrefixDelegation {
            allowed: wire.allowed,
            max_bindings: wire.max_bindings,
            max_bindings_per_client: per_client,
            allowed_sources: wire.allowed_sources,
        }))
    }
}

impl AllowedPrefix {
    fn check(&self, key: &str) -> Result<(), ConfigError> {
        let Self {
            prefix,
            min_length,
            max_length,
        } = *self;
        if prefix != prefix.trunc() {
            let reason = format!("{prefix} has host bits; did you mean {}?", prefix.trunc());
            return invalid(format!("{key}.prefix"), reason);
        }
        if !is_global_v6(prefix.addr()) {
            let reason = format!("{prefix} is not global or unique local");
            return invalid(format!("{key}.prefix"), reason);
        }
        if min_length < prefix.prefix_len() {
            let reason = format!("is shorter than {prefix}");
            return invalid(format!("{key}.min_length"), reason);
        }
        if min_length > max_length {
            return invalid(format!("{key}.min_length"), "is above `max_length`");
        }
        if max_length > MAX_DELEGATED_LENGTH {
            let reason = format!("must be {MAX_DELEGATED_LENGTH} at most");
            return invalid(format!("{key}.max_length"), reason);
        }
        Ok(())
    }
}

fn check_limit(key: &str, value: usize, max: usize) -> Result<(), ConfigError> {
    if (1..=max).contains(&value) {
        Ok(())
    } else {
        invalid(format!("{key}.max_bindings"), format!("must be 1 to {max}"))
    }
}

/// Add the general part of prefix delegation to `v6`, if an interface needs it.
fn check_prefix_delegation(
    wire: Option<wire::PrefixDelegation>,
    v6: Option<&mut V6>,
) -> Result<(), ConfigError> {
    let key = "prefix_delegation";
    let needed = v6.filter(|v6| {
        let mut clients = v6.client_interfaces.iter();
        clients.any(|client| client.prefix_delegation.is_some())
    });
    let (wire, v6) = match (wire, needed) {
        (None, None) => return Ok(()),
        (Some(_), None) => {
            return invalid(key, "no client interface has `v6.prefix_delegation`");
        }
        (None, Some(_)) => {
            let reason = "is needed, since a client interface has `v6.prefix_delegation`; `{}` has \
                          the defaults";
            return invalid(key, reason);
        }
        (Some(wire), Some(v6)) => (wire, v6),
    };
    check_limit(key, wire.max_bindings, MAX_BINDINGS)?;
    check_path(&format!("{key}.state_file"), &wire.state_file)?;
    let socket_key = format!("{key}.control_socket");
    check_path(&socket_key, &wire.control_socket)?;
    if wire.control_socket.as_os_str().len() > MAX_SOCKET_PATH {
        let reason = format!("has more than {MAX_SOCKET_PATH} bytes");
        return invalid(socket_key, reason);
    }
    if wire.control_socket == wire.state_file {
        return invalid(socket_key, "is the same as `state_file`");
    }
    check_prefixes(
        &format!("{key}.loop_filter_exclude"),
        &wire.loop_filter_exclude,
    )?;
    if let Some(routes) = &wire.routes {
        check_routes(&format!("{key}.routes"), routes)?;
    }
    // whoever has the routes also has to have the filters (RFC 8987 §4.2, R-3 and R-5)
    let ingress_filter = wire.ingress_filter.unwrap_or(wire.routes.is_some());
    let loop_filter = wire.loop_filter.unwrap_or(wire.routes.is_some());
    if ingress_filter || loop_filter {
        check_names(key, v6)?;
    }
    v6.prefix_delegation = Some(PrefixDelegation {
        state_file: wire.state_file,
        control_socket: wire.control_socket,
        max_bindings: wire.max_bindings,
        next_hop_change: wire.next_hop_change,
        routes: wire.routes,
        ingress_filter,
        loop_filter,
        loop_filter_exclude: wire.loop_filter_exclude,
    });
    Ok(())
}

/// Protocol numbers of `linux/rtnetlink.h` that belong to the kernel or to other programs.
fn is_taken(protocol: u8) -> bool {
    matches!(protocol, 0..=4 | 8..=18 | 42 | 84 | 99 | 186..=189 | 192)
}

/// No route of another origin may look like ours: those without a binding are removed.
fn check_routes(key: &str, routes: &Routes) -> Result<(), ConfigError> {
    if is_taken(routes.protocol) {
        let reason = format!(
            "{} belongs to the kernel or to another program, whose routes would be removed",
            routes.protocol
        );
        return invalid(format!("{key}.protocol"), reason);
    }
    if matches!(routes.table, 0 | 255) {
        return invalid(
            format!("{key}.table"),
            "0 is no table, and 255 has the addresses of this host",
        );
    }
    if routes.metric == 0 {
        return invalid(
            format!("{key}.metric"),
            "must be 1 at least; Linux takes 0 as 1024",
        );
    }
    Ok(())
}

/// Prefixes for the filters, of which any may overlap others.
fn check_prefixes(key: &str, prefixes: &[Ipv6Net]) -> Result<(), ConfigError> {
    if prefixes.len() > MAX_FILTER_PREFIXES {
        return invalid(key, format!("can have {MAX_FILTER_PREFIXES} at most"));
    }
    for (i, prefix) in prefixes.iter().enumerate() {
        let key = format!("{key}[{i}]");
        if *prefix != prefix.trunc() {
            let reason = format!("{prefix} has host bits; did you mean {}?", prefix.trunc());
            return invalid(key, reason);
        }
        if !is_global_v6(prefix.addr()) {
            return invalid(key, format!("{prefix} is not global or unique local"));
        }
    }
    Ok(())
}

/// Whether the names of the interfaces to filter mean only themselves in a script for `nft`.
/// The kernel allows more: a quote ends the name there, and `*` stands for any ending.
fn check_names(key: &str, v6: &V6) -> Result<(), ConfigError> {
    let clients = v6.client_interfaces.iter();
    let mut names = clients
        .filter(|client| client.prefix_delegation.is_some())
        .map(|client| &client.name);
    let plain = |c: char| c.is_ascii_graphic() && !['"', '*', '\\'].contains(&c);
    match names.find(|name| !name.chars().all(plain)) {
        Some(name) => {
            let reason = format!(
                "`ingress_filter` and `loop_filter` can't be used with the interface name {name:?}: \
                 only ASCII without quotes, `*` and backslashes"
            );
            invalid(key, reason)
        }
        None => Ok(()),
    }
}

/// Whether it is the absolute path of a file, the same whatever the current directory is.
fn check_path(key: &str, path: &Path) -> Result<(), ConfigError> {
    let is_plain = path
        .components()
        .all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
    if path.is_absolute() && is_plain && path.file_name().is_some() {
        Ok(())
    } else {
        invalid(key, "needs an absolute path, without `..`")
    }
}

impl wire::Identifier {
    fn bytes(self, key: &str) -> Result<Vec<u8>, ConfigError> {
        let bytes = match self {
            Self::Text(text) => text.into_bytes(),
            Self::Hex(wire::Hex { hex }) => {
                let digits: Option<Vec<_>> = hex
                    .chars()
                    .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
                    .collect();
                match digits {
                    Some(digits) if digits.len().is_multiple_of(2) => digits
                        .chunks_exact(2)
                        .map(|pair| pair.iter().fold(0, |byte, digit| byte << 4 | digit))
                        .collect(),
                    _ => return invalid(key, "`hex` needs two hexadecimal digits for each byte"),
                }
            }
        };
        if !(1..=MAX_IDENTIFIER).contains(&bytes.len()) {
            return invalid(
                key,
                format!("needs 1 to {MAX_IDENTIFIER} bytes, has {}", bytes.len()),
            );
        }
        Ok(bytes)
    }
}

impl wire::V4 {
    /// Without client interfaces, which the caller adds.
    fn validate(self, upstream: &[String], host: &HostAddresses) -> Result<V4, ConfigError> {
        check_count("v4.servers", self.servers.len(), MAX_SERVERS)?;
        if !(1..=MAX_HOPS).contains(&self.max_hops) {
            return invalid("v4.max_hops", format!("must be 1 to {MAX_HOPS}"));
        }
        let mut servers = Vec::with_capacity(self.servers.len());
        let mut all_reply_from = Vec::new();
        for (i, server) in self.servers.into_iter().enumerate() {
            let address = server.address;
            let key = format!("v4.servers[{i}].address");
            // not back to the link it came from by broadcast (RFC 1542 §4.1.1)
            if !is_unicast(address) || host.is_broadcast(address) {
                return invalid(key, format!("{address} is not a unicast address"));
            }
            if host.is_local(address) {
                return invalid(key, format!("{address} is an address of this host"));
            }
            if servers.contains(&address) {
                return invalid(key, format!("{address} is listed twice"));
            }
            servers.push(address);

            let key = format!("v4.servers[{i}].reply_from");
            let reply_from = server
                .reply_from
                .unwrap_or_else(|| vec![Ipv4Net::from(address)]);
            if reply_from.is_empty() {
                return invalid(key, "is empty, so no reply would be accepted");
            }
            check_count(&key, reply_from.len(), MAX_REPLY_FROM)?;
            for net in reply_from {
                if net.prefix_len() < MIN_REPLY_FROM {
                    return invalid(key, format!("{net} is shorter than /{MIN_REPLY_FROM}"));
                }
                if net != net.trunc() {
                    return invalid(
                        key,
                        format!("{net} has host bits; did you mean {}?", net.trunc()),
                    );
                }
                all_reply_from.push(net);
            }
        }
        Ok(V4 {
            upstream_interfaces: upstream.to_vec(),
            upstream_address: self.upstream_address,
            client_interfaces: Vec::new(),
            servers,
            reply_from: all_reply_from,
            max_hops: self.max_hops,
            client_reply: self.client_reply,
            accept_short_messages: self.accept_short_messages,
        })
    }
}

fn check_source_address(address: Ipv6Addr, host: &HashSet<Ipv6Addr>) -> Result<(), ConfigError> {
    let key = "v6.source_address";
    if !is_global_v6(address) {
        return invalid(key, format!("{address} can't be used as source address"));
    }
    if !host.contains(&address) {
        return invalid(key, format!("{address} is not an address of this host"));
    }
    Ok(())
}

impl wire::V6 {
    /// Without client interfaces, which the caller adds.
    fn validate(self, upstream: &[String], host: &HashSet<Ipv6Addr>) -> Result<V6, ConfigError> {
        let mut servers = Vec::new();
        let mut reply_from = Vec::new();
        match self.servers {
            Some(wire) => {
                if !self.reply_from.is_empty() {
                    return invalid(
                        "v6.reply_from",
                        "is only for a config without `servers`; here each server has its own",
                    );
                }
                check_count("v6.servers", wire.len(), MAX_SERVERS)?;
                for (i, server) in wire.into_iter().enumerate() {
                    let address = server.address;
                    let key = format!("v6.servers[{i}].address");
                    if !is_global_v6(address) {
                        return invalid(
                            key,
                            format!("{address} is not a global or unique local unicast address"),
                        );
                    }
                    if host.contains(&address) {
                        return invalid(key, format!("{address} is an address of this host"));
                    }
                    if servers.contains(&address) {
                        return invalid(key, format!("{address} is listed twice"));
                    }
                    servers.push(address);
                    let key = format!("v6.servers[{i}].reply_from");
                    match server.reply_from {
                        Some(nets) => check_reply_from_v6(&key, nets, &mut reply_from)?,
                        None => reply_from.push(address.into()),
                    }
                }
            }
            // "If the relay agent has not been explicitly configured, it MUST use the
            // All_DHCP_Servers multicast address as the default" (RFC 9915 §19). But
            // then nothing else says whose replies to trust.
            None if self.reply_from.is_empty() => {
                return invalid(
                    "v6.reply_from",
                    "is needed without `servers`: messages go to ff05::1:3 then, and it isn't \
                     known where the servers answer from",
                );
            }
            None => check_reply_from_v6("v6.reply_from", self.reply_from, &mut reply_from)?,
        }
        if let Some(address) = self.source_address {
            check_source_address(address, host)?;
        }
        Ok(V6 {
            upstream_interfaces: upstream.to_vec(),
            servers,
            reply_from,
            source_address: self.source_address,
            client_interfaces: Vec::new(),
            prefix_delegation: None,
        })
    }
}

fn check_reply_from_v6(
    key: &str,
    nets: Vec<Ipv6Net>,
    all: &mut Vec<Ipv6Net>,
) -> Result<(), ConfigError> {
    if nets.is_empty() {
        return invalid(key, "is empty, so no reply would be accepted");
    }
    check_count(key, nets.len(), MAX_REPLY_FROM)?;
    for net in nets {
        if net.prefix_len() < MIN_REPLY_FROM_V6 {
            return invalid(key, format!("{net} is shorter than /{MIN_REPLY_FROM_V6}"));
        }
        if net != net.trunc() {
            return invalid(
                key,
                format!("{net} has host bits; did you mean {}?", net.trunc()),
            );
        }
        if !is_unicast_v6(net.addr()) && net.prefix_len() == 128 || net.addr().is_multicast() {
            return invalid(key, format!("{net} can't be the source of a reply"));
        }
        all.push(net);
    }
    Ok(())
}

/// The address of `iface` for the link-address field: the configured one, or the only
/// one. Never a link-local address, which RFC 9915 §19.1.1 doesn't recommend, because
/// the server could not tell the links apart by it.
fn link_address(
    key: &str,
    configured: Option<Ipv6Addr>,
    iface: &Interface,
) -> Result<Ipv6Addr, ConfigError> {
    let name = &iface.name;
    if let Some(addr) = configured {
        if !is_global_v6(addr) {
            return invalid(
                key,
                format!("{addr} is not a global or unique local unicast address"),
            );
        }
        return match iface.v6.iter().find(|v6| v6.addr() == addr) {
            None => invalid(key, format!("{addr} is not an address of {name:?}")),
            Some(v6) if v6.is_temporary() => invalid(
                key,
                format!("{addr} is a temporary address, which the kernel replaces"),
            ),
            Some(v6) if v6.is_duplicate() => {
                invalid(key, format!("{addr} is used by another host on {name:?}"))
            }
            // a tentative one isn't used before it is assigned
            Some(_) => Ok(addr),
        };
    }
    let candidates: Vec<_> = iface
        .v6
        .iter()
        .filter(|v6| !v6.is_temporary() && !v6.is_duplicate() && !v6.is_deprecated())
        .map(AddressV6::addr)
        .filter(|&addr| is_global_v6(addr))
        .collect();
    match candidates[..] {
        [addr] => Ok(addr),
        [] => invalid(
            key,
            format!("{name:?} has no usable global or unique local IPv6 address"),
        ),
        _ => invalid(
            key,
            format!("{name:?} has more than one global or unique local IPv6 address; choose one"),
        ),
    }
}

/// Servers can't answer to a link-local address, and RFC 1542 §4.1.1 forbids a broadcast
/// address.
fn can_be_giaddr(addr: Ipv4Addr, host: &HostAddresses) -> bool {
    is_unicast(addr) && !addr.is_link_local() && !host.is_broadcast(addr)
}

/// The address of `iface` to relay with: the configured one, or the only one.
fn giaddr(
    key: &str,
    configured: Option<Ipv4Addr>,
    iface: &Interface,
    host: &HostAddresses,
) -> Result<Ipv4Addr, ConfigError> {
    let usable = |addr: Ipv4Addr| can_be_giaddr(addr, host);
    let name = &iface.name;
    if let Some(addr) = configured {
        if !usable(addr) {
            return invalid(key, format!("{addr} can't be used as giaddr"));
        }
        if !iface.has_v4(addr) {
            return invalid(key, format!("{addr} is not an address of {name:?}"));
        }
        return Ok(addr);
    }
    let mut candidates: Vec<_> = iface.v4.iter().map(Ipv4Net::addr).collect();
    candidates.retain(|addr| usable(*addr));
    match candidates[..] {
        [addr] => Ok(addr),
        [] => invalid(key, format!("{name:?} has no usable IPv4 address")),
        // "SHOULD choose one IP address […] and use it consistently" (RFC 1542
        // §4.1.1): the order in which the kernel lists them can change
        _ => invalid(
            key,
            format!("{name:?} has more than one IPv4 address; choose one"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, index: u32, v4: &[&str]) -> Interface {
        Interface {
            name: name.into(),
            index,
            loopback: name == "lo",
            ethernet: name != "lo",
            point_to_point: false,
            v4: v4.iter().map(|net| net.parse().unwrap()).collect(),
            v6: vec![],
            mtu: Some(1500),
        }
    }

    fn host() -> Vec<Interface> {
        let mut host = vec![
            iface("lo", 1, &["127.0.0.1/8"]),
            iface("eth0", 2, &["192.0.2.2/24"]),
            iface("eth1", 3, &["198.51.100.1/24", "169.254.7.7/16"]),
            iface("eth2", 4, &["203.0.113.1/25", "203.0.113.129/25"]),
            iface("eth3", 5, &["169.254.8.8/16"]),
            iface("eth4", 6, &["198.51.100.1/32"]),
        ];
        let v6: [&[(&str, u8)]; 6] = [
            &[("::1/128", 0x80)],
            &[("2001:db8::2/64", 0x80), ("fe80::2/64", 0x80)],
            &[
                ("fe80::1/64", 0x80),
                ("2001:db8:1::1/64", 0x80),
                // none of these is a candidate
                ("2001:db8:1::2/64", AddressV6::TEMPORARY),
                ("2001:db8:1::3/64", 0x80 | AddressV6::DEPRECATED),
                ("2001:db8:1::4/64", 0x80 | AddressV6::DAD_FAILED),
                ("fec0::1/64", 0x80),
            ],
            // still being checked
            &[
                ("2001:db8:2::1/64", 0x80),
                ("fd00:2::1/64", 0x80 | AddressV6::TENTATIVE),
            ],
            &[("fe80::3/64", 0x80)],
            &[("2001:db8:1::1/128", 0x80)],
        ];
        for (iface, addresses) in host.iter_mut().zip(v6) {
            let addresses = addresses.iter().map(|&(net, flags)| AddressV6 {
                net: net.parse().unwrap(),
                flags,
            });
            iface.v6 = addresses.collect();
        }
        host
    }

    const MINIMAL: &str = "
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
client_interfaces:
  - name: eth1
    v4: {}
";

    const MINIMAL_V6: &str = "
upstream_interfaces: [eth0]
v6:
  servers:
    - address: 2001:db8:f::10
client_interfaces:
  - name: eth1
    v6: {}
";

    fn parse(yaml: &str) -> Result<Config, ConfigError> {
        Config::new(yaml, &host())
    }

    /// The error if `from` is replaced by `to` in [`MINIMAL`].
    fn refused(from: &str, to: &str) -> String {
        refused_in(MINIMAL, from, to)
    }

    fn refused_v6(from: &str, to: &str) -> String {
        refused_in(MINIMAL_V6, from, to)
    }

    fn refused_in(yaml: &str, from: &str, to: &str) -> String {
        assert!(yaml.contains(from), "{from:?}");
        let yaml = yaml.replacen(from, to, 1);
        match parse(&yaml) {
            Ok(config) => panic!("accepted: {yaml}\n{config:?}"),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn defaults() {
        let config = parse(MINIMAL).unwrap();
        assert_eq!(
            config,
            Config {
                v4: Some(V4 {
                    upstream_interfaces: vec!["eth0".into()],
                    servers: vec![Ipv4Addr::new(192, 0, 2, 10)],
                    reply_from: vec!["192.0.2.10/32".parse().unwrap()],
                    upstream_address: None,
                    max_hops: 4,
                    client_reply: ClientReply::Unicast,
                    accept_short_messages: false,
                    client_interfaces: vec![ClientV4 {
                        name: "eth1".into(),
                        downstream_relays: false,
                        rate_limit: 1000,
                        // the link-local address is no candidate
                        giaddr: Ipv4Addr::new(198, 51, 100, 1),
                        option_82: None,
                    }],
                }),
                v6: None,
            }
        );
    }

    #[test]
    fn every_key() {
        let config = parse(
            "
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
      reply_from: [192.0.2.10/32, 192.0.3.0/24]
    - address: 192.0.2.11
  max_hops: 16
  client_reply: broadcast
  accept_short_messages: true
client_interfaces:
  - name: eth1
    downstream_relays: true
    rate_limit: 100000
    v4: {giaddr: null}
  - name: eth2
    rate_limit: 1
    v4: {giaddr: 203.0.113.129}
",
        )
        .unwrap();
        let config = config.v4.unwrap();
        assert_eq!(config.servers.len(), 2);
        assert_eq!(config.reply_from.len(), 3);
        assert_eq!(config.max_hops, 16);
        assert_eq!(config.client_reply, ClientReply::Broadcast);
        assert!(config.accept_short_messages);
        assert!(config.client_interfaces[0].downstream_relays);
        assert!(!config.client_interfaces[1].downstream_relays);
        assert_eq!(
            config.client_interfaces[1].giaddr,
            Ipv4Addr::new(203, 0, 113, 129)
        );
    }

    #[test]
    fn needs_everything_that_relaying_takes() {
        for yaml in ["", "{}", "[]", "upstream_interfaces: [eth0]"] {
            assert!(parse(yaml).is_err(), "{yaml:?}");
        }
        // nothing is relayed unless it is listed (RFC 1542 §4.1.1)
        let err = refused("    v4: {}\n", "");
        assert!(
            err.starts_with("client_interfaces[0]: has neither `v4` nor `v6`"),
            "{err}"
        );
        // half of a section is a mistake, not the same as none
        for empty in ["", " null"] {
            let err = refused("    v4: {}\n", &format!("    v4:{empty}\n"));
            assert!(
                err.contains(
                    "client_interfaces[0]: `v4`, `v6`, `option_82`, `prefix_delegation` or `routes` is \
                     empty"
                ),
                "{err}"
            );
            for key in ["v4", "v6"] {
                let err = parse(&format!("{key}:{empty}\n{MINIMAL_V6}"));
                let err = err.unwrap_err().to_string();
                let twice = key == "v6" && err.contains("duplicate");
                assert!(twice || err.contains("is empty"), "{err}");
            }
        }
        // each protocol needs servers, and an interface
        let err = refused("    v4: {}\n", "    v4: {}\n    v6: {}\n");
        assert!(
            err.starts_with("client_interfaces[0].v6: needs `v6`"),
            "{err}"
        );
        let err = parse(&format!("{MINIMAL_V6}    v4: {{}}\n")).unwrap_err();
        let err = err.to_string();
        assert!(
            err.starts_with("client_interfaces[0].v4: needs `v4`"),
            "{err}"
        );
        for (section, unused) in [
            ("v6: {servers: [{address: 2001:db8::10}]}\n", MINIMAL),
            ("v4: {servers: [{address: 192.0.2.10}]}\n", MINIMAL_V6),
        ] {
            let err = parse(&format!("{section}{unused}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("no client interface has"), "{err}");
        }
        assert!(refused("[eth0]", "[]").contains("needs 1 to 8"));
        assert!(refused("\n    - address: 192.0.2.10", " []").contains("needs 1 to 8"));
        let none = MINIMAL.split("client_interfaces").next().unwrap();
        let none = parse(&format!("{none}client_interfaces: []")).unwrap_err();
        assert!(none.to_string().contains("needs 1 to 1024"), "{none}");
    }

    #[test]
    fn unknown_keys() {
        // the last ones belong to features that don't exist yet
        for (at, key) in [
            ("v4:\n", "foo: 1\n"),
            ("v4:\n", "ingress_filter: true\n"),
            ("v4:\n", "routes: {}\n"),
            ("client_interfaces:\n", "loop_filter: true\n"),
            ("client_interfaces:\n", "loop_filter_exclude: []\n"),
            ("    v4: {}", "    allowed_sources: []\n"),
            ("      reply_from", "      port: 67\n"),
            ("    v4: {}", "    interface_id: eth1\n"),
        ] {
            let yaml = MINIMAL.replace(
                "192.0.2.10\n",
                "192.0.2.10\n      reply_from: [192.0.2.10/32]\n",
            );
            assert!(parse(&yaml).is_ok());
            let yaml = yaml.replacen(at, &format!("{key}{at}"), 1);
            let err = parse(&yaml).unwrap_err().to_string();
            assert!(err.contains("unknown field"), "{key}: {err}");
        }
    }

    const PD: &str = "
upstream_interfaces: [eth0]
prefix_delegation: {}
v6:
  servers:
    - address: 2001:db8:f::10
client_interfaces:
  - name: eth1
    v6:
      prefix_delegation:
        allowed:
          - {prefix: 2001:db8:4000::/40, min_length: 48, max_length: 64}
          - {prefix: 'fd00:8::/32', min_length: 32, max_length: 32}
  - name: eth2
    v6: {link_address: 'fd00:2::1'}
";

    /// Only if clients of one interface can take what those of another may have.
    #[test]
    fn limits_that_add_up() {
        for (general, expected) in [
            ("{}", 0),
            ("{max_bindings: 64}", 0),
            ("{max_bindings: 63}", 1),
        ] {
            let yaml = PD.replace(
                "prefix_delegation: {}",
                &format!("prefix_delegation: {general}"),
            );
            let warnings = parse(&yaml).unwrap().warnings(&host());
            let found = warnings.iter().filter(|w| w.contains("add up to 64"));
            assert_eq!(found.count(), expected, "{general}: {warnings:?}");
        }
    }

    #[test]
    fn prefix_delegation() {
        assert_eq!(
            parse(MINIMAL_V6).unwrap().v6.unwrap().prefix_delegation,
            None
        );
        let v6 = parse(PD).unwrap().v6.unwrap();
        let general = PrefixDelegation {
            state_file: "/var/lib/dora-relay/bindings.json".into(),
            control_socket: "/run/dora-relay/control.sock".into(),
            max_bindings: 4096,
            next_hop_change: NextHopChange::Probe,
            routes: None,
            ingress_filter: false,
            loop_filter: false,
            loop_filter_exclude: vec![],
        };
        assert_eq!(v6.prefix_delegation, Some(general));
        let client = v6.client_interfaces[0].prefix_delegation.clone().unwrap();
        // at least 8 for each client (RFC 8987 §4.1, G-7)
        assert_eq!(
            (client.max_bindings, client.max_bindings_per_client),
            (64, 8)
        );
        assert_eq!(client.allowed.len(), 2);
        assert_eq!(v6.client_interfaces[1].prefix_delegation, None);
        for (prefix, expected) in [
            ("2001:db8:4000::/48", true),
            ("2001:db8:40ff:ffff::/64", true),
            ("2001:db8:4000::/47", false),
            ("2001:db8:4000::/65", false),
            ("2001:db8:4100::/48", false),
            ("::/0", false),
        ] {
            assert_eq!(
                client.allowed[0].has(prefix.parse().unwrap()),
                expected,
                "{prefix}"
            );
        }

        let changed = "prefix_delegation: {state_file: /a, control_socket: /b/c, \
                       max_bindings: 16384, next_hop_change: follow}";
        let changed = parse(&PD.replacen("prefix_delegation: {}", changed, 1)).unwrap();
        let expected = PrefixDelegation {
            state_file: "/a".into(),
            control_socket: "/b/c".into(),
            max_bindings: 16_384,
            next_hop_change: NextHopChange::Follow,
            routes: None,
            ingress_filter: false,
            loop_filter: false,
            loop_filter_exclude: vec![],
        };
        assert_eq!(changed.v6.unwrap().prefix_delegation, Some(expected));
    }

    #[test]
    fn filters() {
        let with = |general: &str, client: &str| {
            let general = format!("prefix_delegation: {{{general}}}");
            let yaml = PD.replace("prefix_delegation: {}", &general);
            let client = format!("        {client}\n        allowed:");
            let config = parse(&yaml.replace("        allowed:", &client)).unwrap();
            (config.warnings(&host()), config.v6.unwrap())
        };
        let on = "ingress_filter: true, loop_filter: true, loop_filter_exclude: ['fd00:9::/64']";
        let (warnings, v6) = with(on, "allowed_sources: ['fd00:7::/48', '2001:db8:7::1/128']");
        assert!(warnings.is_empty(), "{warnings:?}");
        let general = v6.prefix_delegation.unwrap();
        assert!(general.ingress_filter && general.loop_filter);
        assert_eq!(
            general.loop_filter_exclude,
            ["fd00:9::/64".parse().unwrap()]
        );
        let client = v6.client_interfaces[0].prefix_delegation.as_ref().unwrap();
        assert_eq!(client.allowed_sources.len(), 2);

        // what has no effect, or more than it seems
        for (general, client, expected) in [
            (
                "",
                "allowed_sources: ['fd00:7::/48']",
                "allowed_sources on eth1 has no",
            ),
            (
                "loop_filter_exclude: ['fd00:7::/48']",
                "max_bindings: 7",
                "no effect without",
            ),
            (
                "ingress_filter: true",
                "allowed_sources: ['2001:db8:4000::/36']",
                "2001:db8:4000::/36 is always permitted on eth1, and with it prefixes of \
                 2001:db8:4000::/40",
            ),
            (
                "ingress_filter: true",
                "allowed_sources: ['fd00:8:1::/48']",
                "with it prefixes of fd00:8::/32",
            ),
        ] {
            let (warnings, _) = with(general, client);
            let [warning] = &warnings[..] else {
                panic!("{general} {client}: {warnings:?}");
            };
            assert!(warning.contains(expected), "{expected}: {warning}");
        }
    }

    #[test]
    fn routes() {
        let with = |general: &str| {
            let yaml = PD.replace("n: {}", &format!("n: {{{general}}}"));
            parse(&yaml).map(|config| config.v6.unwrap().prefix_delegation.unwrap())
        };
        let defaults = Routes {
            table: 254,
            protocol: 87,
            metric: 1024,
        };
        // the filters are on with it, unless they are switched off
        for (general, routes, ingress, loops) in [
            ("", None, false, false),
            ("ingress_filter: null", None, false, false),
            ("ingress_filter: true", None, true, false),
            ("routes: {}", Some(defaults), true, true),
            ("routes: {}, loop_filter: null", Some(defaults), true, true),
            (
                "routes: {}, loop_filter: false",
                Some(defaults),
                true,
                false,
            ),
            (
                "routes: {}, ingress_filter: false, loop_filter: false",
                Some(defaults),
                false,
                false,
            ),
        ] {
            let config = with(general).unwrap();
            let found = (config.routes, config.ingress_filter, config.loop_filter);
            assert_eq!(found, (routes, ingress, loops), "{general}");
        }
        let other = with("routes: {table: 256, protocol: 5, metric: 1}").unwrap();
        let expected = Routes {
            table: 256,
            protocol: 5,
            metric: 1,
        };
        assert_eq!(other.routes, Some(expected));

        for (wrong, key) in [
            ("table: 0", "table"),
            ("table: 255", "table"),
            ("metric: 0", "metric"),
            // the kernel, BIRD, DHCP software, Babel, OVN, BGP and EIGRP
            ("protocol: 0", "protocol"),
            ("protocol: 4", "protocol"),
            ("protocol: 12", "protocol"),
            ("protocol: 16", "protocol"),
            ("protocol: 42", "protocol"),
            ("protocol: 84", "protocol"),
            ("protocol: 186", "protocol"),
            ("protocol: 192", "protocol"),
        ] {
            let err = with(&format!("routes: {{{wrong}}}")).unwrap_err();
            let expected = format!("prefix_delegation.routes.{key}: ");
            assert!(err.to_string().starts_with(&expected), "{wrong}: {err}");
        }
    }

    /// Our own network has the pool in it, so routes take packets away from its hosts.
    #[test]
    fn routes_in_a_network_of_this_host() {
        let mut host = host();
        host[2].v6[1].net = "2001:db8:1::1/33".parse().unwrap();
        for (general, expected) in [("", 0), ("routes: {}, ingress_filter: false", 1)] {
            let yaml = PD.replace("n: {}", &format!("n: {{{general}}}"));
            let warnings = parse(&yaml).unwrap().warnings(&host);
            let found = warnings
                .iter()
                .filter(|w| w.contains("prefix_delegation.routes: 2001:db8:4000::/40 is in"));
            assert_eq!(found.count(), expected, "{warnings:?}");
        }
    }

    /// A network of the link that is so large that what can be delegated is in it
    #[test]
    fn everything_is_on_link() {
        let mut host = host();
        host[2].v6[1].net = "2001:db8:1::1/33".parse().unwrap();
        for (on, expected) in [(true, 1), (false, 0)] {
            let yaml = PD.replace("n: {}", &format!("n: {{ingress_filter: {on}}}"));
            let warnings = parse(&yaml).unwrap().warnings(&host);
            let found = warnings
                .iter()
                .filter(|warning| warning.contains("2001:db8::/33 is always permitted on eth1"));
            assert_eq!(found.count(), expected, "{warnings:?}");
        }
    }

    /// Who asks through another relay agent gets no binding, so nothing permits its packets.
    #[test]
    fn sources_behind_another_relay_agent() {
        for (filter, relays, sources, expected) in [
            ("ingress_filter", true, "", 1),
            (
                "ingress_filter",
                true,
                "allowed_sources: ['fd00:7::/48']",
                0,
            ),
            ("ingress_filter", false, "", 0),
            ("loop_filter", true, "", 0),
        ] {
            let yaml = PD
                .replace("n: {}", &format!("n: {{{filter}: true}}"))
                .replace(
                    "- name: eth1",
                    &format!("- name: eth1\n    downstream_relays: {relays}"),
                )
                .replace(
                    "        allowed:",
                    &format!("        {sources}\n        allowed:"),
                );
            let warnings = parse(&yaml).unwrap().warnings(&host());
            let found = warnings
                .iter()
                .filter(|w| w.contains("behind downstream relay agents on eth1"));
            assert_eq!(
                found.count(),
                expected,
                "{filter} {relays} {sources}: {warnings:?}"
            );
        }
    }

    /// The loop filter needs to know who sent a packet, unless there is only one who can.
    #[test]
    fn where_loops_are_found() {
        let yaml = PD.replace("n: {}", "n: {loop_filter: true}");
        let without_tap = yaml.replace(
            "      prefix_delegation:\n",
            "      client_link_layer_address: false\n      prefix_delegation:\n",
        );
        for (yaml, ethernet, point_to_point, expected) in [
            (&yaml, true, false, 0),
            (&yaml, false, false, 1),
            (&yaml, false, true, 0),
            (&without_tap, true, false, 1),
            (&without_tap, true, true, 0),
        ] {
            let mut host = host();
            (host[2].ethernet, host[2].point_to_point) = (ethernet, point_to_point);
            let warnings = parse(yaml).unwrap().warnings(&host);
            let found = warnings.iter().filter(|w| w.contains("loop_filter has no"));
            assert_eq!(found.count(), expected, "{ethernet} {point_to_point}");
        }
    }

    /// Names that would mean something else to `nft`.
    #[test]
    fn hostile_names() {
        for (name, ok) in [
            ("eth1", true),
            ("br-lan.100@x", true),
            ("a'$`;{}#|&<>", true),
            ("eth*", false),
            ("*", false),
            ("a\"}", false),
            ("a\\b", false),
            ("a\u{1b}[m", false),
            ("a\u{7f}", false),
            ("a\u{e9}", false),
        ] {
            let mut host = host();
            host[2].name = name.to_owned();
            let quoted: String = name
                .chars()
                .map(|c| format!("\\U{:08X}", u32::from(c)))
                .collect();
            let yaml = PD.replace("name: eth1", &format!("name: \"{quoted}\""));
            for filter in ["ingress_filter", "loop_filter"] {
                let yaml = yaml.replace("n: {}", &format!("n: {{{filter}: true}}"));
                let result = Config::new(&yaml, &host);
                assert_eq!(result.is_ok(), ok, "{name:?}: {result:?}");
                if let Err(err) = result {
                    let err = err.to_string();
                    assert!(
                        err.contains("can't be used with the interface name"),
                        "{err}"
                    );
                    assert!(!err.chars().any(char::is_control), "{err}");
                }
            }
            // as before without a filter
            assert!(Config::new(&yaml, &host).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn wrong_prefix_delegation() {
        const FIRST: &str = "{prefix: 2001:db8:4000::/40, min_length: 48, max_length: 64}";
        let general = "prefix_delegation";
        let client = "client_interfaces[0].v6.prefix_delegation";
        let first = &format!("{client}.allowed[0]");
        let long = &format!("{{control_socket: /{}}}", "a".repeat(107));
        for (from, to, key, reason) in [
            (
                "{}\nv6",
                "{max_bindings: 0}\nv6",
                "prefix_delegation.max_bindings",
                "1 to 16384",
            ),
            (
                "{}\nv6",
                "{max_bindings: 16385}\nv6",
                "prefix_delegation.max_bindings",
                "1 to",
            ),
            (
                "{}\nv6",
                "{state_file: a}\nv6",
                "prefix_delegation.state_file",
                "absolute",
            ),
            (
                "{}\nv6",
                "{state_file: /a/../b}\nv6",
                "prefix_delegation.state_file",
                "`..`",
            ),
            (
                "{}\nv6",
                "{state_file: /}\nv6",
                "prefix_delegation.state_file",
                "absolute",
            ),
            (
                "{}",
                long,
                "prefix_delegation.control_socket",
                "more than 107 bytes",
            ),
            (
                "{}",
                "{control_socket: /a, state_file: /a}",
                "prefix_delegation.control_socket",
                "same",
            ),
            (
                "{}",
                "{loop_filter_exclude: ['::/0']}",
                "prefix_delegation.loop_filter_exclude[0]",
                "not global",
            ),
            (
                "        allowed",
                "        allowed_sources: ['fd00::/8', 'fd00::1/64']\n        allowed",
                &format!("{client}.allowed_sources[1]"),
                "did you mean fd00::/64?",
            ),
            (
                "        allowed",
                "        allowed_sources: ['fe80::/64']\n        allowed",
                &format!("{client}.allowed_sources[0]"),
                "not global",
            ),
            ("prefix_delegation: {}\n", "", general, "is needed"),
            (
                "        allowed",
                "        max_bindings: 0\n        allowed",
                &format!("{client}.max_bindings"),
                "1 to 16384",
            ),
            (
                "        allowed",
                "        max_bindings_per_client: 257\n        allowed",
                &format!("{client}.max_bindings_per_client"),
                "1 to 256",
            ),
            (
                FIRST,
                "{prefix: '2001:db8:4000::1/40', min_length: 48, max_length: 64}",
                &format!("{first}.prefix"),
                "did you mean 2001:db8:4000::/40?",
            ),
            (
                FIRST,
                "{prefix: 'fe80::/64', min_length: 64, max_length: 64}",
                &format!("{first}.prefix"),
                "not global",
            ),
            (
                FIRST,
                "{prefix: '::/0', min_length: 48, max_length: 64}",
                &format!("{first}.prefix"),
                "not global",
            ),
            (
                FIRST,
                "{prefix: '2001:db8:4000::/40', min_length: 39, max_length: 64}",
                &format!("{first}.min_length"),
                "shorter",
            ),
            (
                FIRST,
                "{prefix: '2001:db8:4000::/40', min_length: 57, max_length: 56}",
                &format!("{first}.min_length"),
                "above",
            ),
            (
                FIRST,
                "{prefix: '2001:db8:4000::/40', min_length: 48, max_length: 65}",
                &format!("{first}.max_length"),
                "64 at most",
            ),
            (
                FIRST,
                "{prefix: '2001:db8::/44', min_length: 48, max_length: 64}",
                first,
                "contains the server",
            ),
            (
                FIRST,
                "{prefix: '2001:db8:1::/48', min_length: 48, max_length: 64}",
                first,
                "of \"eth1\"",
            ),
            (
                FIRST,
                "{prefix: 'fd00:8:1::/48', min_length: 48, max_length: 64}",
                &format!("{client}.allowed[1]"),
                "overlaps",
            ),
            (
                "{link_address: 'fd00:2::1'}",
                "{link_address: 'fd00:2::1', prefix_delegation: {allowed: [{prefix: 'fd00:8:1::/48', min_length: 48, max_length: 64}]}}",
                "client_interfaces[1].v6.prefix_delegation.allowed[0]",
                "overlaps fd00:8::/32",
            ),
        ] {
            let err = refused_in(PD, from, to);
            assert!(err.starts_with(&format!("{key}: ")), "{key}: {err}");
            assert!(err.contains(reason), "{reason}: {err}");
        }
        for (allowed, reason) in [
            ("", "needs 1 to 16"),
            (&[FIRST; 17].join(", "), "needs 1 to 16"),
        ] {
            let to = format!("allowed: [{allowed}]\n        ignored");
            let yaml = PD.split("        allowed").next().unwrap();
            let err = parse(&format!("{yaml}        allowed: [{allowed}]")).unwrap_err();
            assert!(err.to_string().contains(reason), "{to}: {err}");
        }
        // only for DHCPv6, and only if an interface has it
        let err = refused_v6("v6:", "prefix_delegation: {}\nv6:");
        assert!(err.contains("no client interface has"), "{err}");
        let err = refused("v4:", "prefix_delegation: {}\nv4:");
        assert!(err.contains("no client interface has"), "{err}");
    }

    const OPTION_82: &str = "
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
  upstream_address: 192.0.2.2
client_interfaces:
  - name: eth1
    v4:
      option_82: {}
      link_selection: true
  - name: eth2
    v4:
      giaddr: 203.0.113.129
      option_82:
        circuit_id: {hex: '0102'}
        remote_id: relay-7
        relay_flags: false
        max_packet_size: 576
      server_id_override: true
";

    /// Off by default (RFC 3046 §2.1). Switched on, each part has its own setting.
    #[test]
    fn option_82() {
        let upstream_address = Some(Ipv4Addr::new(192, 0, 2, 2));
        let default = Option82 {
            circuit_id: Some(b"eth1".to_vec()),
            remote_id: None,
            relay_flags: true,
            link_selection: upstream_address,
            server_id_override: false,
            max_packet_size: None,
        };
        let v4 = parse(OPTION_82).unwrap().v4.unwrap();
        assert_eq!(v4.upstream_address, upstream_address);
        assert!(v4.needs_mtu());
        assert_eq!(v4.client_interfaces[0].option_82, Some(default));
        assert_eq!(
            v4.client_interfaces[1].option_82,
            Some(Option82 {
                circuit_id: Some(vec![1, 2]),
                remote_id: Some(b"relay-7".to_vec()),
                relay_flags: false,
                link_selection: None,
                server_id_override: true,
                max_packet_size: Some(576),
            })
        );
        assert!(!parse(MINIMAL).unwrap().v4.unwrap().needs_mtu());
        for (setting, expected) in [("null", true), ("true", true), ("false", false)] {
            let to = format!("option_82: {{circuit_id: {setting}}}");
            let yaml = MINIMAL.replace("v4: {}", &format!("v4: {{{to}}}"));
            let v4 = parse(&yaml).unwrap().v4.unwrap();
            let option_82 = v4.client_interfaces[0].option_82.clone().unwrap();
            assert_eq!(option_82.circuit_id.is_some(), expected, "{setting}");
        }
    }

    #[test]
    fn option_82_refused() {
        let long = "x".repeat(128);
        let too_long = format!("circuit_id: {long}\n        remote_id: {long}");
        for (from, to, key, reason) in [
            // a part without what it needs
            (
                "option_82: {}\n      link",
                "link",
                "[0].v4.link_selection",
                "`option_82`",
            ),
            (
                "option_82:\n        circuit_id: {hex: '0102'}\n        remote_id: relay-7\n        \
                 relay_flags: false\n        max_packet_size: 576\n",
                "\n",
                "[1].v4.server_id_override",
                "`option_82`",
            ),
            (
                "  upstream_address: 192.0.2.2\n",
                "",
                "[0].v4.link_selection",
                "upstream_address",
            ),
            (
                "{}",
                "{circuit_id: false}",
                "[0].v4.link_selection",
                "`circuit_id`",
            ),
            // identifiers
            (
                "{hex: '0102'}",
                "eth1",
                "[1].v4.option_82.circuit_id",
                "same as that of",
            ),
            (
                "{}",
                "{remote_id: relay-7}",
                "[1].v4.option_82.remote_id",
                "same as that of",
            ),
            (
                "{}",
                "{circuit_id: ''}",
                "[0].v4.option_82.circuit_id",
                "1 to 128",
            ),
            (
                "{}",
                "{remote_id: {hex: 1x}}",
                "[0].v4.option_82.remote_id",
                "hexadecimal",
            ),
            (
                "circuit_id: {hex: '0102'}\n        remote_id: relay-7",
                &too_long,
                "[1].v4.option_82",
                "more than 255",
            ),
            (
                "576",
                "327",
                "[1].v4.option_82.max_packet_size",
                "328 to 65535",
            ),
        ] {
            let err = refused_in(OPTION_82, from, to);
            assert!(
                err.starts_with(&format!("client_interfaces{key}: ")),
                "{err}"
            );
            assert!(err.contains(reason), "{err}");
        }
        for (from, to, reason) in [
            // of a client link, of no interface, and what no server can answer to
            ("192.0.2.2", "198.51.100.1", "is the `giaddr` of \"eth1\""),
            ("192.0.2.2", "203.0.113.129", "is the `giaddr` of \"eth2\""),
            ("192.0.2.2", "192.0.2.3", "not an address of this host"),
            ("192.0.2.2", "127.0.0.1", "can't be used"),
            ("192.0.2.2", "169.254.7.7", "can't be used"),
            ("192.0.2.2", "192.0.2.255", "can't be used"),
            // useless
            (
                "link_selection: true",
                "link_selection: false",
                "no client interface has",
            ),
        ] {
            let err = refused_in(OPTION_82, from, to);
            assert!(err.starts_with("v4.upstream_address: "), "{err}");
            assert!(err.contains(reason), "{err}");
        }
        let nothing = "option_82: {circuit_id: false, relay_flags: false}";
        let err = refused("v4: {}", &format!("v4: {{{nothing}}}"));
        assert_eq!(err, "client_interfaces[0].v4.option_82: has nothing in it");
        // our option can't be told from that of a switch then
        let err = refused(
            "v4: {}",
            "downstream_relays: true\n    v4: {option_82: {circuit_id: false}}",
        );
        assert!(
            err.starts_with("client_interfaces[0].v4.option_82.circuit_id: "),
            "{err}"
        );
        for (from, to) in [
            ("option_82: {}", "option_82:"),
            ("{}", "null"),
            ("576", "65536"),
            ("{}", "{circuit_id: 5}"),
            ("{}", "{remote_id: false}"),
            ("{}", "{relay_flags: null}"),
            ("{}", "{subscriber_id: a}"),
            ("link_selection: true", "link_selection: null"),
            ("server_id_override: true", "server_id_override: 192.0.2.1"),
        ] {
            refused_in(OPTION_82, from, to);
        }
    }

    /// All parts together, with the head of each: at the limit, and one byte above.
    #[test]
    fn option_82_length() {
        // 2 + 128, 2 + 4 for link selection, 2 + 1 for the flags, 2 for the remote ID
        for (len, ok) in [(114, true), (115, false)] {
            let circuit_id = "x".repeat(128);
            let remote_id = "y".repeat(len);
            let to = format!("{{circuit_id: {circuit_id}, remote_id: {remote_id}}}");
            let result = parse(&OPTION_82.replace("{}", &to));
            assert_eq!(result.is_ok(), ok, "{len}: {result:?}");
        }
    }

    /// Once in all, and only if the override brings such messages to the relay agent.
    #[test]
    fn short_messages_warning() {
        let count = |accept: &str, overrides: [bool; 2]| {
            let [eth1, eth2] = overrides;
            let yaml = format!(
                "upstream_interfaces: [eth0]\nv4: {{servers: [{{address: 192.0.2.10}}]{accept}}}\n\
                 client_interfaces:\n  \
                 - {{name: eth1, v4: {{option_82: {{}}, server_id_override: {eth1}}}}}\n  \
                 - {{name: eth2, v4: {{giaddr: 203.0.113.129, option_82: {{}}, \
                 server_id_override: {eth2}}}}}\n"
            );
            let mut found = parse(&yaml).unwrap().warnings(&host());
            found.retain(|warning| warning.starts_with("v4.accept_short_messages: "));
            found.len()
        };
        for off in ["", ", accept_short_messages: false"] {
            assert_eq!(count(off, [true, true]), 1);
            assert_eq!(count(off, [false, true]), 1);
            assert_eq!(count(off, [false, false]), 0);
        }
        assert_eq!(count(", accept_short_messages: true", [true, true]), 0);
    }

    /// What needs servers that support it says so.
    #[test]
    fn option_82_warnings() {
        let warnings = |yaml: &str| parse(yaml).unwrap().warnings(&host());
        // the one about short messages has a test of its own
        let padded = OPTION_82.replace(
            "v4:\n  servers",
            "v4:\n  accept_short_messages: true\n  servers",
        );
        let found = warnings(&padded);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0].starts_with("link_selection on eth1: "),
            "{found:?}"
        );
        assert!(
            found[1].starts_with("server_id_override on eth2: "),
            "{found:?}"
        );
        let two = "192.0.2.10\n    - address: 192.0.2.11\n";
        let found = warnings(&padded.replacen("192.0.2.10\n", two, 1));
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(
            found[2].contains("2 servers have to share their leases"),
            "{found:?}"
        );
        let alone = MINIMAL.replace("v4: {}", "v4: {option_82: {remote_id: a}}");
        assert_eq!(warnings(&alone), Vec::<String>::new());
    }

    #[test]
    fn interfaces() {
        for (from, to, key, reason) in [
            ("[eth0]", "[eth9]", "upstream_interfaces[0]", "no interface"),
            ("[eth0]", "[lo]", "upstream_interfaces[0]", "loopback"),
            ("[eth0]", "[eth0, eth0]", "upstream_interfaces[1]", "twice"),
            ("[eth0]", "[eth1]", "client_interfaces[0].name", "upstream"),
            ("eth1", "eth9", "client_interfaces[0].name", "no interface"),
            ("eth1", "lo", "client_interfaces[0].name", "loopback"),
            (
                "v4: {}",
                "v4: {}\n  - name: eth1\n    v4: {}",
                "client_interfaces[1].name",
                "twice",
            ),
        ] {
            let err = refused(from, to);
            assert!(err.starts_with(&format!("{key}: ")), "{err}");
            assert!(err.contains(reason), "{err}");
        }
    }

    #[test]
    fn giaddr() {
        let key = "client_interfaces[0].v4.giaddr: ";
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.7.7",
            "224.0.0.1",
            "255.255.255.255",
            "198.51.100.255",
        ] {
            let err = refused("v4: {}", &format!("v4: {{giaddr: {addr}}}"));
            assert_eq!(err, format!("{key}{addr} can't be used as giaddr"));
        }
        // of another interface, and of none
        for addr in ["192.0.2.2", "198.51.100.2"] {
            let err = refused("v4: {}", &format!("v4: {{giaddr: {addr}}}"));
            assert_eq!(err, format!("{key}{addr} is not an address of \"eth1\""));
        }
        assert!(refused("eth1", "eth2").contains("choose one"));
        assert!(refused("eth1", "eth3").contains("no usable IPv4 address"));
        // the same address on two interfaces
        let err = refused("v4: {}", "v4: {}\n  - name: eth4\n    v4: {}");
        assert!(err.starts_with("client_interfaces[1].v4.giaddr: "), "{err}");
        assert!(err.contains("used by another interface"), "{err}");
    }

    #[test]
    fn servers() {
        for (address, reason) in [
            ("0.0.0.0", "not a unicast address"),
            ("127.0.0.1", "not a unicast address"),
            ("224.0.0.1", "not a unicast address"),
            ("255.255.255.255", "not a unicast address"),
            ("198.51.100.255", "not a unicast address"),
            ("192.0.2.2", "an address of this host"),
            ("198.51.100.1", "an address of this host"),
        ] {
            let err = refused("192.0.2.10", address);
            assert!(err.starts_with("v4.servers[0].address: "), "{err}");
            assert!(err.contains(reason), "{err}");
        }
        assert!(
            refused("192.0.2.10", "192.0.2.10\n    - address: 192.0.2.10")
                .starts_with("v4.servers[1].address: ")
        );
        assert!(refused("192.0.2.10", "2001:db8::1").contains("v4.servers[0].address"));
        assert!(refused("192.0.2.10", "dhcp.example.com").contains("v4.servers[0].address"));

        for (reply_from, reason) in [
            ("[]", "empty"),
            ("[192.0.2.0/23]", "shorter than /24"),
            ("[0.0.0.0/0]", "shorter than /24"),
            ("[192.0.2.10/24]", "host bits"),
        ] {
            let to = format!("192.0.2.10\n      reply_from: {reply_from}");
            let err = refused("192.0.2.10", &to);
            assert!(err.starts_with("v4.servers[0].reply_from: "), "{err}");
            assert!(err.contains(reason), "{err}");
        }
        let nine: String = (1..=9)
            .map(|n| format!("\n    - address: 192.0.2.10{n}"))
            .collect();
        assert!(refused("\n    - address: 192.0.2.10", &nine).contains("has 9"));
    }

    #[test]
    fn servers_on_a_client_link() {
        let warnings = |server: &str| {
            let yaml = MINIMAL.replacen("192.0.2.10", server, 1);
            parse(&yaml).unwrap().warnings(&host())
        };
        // on the upstream link, and behind a router
        for server in [
            "192.0.2.10",
            "10.0.0.1",
            "192.0.2.10\n      reply_from: [192.0.2.0/24, 10.0.0.0/24]",
            // larger than the link, so some of it can work
            "192.0.2.10\n      reply_from: [203.0.113.0/24]",
        ] {
            assert_eq!(warnings(server), Vec::<String>::new(), "{server}");
        }
        for (server, start) in [
            (
                "198.51.100.10",
                "address 198.51.100.10 is on the link of \"eth1\"",
            ),
            // not in the config at all
            (
                "203.0.113.10",
                "address 203.0.113.10 is on the link of \"eth2\"",
            ),
            (
                "192.0.2.10\n      reply_from: [192.0.2.10/32, 198.51.100.0/24]",
                "reply_from 198.51.100.0/24 is on the link of \"eth1\"",
            ),
            (
                "192.0.2.10\n      reply_from: [198.51.100.9/32]",
                "reply_from 198.51.100.9/32 is on the link of \"eth1\"",
            ),
        ] {
            let warnings = warnings(server);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(
                warnings[0].starts_with(&format!("v4.servers: {start}")),
                "{warnings:?}"
            );
        }
        // the smallest subnet decides, as in the routing table
        let mut host = host();
        host[1].v4.push("198.51.100.65/26".parse().unwrap());
        let on = |server| {
            let yaml = MINIMAL.replacen("192.0.2.10", server, 1);
            Config::new(&yaml, &host).unwrap().warnings(&host).len()
        };
        assert_eq!(on("198.51.100.100"), 0);
        assert_eq!(on("198.51.100.10"), 1);
    }

    #[test]
    fn ranges() {
        for hops in ["0", "17", "256", "-1"] {
            let err = refused("  servers:", &format!("  max_hops: {hops}\n  servers:"));
            assert!(err.contains("max_hops"), "{err}");
        }
        for rate in ["0", "100001", "-1"] {
            let err = refused(
                "    v4: {}",
                &format!("    rate_limit: {rate}\n    v4: {{}}"),
            );
            assert!(err.contains("rate_limit"), "{err}");
        }
        assert!(
            refused("  servers:", "  client_reply: maybe\n  servers:").contains("client_reply")
        );
    }

    #[test]
    fn defaults_v6() {
        let config = parse(MINIMAL_V6).unwrap();
        assert_eq!(
            config,
            Config {
                v4: None,
                v6: Some(V6 {
                    upstream_interfaces: vec!["eth0".into()],
                    servers: vec!["2001:db8:f::10".parse().unwrap()],
                    reply_from: vec!["2001:db8:f::10/128".parse().unwrap()],
                    source_address: None,
                    client_interfaces: vec![ClientV6 {
                        name: "eth1".into(),
                        downstream_relays: false,
                        rate_limit: 1000,
                        link_address: "2001:db8:1::1".parse().unwrap(),
                        interface_id: b"eth1".to_vec(),
                        remote_id: None,
                        subscriber_id: None,
                        client_link_layer_address: true,
                        prefix_delegation: None,
                    }],
                    prefix_delegation: None,
                }),
            }
        );
    }

    #[test]
    fn every_key_v6() {
        let config = parse(
            "
upstream_interfaces: [eth0]
v4: {servers: [{address: 192.0.2.10}]}
v6:
  servers:
    - address: 2001:db8:f::10
      reply_from: [2001:db8:f::10/128, 2001:db8:e::/48]
    - address: fd00:f::10
      reply_from: null
  reply_from: []
  source_address: 2001:db8::2
client_interfaces:
  - name: eth1
    downstream_relays: true
    rate_limit: 5
    v4: {}
    v6: {link_address: null, interface_id: null}
  - name: eth2
    v6: {link_address: 'fd00:2::1', interface_id: {hex: '00fF7e'}}
",
        )
        .unwrap();
        // the first interface is in both parts, the second only in one
        let v4 = config.v4.unwrap();
        assert_eq!(v4.client_interfaces.len(), 1);
        assert_eq!(v4.client_interfaces[0].rate_limit, 5);
        let v6 = config.v6.unwrap();
        assert_eq!(v6.servers.len(), 2);
        assert_eq!(v6.reply_from.len(), 3);
        assert_eq!(v6.source_address, Some("2001:db8::2".parse().unwrap()));
        let [eth1, eth2] = &v6.client_interfaces[..] else {
            panic!("{v6:?}");
        };
        assert!(eth1.downstream_relays && eth1.rate_limit == 5);
        assert!(!eth2.downstream_relays && eth2.rate_limit == 1000);
        assert_eq!(eth2.link_address, "fd00:2::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(eth2.interface_id, [0, 0xff, 0x7e]);
    }

    /// Without `servers`, messages go to the multicast address, and `reply_from` has to
    /// say who may answer.
    #[test]
    fn multicast_to_the_servers() {
        const SERVERS: &str = "servers:\n    - address: 2001:db8:f::10";
        for none in ["", "servers: null\n  "] {
            let yaml = MINIMAL_V6.replace(SERVERS, &format!("{none}reply_from: [fe80::/64]"));
            let v6 = parse(&yaml).unwrap().v6.unwrap();
            assert!(v6.servers.is_empty());
            assert_eq!(v6.reply_from, ["fe80::/64".parse().unwrap()]);
        }
        for without in ["source_address: null", "reply_from: []"] {
            let err = refused_v6(SERVERS, without);
            assert!(err.starts_with("v6.reply_from: is needed"), "{err}");
        }
        assert!(refused_v6(SERVERS, "servers: []").starts_with("v6.servers: needs 1 to 8"));
        // only one of them
        let err = refused_v6("servers:", "reply_from: [2001:db8:f::/64]\n  servers:");
        assert!(err.starts_with("v6.reply_from: is only"), "{err}");
        for (reply_from, reason) in [
            ("2001:db8::/47", "shorter than /48"),
            ("::/0", "shorter than /48"),
            ("2001:db8::1/64", "host bits"),
            ("ff05::/64", "can't be the source"),
            ("::1/128", "can't be the source"),
            ("::/128", "can't be the source"),
        ] {
            let err = refused_v6(SERVERS, &format!("reply_from: ['{reply_from}']"));
            assert!(
                err.starts_with("v6.reply_from: ") && err.contains(reason),
                "{err}"
            );
            let err = refused_v6("::10", &format!("::10\n      reply_from: ['{reply_from}']"));
            assert!(err.starts_with("v6.servers[0].reply_from: "), "{err}");
            assert!(err.contains(reason), "{err}");
        }
    }

    #[test]
    fn servers_v6() {
        for (address, reason) in [
            ("'::'", "not a global"),
            ("'::1'", "not a global"),
            // no telling on which interface
            ("fe80::10", "not a global"),
            ("ff05::1:3", "not a global"),
            ("'::ffff:192.0.2.10'", "not a global"),
            ("2001:db8::2", "an address of this host"),
            ("2001:db8:1::1", "an address of this host"),
        ] {
            let err = refused_v6("2001:db8:f::10", address);
            assert!(err.starts_with("v6.servers[0].address: "), "{err}");
            assert!(err.contains(reason), "{err}");
        }
        let err = refused_v6("::10", "::10\n    - address: 2001:db8:f::10");
        assert!(err.starts_with("v6.servers[1].address: "), "{err}");
        assert!(refused_v6("2001:db8:f::10", "192.0.2.10").contains("v6.servers[0].address"));
        let err = refused_v6("::10", "::10\n      reply_from: []");
        assert!(err.contains("is empty"), "{err}");
        for address in ["2001:db8:f::1", "fe80::2", "'::'", "ff02::1"] {
            let err = refused_v6(
                "servers:",
                &format!("source_address: {address}\n  servers:"),
            );
            assert!(err.starts_with("v6.source_address: "), "{err}");
        }
    }

    #[test]
    fn link_address() {
        let key = "client_interfaces[0].v6.link_address: ";
        for (addr, reason) in [
            ("'::'", "not a global"),
            ("fe80::1", "not a global"),
            ("ff02::1:2", "not a global"),
            ("fec0::1", "not a global"),
            // of another interface, and of none
            ("2001:db8::2", "not an address of \"eth1\""),
            ("2001:db8:1::9", "not an address of \"eth1\""),
            ("2001:db8:1::2", "temporary"),
            ("2001:db8:1::4", "another host"),
        ] {
            let err = refused_v6("v6: {}", &format!("v6: {{link_address: {addr}}}"));
            assert!(err.starts_with(key), "{err}");
            assert!(err.contains(reason), "{err}");
        }
        // a deprecated one still works, if it is wanted
        let yaml = MINIMAL_V6.replace("v6: {}", "v6: {link_address: 2001:db8:1::3}");
        assert!(parse(&yaml).is_ok());
        assert!(refused_v6("eth1", "eth2").contains("choose one"));
        assert!(refused_v6("eth1", "eth3").contains("has no usable"));
        let err = refused_v6("v6: {}", "v6: {}\n  - name: eth4\n    v6: {}");
        assert!(
            err.starts_with("client_interfaces[1].v6.link_address: "),
            "{err}"
        );
        assert!(err.contains("used by another interface"), "{err}");
    }

    #[test]
    fn interface_id() {
        let long = "x".repeat(129);
        for id in [
            "''",
            "{hex: ''}",
            "{hex: abc}",
            "{hex: '0x00'}",
            "{hex: '+1'}",
            &long,
        ] {
            let err = refused_v6("v6: {}", &format!("v6: {{interface_id: {id}}}"));
            assert!(
                err.starts_with("client_interfaces[0].v6.interface_id: "),
                "{err}"
            );
        }
        for id in ["5", "[1]", "{hex: 12}", "{hex: '12', text: a}", "{}"] {
            let err = refused_v6("v6: {}", &format!("v6: {{interface_id: {id}}}"));
            assert!(err.contains("`subscriber_id`) to be a string"), "{err}");
        }
        let id = |id: &str| {
            let yaml = MINIMAL_V6.replace("v6: {}", &format!("v6: {{interface_id: {id}}}"));
            let v6 = parse(&yaml).unwrap().v6.unwrap();
            v6.client_interfaces[0].interface_id.clone()
        };
        assert_eq!(id("Käse"), "Käse".as_bytes());
        assert_eq!(id(&long[1..]).len(), 128);
        // the default of another interface; a reply could not be assigned to one
        let err = refused_v6(
            "v6: {}",
            "v6: {}\n  - name: eth2\n    v6: {link_address: 'fd00:2::1', interface_id: eth1}",
        );
        assert!(
            err.starts_with("client_interfaces[1].v6.interface_id: "),
            "{err}"
        );
        assert!(err.contains("same as that of \"eth1\""), "{err}");
    }

    #[test]
    fn identity_options() {
        let client = |v6: &str| {
            let yaml = MINIMAL_V6.replace("v6: {}", &format!("v6: {{{v6}}}"));
            parse(&yaml)
                .unwrap()
                .v6
                .unwrap()
                .client_interfaces
                .remove(0)
        };
        let default = client("");
        assert_eq!((&default.remote_id, &default.subscriber_id), (&None, &None));
        assert!(default.client_link_layer_address);
        assert_eq!(client("remote_id: null, subscriber_id: null"), default);
        let all = client(
            "remote_id: {enterprise: 32473, id: port 7}, subscriber_id: {hex: '00'}, \
             client_link_layer_address: false",
        );
        let remote_id = [&[0, 0, 0x7e, 0xd9][..], b"port 7"].concat();
        assert_eq!(all.remote_id, Some(remote_id));
        assert_eq!(all.subscriber_id, Some(vec![0]));
        assert!(!all.client_link_layer_address);
        client("remote_id: {enterprise: 1, id: a}");
        client("remote_id: {enterprise: 4294967294, id: a}");
    }

    #[test]
    fn identity_options_refused() {
        let long = "x".repeat(129);
        let too_long = format!("remote_id: {{enterprise: 1, id: {long}}}");
        for (v6, key) in [
            ("remote_id: {enterprise: 0, id: a}", "remote_id.enterprise"),
            (
                "remote_id: {enterprise: 4294967295, id: a}",
                "remote_id.enterprise",
            ),
            ("remote_id: {enterprise: 1, id: ''}", "remote_id.id"),
            ("remote_id: {enterprise: 1, id: {hex: abc}}", "remote_id.id"),
            (&too_long, "remote_id.id"),
            ("subscriber_id: ''", "subscriber_id"),
            ("subscriber_id: {hex: ''}", "subscriber_id"),
        ] {
            let err = refused_v6("v6: {}", &format!("v6: {{{v6}}}"));
            let start = format!("client_interfaces[0].v6.{key}: ");
            assert!(err.starts_with(&start), "{err}");
        }
        for v6 in [
            "remote_id: a",
            "remote_id: {id: a}",
            "remote_id: {enterprise: 1}",
            "remote_id: {enterprise: 4294967296, id: a}",
            "remote_id: {enterprise: -1, id: a}",
            "subscriber_id: 7",
            "client_link_layer_address: null",
        ] {
            refused_v6("v6: {}", &format!("v6: {{{v6}}}"));
        }
        // Remote-IDs have to be unique. A subscriber can be on two links.
        let two = |second: &str| {
            format!(
                "v6: {{remote_id: {{enterprise: 9, id: a}}, subscriber_id: s}}\n  - name: eth2\n    \
                 v6: {{link_address: 'fd00:2::1', subscriber_id: s, remote_id: {second}}}"
            )
        };
        let err = refused_v6("v6: {}", &two("{enterprise: 9, id: {hex: '61'}}"));
        assert!(
            err.starts_with("client_interfaces[1].v6.remote_id: "),
            "{err}"
        );
        assert!(err.contains("same as that of \"eth1\""), "{err}");
        for other in ["{enterprise: 8, id: a}", "{enterprise: 9, id: b}", "null"] {
            parse(&MINIMAL_V6.replace("v6: {}", &two(other))).unwrap();
        }
    }

    /// Only Ethernet has the addresses that are sent.
    #[test]
    fn link_layer_warning() {
        let mut host = host();
        for iface in &mut host {
            iface.ethernet = iface.name != "eth1";
        }
        let found = parse(MINIMAL_V6).unwrap().warnings(&host);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("client_link_layer_address on eth1: "),
            "{found:?}"
        );
        let off = MINIMAL_V6.replace("v6: {}", "v6: {client_link_layer_address: false}");
        assert_eq!(parse(&off).unwrap().warnings(&host), Vec::<String>::new());
    }

    #[test]
    fn servers_on_a_client_link_v6() {
        let warnings = |server: &str| {
            let yaml = MINIMAL_V6.replacen("2001:db8:f::10", server, 1);
            parse(&yaml).unwrap().warnings(&host())
        };
        // behind a router, and on the upstream link
        for server in ["2001:db8:f::10", "2001:db8::10"] {
            assert_eq!(warnings(server), Vec::<String>::new());
        }
        let warnings = warnings("2001:db8:1::10");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let start = "v6.servers: address 2001:db8:1::10 is on the link of \"eth1\"";
        assert!(warnings[0].starts_with(start), "{warnings:?}");
    }

    /// At most 16 networks in the `reply_from` of each server, and in that of `v6`.
    #[test]
    fn reply_from_count_v6() {
        let host = host();
        let nets = |count: usize| {
            let list: Vec<_> = (0..count).map(|i| format!("2001:db8:{i:x}::/48")).collect();
            format!("[{}]", list.join(", "))
        };
        let of_servers = |second: usize| {
            let server = |last: &str, count| {
                format!(
                    "\n    - address: 2001:db8:f::{last}\n      reply_from: {}",
                    nets(count)
                )
            };
            let servers = format!("servers:{}{}", server("10", 16), server("11", second));
            MINIMAL_V6.replace("servers:\n    - address: 2001:db8:f::10", &servers)
        };
        let of_v6 = |count| {
            let reply_from = format!("reply_from: {}", nets(count));
            MINIMAL_V6.replace("servers:\n    - address: 2001:db8:f::10", &reply_from)
        };
        for (yaml, count) in [(of_servers(16), 32), (of_v6(16), 16)] {
            let config = Config::new(&yaml, &host).unwrap();
            assert_eq!(config.v6.unwrap().reply_from.len(), count);
        }
        for (yaml, key) in [
            (of_servers(17), "v6.servers[1].reply_from"),
            (of_v6(17), "v6.reply_from"),
        ] {
            let err = Config::new(&yaml, &host).unwrap_err().to_string();
            assert_eq!(err, format!("{key}: needs 1 to 16 entries, has 17"));
        }
    }

    #[test]
    fn multicast_without_a_global_address() {
        let mut host = host();
        let warnings = |host: &[Interface], extra: &str| {
            let yaml = MINIMAL_V6.replace(
                "servers:\n    - address: 2001:db8:f::10",
                &format!("reply_from: [2001:db8:f::/64]{extra}"),
            );
            Config::new(&yaml, host).unwrap().warnings(host)
        };
        assert_eq!(warnings(&host, ""), Vec::<String>::new());
        host[1].v6.remove(0);
        let warning = warnings(&host, "");
        assert_eq!(warning.len(), 1, "{warning:?}");
        assert!(warning[0].contains("\"eth0\" has no global"), "{warning:?}");
        // with one from elsewhere, or if the route decides, it is all right
        let source = "\n  source_address: 2001:db8:1::1";
        assert_eq!(warnings(&host, source), Vec::<String>::new());
        let config = Config::new(MINIMAL_V6, &host).unwrap();
        assert_eq!(config.warnings(&host), Vec::<String>::new());
    }
}
