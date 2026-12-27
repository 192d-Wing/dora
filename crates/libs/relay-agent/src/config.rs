//! The config file and its validation against the interfaces of this host.
//!
//! Validation fails closed: whatever could not work as written is an error, with
//! the path of the key.

use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::iface::{
    AddressV6, HostAddresses, Interface, addresses_v6, is_global_v6, is_unicast, is_unicast_v6,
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
    use std::net::{Ipv4Addr, Ipv6Addr};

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
                "`v4` or `v6` is empty; leave it out, or write `{}` for the defaults",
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
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct V4 {
        /// Every request goes to each of them.
        pub servers: Vec<Server>,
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
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientV6 {
        /// Default: the interface's only GUA or ULA.
        pub link_address: Option<Ipv6Addr>,
        /// Default: the name of the interface.
        pub interface_id: Option<Identifier>,
    }

    /// An identifier that is sent to the servers.
    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(
        untagged,
        expecting = "expected `interface_id` to be a string, or {hex: \"0102\"}"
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
}

pub use wire::ClientReply;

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

impl Config {
    /// Parse a config file and validate it against the interfaces of this host.
    pub fn new(yaml: &str, interfaces: &[Interface]) -> Result<Self, ConfigError> {
        wire::Config::parse(yaml)?.validate(interfaces)
    }

    /// What probably won't work, though it could: servers that are on a link where
    /// no replies are accepted. A more specific route may lead to them through an
    /// upstream interface, which the addresses of this host don't tell. And DHCPv6
    /// servers that are told a source address they can't reach.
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
        if v6
            .as_ref()
            .is_some_and(|v6| v6.client_interfaces.is_empty())
        {
            return invalid("v6", "no client interface has `v6`");
        }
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
            v4.client_interfaces.push(ClientV4 {
                giaddr: v4.giaddr(&format!("{key}.v4.giaddr"), wire.giaddr, iface, host)?,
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
            v6.client_interfaces.push(ClientV6 {
                link_address: v6.link_address(&key, wire.link_address, iface)?,
                interface_id: v6.interface_id(&key, wire.interface_id, &self.name)?,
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
            client_interfaces: Vec::new(),
            servers,
            reply_from: all_reply_from,
            max_hops: self.max_hops,
            client_reply: self.client_reply,
            accept_short_messages: self.accept_short_messages,
        })
    }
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
            let key = "v6.source_address";
            if !is_global_v6(address) {
                return invalid(key, format!("{address} can't be used as source address"));
            }
            if !host.contains(&address) {
                return invalid(key, format!("{address} is not an address of this host"));
            }
        }
        Ok(V6 {
            upstream_interfaces: upstream.to_vec(),
            servers,
            reply_from,
            source_address: self.source_address,
            client_interfaces: Vec::new(),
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

/// The address of `iface` to relay with: the configured one, or the only one.
fn giaddr(
    key: &str,
    configured: Option<Ipv4Addr>,
    iface: &Interface,
    host: &HostAddresses,
) -> Result<Ipv4Addr, ConfigError> {
    // servers can't answer to a link-local address, and RFC 1542 §4.1.1 forbids
    // a broadcast address
    let usable =
        |addr: Ipv4Addr| is_unicast(addr) && !addr.is_link_local() && !host.is_broadcast(addr);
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
            v4: v4.iter().map(|net| net.parse().unwrap()).collect(),
            v6: vec![],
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
                    max_hops: 4,
                    client_reply: ClientReply::Unicast,
                    accept_short_messages: false,
                    client_interfaces: vec![ClientV4 {
                        name: "eth1".into(),
                        downstream_relays: false,
                        rate_limit: 1000,
                        // the link-local address is no candidate
                        giaddr: Ipv4Addr::new(198, 51, 100, 1),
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
                err.contains("client_interfaces[0]: `v4` or `v6` is empty"),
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
            ("v4:\n", "prefix_delegation: null\n"),
            ("  servers:", "  upstream_address: null\n"),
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
        for key in ["option_82", "link_selection", "server_id_override"] {
            let err = refused("v4: {}", &format!("v4: {{{key}: null}}"));
            assert!(err.contains("unknown field"), "{key}: {err}");
        }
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
                    }],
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
            assert!(
                err.contains("expected `interface_id` to be a string"),
                "{err}"
            );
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
