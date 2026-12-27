//! The config file and its validation against the interfaces of this host.
//!
//! Validation fails closed: whatever could not work as written is an error, with
//! the path of the key.

use std::{collections::HashSet, net::Ipv4Addr};

use ipnet::Ipv4Net;

use crate::iface::{HostAddresses, Interface, is_unicast};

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
    use std::net::Ipv4Addr;

    use ipnet::Ipv4Net;
    use serde::Deserialize;

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Config {
        /// Where the servers are reached. Replies are accepted here only.
        pub upstream_interfaces: Vec<String>,
        pub v4: V4,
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
        /// Relay agents are on this link, or devices that add option 82.
        #[serde(default)]
        pub downstream_relays: bool,
        /// Client messages per second. One counts once for each started 1500 bytes.
        #[serde(default = "default_rate_limit")]
        pub rate_limit: u32,
        /// Without it nothing would be relayed, so it is an error.
        pub v4: Option<ClientV4>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientV4 {
        /// Default: the interface's only IPv4 address.
        pub giaddr: Option<Ipv4Addr>,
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

/// A config that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub upstream_interfaces: Vec<String>,
    pub v4: V4,
    pub client_interfaces: Vec<ClientInterface>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V4 {
    pub servers: Vec<Ipv4Addr>,
    /// `reply_from` of all servers
    pub reply_from: Vec<Ipv4Net>,
    pub max_hops: u8,
    pub client_reply: ClientReply,
    pub accept_short_messages: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInterface {
    pub name: String,
    pub downstream_relays: bool,
    pub rate_limit: u32,
    /// Our address on this link, and on no other. It identifies the link to the
    /// server, and to us in the server's reply.
    pub giaddr: Ipv4Addr,
}

const MAX_UPSTREAM_INTERFACES: usize = 8;
const MAX_CLIENT_INTERFACES: usize = 1024;
pub const MAX_SERVERS: usize = 8;
/// "MUST silently discard BOOTREQUEST messages whose 'hops' field exceeds the
/// value 16" (RFC 1542 §4.1.1)
const MAX_HOPS: u8 = 16;
const MAX_RATE_LIMIT: u32 = 100_000;
const MIN_REPLY_FROM: u8 = 24;
/// For each server. The list is searched for every message from upstream.
const MAX_REPLY_FROM: usize = 16;

impl Config {
    /// Parse a config file and validate it against the interfaces of this host.
    pub fn new(yaml: &str, interfaces: &[Interface]) -> Result<Self, ConfigError> {
        yaml_serde::from_str::<wire::Config>(yaml)?.validate(interfaces)
    }

    /// What probably won't work, though it could: servers that are on a link where
    /// no replies are accepted. A more specific route may lead to them through an
    /// upstream interface, which the addresses of this host don't tell.
    pub fn warnings(&self, interfaces: &[Interface]) -> Vec<String> {
        // the interface that `net` is on, if that isn't an upstream one
        let elsewhere = |net: &Ipv4Net| {
            let (_, upstream, name) = interfaces
                .iter()
                .flat_map(|iface| iface.v4.iter().map(move |subnet| (iface, subnet)))
                .filter(|(_, subnet)| subnet.contains(net))
                .map(|(iface, subnet)| {
                    let upstream = self.upstream_interfaces.contains(&iface.name);
                    (subnet.prefix_len(), upstream, &iface.name)
                })
                .max()?;
            (!upstream).then_some(name)
        };
        let servers = self.v4.servers.iter().map(|&addr| {
            let net = Ipv4Net::from(addr);
            ("address", net, addr.to_string())
        });
        let reply_from = self
            .v4
            .reply_from
            .iter()
            // the default, or the same again
            .filter(|net| net.prefix_len() < 32 || !self.v4.servers.contains(&net.addr()))
            .map(|&net| ("reply_from", net, net.to_string()));
        servers
            .chain(reply_from)
            .filter_map(|(key, net, value)| {
                let name = elsewhere(&net)?;
                Some(format!(
                    "v4.servers: {key} {value} is on the link of {name:?}, which is not an upstream \
                     interface; replies from there are dropped, unless a more specific route goes \
                     through an upstream interface"
                ))
            })
            .collect()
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

        let v4 = self.v4.validate(&host)?;

        check_count(
            "client_interfaces",
            self.client_interfaces.len(),
            MAX_CLIENT_INTERFACES,
        )?;
        let mut giaddrs = HashSet::new();
        let mut client_interfaces = Vec::with_capacity(self.client_interfaces.len());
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
            let client = client.validate(&key, interfaces, &host)?;
            // a reply to it could not be assigned to one of the interfaces
            if !giaddrs.insert(client.giaddr) {
                return invalid(
                    format!("{key}.v4.giaddr"),
                    format!("{} is used by another interface", client.giaddr),
                );
            }
            client_interfaces.push(client);
        }

        Ok(Config {
            upstream_interfaces: self.upstream_interfaces,
            v4,
            client_interfaces,
        })
    }
}

impl wire::ClientInterface {
    /// What can be checked without the other interfaces of the config.
    fn validate(
        self,
        key: &str,
        interfaces: &[Interface],
        host: &HostAddresses,
    ) -> Result<ClientInterface, ConfigError> {
        let iface = find(&format!("{key}.name"), &self.name, interfaces)?;
        if !(1..=MAX_RATE_LIMIT).contains(&self.rate_limit) {
            return invalid(
                format!("{key}.rate_limit"),
                format!("must be 1 to {MAX_RATE_LIMIT}"),
            );
        }
        let Some(v4) = self.v4 else {
            return invalid(
                format!("{key}.v4"),
                "is missing, so nothing would be relayed; `v4: {}` has the defaults",
            );
        };
        Ok(ClientInterface {
            giaddr: giaddr(&format!("{key}.v4.giaddr"), v4.giaddr, iface, host)?,
            name: self.name,
            downstream_relays: self.downstream_relays,
            rate_limit: self.rate_limit,
        })
    }
}

impl wire::V4 {
    fn validate(self, host: &HostAddresses) -> Result<V4, ConfigError> {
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
            servers,
            reply_from: all_reply_from,
            max_hops: self.max_hops,
            client_reply: self.client_reply,
            accept_short_messages: self.accept_short_messages,
        })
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
        }
    }

    fn host() -> Vec<Interface> {
        vec![
            iface("lo", 1, &["127.0.0.1/8"]),
            iface("eth0", 2, &["192.0.2.2/24"]),
            iface("eth1", 3, &["198.51.100.1/24", "169.254.7.7/16"]),
            iface("eth2", 4, &["203.0.113.1/25", "203.0.113.129/25"]),
            iface("eth3", 5, &["169.254.8.8/16"]),
            iface("eth4", 6, &["198.51.100.1/32"]),
        ]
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

    fn parse(yaml: &str) -> Result<Config, ConfigError> {
        Config::new(yaml, &host())
    }

    /// The error if `from` is replaced by `to` in [`MINIMAL`].
    fn refused(from: &str, to: &str) -> String {
        assert!(MINIMAL.contains(from), "{from:?}");
        let yaml = MINIMAL.replacen(from, to, 1);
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
                upstream_interfaces: vec!["eth0".into()],
                v4: V4 {
                    servers: vec![Ipv4Addr::new(192, 0, 2, 10)],
                    reply_from: vec!["192.0.2.10/32".parse().unwrap()],
                    max_hops: 4,
                    client_reply: ClientReply::Unicast,
                    accept_short_messages: false,
                },
                client_interfaces: vec![ClientInterface {
                    name: "eth1".into(),
                    downstream_relays: false,
                    rate_limit: 1000,
                    // the link-local address is no candidate
                    giaddr: Ipv4Addr::new(198, 51, 100, 1),
                }],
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
        assert_eq!(config.v4.servers.len(), 2);
        assert_eq!(config.v4.reply_from.len(), 3);
        assert_eq!(config.v4.max_hops, 16);
        assert_eq!(config.v4.client_reply, ClientReply::Broadcast);
        assert!(config.v4.accept_short_messages);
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
        for v4 in ["", "    v4:\n", "    v4: null\n"] {
            let err = refused("    v4: {}\n", v4);
            assert!(
                err.starts_with("client_interfaces[0].v4: is missing"),
                "{err}"
            );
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
            ("v4:\n", "v6: {}\n"),
            ("v4:\n", "prefix_delegation: null\n"),
            ("  servers:", "  upstream_address: null\n"),
            ("      reply_from", "      port: 67\n"),
            ("    v4: {}", "    v6: {}\n"),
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
}
