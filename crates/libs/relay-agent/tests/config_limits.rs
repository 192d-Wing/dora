//! T-cfg: the borders of what the config accepts, through the public API.

use std::fmt::Write;

use relay_agent::{Config, config::wire, iface::Interface};

/// `eth0` upstream, then client interfaces `c0`, `c1`, … with a /24 each from
/// 10.0.0.0/8, so that there are enough of them.
fn interfaces(clients: usize) -> Vec<Interface> {
    let interface = |name: String, index: usize, net: String| Interface {
        name,
        index: index as u32,
        loopback: false,
        ethernet: true,
        point_to_point: false,
        v4: vec![net.parse().unwrap()],
        v6: vec![],
        mtu: Some(1500),
    };
    let mut all = vec![interface("eth0".into(), 2, "192.0.2.2/24".into())];
    all.extend((0..clients).map(|i| {
        interface(
            format!("c{i}"),
            i + 3,
            format!("10.{}.{}.1/24", i / 256, i % 256),
        )
    }));
    all
}

fn yaml(upstream: &str, v4: &str, clients: usize) -> String {
    let mut yaml = format!("upstream_interfaces: {upstream}\nv4:\n{v4}client_interfaces:\n");
    for i in 0..clients {
        writeln!(yaml, "  - name: c{i}\n    v4: {{}}").unwrap();
    }
    yaml
}

const ONE_SERVER: &str = "  servers: [{address: 192.0.2.10}]\n";

fn servers(count: usize) -> String {
    let list: Vec<_> = (0..count)
        .map(|i| format!("{{address: 192.0.2.{}}}", 10 + i))
        .collect();
    format!("  servers: [{}]\n", list.join(", "))
}

/// At most 8 copies of a message, 8 upstream and 1024 client interfaces.
#[test]
fn counts() {
    let host = interfaces(1025);
    let config = Config::new(&yaml("[eth0]", &servers(8), 1024), &host).unwrap();
    let v4 = config.v4.unwrap();
    assert_eq!(v4.servers.len(), 8);
    assert_eq!(v4.client_interfaces.len(), 1024);
    for (yaml, key) in [
        (yaml("[eth0]", &servers(9), 1), "v4.servers: "),
        (yaml("[eth0]", ONE_SERVER, 1025), "client_interfaces: "),
        (
            yaml("[eth0, c1, c2, c3, c4, c5, c6, c7, c8]", ONE_SERVER, 1),
            "upstream_interfaces: ",
        ),
    ] {
        let err = Config::new(&yaml, &host).unwrap_err().to_string();
        assert!(err.starts_with(key), "{err}");
    }
    let eight = yaml("[eth0, c1, c2, c3, c4, c5, c6, c7]", ONE_SERVER, 1);
    assert!(Config::new(&eight, &host).is_ok());
}

/// At most 16 networks in the `reply_from` of each server.
#[test]
fn reply_from_count() {
    let host = interfaces(1);
    let server = |last: u8, count: usize| {
        let list: Vec<_> = (0..count).map(|i| format!("10.1.{i}.0/24")).collect();
        format!(
            "{{address: 192.0.2.{last}, reply_from: [{}]}}",
            list.join(", ")
        )
    };
    let new = |a: String, b: String| {
        let servers = format!("  servers: [{a}, {b}]\n");
        Config::new(&yaml("[eth0]", &servers, 1), &host)
    };
    let config = new(server(10, 16), server(11, 16)).unwrap();
    assert_eq!(config.v4.unwrap().reply_from.len(), 32);
    let err = new(server(10, 16), server(11, 17)).unwrap_err().to_string();
    assert_eq!(
        err,
        "v4.servers[1].reply_from: needs 1 to 16 entries, has 17"
    );
}

/// The smallest and largest values that are allowed; those one beyond are in the
/// tests of the module.
#[test]
fn border_values() {
    let host = interfaces(1);
    let accepts = |v4: &str| Config::new(&yaml("[eth0]", v4, 1), &host).unwrap();
    for hops in [1, 16] {
        let config = accepts(&format!("{ONE_SERVER}  max_hops: {hops}\n"));
        assert_eq!(config.v4.unwrap().max_hops, hops);
    }
    for reply_from in ["192.0.2.0/24", "192.0.2.10/31", "192.0.2.10/32"] {
        let config = accepts(&format!(
            "  servers: [{{address: 192.0.2.10, reply_from: [{reply_from}]}}]\n"
        ));
        assert_eq!(config.v4.unwrap().reply_from, [reply_from.parse().unwrap()]);
    }
}

/// A value of the wrong type, or a key given twice, is never guessed at.
#[test]
fn no_guessing() {
    let good = yaml("[eth0]", ONE_SERVER, 1);
    assert!(yaml_serde::from_str::<wire::Config>(&good).is_ok());
    for (from, to) in [
        // twice: which one is meant?
        (
            "v4:\n  servers",
            "v4:\n  servers: [{address: 192.0.2.99}]\n  servers",
        ),
        (
            "client_interfaces:",
            "upstream_interfaces: [c0]\nclient_interfaces:",
        ),
        // a string isn't a list
        ("[eth0]", "eth0"),
        ("  servers", "  accept_short_messages: \"true\"\n  servers"),
        ("  servers", "  accept_short_messages: 1\n  servers"),
        ("  servers", "  accept_short_messages: null\n  servers"),
        ("  servers", "  max_hops: null\n  servers"),
        ("  servers", "  max_hops: 4.0\n  servers"),
        ("  servers", "  client_reply: Unicast\n  servers"),
        ("  servers", "  client_reply: null\n  servers"),
        ("    v4: {}", "    downstream_relays: \"false\"\n    v4: {}"),
        ("    v4: {}", "    downstream_relays: null\n    v4: {}"),
        ("    v4: {}", "    v4: true"),
        // addresses that some parsers read as another one
        ("192.0.2.10", "192.0.2"),
        ("192.0.2.10", "192.0.2.010"),
        ("192.0.2.10", "3221225994"),
        ("192.0.2.10", "\"::ffff:192.0.2.10\""),
    ] {
        assert!(good.contains(from), "{from:?}");
        let bad = good.replacen(from, to, 1);
        assert!(Config::new(&bad, &interfaces(1)).is_err(), "{bad}");
    }
}

/// Subnets of one or two addresses, as on unnumbered and point-to-point links
#[test]
fn small_subnets() {
    for net in ["198.51.100.1/32", "198.51.100.0/31", "198.51.100.1/31"] {
        let mut host = interfaces(1);
        host[1].v4 = vec![net.parse().unwrap()];
        let config = Config::new(&yaml("[eth0]", ONE_SERVER, 1), &host).unwrap();
        assert_eq!(
            config.v4.unwrap().client_interfaces[0].giaddr,
            host[1].v4[0].addr()
        );
    }
    // an interface without an address of its own has nothing to relay with
    let mut host = interfaces(1);
    host[1].v4.clear();
    let err = Config::new(&yaml("[eth0]", ONE_SERVER, 1), &host).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("client_interfaces[0].v4.giaddr: "),
        "{err}"
    );
    // nor may it use that of another interface
    let yaml = yaml("[eth0]", ONE_SERVER, 1).replace("v4: {}", "v4: {giaddr: 192.0.2.2}");
    assert!(Config::new(&yaml, &host).is_err());
}
