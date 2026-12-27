//! What the log says if messages can't be sent. In a process of its own, because
//! tests that run beside it without a subscriber can switch the log events off.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Instant,
};

use relay_agent::{
    Config, Relay, RelayV6,
    iface::{AddressV6, Interface},
    link_layer::{Key, Mac},
    relay::Network,
    relay_v6, v4, v6,
};

const SERVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)];
const CLIENT_LINKS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(198, 51, 100, 1),
    Ipv4Addr::new(203, 0, 113, 1),
];

/// Sends nothing.
struct Failing {
    servers: Vec<Ipv4Addr>,
}

impl Network for Failing {
    fn to_server(&self, _: Ipv4Addr, server: Ipv4Addr, _: &[u8]) -> io::Result<()> {
        if self.servers.contains(&server) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    fn broadcast(&self, _: u32, _: Ipv4Addr, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::NetworkDown.into())
    }

    fn frame(&self, _: u32, _: [u8; 6], _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::NetworkDown.into())
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// The lines since the last call.
    fn lines(&self) -> Vec<String> {
        let log = String::from_utf8(std::mem::take(&mut self.0.lock().unwrap())).unwrap();
        log.lines().map(str::to_owned).collect()
    }
}

fn message(op: u8, giaddr: Ipv4Addr) -> Vec<u8> {
    let mut msg = vec![0; 300];
    msg[..3].copy_from_slice(&[op, 1, 6]);
    msg[24..28].copy_from_slice(&giaddr.octets());
    msg[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    msg
}

fn relay() -> Relay {
    let interfaces: Vec<_> = [
        ("eth0", 2, "192.0.2.2/24"),
        ("eth1", 3, "198.51.100.1/24"),
        ("eth2", 4, "203.0.113.1/24"),
    ]
    .into_iter()
    .map(|(name, index, net)| Interface {
        name: name.into(),
        index,
        loopback: false,
        ethernet: true,
        point_to_point: false,
        v4: vec![net.parse().unwrap()],
        v6: vec![],
        mtu: Some(1500),
    })
    .collect();
    let yaml = "
upstream_interfaces: [eth0]
v4:
  servers: [{address: 192.0.2.10}, {address: 192.0.2.11}]
client_interfaces:
  - {name: eth1, v4: {}}
  - {name: eth2, v4: {}}
";
    let config = Config::new(yaml, &interfaces).unwrap();
    Relay::new(config.v4.unwrap(), &interfaces, Instant::now())
}

impl relay_v6::Network for Failing {
    fn to_server(&self, _: u32, _: Option<Ipv6Addr>, server: Ipv6Addr, _: &[u8]) -> io::Result<()> {
        // 2001:db8::10 is down if 192.0.2.10 is
        let down = |addr: &Ipv4Addr| {
            server
                .to_string()
                .ends_with(&format!("::{}", addr.octets()[3]))
        };
        if self.servers.iter().any(down) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    fn to_peer(&self, _: relay_v6::Peer, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::NetworkDown.into())
    }
}

struct NoAddress;

impl relay_v6::LinkLayer for NoAddress {
    fn address(&mut self, _: usize, _: &Key, _: Instant) -> Option<Mac> {
        None
    }
}

/// The first failure of each server and each client interface is logged, then no
/// other until the next interval.
#[test]
fn logged_once_per_interval() {
    let log = Log::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .init();

    let mut relay = relay();
    let request = |relay: &mut Relay, network: &Failing| {
        for ifindex in [3, 3, 4] {
            let meta = v4::RxMeta {
                ifindex,
                source: Ipv4Addr::UNSPECIFIED,
                source_port: 68,
                destination: Ipv4Addr::BROADCAST,
                truncated: false,
            };
            let mut msg = message(1, Ipv4Addr::UNSPECIFIED);
            relay.handle(&mut msg, &meta, Instant::now(), network);
        }
        log.lines()
    };
    for _interval in 0..2 {
        let mut network = Failing {
            servers: vec![SERVERS[0]],
        };
        let logged = request(&mut relay, &network);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("server=192.0.2.10"), "{logged:?}");
        assert!(logged[0].contains("err="), "{logged:?}");

        // the other server has a line of its own
        network.servers = SERVERS.to_vec();
        let logged = request(&mut relay, &network);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("server=192.0.2.11"), "{logged:?}");

        // and so has each client interface
        for (giaddr, name) in CLIENT_LINKS.into_iter().zip(["eth1", "eth2"]) {
            for _ in 0..3 {
                let meta = v4::RxMeta {
                    ifindex: 2,
                    source: SERVERS[0],
                    source_port: 67,
                    destination: giaddr,
                    truncated: false,
                };
                let mut msg = message(2, giaddr);
                relay.handle(&mut msg, &meta, Instant::now(), &network);
            }
            let logged = log.lines();
            assert_eq!(logged.len(), 1, "{logged:?}");
            assert!(
                logged[0].contains(&format!("interface={name}")),
                "{logged:?}"
            );
        }
        relay.log_counters();
        assert_eq!(log.lines(), Vec::<String>::new());
    }
    logged_once_v6(&log);
}

/// The same for DHCPv6
fn logged_once_v6(log: &Log) {
    let interfaces = [
        ("eth0", 2, "2001:db8::2/64"),
        ("eth1", 3, "2001:db8:1::1/64"),
    ];
    let interfaces = interfaces.map(|(name, index, net)| Interface {
        name: name.into(),
        index,
        loopback: false,
        ethernet: true,
        point_to_point: false,
        v4: vec![],
        v6: vec![AddressV6 {
            net: net.parse().unwrap(),
            flags: 0x80,
        }],
        mtu: Some(1500),
    });
    let yaml = "
upstream_interfaces: [eth0]
v6:
  servers: [{address: '2001:db8::10'}, {address: '2001:db8::11'}]
client_interfaces:
  - {name: eth1, v6: {}}
";
    let config = Config::new(yaml, &interfaces).unwrap();
    let mut relay = RelayV6::new(config.v6.unwrap(), &interfaces, Instant::now());
    let client: Ipv6Addr = "fe80::c1".parse().unwrap();
    let mut handle = |ifindex, source: Ipv6Addr, msg: &[u8], network: &Failing| {
        for _ in 0..3 {
            let meta = v6::RxMeta {
                ifindex,
                source,
                destination: v6::ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
                truncated: false,
                extended: false,
            };
            relay.handle(msg, &meta, Instant::now(), network, &mut NoAddress);
        }
        log.lines()
    };
    let mut network = Failing {
        servers: vec![SERVERS[0]],
    };
    for server in ["server=2001:db8::10", "server=2001:db8::11"] {
        let logged = handle(3, client, &[1, 2, 3, 4], &network);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains(server), "{logged:?}");
        network.servers = SERVERS.to_vec();
    }
    let mut reply = vec![13, 0];
    reply.extend(interfaces[1].v6[0].addr().octets());
    reply.extend(client.octets());
    reply.extend([0, 9, 0, 4, 2, 2, 3, 4]);
    let logged = handle(2, "2001:db8::10".parse().unwrap(), &reply, &network);
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(logged[0].contains("interface=eth1"), "{logged:?}");
    // neither the log of a failure nor anything else shows who the client is
    assert!(!logged[0].contains("fe80::c1"), "{logged:?}");
}
