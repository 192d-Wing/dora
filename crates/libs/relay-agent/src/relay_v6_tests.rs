use std::{
    cell::RefCell,
    io,
    net::Ipv6Addr,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant, SystemTime},
};

use super::{
    DropReason, InterfaceCounters, Key, LinkLayer, Mac, Network, Peer, RelayV6, RxMeta, TapLink, V6,
};
use crate::{
    config::{AllowedPrefix, ClientPrefixDelegation, NextHopChange, PrefixDelegation},
    iface::{AddressV6, Interface},
    pd::snoop::tests as snoop,
    v6::{
        ALL_DHCP_RELAY_AGENTS_AND_SERVERS, ALL_DHCP_SERVERS,
        tests::{
            CLIENT, LINK_1, LINK_2, config, from, interfaces, ip, relay_message, reply, solicit,
        },
    },
};

const SERVERS: [&str; 2] = ["2001:db8:f::10", "2001:db8:f::11"];

#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Server(u32, Option<Ipv6Addr>, Ipv6Addr, Vec<u8>),
    Peer(Peer, Vec<u8>),
}

#[derive(Default)]
struct FakeNetwork {
    sent: RefCell<Vec<Sent>>,
    unreachable: Vec<Ipv6Addr>,
}

impl FakeNetwork {
    fn send(&self, to: Ipv6Addr, sent: Sent) -> io::Result<()> {
        if self.unreachable.contains(&to) {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        self.sent.borrow_mut().push(sent);
        Ok(())
    }
}

impl Network for FakeNetwork {
    fn to_server(
        &self,
        ifindex: u32,
        source: Option<Ipv6Addr>,
        server: Ipv6Addr,
        message: &[u8],
    ) -> io::Result<()> {
        self.send(
            server,
            Sent::Server(ifindex, source, server, message.to_vec()),
        )
    }

    fn to_peer(&self, peer: Peer, message: &[u8]) -> io::Result<()> {
        self.send(peer.address, Sent::Peer(peer, message.to_vec()))
    }
}

/// Knows one address, and records on which links it was asked for one.
#[derive(Default)]
struct FakeLinkLayer {
    known: Option<(Key, Mac)>,
    asked: Vec<usize>,
}

impl LinkLayer for FakeLinkLayer {
    fn address(&mut self, client: usize, key: &Key, _: Instant) -> Option<Mac> {
        self.asked.push(client);
        let (known, address) = self.known?;
        (known == *key).then_some(address)
    }
}

struct Test {
    relay: RelayV6,
    network: FakeNetwork,
    link_layer: FakeLinkLayer,
    now: Instant,
}

impl Test {
    fn new(edit: impl FnOnce(&mut V6)) -> Self {
        let mut config = config();
        edit(&mut config);
        let now = Instant::now();
        Self {
            relay: RelayV6::new(config, &interfaces(), now),
            network: FakeNetwork::default(),
            link_layer: FakeLinkLayer::default(),
            now,
        }
    }

    fn handle(&mut self, msg: &[u8], meta: RxMeta) -> Vec<Sent> {
        self.relay
            .handle(msg, &meta, self.now, &self.network, &mut self.link_layer);
        self.network.sent.take()
    }

    fn counters(&self, name: &str) -> &InterfaceCounters {
        self.relay.counters().find(|c| c.name() == name).unwrap()
    }

    fn drops(&self, name: &str, reason: DropReason) -> u64 {
        self.counters(name).dropped(reason)
    }
}

fn servers(sent: &[Sent]) -> Vec<(u32, Option<Ipv6Addr>, Ipv6Addr)> {
    sent.iter()
        .map(|sent| match sent {
            Sent::Server(ifindex, source, server, _) => (*ifindex, *source, *server),
            Sent::Peer(..) => panic!("{sent:?}"),
        })
        .collect()
}

#[test]
fn each_server_gets_each_message() {
    let mut test = Test::new(|_| {});
    let sent = test.handle(&solicit(), from(3, CLIENT));
    assert_eq!(servers(&sent), SERVERS.map(|server| (0, None, ip(server))));
    assert_eq!(test.counters("eth1").requests.load(Relaxed), 1);

    test.network.unreachable = vec![ip(SERVERS[0])];
    let sent = test.handle(&solicit(), from(3, CLIENT));
    assert_eq!(servers(&sent), [(0, None, ip(SERVERS[1]))]);
    assert_eq!(test.counters("eth1").requests.load(Relaxed), 2);
    assert_eq!(test.counters("eth1").send_errors.load(Relaxed), 1);

    let source = Some(ip("2001:db8::2"));
    let mut test = Test::new(|v6| v6.source_address = source);
    let sent = test.handle(&solicit(), from(4, CLIENT));
    assert_eq!(servers(&sent)[0], (0, source, ip(SERVERS[0])));
}

/// A client that has a prefix, with everything about it switched on.
fn with_prefixes() -> Test {
    Test::new(|v6| {
        let allowed = AllowedPrefix {
            prefix: "2001:db8:4000::/36".parse().unwrap(),
            min_length: 48,
            max_length: 64,
        };
        v6.client_interfaces[0].prefix_delegation = Some(ClientPrefixDelegation {
            allowed: vec![allowed],
            max_bindings: 2,
            max_bindings_per_client: 2,
            allowed_sources: vec![],
        });
        v6.prefix_delegation = Some(PrefixDelegation {
            state_file: "/nowhere/bindings.json".into(),
            control_socket: "/nowhere/control.sock".into(),
            max_bindings: 2,
            next_hop_change: NextHopChange::Follow,
            routes: None,
            ingress_filter: false,
            loop_filter: false,
            loop_filter_exclude: vec![],
        });
    })
}

fn bindings(test: &mut Test) -> usize {
    let pd = test.relay.pd().unwrap();
    pd.snapshot(Instant::now(), SystemTime::now())
        .bindings
        .len()
}

/// Messages are the same with and without prefix delegation, and are learned from only
/// after they were sent.
#[test]
fn prefixes_are_learned_after_relaying() {
    let mut test = with_prefixes();
    let mut plain = Test::new(|_| {});
    assert!(plain.relay.pd().is_none());
    let mut both = |msg: &[u8], meta: RxMeta| {
        let sent = test.handle(msg, meta);
        assert_eq!(sent, plain.handle(msg, meta));
        (sent.len(), bindings(&mut test))
    };
    let delegation = |kind| {
        let prefix = snoop::prefix("2001:db8:4000::/56", 900);
        snoop::message(kind, snoop::DUID, &[snoop::ia(1, &[prefix])])
    };
    let server = from(2, SERVERS[0]);
    let mut broken = delegation(7);
    broken.pop();
    assert_eq!(both(&reply(&broken), server), (1, 0));
    // more than the limits allow
    let many: Vec<_> = (0..300)
        .map(|i| snoop::prefix(&format!("2001:db8:4000:{i:x}::/64"), 900))
        .collect();
    let many = snoop::message(7, &[1, 2, 3], &[snoop::ia(1, &many)]);
    assert_eq!(both(&reply(&many), server), (1, 2));
    let mut release = many;
    release[0] = 8;
    assert_eq!(both(&release, from(3, CLIENT)), (2, 0));

    assert_eq!(both(&reply(&delegation(7)), server), (1, 1));
    // of somebody else, and malformed
    assert_eq!(both(&delegation(8), from(3, "fe80::9")), (2, 1));
    assert_eq!(both(&delegation(8)[..60], from(3, CLIENT)), (2, 1));
    assert_eq!(both(&delegation(8), from(3, CLIENT)), (2, 0));

    // the client didn't get it
    test.network.unreachable = vec![ip(CLIENT)];
    assert_eq!(test.handle(&reply(&delegation(7)), server), []);
    assert_eq!(bindings(&mut test), 0);
    test.relay.log_counters();
    let refused = &test.counters("eth1").prefixes_refused;
    // the broken one, and of the others what is over the limit
    assert_eq!(refused.load(Relaxed), 1 + 256 - 2 + 1);
}

/// The link-layer address in a binding is that of the request. What a frame says that comes
/// between it and the Reply doesn't matter.
#[test]
fn a_binding_has_the_address_of_the_request() {
    let client = [2, 0, 0, 0, 0, 0xc1];
    let request = snoop::message(3, snoop::DUID, &[snoop::ia(1, &[])]);
    let prefix = snoop::prefix("2001:db8:4000::/56", 900);
    let delegation = snoop::message(7, snoop::DUID, &[snoop::ia(1, &[prefix])]);
    let key = Key::of_message(ip(CLIENT), ALL_DHCP_RELAY_AGENTS_AND_SERVERS, &request);
    for (extended, expected) in [(false, Some(client)), (true, None)] {
        let mut test = with_prefixes();
        test.relay.config.client_interfaces[0].client_link_layer_address = true;
        let mut meta = from(3, CLIENT);
        meta.extended = extended;
        test.link_layer.known = key.map(|key| (key, client));
        test.handle(&request, meta);
        test.link_layer.known = key.map(|key| (key, [2, 0, 0, 0, 0, 0xb]));
        test.handle(&reply(&delegation), from(2, SERVERS[0]));
        let pd = test.relay.pd().unwrap();
        let snapshot = pd.snapshot(Instant::now(), SystemTime::now());
        assert_eq!(snapshot.bindings.len(), 1);
        assert_eq!(snapshot.bindings[0].link_layer, expected);
    }
}

/// RFC 9915 §19: the default, on each upstream interface that is there
#[test]
fn multicast_to_the_servers() {
    let mut test = Test::new(|v6| {
        v6.servers.clear();
        v6.upstream_interfaces = vec!["eth0".into(), "eth9".into()];
    });
    let sent = test.handle(&solicit(), from(3, CLIENT));
    assert_eq!(servers(&sent), [(2, None, ALL_DHCP_SERVERS)]);

    // it comes back with another index, and so does the other one
    let mut interfaces = interfaces();
    interfaces[0].index = 12;
    interfaces.push(Interface {
        name: "eth9".into(),
        index: 9,
        ..interfaces[0].clone()
    });
    test.relay.update_interfaces(&interfaces);
    let sent = test.handle(&solicit(), from(3, CLIENT));
    let expected = [12, 9].map(|index| (index, None, ALL_DHCP_SERVERS));
    assert_eq!(servers(&sent), expected);

    test.relay.update_interfaces(&interfaces[1..3]);
    assert_eq!(test.handle(&solicit(), from(3, CLIENT)), []);
}

#[test]
fn replies_go_to_the_link_of_the_client() {
    let mut test = Test::new(|_| {});
    let sent = test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0]));
    let peer = Peer {
        client: 0,
        ifindex: 3,
        source: ip("fe80::1"),
        address: ip(CLIENT),
        port: 546,
    };
    assert_eq!(sent, [Sent::Peer(peer, vec![7, 1, 2, 3])]);
    assert_eq!(test.counters("eth1").replies.load(Relaxed), 1);

    // to a relay agent with a global address, from the one it sends to
    let nested = reply(&[7, 1, 2, 3]);
    let mut msg = reply(&nested);
    msg[18..34].copy_from_slice(&ip("2001:db8:1::77").octets());
    let sent = test.handle(&msg, from(2, SERVERS[0]));
    let peer = Peer {
        source: ip(LINK_1),
        address: ip("2001:db8:1::77"),
        port: 547,
        ..peer
    };
    assert_eq!(sent, [Sent::Peer(peer, nested)]);

    test.network.unreachable = vec![ip(CLIENT)];
    assert_eq!(test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0])), []);
    assert_eq!(test.counters("eth1").replies.load(Relaxed), 2);
    assert_eq!(test.counters("eth1").send_errors.load(Relaxed), 1);
}

/// The interface decides what a message can be: a reply never comes from a client
/// link, nor a request from an upstream one.
#[test]
fn roles() {
    let mut test = Test::new(|_| {});
    let good = reply(&[7, 1, 2, 3]);
    assert_eq!(test.handle(&good, from(3, SERVERS[0])), []);
    assert_eq!(test.drops("eth1", DropReason::ReplyFromClientLink), 1);
    assert_eq!(test.handle(&solicit(), from(2, SERVERS[0])), []);
    assert_eq!(test.drops("eth0", DropReason::BadMessageType), 1);
    for ifindex in [0, 1, 9] {
        assert_eq!(test.handle(&solicit(), from(ifindex, CLIENT)), []);
        assert_eq!(test.handle(&good, from(ifindex, SERVERS[0])), []);
    }
    assert_eq!(test.drops("(others)", DropReason::UnknownInterface), 6);
    for (ifindex, name) in [(2, "eth0"), (3, "eth1")] {
        let meta = RxMeta {
            truncated: true,
            ..from(ifindex, SERVERS[0])
        };
        assert_eq!(test.handle(&good, meta), []);
        assert_eq!(test.drops(name, DropReason::Truncated), 1);
    }
}

/// An address that is gone, or not checked yet, isn't replaced by another one.
#[test]
fn a_missing_address() {
    let mut test = Test::new(|_| {});
    let other: AddressV6 = AddressV6 {
        net: "2001:db8:1::5/64".parse().unwrap(),
        flags: 0x80,
    };
    let mut gone = interfaces();
    gone[1].v6[0] = other;
    let mut tentative = interfaces();
    tentative[1].v6[0].flags |= AddressV6::TENTATIVE;
    let mut failed = interfaces();
    failed[1].v6[0].flags |= AddressV6::DAD_FAILED;
    let mut no_interface = interfaces();
    no_interface.remove(1);
    for (interfaces, listed) in [
        (gone, true),
        (tentative, true),
        (failed, true),
        (no_interface, false),
    ] {
        test.relay.update_interfaces(&interfaces);
        assert_eq!(test.handle(&solicit(), from(3, CLIENT)), []);
        let sent = test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0]));
        assert_eq!(sent, []);
        assert_eq!(test.relay.client_indexes().contains(&3), listed);
        // the other link goes on
        assert_eq!(test.handle(&solicit(), from(4, CLIENT)).len(), 2);
    }
    assert_eq!(test.drops("eth1", DropReason::InterfaceUnavailable), 3);
    assert_eq!(test.drops("eth0", DropReason::InterfaceUnavailable), 4);

    // back with another index
    let mut back = interfaces();
    back[1].index = 33;
    test.relay.update_interfaces(&back);
    assert_eq!(test.handle(&solicit(), from(33, CLIENT)).len(), 2);
    let sent = test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0]));
    assert!(matches!(
        &sent[..],
        [Sent::Peer(Peer { ifindex: 33, .. }, _)]
    ));

    // without a link-local address the other one has to do
    back[1].v6.truncate(1);
    test.relay.update_interfaces(&back);
    let sent = test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0]));
    assert!(matches!(&sent[..], [Sent::Peer(peer, _)] if peer.source == ip(LINK_1)));
}

/// T-v6-5: each client link has a limit of its own.
#[test]
fn rate_limit() {
    let mut test = Test::new(|v6| {
        v6.client_interfaces[0].rate_limit = 2;
        v6.client_interfaces[1].rate_limit = 2;
    });
    let relayed = |test: &mut Test, ifindex| {
        (0..5)
            .filter(|_| !test.handle(&solicit(), from(ifindex, CLIENT)).is_empty())
            .count()
    };
    assert_eq!(relayed(&mut test, 3), 2);
    assert_eq!(test.drops("eth1", DropReason::RateLimited), 3);
    assert_eq!(relayed(&mut test, 4), 2);
    test.now += Duration::from_secs(1);
    assert_eq!(relayed(&mut test, 3), 2);
    // messages that are dropped count too, or they would be free
    test.now += Duration::from_secs(1);
    let bad = relay_message(12, 0, LINK_2, CLIENT, &[]);
    for _ in 0..2 {
        assert_eq!(test.handle(&bad, from(3, CLIENT)), []);
    }
    assert_eq!(relayed(&mut test, 3), 0);
}

/// Large messages cost more, for each started 1500 bytes, or they would let one client
/// link use many times the bandwidth. Replies cost nothing.
#[test]
fn rate_limit_by_size() {
    for (len, relayed) in [(1500, 6), (1501, 3), (4500, 2), (4501, 1), (60_000, 1)] {
        let mut test = Test::new(|v6| v6.client_interfaces[0].rate_limit = 6);
        let msg = vec![1; len];
        let sent = (0..10).filter(|_| !test.handle(&msg, from(3, CLIENT)).is_empty());
        assert_eq!(sent.count(), relayed, "{len}");
        for _ in 0..10 {
            let sent = test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0]));
            assert_eq!(sent.len(), 1);
        }
    }
}

/// What follows from the current addresses: the source of replies, which addresses are
/// our own, and which interfaces are client links.
#[test]
fn current_addresses() {
    let mut test = Test::new(|_| {});
    // the configured Interface-Id, not the name
    let sent = test.handle(&solicit(), from(4, CLIENT));
    assert!(
        matches!(&sent[0], Sent::Server(_, _, _, msg) if msg[34..40] == [0, 18, 0, 2, 0xff, 0])
    );
    assert_eq!(test.relay.client_indexes(), [3, 4].into());
    let links = [("eth1", Some(3)), ("eth2", Some(4))];
    assert_eq!(test.relay.client_links(), links);
    test.relay.update_interfaces(&interfaces()[..2]);
    let links = [("eth1", Some(3)), ("eth2", None)];
    assert_eq!(test.relay.client_links(), links);

    // an address that is still checked isn't a source, and the lowest one is always
    // the same, in whatever order the kernel lists them
    let address = |net: &str, flags| AddressV6 {
        net: net.parse().unwrap(),
        flags,
    };
    let mut changed = interfaces();
    changed[1].v6 = vec![
        address("2001:db8:1::1/64", 0x80),
        address("fe80::8/64", 0x80),
        address("fe80::7/64", 0x80),
        address("fe80::5/64", 0x80 | AddressV6::TENTATIVE),
    ];
    test.relay.update_interfaces(&changed);
    let sent = test.handle(&reply(&[7, 1, 2, 3]), from(2, SERVERS[0]));
    assert!(matches!(&sent[..], [Sent::Peer(peer, _)] if peer.source == ip("fe80::7")));

    // a new address is our own at once
    test.handle(&solicit(), from(3, "fe80::8"));
    assert_eq!(test.drops("eth1", DropReason::BadSource), 1);

    // a message that no server got isn't counted as relayed
    test.network.unreachable = SERVERS.map(ip).to_vec();
    assert_eq!(test.handle(&solicit(), from(3, CLIENT)), []);
    assert_eq!(test.counters("eth1").requests.load(Relaxed), 0);
    assert_eq!(test.counters("eth1").send_errors.load(Relaxed), 2);
}

/// Option 79 is there if the address is known. If not, the message goes on without it, and
/// is counted. Nobody asks for one that isn't needed.
#[test]
fn link_layer_address() {
    let mut test = Test::new(|v6| {
        v6.servers.truncate(1);
        v6.client_interfaces[1].client_link_layer_address = true;
    });
    let tap = |index, link_local| {
        let addresses = [Some(ip(LINK_2)), link_local];
        ("eth2", Some(TapLink { index, addresses }))
    };
    let own = Some(ip("fe80::1"));
    assert_eq!(test.relay.link_layer_links(), [("eth1", None), tap(4, own)]);
    let mac = [2, 0, 0, 0, 0, 0xc2];
    test.link_layer.known =
        Key::of_message(ip(CLIENT), ALL_DHCP_RELAY_AGENTS_AND_SERVERS, &solicit())
            .map(|key| (key, mac));
    let option = [&[0, 79, 0, 8, 0, 1][..], &mac].concat();
    let has_option = |sent: &[Sent]| {
        let [Sent::Server(_, _, _, msg)] = sent else {
            panic!("{sent:?}");
        };
        msg.windows(option.len()).any(|part| part == option)
    };
    assert!(has_option(&test.handle(&solicit(), from(4, CLIENT))));
    for _ in 0..2 {
        assert!(!has_option(&test.handle(&solicit(), from(4, "fe80::c3"))));
    }
    assert!(!has_option(&test.handle(&solicit(), from(3, CLIENT))));
    assert_eq!(test.link_layer.asked, [1, 1, 1]);
    let omitted = |test: &Test, name| test.counters(name).option_79_omitted.load(Relaxed);
    assert_eq!((omitted(&test, "eth1"), omitted(&test, "eth2")), (0, 2));
    // The frame of such a message isn't known, whatever another host has sent.
    let extended = RxMeta {
        extended: true,
        ..from(4, CLIENT)
    };
    assert!(!has_option(&test.handle(&solicit(), extended)));
    assert_eq!(
        (test.link_layer.asked.len(), omitted(&test, "eth2")),
        (3, 3)
    );
    // the known one was sent to the group
    let unicast = RxMeta {
        destination: ip("fe80::1"),
        ..from(4, CLIENT)
    };
    let query = [&[20], &solicit()[1..]].concat();
    test.link_layer.known =
        Key::of_message(ip(CLIENT), ALL_DHCP_RELAY_AGENTS_AND_SERVERS, &query).map(|k| (k, mac));
    assert!(!has_option(&test.handle(&query, unicast)));
    assert!(has_option(&test.handle(&query, from(4, CLIENT))));
    let asked = test.link_layer.asked.len();

    // dropped before
    let truncated = RxMeta {
        truncated: true,
        ..from(4, CLIENT)
    };
    assert_eq!(test.handle(&solicit(), truncated), []);
    assert_eq!(test.handle(&[7, 1, 2, 3], from(4, CLIENT)), []);
    assert_eq!(test.link_layer.asked.len(), asked);

    // not Ethernet now, then gone, then back
    let mut changed = interfaces();
    changed[2].ethernet = false;
    test.relay.update_interfaces(&changed);
    assert_eq!(test.relay.link_layer_links()[1], ("eth2", None));
    changed.remove(2);
    test.relay.update_interfaces(&changed);
    assert_eq!(test.relay.link_layer_links()[1], ("eth2", None));
    // also while its address isn't there yet, so that no frame is missed later
    let mut changed = interfaces();
    changed[2].index = 9;
    changed[2].v6.clear();
    test.relay.update_interfaces(&changed);
    assert_eq!(test.relay.link_layer_links()[1], tap(9, None));
}
