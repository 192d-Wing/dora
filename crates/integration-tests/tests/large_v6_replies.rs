//! DHCPv6 replies around the MTU: to clients on the link, to relay agents there and behind
//! a router whose next link has a smaller MTU, how large the fragments are, and what is
//! logged.
//!
//! See `common/relay_v6.rs` for the links. The server is at `relaysrv`, 2001:db8::1. The
//! host with `relayup` is a neighbour of it, and the router to 2001:db8:1::/64, unless a
//! test runs `dora-relay` there. Messages are written and read here byte by byte. Each test
//! has new namespaces, so none knows the path MTU of another.
#[allow(dead_code)]
mod common;

use std::{
    sync::atomic::{AtomicU8, Ordering::Relaxed},
    time::Duration,
};

use common::{
    env::DhcpServerEnv,
    relay::{NETNS, RelayProcess, as_root, eventually},
    relay_v6::{
        CLIENTS, ENDS, LINK_1, LinksV6, PacketV6, UPSTREAM, Udp, Wire, add_link, configure, ip,
        run_in,
    },
};

/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
/// For what must not arrive. A slow machine can make such a check pass without reason,
/// but not fail.
const SHORT: Duration = Duration::from_millis(300);

const SERVER_NETNS: &str = "dora_test";
const SERVER: &str = "2001:db8::1";
/// the neighbour of the server
const NEIGHBOUR: &str = "fe80::2";
/// the relay agent behind the router
const FAR: &str = "2001:db8:1::77";

/// headers of IPv6 and UDP
const HEADERS: usize = 48;
/// the longest message in one packet at an MTU of 1500, and of 1400
const FITS_1500: usize = 1500 - HEADERS;
const FITS_1400: usize = 1400 - HEADERS;
const MIN_MTU: usize = 1280;

const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const INFORMATION_REQUEST: u8 = 11;
const RELAY_FORWARD: u8 = 12;
const RELAY_REPLY: u8 = 13;

const CLIENT_ID: u16 = 1;
const SERVER_ID: u16 = 2;
const IA_NA: u16 = 3;
const RELAY_MESSAGE: u16 = 9;
const INTERFACE_ID: u16 = 18;

/// Options of the configs. With these a reply is above an MTU of 1500.
const LARGE: &[u16] = &[65001, 65002, 65003];
/// With these it can be anything around the MTUs of 1400 and 1500 if it goes to a relay
/// agent: the server returns the Interface-Id, whose length the tests choose.
const MEDIUM: &[u16] = &[65001, 65002];
/// The same if it goes to a client: the server returns the DUID, but takes at most 130
/// bytes.
const MEDIUM_CLIENT: &[u16] = &[65001, 65002, 65004];

/// What the configs have for one of them
fn configured(code: u16) -> Vec<u8> {
    match code {
        65001 => vec![0xe1; 1000],
        65002 => vec![0xe2; 200],
        65003 => vec![0xe3; 1000],
        65004 => vec![0xe4; 100],
        _ => panic!("{code}"),
    }
}

/// An option as it is in a message
fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

/// The data of the only option with this code
fn find(mut options: &[u8], code: u16) -> Option<&[u8]> {
    let mut found = None;
    while let Some((header, rest)) = options.split_at_checked(4) {
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let (data, rest) = rest.split_at(len);
        if header[..2] == code.to_be_bytes() {
            assert_eq!(found, None, "option {code} is there twice");
            found = Some(data);
        }
        options = rest;
    }
    assert!(options.is_empty(), "the last option is cut off");
    found
}

/// A client. Each has a DUID of its own, whose length sets that of the reply, since the
/// server returns it.
struct Client {
    duid: Vec<u8>,
}

impl Client {
    fn new(duid_len: usize) -> Self {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let mut duid = vec![NEXT.fetch_add(1, Relaxed); duid_len];
        duid[..4].copy_from_slice(&[0, 3, 0, 1]);
        Self { duid }
    }

    /// A message that asks for the options `wants`.
    fn message(&self, kind: u8, wants: &[u16], more: &[u8]) -> Vec<u8> {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let xid = NEXT.fetch_add(1, Relaxed);
        let wants: Vec<u8> = wants.iter().flat_map(|code| code.to_be_bytes()).collect();
        [
            &[kind, 0, 0, xid][..],
            &option(CLIENT_ID, &self.duid),
            &option(6, &wants),
            more,
        ]
        .concat()
    }

    fn solicit(&self, wants: &[u16]) -> Vec<u8> {
        // an identifier, and no preference for the times
        let ia = option(IA_NA, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        self.message(SOLICIT, wants, &ia)
    }

    /// Check that `reply` answers `msg` and has all options that it asks for.
    fn check(&self, msg: &[u8], reply: &[u8]) {
        let kind = if msg[0] == SOLICIT { ADVERTISE } else { REPLY };
        assert_eq!(reply[0], kind);
        assert_eq!(reply[1..4], msg[1..4]);
        assert_eq!(find(&reply[4..], CLIENT_ID), Some(&self.duid[..]));
        for code in find(&msg[4..], 6).unwrap().chunks(2) {
            let code = u16::from_be_bytes([code[0], code[1]]);
            let found = find(&reply[4..], code);
            assert!(found == Some(&configured(code)[..]), "{code}: {found:?}");
        }
    }
}

/// A Relay-forward for a client on 2001:db8:1::/64.
fn relay_forward(hops: u8, id: &[u8], msg: &[u8]) -> Vec<u8> {
    [
        &[RELAY_FORWARD, hops][..],
        &ip(LINK_1).octets(),
        &ip("fe80::c1").octets(),
        &option(INTERFACE_ID, id),
        &option(RELAY_MESSAGE, msg),
    ]
    .concat()
}

/// The message in a Relay-reply, which has to match the Relay-forward.
fn unwrap<'a>(forward: &[u8], reply: &'a [u8]) -> &'a [u8] {
    assert_eq!(reply[0], RELAY_REPLY);
    assert_eq!(reply[1..34], forward[1..34]);
    let id = find(&forward[34..], INTERFACE_ID);
    assert_eq!(find(&reply[34..], INTERFACE_ID), id);
    find(&reply[34..], RELAY_MESSAGE).expect("a message")
}

/// The server and the links around it. The server ends first.
struct Setup {
    srv: DhcpServerEnv,
    _links: LinksV6,
}

impl Setup {
    fn new(config: &str, name: &str, prepare: impl FnOnce()) -> Self {
        let links = LinksV6::new();
        let srv = DhcpServerEnv::start_v6_logged(config, name, || {
            links.connect_servers();
            prepare();
        });
        Self { srv, _links: links }
    }

    fn one_link(name: &str) -> Self {
        Self::new("large_v6.yaml", name, || {})
    }

    /// With a router to 2001:db8:1::/64, a link with an MTU of 1400. No path MTU is known.
    fn router(name: &str) -> Self {
        let setup = Self::one_link(name);
        run_in(NETNS, "sysctl -qw net.ipv6.conf.all.forwarding=1");
        run_in(NETNS, "ip link set relayc1 mtu 1400");
        run_in(ENDS, "ip link set relaycli1 mtu 1400");
        for (netns, cmd) in [
            (ENDS, format!("addr add {FAR}/64 dev relaycli1 nodad")),
            (ENDS, format!("route add 2001:db8::/64 via {LINK_1}")),
            (
                SERVER_NETNS,
                format!("route add 2001:db8:1::/64 via {UPSTREAM}"),
            ),
        ] {
            run_in(netns, &format!("ip -6 {cmd}"));
        }
        assert!(!knows_path_mtu());
        setup
    }

    /// Check that there is a warning for each of these replies, given by their length, and
    /// none for others.
    fn assert_warnings(&self, expected: &[usize]) {
        let lines = || -> Vec<String> {
            let log = self.srv.log();
            // the other two would be about a reply too
            let lines = log.lines().filter(|line| {
                line.contains("was sent in fragments")
                    || line.contains("request not answered")
                    || line.contains("can't read the MTU")
            });
            lines.map(str::to_owned).collect()
        };
        eventually(|| lines().len() >= expected.len());
        let lines = lines();
        assert_eq!(lines.len(), expected.len(), "{lines:#?}");
        for (line, len) in lines.iter().zip(expected) {
            let size = format!("reply of {len} bytes is larger than the MTU");
            for text in [" WARN ", &size, "msg_id=", "src_addr="] {
                assert!(line.contains(text), "{text}: {line}");
            }
        }
    }

    fn metric(&self, name: &str) -> f64 {
        let text = self.srv.api_get("/metrics-text");
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        line.map_or(0.0, |value| value.trim().parse().unwrap())
    }
}

/// Whether the server has learned that the way to the relay agent behind the router has an
/// MTU of 1400.
fn knows_path_mtu() -> bool {
    let route = run_in(SERVER_NETNS, &format!("ip -6 route get {FAR}"));
    assert!(route.contains(UPSTREAM), "{route}");
    assert!(!route.contains("mtu") || route.contains("mtu 1400"));
    route.contains("mtu")
}

/// Something that sends messages to the server from one address, and sees the packets of
/// the replies where they leave the server's link.
struct Peer {
    udp: Udp,
    source: &'static str,
    to: &'static str,
    wire: Wire,
}

impl Peer {
    /// A client on the server's link
    fn client() -> Self {
        Self {
            udp: Udp::open(NETNS, "relayup", 546),
            source: NEIGHBOUR,
            to: CLIENTS,
            wire: Wire::open(NETNS, "relayup"),
        }
    }

    /// A relay agent on the server's link
    fn relay_agent() -> Self {
        Self {
            udp: Udp::open(NETNS, "relayup", 547),
            source: UPSTREAM,
            to: SERVER,
            wire: Wire::open(NETNS, "relayup"),
        }
    }

    /// A relay agent behind the router
    fn far_relay_agent() -> Self {
        Self {
            udp: Udp::open(ENDS, "relaycli1", 547),
            source: FAR,
            to: SERVER,
            wire: Wire::open(NETNS, "relayup"),
        }
    }

    fn send(&self, msg: &[u8]) {
        // replies to others on the same interface
        self.wire.arrived();
        self.udp.send(self.source, self.to, 547, msg);
    }

    /// Send a message and return the answer and its packets.
    fn ask(&self, msg: &[u8]) -> (Vec<u8>, Vec<PacketV6>) {
        self.send(msg);
        let reply = self.udp.receive(WAIT, |_| true).expect("a reply");
        assert_eq!(reply.source_port, 547);
        assert_eq!(reply.destination, ip(self.source));
        (reply.payload, self.wire.arrived())
    }

    /// The same for the message of a client, with the checks of the answer.
    fn ask_as(&self, client: &Client, msg: &[u8]) -> (Vec<u8>, Vec<PacketV6>) {
        let (reply, packets) = self.ask(msg);
        client.check(msg, &reply);
        (reply, packets)
    }

    /// The same for a Solicit in a Relay-forward whose Interface-Id is so long that the
    /// Relay-reply has `len` bytes.
    fn ask_relayed(&self, wants: &[u16], len: usize) -> Vec<PacketV6> {
        let (msg, forward) = self.relayed(wants, len);
        let (reply, packets) = self.ask(&forward);
        assert_eq!(reply.len(), len);
        msg.0.check(&msg.1, unwrap(&forward, &reply));
        packets
    }

    /// The message for it, and the client with its Solicit. The first reply is a small one,
    /// from which the length of the others follows.
    fn relayed(&self, wants: &[u16], len: usize) -> ((Client, Vec<u8>), Vec<u8>) {
        let client = Client::new(10);
        let (small, packets) = self.ask(&relay_forward(0, b"1", &client.solicit(&[])));
        assert_one_packet(&packets, small.len());
        let options: usize = wants.iter().map(|code| 4 + configured(*code).len()).sum();
        let id = vec![b'x'; len - options - small.len() + 1];
        let solicit = client.solicit(wants);
        let forward = relay_forward(0, &id, &solicit);
        ((client, solicit), forward)
    }
}

/// Check that a message of `len` bytes is one packet without a fragment header.
fn assert_one_packet(packets: &[PacketV6], len: usize) {
    let whole = PacketV6 {
        len: len + HEADERS,
        fragment: None,
    };
    assert_eq!(packets, [whole]);
}

/// Check that a message of `len` bytes was sent in as few fragments of at most 1280 bytes as
/// possible: that is what every link has to transport (RFC 8200 §5).
fn assert_fragments(packets: &[PacketV6], len: usize) {
    // the headers of IPv6 and of the fragment
    const BEFORE: usize = 40 + 8;
    let mut offset = 0;
    for (i, packet) in packets.iter().enumerate() {
        let last = i == packets.len() - 1;
        let fragment = packet.fragment.expect("a fragment");
        assert_eq!(fragment.id, packets[0].fragment.unwrap().id, "{packets:?}");
        assert_eq!(fragment.offset, offset, "{packets:?}");
        assert_eq!(fragment.more, !last, "{packets:?}");
        // all but the last are full
        assert!(packet.len == MIN_MTU || last, "{packets:?}");
        assert!(packet.len <= MIN_MTU, "{packets:?}");
        offset += packet.len - BEFORE;
    }
    // with the UDP header
    assert_eq!(offset, len + 8, "{packets:?}");
    assert!(packets.len() > 1);
}

/// A client on the link gets all options that it asks for, in the answer to each kind of
/// message. The replies are counted, and each leaves a warning.
#[test]
fn client_on_the_link_gets_replies_above_the_mtu() {
    if !as_root("client_on_the_link_gets_replies_above_the_mtu") {
        return;
    }
    let setup = Setup::one_link("large_v6_client");
    let peer = Peer::client();
    let client = Client::new(10);
    let mut lens = vec![];
    let mut ask = |msg: &[u8]| {
        let (reply, packets) = peer.ask_as(&client, msg);
        assert!(reply.len() > 2000, "{}", reply.len());
        assert_fragments(&packets, reply.len());
        lens.push(reply.len());
        reply
    };
    let advertise = ask(&client.solicit(LARGE));
    let [server, address] = [SERVER_ID, IA_NA].map(|code| {
        let data = find(&advertise[4..], code).expect("in an Advertise");
        option(code, data)
    });
    for (kind, more) in [
        (REQUEST, [&server[..], &address].concat()),
        (RENEW, [&server[..], &address].concat()),
        (REBIND, address.clone()),
        (INFORMATION_REQUEST, vec![]),
    ] {
        let reply = ask(&client.message(kind, LARGE, &more));
        if kind != INFORMATION_REQUEST {
            let ia = find(&reply[4..], IA_NA).expect("an IA_NA");
            // after the identifier and the times
            assert!(find(&ia[12..], 5).is_some(), "no address: {ia:?}");
        }
    }
    setup.assert_warnings(&lens);
    let sent = |kind| {
        let name = format!("v6_sent_type_counts{{v6_message_type=\"{kind}\"}}");
        setup.metric(&name)
    };
    assert!(eventually(|| sent("reply") >= 4.0));
    assert_eq!((sent("advertise"), sent("reply")), (1.0, 4.0));
    let bytes: usize = lens.iter().sum();
    assert_eq!(setup.metric("dhcpv6_bytes_sent"), bytes as f64);
}

/// To the byte: a reply that fits is one packet without a line in the log, although it is
/// larger than the fragments of others, and one byte more is sent in fragments. The
/// Relay-replies around it count.
#[test]
fn reply_that_fits_is_one_packet_and_one_byte_more_is_not() {
    if !as_root("reply_that_fits_is_one_packet_and_one_byte_more_is_not") {
        return;
    }
    let setup = Setup::one_link("large_v6_limit");
    let peer = Peer::client();
    let base = {
        let client = Client::new(10);
        peer.ask_as(&client, &client.solicit(MEDIUM_CLIENT)).0.len() - 10
    };
    let ask = |len: usize| {
        let client = Client::new(len - base);
        let (reply, packets) = peer.ask_as(&client, &client.solicit(MEDIUM_CLIENT));
        assert_eq!(reply.len(), len);
        packets
    };
    assert_one_packet(&ask(FITS_1500), FITS_1500);
    assert_fragments(&ask(FITS_1500 + 1), FITS_1500 + 1);

    let agent = Peer::relay_agent();
    assert_one_packet(&agent.ask_relayed(MEDIUM, FITS_1500), FITS_1500);
    let packets = agent.ask_relayed(MEDIUM, FITS_1500 + 1);
    assert_fragments(&packets, FITS_1500 + 1);

    // two relay agents
    let ask = |len: usize| {
        // the outer Relay-reply adds its header, and the headers and data of two options
        let ((client, solicit), inner) = agent.relayed(MEDIUM, len - 34 - 4 - 4 - 5);
        let forward = relay_forward(1, b"outer", &inner);
        let (reply, packets) = agent.ask(&forward);
        assert_eq!(reply.len(), len);
        client.check(&solicit, unwrap(&inner, unwrap(&forward, &reply)));
        packets
    };
    assert_one_packet(&ask(FITS_1500), FITS_1500);
    assert_fragments(&ask(FITS_1500 + 1), FITS_1500 + 1);
    setup.assert_warnings(&[FITS_1500 + 1; 3]);

    // a link with a larger MTU
    run_in(NETNS, "ip link set relayup mtu 9000");
    run_in(SERVER_NETNS, "ip link set relaysrv mtu 9000");
    let client = Client::new(10);
    let (reply, packets) = peer.ask_as(&client, &client.solicit(LARGE));
    assert!(reply.len() > 2000);
    assert_one_packet(&packets, reply.len());
    let packets = agent.ask_relayed(LARGE, 9000 - HEADERS + 1);
    assert_fragments(&packets, 9000 - HEADERS + 1);
    setup.assert_warnings(&[[FITS_1500 + 1; 3].as_slice(), &[9000 - HEADERS + 1]].concat());
}

/// A relay agent behind a link with a smaller MTU gets a large reply the first time, before
/// the server has learned anything about the path.
#[test]
fn first_large_reply_passes_a_smaller_link_behind_a_router() {
    if !as_root("first_large_reply_passes_a_smaller_link_behind_a_router") {
        return;
    }
    let setup = Setup::router("large_v6_far");
    let agent = Peer::far_relay_agent();
    for _ in 0..2 {
        assert_fragments(&agent.ask_relayed(LARGE, 2500), 2500);
        // no router had to complain
        assert!(!knows_path_mtu());
    }
    setup.assert_warnings(&[2500; 2]);
}

/// A reply that fits the server's link but not a later one: the first is lost, and tells the
/// server the path MTU. From then on such replies are sent in fragments, with a warning,
/// and what fits the path in one packet.
#[test]
fn medium_reply_arrives_once_the_path_mtu_is_known() {
    if !as_root("medium_reply_arrives_once_the_path_mtu_is_known") {
        return;
    }
    let setup = Setup::router("large_v6_medium");
    let agent = Peer::far_relay_agent();
    assert_one_packet(&agent.ask_relayed(MEDIUM, FITS_1400), FITS_1400);
    assert!(!knows_path_mtu());

    let ((client, solicit), forward) = agent.relayed(MEDIUM, FITS_1400 + 1);
    agent.send(&forward);
    let packet = agent.wire.next(WAIT).expect("a reply on the server's link");
    assert_one_packet(&[packet], FITS_1400 + 1);
    assert!(eventually(knows_path_mtu));
    assert_eq!(agent.udp.receive(SHORT, |_| true), None);

    // the client sends its message again
    let (reply, packets) = agent.ask(&forward);
    client.check(&solicit, unwrap(&forward, &reply));
    assert_eq!(reply.len(), FITS_1400 + 1);
    assert_fragments(&packets, FITS_1400 + 1);
    assert_fragments(&agent.ask_relayed(MEDIUM, FITS_1500), FITS_1500);
    assert_one_packet(&agent.ask_relayed(MEDIUM, FITS_1400), FITS_1400);
    // none for the one that was lost
    setup.assert_warnings(&[FITS_1400 + 1, FITS_1500]);
}

/// Large replies arrive on a path with a smaller link also if no ICMPv6 message of the
/// router gets to the server.
#[test]
fn large_reply_does_not_need_icmpv6() {
    if !as_root("large_reply_does_not_need_icmpv6") {
        return;
    }
    let setup = Setup::router("large_v6_no_icmp");
    let drop = format!("ip -6 rule add blackhole ipproto ipv6-icmp to {SERVER} prio 1");
    run_in(NETNS, &drop);
    let agent = Peer::far_relay_agent();
    assert_fragments(&agent.ask_relayed(LARGE, 2500), 2500);

    // a packet that is too large for the router, to see that the server isn't told
    let (_, forward) = agent.relayed(MEDIUM, FITS_1500);
    agent.send(&forward);
    let packet = agent.wire.next(WAIT).expect("a reply on the server's link");
    assert_one_packet(&[packet], FITS_1500);
    assert_eq!(agent.udp.receive(SHORT, |_| true), None);
    assert!(!knows_path_mtu());

    assert_fragments(&agent.ask_relayed(LARGE, 2500), 2500);
    setup.assert_warnings(&[2500; 2]);
}

/// The MTU that counts is that of the link where the reply leaves, both ways round, for a
/// client with a link-local address and for a relay agent with a global one.
#[test]
fn each_of_two_links_has_its_own_mtu() {
    if !as_root("each_of_two_links_has_its_own_mtu") {
        return;
    }
    let setup = Setup::new("large_v6_two_links.yaml", "large_v6_two_links", || {
        add_link((SERVER_NETNS, "largesrv"), (NETNS, "largecli"));
        configure(
            SERVER_NETNS,
            "largesrv",
            &["2001:db8:3::1/64", "fe80::e/64"],
        );
        configure(NETNS, "largecli", &["2001:db8:3::2/64", "fe80::3/64"]);
    });
    let second = |port, source, to| Peer {
        udp: Udp::open(NETNS, "largecli", port),
        source,
        to,
        wire: Wire::open(NETNS, "largecli"),
    };
    let links = [
        ("relaysrv", Peer::client(), Peer::relay_agent()),
        (
            "largesrv",
            second(546, "fe80::3", CLIENTS),
            second(547, "2001:db8:3::2", "2001:db8:3::1"),
        ),
    ];
    let mut expected = vec![];
    for (small, large) in [(0, 1), (1, 0)] {
        for (at, mtu) in [(small, 1400), (large, 1500)] {
            run_in(
                SERVER_NETNS,
                &format!("ip link set {} mtu {mtu}", links[at].0),
            );
        }
        for at in [small, large] {
            println!("MTU of link {small} is small, client at link {at}");
            let (_, client_peer, agent) = &links[at];
            let client = Client::new(10);
            let (reply, packets) = client_peer.ask_as(&client, &client.solicit(MEDIUM_CLIENT));
            assert!((FITS_1400 + 1..=FITS_1500).contains(&reply.len()));
            let relayed = agent.ask_relayed(MEDIUM, 1400);
            for (len, packets) in [(reply.len(), packets), (1400, relayed)] {
                if at == small {
                    assert_fragments(&packets, len);
                    expected.push(len);
                } else {
                    assert_one_packet(&packets, len);
                }
            }
        }
    }
    setup.assert_warnings(&expected);
}

/// The IPv6 MTU of the interface can be smaller than that of the device, as after a router
/// advertisement, and so can that of a route.
#[test]
fn smaller_ipv6_mtu_of_the_interface_or_route_counts() {
    if !as_root("smaller_ipv6_mtu_of_the_interface_or_route_counts") {
        return;
    }
    let setup = Setup::one_link("large_v6_ipv6_mtu");
    let agent = Peer::relay_agent();
    let ask = |len| agent.ask_relayed(MEDIUM, len);
    assert_one_packet(&ask(FITS_1500), FITS_1500);
    let route = format!("{UPSTREAM}/128 dev relaysrv mtu 1400");
    for (set, unset) in [
        (
            "sysctl -qw net.ipv6.conf.relaysrv.mtu=1400".to_owned(),
            "sysctl -qw net.ipv6.conf.relaysrv.mtu=1500".to_owned(),
        ),
        (
            format!("ip -6 route add {route}"),
            format!("ip -6 route del {route}"),
        ),
    ] {
        println!("{set}");
        run_in(SERVER_NETNS, &set);
        assert_one_packet(&ask(FITS_1400), FITS_1400);
        assert_fragments(&ask(FITS_1400 + 1), FITS_1400 + 1);
        run_in(SERVER_NETNS, &unset);
        assert_one_packet(&ask(FITS_1500), FITS_1500);
    }
    setup.assert_warnings(&[FITS_1400 + 1; 2]);
}

/// Through `dora-relay`, the client gets every option of a large Advertise and Reply.
#[test]
fn client_behind_dora_relay_gets_replies_above_the_mtu() {
    if !as_root("client_behind_dora_relay_gets_replies_above_the_mtu") {
        return;
    }
    let name = "large_v6_dora_relay";
    let setup = Setup::one_link(name);
    let relay = RelayProcess::start("relay_v6.yaml", &format!("{name}_agent"));
    let peer = Peer {
        udp: Udp::open(ENDS, "relaycli1", 546),
        source: "fe80::c1",
        to: CLIENTS,
        wire: Wire::open(NETNS, "relayup"),
    };
    let client = Client::new(10);
    // what the Relay-reply adds: its header, the headers of two options, and the name of the
    // interface
    let wrapped = |reply: &[u8]| reply.len() + 34 + 4 + 4 + "relayc1".len();
    let (advertise, packets) = peer.ask_as(&client, &client.solicit(LARGE));
    assert_fragments(&packets, wrapped(&advertise));
    let more = [SERVER_ID, IA_NA].map(|code| option(code, find(&advertise[4..], code).unwrap()));
    let request = client.message(REQUEST, LARGE, &more.concat());
    let (reply, packets) = peer.ask_as(&client, &request);
    assert_fragments(&packets, wrapped(&reply));
    setup.assert_warnings(&[wrapped(&advertise), wrapped(&reply)]);
    let log = relay.stop();
    let counters = "interface=relayc1 requests=2 replies=2 send_errors=0";
    assert!(log.contains(counters), "{log}");
}
