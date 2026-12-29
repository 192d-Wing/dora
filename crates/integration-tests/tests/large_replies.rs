//! DHCPv4 replies around the MTU of the link: which one counts if the server has two
//! links, the exact limit, the kinds of replies, and what is logged.
//!
//! The test side sends and receives whole frames, so that every reply is seen as it is on
//! the link, wherever it goes to.
#[allow(dead_code)]
mod common;

use std::{net::Ipv4Addr, time::Duration};

use common::{
    env::{DhcpServerEnv, run_cmd, run_cmd_ignore_failure},
    relay::{BROADCAST_MAC, Packet, Port, as_root, eventually, mac_in},
};
use dora_core::dhcproto::{
    Decodable, Decoder, Encodable,
    v4::{
        self, DhcpOption, Message, MessageType as T, OptionCode,
        relay::{RelayAgentInformation, RelayInfo},
    },
};

const NETNS: &str = "dora_test";
const ONE: &str = "large_one_link.yaml";
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 1);
const SERVER_2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const TEST_SIDE: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 99);
/// headers of IPv4 and UDP
const HEADERS: usize = 28;
/// where the options start
const OPTIONS: usize = 240;
/// The private options of both configs. The last two have room in `file` and `sname`.
const ALL: &[u8] = &[224, 225, 226, 227, 228, 229, 230, 231];

/// The length of one of them
fn private_len(code: u8) -> usize {
    match code {
        224 => 250,
        230 => 100,
        231 => 40,
        _ => 200,
    }
}

const WARNING: &str = "was sent in fragments";

/// One of the server's links, seen from the other end.
struct Link {
    port: Port,
    /// the server's interface, its hardware address and its address
    inside: &'static str,
    mac: [u8; 6],
    server: Ipv4Addr,
}

impl Link {
    fn new(outside: &str, inside: &'static str, server: Ipv4Addr) -> Self {
        // this end only has to take what the server sends
        run_cmd(&format!("ip link set {outside} mtu 9000"));
        Self {
            port: Port::open(outside),
            inside,
            mac: mac_in(NETNS, inside),
            server,
        }
    }

    fn first() -> Self {
        Self::new("dhcpcli", "dhcpsrv", SERVER)
    }

    fn set_mtu(&self, mtu: usize) {
        in_netns(&format!("ip link set {} mtu {mtu}", self.inside));
    }

    /// Set the MTU so that a DHCP message of `limit` bytes is the largest that fits.
    fn set_limit(&self, limit: usize) {
        self.set_mtu(limit + HEADERS);
    }

    /// Broadcast a message, as a client without an address does.
    fn broadcast(&self, msg: &Message) {
        self.port.send(&Packet {
            to_mac: BROADCAST_MAC,
            ..self.packet(msg, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)
        });
    }

    /// Send a message to one of the server's addresses.
    fn unicast(&self, msg: &Message, from: Ipv4Addr, to: Ipv4Addr) {
        self.port.send(&self.packet(msg, from, to));
    }

    fn packet(&self, msg: &Message, source: Ipv4Addr, destination: Ipv4Addr) -> Packet {
        Packet {
            to_mac: self.mac,
            source,
            destination,
            source_port: 68,
            destination_port: 67,
            fragmented: false,
            checksum_valid: true,
            payload: msg.to_vec().unwrap(),
        }
    }

    /// The reply, or its first fragment.
    fn reply(&self, xid: u32) -> Option<Packet> {
        self.port.receive(Duration::from_secs(3), |packet| {
            packet.source_port == 67 && packet.payload[4..8] == xid.to_be_bytes()
        })
    }

    /// Broadcast a message and return the reply.
    fn ask(&self, msg: &Message) -> Packet {
        self.broadcast(msg);
        self.reply(msg.xid()).expect("a reply")
    }
}

fn in_netns(cmd: &str) {
    run_cmd(&format!("ip netns exec {NETNS} {cmd}"));
}

/// A message of the client with the hardware address 02:00:00:00:00:`mac` that wants the
/// options `private`, with a broadcast answer.
fn message(mac: u8, msg_type: T, private: &[u8], edit: impl FnOnce(&mut Message)) -> Message {
    let mut msg = Message::default();
    msg.set_chaddr(&[2, 0, 0, 0, 0, mac]);
    msg.set_flags(v4::Flags::default().set_broadcast());
    msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
    let codes = private.iter().map(|code| (*code).into());
    msg.opts_mut()
        .insert(DhcpOption::ParameterRequestList(codes.collect()));
    edit(&mut msg);
    msg
}

/// A client identifier with `len` bytes. It is in the reply too (RFC 6842), so it gives
/// that any length.
fn client_id(mac: u8, len: usize) -> DhcpOption {
    let mut id = vec![mac; len];
    id[0] = 0;
    DhcpOption::ClientIdentifier(id)
}

/// Option 82 with `len` bytes of data
fn relay_info(len: usize) -> DhcpOption {
    let mut info = RelayAgentInformation::default();
    info.insert(RelayInfo::AgentCircuitId(vec![0xc1; len - 2]));
    DhcpOption::RelayAgentInformation(info)
}

fn decode(packet: &Packet) -> Message {
    assert!(!packet.fragmented);
    Message::decode(&mut Decoder::new(&packet.payload)).unwrap()
}

/// Check that a reply is one packet with the options `private`, and has
/// options in `file` or `sname` or not.
fn assert_whole(packet: &Packet, private: &[u8], overloaded: bool) -> Message {
    let msg = decode(packet);
    for code in private {
        let option = v4::UnknownOption::new((*code).into(), vec![*code; private_len(*code)]);
        let found = msg.opts().get((*code).into());
        assert_eq!(found, Some(&DhcpOption::Unknown(option)), "{code}");
    }
    assert_eq!(is_overloaded(packet), overloaded);
    msg
}

/// Option 52 is the first one if it is there.
fn is_overloaded(packet: &Packet) -> bool {
    packet.payload[OPTIONS..OPTIONS + 2] == [52, 1]
}

/// Check that this is the first fragment of a reply that isn't overloaded, and as large as
/// `limit` allows.
fn assert_fragmented(packet: &Packet, limit: usize) {
    assert!(packet.fragmented);
    assert!(!is_overloaded(packet));
    // fragments are cut at 8 bytes
    let len = packet.payload.len();
    assert!(len <= limit && len + 8 > limit, "{len} {limit}");
}

fn metric(srv: &DhcpServerEnv, name: &str) -> f64 {
    let text = srv.api_get("/metrics-text");
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    line.map_or(0.0, |value| value.trim().parse().unwrap())
}

/// The lines of the warning, once there are `count` of them.
fn warnings(srv: &DhcpServerEnv, count: usize) -> Vec<String> {
    let lines = || -> Vec<String> {
        let log = srv.log();
        let lines = log.lines().filter(|line| line.contains(WARNING));
        lines.map(str::to_owned).collect()
    };
    eventually(|| lines().len() >= count);
    let lines = lines();
    assert_eq!(lines.len(), count, "{lines:?}");
    lines
}

/// The limit is that of the interface that the reply leaves by. Two real links with
/// different MTUs, both ways round, broadcast and unicast.
#[test]
fn mtu_of_the_right_link() {
    if !as_root("mtu_of_the_right_link") {
        return;
    }
    run_cmd_ignore_failure("ip link del dhcpcli2");
    let _srv = DhcpServerEnv::start_logged("large_two_links.yaml", "large_two_links", || {
        run_cmd("ip link add dhcpcli2 type veth peer name dhcpsrv2 netns dora_test");
        run_cmd("ip link set dhcpcli2 up");
        in_netns("ip addr add 198.51.100.1/24 dev dhcpsrv2");
        in_netns("ip link set dhcpsrv2 up");
    });
    let links = [Link::first(), Link::new("dhcpcli2", "dhcpsrv2", SERVER_2)];
    let discover = |mac: u8, broadcast: bool| {
        message(mac, T::Discover, ALL, |msg| {
            if !broadcast {
                msg.set_flags(v4::Flags::default());
            }
        })
    };
    for link in &links {
        link.set_mtu(9000);
    }
    let whole = links[0].ask(&discover(9, true));
    assert_whole(&whole, ALL, false);
    let whole = whole.payload.len();
    assert!(whole > 1500, "{whole}");

    for (small, large) in [(0, 1), (1, 0)] {
        links[small].set_limit(whole - 100);
        links[large].set_mtu(9000);
        for (at, broadcast) in [(small, true), (small, false), (large, true), (large, false)] {
            let what = format!("MTU of {small} is small, client at {at}, broadcast {broadcast}");
            println!("{what}");
            let link = &links[at];
            let msg = discover(10 + 2 * at as u8 + u8::from(broadcast), broadcast);
            let reply = link.ask(&msg);
            let offer = assert_whole(&reply, ALL, at == small);
            if at == large {
                assert_eq!(reply.payload.len(), whole, "{what}");
            }
            assert_eq!(reply.source, link.server, "{what}");
            assert_eq!(offer.yiaddr().octets()[..3], link.server.octets()[..3]);
            let to = if broadcast {
                (Ipv4Addr::BROADCAST, BROADCAST_MAC)
            } else {
                (offer.yiaddr(), msg.chaddr().try_into().unwrap())
            };
            assert_eq!((reply.destination, reply.to_mac), to, "{what}");
        }
        // more than overload can make up for
        links[small].set_limit(whole - 300);
        for broadcast in [true, false] {
            let reply = links[small].ask(&discover(30 + u8::from(broadcast), broadcast));
            assert_fragmented(&reply, whole - 300);
        }
        links[small].set_limit(whole - 100);

        // To the address of the other link: the answer has this source address, so the
        // broadcast leaves by the other link, and the MTU of the one where the message
        // arrived says nothing about it.
        let msg = discover(40, true);
        links[0].unicast(&msg, TEST_SIDE, SERVER_2);
        let reply = links[1]
            .reply(msg.xid())
            .expect("a reply on the other link");
        assert_eq!(reply.source, SERVER_2);
        assert_eq!(links[0].reply(msg.xid()), None);
        if small == 1 {
            assert_fragmented(&reply, whole - 100);
        } else {
            assert_whole(&reply, ALL, false);
        }
    }
}

/// To the byte: a reply that fits is as it always was, and one byte more is overloaded.
/// Ethernet, and 576, where replies start to be looked at.
#[test]
fn exactly_at_the_limit_and_one_above() {
    if !as_root("exactly_at_the_limit_and_one_above") {
        return;
    }
    let srv = DhcpServerEnv::start_logged(ONE, "large_limit", || {});
    let link = Link::first();
    let mut mac = 10;
    // a new client for each: the lease belongs to the client identifier
    let mut ask = |private: &[u8], id: usize, size: Option<u16>| {
        mac += 1;
        link.ask(&message(mac, T::Discover, private, |msg| {
            msg.opts_mut().insert(client_id(mac, id));
            if let Some(size) = size {
                msg.opts_mut().insert(DhcpOption::MaxMessageSize(size));
            }
        }))
    };
    for (limit, private) in [(1500 - HEADERS, &ALL[1..7]), (576 - HEADERS, &ALL[6..7])] {
        link.set_mtu(9000);
        let base = ask(private, 30, None).payload.len() - 30;
        link.set_limit(limit);
        for (len, overloaded) in [(limit - 1, false), (limit, false), (limit + 1, true)] {
            let reply = ask(private, len - base, None);
            assert_whole(&reply, private, overloaded);
            if overloaded {
                assert!(reply.payload.len() <= limit, "{}", reply.payload.len());
                // the limit is that of the overloaded reply too
                link.set_limit(reply.payload.len());
                let again = ask(private, len - base, None);
                assert_whole(&again, private, true);
                assert!(again.payload.len() <= reply.payload.len());
            } else {
                assert_eq!(reply.payload.len(), len);
            }
        }
    }

    // A client that sends its MTU as option 57, which doesn't count the headers: what fits
    // that but not the link, whether option 57 has already led to overload or not.
    link.set_mtu(9000);
    let codes = &ALL[1..7];
    let base = ask(codes, 30, None).payload.len() - 30;
    link.set_mtu(1500);
    for len in [1473, 1500, 1501] {
        let reply = ask(codes, len - base, Some(1500));
        assert_whole(&reply, codes, true);
        assert!(reply.payload.len() <= 1472, "{}", reply.payload.len());
    }
    // and a smaller option 57 is still what counts
    let reply = ask(codes, 40, Some(1400));
    assert_whole(&reply, codes, true);
    assert!(reply.payload.len() <= 1400, "{}", reply.payload.len());
    warnings(&srv, 0);
}

/// The size comes from the interface, not from what the kernel knows about the path: a
/// route with a small MTU is like the entry that a forged ICMP message leaves.
#[test]
fn mtu_of_the_path_is_ignored() {
    if !as_root("mtu_of_the_path_is_ignored") {
        return;
    }
    let _srv = DhcpServerEnv::start_logged(ONE, "large_path", || {
        in_netns("ip route add 192.168.2.200/32 dev dhcpsrv mtu 600");
    });
    let link = Link::first();
    let ip = Ipv4Addr::new(192, 168, 2, 200);
    run_cmd(&format!("ip addr add {ip}/24 dev dhcpcli"));
    let inform = message(11, T::Inform, &ALL[..4], |msg| {
        msg.set_ciaddr(ip);
    });
    link.unicast(&inform, ip, SERVER);
    let reply = link.reply(inform.xid()).expect("an ack");
    assert!(reply.payload.len() > 1000);
    assert_eq!(reply.destination, ip);
    assert_whole(&reply, &ALL[..4], false);
}

/// A DHCPINFORM without `ciaddr`: the answer is a broadcast, and handled like an offer.
#[test]
fn answer_to_an_inform_without_ciaddr() {
    if !as_root("answer_to_an_inform_without_ciaddr") {
        return;
    }
    let srv = DhcpServerEnv::start_logged(ONE, "large_inform", || {});
    let link = Link::first();
    let ask = || {
        let ack = link.ask(&message(12, T::Inform, ALL, |_| {}));
        assert_eq!(ack.destination, Ipv4Addr::BROADCAST);
        ack
    };
    link.set_mtu(9000);
    let ack = ask();
    let msg = assert_whole(&ack, ALL, false);
    assert!(msg.opts().has_msg_type(T::Ack) && msg.yiaddr().is_unspecified());
    let whole = ack.payload.len();
    link.set_limit(whole - 1);
    assert_whole(&ask(), ALL, true);
    warnings(&srv, 0);
    link.set_limit(whole - 300);
    assert_fragmented(&ask(), whole - 300);
    warnings(&srv, 1);
}

/// `ciaddr` makes no difference: the reply to a client that gives its address is
/// overloaded too if that makes it fit the link, and otherwise sent in fragments with the
/// warning. A renewal, a DHCPINFORM, and a NAK, which is broadcast.
#[test]
fn replies_to_clients_with_an_address() {
    if !as_root("replies_to_clients_with_an_address") {
        return;
    }
    let srv = DhcpServerEnv::start_logged(ONE, "large_ciaddr", || {});
    let link = Link::first();
    link.set_mtu(9000);
    let ip = Message::decode(&mut Decoder::new(
        &link.ask(&message(11, T::Discover, &[], |_| {})).payload,
    ))
    .unwrap()
    .yiaddr();
    run_cmd(&format!("ip addr add {ip}/24 dev dhcpcli"));
    let ask = |msg_type| {
        let msg = message(11, msg_type, ALL, |msg| {
            msg.set_ciaddr(ip);
        });
        link.unicast(&msg, ip, SERVER);
        let ack = link.reply(msg.xid()).expect("an ack");
        assert_eq!(ack.destination, ip);
        ack
    };
    let mut expected = 0;
    for msg_type in [T::Request, T::Inform] {
        link.set_mtu(9000);
        let ack = ask(msg_type);
        let msg = assert_whole(&ack, ALL, false);
        assert!(msg.opts().has_msg_type(T::Ack), "{msg}");
        let whole = ack.payload.len();
        link.set_limit(whole - 100);
        assert_whole(&ask(msg_type), ALL, true);
        warnings(&srv, expected);
        link.set_limit(whole - 300);
        assert_fragmented(&ask(msg_type), whole - 300);
        expected += 1;
        let text = format!("reply of {whole} bytes");
        assert!(warnings(&srv, expected)[expected - 1].contains(&text));
    }

    // a client with a reservation that claims another address
    let nak = |info: usize| {
        let msg = message(1, T::Request, &[], |msg| {
            msg.set_ciaddr([192, 168, 2, 130]);
            msg.opts_mut().insert(client_id(1, 200));
            msg.opts_mut().insert(relay_info(info));
        });
        link.ask(&msg)
    };
    link.set_mtu(576);
    let base = nak(20).payload.len() - 20;
    let above = nak(549 - base);
    // without option 82, since the client identifier has no room in `file`
    let msg = decode(&above);
    assert!(above.payload.len() <= 548);
    assert!(msg.opts().has_msg_type(T::Nak), "{msg}");
}

/// A NAK has few options, but it returns the client identifier and option 82. It is
/// broadcast, and handled like an offer.
#[test]
fn large_nak() {
    if !as_root("large_nak") {
        return;
    }
    let srv = DhcpServerEnv::start_logged(ONE, "large_nak", || {});
    let link = Link::first();
    link.set_mtu(576);
    let elsewhere = Ipv4Addr::new(203, 0, 113, 9);
    let ask = |mac: u8, info: usize| {
        let request = message(mac, T::Request, &[], |msg| {
            msg.opts_mut().insert(client_id(mac, 200));
            msg.opts_mut().insert(relay_info(info));
            msg.opts_mut()
                .insert(DhcpOption::RequestedIpAddress(elsewhere));
        });
        let reply = link.ask(&request);
        assert_eq!(reply.destination, Ipv4Addr::BROADCAST);
        assert_eq!(reply.to_mac, BROADCAST_MAC);
        reply
    };
    let base = ask(20, 50).payload.len() - 50;
    let at_limit = ask(21, 548 - base);
    assert_eq!(at_limit.payload.len(), 548);
    assert!(!at_limit.fragmented && !is_overloaded(&at_limit));
    let above = ask(22, 549 - base);
    let nak = decode(&above);
    assert!(nak.opts().has_msg_type(T::Nak), "{nak}");
    assert!(above.payload.len() <= 548);
    for (option, expected) in [
        (OptionCode::ClientIdentifier, client_id(22, 200)),
        (
            OptionCode::ServerIdentifier,
            DhcpOption::ServerIdentifier(SERVER),
        ),
    ] {
        assert_eq!(nak.opts().get(option), Some(&expected));
    }
    warnings(&srv, 0);
}

/// Without `interfaces` in the configuration `lo` is served too, and still the limit is that
/// of the only link when the reply goes to a router: a renewal is overloaded, and the reply
/// to a relay agent leaves the warning.
#[test]
fn behind_a_router() {
    if !as_root("behind_a_router") {
        return;
    }
    let srv = DhcpServerEnv::start_logged("large_routed.yaml", "large_routed", || {
        in_netns(&format!("ip route add 198.51.100.0/24 via {TEST_SIDE}"));
    });
    let link = Link::first();
    link.set_mtu(9000);
    let giaddr = Ipv4Addr::new(198, 51, 100, 2);
    let relayed = |msg_type, ip: Option<Ipv4Addr>| {
        let msg = message(11, msg_type, ALL, |msg| {
            msg.set_giaddr(giaddr);
            if let Some(ip) = ip {
                msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
            }
        });
        link.unicast(&msg, giaddr, SERVER);
        let reply = link.reply(msg.xid()).expect("a reply");
        assert_eq!((reply.destination, reply.destination_port), (giaddr, 67));
        reply
    };
    let offer = relayed(T::Discover, None);
    let whole = offer.payload.len();
    let ip = assert_whole(&offer, ALL, false).yiaddr();
    let ack = assert_whole(&relayed(T::Request, Some(ip)), ALL, false);
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");

    let renew = || {
        let msg = message(11, T::Request, ALL, |msg| {
            msg.set_ciaddr(ip);
        });
        link.unicast(&msg, ip, SERVER);
        let ack = link.reply(msg.xid()).expect("an ack");
        assert_eq!((ack.destination, ack.destination_port), (ip, 68));
        ack
    };
    let ack = renew();
    let msg = assert_whole(&ack, ALL, false);
    assert!(msg.opts().has_msg_type(T::Ack), "{msg}");
    link.set_limit(ack.payload.len() - 100);
    assert_whole(&renew(), ALL, true);
    warnings(&srv, 0);

    link.set_limit(whole - 100);
    assert_fragmented(&relayed(T::Discover, None), whole - 100);
    let text = format!("reply of {whole} bytes is larger than the MTU");
    let lines = warnings(&srv, 1);
    assert!(lines[0].contains(&text), "{lines:?}");
}

/// Option 82 from something on the client's link that puts it in but isn't in `giaddr`.
/// It stays the last one in the main field if options in `file` and `sname` make enough
/// room. If they make enough only without it, the reply goes without it and is counted
/// (RFC 3046 §2.2). If nothing helps, it is there in the fragments.
#[test]
fn option_82_without_giaddr() {
    if !as_root("option_82_without_giaddr") {
        return;
    }
    let srv = DhcpServerEnv::start_logged(ONE, "large_option_82", || {});
    let link = Link::first();
    let omitted = || metric(&srv, "dhcpv4_relay_info_omitted_count");
    let ask = || {
        link.ask(&message(11, T::Discover, ALL, |msg| {
            msg.opts_mut().insert(relay_info(60));
        }))
    };
    link.set_mtu(9000);
    let reply = ask();
    let offer = assert_whole(&reply, ALL, false);
    let info = relay_info(60);
    let code = OptionCode::RelayAgentInformation;
    assert_eq!(offer.opts().get(code), Some(&info));
    let whole = reply.payload.len();

    link.set_limit(whole - 100);
    let reply = ask();
    let offer = assert_whole(&reply, ALL, true);
    assert_eq!(offer.opts().get(code), Some(&info));
    let main = v4::DhcpOptions::decode(&mut Decoder::new(&reply.payload[OPTIONS..])).unwrap();
    assert_eq!(main.get(code), Some(&info));
    assert_eq!(omitted(), 0.0);

    link.set_limit(whole - 180);
    let offer = assert_whole(&ask(), ALL, true);
    assert_eq!(offer.opts().get(code), None);
    assert_eq!(omitted(), 1.0);
    warnings(&srv, 0);

    link.set_limit(whole - 300);
    assert_fragmented(&ask(), whole - 300);
    assert_eq!(omitted(), 1.0);
    warnings(&srv, 1);

    // The reply has no room for option 82 within option 57, and is still larger than the
    // link's limit, for which it is encoded again: it counts once.
    link.set_mtu(9000);
    let without = link.ask(&message(12, T::Discover, ALL, |_| {}));
    let without = without.payload.len();
    link.set_limit(without - 100);
    let reply = link.ask(&message(12, T::Discover, ALL, |msg| {
        msg.opts_mut().insert(relay_info(120));
        let size = u16::try_from(without - 35).unwrap();
        msg.opts_mut().insert(DhcpOption::MaxMessageSize(size));
    }));
    let offer = assert_whole(&reply, ALL, true);
    assert_eq!(offer.opts().get(code), None);
    assert_eq!(omitted(), 2.0);
    let line = "relay agent information does not fit";
    assert!(eventually(|| srv.log().matches(line).count() >= 2));
    assert_eq!(srv.log().matches(line).count(), 2);
}

/// The warning about fragments: with the length and the ID of the message, also for the
/// reply to a relay agent, which is never overloaded. Fragments are counted as sent.
#[test]
fn fragments_are_logged() {
    if !as_root("fragments_are_logged") {
        return;
    }
    let srv = DhcpServerEnv::start_logged(ONE, "large_warning", || {});
    let link = Link::first();
    let discover = |mac| message(mac, T::Discover, ALL, |_| {});
    link.set_mtu(9000);
    let whole = link.ask(&discover(11)).payload.len();

    // one packet, with overload and without
    link.set_limit(whole - 100);
    assert_whole(&link.ask(&discover(11)), ALL, true);
    assert!(
        !link
            .ask(&message(12, T::Discover, &[224], |_| {}))
            .fragmented
    );
    warnings(&srv, 0);
    // overload would help, but it is for the client only
    let relayed = message(13, T::Discover, ALL, |msg| {
        msg.set_giaddr(TEST_SIDE);
    });
    link.unicast(&relayed, TEST_SIDE, SERVER);
    let reply = link.reply(relayed.xid()).expect("an offer");
    assert_eq!((reply.destination, reply.destination_port), (TEST_SIDE, 67));
    assert_fragmented(&reply, whole - 100);
    let lines = warnings(&srv, 1);
    let text = format!("reply of {whole} bytes is larger than the MTU");
    assert!(lines[0].contains(&text), "{lines:?}");

    let limit = whole - 300;
    link.set_limit(limit);
    let offers = "sent_type_counts{message_type=\"offer\"}";
    let before = (metric(&srv, offers), metric(&srv, "dhcpv4_bytes_sent"));
    assert_fragmented(&link.ask(&discover(11)), limit);
    let lines = warnings(&srv, 2);
    for text in [
        " WARN ",
        &format!("reply of {whole} bytes is larger than the MTU"),
        "msg_id=",
        "left_out=0",
    ] {
        assert!(lines[1].contains(text), "{text}: {lines:?}");
    }
    let after = (metric(&srv, offers), metric(&srv, "dhcpv4_bytes_sent"));
    assert_eq!(after, (before.0 + 1.0, before.1 + whole as f64));

    // a BOOTP client doesn't know option 52, so it gets no overload even if that helps
    let bootp = || {
        let mut msg = message(1, T::Discover, ALL, |_| {});
        msg.opts_mut().remove(OptionCode::MessageType);
        link.ask(&msg)
    };
    link.set_mtu(9000);
    let reply = bootp();
    let bootp_whole = reply.payload.len();
    assert_eq!(decode(&reply).opts().msg_type(), None);
    assert!(bootp_whole > 1500, "{bootp_whole}");
    link.set_limit(bootp_whole - 1);
    assert_fragmented(&bootp(), bootp_whole - 1);
    let lines = warnings(&srv, 3);
    assert!(lines[2].contains(&format!("reply of {bootp_whole} bytes")));
}
