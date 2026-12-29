//! Option 82 of `dora-relay` (RFC 3046) with link selection (RFC 3527) and server
//! identifier override (RFC 5107): with dora's own servers, and byte for byte.
//!
//! See `common/relay.rs` for the links. The tests need root and run themselves again with
//! sudo.
#[allow(dead_code)]
mod common;

use std::{net::Ipv4Addr, time::Duration};

use common::{
    env::{DhcpServerEnv, run_cmd},
    relay::{
        BROADCAST_MAC, GIADDR_1, GIADDR_2, Links, Packet, Port, RelayProcess, SERVER, as_root,
        eventually, in_netns, mac_in_netns, run_relay, within_netns,
    },
};
use dora_core::dhcproto::{
    Decodable, Decoder, Encodable,
    v4::{self, DhcpOption, Message, MessageType as T, OptionCode},
};

const CONFIG: &str = "relay_v4_option82.yaml";
/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
/// For what must not arrive.
const SHORT: Duration = Duration::from_millis(300);
/// `upstream_address`
const UPSTREAM: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const YIADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 120);
/// where the options begin
const OPTIONS: usize = 240;

/// A message of the client with the hardware address 02:00:00:00:00:`mac`, padded to 300
/// bytes.
fn message(mac: u8, msg_type: T, edit: impl FnOnce(&mut Message)) -> Vec<u8> {
    let mut msg = Message::default();
    msg.set_chaddr(&[2, 0, 0, 0, 0, mac]);
    msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
    edit(&mut msg);
    let mut bytes = msg.to_vec().unwrap();
    bytes.resize(bytes.len().max(300), 0);
    bytes
}

fn by_broadcast(payload: Vec<u8>) -> Packet {
    Packet {
        to_mac: BROADCAST_MAC,
        source: Ipv4Addr::UNSPECIFIED,
        destination: Ipv4Addr::BROADCAST,
        source_port: 68,
        destination_port: 67,
        fragmented: false,
        checksum_valid: true,
        payload,
    }
}

/// Send a client's message and wait for the answer to the client.
fn exchange(port: &Port, request: &Packet) -> (Packet, Message) {
    port.send(request);
    let xid = &request.payload[4..8];
    let packet = port
        .receive(WAIT, |p| {
            p.destination_port == 68 && p.payload[4..8] == *xid
        })
        .expect("an answer");
    let msg = Message::decode(&mut Decoder::new(&packet.payload)).unwrap();
    (packet, msg)
}

/// T-82, T-5107, T-e2e: clients on two links get, renew and release addresses of their
/// own networks, although the server has no route to those links at all.
fn whole_life_of_a_lease(embedded: bool) {
    let links = Links::new();
    let name = format!("relay_option82_{embedded}");
    let srv = DhcpServerEnv::start_with_links(embedded, "relay_v4_server.yaml", &name, || {
        links.connect_servers();
        for net in ["198.51.100.0/24", "203.0.113.0/24"] {
            run_cmd(&format!("ip netns exec dora_test ip route del {net}"));
        }
    });
    in_netns("sysctl -qw net.ipv4.ip_forward=0");
    let relay = RelayProcess::start(CONFIG, &name);
    let leased = |ip: Ipv4Addr| {
        let list = srv.api_get(&format!("/v1/leases/v4?ip={ip}"));
        list.contains("\"state\":\"leased\"")
    };

    for (end, inside, giaddr, mac) in [
        ("relaycli1", "relayc1", GIADDR_1, 1),
        ("relaycli2", "relayc2", GIADDR_2, 2),
    ] {
        let port = Port::open(end);
        // to the client itself, with the relay agent as sender and as server, and without
        // a trace of option 82
        let check = |(packet, msg): &(Packet, Message), msg_type| {
            assert!(msg.opts().has_msg_type(msg_type), "{msg}");
            assert_eq!(msg.giaddr(), UPSTREAM);
            assert_eq!((packet.source, packet.source_port), (giaddr, 67));
            assert_eq!(msg.opts().get(OptionCode::RelayAgentInformation), None);
            assert_eq!(
                msg.opts().get(OptionCode::ServerIdentifier),
                Some(&DhcpOption::ServerIdentifier(giaddr))
            );
            assert!(packet.payload.len() >= 300);
        };
        let to_client = |(packet, msg): &(Packet, Message), ip| {
            assert_eq!(packet.to_mac, [2, 0, 0, 0, 0, mac]);
            assert_eq!((packet.destination, msg.yiaddr()), (ip, ip));
            assert!(packet.checksum_valid);
        };

        let offer = exchange(&port, &by_broadcast(message(mac, T::Discover, |_| {})));
        let ip = offer.1.yiaddr();
        assert_eq!(ip.octets()[..3], giaddr.octets()[..3]);
        check(&offer, T::Offer);
        to_client(&offer, ip);

        let request = message(mac, T::Request, |msg| {
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
            msg.opts_mut().insert(DhcpOption::ServerIdentifier(giaddr));
        });
        let ack = exchange(&port, &by_broadcast(request));
        check(&ack, T::Ack);
        to_client(&ack, ip);
        assert!(leased(ip));

        // RENEWING: by unicast to what the client takes for the server; REBINDING: by
        // broadcast
        let renew = message(mac, T::Request, |msg| {
            msg.set_ciaddr(ip);
        });
        let by_unicast = |payload| Packet {
            to_mac: mac_in_netns(inside),
            source: ip,
            destination: giaddr,
            ..by_broadcast(payload)
        };
        for request in [
            by_unicast(renew.clone()),
            Packet {
                source: ip,
                ..by_broadcast(renew)
            },
        ] {
            let ack = exchange(&port, &request);
            check(&ack, T::Ack);
            to_client(&ack, ip);
        }

        // an answer without an address is a broadcast
        let inform = message(mac, T::Inform, |msg| {
            msg.set_ciaddr(ip);
        });
        let ack = exchange(&port, &by_unicast(inform));
        check(&ack, T::Ack);
        assert_eq!(ack.0.to_mac, BROADCAST_MAC);
        let reboot = message(mac, T::Request, |msg| {
            let wrong = Ipv4Addr::new(192, 0, 2, 200);
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(wrong));
        });
        let nak = exchange(&port, &by_broadcast(reboot));
        check(&nak, T::Nak);
        assert_eq!(nak.0.to_mac, BROADCAST_MAC);

        let release = message(mac, T::Release, |msg| {
            msg.set_ciaddr(ip);
            msg.opts_mut().insert(DhcpOption::ServerIdentifier(giaddr));
        });
        assert!(leased(ip));
        port.send(&by_unicast(release));
        assert!(eventually(|| !leased(ip)));
    }
    let log = relay.stop();
    for name in ["relayc1", "relayc2"] {
        let counters = format!("interface={name} requests=7 replies=6 send_errors=0 dropped=\n");
        assert!(log.contains(&counters), "{counters:?} not in\n{log}");
    }
}

#[test]
fn whole_life_of_a_lease_postgres() {
    if as_root("whole_life_of_a_lease_postgres") {
        whole_life_of_a_lease(false);
    }
}

#[test]
fn whole_life_of_a_lease_redb() {
    if as_root("whole_life_of_a_lease_redb") {
        whole_life_of_a_lease(true);
    }
}

/// The server, played by the test
fn fake_server() -> Port {
    let port = Port::open("relaysrv");
    let mac = port.mac.map(|byte| format!("{byte:02x}")).join(":");
    in_netns(&format!(
        "ip neigh add {SERVER} lladdr {mac} dev relayup nud permanent"
    ));
    port
}

fn from_server(payload: Vec<u8>) -> Packet {
    Packet {
        to_mac: mac_in_netns("relayup"),
        source: SERVER,
        destination: UPSTREAM,
        source_port: 67,
        ..by_broadcast(payload)
    }
}

/// The option 82 of a broadcast from `relayc1`
const INFO: &[u8] = b"\x52\x21\x01\x07relayc1\x02\x07relay-7\x05\x04\xc6\x33\x64\0\
                      \x0a\x01\0\x0b\x04\xc6\x33\x64\x01";

/// T-82: what is on the wire, on both sides, and what a client can't smuggle in
#[test]
fn bytes_on_the_wire() {
    if !as_root("bytes_on_the_wire") {
        return;
    }
    let _links = Links::new();
    let server = fake_server();
    let mut relay = RelayProcess::start(CONFIG, "relay_option82_bytes");
    let client = Port::open("relaycli1");
    let other_link = Port::open("relaycli2");

    let discover = message(1, T::Discover, |_| {});
    client.send(&by_broadcast(discover.clone()));
    let request = server.receive(WAIT, |_| true).expect("the request");
    assert_eq!((request.source, request.destination), (UPSTREAM, SERVER));
    let mut expected = discover.clone();
    expected[3] = 1;
    expected[24..28].copy_from_slice(&UPSTREAM.octets());
    expected[OPTIONS + 3..OPTIONS + 3 + INFO.len()].copy_from_slice(INFO);
    expected[OPTIONS + 3 + INFO.len()] = 255;
    assert_eq!(request.payload, expected);

    // unicast and broadcast; the options behind ours move up
    for flags in [0, 0x80] {
        let mut offer = expected.clone();
        offer[0] = 2;
        offer[10] = flags;
        offer[16..20].copy_from_slice(&YIADDR.octets());
        let mut left = offer.clone();
        offer.truncate(OPTIONS);
        offer.extend([&[53, 1, 2][..], INFO, &[250, 1, 9, 255]].concat());
        offer.resize(400, 0);
        left.truncate(OPTIONS);
        left.extend([53, 1, 2, 250, 1, 9, 255]);
        left.resize(400 - INFO.len(), 0);
        server.send(&from_server(offer));
        let packet = client.receive(WAIT, |_| true).expect("the offer");
        assert_eq!(packet.payload, left);
        assert_eq!(packet.source, GIADDR_1);
        assert_eq!(packet.destination == YIADDR, flags == 0);
        // the kernel finishes the checksum of what it sends itself later
        assert!(packet.checksum_valid || flags != 0);
    }
    // for no link of ours: without the option, and with a circuit ID that isn't known
    let mut lost = expected.clone();
    lost[0] = 2;
    lost[OPTIONS + 7] = b'x';
    server.send(&from_server(lost.clone()));
    lost[OPTIONS + 3] = 255;
    server.send(&from_server(lost));
    // a client that claims to be on the other link, in the open and in `file`
    for (at, overload) in [(OPTIONS + 6, 0), (108, 1)] {
        let mut msg = discover.clone();
        msg[OPTIONS + 3..OPTIONS + 7].copy_from_slice(&[52, 1, overload, 255]);
        msg[at..at + 7].copy_from_slice(&[82, 4, 1, 2, 0, 2, 255]);
        client.send(&by_broadcast(msg));
    }
    assert_eq!(server.receive(SHORT, |_| true), None);
    assert_eq!(client.receive(SHORT, |_| true), None);
    assert_eq!(other_link.receive(SHORT, |_| true), None);

    relay.wait_for_drops(4);
    let log = relay.stop();
    assert!(log.contains("dropped=unknown_circuit_id=2"), "{log}");
    assert!(log.contains("dropped=untrusted_relay_info=2"), "{log}");
    // the servers have to support it, which only the operator can know
    for warning in [
        "link_selection on relayc1, relayc2: ",
        "server_id_override on relayc1, relayc2: ",
    ] {
        assert_eq!(log.matches(warning).count(), 1, "{log}");
    }
    let (status, out) = run_relay(CONFIG, &["--check"]);
    assert!(
        status.success() && out.contains("warning: link_selection"),
        "{out}"
    );
}

/// T-82: the MTU of the upstream interface is the limit, also if it changes. Above it a
/// request is as without option 82, and so is the way back.
#[test]
fn no_room_for_the_option() {
    if !as_root("no_room_for_the_option") {
        return;
    }
    let _links = Links::new();
    in_netns("ip link set relayup mtu 600");
    let server = fake_server();
    let relay = RelayProcess::start(CONFIG, "relay_option82_mtu");
    let client = Port::open("relaycli1");
    let request = |len: usize| {
        // one option up to the end, so that there is no padding
        let mut msg = message(1, T::Discover, |_| {});
        msg.truncate(OPTIONS + 3);
        while msg.len() < len - 1 {
            let data = (len - 3 - msg.len()).min(150);
            msg.extend([224, data as u8]);
            msg.resize(msg.len() + data, 7);
        }
        msg.push(255);
        assert_eq!(msg.len(), len);
        client.send(&by_broadcast(msg.clone()));
        let packet = server.receive(WAIT, |_| true).expect("the request");
        assert!(!packet.fragmented);
        (msg, packet)
    };
    let fits = 600 - 28 - INFO.len();
    let (_, packet) = request(fits);
    assert_eq!((packet.source, packet.payload.len()), (UPSTREAM, 600 - 28));
    let (sent, packet) = request(fits + 1);
    let mut expected = sent;
    expected[3] = 1;
    expected[24..28].copy_from_slice(&GIADDR_1.octets());
    assert_eq!((packet.source, &packet.payload), (GIADDR_1, &expected));
    expected[0] = 2;
    expected[16..20].copy_from_slice(&YIADDR.octets());
    server.send(&Packet {
        destination: GIADDR_1,
        ..from_server(expected.clone())
    });
    let packet = client.receive(WAIT, |_| true).expect("the offer");
    assert_eq!(packet.payload, expected);

    // noticed when the interfaces are read again
    in_netns("ip link set relayup mtu 1500");
    assert!(eventually(|| request(fits + 1).1.source == UPSTREAM));
    let log = relay.stop();
    assert!(log.contains(" option_82_omitted="), "{log}");
}

/// What servers make of option 82: the client gets a valid message without it, on the link
/// of its circuit ID, or nothing.
#[test]
fn what_servers_do_with_the_option() {
    if !as_root("what_servers_do_with_the_option") {
        return;
    }
    let _links = Links::new();
    let server = fake_server();
    let mut relay = RelayProcess::start(CONFIG, "relay_option82_servers");
    let clients = [Port::open("relaycli1"), Port::open("relaycli2")];

    // The same client on both links at once, or two that look alike. The servers' answer is
    // their request with another `op`, so only option 82 tells them apart.
    let mut infos = Vec::new();
    for client in &clients {
        client.send(&by_broadcast(message(1, T::Discover, |_| {})));
        let payload = server.receive(WAIT, |_| true).expect("the request").payload;
        let info = &payload[OPTIONS + 3..];
        infos.push(info[..usize::from(info[1]) + 2].to_vec());
    }
    assert_eq!(infos[0], INFO);
    let (first, second) = (&infos[0][..], &infos[1][..]);
    assert!(second.starts_with(b"\x52\x13\x01\x02\0\x02\x05\x04\xcb\0\x71\0"));

    let reversed = b"\x52\x21\x0b\x04\xc6\x33\x64\x01\x0a\x01\0\x05\x04\xc6\x33\x64\0\
                     \x02\x07relay-7\x01\x07relayc1";
    // RFC 3396: in the middle of the circuit ID, with another option in between
    let split = [&[82, 4][..], &first[2..6], &[51, 4, 0, 0, 1, 0]].concat();
    let split = [&split[..], &[82, first[1] - 4], &first[6..]].concat();
    let lease_time = [51, 4, 0, 0, 1, 0];
    let twice_the_same = [first, first].concat();
    let both = [first, second].concat();
    let more = b"\x52\x10\x01\x07relayc1\x97\x05\x00vpn1";
    let less = b"\x52\x09\x01\x07relayc1";
    let cut = b"\x52\x05\x01\x07rel";

    let mut dropped = 0;
    // what is in the options instead of ours, what is left of it, and on which link
    for (info, left, link) in [
        (first, &[][..], Some(0)),
        (second, &[], Some(1)),
        (reversed, &[], Some(0)),
        (&split, &lease_time, Some(0)),
        (more, &[], Some(0)),
        (less, &[], Some(0)),
        (&[], &[], None),
        (&twice_the_same, &[], None),
        (&both, &[], None),
        (cut, &[], None),
        (&[82, 0], &[], None),
    ] {
        // to the client's address and by broadcast, short and with an odd length
        for (flags, len) in [(0, 0), (0, 301), (0x80, 300), (0x80, 577)] {
            let mut offer = message(1, T::Offer, |_| {});
            offer[0] = 2;
            offer[10] = flags;
            offer[16..20].copy_from_slice(&YIADDR.octets());
            offer[24..28].copy_from_slice(&UPSTREAM.octets());
            offer.truncate(OPTIONS + 3);
            let mut expected = offer.clone();
            offer.extend([info, &[3, 4, 198, 51, 100, 1, 255]].concat());
            offer.resize(offer.len().max(len), 0);
            server.send(&from_server(offer.clone()));
            dropped += usize::from(link.is_none());
            let Some(link) = link else { continue };

            let packet = clients[link].receive(WAIT, |_| true).expect("the offer");
            expected.extend([left, &[3, 4, 198, 51, 100, 1, 255]].concat());
            let removed = info.len() - left.len();
            expected.resize((offer.len() - removed).max(offer.len().min(300)), 0);
            assert_eq!(packet.payload, expected, "{info:?} {len}");
            assert_eq!(packet.source, [GIADDR_1, GIADDR_2][link]);
            assert_eq!(packet.destination == YIADDR, flags == 0);
            assert!(packet.checksum_valid || flags != 0);
            let msg = Message::decode(&mut Decoder::new(&packet.payload)).unwrap();
            assert!(msg.opts().has_msg_type(T::Offer));
            assert_eq!(msg.opts().get(OptionCode::RelayAgentInformation), None);
        }
    }
    relay.wait_for_drops(dropped);

    // In `file` or `sname` it doesn't count, and isn't touched (RFC 3046 §2.1).
    for (at, overload) in [(108, 1), (44, 2)] {
        let mut offer = message(1, T::Offer, |_| {});
        offer[0] = 2;
        offer[16..20].copy_from_slice(&YIADDR.octets());
        offer[at..at + first.len()].copy_from_slice(first);
        offer[at + first.len()] = 255;
        offer.truncate(OPTIONS + 3);
        let main = [&[52, 1, overload][..], first, &[255]].concat();
        for (giaddr, main) in [
            (UPSTREAM, &main[..]),
            (GIADDR_1, &main[..]),
            (UPSTREAM, &main[..3]),
        ] {
            offer.truncate(OPTIONS + 3);
            offer[24..28].copy_from_slice(&giaddr.octets());
            offer.extend(main);
            offer.resize(300, 0);
            server.send(&Packet {
                destination: giaddr,
                ..from_server(offer.clone())
            });
            if main.len() == 3 {
                dropped += 1;
                relay.wait_for_drops(dropped);
                continue;
            }
            let packet = clients[0].receive(WAIT, |_| true).expect("the offer");
            assert_eq!(packet.payload[..OPTIONS], offer[..OPTIONS]);
            assert_eq!(
                packet.payload[OPTIONS + 3..OPTIONS + 7],
                [52, 1, overload, 255]
            );
            assert!(packet.checksum_valid);
        }
    }
    for client in &clients {
        assert_eq!(client.receive(SHORT, |_| true), None);
    }
    let log = relay.stop();
    let counters = format!("dropped=unknown_circuit_id={dropped}\n");
    assert!(log.contains(&counters), "{counters:?} not in\n{log}");
}

/// A server that leaves option 82 out for lack of room (RFC 3046 §2.2) can't answer with
/// link selection: the circuit ID is missing. The client gets nothing, and the counter
/// says why.
#[test]
fn answer_without_room_for_the_option() {
    if !as_root("answer_without_room_for_the_option") {
        return;
    }
    let links = Links::new();
    let name = "relay_option82_full";
    let _srv = DhcpServerEnv::start_with_links(true, "relay_v4_server_large.yaml", name, || {
        links.connect_servers();
    });
    let mut relay = RelayProcess::start("relay_v4_option82_long.yaml", name);
    let port = Port::open("relaycli1");
    let discover = |mac: u8, size: Option<u16>| {
        by_broadcast(message(mac, T::Discover, |msg| {
            if let Some(size) = size {
                msg.opts_mut().insert(DhcpOption::MaxMessageSize(size));
            }
            let codes = [224, 225, 226, 227].map(OptionCode::from);
            let wanted = DhcpOption::ParameterRequestList(codes.to_vec());
            msg.opts_mut().insert(wanted);
        }))
    };
    for size in [None, Some(1400)] {
        let (_, msg) = exchange(&port, &discover(1, size));
        assert!(msg.opts().has_msg_type(T::Offer));
        assert!(msg.opts().get(OptionCode::from(226)).is_some(), "{msg}");
        assert_eq!(msg.opts().get(OptionCode::RelayAgentInformation), None);
    }
    port.send(&discover(2, Some(576)));
    relay.wait_for_drops(1);
    assert_eq!(port.receive(SHORT, |_| true), None);
    let log = relay.stop();
    assert!(log.contains("dropped=unknown_circuit_id=1\n"), "{log}");
}

/// An answer that is larger than the MTU of every link: it reaches the relay agent in
/// fragments, and the client as a broadcast in fragments.
#[test]
fn large_answer_through_dora_relay() {
    if !as_root("large_answer_through_dora_relay") {
        return;
    }
    let links = Links::new();
    let name = "relay_option82_fragments";
    let _srv = DhcpServerEnv::start_with_links(true, "relay_v4_server_large.yaml", name, || {
        links.connect_servers();
        run_cmd("ip netns exec dora_test ip link set relaysrv mtu 576");
    });
    in_netns("ip link set relayc1 mtu 576");
    let relay = RelayProcess::start("relay_v4_option82_long.yaml", name);
    let client = Port::open("relaycli1");
    let upstream = within_netns(|| Port::open("relayup"));
    let discover = by_broadcast(message(1, T::Discover, |msg| {
        let codes = [224, 225, 226, 227].map(OptionCode::from);
        msg.opts_mut()
            .insert(DhcpOption::ParameterRequestList(codes.to_vec()));
    }));
    client.send(&discover);

    let first = upstream
        .receive(WAIT, |p| p.source == SERVER && p.destination_port == 67)
        .expect("the server's answer");
    assert!(first.fragmented);
    let answer = client
        .receive(WAIT, |p| p.destination_port == 68)
        .expect("the answer to the client");
    assert!(answer.fragmented);
    assert_eq!(answer.to_mac, BROADCAST_MAC);
    assert_eq!(answer.destination, Ipv4Addr::BROADCAST);
    // the packet socket has the fragments one by one
    let mut payload = answer.payload;
    while let Some((data, more)) = client.receive_as(SHORT, later_fragment) {
        payload.extend(data);
        if !more {
            break;
        }
    }
    assert!(payload.len() > 576 - 28, "{}", payload.len());
    let msg = Message::decode(&mut Decoder::new(&payload)).unwrap();
    assert!(msg.opts().has_msg_type(T::Offer), "{msg}");
    assert_eq!(msg.opts().get(OptionCode::RelayAgentInformation), None);
    for (code, len) in [(224, 100), (225, 100), (226, 100), (227, 60)] {
        let option = v4::UnknownOption::new(code.into(), vec![0x2a; len]);
        assert_eq!(
            msg.opts().get(code.into()),
            Some(&DhcpOption::Unknown(option)),
            "{code}"
        );
    }
    let log = relay.stop();
    assert!(log.contains("requests=1 replies=1 send_errors=0"), "{log}");
}

/// The data of an IPv4 fragment that isn't the first one, and whether more follow.
fn later_fragment(frame: &[u8]) -> Option<(Vec<u8>, bool)> {
    let (eth, ip) = frame.split_at_checked(14)?;
    if eth[12..] != [8, 0] {
        return None;
    }
    let fragment = u16::from_be_bytes([ip[6], ip[7]]);
    let len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    (fragment & 0x1fff != 0).then(|| (ip[20..len].to_vec(), fragment & 0x2000 != 0))
}

/// RFC 5107: only what clients send to an address of this host, or by broadcast, is
/// relayed, and the link it came from counts, not the address it was sent to.
#[test]
fn unicast_from_clients() {
    if !as_root("unicast_from_clients") {
        return;
    }
    let _links = Links::new();
    let server = fake_server();
    let mut relay = RelayProcess::start(CONFIG, "relay_option82_unicast");
    let client = Port::open("relaycli1");
    let renew = message(1, T::Request, |msg| {
        msg.set_ciaddr(YIADDR);
    });
    let from_client = |destination| Packet {
        to_mac: mac_in_netns("relayc1"),
        source: YIADDR,
        destination,
        ..by_broadcast(renew.clone())
    };
    // the last byte of the sub-option with the flags
    let flags = OPTIONS + 3 + INFO.len() - 7;
    let directed = Ipv4Addr::new(198, 51, 100, 255);
    for (destination, unicast) in [
        (GIADDR_1, 0x80),
        (GIADDR_2, 0x80),
        (UPSTREAM, 0x80),
        (Ipv4Addr::BROADCAST, 0),
        (directed, 0),
    ] {
        client.send(&Packet {
            to_mac: if unicast == 0 {
                BROADCAST_MAC
            } else {
                mac_in_netns("relayc1")
            },
            ..from_client(destination)
        });
        let request = server.receive(WAIT, |_| true).expect("the request");
        assert_eq!((request.source, request.destination), (UPSTREAM, SERVER));
        let mut expected = INFO.to_vec();
        expected[INFO.len() - 7] = unicast;
        let info = &request.payload[OPTIONS + 3..];
        assert_eq!(info[..INFO.len()], expected, "{destination}");
        assert_eq!(request.payload[flags], unicast);
        // the client's address and nothing of the option's (RFC 2131 §4.3.2)
        assert_eq!(request.payload[12..16], YIADDR.octets());
    }

    // To the server itself the host forwards it as any packet, but the relay agent doesn't
    // take it for its own.
    client.send(&from_client(SERVER));
    let packet = server
        .receive(WAIT, |_| true)
        .expect("the forwarded packet");
    assert_eq!((packet.source, &packet.payload), (YIADDR, &renew));
    // a request from the servers' side, to every address that clients may use
    for destination in [GIADDR_1, UPSTREAM] {
        server.send(&Packet {
            to_mac: mac_in_netns("relayup"),
            source: SERVER,
            source_port: 67,
            ..from_client(destination)
        });
    }
    relay.wait_for_drops(2);
    assert_eq!(server.receive(SHORT, |_| true), None);
    assert_eq!(client.receive(SHORT, |_| true), None);
    let log = relay.stop();
    assert!(log.contains("interface=relayc1 requests=5 "), "{log}");
    assert!(log.contains("dropped=bad_opcode=2\n"), "{log}");
}

/// The MTU gets smaller while the relay agent runs, and the upstream interface goes away and
/// comes back.
#[test]
fn upstream_interface_changes() {
    if !as_root("upstream_interface_changes") {
        return;
    }
    let _links = Links::new();
    let mut relay = RelayProcess::start(CONFIG, "relay_option82_changes");
    let client = Port::open("relaycli1");
    // so large that it fits only into 1500 bytes; what is left for option 82 doesn't matter
    let mut discover = message(1, T::Discover, |_| {});
    discover.truncate(OPTIONS + 3);
    for _ in 0..3 {
        discover.extend([224, 200]);
        discover.resize(discover.len() + 200, 7);
    }
    discover.push(255);
    let sources = |server: &Port, expected| {
        eventually(|| {
            client.send(&by_broadcast(discover.clone()));
            let packet = server.receive(SHORT, |p| !p.fragmented);
            packet.is_some_and(|packet| {
                let giaddr = &packet.payload[24..28];
                assert_eq!(giaddr, packet.source.octets());
                packet.source == expected
            })
        })
    };
    let server = fake_server();
    assert!(sources(&server, UPSTREAM));
    in_netns("ip link set relayup mtu 880");
    assert!(sources(&server, GIADDR_1));
    in_netns("ip link set relayup mtu 1500");
    assert!(sources(&server, UPSTREAM));

    drop(server);
    run_cmd("ip link del relaysrv");
    relay.wait_for_log("upstream interface is gone");
    client.send(&by_broadcast(discover.clone()));
    run_cmd("ip link add relaysrv type veth peer name relayup netns dora_relay");
    run_cmd("ip link set relaysrv up");
    in_netns("ip addr add 192.0.2.2/24 dev relayup");
    in_netns("ip link set relayup up");
    let server = fake_server();
    assert!(sources(&server, UPSTREAM));
    relay.stop();
}
