use std::{
    cell::RefCell,
    io,
    net::Ipv4Addr,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

use super::{DropReason, InterfaceCounters, Network, Relay, RxMeta, V4};
use crate::{
    config::Option82,
    v4::tests::{Random, config, from_client, from_server, interfaces, message, options, reply},
};

const ETH1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const YIADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Server(Ipv4Addr, Ipv4Addr, Vec<u8>),
    Broadcast(u32, Ipv4Addr, Vec<u8>),
    Frame(u32, [u8; 6], Vec<u8>),
}

#[derive(Default)]
struct FakeNetwork {
    sent: RefCell<Vec<Sent>>,
    unreachable: Vec<Ipv4Addr>,
    mtu: Option<usize>,
    /// the error of every frame
    frame_error: Option<i32>,
    broadcast_error: Option<i32>,
}

impl Network for FakeNetwork {
    fn to_server(&self, source: Ipv4Addr, server: Ipv4Addr, message: &[u8]) -> io::Result<()> {
        if self.unreachable.contains(&server) {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        let sent = Sent::Server(source, server, message.to_vec());
        self.sent.borrow_mut().push(sent);
        Ok(())
    }

    fn broadcast(&self, ifindex: u32, source: Ipv4Addr, message: &[u8]) -> io::Result<()> {
        if let Some(err) = self.broadcast_error {
            return Err(io::Error::from_raw_os_error(err));
        }
        let sent = Sent::Broadcast(ifindex, source, message.to_vec());
        self.sent.borrow_mut().push(sent);
        Ok(())
    }

    fn frame(&self, ifindex: u32, to: [u8; 6], packet: &[u8]) -> io::Result<()> {
        if self.mtu.is_some_and(|mtu| packet.len() > mtu) {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        if let Some(err) = self.frame_error {
            return Err(io::Error::from_raw_os_error(err));
        }
        let sent = Sent::Frame(ifindex, to, packet.to_vec());
        self.sent.borrow_mut().push(sent);
        Ok(())
    }
}

struct Test {
    relay: Relay,
    network: FakeNetwork,
    now: Instant,
}

impl Test {
    fn new(edit: impl FnOnce(&mut V4)) -> Self {
        let mut config = config();
        edit(&mut config);
        let now = Instant::now();
        Self {
            relay: Relay::new(config, &interfaces(), now),
            network: FakeNetwork::default(),
            now,
        }
    }

    fn handle(&mut self, msg: &[u8], meta: RxMeta) -> Vec<Sent> {
        self.relay
            .handle(&mut msg.to_vec(), &meta, self.now, &self.network);
        self.network.sent.take()
    }

    fn counters(&self, name: &str) -> &InterfaceCounters {
        self.relay.counters().find(|c| c.name() == name).unwrap()
    }
}

fn discover() -> Vec<u8> {
    message(1, &options(&[53, 1, 1, 255]))
}

/// T-v4-1: always all servers, from the address in `giaddr`
#[test]
fn each_server_gets_each_message() {
    let mut test = Test::new(|_| {});
    for count in 1..=3 {
        let sent = test.handle(&discover(), from_client());
        let [
            Sent::Server(source, first, msg),
            Sent::Server(source2, second, msg2),
        ] = &sent[..]
        else {
            panic!("{sent:?}");
        };
        assert_eq!((source, source2), (&ETH1, &ETH1));
        assert_eq!(first, &Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(second, &Ipv4Addr::new(192, 0, 2, 11));
        assert_eq!(msg, msg2);
        assert_eq!(msg[24..28], ETH1.octets());
        assert_eq!(test.counters("eth1").requests.load(Relaxed), count);
    }
    // the second interface has an address of its own
    let meta = RxMeta {
        ifindex: 4,
        ..from_client()
    };
    let sent = test.handle(&discover(), meta);
    let source = Ipv4Addr::new(203, 0, 113, 1);
    assert!(
        matches!(&sent[0], Sent::Server(s, _, msg) if *s == source && msg[24..28] == source.octets())
    );
}

#[test]
fn an_unreachable_server_does_not_affect_the_others() {
    let mut test = Test::new(|_| {});
    test.network.unreachable = vec![Ipv4Addr::new(192, 0, 2, 10)];
    assert_eq!(test.handle(&discover(), from_client()).len(), 1);
    let counters = test.counters("eth1");
    assert_eq!(counters.requests.load(Relaxed), 1);
    assert_eq!(counters.send_errors.load(Relaxed), 1);
}

#[test]
fn a_request_that_reached_no_server_does_not_count_as_relayed() {
    let mut test = Test::new(|config| config.servers.truncate(1));
    test.network.unreachable = vec![Ipv4Addr::new(192, 0, 2, 10)];
    assert_eq!(test.handle(&discover(), from_client()), []);
    let counters = test.counters("eth1");
    assert_eq!(counters.requests.load(Relaxed), 0);
    assert_eq!(counters.send_errors.load(Relaxed), 1);
    assert_eq!(counters.drops(), "");
}

/// A downstream relay agent wrote `giaddr`: the source is still our address
#[test]
fn source_of_a_message_relayed_before() {
    let mut test = Test::new(|config| config.client_interfaces[0].downstream_relays = true);
    let mut msg = discover();
    msg[24..28].copy_from_slice(&[198, 51, 100, 77]);
    let sent = test.handle(&msg, from_client());
    assert_eq!(sent.len(), 2);
    msg[3] = 1;
    assert!(
        sent.iter()
            .all(|sent| matches!(sent, Sent::Server(ETH1, _, sent) if *sent == msg))
    );
}

/// T-v4-4
#[test]
fn replies_are_not_changed() {
    let mut test = Test::new(|_| {});
    let mut msg = reply(ETH1, YIADDR);
    msg[3] = 5; // hops
    // an option 82 in `sname` or in the options was not added by us
    msg[240..246].copy_from_slice(&[82, 3, 1, 1, 7, 255]);

    let sent = test.handle(&msg, from_server());
    let [Sent::Frame(3, [2, 0, 0, 0, 0, 1], packet)] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(packet[12..16], ETH1.octets());
    assert_eq!(packet[16..20], YIADDR.octets());
    assert_eq!(packet[28..], msg);

    msg[10] = 0x80;
    let sent = test.handle(&msg, from_server());
    assert_eq!(sent, [Sent::Broadcast(3, ETH1, msg)]);
    assert_eq!(test.counters("eth1").replies.load(Relaxed), 2);
}

#[test]
fn broadcast_if_unicast_is_impossible() {
    let mut test = Test::new(|_| {});
    let msg = reply(ETH1, YIADDR);
    test.network.mtu = Some(msg.len() + 28);
    assert!(matches!(
        test.handle(&msg, from_server())[..],
        [Sent::Frame(..)]
    ));
    test.network.mtu = Some(msg.len() + 27);
    let expected = [Sent::Broadcast(3, ETH1, msg.clone())];
    assert_eq!(test.handle(&msg, from_server()), expected);

    // a link with other hardware addresses
    test.network.mtu = None;
    let mut interfaces = interfaces();
    interfaces[1].ethernet = false;
    test.relay.update_interfaces(&interfaces);
    assert_eq!(test.handle(&msg, from_server()), expected);
}

/// An error on the way to the client is counted. Only one because of the size
/// leads to a broadcast, which every host on the link can read.
#[test]
fn reply_that_cannot_be_sent() {
    let mut test = Test::new(|_| {});
    test.network.frame_error = Some(libc::ENOBUFS);
    let mut msg = reply(ETH1, YIADDR);
    for errors in 1..=2 {
        assert_eq!(test.handle(&msg, from_server()), []);
        let counters = test.counters("eth1");
        assert_eq!(counters.send_errors.load(Relaxed), errors);
        assert_eq!(counters.replies.load(Relaxed), 0);
        msg[10] = 0x80;
        test.network.broadcast_error = Some(libc::ENETDOWN);
    }
}

/// `client_reply: broadcast`: there is no packet socket then
#[test]
fn never_a_frame_with_client_reply_broadcast() {
    let mut test = Test::new(|config| {
        config.client_reply = crate::config::ClientReply::Broadcast;
    });
    let msg = reply(ETH1, YIADDR);
    let sent = test.handle(&msg, from_server());
    assert_eq!(sent, [Sent::Broadcast(3, ETH1, msg)]);
}

/// T-v4-5: a reply goes to the link of its `giaddr`, whatever address it was sent
/// to and whichever subnet `yiaddr` is in
#[test]
fn giaddr_decides_the_link() {
    let mut test = Test::new(|_| {});
    let eth2 = Ipv4Addr::new(203, 0, 113, 1);
    let msg = reply(eth2, YIADDR);
    for destination in [ETH1, eth2, Ipv4Addr::new(192, 0, 2, 2)] {
        let meta = RxMeta {
            destination,
            ..from_server()
        };
        let sent = test.handle(&msg, meta);
        let [Sent::Frame(4, _, packet)] = &sent[..] else {
            panic!("{sent:?}");
        };
        assert_eq!(packet[12..16], eth2.octets());
    }
    assert_eq!(test.counters("eth1").replies.load(Relaxed), 0);
    assert_eq!(test.counters("eth2").replies.load(Relaxed), 3);
}

/// T-v4-5, T-src: the interface decides which side a message is from
#[test]
fn roles() {
    let mut test = Test::new(|_| {});
    let answer = reply(ETH1, YIADDR);
    for (msg, ifindex, name, reason) in [
        (&answer, 3, "eth1", DropReason::ReplyFromClientLink),
        (&discover(), 2, "eth0", DropReason::BadOpcode),
        (&discover(), 9, "(others)", DropReason::UnknownInterface),
        (&answer, 9, "(others)", DropReason::UnknownInterface),
        // no packet info
        (&answer, 0, "(others)", DropReason::UnknownInterface),
    ] {
        let before = test.counters(name).dropped(reason);
        // even with the address of a server
        let meta = RxMeta {
            ifindex,
            ..from_server()
        };
        assert_eq!(test.handle(msg, meta), []);
        assert_eq!(test.counters(name).dropped(reason), before + 1);
    }
}

#[test]
fn truncated() {
    let mut test = Test::new(|_| {});
    for (msg, meta, name) in [
        (discover(), from_client(), "eth1"),
        (reply(ETH1, YIADDR), from_server(), "eth0"),
    ] {
        let meta = RxMeta {
            truncated: true,
            ..meta
        };
        assert_eq!(test.handle(&msg, meta), []);
        assert_eq!(test.counters(name).dropped(DropReason::Truncated), 1);
    }
}

/// T-rate
#[test]
fn rate_limit_is_per_interface() {
    let mut test = Test::new(|config| {
        config.client_interfaces[0].rate_limit = 2;
        config.servers.truncate(1);
    });
    let sent: usize = (0..5)
        .map(|_| test.handle(&discover(), from_client()).len())
        .sum();
    assert_eq!(sent, 2);
    assert_eq!(test.counters("eth1").dropped(DropReason::RateLimited), 3);
    let other = RxMeta {
        ifindex: 4,
        ..from_client()
    };
    assert_eq!(test.handle(&discover(), other).len(), 1);
    // replies aren't limited
    assert_eq!(test.handle(&reply(ETH1, YIADDR), from_server()).len(), 1);
    test.now += Duration::from_secs(1);
    assert_eq!(test.handle(&discover(), from_client()).len(), 1);
}

/// An interface goes away and comes back with another index. While our address is
/// missing, no other is used.
#[test]
fn interface_changes() {
    let mut test = Test::new(|_| {});
    let answer = reply(ETH1, YIADDR);
    let unavailable = |test: &Test, name| {
        test.counters(name)
            .dropped(DropReason::InterfaceUnavailable)
    };

    let mut changed = interfaces();
    changed[1].v4 = vec!["198.51.100.2/24".parse().unwrap()];
    test.relay.update_interfaces(&changed);
    assert_eq!(test.handle(&discover(), from_client()), []);
    assert_eq!(unavailable(&test, "eth1"), 1);
    let meta = RxMeta {
        destination: Ipv4Addr::new(192, 0, 2, 2),
        ..from_server()
    };
    assert_eq!(test.handle(&answer, meta), []);
    assert_eq!(unavailable(&test, "eth0"), 1);

    changed.remove(1);
    test.relay.update_interfaces(&changed);
    assert_eq!(test.handle(&discover(), from_client()), []);
    assert_eq!(
        test.counters("(others)")
            .dropped(DropReason::UnknownInterface),
        1
    );

    let mut back = interfaces();
    back[1].index = 17;
    test.relay.update_interfaces(&back);
    assert_eq!(test.handle(&discover(), from_client()), []);
    let meta = RxMeta {
        ifindex: 17,
        ..from_client()
    };
    assert_eq!(test.handle(&discover(), meta).len(), 2);
    let sent = test.handle(&answer, from_server());
    assert!(matches!(sent[..], [Sent::Frame(17, ..)]), "{sent:?}");

    // an upstream interface that is gone has no role either
    back.remove(0);
    test.relay.update_interfaces(&back);
    assert_eq!(test.handle(&answer, from_server()), []);
}

/// Our address moved to the other link. Neither link may be served with it: the
/// clients on it would get addresses of the wrong network.
#[test]
fn address_moved_to_another_interface() {
    let mut test = Test::new(|_| {});
    let mut changed = interfaces();
    let moved = std::mem::take(&mut changed[1].v4);
    changed[2].v4.extend(moved);
    test.relay.update_interfaces(&changed);
    assert_eq!(test.handle(&discover(), from_client()), []);
    assert_eq!(test.handle(&reply(ETH1, YIADDR), from_server()), []);

    // the other link goes on with its own
    let meta = RxMeta {
        ifindex: 4,
        ..from_client()
    };
    let sent = test.handle(&discover(), meta);
    assert_eq!(sent.len(), 2);
    for sent in &sent {
        assert!(matches!(sent, Sent::Server(source, ..) if source.octets() == [203, 0, 113, 1]));
    }
}

/// Rate limits stay as they were when an interface comes back: a client can't
/// refill them by taking the link down.
#[test]
fn interface_changes_do_not_refill_the_rate_limit() {
    let mut test = Test::new(|config| config.client_interfaces[0].rate_limit = 1);
    assert_eq!(test.handle(&discover(), from_client()).len(), 2);
    let mut gone = interfaces();
    gone.remove(1);
    test.relay.update_interfaces(&gone);
    test.relay.update_interfaces(&interfaces());
    assert_eq!(test.handle(&discover(), from_client()), []);
    assert_eq!(test.counters("eth1").dropped(DropReason::RateLimited), 1);
}

/// T-rate: a message counts by its size
#[test]
fn large_messages_use_up_the_rate_limit() {
    let mut test = Test::new(|config| {
        config.client_interfaces[0].rate_limit = 10;
        config.servers.truncate(1);
    });
    let mut large = discover();
    large.resize(6000, 0);
    let sent: usize = (0..5)
        .map(|_| test.handle(&large, from_client()).len())
        .sum();
    assert_eq!(sent, 2);
    // two tokens are left
    let sent: usize = (0..5)
        .map(|_| test.handle(&discover(), from_client()).len())
        .sum();
    assert_eq!(sent, 2);
    // more than a second's worth can still pass
    large.resize(60_000, 0);
    test.now += Duration::from_secs(1);
    assert_eq!(test.handle(&large, from_client()).len(), 1);
}

#[test]
fn logging_counters_keeps_them() {
    let mut test = Test::new(|_| {});
    test.handle(&discover(), from_client());
    test.relay.log_counters();
    test.relay.log_counters();
    assert_eq!(test.counters("eth1").requests.load(Relaxed), 1);
    assert_eq!(test.relay.state.logged.len(), test.relay.counters().count());
    assert_eq!(test.relay.state.logged[0], 1);
}

const UPSTREAM: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// Both links with link selection and server identifier override
fn with_option_82() -> Test {
    Test::new(|config| {
        for client in &mut config.client_interfaces {
            client.option_82 = Some(Option82 {
                circuit_id: Some(client.name.clone().into_bytes()),
                remote_id: None,
                relay_flags: true,
                link_selection: Some(UPSTREAM),
                server_id_override: true,
                max_packet_size: None,
            });
        }
        config.upstream_address = Some(UPSTREAM);
        config.servers.truncate(1);
    })
}

/// The option 82 of a request from the link with this index, name and address
fn info(name: &str, giaddr: Ipv4Addr, flags: u8) -> Vec<u8> {
    let [a, b, c, d] = giaddr.octets();
    [
        &[82, 21, 1, 4][..],
        name.as_bytes(),
        &[5, 4, a, b, c, 0, 10, 1, flags, 11, 4, a, b, c, d],
    ]
    .concat()
}

/// T-82, T-5107: from both links, by broadcast and by unicast to the relay agent, and
/// back. The circuit ID leads each reply to its link.
#[test]
fn link_selection_and_override() {
    let mut test = with_option_82();
    let eth2 = Ipv4Addr::new(203, 0, 113, 1);
    for (ifindex, name, giaddr) in [(3, "eth1", ETH1), (4, "eth2", eth2)] {
        // the broadcast address of the link isn't unicast either
        let [a, b, c, _] = giaddr.octets();
        let directed = Ipv4Addr::new(a, b, c, 255);
        for (destination, flags) in [
            (Ipv4Addr::BROADCAST, 0),
            (directed, 0),
            (giaddr, 0x80),
            (UPSTREAM, 0x80),
        ] {
            let meta = RxMeta {
                ifindex,
                destination,
                ..from_client()
            };
            let sent = test.handle(&discover(), meta);
            let [Sent::Server(UPSTREAM, _, request)] = &sent[..] else {
                panic!("{sent:?}");
            };
            assert_eq!(request[24..28], UPSTREAM.octets());
            let expected = [&[53, 1, 1][..], &info(name, giaddr, flags), &[255]].concat();
            assert_eq!(request[240..240 + expected.len()], expected);

            let mut answer = request.clone();
            answer[0] = 2;
            answer[16..20].copy_from_slice(&YIADDR.octets());
            let sent = test.handle(&answer, from_server());
            let [Sent::Frame(to, _, packet)] = &sent[..] else {
                panic!("{sent:?}");
            };
            assert_eq!(*to, ifindex);
            // the client sees the address on its own link as the sender
            assert_eq!(packet[12..16], giaddr.octets());
            // the rest of the answer, with `giaddr` (RFC 1542 §4.1.2)
            let mut left = answer.clone();
            left[243..].fill(0);
            left[243] = 255;
            assert_eq!(packet[28..], left);
        }
        assert_eq!(test.counters(name).replies.load(Relaxed), 4);
        assert_eq!(test.counters(name).option_82_omitted.load(Relaxed), 0);
    }
}

/// A reply to the address for link selection that can't be assigned reaches nobody. One
/// to the address of a link does, as for a message that was too large for the option.
#[test]
fn replies_with_link_selection() {
    let mut test = with_option_82();
    let unknown = |test: &Test| test.counters("eth0").dropped(DropReason::UnknownCircuitId);
    let mut msg = reply(UPSTREAM, YIADDR);
    assert_eq!(test.handle(&msg, from_server()), []);
    msg[243..250].copy_from_slice(&[82, 4, 1, 2, b'e', b't', 255]);
    assert_eq!(test.handle(&msg, from_server()), []);
    assert_eq!(unknown(&test), 2);

    // our circuit ID doesn't help with an address that no request had
    for giaddr in [[192, 0, 2, 3], [198, 51, 100, 77], [0; 4]] {
        let mut msg = reply(giaddr.into(), YIADDR);
        msg[243..252].copy_from_slice(&[82, 6, 1, 4, b'e', b't', b'h', b'1', 255]);
        assert_eq!(test.handle(&msg, from_server()), [], "{giaddr:?}");
    }
    assert_eq!(test.counters("eth0").dropped(DropReason::UnknownGiaddr), 3);

    // it is the `giaddr` of the link that decides then, not the circuit ID
    let mut msg = reply(ETH1, YIADDR);
    msg[243..252].copy_from_slice(&[82, 6, 1, 4, b'e', b't', b'h', b'2', 255]);
    let sent = test.handle(&msg, from_server());
    let [Sent::Frame(3, _, packet)] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(packet[28 + 240..28 + 244], [53, 1, 2, 255]);
    // malformed, so ours may still be in there
    let mut msg = reply(ETH1, YIADDR);
    msg[243..245].copy_from_slice(&[82, 255]);
    assert_eq!(test.handle(&msg, from_server()), []);
    assert_eq!(test.counters("eth0").dropped(DropReason::BadOptions), 1);
}

/// T-82: without room for the option the message goes on without it, and with the
/// `giaddr` of its link even with link selection.
#[test]
fn option_82_omitted() {
    let mut test = with_option_82();
    let mut full = discover();
    full.pop();
    full.push(255);
    full[243] = 224;
    full[244] = (300 - 245 - 1) as u8;
    let mut mtu = |mtus: [Option<u32>; 2]| {
        let mut interfaces = interfaces();
        // that of a client link doesn't matter
        (interfaces[0].mtu, interfaces[1].mtu) = (mtus[0], mtus[1]);
        test.relay.update_interfaces(&interfaces);
        let sent = test.handle(&full, from_client());
        let omitted = test.counters("eth1").option_82_omitted.load(Relaxed);
        let [Sent::Server(source, _, msg)] = &sent[..] else {
            panic!("{sent:?}");
        };
        assert_eq!(msg[24..28], source.octets());
        (*source, msg.len(), omitted)
    };
    assert_eq!(mtu([Some(300 + 23 + 28), Some(68)]), (UPSTREAM, 323, 0));
    assert_eq!(mtu([Some(300 + 23 + 27), Some(1500)]), (ETH1, 300, 1));
    // not known: it might be too large
    assert_eq!(mtu([None, Some(1500)]), (ETH1, 300, 2));

    // plain BOOTP
    let sent = test.handle(&message(1, &[]), from_client());
    assert!(matches!(&sent[..], [Sent::Server(ETH1, ..)]), "{sent:?}");
    let counters = test.counters("eth1");
    assert_eq!(counters.option_82_omitted.load(Relaxed), 3);
    assert_eq!(counters.requests.load(Relaxed), 4);
}

/// From a link with other devices: their option 82 stays alone, in both directions, and
/// what was relayed before gets none.
#[test]
fn no_second_option_82() {
    let mut test = with_option_82();
    let mut client = test.relay.config.client_interfaces.remove(0);
    client.downstream_relays = true;
    test.relay.config.client_interfaces.insert(0, client);
    let theirs = options(&[53, 1, 1, 82, 3, 1, 1, 7, 255]);
    for giaddr in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(198, 51, 100, 77)] {
        let mut msg = message(1, &theirs);
        msg[24..28].copy_from_slice(&giaddr.octets());
        let sent = test.handle(&msg, from_client());
        msg[3] = 1;
        if giaddr.is_unspecified() {
            msg[24..28].copy_from_slice(&ETH1.octets());
        }
        let server = test.relay.config.servers[0];
        assert_eq!(sent, [Sent::Server(ETH1, server, msg)]);
    }
    assert_eq!(test.counters("eth1").option_82_omitted.load(Relaxed), 0);
    let mut answer = reply(ETH1, YIADDR);
    answer[236..236 + theirs.len()].copy_from_slice(&theirs);
    let sent = test.handle(&answer, from_server());
    let [Sent::Frame(3, _, packet)] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(packet[28..], answer);
    // from any other link it is still refused, or it could be taken for ours
    let meta = RxMeta {
        ifindex: 4,
        ..from_client()
    };
    assert_eq!(test.handle(&message(1, &theirs), meta), []);
    let dropped = test
        .counters("eth2")
        .dropped(DropReason::UntrustedRelayInfo);
    assert_eq!(dropped, 1);
}

/// Without the address the servers answer to, nothing is relayed. The subnet is always
/// the current one.
#[test]
fn changes_with_link_selection() {
    let mut test = with_option_82();
    let mut changed = interfaces();
    changed[0].v4 = vec!["192.0.2.3/24".parse().unwrap()];
    test.relay.update_interfaces(&changed);
    assert_eq!(test.handle(&discover(), from_client()), []);
    // it can be on any interface
    changed[2].v4.push("192.0.2.2/32".parse().unwrap());
    changed[1].v4 = vec!["198.51.100.1/16".parse().unwrap()];
    test.relay.update_interfaces(&changed);
    let sent = test.handle(&discover(), from_client());
    let [Sent::Server(UPSTREAM, _, msg)] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(msg[251..257], [5, 4, 198, 51, 0, 0]);
}

/// Without the settings for option 82, everything is as before they existed: requests
/// differ from what came in only in `hops` and `giaddr`, and replies in nothing.
#[test]
fn nothing_changes_without_option_82() {
    let mut test = Test::new(|config| config.servers.truncate(1));
    test.relay.config.client_interfaces[0].rate_limit = u32::MAX;
    let mut interfaces = interfaces();
    // what isn't read then
    interfaces.iter_mut().for_each(|iface| iface.mtu = None);
    test.relay.update_interfaces(&interfaces);
    let server = test.relay.config.servers[0];
    let mut random = Random(82);
    let (mut requests, mut replies) = (0, 0);
    for _ in 0..50_000 {
        let mut msg = [discover(), reply(ETH1, YIADDR)][random.below(2)].clone();
        for _ in 0..random.below(5) {
            let at = 236 + random.below(msg.len() - 236);
            msg[at] = [random.next() as u8, 82, 52, 255, 0][random.below(5)];
        }
        msg.resize(300 + random.below(2000), random.next() as u8);
        test.now += Duration::from_secs(1);
        if msg[0] == 1 {
            let sent = test.handle(&msg, from_client());
            msg[3] = 1;
            msg[24..28].copy_from_slice(&ETH1.octets());
            if !sent.is_empty() {
                assert_eq!(sent, [Sent::Server(ETH1, server, msg)]);
                requests += 1;
            }
        } else {
            let sent = test.handle(&msg, from_server());
            let [Sent::Frame(3, _, packet)] = &sent[..] else {
                panic!("{sent:?}");
            };
            assert_eq!(packet[28..], msg);
            replies += 1;
        }
    }
    assert!(requests > 5_000 && replies > 5_000, "{requests} {replies}");
    assert_eq!(test.counters("eth1").option_82_omitted.load(Relaxed), 0);
}

/// The route decides which upstream interface a message leaves by, so the smallest MTU
/// counts. One that isn't known counts too, but not that of an interface that is gone.
#[test]
fn mtu_of_several_upstream_interfaces() {
    let mut test = with_option_82();
    test.relay.config.upstream_interfaces.push("eth9".into());
    let mut mtu = |eth0: Option<u32>, eth9: Option<Option<u32>>| {
        let mut interfaces = interfaces();
        interfaces[0].mtu = eth0;
        if let Some(mtu) = eth9 {
            let mut other = interfaces[0].clone();
            (other.name, other.index, other.mtu) = ("eth9".into(), 9, mtu);
            other.v4.clear();
            interfaces.push(other);
        }
        test.relay.update_interfaces(&interfaces);
        let sent = test.handle(&discover(), from_client());
        let [Sent::Server(source, ..)] = &sent[..] else {
            panic!("{sent:?}");
        };
        *source == UPSTREAM
    };
    assert!(mtu(Some(1500), Some(Some(328))));
    assert!(!mtu(Some(1500), Some(Some(327))));
    assert!(!mtu(Some(327), Some(Some(1500))));
    assert!(!mtu(Some(1500), Some(None)));
    assert!(mtu(Some(1500), None));
}
