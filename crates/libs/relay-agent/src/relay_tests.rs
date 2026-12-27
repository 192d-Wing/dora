use std::{
    cell::RefCell,
    io,
    net::Ipv4Addr,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

use super::{Config, DropReason, InterfaceCounters, Network, Relay, RxMeta};
use crate::v4::tests::{config, from_client, from_server, interfaces, message, options, reply};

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
    fn new(edit: impl FnOnce(&mut Config)) -> Self {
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
    let mut test = Test::new(|config| config.v4.servers.truncate(1));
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
        config.v4.client_reply = crate::config::ClientReply::Broadcast;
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
        config.v4.servers.truncate(1);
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
        config.v4.servers.truncate(1);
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
    assert_eq!(test.relay.logged.len(), test.relay.counters().count());
    assert_eq!(test.relay.logged[0], 1);
}
