//! What `dora-relay` tells DHCPv6 servers about a client: Remote-ID (RFC 4649),
//! Subscriber-ID (RFC 4580) and the link-layer address (RFC 6939), which it has to learn
//! from the frames.
//!
//! See `common/relay_v6.rs` for the links. The tests need root and run themselves again
//! with sudo.
#[allow(dead_code)]
mod common;

use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    thread,
    time::{Duration, Instant},
};

use common::{
    relay::{NETNS, Port, RelayProcess, as_root, eventually, in_netns, mac_in, within},
    relay_v6::{
        CLIENTS, ENDS, LINK_1, LINK_2, LinksV6, UPSTREAM, Udp, add_link, configure, ip, run_in,
    },
};
use dora_core::dhcproto::{
    Decodable, Decoder,
    v6::{DhcpOption, RelayMessage},
};

type Mac = [u8; 6];

/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
const SERVER: &str = "2001:db8::1";
const CLIENT_1: &str = "fe80::c1";
const CLIENT_2: &str = "fe80::c2";
/// of the frames that the tests make up
const A: Mac = [2, 0, 0, 0, 0, 0xa];
const B: Mac = [2, 0, 0, 0, 0, 0xb];

/// Ends the threads that watch the flag, also if the test fails. Otherwise it would wait
/// for them for ever.
struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

fn relay_message(kind: u8, hops: u8, link: &str, peer: &str, options: &[Vec<u8>]) -> Vec<u8> {
    let (link, peer) = (ip(link).octets(), ip(peer).octets());
    [&[kind, hops][..], &link, &peer, &options.concat()].concat()
}

/// Option 79 for an Ethernet address
fn link_layer(mac: Mac) -> Vec<u8> {
    option(79, &[&[0, 1][..], &mac].concat())
}

fn solicit(xid: u32) -> Vec<u8> {
    [&[1], &xid.to_be_bytes()[1..], &[0, 8, 0, 2, 0, 0]].concat()
}

/// The transaction id of the message in a Relay-forward, and the address in option 79
fn relayed(server: &Udp, wait: Duration) -> Option<(u32, Option<Mac>)> {
    let payload = server.receive(wait, |_| true)?.payload;
    let msg = RelayMessage::decode(&mut Decoder::new(&payload)).unwrap();
    let mut xid = None;
    let mut mac = None;
    for option in msg.opts().iter() {
        match option {
            DhcpOption::RelayMsg(msg) => {
                xid = Some(u32::from_be_bytes([0, msg[1], msg[2], msg[3]]));
            }
            DhcpOption::Unknown(option) if u16::from(option.code()) == 79 => {
                assert_eq!(option.data()[..2], [0, 1]);
                mac = Some(option.data()[2..].try_into().unwrap());
            }
            _ => {}
        }
    }
    Some((xid.expect("a message"), mac))
}

/// A frame with a DHCPv6 message
struct Frame {
    to: Mac,
    from: Mac,
    /// what is between the addresses and the type
    tags: &'static [u8],
    destination: &'static str,
    /// the type of the first header after that of IPv6
    next: u8,
    /// extension headers, each already with the type of the next one
    extension: &'static [u8],
    port: u16,
    checksum_valid: bool,
    message: Vec<u8>,
}

impl Frame {
    fn new(from: Mac, message: Vec<u8>) -> Self {
        Self {
            to: [0x33, 0x33, 0, 1, 0, 2],
            from,
            tags: &[],
            destination: CLIENTS,
            next: 17,
            extension: &[],
            port: 547,
            checksum_valid: true,
            message,
        }
    }

    fn bytes(&self, source: &str) -> Vec<u8> {
        let addresses = [ip(source).octets(), ip(self.destination).octets()].concat();
        let udp_len = 8 + self.message.len() as u16;
        let udp = |checksum: u16| {
            [
                &546_u16.to_be_bytes()[..],
                &self.port.to_be_bytes(),
                &udp_len.to_be_bytes(),
                &checksum.to_be_bytes(),
                &self.message,
            ]
            .concat()
        };
        let summed = [&addresses[..], &[0, 0], &udp_len.to_be_bytes(), &[0, 17]].concat();
        let words = [&summed[..], &udp(0)].concat();
        let mut sum: u32 = words
            .chunks(2)
            .map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = match !(sum as u16) {
            0 => 0xffff,
            checksum => checksum,
        };
        let checksum = checksum ^ u16::from(!self.checksum_valid);
        let payload_len = udp_len + self.extension.len() as u16;
        [
            &self.to[..],
            &self.from,
            self.tags,
            &[0x86, 0xdd, 0x60, 0, 0, 0],
            &payload_len.to_be_bytes(),
            &[self.next, 1],
            &addresses,
            self.extension,
            &udp(checksum),
        ]
        .concat()
    }

    /// In two fragments. The first has all that identifies the message.
    fn fragments(&self, source: &str) -> [Vec<u8>; 2] {
        let whole = self.bytes(source);
        let (head, payload) = whole.split_at(54);
        let (first, second) = payload.split_at(16);
        // of 8 bytes: the next header, the offset with "more follow" in the last bit, the id
        [(first, 1), (second, 16)].map(|(part, offset)| {
            let mut frame = [head, &[17, 0, 0, offset, 0, 0, 0, 1], part].concat();
            frame[18..20].copy_from_slice(&(8 + part.len() as u16).to_be_bytes());
            frame[20] = 44;
            frame
        })
    }
}

/// T-id: the exact options, for what comes from clients, and only for that
#[test]
fn identity_options() {
    if !as_root("identity_options") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let relay = RelayProcess::start("relay_v6_identity.yaml", "relay_v6_identity");
    let client = Udp::open(ENDS, "relaycli1", 546);
    let other_link = Udp::open(ENDS, "relaycli2", 546);
    let downstream = Udp::open(ENDS, "relaycli1", 547);
    run_in(ENDS, "ip -6 addr add 2001:db8:1::77/64 dev relaycli1 nodad");
    let forwarded = |expected: Vec<u8>| {
        let request = server.receive(WAIT, |_| true).expect("the request");
        assert_eq!(request.payload, expected);
    };
    let msg = solicit(7);
    let port_7 = [
        option(18, b"relayc1"),
        option(37, b"\x00\x00\x7e\xd9port 7"),
        option(38, &[0, 0xff]),
        link_layer(mac_in(ENDS, "relaycli1")),
        option(9, &msg),
    ];

    client.send(CLIENT_1, CLIENTS, 547, &msg);
    forwarded(relay_message(12, 0, LINK_1, CLIENT_1, &port_7));
    let reply = relay_message(13, 0, LINK_1, CLIENT_1, &port_7);
    server.send(SERVER, UPSTREAM, 547, &reply);
    assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, msg);

    other_link.send(CLIENT_2, CLIENTS, 547, &msg);
    let options = [
        option(18, b"relayc2"),
        link_layer(mac_in(ENDS, "relaycli2")),
        option(9, &msg),
    ];
    forwarded(relay_message(12, 0, LINK_2, CLIENT_2, &options));

    // of a relay agent, and one that could have come through a router
    let forward = relay_message(12, 0, "::", "fe80::9", &[option(9, &msg)]);
    downstream.send(CLIENT_1, CLIENTS, 547, &forward);
    let options = [option(18, b"relayc1"), option(9, &forward)];
    forwarded(relay_message(12, 1, LINK_1, CLIENT_1, &options));
    let query = [&[20], &msg[1..]].concat();
    let global = "2001:db8:1::77";
    client.send(global, LINK_1, 547, &query);
    let mut options = port_7.to_vec();
    options.remove(3);
    options[3] = option(9, &query);
    forwarded(relay_message(12, 0, LINK_1, global, &options));
    // by unicast on the link
    client.send(CLIENT_1, "fe80::1", 547, &query);
    options.insert(3, link_layer(mac_in(ENDS, "relaycli1")));
    forwarded(relay_message(12, 0, LINK_1, CLIENT_1, &options));
    // an ADDR-REG-INFORM comes from the address that it registers (RFC 9686 §4.2.1)
    let inform = [&[36], &msg[1..]].concat();
    client.send(global, CLIENTS, 547, &inform);
    options[4] = option(9, &inform);
    forwarded(relay_message(12, 0, LINK_1, global, &options));
    // Leasequery and Reconfigure-Request aren't of a client
    for kind in [14, 18] {
        let msg = [&[kind], &msg[1..]].concat();
        client.send(CLIENT_1, CLIENTS, 547, &msg);
        let options = [option(18, b"relayc1"), option(9, &msg)];
        forwarded(relay_message(12, 0, LINK_1, CLIENT_1, &options));
    }

    let log = relay.stop();
    assert!(!log.contains("option_79_omitted"), "{log}");
}

/// Which frames count, so that nobody gets the address of another host, and a host on
/// another VLAN can't take a client's away.
#[test]
fn frames() {
    if !as_root("frames") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_frames");
    let port = within(ENDS, || Port::open("relaycli1"));
    // changes to a frame of B that is sent first, and to that of A; whose address the
    // message of A gets
    type Edit = fn(&mut Frame);
    let as_is: Edit = |_| {};
    let cases: [(&str, Option<Edit>, Edit, Option<Mac>); 12] = [
        ("alone", None, as_is, Some(A)),
        (
            "VLAN 5",
            Some(|f| f.tags = &[0x81, 0, 0, 5]),
            as_is,
            Some(A),
        ),
        (
            "VLAN 5 of a provider",
            Some(|f| f.tags = &[0x88, 0xa8, 0, 5]),
            as_is,
            Some(A),
        ),
        (
            "only a priority",
            None,
            |f| f.tags = &[0x81, 0, 0xe0, 0],
            Some(A),
        ),
        (
            "for another host",
            Some(|f| f.to = [2, 0, 0, 0, 0, 0x99]),
            as_is,
            Some(A),
        ),
        // the relay agent drops it, since this link has no `downstream_relays`
        (
            "a Relay-forward with the same id",
            Some(|f| f.message[0] = 12),
            as_is,
            Some(A),
        ),
        ("another port", Some(|f| f.port = 548), as_is, Some(A)),
        // it could also be the one that the message came with
        (
            "wrong checksum",
            Some(|f| f.checksum_valid = false),
            as_is,
            None,
        ),
        (
            "to another group",
            Some(|f| f.destination = "ff02::99"),
            as_is,
            Some(A),
        ),
        // not seen, but only for this message
        (
            "extension header",
            None,
            |f| (f.next, f.extension) = (0, &[17, 0, 1, 4, 0, 0, 0, 0]),
            None,
        ),
        (
            "a group as source",
            None,
            |f| f.from = [3, 0, 0, 0, 0, 1],
            None,
        ),
        ("alone again", None, as_is, Some(A)),
    ];
    for (xid, (name, first, second, expected)) in (1..).zip(cases) {
        if let Some(edit) = first {
            let mut frame = Frame::new(B, solicit(xid));
            edit(&mut frame);
            port.send_frame(&frame.bytes(CLIENT_1));
        }
        let mut frame = Frame::new(A, solicit(xid));
        second(&mut frame);
        // and once more, as a client does that gets no answer
        for _ in 0..2 {
            port.send_frame(&frame.bytes(CLIENT_1));
            assert_eq!(relayed(&server, WAIT), Some((xid, expected)), "{name}");
        }
    }
    let log = relay.stop();
    let counters = "requests=24 replies=0 send_errors=0 option_79_omitted=6 dropped=";
    assert!(log.contains(counters), "{log}");
}

/// The tap doesn't see a message in fragments or with extension headers. But another host can
/// send a frame that looks like its own, with a wrong checksum so that it makes no message.
/// That host's address must not be told.
#[test]
fn extension_headers_and_fragments() {
    if !as_root("extension_headers_and_fragments") {
        return;
    }
    // 1192 bytes: 5 options that a receiver skips. The kernel hands over all of them.
    let long = [
        vec![17, 148],
        [&[0x1e, 236][..], &[0; 236]].concat().repeat(5),
    ];
    // the others have only padding in them
    let cases: [(&str, u8, &'static [u8]); 8] = [
        ("long destination options", 60, long.concat().leak()),
        ("hop-by-hop options", 0, &[17, 0, 1, 4, 0, 0, 0, 0]),
        ("destination options", 60, &[17, 0, 1, 4, 0, 0, 0, 0]),
        ("a routing header", 43, &[17, 0, 0, 0, 0, 0, 0, 0]),
        ("the only fragment", 44, &[17, 0, 0, 0, 0, 0, 0, 2]),
        (
            "options after the only fragment",
            44,
            &[60, 0, 0, 0, 0, 0, 0, 3, 17, 0, 1, 4, 0, 0, 0, 0],
        ),
        (
            "options before the only fragment",
            60,
            &[44, 0, 1, 4, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 4],
        ),
        (
            "three headers with a routing header",
            0,
            &[
                60, 0, 1, 4, 0, 0, 0, 0, 43, 0, 1, 4, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
    ];
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_extended");
    let port = within(ENDS, || Port::open("relaycli1"));
    let relay_mac = mac_in(NETNS, "relayc1");
    let frame = |from, xid, unicast| {
        let mut frame = Frame::new(from, solicit(xid));
        if unicast {
            // a client may send only new types so (RFC 9915 §16)
            frame.message[0] = 20;
            (frame.to, frame.destination) = (relay_mac, "fe80::1");
        }
        frame
    };
    let forge = |xid, unicast| {
        let mut frame = frame(B, xid, unicast);
        frame.checksum_valid = false;
        port.send_frame(&frame.bytes(CLIENT_1));
    };
    let with_unicast = cases.iter().flat_map(|case| [(case, false), (case, true)]);
    // the kernel drops multicast with a routing header
    let sent = with_unicast.filter(|((name, ..), unicast)| *unicast || !name.contains("routing"));
    let mut wrong = Vec::new();
    for (xid, (&(name, next, extension), unicast)) in (1..).zip(sent) {
        forge(xid, unicast);
        let mut frame = frame(A, xid, unicast);
        (frame.next, frame.extension) = (next, extension);
        port.send_frame(&frame.bytes(CLIENT_1));
        match relayed(&server, WAIT) {
            Some((id, None)) if id == xid => {}
            other => wrong.push((name, unicast, other)),
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
    forge(100, false);
    for fragment in Frame::new(A, solicit(100)).fragments(CLIENT_1) {
        port.send_frame(&fragment);
    }
    assert_eq!(relayed(&server, WAIT), Some((100, None)), "fragments");
    // the forged frame would have been believed
    forge(101, false);
    port.send_frame(&Frame::new(B, solicit(101)).bytes(CLIENT_1));
    assert_eq!(relayed(&server, WAIT), Some((101, Some(B))));

    let log = relay.stop();
    assert!(log.contains("option_79_omitted=15 "), "{log}");
}

/// How often the address is missing for ordinary clients, with the processors busy too: the
/// frame has to be here before its message. In bursts, and in all as many as the default
/// `rate_limit` allows.
#[test]
fn no_address_is_missing() {
    const MESSAGES: u32 = 10_000;
    if !as_root("no_address_is_missing") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let relay = RelayProcess::start("relay_v6_identity.yaml", "relay_v6_race");
    let port = within(ENDS, || Port::open("relaycli2"));
    let done = AtomicBool::new(false);
    let received: Vec<_> = thread::scope(|scope| {
        let _done = SetOnDrop(&done);
        for _ in 0..thread::available_parallelism().unwrap().get() {
            scope.spawn(|| {
                while !done.load(Relaxed) {
                    std::hint::spin_loop();
                }
            });
        }
        let start = Instant::now();
        let received = (0..MESSAGES).step_by(20).flat_map(|first| {
            let due = start + Duration::from_millis(first.into());
            thread::sleep(due.saturating_duration_since(Instant::now()));
            for xid in first..first + 20 {
                let [_, _, a, b] = xid.to_be_bytes();
                let frame = Frame::new([2, 0, 0, 1, a, b], solicit(xid));
                port.send_frame(&frame.bytes(&format!("fe80::1:{xid:x}")));
            }
            // in any order: this thread can move to another processor meanwhile
            (0..20)
                .map_while(|_| relayed(&server, WAIT))
                .collect::<Vec<_>>()
        });
        received.collect()
    });
    let mut missing = Vec::new();
    let mut xids = HashSet::new();
    for (xid, mac) in received {
        let [_, _, a, b] = xid.to_be_bytes();
        match mac {
            None => missing.push(xid),
            Some(mac) => assert_eq!(mac, [2, 0, 0, 1, a, b]),
        }
        xids.insert(xid);
    }
    assert_eq!(xids.len(), MESSAGES as usize);
    println!(
        "option 79 was missing in {} of {MESSAGES} messages: {missing:?}",
        missing.len()
    );
    assert!(missing.is_empty(), "{}", relay.log());
    relay.stop();
}

/// Frames that can't become a message for the relay agent change nothing, however many there
/// are. The kernel only sees later that a checksum is wrong: such frames take room, but only
/// very many keep the address away, and not for long.
#[test]
fn frames_without_a_message() {
    if !as_root("frames_without_a_message") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_lost_frames");
    let port = within(ENDS, || Port::open("relaycli1"));
    let send = |count: u32, edit: fn(&mut Frame)| {
        for xid in 1000..1000 + count {
            let mut frame = Frame::new(B, solicit(xid));
            edit(&mut frame);
            port.send_frame(&frame.bytes(CLIENT_1));
        }
    };
    let relayed_from_a = |xid| {
        port.send_frame(&Frame::new(A, solicit(xid)).bytes(CLIENT_1));
        relayed(&server, WAIT)
    };
    let refused: [fn(&mut Frame); 4] = [
        |f| f.destination = "ff02::99",
        // routed, or for a host that doesn't exist
        |f| f.destination = "2001:db8:1::99",
        // of this host, but not on this link
        |f| (f.destination, f.checksum_valid) = ("2001:db8:2::1", false),
        // too short for a message
        |f| {
            f.message.truncate(3);
            f.checksum_valid = false;
        },
    ];
    for (xid, edit) in (1..).zip(refused) {
        send(5000, edit);
        assert_eq!(relayed_from_a(xid), Some((xid, Some(A))));
    }

    // 500 a second, in all many more than there is room for
    let wrong_checksum: fn(&mut Frame) = |f| f.checksum_valid = false;
    for xid in 10..40 {
        send(50, wrong_checksum);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(relayed_from_a(xid), Some((xid, Some(A))));
    }
    thread::sleep(Duration::from_millis(1100));

    // B's frame with the id of the message is kept, A's is lost
    send(3000, wrong_checksum);
    assert_eq!(relayed_from_a(1000), Some((1000, None)));
    // after two seconds, and up to two looks, all is well
    thread::sleep(Duration::from_millis(2700));
    assert_eq!(relayed_from_a(50), Some((50, Some(A))));
    relay.stop();
}

/// A tunnel has no link-layer addresses, and its entry in the list of the kernel looks
/// different. It is found, and its clients are relayed without option 79.
#[test]
fn an_interface_without_link_layer_addresses() {
    if !as_root("an_interface_without_link_layer_addresses") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    in_netns("ip link del relayc1");
    in_netns("ip tuntap add dev relayc1 mode tun");
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_tun");
    // the other one still works
    let port = within(ENDS, || Port::open("relaycli2"));
    port.send_frame(&Frame::new(A, solicit(1)).bytes(CLIENT_2));
    assert_eq!(relayed(&server, WAIT), Some((1, Some(A))));
    let log = relay.stop();
    assert!(!log.contains("no interface"), "{log}");
}

/// Somebody sends frames as fast as possible that look like those of a client. On their
/// own link, that client can lose the option, but never gets a wrong one, and is relayed.
/// The other link doesn't notice.
#[test]
fn a_flood() {
    const MESSAGES: u32 = 200;
    if !as_root("a_flood") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_flood");
    let (flooded, quiet) = within(ENDS, || (Port::open("relaycli1"), Port::open("relaycli2")));
    let done = AtomicBool::new(false);
    let sent = AtomicU64::new(0);
    let mut without = 0;
    thread::scope(|scope| {
        let _done = SetOnDrop(&done);
        scope.spawn(|| {
            let flood = within(ENDS, || Port::open("relaycli1"));
            // With a wrong checksum, or the messages would fill the receive buffer of all
            // links. The tap gets them.
            let frames: Vec<_> = (0..MESSAGES)
                .map(|xid| {
                    let mut frame = Frame::new(B, solicit(xid));
                    frame.checksum_valid = false;
                    frame.bytes(CLIENT_1)
                })
                .collect();
            while !done.load(Relaxed) {
                frames.iter().for_each(|frame| flood.send_frame(frame));
                sent.fetch_add(MESSAGES.into(), Relaxed);
            }
        });
        assert!(eventually(|| sent.load(Relaxed) > 10_000));
        for xid in 0..MESSAGES {
            quiet.send_frame(&Frame::new(A, solicit(xid)).bytes(CLIENT_2));
            assert_eq!(relayed(&server, WAIT), Some((xid, Some(A))));
            flooded.send_frame(&Frame::new(A, solicit(xid)).bytes(CLIENT_1));
            let (relayed_xid, mac) = relayed(&server, WAIT).expect("the request");
            assert_eq!(relayed_xid, xid);
            assert_ne!(mac, Some(B));
            without += u32::from(mac.is_none());
            thread::sleep(Duration::from_millis(10));
        }
    });
    println!(
        "{} frames; {without} of {MESSAGES} messages without option 79",
        sent.load(Relaxed)
    );
    let log = relay.stop();
    let counters =
        format!("interface=relayc2 requests={MESSAGES} replies=0 send_errors=0 dropped=");
    assert!(log.contains(&counters), "{log}");

    // it is over soon after
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_after_flood");
    for _ in 0..5000 {
        let mut frame = Frame::new(B, solicit(1));
        frame.checksum_valid = false;
        flooded.send_frame(&frame.bytes(CLIENT_1));
    }
    let start = Instant::now();
    let mut xid = 1000;
    let recovered = std::iter::repeat_with(|| {
        xid += 1;
        thread::sleep(Duration::from_millis(50));
        flooded.send_frame(&Frame::new(A, solicit(xid)).bytes(CLIENT_1));
        relayed(&server, WAIT).expect("the request").1
    });
    assert_eq!(recovered.take(200).find(Option::is_some), Some(Some(A)));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    relay.stop();
}

/// An interface that is removed and comes back, also with the same index, and one that was
/// down for a while
#[test]
fn an_interface_comes_back() {
    if !as_root("an_interface_comes_back") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER]);
    let replace = |index: u32| {
        run_in(ENDS, "ip link del relaycli1");
        in_netns(&format!(
            "ip link add relayc1 index {index} type veth peer name relaycli1 netns {ENDS}"
        ));
        configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
        configure(ENDS, "relaycli1", &["fe80::c1/64"]);
    };
    replace(4000);
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_tap_returns");
    let ask = |to, msg: &[u8]| {
        let client = Udp::open(ENDS, "relaycli1", 546);
        client.send(CLIENT_1, to, 547, msg);
        relayed(&server, Duration::from_millis(100))
    };
    let works = || {
        let mac = mac_in(ENDS, "relaycli1");
        ask(CLIENTS, &solicit(5)) == Some((5, Some(mac)))
    };
    assert!(works());
    for index in [4000, 4001] {
        replace(index);
        // A message can have been there before the tap, so at first there is no address.
        // This one can only arrive after the tap was opened.
        let mut answers = std::iter::repeat_with(|| ask(CLIENTS, &solicit(5))).take(200);
        assert_eq!(answers.find_map(|answer| answer), Some((5, None)));
        assert!(eventually(works), "{index}: {}", relay.log());
    }
    in_netns("ip link set relayc1 down");
    in_netns("ip link set relayc1 up");
    for address in ["2001:db8:1::1/64", "fe80::1/64"] {
        // removed with the link, unless `keep_addr_on_down` is set
        in_netns(&format!("ip -6 addr replace {address} dev relayc1 nodad"));
    }
    assert!(eventually(works), "{}", relay.log());

    // Another link-local address. Messages to it are seen too.
    in_netns("ip -6 addr del fe80::1/64 dev relayc1");
    in_netns("ip -6 addr add fe80::2/64 dev relayc1 nodad");
    let query = [&[20], &solicit(6)[1..]].concat();
    let mac = mac_in(ENDS, "relaycli1");
    let works = || ask("fe80::2", &query) == Some((6, Some(mac)));
    assert!(eventually(works), "{}", relay.log());

    // gone, and another one with a new name in its place: nothing is left open for it
    run_in(ENDS, "ip link del relaycli1");
    let taps = || {
        in_netns("ss -0Hanl")
            .lines()
            .filter(|l| l.contains("relayc"))
            .count()
    };
    assert!(eventually(|| taps() == 1), "{}", in_netns("ss -0Hanl"));
    add_link((ENDS, "relaycli1"), (NETNS, "relayc1"));
    let log = relay.stop();
    assert!(!log.contains("can't see link-layer addresses"), "{log}");
}

/// An interface comes back, and no packet socket can be opened for it. Its clients are
/// relayed without the option, with one warning, until it works again. The other link has
/// the option all the time.
#[test]
fn a_tap_that_can_be_opened_later() {
    if !as_root("a_tap_that_can_be_opened_later") {
        return;
    }
    let links = LinksV6::new();
    // The filter counts against this limit, see `a_group_that_cannot_be_joined`.
    if !in_netns("ls /proc/sys/net/core").contains("optmem_max") {
        eprintln!("skipped: needs a kernel with net.core.optmem_max for each namespace");
        return;
    }
    let server = links.fake_servers(&[SERVER]);
    let mut relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_v6_tap_later");
    let mac_of = |name, source, xid| {
        let port = within(ENDS, || Port::open(name));
        port.send_frame(&Frame::new(A, solicit(xid)).bytes(source));
        relayed(&server, Duration::from_millis(200))
    };
    // enough for the few groups of the UDP socket (56 bytes each), not for the filter (over 600)
    in_netns("sysctl -qw net.core.optmem_max=400");
    run_in(ENDS, "ip link del relaycli1");
    add_link((ENDS, "relaycli1"), (NETNS, "relayc1"));
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    configure(ENDS, "relaycli1", &["fe80::c1/64"]);
    relay.wait_for_log("can't see link-layer addresses, so option 79 is missing interface=relayc1");
    let relayed_without = || mac_of("relaycli1", CLIENT_1, 1) == Some((1, None));
    assert!(eventually(relayed_without), "{}", relay.log());
    assert_eq!(mac_of("relaycli2", CLIENT_2, 2), Some((2, Some(A))));
    // it looks again after 5 seconds
    thread::sleep(Duration::from_secs(6));
    assert_eq!(mac_of("relaycli1", CLIENT_1, 3), Some((3, None)));

    in_netns("sysctl -qw net.core.optmem_max=131072");
    let works = || mac_of("relaycli1", CLIENT_1, 4) == Some((4, Some(A)));
    assert!(eventually(works), "{}", relay.log());
    let log = relay.stop();
    assert_eq!(
        log.matches("can't see link-layer addresses").count(),
        1,
        "{log}"
    );
}
