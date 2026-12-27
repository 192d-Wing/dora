use std::net::Ipv4Addr;

use dhcproto::{
    Decodable, Decoder,
    v4::{self as proto, relay::RelayAgentInformation},
};

use super::{
    BOOTREPLY, BOOTREQUEST, CHADDR, CLIENT_PORT, ClientReply, Delivery, DropReason, END, FILE,
    FLAG_BROADCAST, FLAGS, GIADDR, HEADER, HLEN, HOPS, HTYPE, HostAddresses, MAGIC_COOKIE,
    MIN_MESSAGE, OP, OVERLOAD, Origin, PAD, RELAY_INFO, Reply, RxMeta, SERVER_PORT, SNAME, V4,
    YIADDR, forward_reply, forward_request,
};
use crate::{Config, iface::Interface};

const GIADDR_1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const GIADDR_2: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const YIADDR_1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const DOWNSTREAM: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

pub(crate) fn interfaces() -> Vec<Interface> {
    [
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
    .collect()
}

pub(crate) fn config() -> V4 {
    let yaml = "
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
    - address: 192.0.2.11
      reply_from: [192.0.2.128/25]
client_interfaces:
  - name: eth1
    v4: {}
  - name: eth2
    v4: {}
";
    Config::new(yaml, &interfaces()).unwrap().v4.unwrap()
}

/// A message with the given options field. All fixed fields are different from
/// zero where that has no meaning to the relay.
pub(crate) fn message(op: u8, options: &[u8]) -> Vec<u8> {
    let mut msg = vec![op, 1, 6, 0, 0xde, 0xad, 0xbe, 0xef, 0, 9, 0, 0];
    msg.extend([0; 16]); // ciaddr to giaddr
    msg.extend(MAC);
    msg.extend([0xee; 10]); // the rest of chaddr
    msg.extend([b's'; 64]);
    msg.extend([b'f'; 128]);
    msg.extend(options);
    msg.resize(msg.len().max(MIN_MESSAGE), 0);
    msg
}

pub(crate) fn options(options: &[u8]) -> Vec<u8> {
    [&MAGIC_COOKIE, options].concat()
}

pub(crate) fn discover() -> Vec<u8> {
    message(BOOTREQUEST, &options(&[53, 1, 1, END]))
}

pub(crate) fn reply(giaddr: Ipv4Addr, yiaddr: Ipv4Addr) -> Vec<u8> {
    let mut msg = message(BOOTREPLY, &options(&[53, 1, 2, END]));
    msg[GIADDR..GIADDR + 4].copy_from_slice(&giaddr.octets());
    msg[YIADDR..YIADDR + 4].copy_from_slice(&yiaddr.octets());
    msg
}

pub(crate) fn from_client() -> RxMeta {
    RxMeta {
        ifindex: 3,
        source: Ipv4Addr::UNSPECIFIED,
        source_port: CLIENT_PORT,
        destination: Ipv4Addr::BROADCAST,
        truncated: false,
    }
}

pub(crate) fn from_server() -> RxMeta {
    RxMeta {
        ifindex: 2,
        source: SERVER,
        source_port: SERVER_PORT,
        destination: GIADDR_1,
        truncated: false,
    }
}

fn request_with(
    msg: &[u8],
    edit: impl FnOnce(&mut V4),
    meta: RxMeta,
) -> Result<Vec<u8>, DropReason> {
    let mut config = config();
    edit(&mut config);
    let mut buf = msg.to_vec();
    let host = HostAddresses::new(&interfaces());
    let result = forward_request(
        &mut buf,
        &meta,
        &config.client_interfaces[0],
        &config,
        &host,
    );
    match result {
        Ok(_) => Ok(buf),
        Err(reason) => {
            assert_eq!(buf, msg, "a dropped message was changed");
            Err(reason)
        }
    }
}

fn request(msg: &[u8]) -> Result<Vec<u8>, DropReason> {
    request_with(msg, |_| {}, from_client())
}

/// The same with `downstream_relays`.
fn trusted(msg: &[u8]) -> Result<Vec<u8>, DropReason> {
    request_with(
        msg,
        |config| config.client_interfaces[0].downstream_relays = true,
        from_client(),
    )
}

fn short(config: &mut V4) {
    config.accept_short_messages = true;
}

fn reply_with(msg: &[u8], edit: impl FnOnce(&mut V4), meta: RxMeta) -> Result<Reply, DropReason> {
    let mut config = config();
    edit(&mut config);
    forward_reply(msg, &meta, &config, &HostAddresses::new(&interfaces()))
}

fn deliver(msg: &[u8]) -> Result<Reply, DropReason> {
    reply_with(msg, |_| {}, from_server())
}

const UNICAST: Reply = Reply {
    client: 0,
    delivery: Delivery::Unicast {
        yiaddr: YIADDR_1,
        chaddr: MAC,
    },
};
const BROADCAST: Reply = Reply {
    client: 0,
    delivery: Delivery::Broadcast,
};

/// T-v4-1: only `hops` and `giaddr` change, whatever the options look like
#[test]
fn request_keeps_every_other_byte() {
    let overloaded = {
        let mut msg = message(BOOTREQUEST, &options(&[52, 1, 3, 53, 1, 1, END]));
        msg[FILE..FILE + 6].copy_from_slice(&[12, 2, b'h', b'i', END, 0]);
        msg[SNAME..SNAME + 5].copy_from_slice(&[15, 1, b'x', END, 7]);
        msg
    };
    let mut long = options(&[53, 1, 1]);
    for _ in 0..20 {
        long.extend([224, 200]);
        long.extend([0xab; 200]);
    }
    long.push(END);
    for (name, msg) in [
        ("plain", discover()),
        (
            "out of order, repeated, unknown, padded",
            message(
                BOOTREQUEST,
                &options(&[
                    250, 2, 1, 2, 0, 0, 53, 1, 1, 12, 1, b'a', 12, 1, b'b', 224, 0, END, 9, 9, 9,
                ]),
            ),
        ),
        ("overloaded", overloaded),
        // RFC 3046 §2.1: "before 'End Option' 255, if present"
        ("no End", {
            let mut msg = message(BOOTREQUEST, &options(&[53, 1, 1]));
            msg.truncate(MIN_MESSAGE);
            msg
        }),
        (
            "BOOTP without a cookie",
            message(BOOTREQUEST, &[82, 200, 1]),
        ),
        ("far above 300 bytes", message(BOOTREQUEST, &long)),
    ] {
        let mut expected = msg.clone();
        expected[HOPS] = 1;
        expected[GIADDR..GIADDR + 4].copy_from_slice(&GIADDR_1.octets());
        assert_eq!(request(&msg), Ok(expected), "{name}");
    }
}

/// as another implementation reads it
#[test]
fn request_seen_by_the_codec() {
    let bytes = request(&discover()).unwrap();
    let msg = proto::Message::decode(&mut Decoder::new(&bytes)).unwrap();
    assert_eq!(msg.giaddr(), GIADDR_1);
    assert_eq!(msg.hops(), 1);
    assert_eq!(msg.xid(), 0xdead_beef);
    assert_eq!(msg.chaddr(), MAC);
    assert!(msg.opts().has_msg_type(proto::MessageType::Discover));
}

/// T-v4-2
#[test]
fn length() {
    let msg = discover();
    assert_eq!(msg.len(), 300);
    assert!(request(&msg).is_ok());
    assert_eq!(request(&msg[..299]), Err(DropReason::TooShort));
    assert!(request_with(&msg[..299], short, from_client()).is_ok());

    for len in 0..msg.len() {
        assert_eq!(request(&msg[..len]), Err(DropReason::TooShort));

        let result = request_with(&msg[..len], short, from_client());
        match len {
            0..236 => assert_eq!(result, Err(DropReason::TooShort)),
            // cut within option 53
            241 | 242 => assert_eq!(result, Err(DropReason::BadOptions)),
            _ => assert_eq!(result.unwrap().len(), len),
        }
    }
}

/// Replies need the fixed fields only, whatever `accept_short_messages` is. 259
/// bytes is a DHCPNAK with server identifier and client identifier, not padded.
#[test]
fn length_of_replies() {
    let answer = reply(GIADDR_1, YIADDR_1);
    for (len, expected) in [
        (0, Err(DropReason::TooShort)),
        (235, Err(DropReason::TooShort)),
        (236, Ok(UNICAST)),
        (259, Ok(UNICAST)),
        (299, Ok(UNICAST)),
        (300, Ok(UNICAST)),
    ] {
        assert_eq!(deliver(&answer[..len]), expected, "{len}");
        let result = reply_with(&answer[..len], short, from_server());
        assert_eq!(result, expected, "{len}, accept_short_messages");
    }
}

/// T-v4-2
#[test]
fn header() {
    let with = |at: usize, value: u8| {
        let mut msg = discover();
        msg[at] = value;
        request(&msg)
    };
    assert_eq!(with(OP, BOOTREPLY), Err(DropReason::ReplyFromClientLink));
    for op in [0, 3, 255] {
        assert_eq!(with(OP, op), Err(DropReason::BadOpcode));
    }
    // RFC 4390 clients have no hardware address in the message
    for hlen in [0, 6, 16] {
        assert!(with(HLEN, hlen).is_ok());
    }
    for hlen in [17, 255] {
        assert_eq!(with(HLEN, hlen), Err(DropReason::BadHlen));
    }

    let with = |at: usize, value: u8| {
        let mut msg = reply(GIADDR_1, YIADDR_1);
        msg[at] = value;
        deliver(&msg)
    };
    for op in [0, BOOTREQUEST, 3, 255] {
        assert_eq!(with(OP, op), Err(DropReason::BadOpcode));
    }
    for hlen in [17, 255] {
        assert_eq!(with(HLEN, hlen), Err(DropReason::BadHlen));
    }
}

/// T-v4-2
#[test]
fn malformed_options() {
    for bad in [
        // past the end of the message
        &[53, 1, 1, 12, 255][..],
        &[53, 1, 1, 82, 255],
        // option 52 says that `file`, which is full of 'f', holds options
        &[52, 1, 1, END],
        // the same for `sname`
        &[52, 1, 2, END],
        &[52, 1, 1, 52, 1, 2, END],
    ] {
        let msg = message(BOOTREQUEST, &options(bad));
        assert_eq!(request(&msg), Err(DropReason::BadOptions), "{bad:?}");
        assert_eq!(trusted(&msg), Err(DropReason::BadOptions), "{bad:?}");
    }
    // a lone code as the last byte
    let mut msg = message(BOOTREQUEST, &options(&[]));
    *msg.last_mut().unwrap() = 12;
    assert_eq!(request(&msg), Err(DropReason::BadOptions));
    // what follows End isn't looked at, nor are fields without option 52
    assert!(request(&message(BOOTREQUEST, &options(&[END, 82, 255]))).is_ok());
}

/// T-v4-3
#[test]
fn already_relayed() {
    let with = |giaddr: Ipv4Addr| {
        // with an option 82, as a relay agent adds it
        let mut msg = message(BOOTREQUEST, &options(&[53, 1, 1, 82, 3, 1, 1, 7, END]));
        msg[HOPS] = 2;
        msg[GIADDR..GIADDR + 4].copy_from_slice(&giaddr.octets());
        msg
    };
    let msg = with(DOWNSTREAM);
    assert_eq!(request(&msg), Err(DropReason::AlreadyRelayed));
    let mut expected = msg.clone();
    expected[HOPS] = 3;
    assert_eq!(trusted(&msg), Ok(expected), "only `hops` changes");

    // ours, on this link and on others (RFC 3046 §2.1.1)
    for addr in [GIADDR_1, GIADDR_2, Ipv4Addr::new(192, 0, 2, 2)] {
        assert_eq!(request(&with(addr)), Err(DropReason::GiaddrIsOurs));
        assert_eq!(trusted(&with(addr)), Err(DropReason::GiaddrIsOurs));
    }
    for addr in [
        "255.255.255.255",
        "198.51.100.255",
        "224.0.0.1",
        "127.0.0.1",
        "0.0.0.1",
    ] {
        let msg = with(addr.parse().unwrap());
        assert_eq!(request(&msg), Err(DropReason::AlreadyRelayed));
        assert_eq!(trusted(&msg), Err(DropReason::BadGiaddr), "{addr}");
    }
}

/// Option 82 with `giaddr` 0, in the open or hidden (RFC 3046 §2.1)
#[test]
fn relay_info_from_a_client() {
    let in_field = |at: usize, overload: u8| {
        let mut msg = message(BOOTREQUEST, &options(&[53, 1, 1, 52, 1, overload, END]));
        msg[SNAME..HEADER].fill(0);
        msg[at..at + 5].copy_from_slice(&[RELAY_INFO, 3, 1, 1, 7]);
        msg
    };
    let odd_overload = |at: usize, main: &[u8]| {
        let mut msg = message(BOOTREQUEST, &options(&[main, &[END]].concat()));
        msg[SNAME..HEADER].fill(0);
        msg[at..at + 5].copy_from_slice(&[RELAY_INFO, 3, 1, 1, 7]);
        msg
    };
    let main = message(BOOTREQUEST, &options(&[82, 3, 1, 1, 7, 53, 1, 1, END]));
    for (name, msg) in [
        ("main", main),
        ("empty", message(BOOTREQUEST, &options(&[82, 0, END]))),
        ("file", in_field(FILE, 1)),
        ("sname", in_field(SNAME, 2)),
        ("sname, both", in_field(SNAME, 3)),
        // values that servers may read differently
        ("file, 0", in_field(FILE, 0)),
        ("sname, 0", in_field(SNAME, 0)),
        ("file, 4", in_field(FILE, 4)),
        ("sname, 5", in_field(SNAME, 5)),
        ("file, 254", in_field(FILE, 254)),
        ("two bytes", odd_overload(FILE, &[52, 2, 2, 0])),
        ("no bytes", odd_overload(SNAME, &[52, 0])),
        ("twice", odd_overload(SNAME, &[52, 1, 1, 0, 52, 1, 2])),
        // `file` names `sname`, where only the first option 52 counts
        ("nested", {
            let mut msg = odd_overload(SNAME, &[52, 1, 1]);
            msg[FILE..FILE + 3].copy_from_slice(&[52, 1, 2]);
            msg
        }),
    ] {
        assert_eq!(request(&msg), Err(DropReason::UntrustedRelayInfo), "{name}");
        // from a trusted link it stays, and giaddr is set
        let mut expected = msg.clone();
        expected[HOPS] = 1;
        expected[GIADDR..GIADDR + 4].copy_from_slice(&GIADDR_1.octets());
        assert_eq!(trusted(&msg), Ok(expected), "{name}");
    }
    // a field that option 52 doesn't name is a name: "Rack1", or without option 52
    for (at, overload) in [(SNAME, 1), (FILE, 2)] {
        let mut msg = in_field(at, overload);
        msg[at..at + 5].copy_from_slice(b"Rack1");
        assert!(request(&msg).is_ok(), "{overload}");
        // the codec of dora's servers sees no options in it either
        assert!(request(&in_field(at, overload)).is_ok(), "{overload}");
        let msg = proto::Message::decode(&mut Decoder::new(&msg)).unwrap();
        let found = msg.opts().get(proto::OptionCode::RelayAgentInformation);
        assert_eq!(found, None);
    }
    let mut msg = discover();
    msg[FILE..FILE + 5].copy_from_slice(b"R\x03abc");
    assert!(request(&msg).is_ok());

    // The codec that dora's servers use must find nothing that was missed here.
    let msg = in_field(FILE, 1);
    let decoded = proto::Message::decode(&mut Decoder::new(&msg)).unwrap();
    let found = decoded.opts().get(proto::OptionCode::RelayAgentInformation);
    let Some(proto::DhcpOption::RelayAgentInformation(info)) = found else {
        panic!("{found:?}");
    };
    assert_ne!(info, &RelayAgentInformation::default());
}

/// T-loop
#[test]
fn hops() {
    let with = |max: u8, hops: u8| {
        let mut msg = discover();
        msg[HOPS] = hops;
        request_with(&msg, |config| config.max_hops = max, from_client()).map(|msg| msg[HOPS])
    };
    assert_eq!(with(4, 4), Ok(5));
    assert_eq!(with(4, 5), Err(DropReason::TooManyHops));
    assert_eq!(with(1, 1), Ok(2));
    assert_eq!(with(1, 2), Err(DropReason::TooManyHops));
    assert_eq!(with(16, 16), Ok(17));
    assert_eq!(with(16, 17), Err(DropReason::TooManyHops));
    assert_eq!(with(16, 255), Err(DropReason::TooManyHops));
}

#[test]
fn destination() {
    for to in [
        "255.255.255.255",
        "198.51.100.255",
        "198.51.100.1",
        "192.0.2.2",
    ] {
        let destination = to.parse().unwrap();
        let meta = RxMeta {
            destination,
            source: DOWNSTREAM,
            ..from_client()
        };
        assert!(request_with(&discover(), |_| {}, meta).is_ok(), "{to}");
    }
    for to in ["198.51.100.2", "224.0.0.1", "0.0.0.0"] {
        let destination = to.parse().unwrap();
        let meta = RxMeta {
            destination,
            ..from_client()
        };
        let result = request_with(&discover(), |_| {}, meta);
        assert_eq!(result, Err(DropReason::BadDestination), "{to}");
        let meta = RxMeta {
            destination,
            ..from_server()
        };
        let result = reply_with(&reply(GIADDR_1, YIADDR_1), |_| {}, meta);
        assert_eq!(result, Err(DropReason::BadDestination), "{to}");
    }
}

/// T-v4-4: the delivery table
#[test]
fn reply_delivery() {
    let plain = reply(GIADDR_1, YIADDR_1);
    let with = |at: usize, value: u8| {
        let mut msg = plain.clone();
        msg[at] = value;
        msg
    };
    assert_eq!(deliver(&plain), Ok(UNICAST));
    // the other bits of `flags` are ignored (RFC 1542 §2.2)
    assert_eq!(deliver(&with(FLAGS, 0x7f)), Ok(UNICAST));
    assert_eq!(deliver(&with(FLAGS + 1, 0xff)), Ok(UNICAST));

    assert_eq!(deliver(&with(FLAGS, 0x80)), Ok(BROADCAST));
    assert_eq!(deliver(&with(HTYPE, 6)), Ok(BROADCAST));
    assert_eq!(deliver(&with(HLEN, 0)), Ok(BROADCAST));
    assert_eq!(deliver(&with(HLEN, 16)), Ok(BROADCAST));
    let no_address = reply(GIADDR_1, Ipv4Addr::UNSPECIFIED);
    assert_eq!(deliver(&no_address), Ok(BROADCAST));
    let result = reply_with(
        &plain,
        |config| config.client_reply = ClientReply::Broadcast,
        from_server(),
    );
    assert_eq!(result, Ok(BROADCAST));
}

#[test]
fn reply_to_an_impossible_client() {
    for yiaddr in [
        "224.0.0.1",
        "127.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "0.0.0.9",
        // ours, and the broadcast address of a link
        "198.51.100.1",
        "192.0.2.2",
        "198.51.100.255",
    ] {
        let mut msg = reply(GIADDR_1, yiaddr.parse().unwrap());
        assert_eq!(deliver(&msg), Err(DropReason::BadClientAddress), "{yiaddr}");
        msg[FLAGS] = FLAG_BROADCAST;
        assert_eq!(deliver(&msg), Err(DropReason::BadClientAddress), "{yiaddr}");
    }
    for chaddr in [[0; 6], [0xff; 6], [1, 0, 0x5e, 0, 0, 1]] {
        let mut msg = reply(GIADDR_1, YIADDR_1);
        msg[CHADDR..CHADDR + 6].copy_from_slice(&chaddr);
        assert_eq!(deliver(&msg), Err(DropReason::BadClientAddress));
    }
}

/// T-v4-5
#[test]
fn reply_belongs_to_one_interface() {
    let second = deliver(&reply(GIADDR_2, Ipv4Addr::new(203, 0, 113, 9))).unwrap();
    assert_eq!(second.client, 1);
    // the upstream address is ours, but not that of a client interface
    for giaddr in ["0.0.0.0", "192.0.2.2", "198.51.100.77", "255.255.255.255"] {
        let msg = reply(giaddr.parse().unwrap(), YIADDR_1);
        assert_eq!(deliver(&msg), Err(DropReason::UnknownGiaddr), "{giaddr}");
    }
}

/// T-v4-5
#[test]
fn reply_only_from_servers() {
    let from = |source: &str| {
        let meta = RxMeta {
            source: source.parse().unwrap(),
            ..from_server()
        };
        reply_with(&reply(GIADDR_1, YIADDR_1), |_| {}, meta)
    };
    for source in ["192.0.2.10", "192.0.2.128", "192.0.2.255"] {
        assert_eq!(from(source), Ok(UNICAST), "{source}");
    }
    // the second server has a `reply_from` without its own address
    for source in ["192.0.2.9", "192.0.2.11", "192.0.2.127", "0.0.0.0"] {
        assert_eq!(from(source), Err(DropReason::UnknownServer), "{source}");
    }
}

/// An unprivileged process on a server's host can't send from port 67.
#[test]
fn reply_only_from_the_server_port() {
    for (source_port, expected) in [
        (67, Ok(UNICAST)),
        (0, Err(DropReason::BadSourcePort)),
        (68, Err(DropReason::BadSourcePort)),
        (6700, Err(DropReason::BadSourcePort)),
    ] {
        let meta = RxMeta {
            source_port,
            ..from_server()
        };
        let result = reply_with(&reply(GIADDR_1, YIADDR_1), |_| {}, meta);
        assert_eq!(result, expected, "{source_port}");
        // clients may send from any port
        let meta = RxMeta {
            source_port,
            ..from_client()
        };
        assert!(request_with(&discover(), |_| {}, meta).is_ok());
    }
}

/// A reply isn't parsed beyond the fixed fields, so malformed options can neither
/// stop it nor change where it goes.
#[test]
fn reply_options_are_not_read() {
    for bad in [&[53, 1, 2, 12, 255][..], &[52, 1, 3, END], &[82, 255]] {
        let mut msg = reply(GIADDR_1, YIADDR_1);
        msg[HEADER + 4..HEADER + 4 + bad.len()].copy_from_slice(bad);
        assert_eq!(deliver(&msg), Ok(UNICAST), "{bad:?}");
    }
}

/// With `accept_short_messages` the options region can be cut anywhere. A cut
/// cookie means that there are no options, not that they are unchecked.
#[test]
fn cut_magic_cookie() {
    let msg = message(BOOTREQUEST, &options(&[82, 3, 1, 1, 7, END]));
    for len in 236..240 {
        assert!(request_with(&msg[..len], short, from_client()).is_ok());
    }
    assert!(request_with(&msg[..240], short, from_client()).is_ok());
    // no room for the length, then for the data
    for len in 241..245 {
        let result = request_with(&msg[..len], short, from_client());
        assert_eq!(result, Err(DropReason::BadOptions), "{len}");
    }
    let result = request_with(&msg[..245], short, from_client());
    assert_eq!(result, Err(DropReason::UntrustedRelayInfo));
}

/// Two options 52: servers may take either, so what one of them names counts.
#[test]
fn overload_given_twice() {
    for (values, bad) in [([1, 2], FILE), ([2, 1], SNAME), ([1, 0], FILE)] {
        let main = [52, 1, values[0], 52, 1, values[1], END];
        let mut msg = message(BOOTREQUEST, &options(&main));
        msg[SNAME..HEADER].fill(0);
        assert!(request(&msg).is_ok(), "{values:?}");
        // an option past the end, in the field that only the first one names
        msg[bad..bad + 2].copy_from_slice(&[43, 255]);
        assert_eq!(request(&msg), Err(DropReason::BadOptions), "{values:?}");
    }
}

/// Fields as large as they can be: 128 bytes of `file` and 64 of `sname`
#[test]
fn overloaded_fields_end_at_their_border() {
    for (at, end, overload) in [(FILE, HEADER, 1), (SNAME, FILE, 2)] {
        let size = end - at;
        let mut msg = message(BOOTREQUEST, &options(&[52, 1, overload, END]));
        msg[SNAME..HEADER].fill(0);
        // exactly full
        msg[at..at + 2].copy_from_slice(&[43, (size - 2) as u8]);
        assert!(request(&msg).is_ok(), "{overload}");
        // one byte more than the field has
        msg[at + 1] += 1;
        assert_eq!(request(&msg), Err(DropReason::BadOptions), "{overload}");
        // an option 82 in the last two bytes, whole and cut
        msg[at + 1] = (size - 4) as u8;
        msg[end - 2..end].copy_from_slice(&[RELAY_INFO, 0]);
        assert_eq!(request(&msg), Err(DropReason::UntrustedRelayInfo));
        msg[end - 1] = 1;
        assert_eq!(request(&msg), Err(DropReason::UntrustedRelayInfo));
    }
}

/// Small and reproducible; the quality of the numbers doesn't matter here
/// (splitmix64).
pub(crate) struct Random(pub u64);

impl Random {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }
}

/// The options that some server may see: all up to the first one that is cut off,
/// and those in the fields that an option 52 names. A server may take any of several,
/// any byte of one, also one in another field, or both fields if it isn't 1 to 3.
pub(crate) fn visible_codes(msg: &[u8]) -> Vec<u8> {
    // also returns what the options 52 name
    fn codes(field: &[u8]) -> (Vec<u8>, u8) {
        let (mut codes, mut named, mut at) = (Vec::new(), 0, 0);
        while at < field.len() && field[at] != END {
            if field[at] == PAD {
                at += 1;
                continue;
            }
            codes.push(field[at]);
            let end = at + 2 + usize::from(*field.get(at + 1).unwrap_or(&0));
            if field[at] == OVERLOAD {
                named |= match field.get(at + 2..end) {
                    Some(&[value @ 1..=3]) => value,
                    _ => 3,
                };
            }
            at = end;
        }
        (codes, named)
    }
    if msg.get(HEADER..HEADER + 4) != Some(&MAGIC_COOKIE) {
        return Vec::new();
    }
    let (mut all, mut named) = codes(&msg[HEADER + 4..]);
    let fields = [
        (1, codes(&msg[FILE..HEADER])),
        (2, codes(&msg[SNAME..FILE])),
    ];
    // twice, since one field can name the other
    for _ in 0..2 {
        for (flag, (codes, more)) in &fields {
            if named & flag != 0 {
                all.extend(codes);
                named |= more;
            }
        }
    }
    all
}

/// T-fuzz: no panic, and what is forwarded obeys the rules
#[test]
fn random_mutations() {
    let host = HostAddresses::new(&interfaces());
    let mut config = config();
    config.accept_short_messages = true;
    let mut overloaded = message(BOOTREQUEST, &options(&[52, 1, 3, 53, 1, 1, END]));
    overloaded[SNAME..HEADER].fill(0);
    let seeds = [
        discover(),
        overloaded,
        message(BOOTREQUEST, &options(&[53, 1, 1, 82, 3, 1, 1, 7, END])),
        reply(GIADDR_1, YIADDR_1),
    ];
    let mut random = Random(1542);
    let (mut requests, mut replies) = (0, 0);
    for round in 0..200_000 {
        let mut msg = seeds[random.below(seeds.len())].clone();
        for _ in 0..random.below(6) {
            // half of them in the options, where the parsing is
            let start = random.below(2) * HEADER;
            let at = start + random.below(msg.len() - start);
            msg[at] = match random.below(4) {
                0 => [0, 1, 52, 82, 255][random.below(5)],
                _ => random.next() as u8,
            };
        }
        if random.below(4) == 0 {
            msg.truncate(random.below(msg.len() + 1));
        }

        let client = &mut config.client_interfaces[0].clone();
        client.downstream_relays = round % 2 == 0;
        let mut buf = msg.clone();
        let result = forward_request(&mut buf, &from_client(), client, &config, &host);
        assert_eq!(buf.len(), msg.len());
        let changed = |i: &usize| buf[*i] != msg[*i];
        match result {
            Err(_) => assert_eq!(buf, msg),
            Ok(origin) => {
                requests += 1;
                // no option 82 of ours beside that of a client or a device on its link
                let codes = visible_codes(&buf);
                if origin == Origin::Client {
                    assert!(!codes.contains(&RELAY_INFO), "{buf:?}");
                }
                assert_eq!(buf[HOPS], msg[HOPS] + 1);
                assert_ne!(buf[GIADDR..GIADDR + 4], [0; 4]);
                let fields = [HOPS, GIADDR, GIADDR + 1, GIADDR + 2, GIADDR + 3];
                assert!((0..buf.len()).filter(changed).all(|i| fields.contains(&i)));
                if round % 2 != 0 {
                    assert!(!visible_codes(&buf).contains(&RELAY_INFO), "{buf:?}");
                }
            }
        }
        if let Ok(reply) = forward_reply(&msg, &from_server(), &config, &host) {
            replies += 1;
            assert!(reply.client < config.client_interfaces.len());
        }
    }
    // the mutations are not so heavy that nothing gets through
    assert!(
        requests > 10_000 && replies > 10_000,
        "{requests} {replies}"
    );
}
