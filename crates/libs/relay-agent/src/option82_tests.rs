use std::{borrow::Cow, net::Ipv4Addr};

use dhcproto::{
    Decodable, Decoder,
    v4::{
        self as proto,
        relay::{RelayAgentInformation, RelayCode, RelayInfo},
    },
};

use super::{Context, OPTIONS, add, encoded_len, find_client, remove};
use crate::{
    Config,
    config::{ClientV4, V4},
    counters::DropReason,
    iface::HostAddresses,
    v4::{
        Origin, forward_request,
        tests::{Random, discover, from_client, interfaces, message, options, visible_codes},
    },
};

const FILE: usize = 108;
const SNAME: usize = 44;
const HEADER: usize = 236;
const GIADDR: usize = 24;
const REQUEST: u8 = 1;
const REPLY: u8 = 2;
const UPSTREAM: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

const CONTEXT: Context = Context {
    subnet: Ipv4Addr::new(198, 51, 100, 0),
    unicast: false,
    mtu: Some(1500),
};

/// `eth1` and `eth2` with these settings under `v4`
fn config(eth1: &str, eth2: &str) -> V4 {
    let upstream = if eth1.contains("link_selection") {
        "upstream_address: 192.0.2.2"
    } else {
        ""
    };
    let yaml = format!(
        "
upstream_interfaces: [eth0]
v4:
  servers: [{{address: 192.0.2.10}}]
  {upstream}
client_interfaces:
  - name: eth1
    v4: {{{eth1}}}
  - name: eth2
    v4: {{{eth2}}}
"
    );
    Config::new(&yaml, &interfaces()).unwrap().v4.unwrap()
}

fn client(eth1: &str) -> ClientV4 {
    config(eth1, "").client_interfaces.remove(0)
}

const PLAIN: &str = "option_82: {relay_flags: false}";
/// what [`PLAIN`] adds
const INFO: [u8; 8] = [82, 6, 1, 4, b'e', b't', b'h', b'1'];
const EVERYTHING: &str = "option_82: {remote_id: {hex: '00ff'}}, link_selection: true, \
                          server_id_override: true";

/// T-82: exact bytes. The option is the last one before End, and takes the place of
/// padding behind that.
#[test]
fn where_the_option_goes() {
    let client = client(PLAIN);
    let info = &INFO[..];
    for (name, before, after) in [
        (
            "padding",
            &[&[53, 1, 1, 255][..], &[0; 12]].concat(),
            &[&[53, 1, 1], info, &[255, 0, 0, 0, 0]].concat(),
        ),
        (
            "out of order, repeated, unknown, padding between",
            &vec![250, 1, 9, 0, 53, 1, 1, 12, 0, 12, 1, b'a', 0, 0, 255],
            &[
                &[250, 1, 9, 0, 53, 1, 1, 12, 0, 12, 1, b'a', 0, 0][..],
                info,
                &[255],
            ]
            .concat(),
        ),
        (
            "full",
            &vec![53, 1, 1, 255],
            &[&[53, 1, 1], info, &[255]].concat(),
        ),
        (
            "less padding than needed",
            &vec![53, 1, 1, 255, 0, 0, 0],
            &[&[53, 1, 1], info, &[255]].concat(),
        ),
        (
            "something after End, which looks like an option 82",
            &vec![53, 1, 1, 255, 82, 1, 7, 0, 0],
            &[&[53, 1, 1], info, &[255, 82, 1, 7]].concat(),
        ),
        ("no End", &vec![53, 1, 1], &[&[53, 1, 1], info].concat()),
        (
            "no End, padding",
            &[&[53, 1, 1][..], &[0; 10]].concat(),
            &[&[53, 1, 1], info, &[0, 0]].concat(),
        ),
        ("only End", &vec![255], &[info, &[255]].concat()),
        ("nothing", &vec![], &info.to_vec()),
        (
            // 82, 255 and 0 as data
            "data like codes",
            &vec![43, 3, 82, 255, 0, 255],
            &[&[43, 3, 82, 255, 0], info, &[255]].concat(),
        ),
    ] {
        let mut msg = message(REQUEST, &options(&[]));
        msg.truncate(OPTIONS);
        let expected = [&msg[..], after].concat();
        msg.extend(before);
        assert_eq!(add(&msg, &client, &CONTEXT), Some(expected), "{name}");
    }
}

/// The main field takes the option also if others are in `file` and `sname`, which stay
/// as they are (RFC 3046 §2.1), and other software reads it as ours.
#[test]
fn overloaded_fields() {
    let mut msg = message(REQUEST, &options(&[52, 1, 3, 53, 1, 1, 255]));
    msg[SNAME..HEADER].fill(0);
    msg[FILE..FILE + 5].copy_from_slice(&[12, 2, b'h', b'i', 255]);
    msg[SNAME..SNAME + 4].copy_from_slice(&[15, 1, b'x', 255]);
    let added = add(&msg, &client(PLAIN), &CONTEXT).unwrap();
    assert_eq!(added[..HEADER], msg[..HEADER]);
    assert_eq!(added[OPTIONS + 6..OPTIONS + 14], INFO);
    let decoded = proto::Message::decode(&mut Decoder::new(&added)).unwrap();
    assert_eq!(
        relay_info(&decoded).get(RelayCode::AgentCircuitId),
        Some(&RelayInfo::AgentCircuitId(b"eth1".to_vec()))
    );
    assert!(decoded.opts().get(proto::OptionCode::Hostname).is_some());
}

fn relay_info(msg: &proto::Message) -> &RelayAgentInformation {
    let found = msg.opts().get(proto::OptionCode::RelayAgentInformation);
    let Some(proto::DhcpOption::RelayAgentInformation(info)) = found else {
        panic!("{found:?}");
    };
    info
}

/// T-82: each sub-option alone, then all of them, in the order of their codes
#[test]
fn sub_options() {
    let info = |settings: &str, unicast| {
        let client = client(settings);
        let context = Context { unicast, ..CONTEXT };
        let msg = add(&discover(), &client, &context).unwrap();
        let info = &msg[OPTIONS + 3..];
        let len = usize::from(info[1]);
        assert_eq!(encoded_len(client.option_82.as_ref().unwrap()), len);
        assert_eq!((info[0], info[2 + len]), (82, 255));
        (info[2..2 + len].to_vec(), msg)
    };
    for (settings, expected) in [
        (
            "option_82: {circuit_id: port 1, relay_flags: false}",
            &b"\x01\x06port 1"[..],
        ),
        (
            "option_82: {circuit_id: {hex: 'ff00'}, relay_flags: false}",
            b"\x01\x02\xff\0",
        ),
        (
            "option_82: {circuit_id: false, relay_flags: false, remote_id: a}",
            b"\x02\x01a",
        ),
        ("option_82: {circuit_id: false}", b"\x0a\x01\0"),
        (
            "option_82: {circuit_id: false, relay_flags: false}, server_id_override: true",
            b"\x0b\x04\xc6\x33\x64\x01",
        ),
        (
            "option_82: {relay_flags: false}, link_selection: true",
            b"\x01\x04eth1\x05\x04\xc6\x33\x64\0",
        ),
        ("option_82: {}", b"\x01\x04eth1\x0a\x01\0"),
    ] {
        assert_eq!(info(settings, false).0, expected, "{settings}");
    }
    for (unicast, flags) in [(false, 0), (true, 0x80)] {
        let (all, msg) = info(EVERYTHING, unicast);
        let expected = [
            &b"\x01\x04eth1\x02\x02\0\xff\x05\x04\xc6\x33\x64\0\x0a\x01"[..],
            &[flags],
            b"\x0b\x04\xc6\x33\x64\x01",
        ]
        .concat();
        assert_eq!(all, expected);
        // `giaddr` is the address for the servers, and nothing else is different
        assert_eq!(msg[GIADDR..GIADDR + 4], UPSTREAM.octets());
        assert_eq!(msg.len(), 300);
        let mut others = msg.clone();
        others[GIADDR..GIADDR + 4].fill(0);
        others.drain(OPTIONS + 3..OPTIONS + 5 + all.len());
        assert!(discover().starts_with(&others));

        let decoded = proto::Message::decode(&mut Decoder::new(&msg)).unwrap();
        let decoded = relay_info(&decoded);
        assert_eq!(
            decoded.get(RelayCode::LinkSelection),
            Some(&RelayInfo::LinkSelection(CONTEXT.subnet))
        );
        assert_eq!(
            decoded.get(RelayCode::ServerIdentifierOverride),
            Some(&RelayInfo::ServerIdentifierOverride(
                [198, 51, 100, 1].into()
            ))
        );
    }
}

/// T-82: the limit is that of the IP packet. Above it the message has no option, and no
/// `giaddr` that would need one.
#[test]
fn size() {
    // 8 bytes more, as there is no padding
    let full = |len: usize| {
        let mut msg = message(REQUEST, &options(&[53, 1, 1]));
        msg.truncate(OPTIONS + 3);
        while msg.len() < len - 1 {
            let data = (len - 3 - msg.len()).min(200);
            // never a rest that is too short for an option
            let data = if len - 3 - msg.len() - data == 1 {
                data - 1
            } else {
                data
            };
            msg.extend([224, data as u8]);
            msg.resize(msg.len() + data, 7);
        }
        msg.push(255);
        assert_eq!(msg.len(), len);
        msg
    };
    let fits = 1500 - 28 - INFO.len();
    let plain = client(PLAIN);
    let added = add(&full(fits), &plain, &CONTEXT).unwrap();
    assert_eq!(added.len() + 28, 1500);
    assert_eq!(add(&full(fits + 1), &plain, &CONTEXT), None);
    // a configured maximum replaces the MTU, also if that isn't known
    for (max, mtu) in [(576, Some(1500)), (576, None), (9000, Some(1500))] {
        let client = client(&format!(
            "option_82: {{relay_flags: false, max_packet_size: {max}}}"
        ));
        let context = Context { mtu, ..CONTEXT };
        let fits = max - 28 - INFO.len();
        assert!(add(&full(fits), &client, &context).is_some(), "{max}");
        assert_eq!(add(&full(fits + 1), &client, &context), None, "{max}");
    }
    for mtu in [None, Some(0), Some(28)] {
        let context = Context { mtu, ..CONTEXT };
        assert_eq!(add(&discover(), &plain, &context), None, "{mtu:?}");
    }
    // the smallest that can be configured is enough for a message with padding
    let smallest = client("option_82: {max_packet_size: 328}");
    assert!(add(&discover(), &smallest, &CONTEXT).is_some());
}

/// A plain BOOTP message has no field for it.
#[test]
fn bootp() {
    let client = client(EVERYTHING);
    assert_eq!(add(&message(REQUEST, &[82, 0]), &client, &CONTEXT), None);
    for len in 0..OPTIONS {
        assert_eq!(add(&discover()[..len], &client, &CONTEXT), None);
    }
    let msg = message(REPLY, &[82, 0]);
    assert_eq!(remove(&msg, &client), Ok(Cow::Borrowed(&msg[..])));
}

/// a reply with these options, not padded
fn reply(main: &[u8]) -> Vec<u8> {
    let mut msg = message(REPLY, &options(&[]));
    msg.truncate(OPTIONS);
    msg.extend(main);
    msg
}

/// T-82
#[test]
fn removed_from_the_reply() {
    let plain = client(PLAIN);
    let without = |main: &[u8]| {
        let mut msg = reply(main);
        // so long that the length doesn't matter; see below
        msg.extend([9; 100]);
        let left = remove(&msg, &plain).unwrap().into_owned();
        let (left, tail) = left.split_at(left.len() - 100);
        assert_eq!(tail, [9; 100]);
        assert_eq!(left[..OPTIONS], msg[..OPTIONS]);
        left[OPTIONS..].to_vec()
    };
    for (main, left) in [
        (
            &[&[53, 1, 2][..], &INFO, &[255]].concat()[..],
            &[53, 1, 2, 255][..],
        ),
        // not the last one, and changed: nobody else can have added it
        (&[82, 3, 1, 1, 7, 53, 1, 2, 255], &[53, 1, 2, 255]),
        (&[82, 0, 0, 0, 53, 1, 2, 0, 255], &[0, 0, 53, 1, 2, 0, 255]),
        // malformed inside, and the parts of one (RFC 3396)
        (&[53, 1, 2, 82, 2, 1, 200, 255], &[53, 1, 2, 255]),
        (
            &[82, 2, 1, 4, 53, 1, 2, 82, 1, 5, 82, 0, 255],
            &[53, 1, 2, 255],
        ),
        // after End there are no options
        (&[53, 1, 2, 255, 82, 0], &[53, 1, 2, 255, 82, 0]),
        (&[43, 2, 82, 0, 255], &[43, 2, 82, 0, 255]),
    ] {
        assert_eq!(without(main), left, "{main:?}");
    }
    // no End
    assert_eq!(remove(&reply(&[53, 1, 2, 82, 0]), &plain).unwrap(), {
        let mut msg = reply(&[53, 1, 2]);
        msg.extend([0, 0]);
        msg
    });
    // cut off: it can't be known whether ours is in there
    let cut = reply(&[53, 1, 2, 82, 200, 1]);
    assert_eq!(remove(&cut, &plain), Err(DropReason::BadOptions));
}

/// A reply gets shorter, but not less than 300 bytes if it had as many.
#[test]
fn length_of_the_reply() {
    for (len, expected) in [(260, 260), (300, 300), (304, 300), (308, 300), (309, 301)] {
        let mut msg = reply(&[&[53, 1, 2][..], &INFO, &[255]].concat());
        msg.resize(len, 0);
        let left = remove(&msg, &client(PLAIN)).unwrap();
        assert_eq!(left.len(), expected, "{len}");
        assert_eq!(left[OPTIONS..OPTIONS + 4], [53, 1, 2, 255]);
    }
}

/// "It SHALL NOT parse or remove Relay Agent Information options that may appear in the
/// sname or file fields" (RFC 3046 §2.1).
#[test]
fn other_fields_of_the_reply() {
    let main = [&[52, 1, 3, 53, 1, 2][..], &INFO, &[255]].concat();
    for main in [&main[..], &[52, 1, 3, 53, 1, 2, 255]] {
        let mut msg = reply(main);
        msg[SNAME..HEADER].fill(0);
        msg[FILE..FILE + 8].copy_from_slice(&INFO);
        // not even walked
        msg[SNAME..SNAME + 2].copy_from_slice(&[82, 255]);
        let left = remove(&msg, &client(PLAIN)).unwrap();
        assert_eq!(left[..HEADER], msg[..HEADER]);
        assert_eq!(left[OPTIONS..OPTIONS + 7], [52, 1, 3, 53, 1, 2, 255]);
    }
}

/// With other devices on the link that add an option 82, only ours is removed, and
/// without the setting none.
#[test]
fn the_option_of_another_device_stays() {
    let mut trusted = client(PLAIN);
    trusted.downstream_relays = true;
    let with = |info: &[u8]| reply(&[&[53, 1, 2][..], info, &[255]].concat());
    let ours = with(&INFO);
    assert!(remove(&ours, &trusted).unwrap()[OPTIONS..].starts_with(&[53, 1, 2, 255]));
    // sub-options in another order, and in two parts
    for ours in [
        &b"\x52\x09\x02\x01r\x01\x04eth1"[..],
        b"\x52\x03\x01\x04e\x52\x03th1",
    ] {
        let msg = with(ours);
        assert!(remove(&msg, &trusted).unwrap()[OPTIONS..].starts_with(&[53, 1, 2, 255]));
    }
    for other in [
        &b"\x52\x06\x01\x04eth2"[..],
        // a prefix of ours, ours with something behind it, and as the remote ID
        b"\x52\x05\x01\x03eth",
        b"\x52\x07\x01\x05eth1a",
        b"\x52\x06\x02\x04eth1",
        // malformed
        b"\x52\x07\x01\x04eth1\x02",
        b"\x52\x00",
    ] {
        let msg = with(other);
        assert_eq!(
            remove(&msg, &trusted),
            Ok(Cow::Borrowed(&msg[..])),
            "{other:?}"
        );
    }
    assert_eq!(remove(&ours, &client("")), Ok(Cow::Borrowed(&ours[..])));
}

/// Link selection: the circuit ID has to be exactly that of one interface.
#[test]
fn interface_of_the_reply() {
    const LINK: &str = "option_82: {}, link_selection: true";
    let find = |eth2: &str, info: &[u8]| {
        let msg = reply(&[&[53, 1, 2][..], info, &[255]].concat());
        find_client(&msg, &config(LINK, eth2).client_interfaces)
    };
    assert_eq!(find(LINK, b"\x52\x06\x01\x04eth1"), Ok(0));
    assert_eq!(find(LINK, b"\x52\x06\x01\x04eth2"), Ok(1));
    // with more or less around it than was sent (RFC 3527 §3), and in two parts
    assert_eq!(
        find(LINK, b"\x52\x0c\x05\x04\x01\x02\x03\x04\x01\x04eth2"),
        Ok(1)
    );
    assert_eq!(find(LINK, b"\x52\x03\x01\x04e\x52\x03th2"), Ok(1));
    for info in [
        &b""[..],
        b"\x52\x00",
        b"\x52\x06\x01\x04eth3",
        b"\x52\x06\x02\x04eth1",
        // twice: which one is it?
        b"\x52\x0c\x01\x04eth1\x01\x04eth2",
        b"\x52\x06\x01\x04eth1\x52\x06\x01\x04eth2",
        b"\x52\x07\x01\x04eth1\x02",
        b"\x52\x03\x01\x09e",
        // ours, and then a sub-option that is cut off
        b"\x52\x09\x01\x04eth1\x02\x09x",
        // longer and shorter than ours
        b"\x52\x07\x01\x05eth1a",
        b"\x52\x05\x01\x03eth",
    ] {
        let result = find(LINK, info);
        assert_eq!(result, Err(DropReason::UnknownCircuitId), "{info:?}");
    }
    assert_eq!(find(LINK, b"\x52\xff"), Err(DropReason::BadOptions));
    // an interface without link selection never sent this `giaddr`
    let result = find("option_82: {}", b"\x52\x06\x01\x04eth2");
    assert_eq!(result, Err(DropReason::UnknownCircuitId));
}

/// T-fuzz: whatever a client sends, the servers find one option 82 and it is ours, all
/// other options stay, and removing ours gives them back.
#[test]
fn random_mutations() {
    let host = HostAddresses::new(&interfaces());
    let config = config(EVERYTHING, "");
    let client = &config.client_interfaces[0];
    let mut overloaded = message(REQUEST, &options(&[52, 1, 3, 53, 1, 1, 255]));
    overloaded[SNAME..HEADER].fill(0);
    let seeds = [
        discover(),
        overloaded,
        message(REQUEST, &options(&[53, 1, 1, 12, 2, 1, 1, 255, 7, 7])),
    ];
    let codes = |msg: &[u8]| {
        let mut codes = visible_codes(msg);
        codes.sort_unstable();
        codes
    };
    let mut random = Random(3046);
    let mut added = 0;
    for _ in 0..200_000 {
        let mut msg = seeds[random.below(seeds.len())].clone();
        for _ in 0..random.below(6) {
            let start = random.below(2) * HEADER;
            let at = start + random.below(msg.len() - start);
            msg[at] = match random.below(4) {
                0 => [0, 1, 52, 82, 255][random.below(5)],
                _ => random.next() as u8,
            };
        }
        // as a reply it only must not panic
        if let Ok(left) = remove(&msg, client) {
            assert!(left.len() <= msg.len());
        }
        let _ = find_client(&msg, &config.client_interfaces);

        let mut buf = msg.clone();
        let origin = forward_request(&mut buf, &from_client(), client, &config, &host);
        if origin != Ok(Origin::Client) {
            continue;
        }
        let Some(with) = add(&buf, client, &CONTEXT) else {
            assert_ne!(buf[HEADER..OPTIONS], [99, 130, 83, 99]);
            continue;
        };
        added += 1;
        assert!(with.len() >= buf.len() && with.len() <= buf.len() + 257);
        let mut expected = codes(&buf);
        assert!(!expected.contains(&82));
        expected.push(82);
        expected.sort_unstable();
        assert_eq!(codes(&with), expected);
        assert_eq!(find_client(&with, &config.client_interfaces), Ok(0));

        let mut left = remove(&with, client).unwrap().into_owned();
        left[GIADDR..GIADDR + 4].copy_from_slice(&client.giaddr.octets());
        assert_eq!(codes(&left), codes(&buf));
        // apart from the length of the padding
        let end = |msg: &[u8]| msg.iter().rposition(|&byte| byte != 0).unwrap();
        assert_eq!(left[..=end(&left)], buf[..=end(&buf)]);
    }
    assert!(added > 50_000, "{added}");
}
