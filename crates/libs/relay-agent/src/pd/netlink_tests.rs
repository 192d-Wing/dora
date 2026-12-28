use std::net::Ipv6Addr;

use super::{
    HEADER, Message, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, Progress, RTA_DST, RTA_EXPIRES,
    RTA_GATEWAY, RTA_OIF, RTM_DELROUTE, RTM_GETROUTE, RTM_NEWROUTE, answers, attribute,
    change_request, dump_request, error, listed, message, route,
};
use crate::pd::routes::{Change, Route, Via};

const GATEWAY: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

fn ours() -> Route {
    Route {
        prefix: "2001:db8:4000::/56".parse().unwrap(),
        metric: 1024,
        protocol: 87,
        via: Some(Via {
            gateway: GATEWAY,
            interface: 7,
        }),
    }
}

/// The only message in `bytes`.
fn only(bytes: &[u8]) -> Message<'_> {
    let (message, rest) = message(bytes).unwrap();
    assert!(rest.is_empty());
    message
}

#[test]
fn what_is_sent_can_be_read() {
    for (change, kind, flags) in [
        (
            Change::Add(Some(900)),
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_EXCL,
        ),
        (Change::Add(None), RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL),
        (Change::Replace(Some(900)), RTM_NEWROUTE, NLM_F_REPLACE),
        (Change::Delete, RTM_DELROUTE, 0),
    ] {
        for table in [254, 100_000] {
            let bytes = change_request(change, table, &ours(), 5);
            let message = only(&bytes);
            assert_eq!((message.kind, message.seq), (kind, 5));
            assert_eq!(message.flags, flags | NLM_F_REQUEST | NLM_F_ACK);
            assert_eq!(route(message.body), Some(Some((table, ours()))));
            let mut expires = Vec::new();
            attribute(&mut expires, RTA_EXPIRES, &900_u32.to_ne_bytes());
            let limited = matches!(change, Change::Add(Some(_)) | Change::Replace(Some(_)));
            assert_eq!(bytes.ends_with(&expires), limited, "{change:?}");
        }
    }
    let bytes = dump_request(254, Some(87), 6);
    let message = only(&bytes);
    assert_eq!(message.kind, RTM_GETROUTE);
    assert_eq!(message.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(message.body[5], 87);
    assert_eq!(only(&dump_request(254, None, 6)).body[5], 0);
}

/// The layout of the kernel, byte for byte
#[cfg(target_endian = "little")]
#[test]
fn layout() {
    let expected = [
        &[100, 0, 0, 0, 24, 0, 5, 6, 9, 0, 0, 0, 0, 0, 0, 0][..],
        // family, prefix length, protocol and type
        &[10, 56, 0, 0, 0, 87, 0, 1, 0, 0, 0, 0],
        &[8, 0, 15, 0, 254, 0, 0, 0],
        &[20, 0, 1, 0, 0x20, 1, 0x0d, 0xb8, 0x40, 0],
        &[0; 10],
        &[8, 0, 6, 0, 0, 4, 0, 0],
        &[20, 0, 5, 0, 0xfe, 0x80],
        &[0; 13],
        &[1],
        &[8, 0, 4, 0, 7, 0, 0, 0],
        &[8, 0, 23, 0, 0x84, 3, 0, 0],
    ]
    .concat();
    let bytes = change_request(Change::Add(Some(900)), 254, &ours(), 9);
    assert_eq!(bytes, expected);
}

/// Routes that are not like ours are seen, but without a next hop.
#[test]
fn other_routes() {
    let header = |family, length, kind, flags: u32| {
        let mut body = vec![family, length, 0, 0, 254, 9, 0, kind];
        body.extend(flags.to_ne_bytes());
        body
    };
    // the default route has no destination, and an old kernel gives the table only in 8 bits
    let mut body = header(10, 0, 1, 0);
    attribute(&mut body, RTA_OIF, &7_u32.to_ne_bytes());
    let expected = Route {
        prefix: "::/0".parse().unwrap(),
        metric: 0,
        protocol: 9,
        via: None,
    };
    assert_eq!(route(&body), Some(Some((254, expected))));
    // a blackhole
    attribute(&mut body, RTA_GATEWAY, &GATEWAY.octets());
    assert!(route(&body).unwrap().unwrap().1.via.is_some());
    body[7] = 6;
    assert_eq!(route(&body), Some(Some((254, expected))));
    // of IPv4, or no route
    assert_eq!(route(&header(2, 0, 1, 0)), Some(None));
    assert_eq!(route(&header(10, 0, 1, 0x200)), Some(None));
}

#[test]
fn malformed() {
    let good = change_request(Change::Add(Some(900)), 254, &ours(), 9);
    for len in 0..good.len() {
        assert_eq!(message(&good[..len]), None, "{len}");
        // cut off without a header that says so
        if let Some(body) = good[..len].get(HEADER..) {
            let _whole_attributes = route(body);
        }
    }
    // a length that is too short even for the header
    for len in 0..16 {
        let mut bad = good.clone();
        bad[0] = len;
        assert_eq!(message(&bad), None);
    }
    let body = &good[HEADER..];
    for len in [0, 3, 255] {
        let mut bad = body.to_vec();
        bad[12] = len;
        assert_eq!(route(&bad), None);
    }
    // no address, and an impossible length of the prefix
    let mut bad = body[..12].to_vec();
    attribute(&mut bad, RTA_DST, &[0; 4]);
    assert_eq!(route(&bad), None);
    let mut bad = body.to_vec();
    bad[1] = 129;
    assert_eq!(route(&bad), None);

    assert_eq!(error(&(-17_i32).to_ne_bytes()), Some(17));
    assert_eq!(error(&0_i32.to_ne_bytes()), Some(0));
    assert_eq!(error(&i32::MIN.to_ne_bytes()), None);
    assert_eq!(error(&[0; 3]), None);
}

/// Several in one datagram, with padding
#[test]
fn one_after_the_other() {
    let mut bytes = dump_request(254, None, 1);
    bytes.extend([5_u8, 0, 0, 0].map(|b| b.to_be()));
    let (first, rest) = message(&bytes).unwrap();
    assert_eq!((first.seq, rest.len()), (1, 4));
    assert_eq!(message(rest), None);
}

/// The end of an answer, or another message with a number in it.
fn end(kind: u16, seq: u32, code: i32) -> Vec<u8> {
    let mut bytes = Vec::from(20_u32.to_ne_bytes());
    bytes.extend([kind, 0].map(u16::to_ne_bytes).concat());
    bytes.extend([seq, 0].map(u32::to_ne_bytes).concat());
    bytes.extend(code.to_ne_bytes());
    bytes
}

/// A late answer to an earlier request isn't taken for the present one.
#[test]
fn answers_to_other_requests() {
    let late = [
        change_request(Change::Add(None), 254, &ours(), 4),
        end(NLMSG_ERROR, 4, -17),
    ]
    .concat();
    let mut seen = 0;
    let mut read = |message: &Message<'_>| {
        seen += 1;
        match message.kind {
            NLMSG_ERROR => error(message.body).map(Progress::End),
            _ => Some(Progress::More),
        }
    };
    assert_eq!(answers(&late, 5, &mut read), Some(Progress::More));
    let both = [&late[..], &end(NLMSG_ERROR, 5, -2)].concat();
    assert_eq!(answers(&both, 5, &mut read), Some(Progress::End(2)));
    assert_eq!(answers(&late, 4, &mut read), Some(Progress::End(17)));
    assert_eq!(answers(&late[..late.len() - 1], 5, &mut read), None);
    assert_eq!(seen, 3);
}

/// Whatever message says that the list was interrupted, and wherever it is in the list.
#[test]
fn an_interrupted_list() {
    let of_table = |table, protocol| {
        let route = Route { protocol, ..ours() };
        change_request(Change::Add(None), table, &route, 5)
    };
    let list = [
        of_table(254, 87),
        of_table(100, 87),
        of_table(254, 4),
        end(NLMSG_DONE, 5, 0),
    ];
    let read = |list: &[Vec<u8>], protocol| {
        let (mut complete, mut found) = (true, Vec::new());
        let progress = answers(&list.concat(), 5, |message| {
            let mut add = |route: Route| found.push(route.protocol);
            listed(message, (254, protocol), &mut complete, &mut add)
        });
        assert_eq!(progress, Some(Progress::End(0)));
        (complete, found)
    };
    assert_eq!(read(&list, None), (true, vec![87, 4]));
    // an old kernel lists more than it was asked for
    assert_eq!(read(&list, Some(87)), (true, vec![87]));
    for i in 0..list.len() {
        let mut list = list.clone();
        let flags = u16::from_ne_bytes([list[i][6], list[i][7]]) | NLM_F_DUMP_INTR;
        list[i][6..8].copy_from_slice(&flags.to_ne_bytes());
        assert_eq!(read(&list, None), (false, vec![87, 4]), "{i}");
    }
}
