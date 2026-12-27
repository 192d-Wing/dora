use std::net::Ipv6Addr;

use dhcproto::{
    Decodable, Decoder,
    v6::{DhcpOption, RelayMessage},
};

use super::{
    ALL_DHCP_RELAY_AGENTS_AND_SERVERS, CLIENT_PORT, DropReason, HOP_COUNT_LIMIT, MAX_MESSAGE,
    OPTION_INTERFACE_ID, OPTION_RELAY_MSG, RELAY_FORW, RELAY_HEADER, RELAY_REPL, RxMeta,
    SERVER_PORT, V6, forward_reply, forward_request,
};
use crate::{
    Config,
    config::ClientV6,
    iface::{AddressV6, HostAddressesV6, Interface},
};

pub(crate) const LINK_1: &str = "2001:db8:1::1";
pub(crate) const LINK_2: &str = "2001:db8:2::1";
pub(crate) const CLIENT: &str = "fe80::c1";
const SERVER: &str = "2001:db8:f::10";
/// a relay agent on the first client link
const DOWNSTREAM: &str = "2001:db8:1::77";

pub(crate) fn ip(addr: &str) -> Ipv6Addr {
    addr.parse().unwrap()
}

pub(crate) fn interfaces() -> Vec<Interface> {
    [
        ("eth0", 2, ["2001:db8::2/64", "fe80::2/64"]),
        ("eth1", 3, ["2001:db8:1::1/64", "fe80::1/64"]),
        ("eth2", 4, ["2001:db8:2::1/64", "fe80::1/64"]),
    ]
    .into_iter()
    .map(|(name, index, nets)| Interface {
        name: name.into(),
        index,
        loopback: false,
        ethernet: true,
        point_to_point: false,
        v4: vec![],
        v6: nets
            .iter()
            .map(|net| AddressV6 {
                net: net.parse().unwrap(),
                flags: 0x80,
            })
            .collect(),
        mtu: Some(1500),
    })
    .collect()
}

/// Without option 79, as it was before that existed
pub(crate) fn config() -> V6 {
    let yaml = "
upstream_interfaces: [eth0]
v6:
  servers:
    - address: 2001:db8:f::10
    - address: 2001:db8:f::11
      reply_from: [2001:db8:e::/64]
client_interfaces:
  - name: eth1
    v6: {client_link_layer_address: false}
  - name: eth2
    v6: {interface_id: {hex: 'ff00'}, client_link_layer_address: false}
";
    Config::new(yaml, &interfaces()).unwrap().v6.unwrap()
}

/// Nobody asks for the link-layer address.
fn unused() -> Option<[u8; 6]> {
    panic!("it isn't configured")
}

fn host() -> HostAddressesV6 {
    HostAddressesV6::new(&interfaces())
}

pub(crate) fn from(ifindex: u32, source: &str) -> RxMeta {
    RxMeta {
        ifindex,
        source: ip(source),
        destination: ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
        truncated: false,
        extended: false,
    }
}

pub(crate) fn solicit() -> Vec<u8> {
    // Elapsed Time, and an Option Request
    vec![1, 0xaa, 0xbb, 0xcc, 0, 8, 0, 2, 0, 0, 0, 6, 0, 2, 0, 23]
}

pub(crate) fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

pub(crate) fn relay_message(
    kind: u8,
    hop_count: u8,
    link: &str,
    peer: &str,
    options: &[Vec<u8>],
) -> Vec<u8> {
    let link = ip(link).octets();
    [
        &[kind, hop_count][..],
        &link,
        &ip(peer).octets(),
        &options.concat(),
    ]
    .concat()
}

/// A Relay-reply for a client on the first link.
pub(crate) fn reply(message: &[u8]) -> Vec<u8> {
    let options = [
        option(OPTION_INTERFACE_ID, b"eth1"),
        option(OPTION_RELAY_MSG, message),
    ];
    relay_message(RELAY_REPL, 0, LINK_1, CLIENT, &options)
}

fn request_from(source: &str, msg: &[u8], downstream_relays: bool) -> Result<Vec<u8>, DropReason> {
    let mut client = config().client_interfaces.remove(0);
    client.downstream_relays = downstream_relays;
    forward_request(msg, &from(3, source), &client, &host(), unused)
}

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xc1];

/// The first link with options 37, 38 and 79
fn identified() -> ClientV6 {
    let mut client = config().client_interfaces.remove(0);
    client.downstream_relays = true;
    client.remote_id = Some([&[0, 0, 0x7e, 0xd9][..], b"port 7"].concat());
    client.subscriber_id = Some(b"s".to_vec());
    client.client_link_layer_address = true;
    client
}

/// T-id, byte for byte (RFC 4649 §3, RFC 4580 §2, RFC 6939 §4)
#[test]
fn identity_options() {
    let msg = solicit();
    let options = [
        option(OPTION_INTERFACE_ID, b"eth1"),
        [&[0, 37, 0, 10, 0, 0, 0x7e, 0xd9][..], b"port 7"].concat(),
        vec![0, 38, 0, 1, b's'],
        vec![0, 79, 0, 8, 0, 1, 2, 0, 0, 0, 0, 0xc1],
        option(OPTION_RELAY_MSG, &msg),
    ];
    let expected =
        |options: &[Vec<u8>], source| relay_message(RELAY_FORW, 0, LINK_1, source, options);
    let client = identified();
    let relayed = forward_request(&msg, &from(3, CLIENT), &client, &host(), || Some(MAC));
    assert_eq!(relayed, Ok(expected(&options, CLIENT)));
    let mut without = options.to_vec();
    without.remove(3);
    let relayed = forward_request(&msg, &from(3, CLIENT), &client, &host(), || None);
    assert_eq!(relayed, Ok(expected(&without, CLIENT)));

    // a routed message has the link-layer address of a router; DHCPV4-QUERY can be unicast
    let mut query = msg.clone();
    query[0] = 20;
    without[3] = option(OPTION_RELAY_MSG, &query);
    let routed = RxMeta {
        destination: ip(LINK_1),
        ..from(3, DOWNSTREAM)
    };
    let relayed = forward_request(&query, &routed, &client, &host(), unused);
    assert_eq!(relayed, Ok(expected(&without, DOWNSTREAM)));
    let on_link = RxMeta {
        destination: ip("fe80::1"),
        ..from(3, CLIENT)
    };
    for meta in [on_link, from(3, DOWNSTREAM)] {
        let relayed = forward_request(&query, &meta, &client, &host(), || Some(MAC)).unwrap();
        assert!(relayed.windows(12).any(|part| part == options[3]));
    }
}

/// RFC 9686 §4.2.1: an ADDR-REG-INFORM comes from the address that it registers. It has the
/// options of other client messages. What isn't of a client has none of them, but that of a
/// type that nobody knows is.
#[test]
fn identity_options_by_type() {
    for kind in 0..=u8::MAX {
        let msg = [&[kind], &solicit()[1..]].concat();
        for source in [CLIENT, DOWNSTREAM] {
            let meta = from(3, source);
            let relayed = forward_request(&msg, &meta, &identified(), &host(), || Some(MAC));
            let options = |identity: &[Vec<u8>]| {
                let id = [option(OPTION_INTERFACE_ID, b"eth1")];
                let msg = [option(OPTION_RELAY_MSG, &msg)];
                let options = [&id[..], identity, &msg].concat();
                Ok(relay_message(RELAY_FORW, 0, LINK_1, source, &options))
            };
            let expected = match kind {
                2 | 7 | 10 | 13 | 15 | 19 => Err(DropReason::ReplyFromClientLink),
                12 => Err(DropReason::TooShort),
                // of who asks about clients, and of a relay agent
                14 | 18 => options(&[]),
                _ => options(&[
                    [&[0, 37, 0, 10, 0, 0, 0x7e, 0xd9][..], b"port 7"].concat(),
                    vec![0, 38, 0, 1, b's'],
                    vec![0, 79, 0, 8, 0, 1, 2, 0, 0, 0, 0, 0xc1],
                ]),
            };
            assert_eq!(relayed, expected, "{kind} from {source}");
        }
    }
}

/// Another relay agent knows its clients. Its messages get only what this one needs.
#[test]
fn no_identity_of_a_relay_agent() {
    let forward = relay_message(RELAY_FORW, 0, "::", "fe80::9", &[]);
    let options = [
        option(OPTION_INTERFACE_ID, b"eth1"),
        option(OPTION_RELAY_MSG, &forward),
    ];
    for (source, link) in [(DOWNSTREAM, "::"), (CLIENT, LINK_1)] {
        let meta = from(3, source);
        let relayed = forward_request(&forward, &meta, &identified(), &host(), unused);
        let expected = relay_message(RELAY_FORW, 1, link, source, &options);
        assert_eq!(relayed, Ok(expected));
    }
}

/// With all options, exactly up to what UDP can carry
#[test]
fn identity_options_and_size() {
    let client = identified();
    let max = MAX_MESSAGE - RELAY_HEADER - (4 + 4) - (4 + 10) - (4 + 1) - (4 + 8) - 4;
    let relay = |len, address: Option<[u8; 6]>| {
        let msg = vec![200; len];
        forward_request(&msg, &from(3, CLIENT), &client, &host(), || address)
    };
    assert_eq!(relay(max, Some(MAC)).unwrap().len(), MAX_MESSAGE);
    assert_eq!(relay(max + 1, Some(MAC)), Err(DropReason::TooLarge));
    assert_eq!(relay(max + 12, None).unwrap().len(), MAX_MESSAGE);
}

/// With option 79 off, and without 37 and 38, nothing differs from before they existed.
#[test]
fn nothing_changes_without_identity_options() {
    let mut client = config().client_interfaces.remove(0);
    client.downstream_relays = true;
    let (host, mut state) = (host(), 79);
    let mut relayed = 0;
    for _ in 0..50_000 {
        let len = random(&mut state) % 600;
        let msg: Vec<_> = (0..len).map(|_| random(&mut state) as u8 % 40).collect();
        let source = [CLIENT, DOWNSTREAM][random(&mut state) % 2];
        let meta = from(3, source);
        let Ok(forward) = forward_request(&msg, &meta, &client, &host, unused) else {
            continue;
        };
        relayed += 1;
        let (hops, link) = match (msg[0], source) {
            (RELAY_FORW, DOWNSTREAM) => (msg[1] + 1, "::"),
            (RELAY_FORW, _) => (msg[1] + 1, LINK_1),
            _ => (0, LINK_1),
        };
        let mut expected = vec![RELAY_FORW, hops];
        expected.extend(ip(link).octets());
        expected.extend(ip(source).octets());
        expected.extend([0, 18, 0, 4]);
        expected.extend(b"eth1");
        expected.extend([0, 9, (len >> 8) as u8, len as u8]);
        expected.extend(&msg);
        assert_eq!(forward, expected);
    }
    assert!(relayed > 25_000, "{relayed}");
}

/// T-v6-1, byte for byte
#[test]
fn a_client_message() {
    let msg = solicit();
    let relayed = request_from(CLIENT, &msg, false).unwrap();
    let options = [
        option(OPTION_INTERFACE_ID, b"eth1"),
        option(OPTION_RELAY_MSG, &msg),
    ];
    assert_eq!(
        relayed,
        relay_message(RELAY_FORW, 0, LINK_1, CLIENT, &options)
    );

    // and as another implementation reads it
    let relay = RelayMessage::decode(&mut Decoder::new(&relayed)).unwrap();
    assert_eq!(relay.hop_count(), 0);
    assert_eq!(relay.link_addr(), ip(LINK_1));
    assert_eq!(relay.peer_addr(), ip(CLIENT));
    let ids = relay.opts().iter().filter_map(|option| match option {
        DhcpOption::InterfaceId(id) => Some(&id[..]),
        _ => None,
    });
    assert_eq!(ids.collect::<Vec<_>>(), [b"eth1"]);

    // a client that has a global address already, as for Information-request
    let relayed = request_from("2001:db8:1::50", &msg, false).unwrap();
    assert_eq!(relayed[2..18], ip(LINK_1).octets());
    assert_eq!(relayed[18..34], ip("2001:db8:1::50").octets());
}

/// What only servers send is dropped, and Leasequery without relay agents on the link.
/// Every other type is relayed, known or not (RFC 7283 §4), and whatever follows the
/// header isn't looked at.
#[test]
fn every_type() {
    for kind in 0..=u8::MAX {
        for rest in [&[1, 2, 3][..], &[1, 2, 3, 0, 1, 0xff, 0xff, 9], &[0; 1400]] {
            let msg = [&[kind], rest].concat();
            for downstream_relays in [false, true] {
                let result = request_from(CLIENT, &msg, downstream_relays);
                let expected = match (kind, downstream_relays) {
                    // RFC 9915 §16.3, §16.10, §16.11; RFC 5007 §4.2.2; RFC 6977 §6.2.2
                    (2 | 7 | 10 | 13 | 15 | 19, _) => Err(DropReason::ReplyFromClientLink),
                    (12, false) => Err(DropReason::AlreadyRelayed),
                    (12, true) if msg.len() < RELAY_HEADER => Err(DropReason::TooShort),
                    // RFC 5007 §5
                    (14, false) => Err(DropReason::UntrustedLeasequery),
                    _ => Ok(true),
                };
                let result = result.map(|m| m.ends_with(&option(OPTION_RELAY_MSG, &msg)));
                assert_eq!(result, expected, "{kind}");
            }
            // the way back is for all types: 13 for the next relay agent
            let relayed = reply(&msg);
            let reply = forward_reply(&relayed, &from(2, SERVER), &config(), &host()).unwrap();
            assert_eq!(reply.message, msg);
            let port = if kind == RELAY_REPL {
                SERVER_PORT
            } else {
                CLIENT_PORT
            };
            assert_eq!(reply.port, port);
        }
    }
}

/// RFC 9915 §16: the messages of clients that it defines come by multicast. Relay agents
/// may use unicast, and for other types there is no such rule.
#[test]
fn unicast_from_clients() {
    let mut client = config().client_interfaces.remove(0);
    client.downstream_relays = true;
    let relay_header = relay_message(RELAY_FORW, 0, "::", CLIENT, &[]);
    for kind in 0..=u8::MAX {
        let msg = [&[kind], &relay_header[1..]].concat();
        let to = |destination| {
            let meta = RxMeta {
                destination: ip(destination),
                ..from(3, DOWNSTREAM)
            };
            forward_request(&msg, &meta, &client, &host(), unused).map(|_| ())
        };
        let by_multicast = to("ff02::1:2");
        for unicast in ["fe80::1", LINK_1, "2001:db8::2"] {
            let expected = match kind {
                1 | 3..=6 | 8 | 9 | 11 => Err(DropReason::UnicastFromClient),
                _ => by_multicast,
            };
            assert_eq!(to(unicast), expected, "{kind} to {unicast}");
        }
    }
}

/// A link-local address is ours only on its own link: fe80::2 is on eth0.
#[test]
fn link_local_addresses_of_other_links() {
    assert!(request_from("fe80::2", &solicit(), false).is_ok());
    assert_eq!(
        request_from("fe80::1", &solicit(), false),
        Err(DropReason::BadSource)
    );
    let to = |peer: &str| {
        let mut msg = reply(&[7, 1, 2, 3]);
        msg[18..34].copy_from_slice(&ip(peer).octets());
        forward_reply(&msg, &from(2, SERVER), &config(), &host()).map(|reply| reply.peer)
    };
    assert_eq!(to("fe80::2"), Ok(ip("fe80::2")));
    assert_eq!(to("fe80::1"), Err(DropReason::BadPeerAddress));
    // global ones on any
    for addr in ["2001:db8::2", LINK_2] {
        assert_eq!(
            request_from(addr, &solicit(), false),
            Err(DropReason::BadSource)
        );
        assert_eq!(to(addr), Err(DropReason::BadPeerAddress));
    }
}

#[test]
fn a_message_that_was_relayed() {
    let inner = option(OPTION_RELAY_MSG, &solicit());
    let msg = |hops| {
        relay_message(
            RELAY_FORW,
            hops,
            "2001:db8:9::1",
            CLIENT,
            std::slice::from_ref(&inner),
        )
    };
    // RFC 9915 §19.1.2: the source can tell the link, so link-address is 0
    for hops in 0..HOP_COUNT_LIMIT {
        let relayed = request_from(DOWNSTREAM, &msg(hops), true).unwrap();
        let options = [
            option(OPTION_INTERFACE_ID, b"eth1"),
            option(OPTION_RELAY_MSG, &msg(hops)),
        ];
        let expected = relay_message(RELAY_FORW, hops + 1, "::", DOWNSTREAM, &options);
        assert_eq!(relayed, expected);
    }
    for hops in [HOP_COUNT_LIMIT, 9, 32, 255] {
        assert_eq!(
            request_from(DOWNSTREAM, &msg(hops), true),
            Err(DropReason::TooManyHops)
        );
    }
    // from a link-local address, as an LDRA sends it (RFC 6221 §7.2)
    let relayed = request_from(CLIENT, &msg(0), true).unwrap();
    assert_eq!(relayed[1], 1);
    assert_eq!(relayed[2..18], ip(LINK_1).octets());
    assert_eq!(relayed[18..34], ip(CLIENT).octets());

    // a relay agent on the link doesn't change what applies to clients
    assert_eq!(
        request_from(DOWNSTREAM, &msg(0), false),
        Err(DropReason::AlreadyRelayed)
    );
    let relayed = request_from(CLIENT, &solicit(), true).unwrap();
    assert_eq!(relayed[1], 0);
    // even with relay agents, a reply never comes from a client link
    let from_link = reply(&solicit());
    assert_eq!(
        request_from(DOWNSTREAM, &from_link, true),
        Err(DropReason::ReplyFromClientLink)
    );
}

#[test]
fn requests_that_are_dropped() {
    for len in 0..4 {
        assert_eq!(
            request_from(CLIENT, &solicit()[..len], false),
            Err(DropReason::TooShort)
        );
    }
    assert!(request_from(CLIENT, &solicit()[..4], false).is_ok());
    let header = relay_message(RELAY_FORW, 0, "::", CLIENT, &[]);
    assert_eq!(
        request_from(DOWNSTREAM, &header[..RELAY_HEADER - 1], true),
        Err(DropReason::TooShort)
    );
    assert!(request_from(DOWNSTREAM, &header, true).is_ok());

    // no answer could reach these, or it would reach this host
    for source in [
        "::",
        "::1",
        "ff02::1",
        "::ffff:192.0.2.1",
        LINK_1,
        "fe80::1",
    ] {
        assert_eq!(
            request_from(source, &solicit(), false),
            Err(DropReason::BadSource),
            "{source}"
        );
    }

    // the largest that fits
    let max = MAX_MESSAGE - RELAY_HEADER - 4 - "eth1".len() - 4;
    let relayed = request_from(CLIENT, &vec![1; max], false).unwrap();
    assert_eq!(relayed.len(), MAX_MESSAGE);
    // 16 bits for the length of the datagram, with its own header of 8
    assert_eq!(relayed.len(), 65_527);
    for len in [max + 1, 65_535, 65_536] {
        assert_eq!(
            request_from(CLIENT, &vec![1; len], false),
            Err(DropReason::TooLarge)
        );
    }
}

/// Cut or damaged anywhere, a message from a relay agent is relayed as it is if it has a
/// whole header, and nothing after that is looked at.
#[test]
fn a_relayed_message_cut_anywhere() {
    let options = [
        option(OPTION_INTERFACE_ID, b"port 7"),
        option(OPTION_RELAY_MSG, &solicit()),
    ];
    let msg = relay_message(RELAY_FORW, 0, "::", CLIENT, &options);
    for len in 0..=msg.len() {
        let cut = &msg[..len];
        let result = request_from(CLIENT, cut, true);
        if len < RELAY_HEADER {
            assert_eq!(result, Err(DropReason::TooShort), "{len}");
            continue;
        }
        let options = [
            option(OPTION_INTERFACE_ID, b"eth1"),
            option(OPTION_RELAY_MSG, cut),
        ];
        let expected = relay_message(RELAY_FORW, 1, LINK_1, CLIENT, &options);
        assert_eq!(result.unwrap(), expected, "{len}");
    }
    // without relay agents on the link, its length doesn't matter
    for len in 4..=msg.len() {
        assert_eq!(
            request_from(CLIENT, &msg[..len], false),
            Err(DropReason::AlreadyRelayed)
        );
    }
}

/// T-v6-2: where a reply goes
#[test]
fn replies() {
    let relayed = |link, options: &[Vec<u8>]| relay_message(RELAY_REPL, 7, link, CLIENT, options);
    let message = option(OPTION_RELAY_MSG, &[7, 1, 2, 3]);
    let id = |id: &[u8]| option(OPTION_INTERFACE_ID, id);
    let other = option(65_000, &[1; 300]);
    let client = |msg: Vec<u8>| {
        forward_reply(&msg, &from(2, SERVER), &config(), &host()).map(|reply| {
            assert_eq!(reply.message, [7, 1, 2, 3]);
            assert_eq!((reply.peer, reply.port), (ip(CLIENT), CLIENT_PORT));
            reply.client
        })
    };
    // Interface-Id decides, whatever link-address says, in any order
    for link in [LINK_1, LINK_2, "::", "2001:db8:9::1"] {
        assert_eq!(
            client(relayed(link, &[id(b"eth1"), message.clone()])),
            Ok(0)
        );
        assert_eq!(
            client(relayed(
                link,
                &[message.clone(), other.clone(), id(&[0xff, 0])]
            )),
            Ok(1)
        );
        // and if it isn't known, nothing else does
        for unknown in [&b"eth2"[..], b"", b"eth", b"eth10", b"ETH1"] {
            assert_eq!(
                client(relayed(link, &[id(unknown), message.clone()])),
                Err(DropReason::UnknownLink)
            );
        }
    }
    // link-address without one
    assert_eq!(
        client(relayed(LINK_1, std::slice::from_ref(&message))),
        Ok(0)
    );
    assert_eq!(client(relayed(LINK_2, &[other, message.clone()])), Ok(1));
    for link in ["::", "2001:db8:1::2", "2001:db8::2", "fe80::1"] {
        assert_eq!(
            client(relayed(link, std::slice::from_ref(&message))),
            Err(DropReason::UnknownLink)
        );
    }
}

/// T-v6-3: replies that are dropped
#[test]
fn bad_replies() {
    let check = |msg: &[u8], source: &str| {
        forward_reply(msg, &from(2, source), &config(), &host()).map(|reply| reply.client)
    };
    let good = reply(&[7, 1, 2, 3]);
    assert_eq!(check(&good, SERVER), Ok(0));
    assert_eq!(check(&good, "2001:db8:e::99"), Ok(0));
    for source in [
        "2001:db8:f::11",
        "2001:db8:e:1::1",
        "2001:db8:f::1",
        "fe80::99",
        "::",
    ] {
        assert_eq!(
            check(&good, source),
            Err(DropReason::UnknownServer),
            "{source}"
        );
    }
    for kind in (0..=u8::MAX).filter(|&kind| kind != RELAY_REPL) {
        let msg = [&[kind], &good[1..]].concat();
        assert_eq!(check(&msg, SERVER), Err(DropReason::BadMessageType));
        assert_eq!(check(&msg[..1], SERVER), Err(DropReason::BadMessageType));
    }
    // cut anywhere
    for len in 0..good.len() {
        let reason = match len {
            0..RELAY_HEADER => DropReason::TooShort,
            // between two options, or before the first
            len if len == RELAY_HEADER || len == RELAY_HEADER + 8 => DropReason::NoRelayMessage,
            _ => DropReason::BadOptions,
        };
        assert_eq!(check(&good[..len], SERVER), Err(reason), "{len}");
    }
    // anything after the last option
    for rest in [&[0][..], &[0, 1, 0], &[0, 1, 0, 1], &[0xff; 5]] {
        assert_eq!(
            check(&[&good, rest].concat(), SERVER),
            Err(DropReason::BadOptions)
        );
    }
    assert_eq!(check(&reply(&[]), SERVER), Err(DropReason::NoRelayMessage));
    // two of the same, even if they say the same
    for repeated in [
        option(OPTION_RELAY_MSG, &[7, 1, 2, 3]),
        option(OPTION_INTERFACE_ID, b"eth1"),
    ] {
        assert_eq!(
            check(&[good.clone(), repeated].concat(), SERVER),
            Err(DropReason::RepeatedOption)
        );
    }
    for peer in [
        "::",
        "::1",
        "ff02::1",
        "ff05::1:3",
        "::ffff:192.0.2.1",
        LINK_1,
        "fe80::1",
    ] {
        let mut msg = good.clone();
        msg[18..34].copy_from_slice(&ip(peer).octets());
        assert_eq!(
            check(&msg, SERVER),
            Err(DropReason::BadPeerAddress),
            "{peer}"
        );
    }
}

/// Only one level is unwrapped, however deep it is.
#[test]
fn nested_replies() {
    let mut msg = vec![7, 1, 2, 3];
    for level in 0..1000 {
        let outer = reply(&msg);
        let reply = forward_reply(&outer, &from(2, SERVER), &config(), &host()).unwrap();
        assert_eq!(reply.message, msg);
        let port = if level == 0 { CLIENT_PORT } else { SERVER_PORT };
        assert_eq!(reply.port, port);
        msg = outer;
    }
}

/// xorshift64: the same in each run
fn random(state: &mut u64) -> usize {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state as usize
}

/// T-v6-6: mutated messages in both directions never panic, and what is forwarded is
/// always a part of the input, or the whole input wrapped.
#[test]
fn mutated_messages() {
    let nested = reply(&reply(&[7, 1, 2, 3]));
    let forward = relay_message(
        RELAY_FORW,
        3,
        "::",
        CLIENT,
        &[option(OPTION_RELAY_MSG, &solicit())],
    );
    let seeds = [solicit(), forward, reply(&solicit()), nested];
    let mut client = config().client_interfaces.remove(0);
    client.downstream_relays = true;
    let (config, host) = (config(), host());
    let mut state = 0x9e37_79b9_7f4a_7c15;
    let (mut requests, mut replies) = (0, 0);
    for round in 0..200_000 {
        let mut msg = seeds[round % seeds.len()].clone();
        for _ in 0..random(&mut state) % 4 {
            let at = random(&mut state) % msg.len();
            match random(&mut state) % 4 {
                0 => msg[at] = random(&mut state) as u8,
                1 => msg[at] ^= 1 << (random(&mut state) % 8),
                2 => msg.truncate(at.max(1)),
                _ => msg.insert(at, random(&mut state) as u8),
            }
        }
        if let Ok(relayed) = forward_request(&msg, &from(3, DOWNSTREAM), &client, &host, unused) {
            requests += 1;
            assert!(relayed.ends_with(&msg));
            assert!(relayed[1] <= HOP_COUNT_LIMIT);
        }
        if let Ok(reply) = forward_reply(&msg, &from(2, SERVER), &config, &host) {
            replies += 1;
            assert!(!reply.message.is_empty() && reply.client < 2);
            assert!(
                msg.windows(reply.message.len())
                    .any(|part| part == reply.message)
            );
        }
    }
    // both really got that far
    assert!(
        requests > 10_000 && replies > 10_000,
        "{requests} {replies}"
    );
}
