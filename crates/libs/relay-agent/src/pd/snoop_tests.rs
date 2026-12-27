use std::{net::Ipv6Addr, slice::from_ref};

use ipnet::Ipv6Net;

use super::{Delegation, Ia, MAX_IAS, MAX_PREFIXES, Malformed, Prefix, release, reply};

pub const PEER: &str = "fe80::c1";
pub const DUID: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
const XID: [u8; 3] = [1, 2, 3];

pub fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

fn prefix_with(net: &str, preferred: u32, valid: u32, options: &[u8]) -> Vec<u8> {
    let net: Ipv6Net = net.parse().unwrap();
    let data = [
        &preferred.to_be_bytes()[..],
        &valid.to_be_bytes(),
        &[net.prefix_len()],
        &net.addr().octets(),
        options,
    ];
    option(26, &data.concat())
}

pub fn prefix(net: &str, valid: u32) -> Vec<u8> {
    prefix_with(net, valid.min(600), valid, &[])
}

fn ia_with(iaid: u32, t1: u32, t2: u32, options: &[Vec<u8>]) -> Vec<u8> {
    let numbers = [iaid, t1, t2].map(u32::to_be_bytes).concat();
    option(25, &[numbers, options.concat()].concat())
}

pub fn ia(iaid: u32, options: &[Vec<u8>]) -> Vec<u8> {
    ia_with(iaid, 300, 480, options)
}

/// With the identifiers of client and server.
pub fn message(kind: u8, duid: &[u8], options: &[Vec<u8>]) -> Vec<u8> {
    let ids = [option(1, duid), option(2, &[0, 2, 9])].concat();
    [vec![kind], XID.to_vec(), ids, options.concat()].concat()
}

fn relayed(kind: u8, link: &str, peer: &str, message: &[u8]) -> Vec<u8> {
    let address = |addr: &str| addr.parse::<Ipv6Addr>().unwrap().octets();
    let header = [&[kind, 0][..], &address(link), &address(peer)].concat();
    [header, option(18, b"p1"), option(9, message)].concat()
}

fn peer() -> Ipv6Addr {
    PEER.parse().unwrap()
}

fn found(ias: &[(u32, &[(&str, u32)])]) -> Delegation<'static> {
    let ias = ias.iter().map(|&(iaid, prefixes)| Ia {
        iaid,
        prefixes: prefixes
            .iter()
            .map(|&(net, valid)| Prefix {
                net: net.parse().unwrap(),
                valid,
            })
            .collect(),
    });
    Delegation {
        transaction_id: XID,
        duid: DUID,
        ias: ias.collect(),
        truncated: false,
    }
}

#[test]
fn several_prefixes_and_ias() {
    let options = [
        ia(
            1,
            &[
                prefix("2001:db8:1::/56", 900),
                prefix("2001:db8:2::/60", u32::MAX),
            ],
        ),
        // addresses, and what nobody knows
        option(3, &[0; 12]),
        option(999, &[1]),
        // the bits after the length count for nothing
        ia(2, &[prefix("2001:db8:3::77/48", 0)]),
        ia(3, &[]),
    ];
    let expected = found(&[
        (
            1,
            &[("2001:db8:1::/56", 900), ("2001:db8:2::/60", u32::MAX)],
        ),
        (2, &[("2001:db8:3::/48", 0)]),
        (3, &[]),
    ]);
    let msg = message(7, DUID, &options);
    assert_eq!(reply(&msg, peer()), Ok(Some(expected.clone())));
    assert_eq!(release(&msg, peer()), Ok(None));
    let msg = message(8, DUID, &options);
    assert_eq!(release(&msg, peer()), Ok(Some(expected)));
    assert_eq!(reply(&msg, peer()), Ok(None));
    // an Advertise delegates nothing yet, and nor do requests
    for kind in (0..=255).filter(|kind| ![7, 8, 12, 13].contains(kind)) {
        let msg = message(kind, DUID, &options);
        assert_eq!(reply(&msg, peer()), Ok(None), "{kind}");
        assert_eq!(release(&msg, peer()), Ok(None), "{kind}");
    }
}

/// What a client has to ignore isn't delegated to it.
#[test]
fn what_the_client_ignores() {
    let good = prefix("2001:db8:1::/56", 900);
    let failed = option(13, &[0, 6, b'x']);
    let success = option(13, &[0, 0]);
    let of = |options: &[Vec<u8>]| {
        let msg = message(7, DUID, options);
        let delegation = reply(&msg, peer()).unwrap();
        delegation.map_or(0, |d| d.ias.iter().map(|ia| ia.prefixes.len()).sum())
    };
    for (options, expected) in [
        (vec![ia(1, from_ref(&good))], 1),
        (vec![ia(1, &[good.clone(), success.clone()]), success], 1),
        // the whole, an IA_PD, a prefix
        (vec![ia(1, from_ref(&good)), failed.clone()], 0),
        (
            vec![
                ia(1, &[good.clone(), failed.clone()]),
                ia(2, from_ref(&good)),
            ],
            1,
        ),
        (
            vec![ia(
                1,
                &[prefix_with("2001:db8:1::/56", 1, 9, &failed), good.clone()],
            )],
            1,
        ),
        // preferred > valid
        (
            vec![ia(
                1,
                &[prefix_with("2001:db8:1::/56", 10, 9, &[]), good.clone()],
            )],
            1,
        ),
        (vec![ia_with(1, 10, 9, from_ref(&good))], 0),
        (vec![ia_with(1, 10, 0, from_ref(&good))], 1),
    ] {
        assert_eq!(of(&options), expected, "{options:?}");
    }
    // in a Release, all of that means nothing
    let options = [
        ia_with(
            1,
            10,
            9,
            &[prefix_with("2001:db8:1::/56", 10, 9, &[]), failed.clone()],
        ),
        failed,
    ];
    let msg = message(8, DUID, &options);
    let expected = found(&[(1, &[("2001:db8:1::/56", 9)])]);
    assert_eq!(release(&msg, peer()), Ok(Some(expected)));
}

#[test]
fn malformed() {
    let good = ia(1, &[prefix("2001:db8:1::/56", 900)]);
    let ids = [option(1, DUID), option(2, &[0, 2, 9])];
    let raw = |options: &[Vec<u8>]| [vec![7, 1, 2, 3], options.concat()].concat();
    for options in [
        // no client or server, twice, with an impossible length
        vec![ids[0].clone(), good.clone()],
        vec![ids[1].clone(), good.clone()],
        vec![ids[0].clone(), ids[0].clone(), ids[1].clone(), good.clone()],
        vec![ids[0].clone(), ids[1].clone(), ids[1].clone(), good.clone()],
        vec![option(1, &[1, 2]), ids[1].clone(), good.clone()],
        vec![option(1, &[0; 131]), ids[1].clone(), good.clone()],
        // too short, or past the end, at each level
        vec![ids.concat(), option(25, &[0; 11])],
        vec![ids.concat(), ia(1, &[option(26, &[0; 24])])],
        vec![ids.concat(), ia(1, &[vec![0, 26, 0, 25, 1]])],
        vec![
            ids.concat(),
            ia(1, &[prefix_with("::/0", 0, 1, &[0, 13, 0])]),
        ],
        vec![ids.concat(), ia(1, &[option(13, &[0])])],
        vec![ids.concat(), good.clone(), vec![0, 25, 0, 99]],
        vec![ids.concat(), good.clone(), option(13, &[])],
        vec![
            ids.concat(),
            ia(1, &[option(26, &[&[0; 8][..], &[129], &[0; 16]].concat())]),
        ],
    ] {
        assert_eq!(reply(&raw(&options), peer()), Err(Malformed), "{options:?}");
    }
    assert_eq!(reply(&[7, 1], peer()), Err(Malformed));
    assert_eq!(reply(&[], peer()), Ok(None));
    for len in [3, 130] {
        let duid = vec![5; len];
        let msg = message(7, &duid, from_ref(&good));
        assert_eq!(reply(&msg, peer()).unwrap().unwrap().duid, duid);
    }
}

/// Only for clients on the link itself, also behind switches that relay.
#[test]
fn through_relay_agents() {
    let options = [ia(1, &[prefix("2001:db8:1::/56", 900)])];
    let expected = Ok(Some(found(&[(1, &[("2001:db8:1::/56", 900)])])));
    for (kind, inner) in [
        (13, message(7, DUID, &options)),
        (12, message(8, DUID, &options)),
    ] {
        let read = |msg: &[u8], from: &str| {
            let from = from.parse().unwrap();
            let read = if kind == 13 { reply } else { release };
            read(msg, from).map(|found| found.map(|d| Delegation { duid: DUID, ..d }))
        };
        let switch = relayed(kind, "::", PEER, &inner);
        assert_eq!(read(&switch, PEER), expected);
        let two = relayed(kind, "::", PEER, &switch);
        assert_eq!(read(&two, PEER), expected);
        // a router: it has a link-address, or its own address is the peer
        let router = relayed(kind, "2001:db8:9::1", PEER, &inner);
        assert_eq!(read(&router, PEER), Ok(None));
        assert_eq!(read(&switch, "fe80::c2"), Ok(None));
        assert_eq!(read(&relayed(kind, "::", PEER, &router), PEER), Ok(None));
        // a client that isn't on the link, or doesn't say so
        assert_eq!(read(&inner, "2001:db8:1::77"), Ok(None));
        // the other direction
        assert_eq!(
            read(&relayed(25 - kind, "::", PEER, &inner), PEER),
            Ok(None)
        );

        let mut nested = inner.clone();
        for _ in 0..8 {
            nested = relayed(kind, "::", PEER, &nested);
        }
        assert_eq!(read(&nested, PEER), expected);
        for _ in 0..500 {
            nested = relayed(kind, "::", PEER, &nested);
        }
        assert_eq!(read(&nested, PEER), Err(Malformed));
        let mut twice = switch.clone();
        twice.extend(option(9, &inner));
        assert_eq!(read(&twice, PEER), Err(Malformed));
        assert_eq!(read(&switch[..34], PEER), Err(Malformed));
        assert_eq!(read(&switch[..33], PEER), Err(Malformed));
    }
}

#[test]
fn bounded() {
    let many: Vec<_> = (0..2000).map(|_| prefix("2001:db8:1::/56", 900)).collect();
    // An IA_PD that lost all of its prefixes is left out, and one that never had any isn't.
    let ias = [ia(1, &many), ia(2, &many[..5]), ia(3, &[])];
    for kind in [7, 8] {
        let read = if kind == 7 { reply } else { release };
        let msg = message(kind, DUID, &ias);
        let delegation = read(&msg, peer()).unwrap().unwrap();
        let ias = delegation.ias.iter();
        let counts: Vec<_> = ias.map(|ia| (ia.iaid, ia.prefixes.len())).collect();
        assert_eq!(
            (delegation.truncated, &counts[..]),
            (true, &[(1, MAX_PREFIXES), (3, 0)][..])
        );
    }

    let many: Vec<_> = (0..4000).map(|i| ia(i, &[])).collect();
    let msg = message(8, DUID, &many);
    let delegation = release(&msg, peer()).unwrap().unwrap();
    assert_eq!(
        (delegation.truncated, delegation.ias.len()),
        (true, MAX_IAS)
    );
    // as many as are possible aren't too many
    let msg = message(8, DUID, &many[..MAX_IAS]);
    assert!(!release(&msg, peer()).unwrap().unwrap().truncated);
}

/// Whatever is in it, nothing panics.
#[test]
fn random_mutations() {
    let options = [
        ia(1, &[prefix("2001:db8:1::/56", 900), option(13, &[0, 0])]),
        ia(2, &[prefix("2001:db8:2::/56", 0)]),
        option(13, &[0, 0]),
    ];
    let inner = message(7, DUID, &options);
    let valid = [inner.clone(), relayed(13, "::", PEER, &inner)];
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    let mut read = 0;
    for i in 0..200_000 {
        let mut msg = valid[i % 2].clone();
        for _ in 0..=random(4) {
            let at = random(msg.len());
            match random(3) {
                0 => msg[at] = random(256) as u8,
                1 => msg.truncate(at.max(1)),
                _ => msg.insert(at, random(256) as u8),
            }
        }
        if let Ok(Some(found)) = reply(&msg, peer()) {
            read += 1;
            assert!(found.ias.iter().map(|ia| ia.prefixes.len()).sum::<usize>() <= 4);
        }
        msg[0] = 8;
        let _ = release(&msg, peer());
    }
    assert!(read > 1000, "{read}");
}
