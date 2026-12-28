use std::{
    collections::HashSet,
    net::Ipv6Addr,
    time::{Duration, Instant, SystemTime},
};

use super::{
    LOG_INTERVAL, LOG_LINES, Neighbors, Pd, RENEWAL_INTERVAL,
    control::{self, Selector},
    snoop::tests::{DUID, PEER, ia, message, prefix},
    store::{self, Saved, Snapshot},
    table::{Binding, Hop, Neighbor, Outcome},
};
use crate::config::{AllowedPrefix, ClientPrefixDelegation, NextHopChange, PrefixDelegation, V6};

const P: &str = "2001:db8:4000::/56";

/// Two interfaces with the same prefixes, which no config allows, and one without.
fn config() -> V6 {
    let mut config = crate::v6::tests::config();
    let prefixes = ClientPrefixDelegation {
        allowed: vec![AllowedPrefix {
            prefix: "2001:db8:4000::/36".parse().unwrap(),
            min_length: 48,
            max_length: 64,
        }],
        max_bindings: 1000,
        max_bindings_per_client: 100,
        allowed_sources: vec![],
    };
    let mut third = config.client_interfaces[0].clone();
    third.name = "eth9".to_owned();
    config.client_interfaces.truncate(2);
    for client in &mut config.client_interfaces {
        client.prefix_delegation = Some(prefixes.clone());
    }
    config.client_interfaces.push(third);
    config.prefix_delegation = Some(PrefixDelegation {
        state_file: "/nowhere/bindings.json".into(),
        control_socket: "/nowhere/control.sock".into(),
        max_bindings: 1000,
        next_hop_change: NextHopChange::Probe,
        routes: None,
        ingress_filter: false,
        loop_filter: false,
        loop_filter_exclude: vec![],
    });
    config
}

/// Says the same about everybody.
struct Always(Neighbor, HashSet<Hop>);

impl Neighbors for Always {
    fn check(&mut self, hop: Hop) -> Neighbor {
        assert!(self.1.contains(&hop));
        self.0
    }

    fn retain(&mut self, wanted: &HashSet<Hop>) {
        self.1.clone_from(wanted);
    }
}

struct Test {
    pd: Pd,
    now: Instant,
    wall: SystemTime,
}

const SECOND: Duration = Duration::from_secs(1);

impl Test {
    fn new() -> Self {
        Self::with(&config())
    }

    fn with(config: &V6) -> Self {
        let now = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + 1_000_000 * SECOND;
        let mut pd = Pd::new(config, now, wall).unwrap();
        assert!(
            pd.snapshot_if_changed(now, wall)
                .unwrap()
                .bindings
                .is_empty()
        );
        Self { pd, now, wall }
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
        self.wall += time;
    }

    fn reply(&mut self, client: usize, peer: &str, net: &str, valid: u32) {
        let msg = message(7, DUID, &[ia(1, &[prefix(net, valid)])]);
        let peer = peer.parse().unwrap();
        self.pd.reply(client, peer, &msg, self.now);
    }

    fn tick(&mut self, answer: Neighbor) -> Option<Snapshot> {
        let mut neighbors = Always(answer, HashSet::new());
        self.pd.tick(self.now, self.wall, &mut neighbors)
    }

    fn hops(&self) -> Vec<(usize, String)> {
        let bindings = self.pd.table.bindings();
        bindings
            .map(|b| (b.hop.client, b.hop.address.to_string()))
            .collect()
    }

    /// Through the file format, to a new process.
    fn restart(&self, saved: &Snapshot, wall: SystemTime) -> (Pd, Vec<String>, usize) {
        let mut pd = Pd::new(&config(), self.now, wall).unwrap();
        let entries = saved.bindings.iter().map(|binding| store::SavedBinding {
            prefix: binding.prefix,
            interface: saved.interface(binding).to_owned(),
            next_hop: binding.hop.address,
            duid: binding.duid.clone(),
            iaid: binding.iaid,
            link_layer: binding.link_layer,
            expires_at: saved
                .seconds_left(binding)
                .map(|left| store::unix_seconds(saved.wall) + left),
        });
        let saved = Saved {
            written_at: store::unix_seconds(saved.wall),
            nft_table: saved.nft_table,
            routes: saved.routes.clone(),
            bindings: entries.collect(),
        };
        let (problems, expired) = pd.restore(saved, self.now, wall);
        (pd, problems, expired)
    }
}

#[test]
fn only_if_it_is_configured() {
    let now = Instant::now();
    assert!(Pd::new(&crate::v6::tests::config(), now, SystemTime::now()).is_none());
    let mut test = Test::new();
    test.reply(2, PEER, P, 900);
    assert!(test.hops().is_empty());
    assert_eq!(test.pd.refused(2), 0);
}

/// The filters get every change, also those that are saved only later.
#[test]
fn entries_for_the_filters() {
    let mut test = Test::new();
    let count = |test: &mut Test| test.pd.entries_if_changed().map(|entries| entries.len());
    assert_eq!(count(&mut test), Some(0), "at the start");
    assert_eq!(count(&mut test), None);
    test.reply(0, PEER, P, 900);
    let entries = test.pd.entries_if_changed().unwrap();
    let expected = crate::pd::filter::Entry {
        prefix: P.parse().unwrap(),
        client: 0,
        next_hop: PEER.parse().unwrap(),
        link_layer: None,
        expires: Some(test.now + 900 * SECOND),
    };
    assert_eq!(entries[..], [expected]);
    // refused, or not decided yet
    test.reply(0, PEER, "2001:db8:9::/56", 900);
    test.reply(1, PEER, P, 900);
    assert_eq!(count(&mut test), None);
    test.pass(SECOND);
    test.reply(0, PEER, P, 900);
    let entries = test.pd.entries_if_changed().unwrap();
    assert_eq!(entries[0].expires, Some(test.now + 900 * SECOND));
    let release = message(8, DUID, &[ia(1, &[prefix(P, 0)])]);
    let peer = PEER.parse().unwrap();
    test.pd.request(0, peer, &release, None, test.now);
    assert_eq!(count(&mut test), Some(0));
    test.reply(0, PEER, P, 900);
    assert_eq!(count(&mut test), Some(1));
    test.reply(0, PEER, P, 0);
    assert_eq!(count(&mut test), Some(0));
    test.reply(0, PEER, P, 900);
    assert_eq!(count(&mut test), Some(1));
    test.pd.clear(&crate::pd::control::Selector::All).unwrap();
    assert_eq!(count(&mut test), Some(0));
}

/// The same for the note which routes there can be.
#[test]
fn routes_are_noted() {
    let mut test = Test::new();
    test.pd.set_routes(vec![]);
    assert!(test.tick(Neighbor::Unknown).is_none());
    let origin = crate::pd::routes::Origin {
        table: 254,
        protocol: 87,
    };
    for origins in [vec![origin], vec![]] {
        test.pd.set_routes(origins.clone());
        assert_eq!(test.tick(Neighbor::Unknown).unwrap().routes, origins);
        test.pd.set_routes(origins);
        assert!(test.tick(Neighbor::Unknown).is_none());
    }
}

/// The note that there is an nftables table is saved once.
#[test]
fn a_table_is_noted() {
    let mut test = Test::new();
    test.pd.set_nft_table(false);
    assert!(test.tick(Neighbor::Unknown).is_none());
    for exists in [true, false] {
        test.pd.set_nft_table(exists);
        assert_eq!(test.tick(Neighbor::Unknown).unwrap().nft_table, exists);
        test.pd.set_nft_table(exists);
        assert!(test.tick(Neighbor::Unknown).is_none());
    }
}

#[test]
fn from_the_reply_to_the_release() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    assert_eq!(test.hops(), [(0, PEER.to_owned())]);
    let saved = test.tick(Neighbor::Unknown).expect("it changed");
    assert_eq!(saved.seconds_left(&saved.bindings[0]), Some(900));
    test.pass(SECOND / 2);
    assert!(test.tick(Neighbor::Unknown).is_none());
    let release = message(8, DUID, &[ia(1, &[prefix(P, 0)])]);
    let peer = PEER.parse().unwrap();
    for (client, source) in [(1, peer), (0, "fe80::c2".parse().unwrap()), (2, peer)] {
        test.pd.request(client, source, &release, None, test.now);
        test.pd
            .request(client, source, &message(9, DUID, &[]), None, test.now);
    }
    test.pd.request(0, peer, &release[..20], None, test.now);
    assert_eq!(test.hops().len(), 1);
    test.pd.request(0, peer, &release, None, test.now);
    assert!(test.hops().is_empty());
    assert!(test.tick(Neighbor::Unknown).unwrap().bindings.is_empty());
}

#[test]
fn lifetimes() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    test.reply(0, PEER, "2001:db8:4001::/56", u32::MAX);
    test.reply(0, PEER, "2001:db8:4002::/56", 0);
    assert_eq!(test.hops().len(), 2);
    test.pass(899 * SECOND);
    let saved = test.tick(Neighbor::Unknown).unwrap();
    let left: Vec<_> = saved
        .bindings
        .iter()
        .map(|b| saved.seconds_left(b))
        .collect();
    assert_eq!(left, [Some(1), None]);
    test.pass(SECOND);
    assert_eq!(test.tick(Neighbor::Unknown).unwrap().bindings.len(), 1);
    test.reply(0, PEER, "2001:db8:4001::/56", 0);
    assert!(test.hops().is_empty());
}

/// Refused ones are counted, and don't fill the log.
#[test]
fn refused() {
    let mut test = Test::new();
    test.reply(0, PEER, "2001:db8:5000::/56", 900);
    test.pd
        .reply(1, PEER.parse().unwrap(), &[7, 1, 2], test.now);
    let net = |i| format!("2001:db8:5000:{i:x}::/64");
    let many: Vec<_> = (0..300).map(|i| prefix(&net(i), 1)).collect();
    let msg = message(7, DUID, &[ia(1, &many)]);
    test.pd.reply(1, PEER.parse().unwrap(), &msg, test.now);
    let refused: Vec<_> = (0..3).map(|i| test.pd.refused(i)).collect();
    assert_eq!(refused, [1, 1 + 1 + 256, 0]);
    // the changes have lines of their own
    assert!(test.pd.may_log(1));
    let (log, lines) = (&mut test.pd.refusal_log[1], u64::from(LOG_LINES));
    assert_eq!((log.lines, log.left_out), (LOG_LINES, 258 - lines));
    assert_eq!(log.renew(test.now + LOG_INTERVAL - SECOND), 0);
    assert_eq!(log.renew(test.now + LOG_INTERVAL), 258 - lines);
    assert!(log.allow());
    log.lines = LOG_LINES;
    assert!(!log.allow());
    test.pass(3 * LOG_INTERVAL);
    test.tick(Neighbor::Unknown);
    let logs = [&test.pd.log[1], &test.pd.refusal_log[1]];
    assert_eq!(logs.map(|log| (log.lines, log.left_out)), [(0, 0); 2]);
}

/// The largest table, in one prefix, and Replies with that prefix as often as possible, or
/// with one of each length. Before, this took seconds, in which nothing was relayed.
#[test]
fn the_most_expensive_reply() {
    let start: Ipv6Addr = "2001:db8:4000::".parse().unwrap();
    let net = |len| format!("{start}/{len}");
    let same: Vec<_> = (0..256).map(|_| prefix(&net(48), 900)).collect();
    let each: Vec<_> = (48..=64).map(|len| prefix(&net(len), 900)).collect();
    for change in [NextHopChange::Probe, NextHopChange::Follow] {
        let mut config = config();
        let general = config.prefix_delegation.as_mut().unwrap();
        (general.max_bindings, general.next_hop_change) = (16_384, change);
        for client in &mut config.client_interfaces[..2] {
            let limits = client.prefix_delegation.as_mut().unwrap();
            limits.max_bindings = 16_384;
            limits.max_bindings_per_client = 16_384;
        }
        let mut test = Test::with(&config);
        // so that nothing changes, also with `follow`
        test.pd.table.set_client_limit(1, 0);
        for i in 0..16_384_u128 {
            let binding = Binding {
                prefix: ipnet::Ipv6Net::new((start.to_bits() + (i << 64)).into(), 64).unwrap(),
                hop: Hop {
                    client: 0,
                    address: PEER.parse().unwrap(),
                },
                duid: DUID.into(),
                iaid: 1,
                link_layer: None,
                expires: None,
            };
            assert_eq!(test.pd.table.learn(binding, test.now), Outcome::Created);
        }
        for (prefixes, refused) in [(&same, 1), (&each, 17)] {
            let msg = message(7, DUID, &[ia(1, prefixes)]);
            let before = test.pd.refused(1);
            let start = Instant::now();
            test.pd.reply(1, PEER.parse().unwrap(), &msg, test.now);
            let elapsed = start.elapsed();
            assert_eq!(test.pd.refused(1) - before, refused);
            // a few milliseconds in a release build
            assert!(elapsed < 2 * SECOND, "{elapsed:?}");
        }
        assert_eq!(test.hops().len(), 16_384);
    }
}

/// The same prefix twice is learned once. One that moves from an IA_PD to another isn't lost.
#[test]
fn twice_in_one_reply() {
    let peer = PEER.parse().unwrap();
    let with = |iaid, valid| ia(iaid, &[prefix(P, valid)]);
    for (ias, expected) in [
        ([with(1, 900), with(2, 900)], Some(1)),
        ([with(1, 0), with(2, 900)], Some(2)),
        ([with(2, 900), with(1, 0)], Some(2)),
        ([with(1, 900), with(1, 0)], None),
    ] {
        let mut test = Test::new();
        test.reply(0, PEER, P, 900);
        test.pd.reply(0, peer, &message(7, DUID, &ias), test.now);
        let iaid = test.pd.table.bindings().next().map(|b| b.iaid);
        assert_eq!(iaid, expected);
    }
}

/// Renewals are saved once a minute, everything else at once.
#[test]
fn when_it_is_saved() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    assert!(test.tick(Neighbor::Unknown).is_some());
    let mut saved = 0;
    for _ in 0..180 {
        test.pass(SECOND);
        test.reply(0, PEER, P, 900);
        if let Some(snapshot) = test.tick(Neighbor::Unknown) {
            assert_eq!(snapshot.seconds_left(&snapshot.bindings[0]), Some(900));
            saved += 1;
        }
    }
    assert_eq!(saved, 3);
    // nothing is left to do, not even later
    test.pass(2 * RENEWAL_INTERVAL);
    assert!(test.tick(Neighbor::Unknown).is_none());
    assert!(test.pd.last_snapshot(test.now, test.wall).is_none());
    // the first one after a while doesn't wait
    test.reply(0, PEER, P, 900);
    assert!(test.tick(Neighbor::Unknown).is_some());
    // the end doesn't either
    test.pass(SECOND);
    test.reply(0, PEER, P, 900);
    assert!(test.tick(Neighbor::Unknown).is_none());
    assert!(test.pd.last_snapshot(test.now, test.wall).is_some());
    // a new one takes the renewed ones along, and another holder counts as new
    test.reply(0, PEER, P, 900);
    test.reply(0, PEER, "2001:db8:4001::/56", 900);
    assert_eq!(test.tick(Neighbor::Unknown).unwrap().bindings.len(), 2);
    test.pass(SECOND);
    assert!(test.tick(Neighbor::Unknown).is_none());
    let other = message(7, &[0, 3, 9], &[ia(1, &[prefix(P, 900)])]);
    test.pd.reply(0, PEER.parse().unwrap(), &other, test.now);
    assert!(test.tick(Neighbor::Unknown).is_some());
}

/// After 256 prefixes in a Release, the rest isn't read. That mustn't end what it doesn't
/// name.
#[test]
fn a_release_that_is_too_long() {
    const Q: &str = "2001:db8:4001::/56";
    let peer = PEER.parse().unwrap();
    let mut test = Test::new();
    let both = ia(2, &[prefix(P, 900), prefix(Q, 900)]);
    test.pd.reply(0, peer, &message(7, DUID, &[both]), test.now);
    let net = |i| format!("2001:db8:4002:{i:x}::/64");
    let first: Vec<_> = (0..256).map(|i| prefix(&net(i), 0)).collect();
    for (named, left) in [(&first[..], 2), (&first[..255], 1)] {
        let msg = message(8, DUID, &[ia(1, named), ia(2, &[prefix(P, 0)])]);
        test.pd.request(0, peer, &msg, None, test.now);
        assert_eq!(test.hops().len(), left);
    }
}

/// A refused change of the client is counted as the other limits are, and isn't saved.
#[test]
fn another_client_at_its_limit() {
    const Q: &str = "2001:db8:4001::/56";
    let mut test = Test::new();
    test.pd.table.set_client_limit(0, 1);
    test.reply(0, PEER, P, 900);
    let peer = PEER.parse().unwrap();
    let msg = message(7, &[0, 3, 9], &[ia(1, &[prefix(Q, 900)])]);
    test.pd.reply(0, peer, &msg, test.now);
    assert!(test.tick(Neighbor::Unknown).is_some());
    test.reply(0, PEER, Q, 900);
    assert_eq!((test.pd.refused(0), test.pd.refusal_log[0].lines), (1, 1));
    test.pass(SECOND);
    assert!(test.tick(Neighbor::Unknown).is_none());
    let bindings = test.pd.table.bindings();
    let duids: Vec<_> = bindings.map(|binding| binding.duid.to_vec()).collect();
    assert_eq!(duids, [DUID, &[0, 3, 9]]);
}

/// The address comes from the request that the Reply answers.
#[test]
fn link_layer_address() {
    let mut test = Test::new();
    let msg = message(7, DUID, &[ia(1, &[prefix(P, 900)])]);
    let peer: Ipv6Addr = PEER.parse().unwrap();
    let mac = Some([2, 0, 0, 0, 0, 9]);
    for (kind, client, id, expected) in [
        (3, 0, 3, mac),
        (1, 0, 3, mac),
        // another message, or on another link
        (3, 0, 4, None),
        (3, 1, 3, None),
    ] {
        let request = [kind, 1, 2, id];
        test.pd.request(client, peer, &request, mac, test.now);
        test.pd.reply(0, peer, &msg, test.now);
        let binding = test.pd.table.clear(|_| true).pop().unwrap();
        assert_eq!(binding.link_layer, expected, "{kind} {client} {id}");
        test.pass(5 * SECOND);
        test.tick(Neighbor::Unknown);
    }
}

/// After many requests, or other messages, there is room for the next.
#[test]
fn link_layer_address_after_a_flood() {
    let peer = PEER.parse().unwrap();
    let mac = Some([2, 0, 0, 0, 0, 9]);
    let msg = message(7, DUID, &[ia(1, &[prefix(P, 900)])]);
    for (kind, expected) in [(11, mac), (3, None)] {
        let mut test = Test::new();
        for i in 0..2000_u16 {
            let [a, b] = i.to_be_bytes();
            test.pd.request(0, peer, &[kind, 9, a, b], None, test.now);
        }
        for expected in [expected, mac] {
            test.pd.request(0, peer, &[1, 1, 2, 3], mac, test.now);
            test.pd.reply(0, peer, &msg, test.now);
            let binding = test.pd.table.clear(|_| true).pop().unwrap();
            assert_eq!(binding.link_layer, expected, "{kind}");
            test.pass(5 * SECOND);
            test.tick(Neighbor::Unknown);
        }
    }
}

/// Each IA_PD of a Release for itself, also if an IAID is there twice.
#[test]
fn releases() {
    const Q: &str = "2001:db8:4001::/56";
    const R: &str = "2001:db8:4002::/56";
    let peer = PEER.parse().unwrap();
    let named = |iaid, nets: &[&str]| {
        let prefixes: Vec<_> = nets.iter().map(|net| prefix(net, 0)).collect();
        ia(iaid, &prefixes)
    };
    // P and Q are of the IA_PD 1, and R of 2
    let releases: [(&[Vec<u8>], &[&str]); 7] = [
        (&[named(1, &[P])], &[Q, R]),
        (&[named(1, &[P]), named(1, &[Q])], &[R]),
        (&[named(1, &[P]), named(1, &[])], &[R]),
        (&[named(1, &[]), named(1, &[P])], &[R]),
        (&[named(2, &[P]), named(3, &[])], &[P, Q, R]),
        (&[named(2, &[]), named(1, &[R])], &[P, Q]),
        (&[named(1, &[P, Q]), named(2, &[R])], &[]),
    ];
    for (i, (ias, left)) in releases.into_iter().enumerate() {
        let mut test = Test::new();
        let first = ia(1, &[prefix(P, 900), prefix(Q, 900)]);
        let msg = message(7, DUID, &[first, ia(2, &[prefix(R, 900)])]);
        test.pd.reply(0, peer, &msg, test.now);
        let msg = message(8, DUID, ias);
        test.pd.request(0, peer, &msg, None, test.now);
        let bindings = test.pd.table.bindings();
        let bindings: Vec<_> = bindings.map(|b| b.prefix.to_string()).collect();
        assert_eq!(bindings, left, "{i}");
    }
}

#[test]
fn a_new_next_hop() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    test.reply(1, PEER, P, 900);
    assert!(test.tick(Neighbor::Pending).is_some());
    assert!(test.tick(Neighbor::Alive).is_none());
    assert_eq!(test.pd.refused(1), 1);
    assert_eq!(test.hops(), [(0, PEER.to_owned())]);
    test.reply(1, PEER, P, 900);
    let saved = test.tick(Neighbor::Gone).unwrap();
    assert_eq!(saved.interface(&saved.bindings[0]), "eth2");
}

/// If the wall clock is set, the times in the file have to be too.
#[test]
fn clock_steps() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    assert!(test.tick(Neighbor::Unknown).is_some());
    for step in [1000 * SECOND, 3 * SECOND] {
        test.pass(SECOND);
        test.wall += step;
        assert!(test.tick(Neighbor::Unknown).is_some());
        assert!(test.tick(Neighbor::Unknown).is_none());
        test.wall -= step;
        let saved = test.tick(Neighbor::Unknown).unwrap();
        assert_eq!(saved.wall, test.wall);
    }
    // it drifts
    test.wall += SECOND;
    assert!(test.tick(Neighbor::Unknown).is_none());
    // the binding doesn't care
    assert_eq!(test.hops().len(), 1);
}

#[test]
fn restarts() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    test.reply(1, PEER, "2001:db8:4001::/56", u32::MAX);
    let saved = test.pd.snapshot(test.now, test.wall);
    let left = |pd: &Pd, now, wall| -> Vec<_> {
        let snapshot = pd.snapshot(now, wall);
        let bindings = snapshot.bindings.iter();
        bindings.map(|b| snapshot.seconds_left(b)).collect()
    };
    let (now, wall) = (test.now, test.wall);
    for (later, expected, expired) in [
        (wall + 100 * SECOND, &[Some(800), None][..], 0),
        (wall + 900 * SECOND, &[None], 1),
        // the clock isn't set yet, so nobody knows how long it took
        (SystemTime::UNIX_EPOCH, &[Some(900), None], 0),
    ] {
        let (mut pd, problems, count) = test.restart(&saved, later);
        assert_eq!((problems.len(), count), (0, expired));
        assert_eq!(left(&pd, now, later), expected);
        // and saved again at once
        assert!(pd.snapshot_if_changed(now, later).is_some());
    }
}

/// What doesn't fit the config any more is dropped, and said so.
#[test]
fn restart_with_another_config() {
    let mut test = Test::new();
    test.reply(0, PEER, P, 900);
    let good = test.pd.snapshot(test.now, test.wall);
    let edited = |edit: &dyn Fn(&mut Snapshot)| {
        let mut saved = good.clone();
        edit(&mut saved);
        let (pd, problems, _) = test.restart(&saved, test.wall);
        (pd.table.bindings().count(), problems)
    };
    let (kept, problems) = edited(&|_| {});
    assert_eq!((kept, problems.len()), (1, 0));
    let (kept, problems) = edited(&|s| s.names = ["gone".to_owned()].into());
    assert_eq!((kept, problems.len()), (0, 1));
    assert!(
        problems[0].contains("no client interface \"gone\""),
        "{problems:?}"
    );
    let other = "2001:db8:5000::/56".parse().unwrap();
    let (kept, problems) = edited(&|s| s.bindings[0].prefix = other);
    assert_eq!(kept, 0);
    assert!(problems[0].contains("`allowed`"), "{problems:?}");
    // twice, or overlapping one of somebody else
    let (kept, problems) = edited(&|s| s.bindings.push(s.bindings[0].clone()));
    assert_eq!((kept, problems.len()), (1, 1));
    let (kept, problems) = edited(&|s| {
        let mut part = s.bindings[0].clone();
        part.prefix = "2001:db8:4000::/60".parse().unwrap();
        part.hop.client = 1;
        s.bindings.push(part);
    });
    assert_eq!((kept, problems.len()), (1, 1));
}

#[test]
fn clear() {
    let mut test = Test::new();
    let fill = |test: &mut Test| {
        test.reply(0, PEER, P, 900);
        test.reply(0, PEER, "2001:db8:4001::/56", 900);
        test.reply(1, PEER, "2001:db8:4002::/56", 900);
        test.tick(Neighbor::Unknown);
    };
    for (selector, expected) in [
        (Selector::Prefix(P.parse().unwrap()), 1),
        (Selector::Prefix("2001:db8:4000::/36".parse().unwrap()), 0),
        (Selector::Client(control::ClientId(DUID.to_vec())), 3),
        (Selector::Client(control::ClientId(vec![1, 2, 3])), 0),
        (Selector::Interface("eth1".to_owned()), 2),
        (Selector::All, 3),
    ] {
        fill(&mut test);
        assert_eq!(test.pd.clear(&selector), Ok(expected), "{selector:?}");
        assert_eq!(test.hops().len(), 3 - expected);
        assert_eq!(test.tick(Neighbor::Unknown).is_some(), expected > 0);
    }
    for name in ["eth9", "gone"] {
        assert!(
            test.pd
                .clear(&Selector::Interface(name.to_owned()))
                .is_err()
        );
    }

    // a prefix is cleared for the one who waits, everything else is forgotten
    for (selector, client) in [
        (Selector::Prefix(P.parse().unwrap()), Some(1)),
        (Selector::All, None),
    ] {
        test.pd.clear(&Selector::All).unwrap();
        test.reply(0, PEER, P, 900);
        test.reply(1, PEER, P, 900);
        assert_eq!(test.pd.clear(&selector), Ok(1));
        test.tick(Neighbor::Alive);
        assert_eq!(test.hops().first().map(|(client, _)| *client), client);
    }
}
