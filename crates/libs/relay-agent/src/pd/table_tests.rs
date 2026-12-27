use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::Ipv6Addr,
    time::{Duration, Instant},
};

use ipnet::Ipv6Net;

use super::{Binding, Duid, Hop, MAX_CANDIDATES, Neighbor, Outcome, Refusal, Table};
use crate::config::{AllowedPrefix, ClientPrefixDelegation, NextHopChange};

const A: &str = "fe80::a";
const B: &str = "fe80::b";
const P: &str = "2001:db8:4000::/56";
const Q: &str = "2001:db8:4000:100::/56";

fn net(net: &str) -> Ipv6Net {
    net.parse().unwrap()
}

fn hop(client: usize, address: &str) -> Hop {
    Hop {
        client,
        address: address.parse().unwrap(),
    }
}

fn limits(
    prefix: &str,
    max_bindings: usize,
    max_bindings_per_client: usize,
) -> Option<ClientPrefixDelegation> {
    Some(ClientPrefixDelegation {
        allowed: vec![AllowedPrefix {
            prefix: net(prefix),
            min_length: 48,
            max_length: 64,
        }],
        max_bindings,
        max_bindings_per_client,
        allowed_sources: vec![],
    })
}

/// Three interfaces. The first two have the same prefixes, which no config allows, so that
/// one can move between them; the third has no prefix delegation.
fn table(change: NextHopChange) -> Table {
    let same = || limits("2001:db8:4000::/36", 4, 2);
    Table::new(vec![same(), same(), None], 5, change)
}

struct Test {
    table: Table,
    now: Instant,
}

impl Test {
    fn new(change: NextHopChange) -> Self {
        Self {
            table: table(change),
            now: Instant::now(),
        }
    }

    fn binding(&self, prefix: &str, hop: Hop, client: u8, valid: u64) -> Binding {
        Binding {
            prefix: net(prefix),
            hop,
            duid: vec![0, 3, client].into(),
            iaid: 1,
            link_layer: None,
            expires: Some(self.now + Duration::from_secs(valid)),
        }
    }

    fn learn(&mut self, prefix: &str, hop: Hop, client: u8) -> Outcome {
        let binding = self.binding(prefix, hop, client, 100);
        self.table.learn(binding, self.now)
    }

    fn hops(&self) -> Vec<(String, Hop)> {
        self.check();
        let bindings = self.table.bindings();
        bindings.map(|b| (b.prefix.to_string(), b.hop)).collect()
    }

    /// The indexes match the bindings, and no two clients have the same addresses.
    fn check(&self) {
        let table = &self.table;
        let mut clients: HashMap<_, BTreeSet<_>> = HashMap::new();
        let mut counts = vec![0; table.interfaces.len()];
        for binding in table.bindings() {
            let client = (binding.hop.client, binding.duid.clone());
            clients.entry(client).or_default().insert(binding.prefix);
            counts[binding.hop.client] += 1;
            for other in table.bindings() {
                let (a, b) = (binding.prefix, other.prefix);
                let overlap = a.contains(&b) || b.contains(&a);
                assert!(!overlap || binding.hop == other.hop, "{a} {b}");
            }
        }
        assert_eq!((&table.clients, &table.counts), (&clients, &counts));
        assert!(table.bindings.len() <= table.max_bindings);
        assert!(table.candidates.len() <= MAX_CANDIDATES);
    }

    fn resolve(&mut self, answer: Neighbor) -> Vec<Outcome> {
        let decided = self.table.resolve(self.now, |_| answer);
        self.check();
        decided.into_iter().map(|(_, outcome)| outcome).collect()
    }
}

impl Table {
    pub fn set_client_limit(&mut self, client: usize, limit: usize) {
        let limits = self.interfaces[client].as_mut().unwrap();
        limits.max_bindings_per_client = limit;
    }
}

/// Some prefixes of one IA_PD, or all if none is named
fn release(test: &mut Test, hop: Hop, duid: &Duid, iaid: u32, named: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let named = (!named.is_empty()).then(|| named.iter().copied().collect());
    test.table.release(hop, duid, &[(iaid, named)].into())
}

#[test]
fn allowed_and_limits() {
    let mut test = Test::new(NextHopChange::Probe);
    let refused = Outcome::Refused;
    let a = hop(0, A);
    for prefix in [
        "2001:db8:5000::/56",
        "2001:db8:4000::/47",
        "2001:db8:4000::/65",
        "::/0",
    ] {
        assert_eq!(
            test.learn(prefix, a, 1),
            refused(Refusal::NotAllowed),
            "{prefix}"
        );
    }
    assert_eq!(test.learn(P, hop(2, A), 1), refused(Refusal::NotAllowed));
    assert_eq!(test.learn(P, hop(9, A), 1), refused(Refusal::NotAllowed));

    let prefix = |i: u8| format!("2001:db8:4000:{i:x}00::/56");
    assert_eq!(test.learn(&prefix(0), a, 1), Outcome::Created);
    assert_eq!(test.learn(&prefix(1), a, 1), Outcome::Created);
    assert_eq!(test.learn(&prefix(2), a, 1), refused(Refusal::ClientLimit));
    // the same identifier on another interface is another client (RFC 8987 §4.1, G-4)
    assert_eq!(test.learn(&prefix(2), hop(1, A), 1), Outcome::Created);
    assert_eq!(test.learn(&prefix(3), a, 2), Outcome::Created);
    assert_eq!(test.learn(&prefix(4), a, 2), Outcome::Created);
    assert_eq!(
        test.learn(&prefix(5), a, 3),
        refused(Refusal::InterfaceLimit)
    );
    assert_eq!(
        test.learn(&prefix(5), hop(1, B), 3),
        refused(Refusal::TotalLimit)
    );
    // an update always
    assert_eq!(test.learn(&prefix(0), a, 1), Outcome::Renewed);
    assert_eq!(test.hops().len(), 5);
    assert_eq!(test.table.clear(|b| b.hop.client == 0).len(), 4);
    assert_eq!(test.learn(&prefix(5), a, 3), Outcome::Created);
    assert_eq!(test.hops().len(), 2);
}

/// Another identifier at the same place takes over at once: a new router with the old
/// address, or a new IAID.
#[test]
fn same_next_hop() {
    let mut test = Test::new(NextHopChange::Probe);
    let mut first = test.binding(P, hop(0, A), 1, 100);
    first.link_layer = Some([2, 0, 0, 0, 0, 1]);
    assert_eq!(test.table.learn(first, test.now), Outcome::Created);
    assert_eq!(test.learn(P, hop(0, A), 2), Outcome::NewHolder);
    let binding = test.table.bindings().next().unwrap();
    assert_eq!(binding.duid[..], [0, 3, 2]);
    // not known this time
    assert_eq!(binding.link_layer, Some([2, 0, 0, 0, 0, 1]));
    test.check();
    // a part of its own prefix
    assert_eq!(
        test.learn("2001:db8:4000:10::/60", hop(0, A), 2),
        Outcome::Created
    );
    test.check();
}

/// The limit of a client counts too if it gets a prefix that another client had at the same
/// next hop. Then everything stays as it was.
#[test]
fn same_next_hop_at_the_limit() {
    for change in [NextHopChange::Probe, NextHopChange::Follow] {
        // as many as the interface and the table can have, which mustn't matter here
        let interfaces = vec![limits("2001:db8:4000::/36", 2, 1)];
        let mut test = Test {
            table: Table::new(interfaces, 2, change),
            now: Instant::now(),
        };
        let a = hop(0, A);
        test.learn(P, a, 1);
        test.learn(Q, a, 2);
        let before: Vec<_> = test.table.bindings().cloned().collect();
        let refused = Outcome::Refused(Refusal::ClientLimit);
        assert_eq!(test.learn(Q, a, 1), refused);
        assert!(test.table.bindings().eq(&before));
        test.check();
        // who has it can still renew, also as another IA_PD
        assert_eq!(test.learn(P, a, 1), Outcome::Renewed);
        assert_eq!(test.learn(Q, a, 2), Outcome::Renewed);
        let mut other_ia = test.binding(P, a, 1, 100);
        other_ia.iaid = 9;
        let outcome = test.table.learn(other_ia, test.now);
        assert_eq!(outcome, Outcome::NewHolder);
        // a client with room gets it, and one that has given back its own
        assert_eq!(test.learn(Q, a, 3), Outcome::NewHolder);
        test.table.clear(|binding| binding.prefix == net(P));
        assert_eq!(test.learn(Q, a, 1), Outcome::NewHolder);
        assert_eq!(test.hops(), [(Q.to_owned(), a)]);
        test.check();
    }
}

#[test]
fn lifetimes() {
    let mut test = Test::new(NextHopChange::Probe);
    let a = hop(0, A);
    let second = Duration::from_secs(1);
    let start = test.now;
    assert_eq!(test.learn(P, a, 1), Outcome::Created);
    let mut forever = test.binding(Q, a, 1, 0);
    forever.expires = None;
    assert_eq!(test.table.learn(forever.clone(), start), Outcome::Created);
    // shorter is an update too
    let shorter = test.binding(P, a, 1, 50);
    assert_eq!(test.table.learn(shorter, start), Outcome::Renewed);
    assert!(test.table.expire(start + 49 * second).is_empty());
    let expired = test.table.expire(start + 50 * second);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].prefix, net(P));
    assert!(test.table.expire(start + 1_000_000 * second).is_empty());

    // Expired, but not removed yet: somebody else can have it.
    assert_eq!(test.learn(P, a, 1), Outcome::Created);
    test.now += 100 * second;
    assert_eq!(test.learn(P, hop(1, B), 2), Outcome::Created);
    test.check();

    // only its holder's
    let mut ended = test.binding(P, hop(1, A), 2, 0);
    assert_eq!(test.table.withdraw(&ended), Outcome::Unchanged);
    ended.hop = hop(1, B);
    ended.iaid = 9;
    assert_eq!(test.table.withdraw(&ended), Outcome::Unchanged);
    ended.iaid = 1;
    assert_eq!(test.table.withdraw(&ended), Outcome::Removed);
    assert_eq!(test.table.withdraw(&ended), Outcome::Unchanged);
    test.check();
}

#[test]
fn releases() {
    let mut test = Test::new(NextHopChange::Probe);
    let a = hop(0, A);
    let duid: Duid = vec![0, 3, 1].into();
    test.learn(P, a, 1);
    test.learn(Q, a, 1);
    let named = [net(P), net("2001:db8:4000:900::/56")];
    // from another interface or address, with another identifier (T-pd-steer)
    let other: Duid = vec![0, 3, 2].into();
    for (hop, duid, iaid) in [
        (hop(1, A), &duid, 1),
        (hop(0, B), &duid, 1),
        (a, &other, 1),
        (a, &duid, 2),
    ] {
        assert!(release(&mut test, hop, duid, iaid, &named).is_empty());
        assert!(release(&mut test, hop, duid, iaid, &[]).is_empty());
    }
    // only what it names, unless that is nothing
    assert_eq!(release(&mut test, a, &duid, 1, &named), [net(P)]);
    assert!(release(&mut test, a, &duid, 1, &named).is_empty());
    assert_eq!(test.hops(), [(Q.to_owned(), a)]);
    test.learn(P, a, 1);
    assert_eq!(release(&mut test, a, &duid, 1, &[]), [net(P), net(Q)]);
    assert_eq!(test.hops(), []);
}

/// A prefix for another next hop waits until the old one is gone, also if it is only a part
/// of it, or more.
#[test]
fn a_new_next_hop() {
    let (a, b) = (hop(0, A), hop(1, B));
    for prefix in [P, "2001:db8:4000::/52", "2001:db8:4000:80::/60"] {
        let mut test = Test::new(NextHopChange::Probe);
        test.learn(P, a, 1);
        // the same identifiers: perhaps a copy
        assert_eq!(test.learn(prefix, b, 1), Outcome::Pending);
        assert_eq!(test.learn(prefix, b, 1), Outcome::Pending);
        assert_eq!(test.table.asked(), HashSet::from([a]));
        assert_eq!(test.resolve(Neighbor::Pending), []);
        assert_eq!(test.hops(), [(P.to_owned(), a)]);
        for (answer, refusal) in [
            (Neighbor::Alive, Refusal::InUse),
            (Neighbor::Unknown, Refusal::Unknown),
        ] {
            assert_eq!(test.resolve(answer), [Outcome::Refused(refusal)]);
            assert_eq!(test.hops(), [(P.to_owned(), a)]);
            assert_eq!(test.resolve(Neighbor::Gone), []);
            assert_eq!(test.learn(prefix, b, 1), Outcome::Pending);
        }
        assert_eq!(test.resolve(Neighbor::Gone), [Outcome::Moved]);
        assert_eq!(test.hops(), [(prefix.to_owned(), b)]);
        assert!(test.table.asked().is_empty());

        let mut test = Test::new(NextHopChange::Follow);
        test.learn(P, a, 1);
        assert_eq!(test.learn(prefix, b, 1), Outcome::Moved);
        assert_eq!(test.hops(), [(prefix.to_owned(), b)]);
    }
}

/// With another identifier the server has given it to somebody else, and the log says so.
#[test]
fn given_to_somebody_else() {
    let mut test = Test::new(NextHopChange::Probe);
    test.learn(P, hop(0, A), 1);
    for (client, refusal) in [(2, Refusal::Reassigned), (1, Refusal::InUse)] {
        assert_eq!(test.learn(P, hop(0, B), client), Outcome::Pending);
        assert_eq!(test.resolve(Neighbor::Alive), [Outcome::Refused(refusal)]);
    }
    assert!(Refusal::Reassigned.text().contains("another client"));
}

/// What moves takes the place of what others had, and of nothing else.
#[test]
fn only_what_others_have_is_replaced() {
    let (a, b, c) = (hop(0, A), hop(0, B), hop(0, "fe80::c"));
    let part = |i: u8| format!("2001:db8:4000:{i:x}0::/60");
    let refused = |refusal| [Outcome::Refused(refusal)];
    let mut test = Test::new(NextHopChange::Probe);
    test.learn(&part(1), a, 1);
    test.learn(&part(2), b, 2);
    assert_eq!(test.learn(P, b, 2), Outcome::Pending);
    assert_eq!(test.resolve(Neighbor::Gone), [Outcome::Moved]);
    assert_eq!(test.hops(), [(P.to_owned(), b), (part(2), b)]);
    // the client has as many as it may; what another one loses makes no room for it
    test.learn(Q, a, 1);
    assert_eq!(test.learn(Q, b, 2), refused(Refusal::ClientLimit)[0]);

    // while it waits, the old one goes, and somebody else gets a part of it
    let mut test = Test::new(NextHopChange::Probe);
    test.learn(P, a, 1);
    assert_eq!(test.learn(P, b, 2), Outcome::Pending);
    test.table.clear(|_| true);
    assert_eq!(test.learn(&part(1), c, 3), Outcome::Created);
    assert_eq!(test.resolve(Neighbor::Gone), refused(Refusal::Overlap));
    assert_eq!(test.hops(), [(part(1), c)]);
}

/// To refuse a prefix that several others have parts of, two of them are enough, however
/// many there are. `follow` needs all of them.
#[test]
fn stops_at_the_second_next_hop() {
    let whole = "2001:db8:4000::/48";
    for (change, seen) in [(NextHopChange::Probe, 1), (NextHopChange::Follow, 256)] {
        let interfaces = vec![limits("2001:db8:4000::/36", 1000, 1000)];
        let mut test = Test {
            table: Table::new(interfaces, 1000, change),
            now: Instant::now(),
        };
        for i in 0..256 {
            let (prefix, at) = (format!("2001:db8:4000:{i:x}::/64"), [A, B][i % 2]);
            assert_eq!(test.learn(&prefix, hop(0, at), 1), Outcome::Created);
        }
        let new = test.binding(whole, hop(0, "fe80::c"), 1, 100);
        let others = test.table.others(&new, test.now);
        let counts = [others.count, others.on_interface, others.of_client];
        assert_eq!((others.several, counts), (true, [seen; 3]));
        // not one that the client itself has
        let same = test.binding(whole, hop(0, A), 1, 100);
        let others = test.table.others(&same, test.now);
        assert_eq!((others.hop, others.several), (Some(hop(0, B)), false));
        let expected = match change {
            NextHopChange::Probe => Outcome::Refused(Refusal::Overlap),
            NextHopChange::Follow => Outcome::Moved,
        };
        assert_eq!(test.table.learn(new, test.now), expected);
        test.check();
    }
}

/// What happens to the old binding while the new one waits.
#[test]
fn while_it_waits() {
    let (a, b) = (hop(0, A), hop(1, B));
    let duid: Duid = vec![0, 3, 1].into();
    let waiting = || {
        let mut test = Test::new(NextHopChange::Probe);
        test.learn(P, a, 1);
        assert_eq!(test.learn(P, b, 1), Outcome::Pending);
        test
    };
    // it is renewed, so its client is there
    let mut test = waiting();
    assert_eq!(test.learn(P, a, 1), Outcome::Renewed);
    assert!(test.table.asked().is_empty());
    let refused = |refusal| [Outcome::Refused(refusal)];
    assert_eq!(test.resolve(Neighbor::Gone), refused(Refusal::InUse));
    // but after another Reply for the new one it is asked again
    assert_eq!(test.learn(P, b, 1), Outcome::Pending);
    assert_eq!(test.learn(P, a, 1), Outcome::Renewed);
    assert_eq!(test.learn(P, b, 1), Outcome::Pending);
    assert_eq!(test.table.asked(), HashSet::from([a]));
    // it is released, and a third one gets it
    let mut test = waiting();
    release(&mut test, a, &duid, 1, &[]);
    assert_eq!(test.learn(P, hop(1, "fe80::c"), 2), Outcome::Created);
    assert_eq!(test.resolve(Neighbor::Gone), refused(Refusal::Reassigned));
    // it is released, and then the new one gets it with another Reply
    let mut test = waiting();
    release(&mut test, a, &duid, 1, &[]);
    assert_eq!(test.learn(P, b, 1), Outcome::Created);
    assert_eq!(test.resolve(Neighbor::Gone), []);
    // released, cleared or expired: nobody has to be asked
    for end in [
        |test: &mut Test, duid: &Duid| drop(release(test, hop(0, A), duid, 1, &[])),
        |test: &mut Test, _: &Duid| drop(test.table.clear(|_| true)),
    ] {
        let mut test = waiting();
        end(&mut test, &duid);
        assert_eq!(test.resolve(Neighbor::Alive), [Outcome::Created]);
        assert_eq!(test.hops(), [(P.to_owned(), b)]);
    }
    // the new one is released, or expires first
    let mut test = waiting();
    assert!(release(&mut test, b, &duid, 1, &[]).is_empty());
    assert_eq!(test.resolve(Neighbor::Gone), []);
    let mut test = waiting();
    let ended = test.binding(P, b, 1, 0);
    assert_eq!(test.table.withdraw(&ended), Outcome::Unchanged);
    assert_eq!(test.resolve(Neighbor::Gone), []);
    let mut test = waiting();
    test.table.expire(test.now + Duration::from_secs(100));
    assert!(test.table.asked().is_empty());
    // the last one counts
    let mut test = waiting();
    let c = hop(1, "fe80::c");
    assert_eq!(test.learn(P, c, 1), Outcome::Pending);
    assert_eq!(test.resolve(Neighbor::Gone), [Outcome::Moved]);
    assert_eq!(test.hops(), [(P.to_owned(), c)]);
}

#[test]
fn several_old_next_hops() {
    let (a, b, c) = (hop(0, A), hop(0, B), hop(1, "fe80::c"));
    let all = "2001:db8:4000::/48";
    let mut test = Test::new(NextHopChange::Probe);
    test.learn(P, a, 1);
    test.learn(Q, b, 2);
    assert_eq!(test.learn(all, c, 3), Outcome::Refused(Refusal::Overlap));
    // somebody else gets a part of it while it waits
    test.table.clear(|binding| binding.hop == b);
    assert_eq!(test.learn(all, c, 3), Outcome::Pending);
    assert_eq!(test.learn(Q, b, 2), Outcome::Created);
    assert_eq!(
        test.resolve(Neighbor::Gone),
        [Outcome::Refused(Refusal::Overlap)]
    );
    assert_eq!(test.hops().len(), 2);

    let mut test = Test::new(NextHopChange::Follow);
    test.learn(P, a, 1);
    test.learn(Q, b, 2);
    assert_eq!(test.learn(all, c, 3), Outcome::Moved);
    assert_eq!(test.hops(), [(all.to_owned(), c)]);
}

/// What waits for a new next hop ends with a Reply for the old one, also for a longer prefix
/// in it, and with a Release of the new client, but not with that of another.
#[test]
fn what_ends_waiting() {
    const LONGER: &str = "2001:db8:4000:8::/64";
    let (a, b) = (hop(0, A), hop(0, B));
    let mut test = Test::new(NextHopChange::Probe);
    assert_eq!(test.learn(LONGER, a, 1), Outcome::Created);
    assert_eq!(test.learn(P, b, 2), Outcome::Pending);
    assert_eq!(test.learn(LONGER, a, 1), Outcome::Renewed);
    let refused = [Outcome::Refused(Refusal::Reassigned)];
    assert_eq!(test.resolve(Neighbor::Gone), refused);
    assert!(test.table.candidates.is_empty());

    assert_eq!(test.learn(P, b, 2), Outcome::Pending);
    for (hop, client) in [(b, 3), (a, 2)] {
        let duid = test.binding(P, hop, client, 1).duid;
        assert_eq!(release(&mut test, hop, &duid, 1, &[]), []);
        assert_eq!(test.table.candidates.len(), 1);
    }
    let duid = test.binding(P, b, 2, 1).duid;
    assert_eq!(release(&mut test, b, &duid, 1, &[]), []);
    assert!(test.table.candidates.is_empty());
    assert_eq!(test.hops(), [(LONGER.to_owned(), a)]);
}

/// One interface can't take all places in the queue.
#[test]
fn candidates_are_limited() {
    let interfaces = vec![limits("2001:db8:4000::/36", 1000, 100); 6];
    let mut table = Table::new(interfaces, 6000, NextHopChange::Probe);
    let now = Instant::now();
    let binding = |i: usize, client: usize| Binding {
        prefix: net(&format!("2001:db8:40{i:02x}::/48")),
        hop: hop(client, A),
        duid: vec![0, 3, client as u8].into(),
        iaid: 1,
        link_layer: None,
        expires: None,
    };
    for i in 0..100 {
        assert_eq!(table.learn(binding(i, 0), now), Outcome::Created);
    }
    let mut pending = [0; 6];
    for i in 0..100 {
        let client = 1 + i / 20;
        match table.learn(binding(i, client), now) {
            Outcome::Pending => pending[client] += 1,
            outcome => assert_eq!(outcome, Outcome::Refused(Refusal::TooManyProbes)),
        }
    }
    // two interfaces take half, and there is still room for others
    assert_eq!(pending, [0, 16, 16, 1, 1, 1]);
}

/// Random events: the indexes stay right, and overlapping prefixes have one next hop.
#[test]
fn random_events() {
    for change in [NextHopChange::Probe, NextHopChange::Follow] {
        let mut test = Test::new(change);
        let mut seed = 88_172_645_463_325_252_u64;
        let mut random = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let mut moved = 0;
        for _ in 0..50_000 {
            let len = 48 + random(4) * 4;
            let base: Ipv6Addr = format!("2001:db8:4000:{:x}00::", random(16))
                .parse()
                .unwrap();
            let prefix = Ipv6Net::new(base, len as u8).unwrap().trunc();
            let hop = hop(random(2) as usize, [A, B][random(2) as usize]);
            let client = random(3) as u8;
            let binding = test.binding(&prefix.to_string(), hop, client, 1 + random(30));
            match random(8) {
                0 => drop(release(&mut test, hop, &binding.duid, 1, &[prefix])),
                1 => drop(test.table.withdraw(&binding)),
                2 => drop(test.table.expire(test.now)),
                3 => {
                    let answer = [Neighbor::Gone, Neighbor::Alive][random(2) as usize];
                    let outcomes = test.resolve(answer);
                    moved += outcomes.iter().filter(|o| **o == Outcome::Moved).count();
                }
                4 => test.now += Duration::from_secs(1),
                _ => {
                    let outcome = test.table.learn(binding, test.now);
                    moved += usize::from(outcome == Outcome::Moved);
                }
            }
            test.check();
        }
        assert!(moved > 100, "{moved}");
    }
}
