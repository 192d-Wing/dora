use std::{
    cell::RefCell,
    fs,
    net::Ipv6Addr,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

use ipnet::Ipv6Net;

use super::{
    Change, FRESH, Failure, Kernel, MAX_FOREIGN, MAX_ORIGINS, MAX_OURS, MAX_PAUSE, Origin, PAUSE,
    Route, Routes, Settings, State, Via, flush, lifetime, live, pause, probe, remove_old,
};
use crate::{
    config::{self, AllowedPrefix, ClientPrefixDelegation, NextHopChange, PrefixDelegation, V6},
    iface::{AddressV6, Interface},
    pd::{filter::Entry, store::tests::Dir},
};

const P: &str = "2001:db8:4000::/56";
const Q: &str = "2001:db8:4001::/56";
const FAR: Duration = Duration::from_secs(3600);

/// Tables like those of Linux: a route is found by its prefix and metric, and what is replaced
/// is the first one with these, whoever made it.
#[derive(Debug, Default)]
struct Tables {
    routes: Vec<(u32, Route, Option<u32>)>,
    /// interfaces that are down
    down: Vec<u32>,
    /// answers for the next changes, whatever they are
    failures: Vec<Failure>,
    changes: Vec<Change>,
    lists: usize,
    /// how many lists are to be incomplete, without the first route
    interrupted: usize,
    /// Routes with the same prefix and metric are listed as one with several next hops, and
    /// with the protocol number of the first.
    merged: bool,
    /// how long each change takes, and each list
    slow: Duration,
    slow_list: Duration,
}

#[derive(Debug, Clone, Default)]
struct Fake(Rc<RefCell<Tables>>);

impl Kernel for Fake {
    fn list(
        &mut self,
        table: u32,
        protocol: Option<u8>,
        _: Instant,
        mut found: impl FnMut(Route),
    ) -> Result<bool, Failure> {
        let mut this = self.0.borrow_mut();
        this.lists += 1;
        std::thread::sleep(this.slow_list);
        let complete = this.interrupted == 0;
        this.interrupted = this.interrupted.saturating_sub(1);
        let routes = this.routes.iter().filter(|(of, route, _)| {
            *of == table && protocol.is_none_or(|protocol| protocol == route.protocol)
        });
        let mut last = None;
        for (_, route, _) in routes.skip(usize::from(!complete)) {
            let same = |other: &Route| {
                this.merged && (other.prefix, other.metric) == (route.prefix, route.metric)
            };
            match &mut last {
                Some(other) if same(other) => other.via = None,
                _ => {
                    last.into_iter().for_each(&mut found);
                    last = Some(*route);
                }
            }
        }
        last.into_iter().for_each(&mut found);
        Ok(complete)
    }

    fn change(&mut self, change: Change, table: u32, route: &Route) -> Result<(), Failure> {
        let mut this = self.0.borrow_mut();
        this.changes.push(change);
        std::thread::sleep(this.slow);
        if let Some(failure) = this.failures.pop() {
            return Err(failure);
        }
        let same = |(of, other, _): &(u32, Route, _)| {
            (*of, other.prefix, other.metric) == (table, route.prefix, route.metric)
        };
        let interface = route.via.unwrap().interface;
        if change != Change::Delete && this.down.contains(&interface) {
            return Err(Failure::NoInterface);
        }
        match change {
            Change::Add(_) if this.routes.iter().any(same) => return Err(Failure::Exists),
            Change::Add(expires) => this.routes.push((table, *route, expires)),
            Change::Replace(expires) => {
                let position = this.routes.iter().position(same);
                let position = position.ok_or(Failure::Missing)?;
                this.routes[position] = (table, *route, expires);
            }
            Change::Delete => {
                let position = this
                    .routes
                    .iter()
                    .position(|(of, other, _)| (*of, other) == (table, route));
                this.routes.remove(position.ok_or(Failure::Missing)?);
            }
        }
        Ok(())
    }
}

fn via(host: u16, interface: u32) -> Via {
    Via {
        gateway: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, host),
        interface,
    }
}

/// Two interfaces with prefixes, and a third without.
fn config() -> V6 {
    let mut config = crate::v6::tests::config();
    let mut third = config.client_interfaces[0].clone();
    third.name = "eth9".to_owned();
    config.client_interfaces.truncate(2);
    let pools = [("eth1", "2001:db8:4000::/40"), ("eth2", "fd00:8::/32")];
    for (client, (name, pool)) in config.client_interfaces.iter_mut().zip(pools) {
        client.name = name.to_owned();
        client.prefix_delegation = Some(ClientPrefixDelegation {
            allowed: vec![AllowedPrefix {
                prefix: net(pool),
                min_length: 48,
                max_length: 64,
            }],
            max_bindings: 1000,
            max_bindings_per_client: 100,
            allowed_sources: vec![],
        });
    }
    config.client_interfaces.push(third);
    config.prefix_delegation = Some(PrefixDelegation {
        state_file: "/nowhere/bindings.json".into(),
        control_socket: "/nowhere/control.sock".into(),
        max_bindings: 1000,
        next_hop_change: NextHopChange::Probe,
        routes: Some(config::Routes {
            table: 254,
            protocol: 87,
            metric: 1024,
        }),
        ingress_filter: false,
        loop_filter: false,
        loop_filter_exclude: vec![],
    });
    config
}

fn net(text: &str) -> Ipv6Net {
    text.parse().unwrap()
}

fn interface(name: &str, index: u32, address: &str) -> Interface {
    Interface {
        name: name.to_owned(),
        index,
        loopback: false,
        ethernet: true,
        point_to_point: false,
        v4: vec![],
        v6: vec![AddressV6 {
            net: net(address),
            flags: 0,
        }],
        mtu: None,
    }
}

struct Test {
    kernel: Fake,
    routes: Routes<Fake>,
    settings: Settings,
    now: Instant,
    entries: Vec<Entry>,
}

impl Test {
    fn new() -> Self {
        let settings = Settings::new(&config()).unwrap();
        let kernel = Fake::default();
        let now = Instant::now();
        let mut routes = Routes::new(kernel.clone(), settings.clone(), now);
        routes.set_links(settings.links(&[
            interface("eth1", 11, "2001:db8:1::1/64"),
            interface("eth2", 12, "2001:db8:2::1/64"),
        ]));
        Self {
            kernel,
            routes,
            settings,
            now,
            entries: Vec::new(),
        }
    }

    /// A binding with this next hop, and a lifetime in seconds.
    fn bind(&mut self, prefix: &str, host: u16, seconds: u64) {
        let prefix = net(prefix);
        self.entries.retain(|entry| entry.prefix != prefix);
        self.entries.push(Entry {
            prefix,
            client: usize::from(prefix.addr().segments()[0] == 0xfd00),
            next_hop: via(host, 0).gateway,
            link_layer: None,
            expires: Some(self.now + Duration::from_secs(seconds)),
        });
    }

    fn end(&self) -> Instant {
        Instant::now() + FAR
    }

    /// What the thread does, with everything there is to look at.
    fn turn(&mut self) {
        self.turn_with(|_| true);
    }

    fn turn_with(&mut self, ready: impl Fn(&Entry) -> bool) {
        let end = self.end();
        self.routes.look(true, end).unwrap();
        assert!(self.routes.remove_ended(&self.entries, end).unwrap());
        let all = self.routes.update(&self.entries, ready, true, end);
        assert!(all.unwrap());
    }

    fn state(&self, prefix: &str) -> State {
        let entry = self.entries.iter().find(|e| e.prefix == net(prefix));
        self.routes.states().of(entry.unwrap())
    }

    /// Somebody else's
    fn add(&self, table: u32, protocol: u8, metric: u32, prefix: &str, via: Option<Via>) {
        let prefix = net(prefix);
        let route = Route {
            prefix,
            metric,
            protocol,
            via,
        };
        self.kernel.0.borrow_mut().routes.push((table, route, None));
    }

    /// prefix, protocol, metric, last part of the next hop, interface
    fn there(&self) -> Vec<(String, u8, u32, u16, u32)> {
        let tables = self.kernel.0.borrow();
        let mut there: Vec<_> = tables
            .routes
            .iter()
            .map(|(_, route, _)| {
                let (host, interface) = route
                    .via
                    .map_or((0, 0), |via| (via.gateway.segments()[7], via.interface));
                let prefix = route.prefix.to_string();
                (prefix, route.protocol, route.metric, host, interface)
            })
            .collect();
        there.sort();
        there
    }

    fn ours(prefix: &str, host: u16, interface: u32) -> (String, u8, u32, u16, u32) {
        (prefix.to_owned(), 87, 1024, host, interface)
    }

    fn changes(&self) -> Vec<Change> {
        std::mem::take(&mut self.kernel.0.borrow_mut().changes)
    }
}

const ULA: &str = "fd00:8:1::/56";

#[test]
fn follows_the_bindings() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.bind(ULA, 2, 900);
    assert_eq!(test.state(P), State::Pending);
    test.turn();
    assert_eq!(test.there(), [Test::ours(P, 1, 11), Test::ours(ULA, 2, 12)]);
    assert_eq!(test.state(P), State::Active);
    assert_eq!(test.changes().len(), 2);
    // nothing to do
    test.turn();
    assert_eq!(test.changes(), []);

    // renewed, and moved to another next hop: in one step
    test.bind(P, 1, 1800);
    assert_eq!(test.state(P), State::Pending);
    test.turn();
    assert!(matches!(
        test.changes()[..],
        [Change::Replace(Some(1790..1800))]
    ));
    test.bind(P, 3, 1800);
    test.turn();
    assert!(matches!(test.changes()[..], [Change::Replace(_)]));
    assert_eq!(test.there(), [Test::ours(P, 3, 11), Test::ours(ULA, 2, 12)]);

    // ended
    test.entries.retain(|entry| entry.prefix != net(P));
    test.turn();
    assert_eq!(test.changes(), [Change::Delete]);
    assert_eq!(test.there(), [Test::ours(ULA, 2, 12)]);
    assert_eq!(test.routes.states().count(), (1, 0));
    assert_eq!(test.routes.restored, 0);
}

/// The filter comes first, also for a longer lifetime.
#[test]
fn waits_for_the_filter() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn_with(|_| false);
    assert_eq!((test.state(P), test.there().len()), (State::Pending, 0));
    assert!(test.routes.states().is_waiting());
    test.turn();
    assert!(!test.routes.states().is_waiting());
    test.changes();
    test.bind(P, 1, 1800);
    test.turn_with(|_| false);
    // the old one stays
    assert_eq!((test.state(P), test.changes()), (State::Pending, vec![]));
    assert_eq!(test.there().len(), 1);
}

/// Whatever the metric of another route is, that one stays and ours goes.
#[test]
fn routes_of_others() {
    let other = Some(via(9, 5));
    let global = Via {
        gateway: "2001:db8:1::9".parse().unwrap(),
        interface: 11,
    };
    // not our protocol, or no next hop like ours
    for (protocol, metric, via) in [
        (4, 1024, other),
        (4, 1, other),
        (4, 9999, other),
        (87, 1024, None),
        // nor one that a client can have
        (87, 1024, Some(global)),
        (3, 1024, None),
    ] {
        let mut test = Test::new();
        test.add(254, protocol, metric, P, via);
        let theirs = test.there();
        test.bind(P, 1, 900);
        test.bind(Q, 1, 900);
        test.turn();
        assert_eq!(test.state(P), State::Conflict);
        assert_eq!(test.routes.states().count(), (1, 1));
        let mut expected = theirs.clone();
        expected.push(Test::ours(Q, 1, 11));
        assert_eq!(test.there(), expected);
        // it is gone
        test.kernel.0.borrow_mut().routes.remove(0);
        test.turn();
        assert_eq!(test.state(P), State::Active);

        // and comes back, while ours is there
        test.add(254, protocol, metric, P, via);
        test.turn();
        assert_eq!(test.state(P), State::Conflict);
        assert_eq!(test.there(), expected);
        test.entries.clear();
        test.turn();
        assert_eq!(test.there(), theirs);
    }
}

/// Somebody adds a next hop to our route. Only ours goes.
#[test]
fn several_next_hops() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn();
    test.add(254, 4, 1024, P, Some(via(9, 5)));
    test.kernel.0.borrow_mut().merged = true;
    test.turn();
    assert_eq!(test.state(P), State::Conflict);
    let theirs = [(P.to_owned(), 4, 1024, 9, 5)];
    assert_eq!(test.there(), theirs);
    test.entries.clear();
    test.turn();
    assert_eq!(test.there(), theirs);
}

/// Those that have nothing to do with it aren't touched and are no conflict.
#[test]
fn unrelated_routes() {
    let mut test = Test::new();
    let other = Some(via(9, 5));
    test.add(100, 4, 1024, P, other);
    test.add(100, 87, 1024, P, other);
    test.add(254, 4, 1024, "2001:db8:4000::/40", other);
    test.add(254, 4, 1024, "2001:db8:4000::1/128", other);
    test.add(254, 4, 1024, "::/0", other);
    let before = test.there();
    test.bind(P, 1, 900);
    test.turn();
    assert_eq!(test.state(P), State::Active);
    test.entries.clear();
    test.turn();
    assert_eq!(test.there(), before);
}

/// A route of somebody else that appears after the table was read
#[test]
fn a_race() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    let end = test.end();
    test.routes.look(true, end).unwrap();
    test.add(254, 4, 1024, P, Some(via(9, 5)));
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!(result, Ok(true));
    assert_eq!(test.state(P), State::Conflict);
    assert_eq!(test.there()[0].1, 4);

    // Ours was replaced by it. Before a change of ours, the table is read again.
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn();
    test.kernel.0.borrow_mut().routes.clear();
    test.add(254, 4, 1024, P, Some(via(9, 5)));
    test.bind(P, 1, 1800);
    std::thread::sleep(FRESH + Duration::from_millis(20));
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!(result, Ok(true));
    assert_eq!(test.state(P), State::Conflict);
    assert_eq!(test.there().len(), 1);
    assert_eq!(test.there()[0].1, 4);

    // Removed after that: it is made again.
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn();
    test.changes();
    test.kernel.0.borrow_mut().failures = vec![Failure::Missing];
    test.bind(P, 1, 1800);
    test.kernel.0.borrow_mut().interrupted = 9;
    test.kernel.0.borrow_mut().routes.clear();
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!(result, Ok(true));
    assert!(matches!(
        test.changes()[..],
        [Change::Replace(_), Change::Add(_)]
    ));
    assert_eq!(test.state(P), State::Active);
}

/// No route is replaced long after it was seen, also if there are many or the kernel is slow.
#[test]
fn a_slow_kernel() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.bind(Q, 1, 900);
    test.bind(ULA, 1, 900);
    test.turn();
    test.bind(P, 1, 1800);
    test.bind(Q, 1, 1800);
    test.bind(ULA, 1, 1800);
    test.kernel.0.borrow_mut().slow = FRESH + Duration::from_millis(20);
    test.kernel.0.borrow_mut().lists = 0;
    test.changes();
    let end = test.end();
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!((result, test.changes().len()), (Ok(true), 3));
    // the first one uses the list of the turn before, which is fresh
    assert!(test.kernel.0.borrow().lists >= 2);

    // the lifetime is counted after the list
    test.kernel.0.borrow_mut().slow_list = Duration::from_millis(1100);
    test.bind(P, 1, 2700);
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!(result, Ok(true));
    assert!(matches!(
        test.changes()[..],
        [Change::Replace(Some(..=2697))]
    ));
}

/// After a start: leftovers go, what is needed stays and gets its lifetime.
#[test]
fn leftovers() {
    let mut test = Test::new();
    test.add(254, 87, 1024, P, Some(via(1, 11)));
    test.add(254, 87, 1024, Q, Some(via(1, 11)));
    // with another metric, for a binding and for none
    test.add(254, 87, 7, P, Some(via(1, 11)));
    test.add(254, 87, 7, Q, Some(via(1, 11)));
    test.bind(P, 1, 900);
    test.turn_with(|_| false);
    // the one with the other metric is needed until ours is right
    let old = (P.to_owned(), 87, 7, 1, 11);
    assert_eq!(test.there(), [old, Test::ours(P, 1, 11)]);
    test.changes();
    test.turn();
    assert_eq!(test.there(), [Test::ours(P, 1, 11)]);
    assert!(matches!(
        test.changes()[..],
        [Change::Replace(Some(_)), Change::Delete]
    ));
}

#[test]
fn other_settings() {
    let mut test = Test::new();
    test.add(100, 88, 1024, P, Some(via(1, 11)));
    test.add(100, 88, 7, Q, Some(via(1, 11)));
    test.add(100, 4, 1024, Q, Some(via(1, 11)));
    test.add(254, 88, 1024, P, Some(via(1, 11)));
    // not to a link-local address, so not ours
    let global = Via {
        gateway: "2001:db8:1::9".parse().unwrap(),
        interface: 11,
    };
    test.add(100, 88, 1024, "2001:db8:4002::/56", Some(global));
    let origin = Origin {
        table: 100,
        protocol: 88,
    };
    let end = test.end();
    // a list that isn't complete is read again
    test.kernel.0.borrow_mut().interrupted = 1;
    assert_eq!(flush(&mut test.kernel, origin, end), Ok(2));
    assert_eq!(test.there().len(), 3);
    assert_eq!(flush(&mut test.kernel, origin, end), Ok(0));
    test.kernel.0.borrow_mut().interrupted = 99;
    assert!(matches!(
        flush(&mut test.kernel, origin, end),
        Err(Failure::Broken(_))
    ));
    test.add(100, 88, 1024, P, Some(via(1, 11)));
    let refused = Failure::Refused("no".to_owned());
    test.kernel.0.borrow_mut().interrupted = 0;
    test.kernel.0.borrow_mut().failures = vec![refused.clone()];
    assert_eq!(flush(&mut test.kernel, origin, end), Err(refused));
}

/// A link goes down, which takes its routes along, and returns with another index.
#[test]
fn links() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.bind(ULA, 1, 900);
    test.turn();
    let remove = |index: u32| {
        let mut tables = test.kernel.0.borrow_mut();
        tables
            .routes
            .retain(|(_, r, _)| r.via.unwrap().interface != index);
        tables.down = vec![index];
    };
    remove(11);
    test.turn();
    assert_eq!(test.state(P), State::NoInterface);
    assert_eq!(test.state(ULA), State::Active);
    assert_eq!(test.routes.restored, 1);
    // up again
    test.kernel.0.borrow_mut().down.clear();
    test.turn();
    assert_eq!(test.state(P), State::Active);

    // gone, and there again
    test.kernel.0.borrow_mut().routes.clear();
    let eth2 = interface("eth2", 12, "2001:db8:2::1/64");
    let links = test.settings.links(std::slice::from_ref(&eth2));
    test.routes.set_links(links);
    test.turn();
    assert_eq!(test.state(P), State::NoInterface);
    assert_eq!(test.there(), [Test::ours(ULA, 1, 12)]);
    let eth1 = interface("eth1", 21, "2001:db8:1::1/64");
    test.routes.set_links(test.settings.links(&[eth1, eth2]));
    test.turn();
    assert_eq!(test.there(), [Test::ours(P, 1, 21), Test::ours(ULA, 1, 12)]);
}

/// This host gets an address in a prefix that is delegated.
#[test]
fn an_address_of_this_host() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.bind(Q, 1, 900);
    test.turn();
    let eth1 = interface("eth1", 11, "2001:db8:4000:7::1/64");
    test.routes.set_links(test.settings.links(&[eth1]));
    test.turn();
    assert_eq!(test.state(P), State::Conflict);
    assert_eq!(test.there(), [Test::ours(Q, 1, 11)]);
}

#[test]
fn a_kernel_that_refuses() {
    let refused = || Failure::Refused("no".to_owned());
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.kernel.0.borrow_mut().failures = vec![refused()];
    test.turn();
    assert_eq!((test.state(P), test.routes.refused), (State::Refused, 1));
    test.changes();
    // only from time to time, or for another next hop
    let end = test.end();
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!((result, test.changes()), (Ok(true), vec![]));
    test.bind(P, 2, 900);
    let result = test.routes.update(&test.entries, |_| true, false, end);
    assert_eq!((result, test.state(P)), (Ok(true), State::Active));

    // one that can't be removed is still known, and tried again
    test.entries.clear();
    test.kernel.0.borrow_mut().failures = vec![refused()];
    test.turn();
    assert_eq!(test.there().len(), 1);
    test.turn();
    assert_eq!(test.there(), []);

    // no answer: that ends the turn
    test.bind(P, 1, 900);
    let broken = Failure::Broken("no answer".to_owned());
    test.kernel.0.borrow_mut().failures = vec![broken.clone()];
    let result = test.routes.update(&test.entries, |_| true, true, end);
    assert_eq!(result, Err(broken.clone()));
    assert_eq!(test.state(P), State::Pending);
    test.turn();
    test.entries.clear();
    test.kernel.0.borrow_mut().failures = vec![broken.clone()];
    assert_eq!(test.routes.remove_ended(&test.entries, end), Err(broken));
}

/// A table that changes all the time: what isn't in the list can be there nevertheless.
#[test]
fn an_incomplete_list() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn();
    test.changes();
    test.kernel.0.borrow_mut().interrupted = 3;
    test.kernel.0.borrow_mut().lists = 0;
    test.turn();
    assert_eq!(test.kernel.0.borrow().lists, 3);
    assert_eq!(test.changes(), []);
    assert_eq!((test.state(P), test.routes.restored), (State::Active, 0));
    // the same for one of somebody else: the conflict isn't over
    let mut other = Test::new();
    other.add(254, 4, 5, P, Some(via(9, 5)));
    other.bind(P, 1, 900);
    other.turn();
    other.kernel.0.borrow_mut().interrupted = 3;
    other.turn();
    assert_eq!((other.state(P), other.there().len()), (State::Conflict, 1));
    // after a start, ours isn't seen, but it is no conflict
    let mut again = Test::new();
    again.add(254, 87, 1024, P, Some(via(1, 11)));
    again.bind(P, 1, 900);
    again.kernel.0.borrow_mut().interrupted = 3;
    again.turn();
    assert_eq!(again.state(P), State::Active);
    assert_eq!(again.there(), [Test::ours(P, 1, 11)]);
}

/// The time for one turn is over: it goes on in the next one.
#[test]
fn no_time_left() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    let past = test.now;
    let result = test.routes.update(&test.entries, |_| true, true, past);
    assert_eq!((result, test.there().len()), (Ok(false), 0));
    test.turn();
    test.entries.clear();
    assert_eq!(test.routes.remove_ended(&test.entries, past), Ok(false));
    assert_eq!(test.there().len(), 1);
}

#[test]
fn lifetimes() {
    let now = Instant::now();
    let mut test = Test::new();
    test.bind(P, 1, 0);
    let mut entry = test.entries[0];
    for (seconds, expected) in [
        (0, None),
        (1, None),
        (2, Some(Some(1))),
        (900, Some(Some(899))),
        // the longest that isn't for ever (RFC 9915 §7.7)
        (u64::from(u32::MAX) - 1, Some(Some(u32::MAX - 2))),
        (u64::MAX / 1_000_000_000, Some(Some(u32::MAX - 1))),
    ] {
        entry.expires = Some(now + Duration::from_secs(seconds));
        assert_eq!(lifetime(&entry, now), expected, "{seconds}");
    }
    entry.expires = Some(now);
    assert_eq!(lifetime(&entry, now + FAR), None);
    entry.expires = None;
    assert_eq!(lifetime(&entry, now), Some(None));
}

/// The list of bindings isn't sent again when one ends.
#[test]
fn ends_by_itself() {
    let mut test = Test::new();
    test.bind(P, 1, 10);
    test.bind(Q, 1, 20);
    test.bind(ULA, 1, 0);
    test.entries[2].expires = None;
    let [first, second, _] = test.entries[..] else {
        panic!();
    };
    let at = |seconds| live(&test.entries, test.now + Duration::from_secs(seconds));
    assert_eq!(at(0), (test.entries.clone(), first.expires));
    assert_eq!(at(9).1, first.expires);
    assert_eq!(at(10), (test.entries[1..].to_vec(), second.expires));
    assert_eq!(at(20), (test.entries[2..].to_vec(), None));
    assert_eq!(live(&[], test.now), (vec![], None));
}

#[test]
fn whether_it_is_permitted() {
    let test = Test::new();
    let mut kernel = test.kernel.clone();
    assert_eq!(probe(&mut kernel, &test.settings), Ok(()));
    assert_eq!(test.changes(), [Change::Delete]);
    let refused = Failure::Refused("not permitted".to_owned());
    kernel.0.borrow_mut().failures = vec![refused.clone()];
    assert_eq!(probe(&mut kernel, &test.settings), Err(refused));
}

#[test]
fn warnings_about_the_host() {
    let settings = Settings::new(&config()).unwrap();
    let dir = Dir::new("routes-host");
    let root = &dir.0;
    // nothing can be read
    assert!(settings.host_warnings(root).is_empty());
    let all = root.join("proc/sys/net/ipv6/conf/all");
    fs::create_dir_all(&all).unwrap();
    fs::create_dir_all(root.join("sys/class/net/eth2/master")).unwrap();
    for (forwarding, expected) in [("0\n", 2), ("1\n", 1)] {
        fs::write(all.join("forwarding"), forwarding).unwrap();
        let warnings = settings.host_warnings(root);
        assert_eq!(warnings.len(), expected, "{warnings:?}");
        assert!(warnings[expected - 1].contains("eth2 belongs to"));
    }
    // whatever `ingress_filter` is, and also without `prefix_delegation`
    for (name, value, expected) in [("eth1", "2\n", 2), ("eth9", "2\n", 3), ("eth9", "1\n", 2)] {
        let interface = root.join("proc/sys/net/ipv6/conf").join(name);
        fs::create_dir_all(&interface).unwrap();
        fs::write(interface.join("accept_ra"), value).unwrap();
        let warnings = settings.host_warnings(root);
        assert_eq!(warnings.len(), expected, "{warnings:?}");
        assert!(warnings[1].contains("accept_ra is 2 on eth1"));
    }
}

#[test]
fn off_without_the_key() {
    let mut config = config();
    config.prefix_delegation.as_mut().unwrap().routes = None;
    assert!(Settings::new(&config).is_none());
}

/// A pause is never 0, or the thread would take a whole processor.
#[test]
fn pauses() {
    let (none, long) = (Duration::ZERO, Duration::from_secs(5));
    assert_eq!(pause(none, false, false, none), PAUSE);
    assert_eq!(pause(PAUSE, false, false, long), PAUSE * 2);
    assert_eq!(pause(long, false, false, long), MAX_PAUSE);
    // a binding ends before that
    let soon = Duration::from_millis(300);
    assert_eq!(pause(long, false, false, soon), soon);
    assert_eq!(pause(long, false, false, none), PAUSE);
    assert_eq!(pause(long, true, false, long), PAUSE);
    assert_eq!(pause(PAUSE, true, true, long), long);
    assert_eq!(pause(long, false, true, none), PAUSE);
}

/// There seems to be another route, but it isn't known whether it is ours.
#[test]
fn a_failure_after_a_conflict() {
    let ours = Test::ours(P, 1, 11);
    let start = || {
        let mut test = Test::new();
        test.add(254, 87, 1024, P, Some(via(1, 11)));
        test.bind(P, 1, 900);
        test
    };
    // no list, so ours isn't known
    let mut test = start();
    let broken = Failure::Broken("no answer".to_owned());
    // from the end
    test.kernel.0.borrow_mut().failures = vec![broken.clone(), Failure::Exists];
    let end = test.end();
    let result = test.routes.update(&test.entries, |_| true, true, end);
    assert_eq!(result, Err(broken));
    assert_eq!(test.state(P), State::Pending);
    test.turn();
    assert_eq!((test.state(P), test.there()), (State::Active, vec![ours]));

    let mut test = start();
    test.kernel.0.borrow_mut().failures = vec![Failure::Refused("no".to_owned()), Failure::Exists];
    let result = test.routes.update(&test.entries, |_| true, true, end);
    assert_eq!(result, Ok(true));
    assert_eq!((test.state(P), test.routes.refused), (State::Refused, 1));
}

/// Somebody else's route is in the place of ours, but the lists are interrupted, so that this
/// can't be seen. It isn't replaced.
#[test]
fn not_shown_by_an_incomplete_list() {
    for moves in [false, true] {
        let mut test = Test::new();
        test.bind(P, 1, 900);
        test.turn();
        test.kernel.0.borrow_mut().routes.clear();
        test.add(254, 4, 1024, P, Some(via(9, 5)));
        let theirs = test.there();
        test.kernel.0.borrow_mut().interrupted = 3;
        test.bind(P, if moves { 2 } else { 1 }, 1800);
        test.turn();
        assert_eq!((test.state(P), test.there()), (State::Conflict, theirs));

        // if it is ours, it is changed nevertheless, also to another next hop
        let mut test = Test::new();
        test.bind(P, 1, 900);
        test.turn();
        test.changes();
        test.kernel.0.borrow_mut().interrupted = 3;
        let host = if moves { 2 } else { 1 };
        test.bind(P, host, 1800);
        test.turn();
        assert!(matches!(
            test.changes()[..],
            [Change::Add(_), Change::Delete, Change::Add(_)]
        ));
        assert_eq!(test.state(P), State::Active);
        assert_eq!(test.there(), [Test::ours(P, host, 11)]);
        // installed since, so it can be replaced
        test.bind(P, host, 2700);
        let end = test.end();
        let result = test.routes.update(&test.entries, |_| true, true, end);
        assert_eq!(result, Ok(true));
        assert!(matches!(test.changes()[..], [Change::Replace(_)]));
    }
}

/// The filters keep the entry of a binding that has ended until its route is gone.
#[test]
fn a_refused_deletion() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.bind(Q, 1, 900);
    test.turn();
    let before: Arc<[Entry]> = test.entries.clone().into();
    test.entries.retain(|entry| entry.prefix != net(P));
    let wanted: Arc<[Entry]> = test.entries.clone().into();
    let end = test.end();
    test.kernel.0.borrow_mut().failures = vec![Failure::Refused("no".to_owned())];
    assert_eq!(test.routes.take_refusal(), None);
    assert_eq!(test.routes.remove_ended(&wanted, end), Ok(true));
    let reason = Failure::Refused("no".to_owned()).to_string();
    assert_eq!(test.routes.take_refusal(), Some(reason));
    assert_eq!(test.routes.undone(&wanted), (1, 0));
    let passed = test.routes.with_unremoved(&wanted, &before);
    assert_eq!(passed[..], [wanted[0], before[0]]);
    // the same if there was no time
    assert_eq!(test.routes.remove_ended(&wanted, test.now), Ok(false));
    let passed = test.routes.with_unremoved(&wanted, &passed);
    assert_eq!(passed.len(), 2);

    assert_eq!(test.routes.remove_ended(&wanted, end), Ok(true));
    assert_eq!(test.routes.take_refusal(), None);
    let passed = test.routes.with_unremoved(&wanted, &passed);
    assert!(Arc::ptr_eq(&passed, &wanted));
    assert_eq!(test.routes.undone(&wanted), (0, 0));
    test.bind(P, 1, 900);
    assert_eq!(test.routes.undone(&test.entries), (0, 1));
}

/// The settings used last are never the ones that are forgotten.
#[test]
fn settings_that_remain() {
    let test = Test::new();
    let mut kernel = test.kernel.clone();
    let origin = |table| Origin {
        table,
        protocol: 87,
    };
    let saved: Vec<_> = (1..).take(MAX_ORIGINS + 1).map(origin).collect();
    // nothing can be removed
    let refuse = |tables: &[u32]| {
        test.kernel.0.borrow_mut().routes.clear();
        for table in tables {
            test.add(*table, 87, 1024, P, Some(via(1, 11)));
        }
        let failures = vec![Failure::Refused("no".to_owned()); 99];
        test.kernel.0.borrow_mut().failures = failures;
    };
    refuse(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let left = remove_old(&mut kernel, &saved, Some(origin(100)), test.end());
    let mut expected = vec![origin(100)];
    expected.extend(&saved[..MAX_ORIGINS]);
    assert_eq!(left, expected);
    // the present ones aren't removed and don't count
    let left = remove_old(&mut kernel, &saved, Some(origin(1)), test.end());
    assert_eq!(left, saved);
    // no time: everything is still noted
    test.kernel.0.borrow_mut().failures.clear();
    let left = remove_old(&mut kernel, &saved[..2], None, test.now);
    assert_eq!((left, test.there().len()), (saved[..2].to_vec(), 9));
    let left = remove_old(&mut kernel, &saved[..2], None, test.end());
    assert_eq!((left, test.there().len()), (vec![], 7));
    // the time ends before the first list, or while routes are removed
    test.kernel.0.borrow_mut().lists = 0;
    assert!(flush(&mut kernel, saved[2], test.now).is_err());
    assert_eq!(test.kernel.0.borrow().lists, 0);
    test.add(3, 87, 7, P, Some(via(1, 11)));
    test.kernel.0.borrow_mut().slow = Duration::from_millis(300);
    let soon = Instant::now() + Duration::from_millis(150);
    assert!(flush(&mut kernel, saved[2], soon).is_err());
    assert_eq!(test.there().len(), 7);
}

/// Another program uses our protocol number for more routes than we ever install.
#[test]
fn too_many_like_ours() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn();
    let first = u128::from(net("fd00:9::/64").addr());
    for i in 0..u128::try_from(MAX_OURS).unwrap() {
        let prefix = Ipv6Net::new(Ipv6Addr::from(first + (i << 64)), 64).unwrap();
        let route = test.settings.route(prefix, via(9, 11));
        let mut tables = test.kernel.0.borrow_mut();
        // before the one of the binding
        tables.routes.insert(0, (254, route, None));
    }
    let end = test.end();
    test.routes.look(true, end).unwrap();
    // it isn't in the list, but that doesn't mean that it is gone
    assert_eq!(test.routes.known.len(), MAX_OURS + 1);
    assert!(!test.routes.known[&net(P)].shown);
    assert_eq!(test.routes.restored, 0);
    test.routes.look(true, end).unwrap();
    assert_eq!(test.routes.known.len(), MAX_OURS + 1);
}

/// With more routes of others in the pools than can be remembered, conflicts couldn't be told.
#[test]
fn too_many_of_others() {
    let mut test = Test::new();
    let other = Some(via(9, 5));
    let prefix = |i: usize| format!("2001:db8:40{:02x}:{:x}::/64", i >> 16, i & 0xffff);
    for i in 0..MAX_FOREIGN {
        test.add(254, 4, 1024, &prefix(i), other);
    }
    // these don't count
    test.add(254, 4, 1024, "2001:db8:5000::/56", other);
    test.add(100, 4, 1024, &prefix(MAX_FOREIGN), other);
    let end = test.end();
    assert_eq!(test.routes.look(true, end), Ok(()));
    test.add(254, 4, 1024, &prefix(MAX_FOREIGN), other);
    let result = test.routes.look(true, end);
    assert!(matches!(result, Err(Failure::Broken(_))), "{result:?}");
}

/// Others can remove a route of ours just before we do. That is no refusal.
#[test]
fn already_gone() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    test.turn();
    assert_eq!(test.there().len(), 1);
    test.kernel.0.borrow_mut().routes.clear();
    let end = test.end();
    assert_eq!(test.routes.remove_ended(&[], end), Ok(true));
    assert_eq!(test.routes.undone(&[]), (0, 0));
    assert_eq!((test.routes.take_refusal(), test.routes.refused), (None, 0));
}

/// If the time is never enough for all, each one gets its turn nevertheless.
#[test]
fn goes_on_where_it_ended() {
    let mut test = Test::new();
    let prefixes = [P, Q, "2001:db8:4002::/56", ULA];
    for prefix in prefixes {
        test.bind(prefix, 1, 900);
    }
    // Each one takes longer than there is time, so there is at most one in each turn.
    let ready = |_: &Entry| {
        std::thread::sleep(Duration::from_millis(60));
        true
    };
    for _ in 0..40 {
        let end = Instant::now() + Duration::from_millis(50);
        let result = test.routes.update(&test.entries, ready, false, end);
        assert_eq!(result, Ok(false));
        if test.state(ULA) == State::Active {
            break;
        }
    }
    assert_eq!(test.routes.states().count(), (prefixes.len(), 0));
    // the next one is gone, and one before it is new
    test.routes.resume = Some(net(ULA));
    test.entries.retain(|entry| entry.prefix != net(ULA));
    test.bind(P, 2, 900);
    test.entries.sort_by_key(|entry| entry.prefix);
    let end = test.end();
    assert_eq!(
        test.routes.update(&test.entries, |_| true, false, end),
        Ok(true)
    );
    assert_eq!(test.state(P), State::Active);
    assert_eq!(test.routes.resume, None);
}

/// Another route with our number and metric is there, but the interface for the deletion isn't.
#[test]
fn an_interface_goes_after_a_conflict() {
    let mut test = Test::new();
    test.bind(P, 1, 900);
    // from the end
    test.kernel.0.borrow_mut().failures = vec![Failure::NoInterface, Failure::Exists];
    let end = test.end();
    let result = test.routes.update(&test.entries, |_| true, true, end);
    assert_eq!((result, test.state(P)), (Ok(true), State::Conflict));
}

/// A route with another metric that has to wait isn't forgotten, and its filter entry stays until
/// it is gone.
#[test]
fn leftovers_that_wait() {
    let mut test = Test::new();
    test.add(254, 87, 7, P, Some(via(1, 11)));
    test.bind(P, 1, 900);
    let before: Arc<[Entry]> = test.entries.clone().into();
    let end = test.end();
    test.routes.look(true, end).unwrap();
    // without another list
    for _ in 0..2 {
        let result = test.routes.update(&test.entries, |_| false, true, end);
        assert_eq!((result, test.there().len()), (Ok(true), 1));
        assert_eq!(test.routes.extra.len(), 1);
    }
    let none: Arc<[Entry]> = Arc::default();
    let passed = test.routes.with_unremoved(&none, &before);
    assert_eq!(passed[..], before[..]);
    let result = test.routes.update(&test.entries, |_| true, true, end);
    assert_eq!(result, Ok(true));
    assert_eq!(test.there(), [Test::ours(P, 1, 11)]);
}

/// The reason why there is no route is logged once, not in each turn.
#[test]
fn a_reason_is_logged_once() {
    let mut test = Test::new();
    test.add(254, 4, 5, P, Some(via(9, 5)));
    test.bind(P, 1, 900);
    for _ in 0..3 {
        test.turn();
        assert_eq!(test.state(P), State::Conflict);
        assert_eq!(test.routes.log[0].lines, 1);
    }
}

/// Without time left, an interrupted list isn't read again.
#[test]
fn no_time_for_another_list() {
    let mut test = Test::new();
    test.kernel.0.borrow_mut().interrupted = 9;
    assert_eq!(test.routes.look(true, test.now), Ok(()));
    assert_eq!(test.kernel.0.borrow().lists, 1);
}

/// A list that takes longer than there is time is followed by more than one change.
#[test]
fn a_slow_list() {
    let mut test = Test::new();
    let prefixes = [P, Q, ULA];
    let mut renewed = 0;
    // more than once, only for a machine that stops for a while at the wrong moment
    for i in 1..=20 {
        for prefix in prefixes {
            test.bind(prefix, 1, 900 * i);
        }
        test.turn();
        for prefix in prefixes {
            test.bind(prefix, 1, 900 * i + 300);
        }
        test.routes.looked = None;
        test.kernel.0.borrow_mut().slow_list = Duration::from_millis(60);
        let end = Instant::now() + Duration::from_millis(50);
        let result = test.routes.update(&test.entries, |_| true, false, end);
        assert!(result.is_ok());
        test.kernel.0.borrow_mut().slow_list = Duration::ZERO;
        let is_renewed = |prefix: &&&str| test.state(prefix) == State::Active;
        renewed = prefixes.iter().filter(is_renewed).count();
        if renewed == prefixes.len() {
            break;
        }
    }
    assert_eq!(renewed, prefixes.len());
}
