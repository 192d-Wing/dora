//! Routes for delegated prefixes (RFC 8987 §4.2, R-1 and R-2): what has to be in the routing
//! table of the kernel, and what is there.
//!
//! Our routes are those with our protocol number in our table. Every change names the route
//! exactly, so one of another origin is never touched. If there is one for the same prefix,
//! whatever its metric is, that one counts and ours isn't installed.
//!
//! Each route has the lifetime of its binding, so the kernel ends it even if no relay agent
//! runs. Nothing here waits for relaying, or the other way round: this runs on a thread of
//! its own.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::Ipv6Addr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use super::{LogLimit, filter::Entry};
use crate::{
    config::{self, AllowedPrefix, MAX_BINDINGS, V6},
    iface::Interface,
};

/// How often to list a table again that changes while it is listed.
const TRIES: usize = 3;
/// How old the list of our routes may be when one is replaced. Linux replaces whatever is there
/// with the same prefix and metric, so this is how long somebody else's can be overlooked.
const FRESH: Duration = Duration::from_millis(100);
/// The most routes of others that are remembered, of those that are in a pool of ours. With
/// more, conflicts couldn't be told any more.
const MAX_FOREIGN: usize = 4 * MAX_BINDINGS;
/// The most routes of ours that are removed at a time and have another metric, or that
/// others have changed.
const MAX_EXTRA: usize = 2 * MAX_BINDINGS;
/// The same for those that look as we make them. We never install that many: then another program
/// uses our protocol number, and the list doesn't count as complete.
const MAX_OURS: usize = 2 * MAX_BINDINGS;
/// How long reading a table may take, with all tries.
pub const LIST_TIME: Duration = Duration::from_secs(30);
/// Settings of earlier starts whose routes couldn't be removed.
const MAX_ORIGINS: usize = 8;
/// The pause while a filter isn't ready. It doubles up to the longest one.
pub const PAUSE: Duration = Duration::from_millis(50);
const MAX_PAUSE: Duration = Duration::from_secs(1);

/// Where a route leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Via {
    pub gateway: Ipv6Addr,
    /// index of the interface
    pub interface: u32,
}

/// A route of the table that is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub prefix: Ipv6Net,
    pub metric: u32,
    pub protocol: u8,
    /// `None` if it isn't a plain route to one next hop. Ours are.
    pub via: Option<Via>,
}

/// With the seconds until the route ends; `None` is never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Only if there is none with this prefix and metric.
    Add(Option<u32>),
    /// Of one with this prefix and metric, in one step, whatever its origin is.
    Replace(Option<u32>),
    /// Only the one that is the same in everything.
    Delete,
}

/// Why the kernel hasn't done what it was asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    #[error("there is another route for it")]
    Exists,
    #[error("there is no such route")]
    Missing,
    #[error("the interface is down or gone")]
    NoInterface,
    #[error("the kernel refuses it: {0}")]
    Refused(String),
    /// It isn't known what happened.
    #[error("{0}")]
    Broken(String),
}

/// The routing tables. Tests have others than those of the kernel.
pub trait Kernel {
    /// Give the routes of a table to `found`, or only those with a protocol number. Returns
    /// whether the list is complete: not if the table changed meanwhile. Fails if it isn't read
    /// at `end`.
    fn list(
        &mut self,
        table: u32,
        protocol: Option<u8>,
        end: Instant,
        found: impl FnMut(Route),
    ) -> Result<bool, Failure>;

    fn change(&mut self, change: Change, table: u32, route: &Route) -> Result<(), Failure>;
}

/// Which routes are ours. In the state file, for a start with other settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub table: u32,
    pub protocol: u8,
}

impl From<config::Routes> for Origin {
    fn from(routes: config::Routes) -> Self {
        Self {
            table: routes.table,
            protocol: routes.protocol,
        }
    }
}

/// Whether the route for a binding is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    /// Not yet, or not with the present lifetime or next hop: it can wait for a filter.
    Pending,
    /// There is a route of another origin for the prefix, or this host has an address in it.
    Conflict,
    /// The interface is down or gone.
    NoInterface,
    /// The kernel says no.
    Refused,
}

/// What the config says about routes.
#[derive(Debug, Clone)]
pub struct Settings {
    routes: config::Routes,
    /// of the client interfaces, `None` without prefix delegation
    names: Vec<Option<String>>,
    /// of all client interfaces
    all_names: Vec<String>,
    pools: Vec<AllowedPrefix>,
}

/// What has to be known of the interfaces of this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links {
    /// for each client interface, if it is there
    indexes: Arc<[Option<u32>]>,
    /// of this host, as far as they could be delegated
    addresses: Arc<[Ipv6Addr]>,
}

impl Settings {
    /// `None` if no routes are to be installed.
    pub fn new(config: &V6) -> Option<Self> {
        let routes = config.prefix_delegation.as_ref()?.routes?;
        let clients = config.client_interfaces.iter();
        let with_pd = clients
            .clone()
            .filter_map(|c| Some((c, c.prefix_delegation.as_ref()?)));
        Some(Self {
            routes,
            names: clients
                .clone()
                .map(|c| c.prefix_delegation.as_ref().map(|_| c.name.clone()))
                .collect(),
            all_names: clients.map(|c| c.name.clone()).collect(),
            pools: with_pd.flat_map(|(_, pd)| pd.allowed.clone()).collect(),
        })
    }

    pub fn origin(&self) -> Origin {
        self.routes.into()
    }

    /// Whether it could be a delegated prefix.
    fn is_possible(&self, prefix: Ipv6Net) -> bool {
        self.pools.iter().any(|pool| pool.has(prefix))
    }

    pub fn links(&self, interfaces: &[Interface]) -> Links {
        let index = |name: &Option<String>| {
            let name = name.as_ref()?;
            let iface = interfaces.iter().find(|iface| iface.name == *name)?;
            Some(iface.index)
        };
        let addresses = interfaces.iter().flat_map(|iface| &iface.v6);
        let addresses = addresses.map(|v6| v6.addr());
        let in_pool = |addr: &Ipv6Addr| self.pools.iter().any(|pool| pool.prefix.contains(addr));
        Links {
            indexes: self.names.iter().map(index).collect(),
            addresses: addresses.filter(in_pool).collect(),
        }
    }

    /// Settings of the host that make the routes useless, or let others take them away. `root` is
    /// `/`, except in tests.
    pub fn host_warnings(&self, root: &Path) -> Vec<String> {
        let mut warnings = Vec::new();
        let forwarding = root.join("proc/sys/net/ipv6/conf/all/forwarding");
        if fs::read_to_string(forwarding).is_ok_and(|text| text.trim() == "0") {
            warnings.push(
                "prefix_delegation.routes: this host doesn't forward IPv6, so the routes have no \
                 effect. Set net.ipv6.conf.all.forwarding to 1"
                    .to_owned(),
            );
        }
        for name in self.names.iter().flatten() {
            let master = root.join(format!("sys/class/net/{name}/master"));
            if fs::symlink_metadata(master).is_ok() {
                warnings.push(format!(
                    "{name} belongs to another interface. If that is a VRF, \
                     `prefix_delegation.routes.table` has to be its table, {} is configured",
                    self.routes.table
                ));
            }
        }
        for name in &self.all_names {
            // 1 has no effect on a host that forwards
            let accept_ra = root.join(format!("proc/sys/net/ipv6/conf/{name}/accept_ra"));
            if fs::read_to_string(accept_ra).is_ok_and(|text| text.trim() == "2") {
                warnings.push(format!(
                    "prefix_delegation.routes: accept_ra is 2 on {name}, so any host there can take \
                     away the route of a client by router advertisements. Set it to 0"
                ));
            }
        }
        warnings
    }

    fn route(&self, prefix: Ipv6Net, via: Via) -> Route {
        Route {
            prefix,
            metric: self.routes.metric,
            protocol: self.routes.protocol,
            via: Some(via),
        }
    }
}

/// The bindings that haven't ended, and when the next one does. Nobody tells us then, and the
/// kernel can keep a route in its table for half a minute after its end, though it doesn't use
/// it any more.
pub fn live(entries: &[Entry], now: Instant) -> (Vec<Entry>, Option<Instant>) {
    let live = entries.iter().copied();
    let live = live.filter(|entry| entry.expires.is_none_or(|end| end > now));
    let live: Vec<_> = live.take(MAX_BINDINGS).collect();
    let next = live.iter().filter_map(|entry| entry.expires).min();
    (live, next)
}

/// Whether it can be a route of ours: with a next hop as clients have it.
fn is_plain(route: &Route) -> bool {
    route
        .via
        .is_some_and(|via| via.gateway.is_unicast_link_local())
}

/// Find out whether routes can be changed at all, without changing any.
pub fn probe(kernel: &mut impl Kernel, settings: &Settings) -> Result<(), Failure> {
    // The discard-only prefix (RFC 6666) is never delegated, so this can't exist. Whoever has no
    // right to change routes is told so nevertheless.
    let via = Via {
        gateway: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        interface: 0,
    };
    let nowhere = Ipv6Net::from(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1));
    let route = settings.route(nowhere, via);
    match kernel.change(Change::Delete, settings.routes.table, &route) {
        Ok(()) | Err(Failure::Missing) => Ok(()),
        Err(failure) => Err(failure),
    }
}

/// Remove the routes of earlier starts with other settings, until `end`. The settings used last
/// come first in `saved`. Returns, in the same order, which there can be from now on.
pub fn remove_old(
    kernel: &mut impl Kernel,
    saved: &[Origin],
    current: Option<Origin>,
    end: Instant,
) -> Vec<Origin> {
    let old = saved.iter().copied();
    let mut old = old.filter(|&origin| Some(origin) != current);
    let left = old.clone().take(MAX_ORIGINS).filter(|&origin| {
        let Origin { table, protocol } = origin;
        match flush(kernel, origin, end) {
            Ok(removed) => {
                info!(
                    table,
                    protocol, removed, "removed the routes of other settings"
                );
                false
            }
            Err(err) => {
                error!(
                    %err,
                    "can't remove the routes of other settings; they end with their lifetime. To \
                     remove them now: ip -6 route flush table {table} proto {protocol}"
                );
                true
            }
        }
    });
    let left = current.into_iter().chain(left).collect();
    let forgotten = old.clone().count().saturating_sub(MAX_ORIGINS);
    if let Some(Origin { table, protocol }) = old.next_back().filter(|_| forgotten > 0) {
        error!(
            forgotten,
            table,
            protocol,
            "too many other settings had routes; those of the oldest ones aren't removed. They end \
             with their lifetime. `table` and `protocol` are the oldest"
        );
    }
    left
}

/// The pause after a turn, never 0. `changed` is whether the bindings were new in it, `done`
/// whether it left nothing to do until `next`. There is work then in any case, such as the route of
/// a binding that ends.
pub fn pause(before: Duration, changed: bool, done: bool, next: Duration) -> Duration {
    if done {
        next.max(PAUSE)
    } else if changed {
        PAUSE
    } else {
        before.saturating_mul(2).min(MAX_PAUSE).min(next).max(PAUSE)
    }
}

/// Remove all routes that an earlier start with other settings has left, until `end`. Returns
/// how many.
fn flush(kernel: &mut impl Kernel, origin: Origin, end: Instant) -> Result<usize, Failure> {
    let late = || Failure::Broken("there was no time left".to_owned());
    let mut removed = 0_usize;
    // more than one only if the table changed meanwhile, or has more than one round takes
    for _ in 0..TRIES {
        if Instant::now() >= end {
            return Err(late());
        }
        let mut routes = Vec::new();
        let complete = kernel.list(origin.table, Some(origin.protocol), end, |route| {
            if is_plain(&route) && routes.len() < MAX_EXTRA {
                routes.push(route);
            }
        })?;
        for route in &routes {
            if Instant::now() >= end {
                return Err(late());
            }
            match kernel.change(Change::Delete, origin.table, route) {
                Ok(()) => removed = removed.saturating_add(1),
                Err(Failure::Missing | Failure::NoInterface) => {}
                Err(failure) => return Err(failure),
            }
        }
        if complete && routes.len() < MAX_EXTRA {
            return Ok(removed);
        }
    }
    Err(Failure::Broken("the routes change all the time".to_owned()))
}

/// A route of ours that is there, as far as we know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    via: Via,
    /// The end that it was given. The outer `None`: not by this process.
    #[allow(clippy::option_option, reason = "not known isn't the same as never")]
    expires: Option<Option<Instant>>,
    /// Whether the last list had it, or it was installed since. Otherwise somebody else's can be
    /// in its place.
    shown: bool,
}

/// What became of a binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placed {
    next_hop: Ipv6Addr,
    expires: Option<Instant>,
    state: State,
}

/// The states of all routes at one moment.
#[derive(Debug, Clone, Default)]
pub struct States(BTreeMap<Ipv6Net, Placed>);

impl States {
    pub fn of(&self, entry: &Entry) -> State {
        let placed = self.0.get(&entry.prefix);
        let present = placed
            .filter(|placed| (placed.next_hop, placed.expires) == (entry.next_hop, entry.expires));
        present.map_or(State::Pending, |placed| placed.state)
    }

    /// Whether a route waits for a filter.
    pub fn is_waiting(&self) -> bool {
        self.0.values().any(|p| p.state == State::Pending)
    }

    /// How many are active, and how many aren't because of another route.
    pub fn count(&self) -> (usize, usize) {
        let count = |state| self.0.values().filter(|p| p.state == state).count();
        (count(State::Active), count(State::Conflict))
    }
}

/// What a list of the table had in it.
#[derive(Debug, Default)]
struct Seen {
    ours: BTreeMap<Ipv6Net, Via>,
    /// of ours, but with another metric
    extra: Vec<Route>,
    foreign: BTreeSet<Ipv6Net>,
    /// There are more of ours than fit.
    cut: bool,
}

impl Seen {
    fn add(&mut self, settings: &Settings, route: Route) {
        let Route { prefix, metric, .. } = route;
        let ours = route.protocol == settings.routes.protocol && is_plain(&route);
        match route.via {
            Some(via) if ours && metric == settings.routes.metric => {
                if self.ours.len() < MAX_OURS {
                    self.ours.insert(prefix, via);
                } else {
                    self.cut = true;
                }
            }
            _ if ours => {
                if self.extra.len() < MAX_EXTRA {
                    self.extra.push(route);
                }
            }
            _ => {
                if settings.is_possible(prefix) && self.foreign.len() <= MAX_FOREIGN {
                    self.foreign.insert(prefix);
                }
            }
        }
    }
}

/// Makes the routing table what the bindings say. Every method can take a while.
#[derive(Debug)]
pub struct Routes<K> {
    kernel: K,
    settings: Settings,
    links: Links,
    known: BTreeMap<Ipv6Net, Known>,
    /// To be removed, once the right one is there.
    extra: Vec<Route>,
    /// prefixes with a route of another origin
    foreign: BTreeSet<Ipv6Net>,
    states: States,
    /// where [`Self::update`] goes on, if there was no time for all
    resume: Option<Ipv6Net>,
    /// the end of the last list
    looked: Option<Instant>,
    /// Conflicts and refusals for each client interface. Clients can cause them.
    log: Vec<LogLimit>,
    /// how often a route of ours was gone, and how often the kernel refused one
    pub restored: u64,
    pub refused: u64,
    /// why the kernel last refused to remove a route
    refusal: Option<String>,
}

impl<K: Kernel> Routes<K> {
    pub fn new(kernel: K, settings: Settings, now: Instant) -> Self {
        let log = settings.names.iter().map(|_| LogLimit {
            since: now,
            lines: 0,
            left_out: 0,
        });
        Self {
            kernel,
            links: Links::default(),
            known: BTreeMap::new(),
            extra: Vec::new(),
            foreign: BTreeSet::new(),
            states: States::default(),
            resume: None,
            looked: None,
            log: log.collect(),
            restored: 0,
            refused: 0,
            refusal: None,
            settings,
        }
    }

    pub fn states(&self) -> &States {
        &self.states
    }

    pub fn set_links(&mut self, links: Links) {
        self.links = links;
    }

    /// See what is in the table: all of it, or only what is ours. Fails if that isn't read at
    /// `end`.
    pub fn look(&mut self, all: bool, end: Instant) -> Result<(), Failure> {
        let config::Routes {
            table, protocol, ..
        } = self.settings.routes;
        let protocol = (!all).then_some(protocol);
        let mut complete = false;
        let mut seen = Seen::default();
        for _ in 0..TRIES {
            seen = Seen::default();
            let settings = &self.settings;
            let kernel = &mut self.kernel;
            complete = kernel.list(table, protocol, end, |route| {
                seen.add(settings, route);
            })?;
            if complete || Instant::now() >= end {
                break;
            }
        }
        if seen.foreign.len() > MAX_FOREIGN {
            let reason = format!("table {table} has too many other routes in `allowed`");
            return Err(Failure::Broken(reason));
        }
        let complete = complete && !seen.cut;
        self.take_over(seen, all, complete);
        // not the beginning: however long a list takes, there is time to use it
        self.looked = Some(Instant::now());
        Ok(())
    }

    fn take_over(&mut self, seen: Seen, all: bool, complete: bool) {
        let mut before = std::mem::take(&mut self.known);
        for (&prefix, &via) in &seen.ours {
            let known = before.remove(&prefix).filter(|known| known.via == via);
            let expires = known.and_then(|known| known.expires);
            let shown = true;
            self.known.insert(
                prefix,
                Known {
                    via,
                    expires,
                    shown,
                },
            );
        }
        if all && complete {
            self.foreign = seen.foreign;
        } else {
            self.foreign.extend(seen.foreign);
            // each complete list begins anew
            self.foreign = std::mem::take(&mut self.foreign)
                .into_iter()
                .take(MAX_FOREIGN)
                .collect();
        }
        self.extra = seen.extra;
        if !complete {
            // What isn't in the list can be there nevertheless.
            let missing = before.into_iter().take(MAX_OURS);
            self.known.extend(missing.map(|(prefix, mut known)| {
                known.shown = false;
                (prefix, known)
            }));
            return;
        }
        for (prefix, known) in before {
            // Somebody else can have added a next hop to it. Ours has to go then.
            if self.foreign.contains(&prefix) && self.extra.len() < MAX_EXTRA {
                self.extra.push(self.settings.route(prefix, known.via));
            }
            self.restored = self.restored.saturating_add(1);
        }
    }

    /// Whether it is certain that the route isn't there any more.
    fn delete(&mut self, route: &Route) -> Result<bool, Failure> {
        let table = self.settings.routes.table;
        match self.kernel.change(Change::Delete, table, route) {
            Ok(()) | Err(Failure::Missing | Failure::NoInterface) => Ok(true),
            Err(broken @ Failure::Broken(_)) => Err(broken),
            Err(refusal) => {
                self.refused = self.refused.saturating_add(1);
                self.refusal = Some(refusal.to_string());
                Ok(false)
            }
        }
    }

    /// Why the kernel refused to remove a route since this was last asked, if it did. Such a route
    /// is still known, and each turn tries again.
    pub fn take_refusal(&mut self) -> Option<String> {
        self.refusal.take()
    }

    /// The bindings for the filters: `wanted`, and of those that the filters had `before` the ones
    /// whose route is still there, since a route has to go before its filter entry.
    pub fn with_unremoved(&self, wanted: &Arc<[Entry]>, before: &[Entry]) -> Arc<[Entry]> {
        let prefixes: BTreeSet<_> = wanted.iter().map(|entry| entry.prefix).collect();
        let extra: BTreeSet<_> = self.extra.iter().map(|route| route.prefix).collect();
        let is_left = |entry: &&Entry| {
            let there = self.known.contains_key(&entry.prefix) || extra.contains(&entry.prefix);
            there && !prefixes.contains(&entry.prefix)
        };
        let mut left = before.iter().filter(is_left).peekable();
        if left.peek().is_none() {
            return Arc::clone(wanted);
        }
        wanted
            .iter()
            .chain(left)
            .take(MAX_BINDINGS)
            .copied()
            .collect()
    }

    /// How many routes are there without a binding, and how many bindings wait for theirs.
    pub fn undone(&self, entries: &[Entry]) -> (usize, usize) {
        let wanted: BTreeSet<_> = entries.iter().map(|entry| entry.prefix).collect();
        let ended = self
            .known
            .keys()
            .filter(|prefix| !wanted.contains(prefix))
            .count();
        let is_waiting = |entry: &&Entry| self.states.of(entry) == State::Pending;
        let waiting = entries.iter().filter(is_waiting).count();
        (ended.saturating_add(self.extra.len()), waiting)
    }

    fn withdraw(&mut self, prefix: Ipv6Net) -> Result<(), Failure> {
        if let Some(known) = self.known.get(&prefix).copied()
            && self.delete(&self.settings.route(prefix, known.via))?
        {
            self.known.remove(&prefix);
        }
        Ok(())
    }

    /// Remove the routes whose binding has ended, until `end`. "When a delegated prefix is
    /// released or expires, the associated route MUST be removed" (RFC 8987 §4.2, R-1).
    /// Returns whether there was time for all; the kernel can have refused some, see
    /// [`Self::take_refusal`].
    pub fn remove_ended(&mut self, entries: &[Entry], end: Instant) -> Result<bool, Failure> {
        let wanted: BTreeSet<_> = entries.iter().map(|entry| entry.prefix).collect();
        self.states.0.retain(|prefix, _| wanted.contains(prefix));
        let ended = self.known.keys().filter(|prefix| !wanted.contains(prefix));
        for prefix in ended.copied().collect::<Vec<_>>() {
            if Instant::now() >= end {
                return Ok(false);
            }
            self.withdraw(prefix)?;
        }
        Ok(true)
    }

    /// Install and renew what `entries` need, until `end`. `ready` tells whether the filters
    /// have an entry: before that there is no route. What the kernel has refused is tried
    /// again only if `retry` is set. Returns whether that was all. If not, the next call goes on
    /// there, so that each one gets its turn on a slow machine too. `entries` are sorted.
    pub fn update(
        &mut self,
        entries: &[Entry],
        ready: impl Fn(&Entry) -> bool,
        retry: bool,
        mut end: Instant,
    ) -> Result<bool, Failure> {
        let resume = self.resume.take();
        let first =
            resume.and_then(|prefix| entries.iter().position(|entry| entry.prefix >= prefix));
        let from_there = entries.iter().cycle().skip(first.unwrap_or(0));
        for entry in from_there.take(entries.len().min(MAX_BINDINGS)) {
            let now = Instant::now();
            if now >= end {
                self.resume = Some(entry.prefix);
                return Ok(false);
            }
            let before = self.states.0.get(&entry.prefix).copied();
            let was_refused = before.is_some_and(|placed| {
                placed.state == State::Refused && placed.next_hop == entry.next_hop
            });
            if was_refused && !retry {
                continue;
            }
            let ready = ready(entry);
            // Only what was there just now is replaced: the kernel would replace a route of
            // anybody.
            let known = self.known.get(&entry.prefix);
            let replaces = ready && known.is_some_and(|known| !self.is_right(known, entry));
            let looked = self.looked;
            if replaces && looked.is_none_or(|at| now.saturating_duration_since(at) > FRESH) {
                self.look(false, now.checked_add(LIST_TIME).unwrap_or(now))?;
                // As many as the list is good for, also if it took all the time there was.
                // Otherwise a slow machine would renew one route for each list. Counted from the
                // list, so that no other one begins after the end that was given.
                let fresh = self.looked.and_then(|at| at.checked_add(FRESH));
                end = fresh.map_or(end, |fresh| end.max(fresh));
            }
            // the list can have taken a while
            let state = self.place(entry, ready, Instant::now())?;
            let placed = Placed {
                next_hop: entry.next_hop,
                expires: entry.expires,
                state,
            };
            self.states.0.insert(entry.prefix, placed);
        }
        self.remove_extra(end)
    }

    fn index(&self, entry: &Entry) -> Option<u32> {
        self.links.indexes.get(entry.client).copied().flatten()
    }

    /// Whether a route is what `entry` needs.
    fn is_right(&self, known: &Known, entry: &Entry) -> bool {
        let to = (known.via.gateway, Some(known.via.interface));
        to == (entry.next_hop, self.index(entry)) && known.expires == Some(entry.expires)
    }

    /// Install or renew the route for one binding.
    fn place(&mut self, entry: &Entry, ready: bool, now: Instant) -> Result<State, Failure> {
        let prefix = entry.prefix;
        let host = self.links.addresses.iter().any(|a| prefix.contains(a));
        if host || self.foreign.contains(&prefix) {
            self.withdraw(prefix)?;
            let reason = if host {
                "this host has an address in it"
            } else {
                "there is another route for it"
            };
            self.explain(entry, State::Conflict, reason);
            return Ok(State::Conflict);
        }
        let Some(interface) = self.index(entry) else {
            return Ok(State::NoInterface);
        };
        let known = self.known.get(&prefix).copied();
        if known.is_some_and(|known| self.is_right(&known, entry)) {
            return Ok(State::Active);
        }
        if !ready {
            return Ok(State::Pending);
        }
        let Some(expires) = lifetime(entry, now) else {
            return Ok(State::Pending);
        };
        let via = Via {
            gateway: entry.next_hop,
            interface,
        };
        let route = self.settings.route(prefix, via);
        match self.install(&route, known, expires) {
            Ok(()) => {
                let known = Known {
                    via,
                    expires: Some(entry.expires),
                    shown: true,
                };
                self.known.insert(prefix, known);
                Ok(State::Active)
            }
            Err(broken @ Failure::Broken(_)) => Err(broken),
            Err(Failure::NoInterface) => Ok(State::NoInterface),
            Err(failure @ (Failure::Exists | Failure::Missing)) => {
                self.foreign.insert(prefix);
                self.explain(entry, State::Conflict, &failure.to_string());
                Ok(State::Conflict)
            }
            Err(failure @ Failure::Refused(_)) => {
                self.refused = self.refused.saturating_add(1);
                self.explain(entry, State::Refused, &failure.to_string());
                Ok(State::Refused)
            }
        }
    }

    fn install(
        &mut self,
        route: &Route,
        known: Option<Known>,
        expires: Option<u32>,
    ) -> Result<(), Failure> {
        let table = self.settings.routes.table;
        if known.is_some_and(|known| known.shown) {
            // in one step, so that there is always exactly one next hop
            match self.kernel.change(Change::Replace(expires), table, route) {
                // somebody has removed it just now
                Err(Failure::Missing) => {
                    self.known.remove(&route.prefix);
                }
                result => return result,
            }
        }
        let result = self.kernel.change(Change::Add(expires), table, route);
        if result != Err(Failure::Exists) {
            return result;
        }
        // Ours can be there, in a table that couldn't be listed completely, or as one of several
        // next hops of another route. This removes only ours.
        let ours = known.map_or(*route, |known| self.settings.route(route.prefix, known.via));
        match self.kernel.change(Change::Delete, table, &ours) {
            Ok(()) => self.kernel.change(Change::Add(expires), table, route),
            // so the other one isn't ours
            Err(Failure::Missing | Failure::NoInterface) => result,
            failed => failed,
        }
    }

    /// Remove what is ours but has another metric, once the right route is there.
    fn remove_extra(&mut self, end: Instant) -> Result<bool, Failure> {
        let mut waiting = Vec::new();
        for route in std::mem::take(&mut self.extra) {
            let placed = self.states.0.get(&route.prefix);
            let pending = placed.is_some_and(|placed| placed.state == State::Pending);
            if pending || Instant::now() >= end || !self.delete(&route)? {
                waiting.push(route);
            }
        }
        self.extra = waiting;
        Ok(Instant::now() < end)
    }

    /// Log why there is no route, once for each binding.
    fn explain(&mut self, entry: &Entry, state: State, reason: &str) {
        let before = self.states.0.get(&entry.prefix);
        if before.is_some_and(|placed| placed.state == state) {
            return;
        }
        let name = self.settings.names.get(entry.client);
        let interface = name.and_then(Option::as_deref).unwrap_or_default();
        let log = self.log.get_mut(entry.client);
        if log.is_some_and(LogLimit::allow) {
            warn!(interface, prefix = %entry.prefix, "no route for a delegated prefix: {reason}");
        }
    }

    /// Log how many lines were left out. To be called from time to time.
    pub fn renew_log(&mut self, now: Instant) {
        for (log, name) in self.log.iter_mut().zip(&self.settings.names) {
            let left_out = log.renew(now);
            if left_out > 0 {
                let interface = name.as_deref().unwrap_or_default();
                info!(
                    interface,
                    left_out, "more delegated prefixes without a route"
                );
            }
        }
    }
}

/// The seconds that a route gets: `Some(None)` is for ever, and `None` none at all. One less
/// than the filters have, so that the route ends first.
#[allow(clippy::option_option, reason = "no lifetime isn't the same as no end")]
fn lifetime(entry: &Entry, now: Instant) -> Option<Option<u32>> {
    let Some(expires) = entry.expires else {
        return Some(None);
    };
    let left = expires
        .checked_duration_since(now)
        .unwrap_or(Duration::ZERO);
    // 2^32 - 1 is for ever, and no lifetime is that long
    let left = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
    left.checked_sub(1).filter(|&left| left > 0).map(Some)
}

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;
