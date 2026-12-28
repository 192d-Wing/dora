//! Prefix delegation (RFC 8987): which prefix was delegated to which client, learned from
//! the messages that are relayed.
//!
//! Relaying doesn't depend on any of this. It sees a message after that was sent, and
//! nothing here waits: what needs the disk or another process gets a copy of the table, see
//! [`store`] and [`control`].
//!
//! What the kernel needs is in [`filter`] and [`routes`].

mod asked;
pub mod control;
pub mod filter;
#[cfg(any(target_os = "linux", test))]
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod probe;
pub mod routes;
pub(crate) mod snoop;
pub mod store;
pub(crate) mod table;

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::Ipv6Addr,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use tracing::{debug, info, warn};

use crate::{config::V6, link_layer::Mac};
use asked::Asked;
use control::Selector;
use filter::Entry;
use routes::Origin;
use store::{Saved, Snapshot};
use table::{Binding, Duid, Hop, Neighbor, Outcome, Released, Table};

/// Changes of bindings that are logged for each interface and [`LOG_INTERVAL`]. Clients can
/// cause any number.
const LOG_LINES: u32 = 20;
const LOG_INTERVAL: Duration = Duration::from_secs(60);
/// If the wall clock moves by more than this against the monotonic one, it was set.
const CLOCK_STEP: Duration = Duration::from_secs(2);
/// If nothing but lifetimes changed, the table is saved at most this often. A client can
/// renew every second, and each time the whole file is written.
const RENEWAL_INTERVAL: Duration = Duration::from_secs(60);

/// Finds out whether a client still answers. Never waits.
pub trait Neighbors {
    /// Called about once a second for each that is wanted, until the answer isn't
    /// [`Neighbor::Pending`].
    fn check(&mut self, hop: Hop) -> Neighbor;
    /// Called once before the checks of each second: no others are asked for any more.
    fn retain(&mut self, wanted: &HashSet<Hop>);
}

/// Without one, nothing can be found out.
impl<N: Neighbors> Neighbors for Option<N> {
    fn check(&mut self, hop: Hop) -> Neighbor {
        self.as_mut()
            .map_or(Neighbor::Unknown, |neighbors| neighbors.check(hop))
    }

    fn retain(&mut self, wanted: &HashSet<Hop>) {
        if let Some(neighbors) = self {
            neighbors.retain(wanted);
        }
    }
}

/// Limits the lines in the log for one interface.
#[derive(Debug)]
struct LogLimit {
    since: Instant,
    lines: u32,
    left_out: u64,
}

impl LogLimit {
    fn allow(&mut self) -> bool {
        if self.lines < LOG_LINES {
            self.lines = self.lines.saturating_add(1);
            return true;
        }
        self.left_out = self.left_out.saturating_add(1);
        false
    }

    /// Begin a new interval if it is time. Returns how many lines were left out.
    fn renew(&mut self, now: Instant) -> u64 {
        if now.saturating_duration_since(self.since) < LOG_INTERVAL {
            return 0;
        }
        self.since = now;
        self.lines = 0;
        std::mem::take(&mut self.left_out)
    }
}

/// The delegated prefixes of all client interfaces.
#[derive(Debug)]
pub struct Pd {
    table: Table,
    /// of the client interfaces, in the order of the config
    names: Arc<[String]>,
    log: Vec<LogLimit>,
    /// The same for refusals. A client can cause them all the time, and they must not hide the
    /// changes.
    refusal_log: Vec<LogLimit>,
    /// for each client interface
    asked: Vec<Asked>,
    /// for each client interface, how often a prefix got no binding, or not its own
    refused: Vec<u64>,
    /// the table changed since the last [`Snapshot`]
    changed: bool,
    /// The same, but only in its lifetimes and link-layer addresses. That is saved later.
    renewed: bool,
    /// anything changed since the last [`Self::entries_if_changed`]
    unfiltered: bool,
    /// see [`Self::set_nft_table`]
    nft_table: bool,
    /// see [`Self::set_routes`]
    routes: Vec<Origin>,
    /// what both clocks were at the last snapshot
    clocks: (Instant, SystemTime),
}

impl Pd {
    /// `None` if the config has no prefix delegation.
    pub(crate) fn new(config: &V6, now: Instant, wall: SystemTime) -> Option<Self> {
        let general = config.prefix_delegation.as_ref()?;
        let clients = &config.client_interfaces;
        let interfaces: Vec<_> = clients
            .iter()
            .map(|client| client.prefix_delegation.clone())
            .collect();
        let log = || {
            let log = clients.iter().map(|_| LogLimit {
                since: now,
                lines: 0,
                left_out: 0,
            });
            log.collect()
        };
        Some(Self {
            log: log(),
            refusal_log: log(),
            asked: clients.iter().map(|_| Asked::default()).collect(),
            refused: vec![0; clients.len()],
            names: clients.iter().map(|client| client.name.clone()).collect(),
            table: Table::new(interfaces, general.max_bindings, general.next_hop_change),
            changed: true,
            renewed: false,
            unfiltered: true,
            nft_table: false,
            routes: Vec::new(),
            clocks: (now, wall),
        })
    }

    pub(crate) fn refused(&self, client: usize) -> u64 {
        self.refused.get(client).copied().unwrap_or(0)
    }

    fn name(&self, client: usize) -> &str {
        self.names.get(client).map_or("", String::as_str)
    }

    /// Whether to log a change on this interface.
    fn may_log(&mut self, client: usize) -> bool {
        self.log.get_mut(client).is_some_and(LogLimit::allow)
    }

    fn refuse(&mut self, client: usize, prefix: Option<ipnet::Ipv6Net>, reason: &str) {
        if let Some(refused) = self.refused.get_mut(client) {
            *refused = refused.saturating_add(1);
        }
        let log = self.refusal_log.get_mut(client);
        if log.is_some_and(LogLimit::allow) {
            let prefix = prefix.map(tracing::field::display);
            warn!(interface = %self.name(client), prefix, "no binding for a delegated prefix: {reason}");
        }
    }

    /// `message` went to a client at `peer`.
    pub(crate) fn reply(&mut self, client: usize, peer: Ipv6Addr, message: &[u8], now: Instant) {
        if !self.table.is_enabled(client) {
            return;
        }
        let delegation = match snoop::reply(message, peer) {
            Ok(Some(delegation)) => delegation,
            Ok(None) => return,
            Err(snoop::Malformed) => return self.refuse(client, None, "the Reply is malformed"),
        };
        if delegation.truncated {
            self.refuse(
                client,
                None,
                "too many in one Reply, only the first are read",
            );
        }
        let asked = self.asked.get(client);
        let link_layer = asked.and_then(|a| a.sender(peer, delegation.transaction_id, now));
        let duid = Duid::from(delegation.duid);
        // To learn one can take a look at the whole table. Different prefixes of one length
        // have no binding in common, so this happens once for each length and binding, and
        // not for each of the `MAX_PREFIXES`.
        let mut learned = HashSet::new();
        for ia in delegation.ias {
            for prefix in ia.prefixes {
                if prefix.valid > 0 && !learned.insert(prefix.net) {
                    continue;
                }
                let lifetime = Duration::from_secs(prefix.valid.into());
                let binding = Binding {
                    prefix: prefix.net,
                    hop: Hop {
                        client,
                        address: peer,
                    },
                    duid: Arc::clone(&duid),
                    iaid: ia.iaid,
                    link_layer,
                    // so late that it can't be represented is never, too
                    expires: now
                        .checked_add(lifetime)
                        .filter(|_| prefix.valid != u32::MAX),
                };
                let outcome = match prefix.valid {
                    0 => self.table.withdraw(&binding),
                    _ => self.table.learn(binding.clone(), now),
                };
                self.happened(&binding, outcome);
            }
        }
    }

    /// `message` of a client at `source` was relayed. `mac` is the link-layer address it came
    /// from, if that is certain. A Release ends its bindings at once, whatever the server
    /// says: the client "MUST stop using all of the leases being released before the client
    /// begins the Release message exchange process" (RFC 9915 §18.2.7).
    pub(crate) fn request(
        &mut self,
        client: usize,
        source: Ipv6Addr,
        message: &[u8],
        mac: Option<Mac>,
        now: Instant,
    ) {
        if !self.table.is_enabled(client) {
            return;
        }
        if let Some(asked) = self.asked.get_mut(client) {
            asked.note(source, message, mac, now);
        }
        // a malformed one is no Release for the server either
        let Ok(Some(release)) = snoop::release(message, source) else {
            return;
        };
        if release.truncated {
            // What was left out stays until its lifetime ends.
            debug!(interface = %self.name(client), "too many in one Release, only the first are read");
        }
        let duid = Duid::from(release.duid);
        let hop = Hop {
            client,
            address: source,
        };
        let mut ended = Released::new();
        for ia in release.ias {
            let named = ended.entry(ia.iaid);
            let named = named.or_insert_with(|| Some(BTreeSet::new()));
            if ia.prefixes.is_empty() {
                *named = None;
            } else if let Some(named) = named {
                named.extend(ia.prefixes.iter().map(|prefix| prefix.net));
            }
        }
        for prefix in self.table.release(hop, &duid, &ended) {
            self.changed = true;
            self.unfiltered = true;
            if self.may_log(client) {
                info!(interface = %self.name(client), %prefix, "a delegated prefix was released");
            }
        }
    }

    fn happened(&mut self, binding: &Binding, outcome: Outcome) {
        let (prefix, client) = (binding.prefix, binding.hop.client);
        let text = match outcome {
            Outcome::Unchanged => return,
            Outcome::Refused(refusal) => return self.refuse(client, Some(prefix), refusal.text()),
            Outcome::Renewed => {
                self.renewed = true;
                self.unfiltered = true;
                debug!(interface = %self.name(client), %prefix, "a delegated prefix was renewed");
                return;
            }
            Outcome::Pending => "a prefix was delegated to a new next hop; asking the old one",
            Outcome::NewHolder => "a delegated prefix has another client at the same next hop",
            Outcome::Created => "a prefix was delegated",
            Outcome::Moved => "a delegated prefix has a new next hop",
            Outcome::Removed => "the server ended the lifetime of a delegated prefix",
        };
        self.changed |= outcome != Outcome::Pending;
        self.unfiltered |= outcome != Outcome::Pending;
        if self.may_log(client) {
            info!(interface = %self.name(client), %prefix, "{text}");
        }
    }

    /// To be called about once a second. Returns the table if that has to be saved.
    pub fn tick(
        &mut self,
        now: Instant,
        wall: SystemTime,
        neighbors: &mut impl Neighbors,
    ) -> Option<Snapshot> {
        for i in 0..self.log.len() {
            let left_out = self.log.get_mut(i).map_or(0, |log| log.renew(now));
            if left_out > 0 {
                info!(interface = %self.name(i), left_out, "more changes of delegated prefixes");
            }
            let log = self.refusal_log.get_mut(i);
            let left_out = log.map_or(0, |log| log.renew(now));
            if left_out > 0 {
                warn!(interface = %self.name(i), left_out, "more delegated prefixes without a binding");
            }
        }
        for asked in &mut self.asked {
            asked.expire(now);
        }
        for Binding { prefix, hop, .. } in self.table.expire(now) {
            self.changed = true;
            if self.may_log(hop.client) {
                info!(interface = %self.name(hop.client), %prefix, "a delegated prefix expired");
            }
        }
        neighbors.retain(&self.table.asked());
        // several prefixes can have the same old next hop
        let mut answers = HashMap::new();
        let ask = |hop| *answers.entry(hop).or_insert_with(|| neighbors.check(hop));
        for (binding, outcome) in self.table.resolve(now, ask) {
            self.happened(&binding, outcome);
        }
        self.snapshot_if_changed(now, wall)
    }

    /// What has to be saved at the end: the table, if anything in it changed.
    pub fn last_snapshot(&mut self, now: Instant, wall: SystemTime) -> Option<Snapshot> {
        self.changed |= self.renewed;
        self.snapshot_if_changed(now, wall)
    }

    /// The table, if it isn't what was last returned here. If only lifetimes changed, not
    /// before [`RENEWAL_INTERVAL`] has passed. The times in it are those of the wall clock, so
    /// it changes too if that is set.
    pub fn snapshot_if_changed(&mut self, now: Instant, wall: SystemTime) -> Option<Snapshot> {
        let (then, wall_then) = self.clocks;
        let expected = wall_then.checked_add(now.saturating_duration_since(then));
        let step = expected.map_or(Duration::MAX, |expected| {
            let ahead = wall.duration_since(expected);
            ahead.unwrap_or_else(|err| err.duration())
        });
        let renewed = self.renewed && now.saturating_duration_since(then) >= RENEWAL_INTERVAL;
        if !self.changed && !renewed && step <= CLOCK_STEP {
            return None;
        }
        self.changed = false;
        self.renewed = false;
        self.clocks = (now, wall);
        Some(self.snapshot(now, wall))
    }

    pub fn snapshot(&self, now: Instant, wall: SystemTime) -> Snapshot {
        Snapshot {
            names: Arc::clone(&self.names),
            now,
            wall,
            nft_table: self.nft_table,
            routes: self.routes.clone(),
            bindings: self.table.bindings().cloned().collect(),
        }
    }

    /// The bindings for [`filter`], if any changed since this was last asked. Entries that end
    /// by their timeout are no change.
    pub fn entries_if_changed(&mut self) -> Option<Arc<[Entry]>> {
        let changed = std::mem::take(&mut self.unfiltered);
        changed.then(|| self.table.bindings().map(Entry::from).collect())
    }

    /// Whether there can be an nftables table of ours. It is saved, so that a start without
    /// filters knows whether there is something to remove.
    pub fn set_nft_table(&mut self, exists: bool) {
        self.changed |= self.nft_table != exists;
        self.nft_table = exists;
    }

    /// Which routes there can be of ours. They are saved, so that a start with other settings
    /// knows what to remove.
    pub fn set_routes(&mut self, origins: Vec<Origin>) {
        self.changed |= self.routes != origins;
        self.routes = origins;
    }

    /// Take over what was saved before a restart. Returns a line for each binding that isn't
    /// possible with this config, and how many have expired.
    pub fn restore(
        &mut self,
        saved: Saved,
        now: Instant,
        wall: SystemTime,
    ) -> (Vec<String>, usize) {
        let mut problems = Vec::new();
        let mut expired = 0_usize;
        // If the clock is behind the file, it isn't set yet, as after a boot without a
        // battery for it. The bindings then have what they had when they were saved.
        let from = saved.written_at.max(store::unix_seconds(wall));
        for entry in saved.bindings {
            let (prefix, interface) = (entry.prefix, &entry.interface);
            let left = entry.expires_at.map(|at| at.saturating_sub(from));
            if left == Some(0) {
                expired = expired.saturating_add(1);
                continue;
            }
            let Some(client) = self.names.iter().position(|name| name == interface) else {
                problems.push(format!("{prefix}: no client interface {interface:?}"));
                continue;
            };
            let binding = Binding {
                prefix,
                hop: Hop {
                    client,
                    address: entry.next_hop,
                },
                duid: entry.duid,
                iaid: entry.iaid,
                link_layer: entry.link_layer,
                expires: left.and_then(|left| now.checked_add(Duration::from_secs(left))),
            };
            if let Err(refusal) = self.table.restore(binding, now) {
                problems.push(format!("{prefix} on {interface}: {}", refusal.text()));
            }
        }
        self.changed = true;
        self.unfiltered = true;
        (problems, expired)
    }

    /// Remove what the operator names. An error says why it can't mean anything.
    pub fn clear(&mut self, selector: &Selector) -> Result<usize, String> {
        let client = match selector {
            Selector::Interface(name) => {
                let position = self.names.iter().position(|n| n == name);
                let position = position.filter(|&client| self.table.is_enabled(client));
                Some(position.ok_or_else(|| {
                    format!("{name:?} is not a client interface with prefix delegation")
                })?)
            }
            _ => None,
        };
        let wanted = |binding: &Binding| match selector {
            Selector::Prefix(prefix) => binding.prefix == *prefix,
            Selector::Client(duid) => binding.duid[..] == duid.0[..],
            Selector::Interface(_) => Some(binding.hop.client) == client,
            Selector::All => true,
        };
        // Whoever waits for this prefix gets it then: that is what the command is for.
        if !matches!(selector, Selector::Prefix(_)) {
            self.table.drop_candidates(wanted);
        }
        let removed = self.table.clear(wanted).len();
        self.changed |= removed > 0;
        self.unfiltered |= removed > 0;
        Ok(removed)
    }
}

#[cfg(test)]
#[path = "pd_tests.rs"]
mod tests;
