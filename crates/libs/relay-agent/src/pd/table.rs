//! Which prefix is delegated to whom: a table, without I/O.
//!
//! What it holds are claims that a server confirmed. The server knows a client only by its
//! DUID, which anybody can copy. So a prefix doesn't move to another interface or address
//! just because a Reply says so, and a Release ends only what its sender has.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    iter::successors,
    net::Ipv6Addr,
    sync::Arc,
    time::Instant,
};

use ipnet::Ipv6Net;

use crate::{
    config::{ClientPrefixDelegation, NextHopChange},
    link_layer::Mac,
};

/// A client identifier
pub type Duid = Arc<[u8]>;

/// How many prefixes can wait at a time for the answer whether they may move.
pub const MAX_CANDIDATES: usize = 64;
/// Of these for clients on one interface, as long as less than half of [`MAX_CANDIDATES`]
/// wait. After that each interface gets only one, so that a few can't take all.
pub const MAX_CANDIDATES_PER_INTERFACE: usize = 16;

/// What a client gives back: the prefixes for each IAID, or `None` for all of them.
pub type Released = HashMap<u32, Option<BTreeSet<Ipv6Net>>>;

/// Where a delegated prefix is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hop {
    /// position in [`crate::config::V6::client_interfaces`]
    pub client: usize,
    /// link-local
    pub address: Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub prefix: Ipv6Net,
    pub hop: Hop,
    pub duid: Duid,
    pub iaid: u32,
    pub link_layer: Option<Mac>,
    /// `None` is never
    pub expires: Option<Instant>,
}

impl Binding {
    fn is_live(&self, now: Instant) -> bool {
        self.expires.is_none_or(|expires| expires > now)
    }

    /// Whether they are of the same IA_PD of the same client at the same place.
    fn same_holder(&self, other: &Self) -> bool {
        (self.hop, self.iaid, &self.duid) == (other.hop, other.iaid, &other.duid)
    }
}

/// Why a delegated prefix has no binding, or its binding is another one's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotAllowed,
    ClientLimit,
    InterfaceLimit,
    TotalLimit,
    /// it overlaps prefixes of several others
    Overlap,
    TooManyProbes,
    InUse,
    /// as [`Self::InUse`], but with other client identifiers. Either the server gave the
    /// prefix to somebody else, or somebody forged a Release of the client that has it.
    Reassigned,
    Unknown,
}

impl Refusal {
    /// For the log.
    pub fn text(self) -> &'static str {
        match self {
            Self::NotAllowed => "it is not in `allowed` of the interface",
            Self::ClientLimit => "the client has `max_bindings_per_client`",
            Self::InterfaceLimit => "the interface has `max_bindings`",
            Self::TotalLimit => "there are `prefix_delegation.max_bindings` in all",
            Self::Overlap => "it overlaps prefixes of several other clients",
            Self::TooManyProbes => "too many prefixes are being checked for a new next hop",
            Self::InUse => "the client that has it, or a part of it, still answers",
            Self::Reassigned => {
                "the server gave it to another client, but the one before still answers"
            }
            Self::Unknown => "it isn't known whether the client that has it still answers",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Created,
    Renewed,
    /// by another client, or another IA_PD, at the same next hop
    NewHolder,
    /// from another next hop
    Moved,
    Removed,
    /// Not known yet: the old next hop is asked first.
    Pending,
    Refused(Refusal),
    /// nothing to do
    Unchanged,
}

/// Whether the old next hop of a prefix still answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Neighbor {
    Pending,
    Alive,
    Gone,
    Unknown,
}

/// A binding that waits until the next hop which has its prefix is gone.
#[derive(Debug, Clone)]
struct Candidate {
    binding: Binding,
    old: Hop,
    /// A client got the prefix, or renewed it, since then. So it needn't be asked.
    in_use: bool,
}

/// What others have of a prefix: those with another next hop.
#[derive(Debug, Default)]
struct Others {
    /// where they are, or one of them if there are `several`
    hop: Option<Hop>,
    several: bool,
    /// one has another client identifier
    other_duid: bool,
    /// How many bindings, how many of them on the same interface, and how many of those with
    /// the same client identifier. Not all if there are `several` and one can't be asked.
    count: usize,
    on_interface: usize,
    of_client: usize,
}

#[derive(Debug)]
pub struct Table {
    /// for each client interface; `None` without prefix delegation
    interfaces: Vec<Option<ClientPrefixDelegation>>,
    max_bindings: usize,
    next_hop_change: NextHopChange,
    /// No two of them overlap, unless they have the same next hop.
    bindings: BTreeMap<Ipv6Net, Binding>,
    /// the prefixes of `bindings` for each client on each interface
    clients: HashMap<(usize, Duid), BTreeSet<Ipv6Net>>,
    /// the number of `bindings` on each interface
    counts: Vec<usize>,
    candidates: BTreeMap<Ipv6Net, Candidate>,
}

impl Table {
    pub fn new(
        interfaces: Vec<Option<ClientPrefixDelegation>>,
        max_bindings: usize,
        next_hop_change: NextHopChange,
    ) -> Self {
        Self {
            counts: vec![0; interfaces.len()],
            interfaces,
            max_bindings,
            next_hop_change,
            bindings: BTreeMap::new(),
            clients: HashMap::new(),
            candidates: BTreeMap::new(),
        }
    }

    /// Whether prefixes are learned on this interface.
    pub fn is_enabled(&self, client: usize) -> bool {
        self.interfaces.get(client).is_some_and(Option::is_some)
    }

    pub fn bindings(&self) -> impl Iterator<Item = &Binding> {
        self.bindings.values()
    }

    fn insert(&mut self, binding: Binding) {
        self.remove(binding.prefix);
        let client = (binding.hop.client, Arc::clone(&binding.duid));
        self.clients
            .entry(client)
            .or_default()
            .insert(binding.prefix);
        if let Some(count) = self.counts.get_mut(binding.hop.client) {
            *count = count.saturating_add(1);
        }
        self.bindings.insert(binding.prefix, binding);
    }

    fn remove(&mut self, prefix: Ipv6Net) -> Option<Binding> {
        let binding = self.bindings.remove(&prefix)?;
        let client = (binding.hop.client, Arc::clone(&binding.duid));
        if let Some(prefixes) = self.clients.get_mut(&client) {
            prefixes.remove(&prefix);
            if prefixes.is_empty() {
                self.clients.remove(&client);
            }
        }
        if let Some(count) = self.counts.get_mut(binding.hop.client) {
            *count = count.saturating_sub(1);
        }
        Some(binding)
    }

    /// The bindings whose prefix contains `prefix` or is in it. That can be the whole table,
    /// so nobody may do much with each of them.
    fn overlapping(&self, prefix: Ipv6Net) -> impl Iterator<Item = &Binding> {
        // the shorter ones that contain it: at most 128
        let shorter = successors(prefix.supernet(), Ipv6Net::supernet);
        let shorter = shorter.filter_map(|net| self.bindings.get(&net));
        // itself and the longer ones in it: they are next to each other
        let last = Ipv6Net::from(prefix.broadcast());
        let longer = self.bindings.range(prefix..=last);
        shorter.chain(longer.map(|(_, binding)| binding))
    }

    /// What others have of the prefix of `new`. Expired ones that are found on the way are
    /// removed.
    ///
    /// Goes over the bindings that overlap once, at most [`crate::config::MAX_BINDINGS`],
    /// and only to the second next hop if that is enough to refuse `new`.
    fn others(&mut self, new: &Binding, now: Instant) -> Others {
        let mut others = Others::default();
        let mut expired = Vec::new();
        for binding in self.overlapping(new.prefix) {
            if !binding.is_live(now) {
                expired.push(binding.prefix);
                continue;
            }
            if binding.hop == new.hop {
                continue;
            }
            others.several |= others.hop.is_some_and(|hop| hop != binding.hop);
            if others.several && self.next_hop_change == NextHopChange::Probe {
                break;
            }
            let same_duid = binding.duid == new.duid;
            let on_interface = binding.hop.client == new.hop.client;
            others.hop = Some(binding.hop);
            others.other_duid |= !same_duid;
            // no overflow: there are not more than bindings
            others.count = others.count.saturating_add(1);
            let one = usize::from(on_interface);
            others.on_interface = others.on_interface.saturating_add(one);
            let one = usize::from(on_interface && same_duid);
            others.of_client = others.of_client.saturating_add(one);
        }
        for prefix in expired {
            self.remove(prefix);
        }
        others
    }

    /// Whether `new` may be added if the bindings of `others` are removed for it.
    fn has_room(&self, new: &Binding, others: &Others) -> Result<(), Refusal> {
        let Some(limits) = self.interfaces.get(new.hop.client).and_then(Option::as_ref) else {
            return Err(Refusal::NotAllowed);
        };
        let client = (new.hop.client, Arc::clone(&new.duid));
        let has = self.clients.get(&client).map_or(0, BTreeSet::len);
        if has.saturating_sub(others.of_client) >= limits.max_bindings_per_client {
            return Err(Refusal::ClientLimit);
        }
        let count = self.counts.get(new.hop.client).copied().unwrap_or(0);
        if count.saturating_sub(others.on_interface) >= limits.max_bindings {
            return Err(Refusal::InterfaceLimit);
        }
        if self.bindings.len().saturating_sub(others.count) >= self.max_bindings {
            return Err(Refusal::TotalLimit);
        }
        Ok(())
    }

    fn is_allowed(&self, prefix: Ipv6Net, client: usize) -> bool {
        let limits = self.interfaces.get(client).and_then(Option::as_ref);
        limits.is_some_and(|limits| limits.allowed.iter().any(|allowed| allowed.has(prefix)))
    }

    /// A server delegated the prefix of `new`, or extended its lifetime.
    pub fn learn(&mut self, new: Binding, now: Instant) -> Outcome {
        const HALF: usize = MAX_CANDIDATES / 2;
        if !self.is_allowed(new.prefix, new.hop.client) {
            return Outcome::Refused(Refusal::NotAllowed);
        }
        let others = self.others(&new, now);
        let Some(old) = others.hop else {
            return self.learn_free(new);
        };
        if self.next_hop_change == NextHopChange::Follow {
            return self.replace(new, &others);
        }
        if others.several {
            return Outcome::Refused(Refusal::Overlap);
        }
        if let Err(refusal) = self.has_room(&new, &others) {
            return Outcome::Refused(refusal);
        }
        // the last Reply counts
        if !self.candidates.contains_key(&new.prefix) {
            let of_interface = self.candidates.values();
            let of_interface = of_interface.filter(|c| c.binding.hop.client == new.hop.client);
            let most = match self.candidates.len() {
                0..HALF => MAX_CANDIDATES_PER_INTERFACE,
                HALF..MAX_CANDIDATES => 1,
                _ => 0,
            };
            if of_interface.count() >= most {
                return Outcome::Refused(Refusal::TooManyProbes);
            }
        }
        let candidate = Candidate {
            binding: new,
            old,
            in_use: false,
        };
        self.candidates.insert(candidate.binding.prefix, candidate);
        Outcome::Pending
    }

    /// `new` has a prefix that nobody else has.
    fn learn_free(&mut self, mut new: Binding) -> Outcome {
        // Its holder is still there, since it asked for this Reply. So nobody else gets it.
        let (prefix, hop) = (new.prefix, new.hop);
        for (other, candidate) in &mut self.candidates {
            let overlaps = other.contains(&prefix) || prefix.contains(other);
            candidate.in_use |= candidate.old == hop && overlaps;
        }
        if let Some(old) = self.bindings.get(&prefix) {
            // Also with another DUID or IAID: the traffic goes to the same place.
            new.link_layer = new.link_layer.or(old.link_layer);
            if old.duid != new.duid {
                // It takes the place of the old one, which is of another client.
                let instead = Others {
                    count: 1,
                    on_interface: 1,
                    ..Others::default()
                };
                // The old one stays then, as after every refusal, until its lifetime ends.
                if let Err(refusal) = self.has_room(&new, &instead) {
                    return Outcome::Refused(refusal);
                }
            }
            let outcome = if old.same_holder(&new) {
                Outcome::Renewed
            } else {
                Outcome::NewHolder
            };
            self.insert_free(new);
            return outcome;
        }
        if let Err(refusal) = self.has_room(&new, &Others::default()) {
            return Outcome::Refused(refusal);
        }
        self.insert_free(new);
        Outcome::Created
    }

    /// Who else waits for the prefix of `new` doesn't get it.
    fn insert_free(&mut self, new: Binding) {
        if let Some(candidate) = self.candidates.get_mut(&new.prefix) {
            candidate.in_use = true;
            if candidate.binding.hop == new.hop {
                self.candidates.remove(&new.prefix);
            }
        }
        self.insert(new);
    }

    /// Instead of all of `others`.
    fn replace(&mut self, new: Binding, others: &Others) -> Outcome {
        if let Err(refusal) = self.has_room(&new, others) {
            return Outcome::Refused(refusal);
        }
        let overlapping = self.overlapping(new.prefix);
        let old = overlapping.filter(|binding| binding.hop != new.hop);
        let old: Vec<_> = old.map(|binding| binding.prefix).collect();
        for prefix in old {
            self.remove(prefix);
        }
        self.insert(new);
        Outcome::Moved
    }

    /// The server ended the lifetime of a prefix. `ended` is what a binding would be.
    pub fn withdraw(&mut self, ended: &Binding) -> Outcome {
        self.drop_candidates(|binding| {
            binding.prefix == ended.prefix && binding.same_holder(ended)
        });
        match self.bindings.get(&ended.prefix) {
            Some(binding) if binding.same_holder(ended) => {
                self.remove(ended.prefix);
                Outcome::Removed
            }
            _ => Outcome::Unchanged,
        }
    }

    /// The client at `hop` gives these back. Returns those that were removed. Each binding of
    /// the client is looked at once, however often the message names it.
    ///
    /// RFC 8987 §4.1 has the relay agent end "the active leases for each of the IA_PDs in the
    /// message". That isn't read as all leases of those IA_PDs, but as those in the message:
    /// "Any leases for the IAs the client wishes to continue to use MUST NOT be added to the
    /// IAs" (RFC 9915 §18.2.7), and the server deletes only "the leases in the IAs"
    /// (§18.3.7). The others are still valid, and have to stay until they expire. Only an
    /// IA_PD that names none stands for all of them.
    ///
    /// Only from the address and with the identifiers of the binding, a deviation from the
    /// same rule: every host on the link can send a Release with a copied DUID, and would end
    /// the binding of somebody else. If a client has got another address since its last
    /// Reply, its binding stays until the lifetime ends.
    pub fn release(&mut self, hop: Hop, duid: &Duid, released: &Released) -> Vec<Ipv6Net> {
        let is_released = |binding: &Binding| {
            (binding.hop, &binding.duid) == (hop, duid)
                && released.get(&binding.iaid).is_some_and(|named| {
                    let named = named.as_ref();
                    named.is_none_or(|named| named.contains(&binding.prefix))
                })
        };
        let client = (hop.client, Arc::clone(duid));
        let prefixes = self.clients.get(&client).into_iter().flatten();
        let bindings = prefixes.filter_map(|prefix| self.bindings.get(prefix));
        let bindings = bindings.filter(|binding| is_released(binding));
        let prefixes: Vec<_> = bindings.map(|binding| binding.prefix).collect();
        for &prefix in &prefixes {
            self.remove(prefix);
        }
        self.drop_candidates(is_released);
        prefixes
    }

    /// Remove those for which this is true. Returns them.
    pub fn clear(&mut self, wanted: impl Fn(&Binding) -> bool) -> Vec<Binding> {
        let bindings = self.bindings.values().filter(|binding| wanted(binding));
        let prefixes: Vec<_> = bindings.map(|binding| binding.prefix).collect();
        let removed = prefixes.into_iter();
        removed.filter_map(|prefix| self.remove(prefix)).collect()
    }

    /// Those that wait for a prefix are no bindings yet.
    pub fn drop_candidates(&mut self, wanted: impl Fn(&Binding) -> bool) {
        self.candidates
            .retain(|_, candidate| !wanted(&candidate.binding));
    }

    /// Remove what has expired. Returns that.
    pub fn expire(&mut self, now: Instant) -> Vec<Binding> {
        self.candidates
            .retain(|_, candidate| candidate.binding.is_live(now));
        self.clear(|binding| !binding.is_live(now))
    }

    /// Decide about the prefixes that wait for a new next hop. `ask` tells about an old one.
    pub fn resolve(
        &mut self,
        now: Instant,
        mut ask: impl FnMut(Hop) -> Neighbor,
    ) -> Vec<(Binding, Outcome)> {
        let mut decided = Vec::new();
        let waiting: Vec<_> = self.candidates.values().cloned().collect();
        for candidate in waiting {
            let Candidate { binding, old, .. } = candidate;
            let others = self.others(&binding, now);
            let answer = if candidate.in_use {
                Neighbor::Alive
            } else if others.hop.is_none() {
                // it was released in the meantime, for example: nobody is left to ask
                Neighbor::Gone
            } else {
                ask(old)
            };
            let outcome = match answer {
                Neighbor::Pending => continue,
                // Whose prefix it is can't be seen from here (see `Refusal::Reassigned`), so
                // it stays where it is.
                Neighbor::Alive if others.other_duid => Outcome::Refused(Refusal::Reassigned),
                Neighbor::Alive => Outcome::Refused(Refusal::InUse),
                Neighbor::Unknown => Outcome::Refused(Refusal::Unknown),
                Neighbor::Gone if others.hop.is_none() => self.learn_free(binding.clone()),
                // somebody else has it by now, who wasn't asked
                Neighbor::Gone if others.several || others.hop != Some(old) => {
                    Outcome::Refused(Refusal::Overlap)
                }
                Neighbor::Gone => self.replace(binding.clone(), &others),
            };
            self.candidates.remove(&binding.prefix);
            decided.push((binding, outcome));
        }
        decided
    }

    /// The old next hops of the prefixes that wait.
    pub fn asked(&self) -> HashSet<Hop> {
        let open = self.candidates.values().filter(|c| !c.in_use);
        open.map(|c| c.old).collect()
    }

    /// Take over a binding from before a restart, if the config still allows it.
    pub fn restore(&mut self, binding: Binding, now: Instant) -> Result<(), Refusal> {
        if !self.is_allowed(binding.prefix, binding.hop.client) {
            return Err(Refusal::NotAllowed);
        }
        if self.others(&binding, now).hop.is_some() || self.bindings.contains_key(&binding.prefix) {
            return Err(Refusal::Overlap);
        }
        self.has_room(&binding, &Others::default())?;
        self.insert(binding);
        Ok(())
    }
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;
