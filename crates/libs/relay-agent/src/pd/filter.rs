//! Filters for delegated prefixes: which sources a client link may send from (RFC 8987 §4.2,
//! R-3), and packets that loop (R-5). Both are rules in one nftables table of our own.
//!
//! This only writes scripts for `nft`, without running them. They are made of numbers,
//! addresses and the names of interfaces, which the config has checked; nothing else from a
//! packet can get into them.
//!
//! Delegated prefixes have a set for each length: a set with intervals can't have entries that
//! overlap, and one client may have a prefix and a part of it. Each entry has the lifetime of
//! its binding as its timeout, so the kernel ends it even if no relay agent runs.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write},
    fs, io,
    net::Ipv6Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use ipnet::Ipv6Net;
use tracing::warn;

use super::table::Binding;
use crate::{
    config::{MAX_BINDINGS, V6},
    iface::Interface,
    link_layer::Mac,
};

/// Family and name of the table. Nothing else in nftables is ever touched.
pub const TABLE: &str = "inet dora_relay";

/// Up to this many changes are always made one by one.
const FEW: usize = 64;
/// If more than one of this many entries changes, the table is written as a whole. With 16384
/// entries, a change takes 8 to 20 times as long as an entry of a new table (measured).
const ONE_IN: usize = 16;
/// How long an entry is still known after its end: until the kernel has forgotten it too.
const GRACE: Duration = Duration::from_secs(60);
/// The most entries that are known, with those that have ended. Above that the table is written
/// as a whole, which forgets them.
const MAX_KNOWN: usize = 2 * MAX_BINDINGS;

/// What the config says about the filters.
#[derive(Debug, Clone)]
pub struct Settings {
    ingress: bool,
    loops: bool,
    /// without overlaps
    exclude: Vec<Ipv6Net>,
    /// that a delegated prefix can have
    lengths: BTreeSet<u8>,
    clients: Vec<Client>,
}

#[derive(Debug, Clone)]
struct Client {
    name: String,
    /// `None` without prefix delegation: nothing is filtered there
    allowed_sources: Option<Vec<Ipv6Net>>,
}

/// What the filters need to know about a client interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Link {
    /// from which hosts may always send; without overlaps
    sources: Vec<Ipv6Net>,
    ethernet: bool,
    point_to_point: bool,
}

/// All client interfaces, in the order of the config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links(Arc<[Link]>);

/// The part of a binding that matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub prefix: Ipv6Net,
    /// position in [`V6::client_interfaces`]
    pub client: usize,
    /// Not for the filters, but for [`super::routes`].
    pub next_hop: Ipv6Addr,
    pub link_layer: Option<Mac>,
    /// `None` is never
    pub expires: Option<Instant>,
}

impl From<&Binding> for Entry {
    fn from(binding: &Binding) -> Self {
        Self {
            prefix: binding.prefix,
            client: binding.hop.client,
            next_hop: binding.hop.address,
            link_layer: binding.link_layer,
            expires: binding.expires,
        }
    }
}

/// What has to be in the table.
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    pub links: Links,
    pub entries: Arc<[Entry]>,
}

/// How a looping packet for a prefix is recognized (RFC 8987 §4.2, R-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loop {
    /// "For point-to-point links, when the packet's ingress and egress interfaces match."
    PointToPoint,
    /// "For multi-access links, when the packet's ingress and egress interface match, and the
    /// source link-layer and next-hop link-layer addresses match."
    Ethernet(Mac),
    /// The link-layer address isn't known.
    Unknown,
}

/// The entries of the table for one prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Element {
    client: usize,
    loops: Loop,
    expires: Option<Instant>,
}

impl Element {
    /// The seconds that are left, rounded down. `None` if there are none: in nftables, a
    /// timeout of 0 is for ever.
    fn timeout(&self, now: Instant) -> Option<Timeout> {
        let Some(expires) = self.expires else {
            return Some(Timeout(None));
        };
        let left = expires.saturating_duration_since(now).as_secs();
        (left > 0).then_some(Timeout(Some(left)))
    }
}

/// What is in the table, as far as we know.
#[derive(Debug, Clone, Default)]
pub struct Installed {
    links: Links,
    elements: BTreeMap<Ipv6Net, Element>,
}

/// A script for `nft`, and what is in the table after it.
#[derive(Debug)]
pub struct Update {
    pub script: String,
    /// It makes the table anew, with other handles.
    pub whole: bool,
    pub installed: Installed,
}

/// Whether a filter has the entry of a binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    /// not yet, or not with the present lifetime or next hop
    Pending,
    /// The loop filter needs a link-layer address that isn't known.
    NoLinkLayer,
}

/// The timeout of an entry, as `nft` reads it. It refuses a large number of seconds, so they
/// are split. The longest lifetime, 2^32 - 2 seconds, is possible.
struct Timeout(Option<u64>);

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(seconds) = self.0 else { return Ok(()) };
        let (days, hours) = (seconds / 86_400, seconds / 3600 % 24);
        let (minutes, seconds) = (seconds / 60 % 60, seconds % 60);
        write!(f, " timeout {days}d{hours}h{minutes}m{seconds}s")
    }
}

/// `None` for what isn't there, since the host doesn't have that feature. That it can't be read is
/// another matter: then nobody is warned about it.
fn found<T>(path: &Path, result: io::Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            warn!(
                path = %path.display(),
                %err,
                "can't read a setting of this host that can get in the way of the filters"
            );
            None
        }
    }
}

/// Without those that are in another one, since the entries of a set can't overlap.
fn without_overlaps(mut nets: Vec<Ipv6Net>) -> Vec<Ipv6Net> {
    // the ones that contain others come first
    nets.sort_unstable();
    let mut kept: Vec<Ipv6Net> = Vec::with_capacity(nets.len());
    for net in nets {
        if !kept.last().is_some_and(|last| last.contains(&net)) {
            kept.push(net);
        }
    }
    kept
}

/// Writes `add element` and the like, with a line for each entry.
struct Script(String);

impl Script {
    fn line(&mut self, line: fmt::Arguments<'_>) {
        // writing to a string can't fail
        if self.0.write_fmt(line).is_ok() {
            self.0.push('\n');
        }
    }

    /// `command` is `add` or `delete`.
    fn elements(&mut self, command: &str, set: &str, elements: &[String]) {
        if !elements.is_empty() {
            self.line(format_args!("{command} element {TABLE} {set} {{"));
            for element in elements {
                self.line(format_args!("{element},"));
            }
            self.line(format_args!("}}"));
        }
    }

    /// For each set, add what is in it.
    fn add(&mut self, sets: &BTreeMap<String, Vec<String>>) {
        for (set, elements) in sets {
            self.elements("add", set, elements);
        }
    }

    /// For each set, delete what is in it, whether it is there or not. An entry can expire at
    /// any moment, and to delete one that is gone would make the whole script fail. So it is
    /// added before.
    fn delete(&mut self, sets: &BTreeMap<String, Vec<String>>) {
        for (set, elements) in sets {
            self.elements("add", set, elements);
            self.elements("delete", set, elements);
        }
    }
}

/// Removes the table, whether it is there or not.
pub fn remove() -> String {
    // `add` does nothing if it exists; `delete` would fail if it doesn't
    format!("add table {TABLE}\ndelete table {TABLE}\n")
}

/// What a table is made of: its sets and chains, each chain with the number of its rules.
/// Anything else that belongs to the table itself is in it by its text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outline(BTreeMap<String, usize>);

impl Outline {
    /// Of the first table in `text`: a script of ours, or what `nft` lists.
    pub fn of(text: &str) -> Self {
        let mut parts = BTreeMap::<String, usize>::new();
        let lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let mut lines = lines.skip_while(|line| !line.starts_with("table "));
        // the line with the name of the table
        if lines.next().is_none() {
            return Self::default();
        }
        // the set or chain that the line is in
        let mut inside: Option<&str> = None;
        for line in lines {
            match inside {
                Some(_) if line == "}" => inside = None,
                Some(part) => {
                    // the first line of a chain says where it is called, and isn't a rule
                    if part.starts_with("chain ") && !line.starts_with("type ") {
                        let rules = parts.entry(part.to_owned()).or_default();
                        *rules = rules.saturating_add(1);
                    }
                }
                None if line == "}" => break,
                None => {
                    // a set can be in one line; after the `{` there can be a comment too
                    let (part, rest) = line.split_once(" {").unwrap_or((line, "}"));
                    parts.insert(part.to_owned(), 0);
                    inside = (!rest.ends_with('}')).then_some(part);
                }
            }
        }
        Self(parts)
    }
}

impl Settings {
    /// `None` if both filters are off.
    pub fn new(config: &V6) -> Option<Self> {
        let general = config.prefix_delegation.as_ref()?;
        if !general.ingress_filter && !general.loop_filter {
            return None;
        }
        let clients = config.client_interfaces.iter();
        let pools = clients
            .clone()
            .filter_map(|client| client.prefix_delegation.as_ref())
            .flat_map(|pd| &pd.allowed);
        Some(Self {
            ingress: general.ingress_filter,
            loops: general.loop_filter,
            exclude: without_overlaps(general.loop_filter_exclude.clone()),
            lengths: pools
                .flat_map(|pool| pool.min_length..=pool.max_length)
                .collect(),
            clients: clients
                .map(|client| {
                    let pd = client.prefix_delegation.as_ref();
                    Client {
                        name: client.name.clone(),
                        allowed_sources: pd.map(|pd| pd.allowed_sources.clone()),
                    }
                })
                .collect(),
        })
    }

    /// The names of the interfaces that are filtered.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        let clients = self.clients.iter();
        let clients = clients.filter(|client| client.allowed_sources.is_some());
        clients.map(|client| client.name.as_str())
    }

    /// Settings of the host that get in the way of the filters. `root` is `/`, except in tests.
    /// What can't be read is logged, and counts as harmless.
    pub fn host_warnings(&self, root: &Path) -> Vec<String> {
        let is = |path: String, value: &str| {
            let path = root.join(path);
            let text = found(&path, fs::read_to_string(&path));
            text.is_some_and(|text| text.trim() == value)
        };
        let exists = |path: PathBuf| found(&path, fs::symlink_metadata(&path)).is_some();
        let mut warnings = Vec::new();
        for name in self.names() {
            let class = format!("sys/class/net/{name}");
            if exists(root.join(&class).join("master")) {
                warnings.push(format!(
                    "{name} belongs to a VRF, a bridge or the like; the filters may not see its \
                     packets"
                ));
            }
            // either of them is enough for the kernel
            let bridge = exists(root.join(&class).join("bridge"))
                && (is(
                    "proc/sys/net/bridge/bridge-nf-call-ip6tables".to_owned(),
                    "1",
                ) || is(format!("{class}/bridge/nf_call_ip6tables"), "1"));
            if bridge {
                warnings.push(format!(
                    "{name} is a bridge and bridge-nf-call-ip6tables is 1: the filters can also \
                     drop packets between the ports of the bridge"
                ));
            }
            // 1 has no effect on a host that forwards
            if self.ingress && is(format!("proc/sys/net/ipv6/conf/{name}/accept_ra"), "2") {
                warnings.push(format!(
                    "prefix_delegation.ingress_filter: accept_ra is 2 on {name}, so any host there \
                     can permit itself other sources by router advertisements. Set it to 0"
                ));
            }
        }
        warnings
    }

    /// Look at the interfaces again. One that is gone keeps what it had `before`: nothing can
    /// arrive on it, and it may return.
    pub fn links(&self, interfaces: &[Interface], before: &Links) -> Links {
        let clients = self.clients.iter().enumerate();
        let links = clients.map(|(i, client)| {
            let Some(allowed) = &client.allowed_sources else {
                return Link::default();
            };
            let mut ifaces = interfaces.iter();
            let Some(iface) = ifaces.find(|iface| iface.name == client.name) else {
                let before = before.0.get(i).cloned();
                return before.unwrap_or_else(|| Link {
                    sources: without_overlaps(allowed.clone()),
                    ..Link::default()
                });
            };
            // link-local ones are never forwarded
            let on_link = iface.v6.iter().map(|v6| v6.net.trunc());
            let on_link = on_link.filter(|net| !net.addr().is_unicast_link_local());
            Link {
                sources: without_overlaps(on_link.chain(allowed.iter().copied()).collect()),
                ethernet: iface.ethernet,
                point_to_point: iface.point_to_point,
            }
        });
        Links(links.collect())
    }

    /// The entries for a binding, `None` on an interface without prefix delegation.
    fn element(&self, links: &Links, entry: &Entry) -> Option<Element> {
        let link = links.0.get(entry.client)?;
        let loops = match entry.link_layer {
            _ if link.point_to_point => Loop::PointToPoint,
            Some(mac) if link.ethernet => Loop::Ethernet(mac),
            _ => Loop::Unknown,
        };
        Some(Element {
            client: entry.client,
            loops,
            expires: entry.expires,
        })
    }

    /// Write the entries of a prefix to the lists of their sets.
    fn write(
        &self,
        sets: &mut BTreeMap<String, Vec<String>>,
        (prefix, element): (Ipv6Net, Element),
        timeout: &Timeout,
    ) {
        let Some(Client { name, .. }) = self.clients.get(element.client) else {
            return;
        };
        let length = prefix.prefix_len();
        let mut add = |set: String, text| sets.entry(set).or_default().push(text);
        if self.ingress {
            add(
                format!("source_{length}"),
                format!("\"{name}\" . {prefix}{timeout}"),
            );
        }
        if !self.loops {
            return;
        }
        match element.loops {
            Loop::PointToPoint => add(
                format!("loop_{length}"),
                format!("\"{name}\" . \"{name}\" . {prefix}{timeout}"),
            ),
            Loop::Ethernet(mac) => {
                let mac = super::store::mac_text(mac);
                add(
                    format!("loop_ether_{length}"),
                    format!("\"{name}\" . \"{name}\" . {prefix} . {mac}{timeout}"),
                );
            }
            Loop::Unknown => {}
        }
    }

    /// The table with its rules, and with the sets that don't depend on bindings.
    fn table(&self, script: &mut Script, links: &Links) {
        script.0.push_str(&remove());
        script.line(format_args!("table {TABLE} {{"));
        script.line(format_args!("set clients {{ type ifname; }}"));
        if self.ingress {
            script.line(format_args!(
                "set always {{ type ifname . ipv6_addr; flags interval; }}"
            ));
        }
        if self.loops {
            script.line(format_args!(
                "set exclude {{ type ipv6_addr; flags interval; }}"
            ));
        }
        let mut set = |name, length, key| {
            script.line(format_args!(
                "set {name}_{length} {{ type {key}; flags interval, timeout; }}"
            ));
        };
        for length in &self.lengths {
            if self.ingress {
                set("source", length, "ifname . ipv6_addr");
            }
            if self.loops {
                set("loop", length, "ifname . ifname . ipv6_addr");
                let key = "ifname . ifname . ipv6_addr . ether_addr";
                set("loop_ether", length, key);
            }
        }
        self.chains(script);
        script.line(format_args!("}}"));

        let names = self.names().map(|name| format!("\"{name}\""));
        script.elements("add", "clients", &names.collect::<Vec<_>>());
        if self.ingress {
            let links = self.clients.iter().zip(links.0.iter());
            let always = links.flat_map(|(Client { name, .. }, link)| {
                let sources = link.sources.iter();
                sources.map(move |source| format!("\"{name}\" . {source}"))
            });
            script.elements("add", "always", &always.collect::<Vec<_>>());
        }
        if self.loops {
            let exclude = self.exclude.iter().map(ToString::to_string);
            script.elements("add", "exclude", &exclude.collect::<Vec<_>>());
        }
    }

    /// Packets that the kernel forwards from the client interfaces. A `drop` is final, while
    /// what isn't dropped here goes through the other tables of the host. So this can only
    /// take away, whatever else is configured.
    fn chains(&self, script: &mut Script) {
        if self.loops {
            script.line(format_args!("chain loops {{\nip6 daddr @exclude return"));
            for length in &self.lengths {
                script.line(format_args!(
                    "iifname . oifname . ip6 daddr @loop_{length} counter drop\n\
                     iifname . oifname . ip6 daddr . ether saddr @loop_ether_{length} counter drop"
                ));
            }
            script.line(format_args!("}}"));
        }
        if self.ingress {
            script.line(format_args!("chain sources {{"));
            for length in &self.lengths {
                script.line(format_args!("iifname . ip6 saddr @source_{length} return"));
            }
            script.line(format_args!(
                "iifname . ip6 saddr @always return\ncounter drop\n}}"
            ));
        }
        script.line(format_args!(
            "chain forward {{\ntype filter hook forward priority filter - 10; policy accept;"
        ));
        for (chain, on) in [("loops", self.loops), ("sources", self.ingress)] {
            if on {
                script.line(format_args!(
                    "meta nfproto ipv6 iifname @clients jump {chain}"
                ));
            }
        }
        script.line(format_args!("}}"));
    }

    /// The elements for `wanted` that haven't expired.
    fn elements(&self, wanted: &Wanted, now: Instant) -> BTreeMap<Ipv6Net, Element> {
        // the table has no more bindings
        let entries = wanted.entries.iter().take(MAX_BINDINGS);
        let elements = entries.filter_map(|entry| {
            let element = self.element(&wanted.links, entry)?;
            element.timeout(now).map(|_| (entry.prefix, element))
        });
        elements.collect()
    }

    /// The whole table, instead of one that may be there. Packets see the old or the new one.
    pub fn complete(&self, wanted: &Wanted, now: Instant) -> Update {
        let elements = self.elements(wanted, now);
        let mut script = Script(String::new());
        self.table(&mut script, &wanted.links);
        let mut sets = BTreeMap::new();
        for (&prefix, &element) in &elements {
            if let Some(timeout) = element.timeout(now) {
                self.write(&mut sets, (prefix, element), &timeout);
            }
        }
        script.add(&sets);
        Update {
            script: script.0,
            whole: true,
            installed: Installed {
                links: wanted.links.clone(),
                elements,
            },
        }
    }

    /// What has to change in a table with `installed`. `None` if nothing has to.
    pub fn changes(&self, installed: &Installed, wanted: &Wanted, now: Instant) -> Option<Update> {
        if installed.links != wanted.links {
            return Some(self.complete(wanted, now));
        }
        let mut elements = self.elements(wanted, now);
        // without those that have ended, which are added below
        let live = elements.len();
        let (mut old, mut new) = (BTreeMap::new(), BTreeMap::new());
        let mut changes = 0_usize;
        for (&prefix, &element) in &elements {
            let before = installed.elements.get(&prefix);
            if before == Some(&element) {
                continue;
            }
            changes = changes.saturating_add(1);
            // Its timeout can't be changed on every kernel. So it is deleted too if it is only
            // that.
            if let Some(&before) = before {
                self.write(&mut old, (prefix, before), &Timeout(None));
            }
            if let Some(timeout) = element.timeout(now) {
                self.write(&mut new, (prefix, element), &timeout);
            }
        }
        for (&prefix, &element) in &installed.elements {
            if elements.contains_key(&prefix) {
                continue;
            }
            if element.timeout(now).is_some() {
                changes = changes.saturating_add(1);
                self.write(&mut old, (prefix, element), &Timeout(None));
                continue;
            }
            // The kernel removes it by itself, but perhaps a moment later.
            let end = element.expires.and_then(|end| end.checked_add(GRACE));
            if end.is_some_and(|end| end > now) {
                elements.insert(prefix, element);
            }
        }
        if changes == 0 {
            return None;
        }
        let many = changes > FEW && changes.saturating_mul(ONE_IN) > live;
        if many || elements.len() > MAX_KNOWN {
            return Some(self.complete(wanted, now));
        }
        let mut script = Script(String::new());
        script.delete(&old);
        script.add(&new);
        Some(Update {
            script: script.0,
            whole: false,
            installed: Installed {
                links: wanted.links.clone(),
                elements,
            },
        })
    }

    /// The states of the ingress filter and the loop filter for a binding, `None` for one that
    /// is off.
    pub fn states(
        &self,
        installed: &Installed,
        entry: &Entry,
        now: Instant,
    ) -> (Option<State>, Option<State>) {
        let wanted = self.element(&installed.links, entry);
        let there = installed.elements.get(&entry.prefix);
        let there = there.filter(|element| element.timeout(now).is_some());
        let is_active = wanted.as_ref() == there && there.is_some();
        let state = if is_active {
            State::Active
        } else {
            State::Pending
        };
        let unknown = wanted.is_some_and(|element| element.loops == Loop::Unknown);
        let loops = if unknown { State::NoLinkLayer } else { state };
        (self.ingress.then_some(state), self.loops.then_some(loops))
    }
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;
