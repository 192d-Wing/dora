use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::Ipv6Addr,
    ops::{Range, RangeInclusive},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, SystemTime},
};

use anyhow::{Context, bail};
use dora_core::{
    anyhow::Result,
    dhcproto::v6::{DhcpOptions, HType, Message, duid::Duid},
    pnet::ipnetwork::{IpNetwork, Ipv6Network},
    pnet::{self, datalink::NetworkInterface},
};
use ipnet::{Ipv6AddrRange, Ipv6Net};
use tracing::{debug, warn};

use crate::{
    LeaseTime, PersistIdentifier,
    client_classes::ClientClassesV6,
    generate_random_bytes,
    wire::{self, v6::ServerDuidInfo},
};
/// the default path to  server identifier file path
pub static DEFAULT_SERVER_ID_FILE_PATH: &str = "/var/lib/dora/server_id";
// const DEFAULT_VALID: Duration = Duration::from_secs(12 * 24 * 60 * 60); // 12 days
// const DEFAULT_PREFERRED: Duration = Duration::from_secs(8 * 24 * 60 * 60); // 8 days

/// server config for dhcpv6
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// interfaces that are either explicitly bound by the config or
    /// are up & ipv6
    interfaces: Vec<NetworkInterface>,
    /// global dhcp options
    opts: Option<DhcpOptions>,
    /// used to make a selection on which network or subnet to use. Ordered, so
    /// that every server prefers the same one
    networks: BTreeMap<Ipv6Net, Network>,
    server_id: Duid,
    /// set if `server_id` comes neither from the config nor from a file
    generated: bool,
    /// set if `server_id` was generated and is to be kept
    unsaved_server_id: Option<UnsavedServerId>,
    /// whether to honor the Rapid Commit option (opt 14)
    rapid_commit: bool,
    /// v6 client classes (from `v6.client_classes`)
    client_classes: Option<ClientClassesV6>,
}

impl Config {
    /// Write a newly generated server id to its file, so that it stays the same
    /// after a restart. For the DHCPv6 server to call when it starts: parsing a
    /// config has no side effects, because the management API also parses the
    /// ones it is only asked to check.
    pub fn persist_server_id(&self) -> Result<()> {
        if let Some(UnsavedServerId { path, identifier }) = &self.unsaved_server_id {
            identifier
                .to_json(path)
                .with_context(|| format!("can not write server identifier {}", path.display()))?;
        }
        Ok(())
    }

    /// return server id as a slice of bytes
    pub fn server_id(&self) -> &[u8] {
        self.server_id.as_ref()
    }

    /// The server id, if it was only generated: without a `server_id` section and
    /// without a file. A DUID must not change (RFC 8415 §11), so the server is to
    /// store it and use what is stored from then on, see
    /// [`Config::set_server_id`].
    pub fn generated_server_id(&self) -> Option<&[u8]> {
        self.generated.then(|| self.server_id())
    }

    /// Use `duid` as server id.
    pub fn set_server_id(&mut self, duid: &[u8]) -> Result<()> {
        // a type code of 2 octets and 1 to 128 octets of identifier (RFC 8415 §11.1)
        if !(3..=130).contains(&duid.len()) {
            bail!("invalid server DUID of {} bytes", duid.len());
        }
        self.server_id = Duid::from(duid.to_vec());
        self.generated = false;
        Ok(())
    }

    /// whether the server honors the Rapid Commit option (opt 14)
    pub fn rapid_commit(&self) -> bool {
        self.rapid_commit
    }
    /// return the optional explicitly bound interfaces if there are any
    pub fn interfaces(&self) -> &[NetworkInterface] {
        self.interfaces.as_slice()
    }
    /// Returns:
    ///     - if the config has an interface, return that
    ///     - OR find iface_index and return that
    ///     - OR use default interface
    pub fn get_interface_global(&self, iface_index: u32) -> Option<Ipv6Network> {
        self.find_interface(iface_index).and_then(|int| {
            int.ips.iter().find_map(|ip| match ip {
                IpNetwork::V6(ip) if is_unicast_global(&ip.ip()) => Some(*ip),
                _ => None,
            })
        })
    }
    pub fn get_interface_link_local(&self, iface_index: u32) -> Option<Ipv6Network> {
        self.find_interface(iface_index).and_then(|int| {
            int.ips.iter().find_map(|ip| match ip {
                IpNetwork::V6(ip) if is_unicast_link_local(&ip.ip()) => Some(*ip),
                _ => None,
            })
        })
    }
    pub fn get_interface_ips(&self, iface_index: u32) -> Option<Vec<Ipv6Network>> {
        self.find_interface(iface_index).map(|int| {
            int.ips
                .iter()
                .filter_map(|ip| match ip {
                    IpNetwork::V6(ip) => Some(*ip),
                    _ => None,
                })
                .collect()
        })
    }
    // find the interface at the index `iface_index`
    fn find_interface(&self, iface_index: u32) -> Option<&NetworkInterface> {
        self.interfaces.iter().find(|e| e.index == iface_index)
    }

    /// get a `Network` configured for a given interface index. If the config doesn't specify
    /// an interface, use the IPs (local/global) of the receiving interface
    pub fn get_network(&self, iface_index: u32) -> Option<&Network> {
        self.interface_networks(iface_index).into_iter().next()
    }

    /// The networks `int` has an address in (either global or link-local), ordered
    /// so that every server prefers the same one. If networks are nested, an
    /// address is only in the most specific one.
    fn address_networks(&self, int: &NetworkInterface) -> BTreeMap<Ipv6Net, &Network> {
        int.ips
            .iter()
            .filter_map(|ip| match ip {
                IpNetwork::V6(ip) => self.get_network_by_addr(ip.ip()),
                IpNetwork::V4(_) => None,
            })
            .map(|net| (net.subnet, net))
            .collect()
    }

    /// the networks on the link of a given interface, in a fixed order
    fn interface_networks(&self, iface_index: u32) -> Vec<&Network> {
        let Some(int) = self.find_interface(iface_index) else {
            return Vec::new();
        };
        let mut networks = self.address_networks(int);
        // and those configured for the interface we received the packet on
        networks.extend(
            self.networks
                .iter()
                .filter(|(_, network)| {
                    matches!(&network.interfaces, Some(ints) if ints.iter().any(|i| i.index == iface_index))
                })
                .map(|(subnet, network)| (*subnet, network)),
        );
        networks.into_values().collect()
    }

    /// The networks on the client's link, the preferred one first. `link` is the
    /// link-address of a relayed message, `ifindex` the interface it came in on.
    ///
    /// A link-address identifies the link (RFC 8415 §13.1): the network that
    /// contains it, and what else is on the same link as far as we know, i.e. if
    /// one of our own interfaces has an address in that network, the others it has
    /// an address in. If we don't serve it, there are none. The `interfaces` of a
    /// network don't count: messages from many links arrive on one interface.
    /// Only without a link-address is the client on the link of the interface; a
    /// relay may leave it unspecified (RFC 6221).
    pub fn networks_for_link(&self, link: Option<Ipv6Addr>, ifindex: u32) -> Vec<&Network> {
        let Some(link) = link.filter(|link| !link.is_unspecified()) else {
            return self.interface_networks(ifindex);
        };
        let Some(network) = self.get_network_by_addr(link) else {
            return Vec::new();
        };
        let mut networks = vec![network];
        for int in &self.interfaces {
            let on_link = self.address_networks(int);
            if on_link.contains_key(&network.subnet) {
                for (subnet, net) in on_link {
                    if networks.iter().all(|known| known.subnet != subnet) {
                        networks.push(net);
                    }
                }
            }
        }
        networks
    }

    /// find the network whose subnet contains `addr`. Used for relayed messages,
    /// where the relay's link-address identifies the client's link/subnet
    /// (RFC 8415 §13.1) rather than the interface the packet was received on. Of
    /// several, that is the one with the longest prefix.
    pub fn get_network_by_addr(&self, addr: Ipv6Addr) -> Option<&Network> {
        self.networks
            .iter()
            .filter(|(subnet, _)| subnet.contains(&addr))
            .max_by_key(|(subnet, _)| subnet.prefix_len())
            .map(|(_, net)| net)
    }

    /// The global options, if there are any. A network's own already include them.
    pub fn global_opts(&self) -> Option<&DhcpOptions> {
        self.opts
            .as_ref()
            .filter(|opts| opts.iter().next().is_some())
    }

    /// get the first `Network`
    pub fn get_first(&self) -> Option<(&Ipv6Net, &Network)> {
        self.networks.iter().next()
    }

    /// evaluate all v6 client classes, returning the names of those that match.
    /// Returns `None` when no v6 classes are configured (so callers can skip the
    /// per-packet option-map build on the common no-classes path).
    pub fn eval_client_classes(&self, req: &Message) -> Option<Result<Vec<String>>> {
        self.client_classes
            .as_ref()
            .map(|classes| classes.eval(req))
    }

    /// merge matched v6 client-class options over `opts` (client-class wins):
    /// class options override codes already present in `opts`.
    pub fn collect_opts(
        &self,
        opts: &DhcpOptions,
        matched_classes: Option<&[String]>,
    ) -> DhcpOptions {
        match self
            .client_classes
            .as_ref()
            .and_then(|classes| classes.collect_opts(matched_classes))
        {
            Some(class_opts) => merge_opts(&class_opts, opts.clone()),
            None => opts.clone(),
        }
    }
}

/// merge `b` into `a`, `a` takes priority where there are duplicates
fn merge_opts(a: &DhcpOptions, b: DhcpOptions) -> DhcpOptions {
    let mut opts = a.clone();
    for opt in b.iter() {
        if opts.get(opt.into()).is_none() {
            opts.insert(opt.clone());
        }
    }
    opts
}

/// Look up a named policy's options, erroring if the referenced name is unknown.
/// Returns empty options when no policy is referenced.
fn policy_opts(
    policies: &HashMap<String, wire::v6::Options>,
    name: Option<&str>,
) -> Result<DhcpOptions> {
    match name {
        None => Ok(DhcpOptions::default()),
        Some(name) => policies
            .get(name)
            .map(|o| o.as_ref().clone())
            .ok_or_else(|| anyhow::anyhow!("unknown policy `{name}` referenced in v6 config")),
    }
}

/// Fold broader-scoped option layers into `acc` (most-specific wins): any option
/// code already present in `acc` shadows the same code from a broader layer.
/// `broader` is ordered from more- to less-specific.
fn fold_opts(mut acc: DhcpOptions, broader: &[&DhcpOptions]) -> DhcpOptions {
    for layer in broader {
        acc = merge_opts(&acc, (*layer).clone());
    }
    acc
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    interfaces: Option<Vec<NetworkInterface>>,
    subnet: Ipv6Net,
    valid: LeaseTime,
    preferred: LeaseTime,
    options: DhcpOptions,
    /// address pools available for IA_NA assignment on this network
    ranges: Vec<NetRange>,
    /// prefix pools available for IA_PD delegation on this network
    pd_pools: Vec<PdPool>,
    ping_check: bool,
    /// default ping timeout in ms
    ping_timeout_ms: Duration,
    /// probation period in seconds
    probation_period: Duration,
    /// Whether we are authoritative for this network (default: true)
    authoritative: bool,
}

impl Network {
    pub fn subnet(&self) -> Ipv6Addr {
        self.subnet.network()
    }
    /// the full subnet (prefix + length) this network owns
    pub fn full_subnet(&self) -> Ipv6Net {
        self.subnet
    }
    pub fn authoritative(&self) -> bool {
        self.authoritative
    }
    /// index of the first interface explicitly bound to this network, if any.
    /// Used to scope a link-local Neighbor Solicitation for v6 DAD.
    pub fn iface_index(&self) -> Option<u32> {
        self.interfaces.as_ref()?.first().map(|i| i.index)
    }
    /// address pools available for IA_NA assignment
    pub fn ranges(&self) -> &[NetRange] {
        &self.ranges
    }
    /// prefix pools available for IA_PD delegation
    pub fn pd_pools(&self) -> &[PdPool] {
        &self.pd_pools
    }
    /// returns the range that contains `ip`, if any (not in its exclude set)
    pub fn range(&self, ip: Ipv6Addr) -> Option<&NetRange> {
        self.ranges.iter().find(|r| r.contains(&ip))
    }
    /// default valid lifetime for this network
    pub fn valid(&self) -> LeaseTime {
        self.valid
    }
    /// default preferred lifetime for this network
    pub fn preferred(&self) -> LeaseTime {
        self.preferred
    }
    /// is ping check enabled for this range? should we ping an IP before offering?
    pub fn ping_check(&self) -> bool {
        self.ping_check
    }
    /// get the ping timeout
    pub fn ping_timeout(&self) -> Duration {
        self.ping_timeout_ms
    }
    /// Returns the configured probation period for decline's received on this network
    pub fn probation_period(&self) -> Duration {
        self.probation_period
    }
    /// return options configured for this network
    pub fn opts(&self) -> &DhcpOptions {
        &self.options
    }
}

/// An address pool used for IA_NA assignment. Mirrors the v4 `NetRange` but
/// carries both a `valid` and a `preferred` lifetime as required by DHCPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRange {
    addrs: RangeInclusive<Ipv6Addr>,
    /// valid lifetime for addresses in this range
    valid: LeaseTime,
    /// preferred lifetime for addresses in this range
    preferred: LeaseTime,
    opts: DhcpOptions,
    exclude: HashSet<Ipv6Addr>,
}

impl NetRange {
    /// the (inclusive) range of addresses this pool offers
    pub fn addrs(&self) -> RangeInclusive<Ipv6Addr> {
        self.addrs.clone()
    }
    pub fn start(&self) -> Ipv6Addr {
        *self.addrs.start()
    }
    pub fn end(&self) -> Ipv6Addr {
        *self.addrs.end()
    }
    /// options to include for addresses from this range
    pub fn opts(&self) -> &DhcpOptions {
        &self.opts
    }
    /// valid lifetime config for this range
    pub fn valid(&self) -> LeaseTime {
        self.valid
    }
    /// preferred lifetime config for this range
    pub fn preferred(&self) -> LeaseTime {
        self.preferred
    }
    /// true if `ip` is within the range and not excluded
    pub fn contains(&self, ip: &Ipv6Addr) -> bool {
        !self.exclude.contains(ip) && self.addrs.contains(ip)
    }
    /// the excluded addresses for this range
    pub fn exclusions(&self) -> &HashSet<Ipv6Addr> {
        &self.exclude
    }
    /// iterate the assignable addresses in the range, skipping exclusions
    pub fn iter(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        Ipv6AddrRange::new(self.start(), self.end()).filter(move |ip| !self.exclude.contains(ip))
    }
}

impl NetRange {
    fn from_wire(r: wire::v6::IpRange, net_config: &wire::v6::NetworkConfig) -> Self {
        let cfg = r.config.unwrap_or_else(|| net_config.clone());
        Self {
            addrs: r.range,
            valid: cfg.lease_time.into(),
            preferred: cfg.preferred_time.into(),
            opts: r.options.get(),
            exclude: r.except.into_iter().collect(),
        }
    }
}

/// A prefix delegation pool used for IA_PD. RFC 8415 §6.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdPool {
    /// parent prefix delegated prefixes are carved from
    prefix: Ipv6Net,
    /// length of prefixes delegated to clients (> prefix length, <= 128)
    delegated_len: u8,
    valid: LeaseTime,
    preferred: LeaseTime,
    opts: DhcpOptions,
    /// prefixes of which no part should be handed out
    except: Vec<Ipv6Net>,
    /// what is left of the pool, see [`free_blocks`]
    free: Vec<Range<u128>>,
}

impl PdPool {
    /// the parent prefix
    pub fn prefix(&self) -> Ipv6Net {
        self.prefix
    }
    /// length of prefixes delegated to clients
    pub fn delegated_len(&self) -> u8 {
        self.delegated_len
    }
    pub fn opts(&self) -> &DhcpOptions {
        &self.opts
    }
    pub fn valid(&self) -> LeaseTime {
        self.valid
    }
    pub fn preferred(&self) -> LeaseTime {
        self.preferred
    }
    /// prefixes excluded from delegation
    pub fn exclusions(&self) -> &[Ipv6Net] {
        &self.except
    }
    /// Whether the delegated prefix that starts at `base` shares addresses with an
    /// excluded one, whichever of the two is longer.
    pub fn is_excluded(&self, base: Ipv6Addr) -> bool {
        Ipv6Net::new(base, self.delegated_len).is_ok_and(|net| {
            self.except
                .iter()
                .any(|ex| ex.contains(&net) || net.contains(ex))
        })
    }
    /// total number of prefixes this pool can delegate (before exclusions)
    pub fn total_prefixes(&self) -> u128 {
        let bits = self.delegated_len.saturating_sub(self.prefix.prefix_len());
        if bits >= 128 {
            u128::MAX
        } else {
            1u128 << bits
        }
    }
    /// lazily iterate the delegated prefix base addresses in ascending order,
    /// without those that overlap the `except` list. Excluded prefixes cost one step
    /// per exception, however large it is, but the iterator can still be very long
    /// for wide pools, so callers should bound how many candidates they scan.
    pub fn iter_prefixes(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        let base = u128::from(self.prefix.network());
        // 1..=127 bits, see `from_wire`
        let shift = 128 - self.delegated_len;
        self.free
            .iter()
            .cloned()
            .flatten()
            .map(move |block| Ipv6Addr::from(base + (block << shift)))
    }
}

/// The parts of a pool that no exception overlaps, as ascending ranges of the
/// numbers of its delegated prefixes. Needs a `delegated_len` that is longer than
/// `prefix` and shorter than 128: there are at most 2^127 blocks then.
fn free_blocks(prefix: Ipv6Net, delegated_len: u8, except: &[Ipv6Net]) -> Vec<Range<u128>> {
    let count = 1u128 << (delegated_len - prefix.prefix_len());
    let base = u128::from(prefix.network());
    let block_of = |ip: Ipv6Addr| (u128::from(ip) - base) >> (128 - delegated_len);
    // first and last block of each exception
    let mut excluded: Vec<(u128, u128)> = except
        .iter()
        .filter_map(|ex| {
            if ex.contains(&prefix) {
                Some((0, count - 1))
            } else if prefix.contains(ex) {
                Some((block_of(ex.network()), block_of(ex.broadcast())))
            } else {
                None
            }
        })
        .collect();
    excluded.sort_unstable();
    let mut free = Vec::new();
    let mut next = 0;
    for (first, last) in excluded {
        if first > next {
            free.push(next..first);
        }
        next = next.max(last + 1);
    }
    if next < count {
        free.push(next..count);
    }
    free
}

impl PdPool {
    fn from_wire(p: wire::v6::PdPool, net_config: &wire::v6::NetworkConfig) -> Result<Self> {
        if p.delegated_len <= p.prefix.prefix_len() {
            bail!(
                "pd_pool delegated_len ({}) must be greater than the parent prefix length ({}) for prefix {}",
                p.delegated_len,
                p.prefix.prefix_len(),
                p.prefix
            );
        }
        if p.delegated_len >= 128 {
            bail!(
                "pd_pool delegated_len ({}) must be < 128 (a delegated prefix cannot be a single address)",
                p.delegated_len
            );
        }
        let cfg = p.config.unwrap_or_else(|| net_config.clone());
        let valid: LeaseTime = cfg.lease_time.into();
        let preferred: LeaseTime = cfg.preferred_time.into();
        check_lifetimes(&format!("pd_pool {}", p.prefix), preferred, valid)?;
        Ok(Self {
            free: free_blocks(p.prefix, p.delegated_len, &p.except),
            prefix: p.prefix,
            delegated_len: p.delegated_len,
            valid,
            preferred,
            opts: p.options.get(),
            except: p.except,
        })
    }
}

/// Delegations are told apart by address and length, so pools that overlap must
/// use the same length: otherwise a prefix could be delegated to one client and
/// a part of it to another.
fn check_pd_pools(networks: &BTreeMap<Ipv6Net, Network>) -> Result<()> {
    let pools: Vec<_> = networks.values().flat_map(Network::pd_pools).collect();
    for (i, a) in pools.iter().enumerate() {
        for b in &pools[i + 1..] {
            let overlap = a.prefix.contains(&b.prefix) || b.prefix.contains(&a.prefix);
            if overlap && a.delegated_len != b.delegated_len {
                bail!(
                    "pd_pools {} and {} overlap but have different delegated_len ({} and {})",
                    a.prefix,
                    b.prefix,
                    a.delegated_len,
                    b.delegated_len
                );
            }
        }
    }
    Ok(())
}

/// A range must be in its network, and have lifetimes that clients accept.
/// (`pd_pools` usually are outside: a delegated prefix is for the networks behind
/// the client.)
fn check_range(range: &NetRange, subnet: &Ipv6Net) -> Result<()> {
    let (start, end) = (range.start(), range.end());
    if !subnet.contains(&start) || !subnet.contains(&end) {
        bail!("range {start}-{end} is not within its network {subnet}");
    }
    check_lifetimes(
        &format!("range {start}-{end}"),
        range.preferred(),
        range.valid(),
    )
}

/// A preferred lifetime greater than the valid lifetime produces a wire-invalid
/// IAADDR/IAPREFIX that clients MUST discard (RFC 8415 §21.6). Reject it in config.
fn check_lifetimes(what: &str, preferred: LeaseTime, valid: LeaseTime) -> Result<()> {
    // check the default and the max: a requested time is clamped to [min, max],
    // so preferred.max > valid.max could still put preferred > valid on the wire.
    if preferred.get_default() > valid.get_default() || preferred.get_max() > valid.get_max() {
        bail!(
            "{what}: preferred_time must be <= lease_time/valid (default {:?} vs {:?}, max {:?} vs {:?})",
            preferred.get_default(),
            valid.get_default(),
            preferred.get_max(),
            valid.get_max()
        );
    }
    Ok(())
}

// TODO: replace with is_unicast_global from std when released
pub const fn is_unicast_global(ip: &Ipv6Addr) -> bool {
    !(ip.is_multicast()
        || ip.is_loopback()
        || is_unicast_link_local(ip) // is_unicast_link_local
        || ((ip.segments()[0] & 0xfe00) == 0xfc00) // is_unique_local
        || ip.is_unspecified()
        || ((ip.segments()[0] == 0x2001) && (ip.segments()[1] == 0xdb8))) // is_documentation
}

// TODO: replace with is_unicast_link_local from std when released
pub const fn is_unicast_link_local(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

pub fn generate_duid_from_config(server_id: &ServerDuidInfo, link_layer: Ipv6Addr) -> Result<Duid> {
    fn parse_id(id: &str, link_layer: Ipv6Addr) -> Result<Ipv6Addr> {
        Ok(if id.is_empty() {
            link_layer
        } else {
            Ipv6Addr::from_str(id).context("identifier must be a valid ipv6 address")?
        })
    }
    fn parse_htype(htype: u16) -> HType {
        if htype == 0 {
            HType::Eth
        } else {
            HType::from(htype)
        }
    }
    match server_id {
        ServerDuidInfo::LLT {
            htype,
            identifier,
            time,
        } => {
            let htype = parse_htype(*htype);
            let identifier = parse_id(identifier, link_layer)?;
            let time = if *time == 0 {
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .context("unable to get system time")?
                    .as_secs() as u32
            } else {
                *time
            };
            Ok(Duid::link_layer_time(htype, time, identifier))
        }
        ServerDuidInfo::LL { htype, identifier } => {
            let htype = parse_htype(*htype);
            let identifier = parse_id(identifier, link_layer)?;
            Ok(Duid::link_layer(htype, identifier))
        }
        ServerDuidInfo::EN {
            enterprise_id,
            identifier,
        } => {
            let enterprise_id = if *enterprise_id == 0 {
                1 //TODO: harewire to 1 temporarily
            } else {
                *enterprise_id
            };
            let identifier = if identifier.is_empty() {
                generate_random_bytes(6)
            } else {
                hex::decode(identifier).context("identifier should be a valid hex string")?
            };
            Ok(Duid::enterprise(enterprise_id, &identifier[..]))
        }
        ServerDuidInfo::UUID { identifier } => {
            if identifier.is_empty() {
                bail!("identifier must be specified for UUID type DUID");
            }
            let identifier =
                hex::decode(identifier).context("identifier should be a valid hex string")?;
            // `Duid::uuid` panics on any other length
            if identifier.len() != 16 {
                bail!(
                    "identifier must be 16 bytes for UUID type DUID (RFC 8415 §11.5), not {}",
                    identifier.len()
                );
            }
            Ok(Duid::uuid(&identifier[..]))
        }
    }
}

/// Whether [`generate_duid_from_config`] gives another DUID each time: the fields
/// left out are filled in with the current time or random bytes.
fn differs_each_time(server_id: &ServerDuidInfo) -> bool {
    match server_id {
        ServerDuidInfo::LLT { time, .. } => *time == 0,
        ServerDuidInfo::EN { identifier, .. } => identifier.is_empty(),
        ServerDuidInfo::LL { .. } | ServerDuidInfo::UUID { .. } => false,
    }
}

/// The server identifier must not change (RFC 8415 §11).
fn warn_if_differs_each_time(server_id: &ServerDuidInfo) {
    if differs_each_time(server_id) {
        warn!(
            "the server identifier changes at every start, and Renew and Release \
             messages get no answer after that: with `persist: false`, \
             `server_id` needs a `time` (LLT) or `identifier` (EN)"
        );
    }
}

/// Generate a server DUID. It is kept from then on, whatever happens to the
/// interfaces.
fn generate_duid(interfaces: &[NetworkInterface]) -> Result<Duid> {
    /// 1 January 2000 in Unix time
    const DUID_EPOCH: u64 = 946_684_800;
    let mac = interfaces
        .iter()
        .find_map(|int| int.mac.filter(|mac| !mac.is_zero()));
    let Some(mac) = mac else {
        // Without a link-layer address there is only the DUID-UUID (RFC 8415
        // §11.5), with a random UUID: version 4, variant 1 (RFC 9562 §5.4)
        let mut uuid = generate_random_bytes(16);
        uuid[6] = uuid[6] & 0x0f | 0x40;
        uuid[8] = uuid[8] & 0x3f | 0x80;
        return Ok(Duid::uuid(&uuid));
    };
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .context("unable to get system time")?
        .as_secs();
    // DUID-LLT (RFC 8415 §11.2). The time is modulo 2^32.
    let time = (now.wrapping_sub(DUID_EPOCH) & u64::from(u32::MAX)) as u32;
    let mut duid = vec![0, 1];
    duid.extend(u16::from(HType::Eth).to_be_bytes());
    duid.extend(time.to_be_bytes());
    duid.extend(mac.octets());
    Ok(Duid::from(duid))
}

/// A generated server DUID that is to be kept in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnsavedServerId {
    path: PathBuf,
    identifier: PersistIdentifier,
}

fn generate_duid_to_persist(
    server_id_info: &ServerDuidInfo,
    link_layer_address: Ipv6Addr,
    server_id_path: &Path,
) -> Result<(Duid, UnsavedServerId)> {
    let duid = generate_duid_from_config(server_id_info, link_layer_address)
        .context("can not generate duid from config")?;
    let unsaved = UnsavedServerId {
        path: server_id_path.to_owned(),
        identifier: PersistIdentifier {
            identifier: hex::encode(duid.as_ref()),
            duid_config: server_id_info.clone(),
        },
    };
    Ok((duid, unsaved))
}

impl TryFrom<wire::v6::Config> for Config {
    type Error = anyhow::Error;

    fn try_from(cfg: wire::v6::Config) -> Result<Self> {
        let interfaces = crate::v6_find_interfaces(cfg.interfaces.as_deref())?;
        let link_local = interfaces
            .iter()
            .find_map(|int| {
                int.ips.iter().find_map(|ip| match ip {
                    IpNetwork::V6(ip) if is_unicast_link_local(&ip.ip()) => Some(*ip),
                    _ => None,
                })
            })
            .context("unable to find a link local ip")?;
        let mut unsaved_server_id = None;
        let mut generated = false;
        let server_id = match cfg.server_id {
            None => {
                // if server id file exists, then use it
                let server_id_path = Path::new(DEFAULT_SERVER_ID_FILE_PATH);
                if server_id_path.exists() {
                    let identifier_file = PersistIdentifier::from_json(server_id_path)
                        .context("can not read server identifier json")?;
                    identifier_file
                        .duid()
                        .context("can not get duid from server identifier file")?
                } else {
                    generated = true;
                    generate_duid(&interfaces)?
                }
            }
            Some(server_id) => {
                let server_id_path = if server_id.path.is_empty() {
                    Path::new(DEFAULT_SERVER_ID_FILE_PATH)
                } else {
                    Path::new(&server_id.path)
                };
                if !server_id.persist {
                    warn_if_differs_each_time(&server_id.info);
                    generate_duid_from_config(&server_id.info, link_local.ip())
                        .context("can not generate duid from config")?
                } else if !server_id_path.exists() {
                    let (duid, unsaved) =
                        generate_duid_to_persist(&server_id.info, link_local.ip(), server_id_path)?;
                    unsaved_server_id = Some(unsaved);
                    duid
                } else {
                    let identifier_file = PersistIdentifier::from_json(server_id_path)
                        .context("can not read server identifier json")?;
                    if identifier_file.duid_config == server_id.info {
                        // Here, server_id.info is read from a YAML file and the fields like time, identifier, enterprise_id, etc. have not been processed yet (i.e., 0 has not been replaced with the corresponding default values). Therefore, a comparison can be made. For example, if the server_id type is set to LLT and all other values are empty, then both the persisted file and server_id.info will have all fields as 0 or empty string, making them equal. The difference in time or local link layer address due to changes in time or adapter will not affect the comparison.
                        identifier_file
                            .duid()
                            .context("can not get duid from server identifier file")?
                    } else {
                        let (duid, unsaved) = generate_duid_to_persist(
                            &server_id.info,
                            link_local.ip(),
                            server_id_path,
                        )?;
                        unsaved_server_id = Some(unsaved);
                        duid
                    }
                }
            }
        };
        let global_opts = cfg.options;
        // global options resolved once, folded into every network/range/pd_pool.
        let global = global_opts
            .as_ref()
            .map(|o| o.as_ref().clone())
            .unwrap_or_default();
        let policies = &cfg.policies;
        debug!(?interfaces, ?server_id, "v6 interfaces that will be used");
        let networks = cfg
            .networks
            .into_iter()
            .map(|(subnet, net)| {
                let wire::v6::Net {
                    ping_check,
                    probation_period,
                    authoritative,
                    ping_timeout_ms,
                    config,
                    options,
                    policy,
                    ranges,
                    pd_pools,
                    interfaces: net_interfaces,
                } = net;

                // network-scoped option context, most- to least-specific:
                // network options -> network policy -> global. This is what v6
                // responses actually draw from (`network.opts()`); per-range and
                // per-pd_pool options are not applied on the v6 response path, so
                // there is nothing to fold into them.
                let net_policy = policy_opts(policies, policy.as_deref())?;
                let net_ctx = fold_opts(options.get(), &[&net_policy, &global]);

                // convert address pools (IA_NA) and prefix pools (IA_PD)
                let ranges: Vec<NetRange> = ranges
                    .into_iter()
                    .map(|r| NetRange::from_wire(r, &config))
                    .collect();
                for range in &ranges {
                    check_range(range, &subnet)?;
                }
                let pd_pools: Vec<PdPool> = pd_pools
                    .into_iter()
                    .map(|p| PdPool::from_wire(p, &config))
                    .collect::<Result<_>>()?;

                // If any interfaces are explicitly set for the network,
                // find them. If the interface can't be found return an error.
                let net_interfaces = net_interfaces
                    .map(|net_interfaces| {
                        let found_interfaces = pnet::datalink::interfaces()
                            .into_iter()
                            .filter(|e| {
                                e.is_up() && !e.ips.is_empty() && e.ips.iter().any(|i| i.is_ipv6())
                            })
                            .collect::<Vec<_>>();

                        net_interfaces
                            .into_iter()
                            .map(|int| {
                                if let Some(interface) =
                                    found_interfaces.iter().find(|i| i.name == int)
                                {
                                    Ok(interface.clone())
                                } else {
                                    bail!("unable to find interface {} for network", int)
                                }
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .transpose()?;

                let (valid, preferred): (LeaseTime, LeaseTime) =
                    (config.lease_time.into(), config.preferred_time.into());
                check_lifetimes(&format!("network {subnet}"), preferred, valid)?;

                let network = Network {
                    interfaces: net_interfaces,
                    subnet,
                    valid,
                    preferred,
                    ranges,
                    pd_pools,
                    ping_check,
                    probation_period: Duration::from_secs(probation_period),
                    authoritative,
                    ping_timeout_ms: Duration::from_millis(ping_timeout_ms),
                    // network options merged with policy + global (network wins)
                    options: net_ctx,
                };
                Ok((subnet, network))
            })
            .collect::<Result<_, anyhow::Error>>()?;

        check_pd_pools(&networks)?;

        let client_classes = if cfg.client_classes.is_empty() {
            None
        } else {
            Some(
                ClientClassesV6::try_from(cfg.client_classes)
                    .context("unable to parse v6 client_classes")?,
            )
        };

        Ok(Self {
            interfaces,
            networks,
            opts: global_opts.map(|o| o.get()),
            server_id,
            generated,
            unsaved_server_id,
            rapid_commit: cfg.rapid_commit,
            client_classes,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{PersistIdentifier, v4::Config};
    use ipnet::Ipv6Net;
    use std::{net::Ipv6Addr, path::Path};

    pub static TEST_SERVER_ID_FILE_PATH: &str = "./server_id"; //can not use include_str because sometimes it doesn't exist.
    /// Serializes the tests that read/write the shared `./server_id` file so they
    /// don't race each other under a threaded test runner (e.g. cargo llvm-cov).
    static SERVER_ID_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    pub static CONFIG_V6_YAML: &str = include_str!("../sample/config_v6.yaml");
    pub static CONFIG_V6_LL_YAML: &str = include_str!("../sample/config_v6_LL.yaml");
    pub static CONFIG_V6_EN_YAML: &str = include_str!("../sample/config_v6_EN.yaml");
    pub static CONFIG_V6_UUID_YAML: &str = include_str!("../sample/config_v6_UUID.yaml");
    pub static CONFIG_V6_NO_PERSIST_YAML: &str =
        include_str!("../sample/config_v6_no_persist.yaml");
    pub static CONFIG_V6_POOLS_YAML: &str = include_str!("../sample/config_v6_pools.yaml");
    pub static CONFIG_V6_POLICIES_YAML: &str = include_str!("../sample/config_v6_policies.yaml");

    /// A range must be in its network, a prefix pool need not.
    #[test]
    fn ranges_outside_their_network_are_refused() {
        let parse = |start: &str, end: &str| {
            Config::new(format!(
                "
v6:
    server_id: {{ type: LL, identifier: 'fe80::1', persist: false }}
    networks:
        2001:db8:1::/64:
            config: {{ lease_time: {{ default: 3600 }}, preferred_time: {{ default: 3600 }} }}
            ranges:
                - {{ start: '{start}', end: '{end}', options: {{ values: {{}} }} }}
            pd_pools:
                - {{ prefix: '2001:db8:100::/56', delegated_len: 64 }}
"
            ))
        };
        for (start, end) in [
            ("2001:db8:1::100", "2001:db8:1::1ff"),
            ("2001:db8:1::", "2001:db8:1:0:ffff:ffff:ffff:ffff"),
        ] {
            parse(start, end).unwrap();
        }
        for (start, end) in [
            ("2001:db8:1::100", "2001:db8:1:1::"),
            ("2001:db8::ffff", "2001:db8:1::1ff"),
            ("2001:db8:2::100", "2001:db8:2::1ff"),
        ] {
            let err = format!("{:#}", parse(start, end).unwrap_err());
            let expected = format!("range {start}-{end} is not within its network 2001:db8:1::/64");
            assert!(err.ends_with(&expected), "{err}");
        }
    }

    /// v6 global options and named policies resolve with most-specific-wins
    /// precedence into the network options that responses draw from.
    #[test]
    fn test_v6_global_and_policy_opts() {
        use dora_core::dhcproto::v6::{DhcpOption as O, OptionCode as C};
        let cfg = Config::new(CONFIG_V6_POLICIES_YAML).unwrap();
        let v6 = cfg.v6().expect("expected v6 config");
        let (_subnet, net) = v6.get_first().expect("expected a network");

        // network references policy `corp`; opt 23 (DNS) comes from the policy,
        // shadowing the global 2001:db8::9
        assert_eq!(
            net.opts().get(C::DomainNameServers),
            Some(&O::DomainNameServers(vec![
                "2001:db8::53".parse().unwrap(),
                "2001:db8::54".parse().unwrap(),
            ]))
        );
    }

    /// when the same option code is set both globally and on a network, the
    /// network's own value wins (most-specific-wins). This guards the v6
    /// precedence change noted in the CHANGELOG (previously global won).
    #[test]
    fn test_v6_network_overrides_global_opts() {
        use dora_core::dhcproto::v6::{DhcpOption as O, OptionCode as C};
        let yaml = r#"
v6:
    server_id:
        type: LL
        identifier: fe80::1
        persist: false
        path: ./server_id_net_over_global
    options:
        values:
            23:
                type: ip_list
                value: [2001:db8::1]
    networks:
        2001:db8:1::/64:
            config:
                lease_time:
                    default: 3600
                preferred_time:
                    default: 3600
            options:
                values:
                    23:
                        type: ip_list
                        value: [2001:db8::2]
"#;
        let cfg = Config::new(yaml).unwrap();
        let (_subnet, net) = cfg.v6().unwrap().get_first().unwrap();
        // network's opt 23 wins over the global opt 23
        assert_eq!(
            net.opts().get(C::DomainNameServers),
            Some(&O::DomainNameServers(vec!["2001:db8::2".parse().unwrap()]))
        );
    }

    /// referencing a policy name that isn't defined is a config error
    #[test]
    fn test_v6_unknown_policy_errors() {
        let yaml = r#"
v6:
    server_id:
        type: LL
        identifier: fe80::1
        persist: false
        path: ./server_id_unknown_policy
    networks:
        2001:db8:1::/64:
            policy: nope
            config:
                lease_time:
                    default: 3600
                preferred_time:
                    default: 3600
"#;
        let err = Config::new(yaml).expect_err("unknown v6 policy must fail");
        assert!(
            format!("{err:#}").contains("unknown policy"),
            "unexpected error: {err:#}"
        );
    }

    /// parse a v6 config with IA_NA `ranges` and IA_PD `pd_pools` and verify
    /// they are decoded into the parsed `Network`.
    #[test]
    fn test_v6_pools_parse() {
        use std::net::Ipv6Addr;
        use std::time::Duration;

        let cfg = Config::new(CONFIG_V6_POOLS_YAML).unwrap();
        let v6 = cfg.v6().expect("expected v6 config");
        let (_subnet, net) = v6.get_first().expect("expected a network");

        // --- IA_NA ranges ---
        assert_eq!(net.ranges().len(), 1, "expected one address pool");
        let range = &net.ranges()[0];
        assert_eq!(
            range.start(),
            "2001:db8:1::100".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(range.end(), "2001:db8:1::1ff".parse::<Ipv6Addr>().unwrap());
        assert_eq!(range.valid().get_default(), Duration::from_secs(3600));
        assert_eq!(range.preferred().get_default(), Duration::from_secs(3600));

        // exclusion is honored by contains() and iter()
        let excluded = "2001:db8:1::150".parse::<Ipv6Addr>().unwrap();
        let in_range = "2001:db8:1::101".parse::<Ipv6Addr>().unwrap();
        let out_of_range = "2001:db8:1::200".parse::<Ipv6Addr>().unwrap();
        assert!(range.contains(&in_range));
        assert!(
            !range.contains(&excluded),
            "excluded addr must not be contained"
        );
        assert!(!range.contains(&out_of_range));
        assert!(!range.iter().any(|ip| ip == excluded));
        assert_eq!(net.range(in_range).map(|r| r.start()), Some(range.start()));

        // --- IA_PD pd_pools ---
        assert_eq!(net.pd_pools().len(), 1, "expected one pd pool");
        let pd = &net.pd_pools()[0];
        assert_eq!(pd.prefix(), "2001:db8:100::/56".parse().unwrap());
        assert_eq!(pd.delegated_len(), 64);
        // /56 parent delegating /64s -> 2^(64-56) = 256 prefixes
        assert_eq!(pd.total_prefixes(), 256);
        assert_eq!(pd.valid().get_default(), Duration::from_secs(3600));
    }

    /// An excluded prefix is kept out whether it is longer than the delegated ones
    /// or shorter.
    #[test]
    fn pd_pool_exclusions_overlap_in_either_direction() {
        let cfg = Config::new(
            "
v6:
    server_id: { type: LL, identifier: 'fe80::1', persist: false }
    networks:
        2001:db8:1::/64:
            config: { lease_time: { default: 3600 }, preferred_time: { default: 3600 } }
            pd_pools:
                - prefix: 2001:db8:100::/53
                  delegated_len: 56
                  except: [ '2001:db8:100:5::/64', '2001:db8:100:400::/55', '2001:db8:100:700::/56' ]
",
        )
        .unwrap();
        let (_, net) = cfg.v6().unwrap().get_first().unwrap();
        let pool = &net.pd_pools()[0];
        let free: Vec<_> = pool.iter_prefixes().map(|ip| ip.segments()[3]).collect();
        assert_eq!(free, [0x100, 0x200, 0x300, 0x600]);
        assert!(pool.is_excluded("2001:db8:100::".parse().unwrap()));
        assert!(pool.is_excluded("2001:db8:100:500::".parse().unwrap()));
        assert!(!pool.is_excluded("2001:db8:100:100::".parse().unwrap()));
    }

    /// A pool of `delegated_len` prefixes in `prefix` without those in `except`.
    fn pd_pool<T: std::fmt::Display>(
        prefix: &str,
        delegated_len: u8,
        except: impl IntoIterator<Item = T>,
    ) -> super::PdPool {
        let except: Vec<_> = except.into_iter().map(|ex| format!("'{ex}'")).collect();
        let cfg = Config::new(format!(
            "
v6:
    server_id: {{ type: LL, identifier: 'fe80::1', persist: false }}
    networks:
        2001:db8:1::/64:
            config: {{ lease_time: {{ default: 3600 }}, preferred_time: {{ default: 3600 }} }}
            pd_pools:
                - {{ prefix: '{prefix}', delegated_len: {delegated_len}, except: [ {} ] }}
",
            except.join(", ")
        ))
        .unwrap();
        cfg.v6().unwrap().get_first().unwrap().1.pd_pools()[0].clone()
    }

    fn v6(ip: &str) -> Ipv6Addr {
        ip.parse().unwrap()
    }

    /// The first free prefix is found at once, however many are excluded before it.
    #[test]
    fn pd_pool_starts_behind_a_large_exception() {
        let pool = pd_pool("2001:db8::/32", 64, ["2001:db8::/33"]);
        let first: Vec<_> = pool.iter_prefixes().take(2).collect();
        assert_eq!(first, [v6("2001:db8:8000::"), v6("2001:db8:8000:1::")]);
    }

    /// The prefixes of a pool are those that `is_excluded` lets through, in
    /// ascending order.
    #[test]
    fn pd_pool_prefixes_agree_with_is_excluded() {
        for (except, free) in [
            (&[][..], 16),
            // overlapping, nested, adjoining, duplicate, in another order
            (&["2001:db8:0:4::/62", "2001:db8:0:4::/63"], 12),
            (&["2001:db8:0:6::/63", "2001:db8:0:4::/62"], 12),
            (&["2001:db8:0:8::/63", "2001:db8:0:4::/62"], 10),
            (&["2001:db8:0:4::/62", "2001:db8:0:4::/62"], 12),
            (
                &[
                    "2001:db8:0:c::/64",
                    "2001:db8:0:3::/64",
                    "2001:db8:0:8::/62",
                ],
                10,
            ),
            // longer than the delegated prefixes, also two within one
            (&["2001:db8:0:5:1::/80"], 15),
            (&["2001:db8:0:5:1::/80", "2001:db8:0:5:8000::/65"], 15),
            (&["2001:db8:0:5:ffff:ffff:ffff:ffff/128"], 15),
            // the first, the last, both
            (&["2001:db8::/64"], 15),
            (&["2001:db8:0:f::/64"], 15),
            (&["2001:db8:0:f::/64", "2001:db8::/64"], 14),
            // the whole pool, by itself, in two halves, and as a part
            (&["2001:db8::/60"], 0),
            (&["2001:db8:0:8::/61", "2001:db8::/61"], 0),
            (&["2001:db8:0:5::/64", "2001:db8::/32"], 0),
            (&["::/0"], 0),
            // outside, before and after
            (&["2001:db7::/32", "2001:db8:0:10::/60"], 16),
            // not written with its first address
            (&["2001:db8:0:5::1/62"], 12),
        ] {
            let pool = pd_pool("2001:db8::/60", 64, except);
            let expected: Vec<_> = (0..16)
                .map(|n| Ipv6Addr::new(0x2001, 0xdb8, 0, n, 0, 0, 0, 0))
                .filter(|base| !pool.is_excluded(*base))
                .collect();
            assert_eq!(expected.len(), free, "{except:?}");
            let got: Vec<_> = pool.iter_prefixes().collect();
            assert_eq!(got, expected, "{except:?}");
        }
    }

    /// Pools at the end of the address space, and one that is all of it.
    #[test]
    fn pd_pool_prefixes_up_to_the_last_address() {
        // all but the last /64: one /33, one /34, ... one /64
        let base = u128::from(v6("ffff:ffff::"));
        let except = (33..=64u8).map(|len| {
            let before: u128 = (32..len - 1).map(|bit| 1 << (127 - bit)).sum();
            Ipv6Net::new(Ipv6Addr::from(base + before), len).unwrap()
        });
        let pool = pd_pool("ffff:ffff::/32", 64, except);
        let free: Vec<_> = pool.iter_prefixes().collect();
        assert_eq!(free, [v6("ffff:ffff:ffff:ffff::")]);

        let pool = pd_pool("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff8/125", 127, ["::/1"]);
        let last: Vec<_> = pool.iter_prefixes().map(|ip| ip.segments()[7]).collect();
        assert_eq!(last, [0xfff8, 0xfffa, 0xfffc, 0xfffe]);

        let pool = pd_pool("::/0", 127, ["::/1"]);
        let first: Vec<_> = pool.iter_prefixes().take(2).collect();
        assert_eq!(first, [v6("8000::"), v6("8000::2")]);
        assert_eq!(pd_pool("::/0", 1, ["::/1"]).iter_prefixes().count(), 1);
    }

    /// Many small exceptions: every other prefix of the first 20,000 is free.
    #[test]
    fn pd_pool_with_many_exceptions() {
        const EXCEPTIONS: u32 = 10_000;
        let nth = |n: u32| Ipv6Addr::from(u128::from(v6("2001:db8::")) + (u128::from(n) << 64));
        // from the last to the first
        let except = (0..EXCEPTIONS).rev().map(|n| format!("{}/64", nth(2 * n)));
        let pool = pd_pool("2001:db8::/32", 64, except);
        let expected = (0..EXCEPTIONS)
            .map(|n| 2 * n + 1)
            .chain(2 * EXCEPTIONS..)
            .map(nth);
        assert!(pool.iter_prefixes().take(65_536).eq(expected.take(65_536)));
    }

    /// A UUID of another length is an error, not a panic (RFC 8415 §11.5).
    #[test]
    fn uuid_server_id_needs_16_bytes() {
        for id in ["abcd", "451c810bf191a92abf3768dd1ed61f3aff"] {
            let yaml = CONFIG_V6_UUID_YAML
                .replace("451c810bf191a92abf3768dd1ed61f3a", id)
                .replace("persist: true", "persist: false");
            let err = format!("{:#}", Config::new(yaml).unwrap_err());
            assert!(err.contains("16 bytes"), "{err}");
        }
    }

    /// Only a DUID that is made from the time or random bytes is new every time.
    #[test]
    fn duid_that_differs_each_time_is_recognized() {
        for (info, expected) in [
            ("{ type: LLT }", true),
            ("{ type: LLT, htype: 1, identifier: 'fe80::1' }", true),
            ("{ type: LLT, time: 5 }", false),
            ("{ type: LL }", false),
            ("{ type: EN, enterprise_id: 9 }", true),
            ("{ type: EN, identifier: abcd }", false),
            (
                "{ type: UUID, identifier: 451c810bf191a92abf3768dd1ed61f3a }",
                false,
            ),
        ] {
            let info = yaml_serde::from_str(info).unwrap();
            assert_eq!(super::differs_each_time(&info), expected, "{info:?}");
        }
    }

    /// get_network_by_addr selects the network whose subnet contains the link addr
    #[test]
    fn test_v6_get_network_by_addr() {
        use std::net::Ipv6Addr;
        let cfg = Config::new(CONFIG_V6_POOLS_YAML).unwrap();
        let v6 = cfg.v6().expect("expected v6 config");
        // network is 2001:db8:1::/64
        let inside: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        let outside: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
        assert!(v6.get_network_by_addr(inside).is_some());
        assert!(v6.get_network_by_addr(outside).is_none());
    }

    /// an invalid pd_pool (delegated_len <= parent prefix length) must error
    #[test]
    fn test_v6_pd_pool_invalid_delegated_len() {
        let yaml = r#"
v6:
    server_id:
        type: LL
        identifier: fe80::1
        persist: false
        path: ./server_id_bad_pd
    networks:
        2001:db8:1::/64:
            config:
                lease_time:
                    default: 3600
                preferred_time:
                    default: 3600
            pd_pools:
                - prefix: 2001:db8:100::/64
                  delegated_len: 56
                  config:
                      lease_time:
                          default: 3600
                      preferred_time:
                          default: 3600
"#;
        let err = Config::new(yaml).expect_err("delegated_len < prefix len must fail");
        assert!(
            format!("{err:#}").contains("delegated_len"),
            "unexpected error: {err:#}"
        );
    }

    /// overlapping pools could delegate a prefix and a part of it
    #[test]
    fn overlapping_pd_pools_need_the_same_delegated_len() {
        let parse = |other: &str, len: u8| {
            Config::new(format!(
                r#"
v4:
  networks: {{}}
v6:
  server_id: {{ type: UUID, identifier: "451c810bf191a92abf3768dd1ed61f3a", persist: false }}
  networks:
    2001:db8:1::/64:
      config: {{ lease_time: {{ default: 3600 }}, preferred_time: {{ default: 1800 }} }}
      pd_pools:
        - {{ prefix: 2001:db8:8000::/40, delegated_len: 56 }}
    2001:db8:2::/64:
      config: {{ lease_time: {{ default: 3600 }}, preferred_time: {{ default: 1800 }} }}
      pd_pools:
        - {{ prefix: "{other}", delegated_len: {len} }}
"#
            ))
        };
        parse("2001:db8:8000::/48", 56).unwrap();
        parse("2001:db8:9000::/48", 64).unwrap();
        let err = parse("2001:db8:8000::/48", 64).unwrap_err();
        assert!(format!("{err:#}").contains("overlap"), "{err:#}");
    }

    /// a pd_pool delegating full /128 prefixes must be rejected (collides with IA_NA)
    #[test]
    fn test_v6_pd_pool_delegated_len_128_rejected() {
        let yaml = r#"
v6:
    server_id:
        type: LL
        identifier: fe80::1
        persist: false
        path: ./server_id_pd128
    networks:
        2001:db8:1::/64:
            config:
                lease_time:
                    default: 3600
                preferred_time:
                    default: 3600
            pd_pools:
                - prefix: 2001:db8:100::/64
                  delegated_len: 128
                  config:
                      lease_time:
                          default: 3600
                      preferred_time:
                          default: 3600
"#;
        let err = Config::new(yaml).expect_err("delegated_len 128 must fail");
        assert!(
            format!("{err:#}").contains("delegated_len"),
            "unexpected error: {err:#}"
        );
    }

    /// a preferred_time greater than the valid lifetime must be rejected
    #[test]
    fn test_v6_preferred_gt_valid_rejected() {
        let yaml = r#"
v6:
    server_id:
        type: LL
        identifier: fe80::1
        persist: false
        path: ./server_id_badlife
    networks:
        2001:db8:1::/64:
            config:
                lease_time:
                    default: 1800
                preferred_time:
                    default: 3600
"#;
        let err = Config::new(yaml).expect_err("preferred > valid must fail");
        assert!(
            format!("{err:#}").contains("preferred_time"),
            "unexpected error: {err:#}"
        );
    }

    /// test if v6_config can generate a server_id; and if it can dump it to a file
    #[test]
    fn test_v6_config() {
        let _serial = SERVER_ID_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = Path::new(TEST_SERVER_ID_FILE_PATH);
        if path.exists() {
            std::fs::remove_file(path).unwrap();
        }

        let cfg = Config::new(CONFIG_V6_YAML).unwrap();
        // test a range decoded properly
        match cfg.v6() {
            Some(v6_config) => {
                println!("{:?}", v6_config);
            }
            None => {
                panic!("expected v6 config")
            }
        };

        // parsing leaves no trace; the server saves the id when it starts
        assert!(!path.exists());
        cfg.v6().unwrap().persist_server_id().unwrap();
        let identifier_file = PersistIdentifier::from_json(path).unwrap();
        let file_server_id = identifier_file.duid().unwrap();
        let file_server_id = file_server_id.as_ref();
        let server_id = cfg.v6().unwrap().server_id();
        assert_eq!(server_id, file_server_id);
        // and finds it again after a restart
        let restarted = Config::new(CONFIG_V6_YAML).unwrap();
        assert_eq!(restarted.v6().unwrap().server_id(), server_id);
    }

    /// test if we can generate a different server_id using different config rather than using the config file that exists
    #[test]
    fn test_v6_generate_different_server_id() {
        let _serial = SERVER_ID_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg1 = Config::new(CONFIG_V6_YAML).unwrap();
        let cfg2 = Config::new(CONFIG_V6_LL_YAML).unwrap();
        let server_id1 = cfg1.v6().unwrap().server_id();
        let server_id2 = cfg2.v6().unwrap().server_id();
        println!("server_id1: {:?}", server_id1);
        println!("server_id2: {:?}", server_id2);
        assert_ne!(server_id1, server_id2);
    }
    /// test if we can generate EN type server_id
    #[test]
    fn test_v6_generate_en_server_id() {
        let _serial = SERVER_ID_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = Config::new(CONFIG_V6_EN_YAML).unwrap();
        let server_id = cfg.v6().unwrap().server_id();
        println!("server_id: {:?}", server_id);
    }
    /// test if we can generate UUID type server_id
    #[test]
    fn test_v6_generate_uuid_server_id() {
        let _serial = SERVER_ID_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = Config::new(CONFIG_V6_UUID_YAML).unwrap();
        let server_id = cfg.v6().unwrap().server_id();
        println!("server_id: {:?}", server_id);
    }
    /// test if wen can generate server_id without persisting it to a file
    #[test]
    fn test_v6_generate_server_id_without_persist() {
        let _serial = SERVER_ID_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let server_id_path = Path::new(TEST_SERVER_ID_FILE_PATH);
        if server_id_path.exists() {
            std::fs::remove_file(server_id_path).unwrap();
        }
        let cfg = Config::new(CONFIG_V6_NO_PERSIST_YAML).unwrap();
        let server_id = cfg.v6().unwrap().server_id();
        println!("server_id: {:?}", server_id);
        assert!(!server_id_path.exists());
    }

    /// A v6 config with empty networks `subnets`, whose interfaces 1, 2, … have
    /// the addresses `interfaces`
    fn v6_with(subnets: &[&str], interfaces: &[&[&str]]) -> super::Config {
        let networks: String = subnets
            .iter()
            .map(|subnet| {
                format!(
                    "    \"{subnet}\":\n      config: {{ lease_time: {{ default: 3600 }}, preferred_time: {{ default: 1800 }} }}\n"
                )
            })
            .collect();
        let cfg = Config::new(format!("v6:\n  networks:\n{networks}")).unwrap();
        let mut v6 = cfg.v6().unwrap().clone();
        v6.interfaces = (1..)
            .zip(interfaces)
            .map(|(index, ips)| super::NetworkInterface {
                name: format!("eth{index}"),
                description: String::new(),
                index,
                mac: None,
                ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                flags: 0,
            })
            .collect();
        v6
    }

    /// RFC 8415 §13.1: the link-address identifies the link of the client; only
    /// without one is that the link of the receiving interface
    #[test]
    fn networks_for_link_selects_every_network_of_the_link() {
        let v6 = v6_with(
            &[
                "fd00:1::/64",
                "2001:db8:1::/64",
                "2001:db8:2::/64",
                "2001:db8:3::/48",
                "2001:db8:3:1::/64",
            ],
            &[
                &["fe80::1/64", "fd00:1::1/64", "2001:db8:1::1/64"],
                &["fe80::2/64"],
                &["fe80::3/64", "2001:db8:3:1::1/64"],
                &["2001:db8:3:1::2/64", "2001:db8:3:2::2/64"],
            ],
        );
        for (link, ifindex, expected) in [
            // direct, or relayed without a link-address
            (None, 1, &["2001:db8:1::/64", "fd00:1::/64"][..]),
            (Some("::"), 1, &["2001:db8:1::/64", "fd00:1::/64"]),
            (None, 2, &[]),
            (None, 9, &[]),
            // the longest prefix for each address
            (None, 3, &["2001:db8:3:1::/64"]),
            (None, 4, &["2001:db8:3::/48", "2001:db8:3:1::/64"]),
            // the interface is on the same link; the relay's own prefix comes first
            (Some("fd00:1::9"), 2, &["fd00:1::/64", "2001:db8:1::/64"]),
            (
                Some("2001:db8:1::9"),
                2,
                &["2001:db8:1::/64", "fd00:1::/64"],
            ),
            // a link we only see through the relay
            (Some("2001:db8:2::9"), 1, &["2001:db8:2::/64"]),
            // the longest prefix, also for the addresses of interface 3
            (Some("2001:db8:2::9"), 3, &["2001:db8:2::/64"]),
            // not ours: in particular not the networks of the interface
            (Some("2001:db8:99::9"), 1, &[]),
        ] {
            let found: Vec<_> = v6
                .networks_for_link(link.map(|link| link.parse().unwrap()), ifindex)
                .iter()
                .map(|net| net.full_subnet().to_string())
                .collect();
            assert_eq!(found, expected, "link {link:?} on interface {ifindex}");
        }

        // the outer one of two nested networks, if it is configured for the interface
        let mut v6 = v6_with(
            &["2001:db8:3::/48", "2001:db8:3:1::/64"],
            &[&["2001:db8:3:1::1/64"]],
        );
        let nested = |v6: &super::Config, link: Option<&str>| -> Vec<_> {
            v6.networks_for_link(link.map(|link| link.parse().unwrap()), 1)
                .iter()
                .map(|net| net.full_subnet().prefix_len())
                .collect()
        };
        assert_eq!(nested(&v6, None), [64]);
        assert_eq!(nested(&v6, Some("2001:db8:3:1::9")), [64]);
        assert_eq!(nested(&v6, Some("2001:db8:3:2::9")), [48]);
        let interfaces = v6.interfaces.clone();
        let outer = v6.networks.values_mut().next().unwrap();
        outer.interfaces = Some(interfaces);
        assert_eq!(nested(&v6, None), [48, 64]);
        assert_eq!(nested(&v6, Some("2001:db8:3:1::9")), [64]);
    }

    /// Networks that name the same interface are only reached through it. They are
    /// on one link if the interface has an address in each of them.
    #[test]
    fn relayed_links_are_not_joined_by_interfaces() {
        let subnets = ["2001:db8:2::/64", "2001:db8:3::/64"];
        let relayed = |ips: &[&str]| -> Vec<_> {
            let mut v6 = v6_with(&subnets, &[ips]);
            let eth1 = v6.interfaces.clone();
            for net in v6.networks.values_mut() {
                net.interfaces = Some(eth1.clone());
            }
            // a direct message is on the link of both
            assert_eq!(v6.networks_for_link(None, 1).len(), 2);
            v6.networks_for_link(Some("2001:db8:3::1".parse().unwrap()), 1)
                .iter()
                .map(|net| net.full_subnet().to_string())
                .collect()
        };
        assert_eq!(relayed(&["2001:db8:9::1/64"]), [subnets[1]]);
        assert_eq!(relayed(&["2001:db8:2::1/64"]), [subnets[1]]);
        assert_eq!(relayed(&["2001:db8:3::2/64"]), [subnets[1]]);
        assert_eq!(
            relayed(&["2001:db8:2::1/64", "2001:db8:3::2/64"]),
            [subnets[1], subnets[0]]
        );
    }

    /// A generated DUID has the hardware address and the time since 2000 (RFC 8415
    /// §11.2). Without a hardware address it is a random UUID (§11.5).
    #[test]
    fn generated_duid_is_well_formed() {
        let mut interfaces = v6_with(&[], &[&["fe80::1/64"], &["fe80::2/64"], &["fe80::3/64"]])
            .interfaces()
            .to_vec();
        let uuids = [(); 2].map(|()| super::generate_duid(&interfaces).unwrap());
        for uuid in &uuids {
            let uuid = uuid.as_ref();
            assert_eq!((uuid.len(), &uuid[..2]), (18, &[0, 4][..]));
            assert_eq!((uuid[8] >> 4, uuid[10] >> 6), (4, 2));
        }
        assert_ne!(uuids[0], uuids[1]);

        interfaces[0].mac = Some("00:00:00:00:00:00".parse().unwrap());
        interfaces[1].mac = Some("02:00:00:aa:bb:cc".parse().unwrap());
        interfaces[2].mac = Some("02:00:00:aa:bb:dd".parse().unwrap());
        let duid = super::generate_duid(&interfaces).unwrap();
        let duid = duid.as_ref();
        assert_eq!(duid.len(), 14);
        assert_eq!(duid[..4], [0, 1, 0, 1]);
        assert_eq!(duid[8..], [2, 0, 0, 0xaa, 0xbb, 0xcc]);
        let time = u32::from_be_bytes(duid[4..8].try_into().unwrap());
        let since_2000 = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() - 946_684_800;
        assert!(since_2000 - u64::from(time) < 60, "{time}");
    }

    /// every server prefers the same network, whatever the order in the config
    #[test]
    fn networks_have_a_fixed_order() {
        let mut subnets: Vec<_> = (1..=8).map(|i| format!("2001:db8:{i}::/64")).collect();
        let addrs: Vec<_> = (1..=8).map(|i| format!("2001:db8:{i}::1/64")).collect();
        let addrs: Vec<_> = addrs.iter().map(String::as_str).collect();
        let expected = subnets.clone();
        for _ in 0..4 {
            subnets.rotate_left(3);
            let subnets: Vec<_> = subnets.iter().map(String::as_str).collect();
            let v6 = v6_with(&subnets, &[&addrs]);
            let found: Vec<_> = v6
                .networks_for_link(None, 1)
                .iter()
                .map(|net| net.full_subnet().to_string())
                .collect();
            assert_eq!(found, expected);
            assert_eq!(
                v6.get_network(1).map(|net| net.full_subnet().to_string()),
                expected.first().cloned()
            );
        }
    }

    /// only a server id that is neither configured nor in a file is to be stored
    #[test]
    fn generated_server_id_is_replaced_by_the_stored_one() {
        let mut v6 = v6_with(&[], &[]);
        let has_file = Path::new(super::DEFAULT_SERVER_ID_FILE_PATH).exists();
        assert_eq!(v6.generated_server_id().is_none(), has_file);
        let duid = v6.server_id().to_vec();
        // RFC 8415 §11.1
        for len in [0, 2, 131] {
            v6.set_server_id(&vec![1; len]).unwrap_err();
            assert_eq!(v6.server_id(), duid);
        }
        for len in [3, 130] {
            v6.set_server_id(&vec![1; len]).unwrap();
            assert_eq!(v6.server_id(), vec![1; len]);
            assert_eq!(v6.generated_server_id(), None);
        }

        let configured = Config::new(CONFIG_V6_NO_PERSIST_YAML).unwrap();
        assert_eq!(configured.v6().unwrap().generated_server_id(), None);
    }
}
