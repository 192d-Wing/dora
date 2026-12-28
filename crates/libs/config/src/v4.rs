use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    ops::RangeInclusive,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use client_classification::PacketDetails;
use dora_core::{
    dhcproto::{
        self, Encodable, Encoder,
        v4::{DhcpOption, DhcpOptions, Message, OptionCode},
    },
    hickory_proto::rr::rdata::tsig::TsigAlgorithm,
    pnet::{
        datalink::NetworkInterface,
        ipnetwork::{IpNetwork, Ipv4Network},
        util::MacAddr,
    },
};
use ipnet::{Ipv4AddrRange, Ipv4Net};
use tracing::{debug, warn};

use crate::{
    LeaseTime,
    client_classes::ClientClasses,
    wire::{self, v4::Condition},
};

// re-export wire Ddns since it doesn't need to be modified (yet)
pub use wire::v4::ddns::Ddns;

pub const DEFAULT_LEASE_TIME: Duration = Duration::from_secs(86_400);

/// Starts the key of the lease of a reserved address, see [`Reserved::lease_key`].
/// Longer than any hardware address, and [`Config::client_id`] never returns a
/// client identifier that starts so.
const RESERVED_KEY: &[u8] = b"\0reserved address";

/// server config for dhcpv4
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// interfaces that are either explicitly bound by the config or
    /// are up & ipv4
    interfaces: Vec<NetworkInterface>,
    chaddr_only: bool,
    bootp_enable: bool,
    rapid_commit: bool,
    allowed_relays: Option<Vec<Ipv4Net>>,
    subnet_selection_from: Vec<Ipv4Net>,
    flood_threshold: Option<FloodThreshold>,
    cache_threshold: Option<u32>,
    /// used to make a selection on which network or subnet to use
    networks: HashMap<Ipv4Net, Network>,
    v6: Option<crate::v6::Config>,
    client_classes: Option<ClientClasses>,
    ddns: Option<Ddns>,
}

impl TryFrom<wire::Config> for Config {
    type Error = anyhow::Error;
    fn try_from(cfg: wire::Config) -> Result<Self> {
        // v4 settings now live under the `v4` section; v6 is a sibling section
        let v4 = cfg.v4;
        let interfaces = crate::v4_find_interfaces(v4.interfaces.as_deref())?;

        debug!(?interfaces, "using v4 interfaces");
        for (name, key) in v4.ddns.iter().flat_map(|ddns| &ddns.tsig_keys) {
            if matches!(
                key.algorithm,
                TsigAlgorithm::HmacMd5 | TsigAlgorithm::HmacSha1
            ) {
                warn!(
                    key = name,
                    "dora can't sign with this TSIG key: hmac-md5 and hmac-sha1 are not \
                     supported, so DNS updates that use it fail. Use hmac-sha256 or stronger"
                );
            }
        }
        // resolve global options and named policies once so they can be folded
        // into every network/range/reservation below.
        let global_opts = v4.options.clone().map(|o| o.get()).unwrap_or_default();
        let policies = &v4.policies;
        // transform wire::v4::Config into a more optimized format
        let mut networks = v4
            .networks
            .into_iter()
            .map(|(subnet, mut net)| {
                for range in &net.ranges {
                    let (start, end) = (range.range.start(), range.range.end());
                    if !subnet.contains(start) || !subnet.contains(end) {
                        bail!("range {start}-{end} is not within its network {subnet}");
                    }
                }
                // An address of another subnet is no use on this one (RFC 2131
                // §4.3.1). Not an error, so that a server still starts with a
                // config that was accepted before.
                net.reservations.retain(|res| {
                    let inside = subnet.contains(&res.ip);
                    if !inside {
                        warn!(
                            %subnet, ip = %res.ip,
                            "reserved address is not within its network, leaving the reservation out"
                        );
                    }
                    inside
                });
                let mut network = build_network(net, policies, &global_opts)?;
                network.set_subnet(subnet);
                // set total addr space for metrics
                dora_core::metrics::TOTAL_AVAILABLE_ADDRS.set(network.total_addrs() as i64);
                Ok((subnet, network))
            })
            .collect::<Result<HashMap<_, _>>>()?;
        set_nested(&mut networks);

        Ok(Self {
            interfaces,
            networks,
            chaddr_only: v4.chaddr_only,
            bootp_enable: v4.bootp_enable,
            rapid_commit: v4.rapid_commit,
            allowed_relays: v4.allowed_relays,
            subnet_selection_from: subnet_selection_from(v4.subnet_selection_from),
            flood_threshold: v4.flood_protection_threshold.map(|f| FloodThreshold {
                packets: f.packets.get(),
                period: Duration::from_secs(f.secs.get() as u64),
            }),
            cache_threshold: cache_threshold(v4.cache_threshold)?,
            v6: cfg
                .v6
                .map(crate::v6::Config::try_from)
                .transpose()
                .context("unable to parse v6 config")?,
            client_classes: v4
                .client_classes
                .map(ClientClasses::try_from)
                .transpose()
                .context("unable to parse client_classes config")?,
            ddns: v4.ddns,
        })
    }
}

impl Config {
    pub fn ddns(&self) -> Option<&Ddns> {
        self.ddns.as_ref()
    }
    /// Whether to answer messages forwarded by the relay agent at `giaddr`: the
    /// answer goes to that address, whoever sent the message.
    pub fn is_relay_allowed(&self, giaddr: Ipv4Addr) -> bool {
        self.allowed_relays
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|net| net.contains(&giaddr)))
    }
    /// Whether the requester at `giaddr` may choose the network of its messages with
    /// option 118. Without `giaddr` there is none: a requester has to put its own
    /// address there (RFC 3011 §2).
    pub fn allows_subnet_selection(&self, giaddr: Ipv4Addr) -> bool {
        !giaddr.is_unspecified()
            && self
                .subnet_selection_from
                .iter()
                .any(|net| net.contains(&giaddr))
    }
    /// Whether `network` is on the link of the interface at `iface_index`: one of the
    /// interface's addresses belongs to it.
    pub fn is_on_link(&self, iface_index: u32, network: &Network) -> bool {
        self.find_interface(iface_index).is_some_and(|int| {
            int.ips
                .iter()
                .any(|ip| matches!(ip, IpNetwork::V4(ip) if network.owns(ip.ip())))
        })
    }
    pub fn v6(&self) -> Option<&crate::v6::Config> {
        self.v6.as_ref()
    }
    pub(crate) fn v6_mut(&mut self) -> Option<&mut crate::v6::Config> {
        self.v6.as_mut()
    }
    /// return the flood threshold config
    pub fn flood_threshold(&self) -> Option<FloodThreshold> {
        self.flood_threshold.clone()
    }
    /// return the renew threshold config
    pub fn cache_threshold(&self) -> Option<u32> {
        self.cache_threshold
    }
    /// eval all client classes, return names of classes that evaluate to true
    pub fn eval_client_classes(
        &self,
        req: &dhcproto::v4::Message,
        pkt: PacketDetails,
    ) -> Option<Result<Vec<String>>> {
        self.client_classes
            .as_ref()
            .map(|classes| classes.eval(req, pkt, self.bootp_enabled()))
    }
    pub fn classes(&self) -> Option<&ClientClasses> {
        self.client_classes.as_ref()
    }
    /// Returns:
    ///     - `server_id` of `Network` belonging to `ip`
    ///     - OR interface at index `iface`
    pub fn server_id(&self, iface: u32, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        self.network(ip)
            .and_then(|net| net.server_id)
            .or_else(|| self.find_network(iface).map(|i| i.ip()))
    }

    /// Whether `ip` identifies this server: a server with several addresses must
    /// accept any of them as server identifier (RFC 2131 §4.1). These are the
    /// addresses of the configured interfaces and every network's `server_id`.
    pub fn is_server_id(&self, ip: Ipv4Addr) -> bool {
        self.interfaces
            .iter()
            .flat_map(|int| &int.ips)
            .any(|addr| addr.ip() == ip)
            || self.networks.values().any(|net| net.server_id == Some(ip))
    }

    /// return the optional explicitly bound interfaces if there are any
    pub fn interfaces(&self) -> &[NetworkInterface] {
        self.interfaces.as_slice()
    }
    /// Returns:
    ///     - if the config has an interface, return that
    ///     - OR find iface_index and return that
    ///     - OR use default interface
    pub fn find_network(&self, iface_index: u32) -> Option<Ipv4Network> {
        self.find_interface(iface_index).and_then(|int| {
            int.ips.iter().find_map(|ip| match ip {
                IpNetwork::V4(ip) => Some(*ip),
                _ => None,
            })
        })
    }

    /// return hashmap of networks
    pub fn networks(&self) -> &HashMap<Ipv4Net, Network> {
        &self.networks
    }

    /// find the interface at the index `iface_index`
    pub fn find_interface(&self, iface_index: u32) -> Option<&NetworkInterface> {
        self.interfaces.iter().find(|e| e.index == iface_index)
    }

    /// Whether the server is configured to use `chaddr` only or look at Client ID
    pub fn chaddr_only(&self) -> bool {
        self.chaddr_only
    }

    /// Whether the server is configured to use bootp
    pub fn bootp_enabled(&self) -> bool {
        self.bootp_enable
    }

    /// Whether the server is configured to use bootp
    pub fn rapid_commit(&self) -> bool {
        self.rapid_commit
    }

    /// The client identifier (option 61) that `msg` is to be told apart by, if
    /// there is one. An empty one identifies nobody and doesn't count: it has at
    /// least 2 bytes (RFC 2132 §9.14).
    pub fn client_identifier<'a>(&self, msg: &'a Message) -> Option<&'a [u8]> {
        match msg.opts().get(OptionCode::ClientIdentifier) {
            Some(DhcpOption::ClientIdentifier(id)) if !self.chaddr_only && !id.is_empty() => {
                Some(id)
            }
            _ => None,
        }
    }

    /// The key a client's leases are stored under: option 61 (client id) if
    /// there is one, otherwise the hardware address from the message header. Empty
    /// if the message has neither.
    ///
    /// Both share one key space, so a client could send another's hardware
    /// address as its option 61 and be taken for it. An option 61 that looks
    /// like an Ethernet address but isn't the sender's own is therefore kept
    /// apart by a leading 0, the type of an identifier that is not a hardware
    /// address (RFC 2132 §9.14), and so is one that looks like a
    /// [`Reserved::lease_key`].
    pub fn client_id<'a>(&self, msg: &'a Message) -> Cow<'a, [u8]> {
        const ETHERNET_ADDR_LEN: usize = 6;
        match self.client_identifier(msg) {
            Some(id) => {
                let foreign_addr = id.len() == ETHERNET_ADDR_LEN && id != msg.chaddr();
                if foreign_addr || id.starts_with(RESERVED_KEY) {
                    let mut tagged = vec![0];
                    tagged.extend_from_slice(id);
                    Cow::Owned(tagged)
                } else {
                    Cow::Borrowed(id)
                }
            }
            None => Cow::Borrowed(msg.chaddr()),
        }
    }

    /// get the `Network` with a subnet that contains the given IP. Of several, that
    /// is the one with the longest prefix, so that all servers select an address
    /// from the same subnet (RFC 2131 §4.3.1).
    pub fn network<I: Into<Ipv4Addr>>(&self, subnet: I) -> Option<&Network> {
        let contains = subnet.into();
        self.networks
            .iter()
            .filter(|(subnet, _)| subnet.contains(&contains))
            // the keys can have host bits, so two may name the same network
            .max_by_key(|(subnet, _)| (subnet.prefix_len(), **subnet))
            .map(|(_, network)| network)
    }

    /// given a list of matched classes and a range
    /// return all options merged for parameter request list
    pub fn collect_opts(
        &self,
        opts: &dhcproto::v4::DhcpOptions,
        matched_classes: Option<&[String]>,
    ) -> dhcproto::v4::DhcpOptions {
        // TODO: there may be a way to reduce the use of `clone` here
        // maybe by providing the config to MsgContext
        // in reality, we only need to clone the messages that actually match the param request list
        self.client_classes
            .as_ref()
            .map(|classes| match classes.collect_opts(matched_classes) {
                Some(class_opts) => merge_opts(class_opts, Some(opts.clone())),
                None => opts.clone(),
            })
            .unwrap_or_else(|| opts.clone())
    }

    /// get a `NetRange` within a subnet that contains the given IP & any matching client classes
    pub fn range<I: Into<Ipv4Addr>>(
        &self,
        subnet: I,
        ip: I,
        classes: Option<&[String]>,
    ) -> Option<&NetRange> {
        let subnet = subnet.into();
        let ip = ip.into();
        self.network(subnet).and_then(|net| net.range(ip, classes))
    }

    /// get the first `Network`
    pub fn get_first(&self) -> Option<(&Ipv4Net, &Network)> {
        self.networks.iter().next()
    }
    /// Create a new DhcpConfig for the server. Pass in the wire
    /// config format from yaml
    pub fn yaml<S: AsRef<str>>(input: S) -> Result<Self> {
        Self::try_from(yaml_serde::from_str::<wire::Config>(input.as_ref())?)
    }
    /// Create a new DhcpConfig for the server. Pass in the wire
    /// config format from json
    pub fn json<S: AsRef<str>>(input: S) -> Result<Self> {
        Self::try_from(serde_json::from_str::<wire::Config>(input.as_ref())?)
    }
    /// Create a new DhcpConfig for the server. Attempts to decode path
    /// as json, then yaml, and if both fail will return Err
    pub fn new<S: AsRef<str>>(input: S) -> Result<Self> {
        match Self::json(input.as_ref()) {
            Ok(r) => Ok(r),
            Err(_err) => Self::yaml(input.as_ref()),
        }
    }
}

/// The renew threshold in percent of the lease time, `None` if it is off.
fn cache_threshold(percent: u32) -> Result<Option<u32>> {
    match percent {
        0 => Ok(None),
        1..=100 => Ok(Some(percent)),
        _ => bail!("cache_threshold must be between 0 and 100"),
    }
}

/// The requesters that may use option 118. Warns if that is everyone.
fn subnet_selection_from(requesters: Vec<Ipv4Net>) -> Vec<Ipv4Net> {
    if requesters.iter().any(|net| net.prefix_len() == 0) {
        warn!(
            "`subnet_selection_from` has a subnet with every address: any relayed client \
             can choose its network with option 118"
        );
    }
    requesters
}

/// Look up a named policy's options, erroring if the referenced name is unknown.
/// Returns empty options when no policy is referenced.
fn policy_opts(
    policies: &HashMap<String, wire::v4::Options>,
    name: Option<&str>,
) -> Result<DhcpOptions> {
    match name {
        None => Ok(DhcpOptions::default()),
        Some(name) => policies
            .get(name)
            .map(|o| o.as_ref().clone())
            .ok_or_else(|| anyhow::anyhow!("unknown policy `{name}` referenced in v4 config")),
    }
}

/// Fold broader-scoped option layers into `acc` (most-specific wins): any option
/// code already present in `acc` shadows the same code from a broader layer.
/// `broader` is ordered from more- to less-specific.
fn fold_opts(mut acc: DhcpOptions, broader: &[&DhcpOptions]) -> DhcpOptions {
    for layer in broader {
        acc = merge_opts(acc, Some((*layer).clone()));
    }
    acc
}

/// Tell each network which others are nested in it. Warns about networks of which
/// a part is never used.
fn set_nested(networks: &mut HashMap<Ipv4Net, Network>) {
    let mut keys: Vec<Ipv4Net> = networks.keys().copied().collect();
    // a network comes before those nested in it
    keys.sort_unstable_by_key(|key| (key.trunc(), *key));

    let mut nested: HashMap<Ipv4Net, Vec<Ipv4Net>> = HashMap::new();
    // the networks around the current one, from the outside in
    let mut outer: Vec<Ipv4Net> = Vec::new();
    for same in keys.chunk_by(|a, b| a.trunc() == b.trunc()) {
        let [.., used] = same else { continue };
        let subnet = used.trunc();
        if same.len() > 1 {
            warn!(%subnet, %used, "network is configured more than once, only one is used");
        }
        while outer.pop_if(|net| !net.contains(&subnet)).is_some() {}
        if let Some(net) = outer.last() {
            nested.entry(*net).or_default().push(subnet);
        }
        outer.push(subnet);
    }

    let nested: HashMap<Ipv4Net, Arc<[Ipv4Net]>> = nested
        .into_iter()
        .map(|(subnet, nested)| (subnet, nested.into()))
        .collect();
    for (subnet, network) in networks {
        // keys for the same network share the list
        if let Some(nested) = nested.get(&subnet.trunc()) {
            network.nested = nested.clone();
        }
        if let Some(ip) = network.first_not_owned() {
            warn!(
                %subnet, %ip,
                "a range or reservation has addresses of a network nested in this one, \
                 whose clients may not be able to renew them"
            );
        }
    }
}

/// Build a [`Network`], resolving the option-inheritance chain
/// (range/reservation > network > policy > global) for every range and
/// reservation it contains.
fn build_network(
    net: wire::v4::Net,
    policies: &HashMap<String, wire::v4::Options>,
    global: &DhcpOptions,
) -> Result<Network> {
    let wire::v4::Net {
        options,
        policy,
        ranges,
        reservations,
        ping_check,
        probation_period,
        authoritative,
        server_id,
        ping_timeout_ms,
        server_name,
        file_name,
    } = net;

    // network-scoped context, from most- to least-specific:
    // network options -> network policy -> global.
    let net_own = options.map(|o| o.get()).unwrap_or_default();
    let net_policy = policy_opts(policies, policy.as_deref())?;
    let net_ctx = fold_opts(net_own, &[&net_policy, global]);

    // a reserved address belongs to its client, so no range may hand it out
    let reserved_ips: HashSet<Ipv4Addr> = reservations.iter().map(|res| res.ip).collect();
    let ranges = ranges
        .into_iter()
        .map(|range| {
            let range_policy = policy_opts(policies, range.policy.as_deref())?;
            let mut r: NetRange = range.into();
            r.exclude
                .extend(reserved_ips.iter().filter(|ip| r.addrs.contains(*ip)));
            r.opts = fold_opts(r.opts, &[&range_policy, &net_ctx]);
            Ok(r)
        })
        .collect::<Result<_>>()?;

    let build_reserved = |res: &wire::v4::ReservedIp| -> Result<Reserved> {
        let res_policy = policy_opts(policies, res.policy.as_deref())?;
        let mut r = Reserved::from(res);
        r.opts = fold_opts(r.opts, &[&res_policy, &net_ctx]);
        Ok(r)
    };
    let reserved_macs = reservations
        .iter()
        .filter_map(|res| match &res.condition {
            wire::v4::Condition::Mac(mac) => Some(build_reserved(res).map(|r| (*mac, r))),
            _ => None,
        })
        .collect::<Result<_>>()?;
    let mut reserved_opts = ReservedOpts::default();
    for res in &reservations {
        if let Some(opt) = res.condition.match_option() {
            reserved_opts.insert(opt.clone(), build_reserved(res)?);
        }
    }

    Ok(Network {
        server_id,
        subnet: Default::default(), // This will be set in the calling function
        nested: Arc::default(),     // and this
        ping_check,
        probation_period: Duration::from_secs(probation_period),
        ranges,
        reserved_macs,
        reserved_opts,
        reserved_ips,
        inherited: net_ctx,
        authoritative,
        ping_timeout_ms: Duration::from_millis(ping_timeout_ms),
        server_name,
        file_name,
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Network {
    /// optional server id that will be used when talking with clients on this network
    server_id: Option<Ipv4Addr>,
    /// the subnet that this network owns, all ranges be within this subnet
    subnet: Ipv4Net,
    /// other configured networks within `subnet`, in ascending order and without
    /// those that are nested in one of them
    nested: Arc<[Ipv4Net]>,
    /// A list of ranges available on the network
    ranges: Vec<NetRange>,
    /// Reserved addresses based on MAC
    reserved_macs: HashMap<MacAddr, Reserved>,
    /// Reserved addresses based on opt
    /// Currently only support matching on a single option
    reserved_opts: ReservedOpts,
    /// every reserved address; already excluded from `ranges`
    reserved_ips: HashSet<Ipv4Addr>,
    /// the network, policy and global options and the subnet mask, which every
    /// range and reservation inherits
    inherited: DhcpOptions,
    /// Will send an ICMP echo request to an IP before OFFER
    /// Should this be a global configuration?
    ping_check: bool,
    ping_timeout_ms: Duration,
    /// how long a DECLINE or ping check will be put on probation for
    probation_period: Duration,
    /// with authoritative == true then dora will always try to respond
    /// to REQUEST/INFORM
    authoritative: bool,
    server_name: Option<String>,
    file_name: Option<String>,
}

impl Network {
    pub fn set_subnet(&mut self, subnet: Ipv4Net) -> &mut Self {
        self.subnet = subnet;
        let mask = DhcpOption::SubnetMask(subnet.netmask());
        let ranges = self.ranges.iter_mut().map(|range| &mut range.opts);
        let macs = self.reserved_macs.values_mut().map(|res| &mut res.opts);
        let opts = self.reserved_opts.values_mut().map(|res| &mut res.opts);
        for opts in ranges.chain(macs).chain(opts).chain([&mut self.inherited]) {
            if opts.get(OptionCode::SubnetMask).is_none() {
                opts.insert(mask.clone());
            }
        }
        self
    }
    pub fn set_ranges(&mut self, ranges: Vec<NetRange>) -> &mut Self {
        self.ranges = ranges;
        if self.subnet != Ipv4Net::default() {
            let mask = DhcpOption::SubnetMask(self.subnet.netmask());
            for range in &mut self.ranges {
                if range.opts.get(OptionCode::SubnetMask).is_none() {
                    range.opts.insert(mask.clone());
                }
            }
        }
        self
    }
    pub fn set_ping_check(&mut self, ping_check: bool) -> &mut Self {
        self.ping_check = ping_check;
        self
    }
    pub fn set_authoritative(&mut self, authoritative: bool) -> &mut Self {
        self.authoritative = authoritative;
        self
    }
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
    pub fn file_name(&self) -> Option<&str> {
        self.file_name.as_deref()
    }
    pub fn subnet(&self) -> Ipv4Addr {
        self.subnet.network()
    }
    pub fn full_subnet(&self) -> Ipv4Net {
        self.subnet
    }
    /// Whether this is the network that `ip` belongs to, not one that is nested in
    /// it: the same as [`Config::network`] finds.
    pub fn owns(&self, ip: Ipv4Addr) -> bool {
        self.subnet.contains(&ip) && self.nested_in(&(ip..=ip)).next().is_none()
    }
    /// The nested networks that have addresses in `addrs`
    fn nested_in(&self, addrs: &RangeInclusive<Ipv4Addr>) -> impl Iterator<Item = &Ipv4Net> {
        let (start, end) = (*addrs.start(), *addrs.end());
        let first = self.nested.partition_point(|net| net.broadcast() < start);
        self.nested
            .iter()
            .skip(first)
            .take_while(move |net| net.network() <= end)
    }
    /// An address that a range or reservation has but that belongs to a nested
    /// network, if there is one
    fn first_not_owned(&self) -> Option<Ipv4Addr> {
        let reserved = self.reserved_ips.iter().copied();
        reserved
            .filter(|ip| self.nested_in(&(*ip..=*ip)).next().is_some())
            .min()
            .or_else(|| {
                self.ranges.iter().find_map(|range| {
                    self.nested_in(&range.addrs).find_map(|net| {
                        let start = net.network().max(range.start());
                        let end = net.broadcast().min(range.end());
                        Ipv4AddrRange::new(start, end).find(|ip| range.contains(ip))
                    })
                })
            })
    }
    pub fn authoritative(&self) -> bool {
        self.authoritative
    }
    pub fn ranges(&self) -> &[NetRange] {
        &self.ranges
    }
    pub fn ranges_with_class<'a, 'b: 'a>(
        &'a self,
        classes: Option<&'b [String]>,
    ) -> impl Iterator<Item = &'a NetRange> + 'a {
        // TODO: don't allocate returning Vec?

        self.ranges
            .iter()
            .filter(move |range| range.match_class(classes))
    }
    /// The options every range and reservation of this network inherits: its own,
    /// those of its policy, the global ones and the subnet mask.
    pub fn opts(&self) -> &DhcpOptions {
        &self.inherited
    }
    /// get all reservations for this network
    pub fn get_reservations(&self) -> impl Iterator<Item = &Reserved> {
        self.reserved_macs
            .values()
            .chain(self.reserved_opts.values())
    }
    /// Add what a reservation of this network inherits: the options of the
    /// network, its policy and the global ones, and the subnet mask. Config
    /// reservations are built that way; this is for runtime reservations.
    pub fn resolve_reserved(&self, mut res: Reserved) -> Reserved {
        res.opts = fold_opts(res.opts, &[&self.inherited]);
        res
    }
    /// whether `ip` is reserved for some client of this network
    pub fn is_reserved(&self, ip: Ipv4Addr) -> bool {
        self.reserved_ips.contains(&ip)
    }
    /// get reservation based on mac & matched client classes
    pub fn get_reserved_mac(&self, mac: MacAddr, classes: Option<&[String]>) -> Option<&Reserved> {
        let res = self.reserved_macs.get(&mac)?;
        if res.match_class(classes) {
            Some(res)
        } else {
            None
        }
    }
    /// Based on a `DhcpOption`, find if there is a reservation where
    /// the value matches
    pub fn get_reserved_opt(&self, opt: &DhcpOption) -> Option<&Reserved> {
        self.reserved_opts.get(opt)
    }
    /// Given some `opts`, search to see if there is a match with a reservation
    /// client classes must also match
    pub fn search_reserved_opt(
        &self,
        opts: &DhcpOptions,
        classes: Option<&[String]>,
    ) -> Option<&Reserved> {
        self.reserved_opts
            .search(opts)
            .find(|res| res.match_class(classes))
    }
    /// Return `true` if ip is in a range for a given `network`, `false` otherwise
    pub fn in_range<I: Into<Ipv4Addr>>(&self, ip: I) -> bool {
        let ip = ip.into();
        self.ranges.iter().any(|r| r.contains(&ip))
    }

    /// Returns the range of which this `ip` is a member
    pub fn range<I: Into<Ipv4Addr>>(&self, ip: I, classes: Option<&[String]>) -> Option<&NetRange> {
        let ip = ip.into();
        // must not be present in `exclude` & must be present in `addrs`
        // if classes exist, look for a range that contains `ip` and matching class
        self.ranges.iter().find(|r| r.contains_class(&ip, classes))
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
    pub fn total_addrs(&self) -> usize {
        self.ranges.iter().map(|range| range.total_addrs()).sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRange {
    addrs: RangeInclusive<Ipv4Addr>,
    /// default lease time for ips in this range,
    /// min/max specified in case the client requests
    /// a lease time
    lease: LeaseTime,
    opts: DhcpOptions,
    exclude: HashSet<Ipv4Addr>,
    class: Option<String>,
}

impl NetRange {
    pub fn new(addrs: RangeInclusive<Ipv4Addr>, lease: LeaseTime) -> Self {
        Self {
            addrs,
            lease,
            opts: DhcpOptions::default(),
            exclude: HashSet::default(),
            class: None,
        }
    }
    /// get the range of IPs this range offers
    pub fn addrs(&self) -> RangeInclusive<Ipv4Addr> {
        self.addrs.clone()
    }
    /// get the starting IP of the range
    pub fn start(&self) -> Ipv4Addr {
        *self.addrs.start()
    }
    /// get the ending IP of the range
    pub fn end(&self) -> Ipv4Addr {
        *self.addrs.end()
    }
    /// return the option parameters that should be included (if requested)
    pub fn opts(&self) -> &DhcpOptions {
        &self.opts
    }
    /// get the lease time
    pub fn lease(&self) -> LeaseTime {
        self.lease
    }
    /// returns true if the range contains a given IP
    pub fn contains(&self, ip: &Ipv4Addr) -> bool {
        !self.exclude.contains(ip) && self.addrs.contains(ip)
    }

    /// contains the IP and matches a class
    pub fn contains_class(&self, ip: &Ipv4Addr, classes: Option<&[String]>) -> bool {
        self.contains(ip) && self.match_class(classes)
    }
    pub fn match_class(&self, classes: Option<&[String]>) -> bool {
        // if range has no class, this expression is always true
        // if range has a class, it must match an entry in the list
        self.class
            .as_ref()
            .map(|name| {
                classes
                    .as_ref()
                    .map(|classes| classes.contains(name))
                    .unwrap_or(false)
            })
            .unwrap_or(true)
    }
    /// return an iterator over the range
    pub fn iter(&self) -> NetRangeIter<'_> {
        NetRangeIter {
            exclusions: &self.exclude,
            iter: Ipv4AddrRange::new(self.start(), self.end()),
        }
    }
    /// returns a set of excluded ipv4 addrs
    pub fn exclusions(&self) -> &HashSet<Ipv4Addr> {
        &self.exclude
    }
    /// count the total number of addresses that could possibly be
    /// handed out minus exclusions
    pub fn total_addrs(&self) -> usize {
        self.iter().count()
    }
    /// return configured class if present
    pub fn class(&self) -> Option<&str> {
        self.class.as_deref()
    }
}

#[derive(Debug)]
pub struct NetRangeIter<'a> {
    exclusions: &'a HashSet<Ipv4Addr>,
    iter: Ipv4AddrRange,
}

impl<'a> NetRangeIter<'a> {
    pub fn new(iter: Ipv4AddrRange, exclusions: &'a HashSet<Ipv4Addr>) -> Self {
        Self { iter, exclusions }
    }
}

impl Iterator for NetRangeIter<'_> {
    type Item = Ipv4Addr;

    // skips any IPs in exclusions
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let next = self.iter.next()?;
            if !self.exclusions.contains(&next) {
                return Some(next);
            }
        }
    }
    fn count(self) -> usize {
        self.iter.count() - self.exclusions.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reserved {
    /// The currently reserved IP
    ip: Ipv4Addr,
    /// default lease time for ips in this range,
    /// min/max specified in case the client requests
    /// a lease time
    lease: LeaseTime,
    opts: DhcpOptions,
    condition: Condition,
    class: Option<String>,
}

impl Reserved {
    /// get the IP for this reservation
    pub fn ip(&self) -> Ipv4Addr {
        self.ip
    }
    /// return the option parameters that should be included (if requested)
    pub fn opts(&self) -> &DhcpOptions {
        &self.opts
    }
    /// get the lease time. This value is here for convenience,
    /// it will also be set in the range options
    pub fn lease(&self) -> LeaseTime {
        self.lease
    }
    /// return configured class if present
    pub fn class(&self) -> Option<&str> {
        self.class.as_deref()
    }
    /// given a list of matched classes, determine if this reservation has a match
    ///         if reservation has no class, this expression is always true
    /// if reservation has a class, it must match an entry in the list
    pub fn match_class(&self, classes: Option<&[String]>) -> bool {
        self.class
            .as_ref()
            .map(|name| {
                classes
                    .as_ref()
                    .map(|classes| classes.contains(name))
                    .unwrap_or(false)
            })
            .unwrap_or(true)
    }
    /// get the match condition the reservation is configured to use
    pub fn condition(&self) -> &Condition {
        &self.condition
    }
    /// What the lease of the reserved address is stored under, for the client with
    /// this hardware address and client identifier.
    ///
    /// That is its client identifier, as for any other lease, with two exceptions:
    /// - If every client on the hardware address matches the reservation, they
    ///   share the lease, e.g. boot firmware and the operating system. Then it is
    ///   the [`reserved_key`] of the hardware address.
    /// - [`Self::relay_key`]
    pub fn lease_key(&self, chaddr: &[u8], client_id: &[u8]) -> Vec<u8> {
        match self.condition {
            Condition::Mac(_) if self.class.is_none() && !chaddr.is_empty() => reserved_key(chaddr),
            _ => self
                .relay_key(client_id)
                .unwrap_or_else(|| client_id.to_vec()),
        }
    }

    /// The key for the lease of a reservation that matches on the relay agent
    /// information (option 82), `None` for any other: the [`reserved_key`] of the
    /// client identifier, followed by the value the reservation matches on.
    ///
    /// Renewals go past the relay agent and lack the option (RFC 3046 §2.2). The
    /// key still shows then that this client has the address because of this
    /// reservation, and not since before the address was reserved or for a value
    /// the reservation had earlier.
    pub fn relay_key(&self, client_id: &[u8]) -> Option<Vec<u8>> {
        let opt = self.condition.match_option()?;
        if client_id.is_empty() || !matches!(opt, DhcpOption::RelayAgentInformation(_)) {
            return None;
        }
        let mut value = Vec::new();
        opt.encode(&mut Encoder::new(&mut value)).ok()?;
        let mut key = reserved_key(client_id);
        key.append(&mut value);
        Some(key)
    }
}

/// The key for a reserved address of `id`, a hardware address or a client
/// identifier. The two can't be confused: only a client that has the hardware
/// address can have a client identifier that is the same 6 bytes, see
/// [`Config::client_id`].
pub fn reserved_key(id: &[u8]) -> Vec<u8> {
    let len = u16::try_from(id.len()).unwrap_or(u16::MAX);
    [RESERVED_KEY, &len.to_be_bytes(), id].concat()
}

/// Reservations that match on an option, one for each code and value.
/// `DhcpOption` compares only codes in its `Ord`, so it can't be a map key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ReservedOpts(HashMap<OptionCode, Vec<(DhcpOption, Reserved)>>);

impl ReservedOpts {
    /// Add a reservation, replacing one that matches on the same option value.
    pub(crate) fn insert(&mut self, opt: DhcpOption, res: Reserved) {
        let same_code = self.0.entry((&opt).into()).or_default();
        same_code.retain(|(val, _)| *val != opt);
        same_code.push((opt, res));
    }
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
    fn get(&self, opt: &DhcpOption) -> Option<&Reserved> {
        let same_code = self.0.get(&opt.into())?;
        same_code
            .iter()
            .find_map(|(val, res)| (val == opt).then_some(res))
    }
    /// The reservations that match one of `opts`
    pub(crate) fn search<'a>(&'a self, opts: &DhcpOptions) -> impl Iterator<Item = &'a Reserved> {
        opts.iter()
            // skip matching on message type
            .filter(|(_, opt)| !matches!(opt, DhcpOption::MessageType(_)))
            .filter_map(|(_, opt)| self.get(opt))
    }
    fn values(&self) -> impl Iterator<Item = &Reserved> {
        self.0.values().flatten().map(|(_, res)| res)
    }
    fn values_mut(&mut self) -> impl Iterator<Item = &mut Reserved> {
        self.0.values_mut().flatten().map(|(_, res)| res)
    }
}

impl From<wire::v4::IpRange> for NetRange {
    fn from(range: wire::v4::IpRange) -> Self {
        let lease = range.config.lease_time.into();
        let opts = range.options.get();
        NetRange {
            addrs: range.range,
            opts,
            lease,
            exclude: range.except.into_iter().collect(),
            class: range.class,
        }
    }
}

impl From<&wire::v4::ReservedIp> for Reserved {
    fn from(res: &wire::v4::ReservedIp) -> Self {
        let lease = res.config.lease_time.into();
        Reserved {
            lease,
            ip: res.ip,
            opts: res.options.as_ref().clone(),
            condition: res.condition.clone(),
            class: res.class.clone(),
        }
    }
}

/// merge `b` into `a`, favoring `a` where there are duplicates
fn merge_opts(mut a: DhcpOptions, b: Option<DhcpOptions>) -> DhcpOptions {
    match b {
        None => a,
        Some(b) => {
            for (code, opt) in b.into_iter() {
                if a.get(code).is_none() {
                    a.insert(opt);
                }
            }
            a
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloodThreshold {
    packets: u32,
    period: Duration,
}

impl Default for FloodThreshold {
    fn default() -> Self {
        Self {
            packets: 6,
            period: Duration::from_secs(5),
        }
    }
}

impl FloodThreshold {
    pub fn new(packets: u32, period: Duration) -> Self {
        Self { packets, period }
    }
    pub fn packets(&self) -> u32 {
        self.packets
    }
    pub fn period(&self) -> Duration {
        self.period
    }
}

#[cfg(test)]
mod tests {

    use std::net::Ipv4Addr;

    use dora_core::dhcproto::v4;

    use super::*;
    use crate::wire::v4::{Options, Opts};

    pub static SAMPLE_YAML: &str = include_str!("../sample/config.yaml");
    pub static V4_JSON: &str = include_str!("../sample/config_v4.json");
    pub static CIRC_YAML: &str = include_str!("../sample/circular_deps.yaml");
    pub static POLICIES_YAML: &str = include_str!("../sample/config_v4_policies.yaml");

    // test we can decode from wire
    #[test]
    fn test_sample() {
        let cfg = Config::new(SAMPLE_YAML).unwrap();
        // test a range decoded properly
        let net = cfg.network([192, 168, 0, 1]).unwrap();
        assert_eq!(net.ranges()[0].start(), Ipv4Addr::from([192, 168, 0, 100]));
        assert_eq!(
            net.ranges()[0].opts().get(v4::OptionCode::Router),
            Some(&v4::DhcpOption::Router(vec![Ipv4Addr::from([
                192, 168, 0, 1
            ])]))
        );
    }

    // test json sample
    #[test]
    fn test_sample_json() {
        let cfg = Config::new(V4_JSON).unwrap();
        // test a range decoded properly
        let net = cfg.network([192, 168, 1, 100]).unwrap();
        assert_eq!(net.ranges()[0].start(), Ipv4Addr::from([192, 168, 1, 100]));
        assert_eq!(
            net.ranges()[0].opts().get(v4::OptionCode::Router),
            Some(&v4::DhcpOption::Router(vec![Ipv4Addr::from([
                192, 168, 1, 1
            ])]))
        );
    }

    /// A range must be in its network, whose first and last address count too.
    #[test]
    fn ranges_outside_their_network_are_refused() {
        let parse = |start: &str, end: &str| {
            Config::new(format!(
                "
v4:
    networks:
        10.20.0.0/24:
            ranges:
                - {{ start: {start}, end: {end}, options: {{ values: {{}} }} }}
"
            ))
        };
        for (start, end) in [("10.20.0.100", "10.20.0.140"), ("10.20.0.0", "10.20.0.255")] {
            parse(start, end).unwrap();
        }
        for (start, end) in [
            ("10.20.0.100", "10.99.0.140"),
            ("10.20.0.100", "10.20.1.0"),
            ("10.19.255.255", "10.20.0.140"),
            ("10.19.0.1", "10.21.0.1"),
            ("10.99.0.100", "10.99.0.140"),
        ] {
            let err = parse(start, end).unwrap_err().to_string();
            let expected = format!("range {start}-{end} is not within its network 10.20.0.0/24");
            assert_eq!(err, expected);
        }
    }

    /// A reservation outside its network is left out, and the rest is used.
    #[test]
    fn reservations_outside_their_network_are_left_out() {
        let cfg = Config::new(
            r#"
v4:
    networks:
        10.0.1.0/24:
            ranges:
                - { start: 10.0.1.100, end: 10.0.1.140, options: { values: {} } }
            reservations:
                - { ip: 10.0.1.50, options: { values: {} }, match: { chaddr: "02:00:00:00:00:01" } }
                - { ip: 10.0.2.50, options: { values: {} }, match: { chaddr: "02:00:00:00:00:02" } }
                - { ip: 10.0.2.51, options: { values: {} },
                    match: { options: { values: { 12: { type: str, value: two } } } } }
"#,
        )
        .unwrap();
        let net = cfg.network([10, 0, 1, 1]).unwrap();
        let reserved: Vec<_> = net.get_reservations().map(Reserved::ip).collect();
        assert_eq!(reserved, [Ipv4Addr::new(10, 0, 1, 50)]);
        assert!(!net.is_reserved([10, 0, 2, 50].into()));
        let mac = |last| MacAddr::new(2, 0, 0, 0, 0, last);
        assert!(net.get_reserved_mac(mac(1), None).is_some());
        assert_eq!(net.get_reserved_mac(mac(2), None), None);
        assert_eq!(net.ranges().len(), 1);
    }

    /// An empty option 61 is as good as none.
    #[test]
    fn empty_client_identifier_does_not_count() {
        let mut cfg = Config::default();
        let mut msg = Message::default();
        msg.set_chaddr(&[2, 0, 0, 0, 0, 1]);
        let mut set = |id: &[u8]| {
            msg.opts_mut()
                .insert(DhcpOption::ClientIdentifier(id.to_vec()));
            msg.clone()
        };
        let (empty, full) = (set(&[]), set(&[0, 1]));
        assert_eq!(cfg.client_id(&empty)[..], [2, 0, 0, 0, 0, 1]);
        assert_eq!(cfg.client_identifier(&empty), None);
        assert_eq!(cfg.client_id(&full)[..], [0, 1]);
        assert_eq!(cfg.client_identifier(&full), Some(&[0, 1][..]));
        cfg.chaddr_only = true;
        assert_eq!(cfg.client_id(&full)[..], [2, 0, 0, 0, 0, 1]);
        assert_eq!(cfg.client_identifier(&full), None);
    }

    #[test]
    fn test_global_and_policy_opts() {
        use dora_core::dhcproto::v4::{DhcpOption as O, OptionCode as C};
        let cfg = Config::new(POLICIES_YAML).unwrap();

        // network 10.0.0.0/24 references policy `corp` and sets network `routers`.
        // first range only sets subnet_mask, so it inherits the rest.
        let r = cfg
            .range([10, 0, 0, 1], [10, 0, 0, 120], None)
            .expect("range 10.0.0.100-200");
        // own option
        assert_eq!(
            r.opts().get(C::SubnetMask),
            Some(&O::SubnetMask([255, 255, 255, 0].into()))
        );
        // network-level option
        assert_eq!(
            r.opts().get(C::Router),
            Some(&O::Router(vec![[10, 0, 0, 1].into()]))
        );
        // from the `corp` policy (overrides global dns), not global 9.9.9.9
        assert_eq!(
            r.opts().get(C::DomainNameServer),
            Some(&O::DomainNameServer(vec![
                [10, 0, 0, 53].into(),
                [10, 0, 0, 54].into()
            ]))
        );
        // domain_name comes from the policy too (present)
        assert!(r.opts().get(C::DomainName).is_some());

        // second range overrides dns with its own value
        let r2 = cfg
            .range([10, 0, 0, 1], [10, 0, 0, 220], None)
            .expect("range 10.0.0.201-250");
        assert_eq!(
            r2.opts().get(C::DomainNameServer),
            Some(&O::DomainNameServer(vec![[10, 0, 0, 99].into()]))
        );
        // still inherits network routers
        assert_eq!(
            r2.opts().get(C::Router),
            Some(&O::Router(vec![[10, 0, 0, 1].into()]))
        );

        // network 10.0.1.0/24 has no policy/options: falls through to global dns
        let r3 = cfg
            .range([10, 0, 1, 1], [10, 0, 1, 120], None)
            .expect("range 10.0.1.100-200");
        assert_eq!(
            r3.opts().get(C::DomainNameServer),
            Some(&O::DomainNameServer(vec![[9, 9, 9, 9].into()]))
        );
        // global domain_name is present here (no more-specific override)
        assert!(r3.opts().get(C::DomainName).is_some());

        // and the network itself has them, for answers without a range
        let net = cfg.network([10, 0, 1, 1]).expect("network 10.0.1.0/24");
        assert_eq!(
            net.opts().get(C::DomainNameServer),
            Some(&O::DomainNameServer(vec![[9, 9, 9, 9].into()]))
        );
    }

    #[test]
    fn test_unknown_policy_errors() {
        let yaml = r#"
v4:
    policies:
        known:
            values: {}
    networks:
        10.0.0.0/24:
            policy: does-not-exist
            ranges:
                - start: 10.0.0.100
                  end: 10.0.0.200
                  config:
                      lease_time:
                          default: 3600
                  options:
                      values: {}
"#;
        let err = Config::new(yaml).expect_err("unknown policy must fail");
        assert!(
            format!("{err:#}").contains("unknown policy"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn test_reserved_address_is_not_in_range() {
        let cfg = Config::new(include_str!("../../../../example.yaml")).unwrap();
        let mut overlaps = 0;
        for net in cfg.networks().values() {
            for res in net.get_reservations() {
                assert!(net.is_reserved(res.ip()));
                assert!(!net.in_range(res.ip()));
                overlaps += net
                    .ranges()
                    .iter()
                    .filter(|r| r.addrs().contains(&res.ip()))
                    .count();
            }
        }
        assert!(overlaps > 0, "the example has a reservation inside a range");
    }

    #[test]
    fn test_circular() {
        let cfg = Config::new(CIRC_YAML);
        assert_eq!(
            format!("{}", cfg.err().unwrap().source().unwrap()),
            "cycle detected in dependency map"
        );
    }

    #[test]
    fn test_range_class() {
        let range = NetRange {
            addrs: Ipv4Addr::new(192, 168, 0, 1)..=Ipv4Addr::new(192, 168, 0, 100),
            lease: LeaseTime {
                default: Duration::from_secs(5),
                min: Duration::from_secs(3),
                max: Duration::from_secs(10),
            },
            opts: DhcpOptions::new(),
            exclude: HashSet::new(),
            class: Some("foo".to_owned()),
        };
        // class matches
        assert!(range.match_class(Some(&["foo".to_owned()])));
        // wrong class means no match
        assert!(!range.match_class(Some(&["bar".to_owned()])));
        // must have class to match
        assert!(!range.match_class(None));

        let range = NetRange {
            addrs: Ipv4Addr::new(192, 168, 0, 1)..=Ipv4Addr::new(192, 168, 0, 100),
            lease: LeaseTime {
                default: Duration::from_secs(5),
                min: Duration::from_secs(3),
                max: Duration::from_secs(10),
            },
            opts: DhcpOptions::new(),
            exclude: HashSet::new(),
            class: None,
        };
        // no classes to match -> true
        assert!(range.match_class(None));
        // matched classes -> true
        assert!(range.match_class(Some(&["bar".to_owned()])));
    }

    #[test]
    fn test_class_find() {
        // has class `my_class` set to assert "pkt4.mac == 0xDEADBEEF"
        let cfg = Config::new(SAMPLE_YAML).unwrap();
        // test a range decoded properly
        let mut msg = v4::Message::default();
        msg.set_chaddr(&hex::decode("DEADBEEF").unwrap());
        msg.opts_mut()
            .insert(v4::DhcpOption::MessageType(v4::MessageType::Discover));
        // get matching classes
        // TODO: what should we do if there is an error processing client classes?
        let matched = cfg
            .eval_client_classes(&msg, PacketDetails::default())
            .unwrap()
            .ok();
        assert_eq!(
            matched
                .as_deref()
                .unwrap()
                .iter()
                .collect::<std::collections::HashSet<_>>(),
            ["my_class".to_owned(), "ALL".to_owned()]
                .iter()
                .collect::<std::collections::HashSet<_>>()
        );
        let net = cfg
            .range([10, 0, 0, 1], [10, 0, 0, 100], matched.as_deref())
            .unwrap();

        assert_eq!(net.class, Some("my_class".to_owned()));

        // gets 'unclassified' second range
        let net = cfg.range([10, 0, 0, 1], [10, 0, 1, 100], None).unwrap();

        assert_eq!(net.class, None);

        // a_class matches on 'hostname'
        msg.opts_mut()
            .insert(DhcpOption::Hostname(b"hostname".to_vec()));

        let matched = cfg
            .eval_client_classes(&msg, PacketDetails::default())
            .unwrap()
            .ok();
        // if a_class matches, other classes using `member` will eval to true also
        assert_eq!(
            matched
                .unwrap()
                .into_iter()
                .collect::<std::collections::HashSet<_>>(),
            [
                "my_class", "a_class", "d_class", "b_class", "c_class", "ALL"
            ]
            .into_iter()
            .map(|s| s.to_owned())
            .collect::<std::collections::HashSet<_>>()
        );
    }

    #[test]
    fn test_range_lease_time() {
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 0, 1)..=Ipv4Addr::new(192, 168, 0, 100),
            LeaseTime {
                default: Duration::from_secs(5),
                min: Duration::from_secs(3),
                max: Duration::from_secs(10),
            },
        );

        // selects max
        let (lease, renew, rebind) = range.lease().determine_lease(Some(Duration::from_secs(11)));
        assert_eq!(lease.as_secs(), 10);
        assert_eq!(renew.as_secs(), 5);
        assert_eq!(rebind.as_secs(), (10 * 7 / 8));
        // selects min
        let (lease, renew, rebind) = range.lease().determine_lease(Some(Duration::from_secs(2)));
        assert_eq!(lease.as_secs(), 3);
        assert_eq!(renew.as_secs(), 3 / 2);
        assert_eq!(rebind.as_secs(), (3 * 7 / 8));
        // select default
        let (lease, renew, rebind) = range.lease().determine_lease(None);
        assert_eq!(lease.as_secs(), 5);
        assert_eq!(renew.as_secs(), 5 / 2);
        assert_eq!(rebind.as_secs(), (5 * 7 / 8));
    }

    #[test]
    fn test_range_iter_exclude() {
        let range = NetRange {
            addrs: Ipv4Addr::new(192, 168, 0, 1)..=Ipv4Addr::new(192, 168, 0, 100),
            lease: LeaseTime {
                default: Duration::from_secs(5),
                min: Duration::from_secs(3),
                max: Duration::from_secs(10),
            },
            exclude: HashSet::from([
                [192, 168, 0, 1].into(),
                [192, 168, 0, 2].into(),
                [192, 168, 0, 3].into(),
                [192, 168, 0, 4].into(),
            ]),
            opts: DhcpOptions::default(),
            class: None,
        };
        // excluded causes us to skip 1-4
        assert!(range.iter().eq(Ipv4AddrRange::new(
            [192, 168, 0, 5].into(),
            [192, 168, 0, 100].into(),
        )));
        assert_eq!(range.total_addrs(), 100 - 4);
    }

    #[test]
    fn test_big_range() {
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 0, 0)..=Ipv4Addr::new(192, 168, 3, 255),
            LeaseTime {
                default: Duration::from_secs(5),
                min: Duration::from_secs(3),
                max: Duration::from_secs(10),
            },
        );
        assert_eq!(range.iter().count(), 256 * 4);
        assert_eq!(range.total_addrs(), 256 * 4);
    }

    #[test]
    fn test_reserved_opt() {
        let res = Reserved {
            ip: [192, 168, 0, 120].into(),
            lease: LeaseTime {
                default: Duration::from_secs(5),
                min: Duration::from_secs(3),
                max: Duration::from_secs(10),
            },
            opts: DhcpOptions::default(),
            class: None,
            // condition not used for test logic. in reality it should match the key
            // of reserved_opts or reserved_mac
            condition: Condition::Options(Options {
                values: Opts(DhcpOptions::new()),
            }),
        };
        // another value just to make sure we select the right one
        let mut another = res.clone();
        another.ip = [192, 168, 0, 130].into();

        let mut reserved_opts = ReservedOpts::default();
        reserved_opts.insert(DhcpOption::DomainNameServer(vec![[8, 8, 8, 8].into()]), res);
        reserved_opts.insert(DhcpOption::NisDomain(b"testdomain.com.".to_vec()), another);
        let net = Network {
            subnet: "192.168.0.0/24".parse().unwrap(),
            reserved_opts,
            ..Default::default()
        };
        // now test we can match on 8.8.8.8
        let res = net
            .get_reserved_opt(&DhcpOption::DomainNameServer(vec![[8, 8, 8, 8].into()]))
            .unwrap();
        assert_eq!(res.ip, Ipv4Addr::new(192, 168, 0, 120));
    }

    #[test]
    fn two_config_reservations_on_one_option_code() {
        let cfg = Config::new(
            r#"
v4:
  networks:
    10.0.1.0/24:
      reservations:
        - { ip: 10.0.1.51, config: { lease_time: { default: 60 } }, options: { values: {} },
            match: { options: { values: { 12: { type: str, value: one } } } } }
        - { ip: 10.0.1.52, config: { lease_time: { default: 60 } }, options: { values: {} },
            match: { options: { values: { 12: { type: str, value: two } } } } }
"#,
        )
        .unwrap();
        let net = cfg.network([10, 0, 1, 1]).unwrap();
        let mask = DhcpOption::SubnetMask([255, 255, 255, 0].into());
        for (name, ip) in [("one", [10, 0, 1, 51]), ("two", [10, 0, 1, 52])] {
            let opts = DhcpOptions::from_iter([DhcpOption::Hostname(name.into())]);
            let res = net.search_reserved_opt(&opts, None).unwrap();
            assert_eq!(res.ip(), Ipv4Addr::from(ip));
            assert_eq!(res.opts().get(OptionCode::SubnetMask), Some(&mask));
        }
        assert_eq!(net.get_reservations().count(), 2);
    }

    /// RFC 2131 §4.1: any address of the server identifies it
    #[test]
    fn every_own_address_is_a_server_id() {
        let mut cfg = Config::new(
            r#"
v4:
  networks:
    10.0.1.0/24: { server_id: 10.0.1.9 }
    10.0.2.0/24: {}
"#,
        )
        .unwrap();
        let int = |index, ips: &[&str]| NetworkInterface {
            name: format!("eth{index}"),
            description: String::new(),
            index,
            mac: None,
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            flags: 0,
        };
        cfg.interfaces = vec![
            int(1, &["10.0.1.1/24", "10.0.3.1/24"]),
            int(2, &["10.0.2.1/24", "2001:db8::1/64"]),
        ];
        for own in [[10, 0, 1, 1], [10, 0, 3, 1], [10, 0, 2, 1], [10, 0, 1, 9]] {
            assert!(cfg.is_server_id(own.into()), "{own:?}");
        }
        for foreign in [[10, 0, 1, 2], [10, 0, 2, 9], [0, 0, 0, 0]] {
            assert!(!cfg.is_server_id(foreign.into()), "{foreign:?}");
        }
    }

    /// Off by default (RFC 3011 §6), and only for a requester that has an address.
    #[test]
    fn requesters_that_may_select_a_subnet() {
        let parse = |key: &str| Config::new(format!("v4:\n    networks: {{}}\n{key}"));
        for (key, giaddr, allowed) in [
            ("", [10, 0, 0, 1], false),
            ("[]", [10, 0, 0, 1], false),
            ("[10.0.0.1/32]", [10, 0, 0, 1], true),
            ("[10.0.0.1/32]", [10, 0, 0, 2], false),
            ("[10.0.0.1/32, 10.1.0.0/24]", [10, 1, 0, 9], true),
            ("[0.0.0.0/0]", [10, 0, 0, 1], true),
            ("[0.0.0.0/0]", [0, 0, 0, 0], false),
            ("[0.0.0.0/32]", [0, 0, 0, 0], false),
        ] {
            let line = match key {
                "" => String::new(),
                key => format!("    subnet_selection_from: {key}\n"),
            };
            let cfg = parse(&line).unwrap();
            let got = cfg.allows_subnet_selection(giaddr.into());
            assert_eq!(got, allowed, "{key:?} {giaddr:?}");
        }
        for invalid in [
            "[10.0.0.0/33]",
            "[relay]",
            "[\"2001:db8::/32\"]",
            "10.0.0.1/32",
        ] {
            let cfg = parse(&format!("    subnet_selection_from: {invalid}\n"));
            assert!(cfg.is_err(), "{invalid}");
        }
        // the sample has the key as well
        let cfg = Config::new(V4_JSON).unwrap();
        assert!(cfg.allows_subnet_selection([192, 0, 2, 1].into()));
        assert!(!cfg.allows_subnet_selection([192, 0, 2, 2].into()));
    }

    /// A key with nothing after it is an empty list, which allows nobody. `null` is an
    /// error.
    #[test]
    fn subnet_selection_from_without_a_list() {
        let parse = |value: &str| {
            let key = format!("subnet_selection_from:{value}");
            Config::new(format!("v4:\n    networks: {{}}\n    {key}\n"))
        };
        let cfg = parse("").unwrap();
        assert!(!cfg.allows_subnet_selection([10, 0, 0, 1].into()));
        for value in [" null", " ~"] {
            assert!(parse(value).is_err(), "{value:?}");
        }
    }

    /// The networks that any address of the interface belongs to are on its link.
    #[test]
    fn networks_on_the_link_of_an_interface() {
        let mut cfg = Config::new(
            "
v4:
  networks:
    10.0.0.0/8: {}
    10.0.1.0/24: {}
    10.0.2.0/24: {}
    10.0.3.0/24: {}
    10.0.4.0/24: {}
",
        )
        .unwrap();
        let int = |index, ips: &[&str]| NetworkInterface {
            name: format!("eth{index}"),
            description: String::new(),
            index,
            mac: None,
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            flags: 0,
        };
        cfg.interfaces = vec![
            // a second address, and one without its network
            int(1, &["2001:db8::1/64", "10.0.1.1/24", "10.0.2.1/24"]),
            int(2, &["10.0.3.1/32"]),
            // the mask covers networks that this interface has no address in
            int(3, &["10.9.0.1/8"]),
            int(4, &["2001:db8::2/64"]),
        ];
        for (iface, on_link) in [
            (1, &["10.0.1.0/24", "10.0.2.0/24"][..]),
            (2, &["10.0.3.0/24"]),
            (3, &["10.0.0.0/8"]),
            (4, &[]),
            // no such interface
            (5, &[]),
        ] {
            for (subnet, network) in cfg.networks() {
                let expected = on_link.contains(&subnet.to_string().as_str());
                assert_eq!(cfg.is_on_link(iface, network), expected, "{iface} {subnet}");
            }
        }
    }

    #[test]
    fn cache_threshold_is_a_percentage() {
        for (percent, expected) in [(0, None), (1, Some(1)), (100, Some(100))] {
            assert_eq!(cache_threshold(percent).unwrap(), expected);
        }
        assert!(cache_threshold(101).is_err());
    }

    /// No message leads to a client identifier that is also a key of a reservation.
    #[test]
    fn lease_key_is_no_client_id() {
        let cfg = Config::new(
            r#"
v4:
  networks:
    10.0.1.0/24:
      reservations:
        - { ip: 10.0.1.51, config: { lease_time: { default: 60 } }, options: { values: {} },
            match: { options: { values: { 82: { type: hex, value: "01026869" } } } } }
        - { ip: 10.0.1.52, config: { lease_time: { default: 60 } }, options: { values: {} },
            match: { options: { values: { 12: { type: str, value: two } } } } }
        - { ip: 10.0.1.53, config: { lease_time: { default: 60 } }, options: { values: {} },
            match: { chaddr: "02:00:00:00:00:01" } }
        - { ip: 10.0.1.54, config: { lease_time: { default: 60 } }, options: { values: {} },
            match: { options: { values: { 61: { type: hex, value: "00aabbcc" } } } } }
        - { ip: 10.0.1.55, config: { lease_time: { default: 60 } }, options: { values: {} },
            class: fleet, match: { chaddr: "02:00:00:00:00:02" } }
"#,
        )
        .unwrap();
        let net = cfg.network([10, 0, 1, 1]).unwrap();
        let find = |last| {
            net.get_reservations()
                .find(|res| res.ip() == Ipv4Addr::new(10, 0, 1, last))
                .unwrap()
        };
        let chaddr = [2, 0, 0, 0, 0, 1];
        let id = [0, b'o', b's'];
        let key = find(51).lease_key(&chaddr, &id);
        assert_eq!(
            key,
            [RESERVED_KEY, &[0, 3], &id[..], &[82, 4, 1, 2, b'h', b'i']].concat()
        );
        assert_eq!(find(51).relay_key(&id).as_ref(), Some(&key));
        assert_eq!(find(51).relay_key(&[]), None);
        // a hardware address, for all clients that have it
        assert_eq!(
            find(53).lease_key(&chaddr, &id),
            [RESERVED_KEY, &[0, 6], &chaddr[..]].concat()
        );
        // all others are for one client
        for last in [52, 54, 55] {
            assert_eq!(find(last).lease_key(&chaddr, &id), id);
            assert_eq!(find(last).relay_key(&id), None);
        }

        // hardware addresses have 16 bytes at most
        const { assert!(RESERVED_KEY.len() > 16) };
        let mut msg = Message::default();
        msg.set_chaddr(&chaddr);
        msg.opts_mut()
            .insert(DhcpOption::ClientIdentifier(key.clone()));
        assert_eq!(cfg.client_id(&msg)[..], [&[0], &key[..]].concat());
    }

    /// RFC 2131 §4.3.1: the subnet of an address is the most specific network, the
    /// same one after every start.
    #[test]
    fn network_is_the_most_specific_one() {
        // a new map has a new order
        for _ in 0..32 {
            let cfg = Config::new(
                "
v4:
    networks:
        10.0.0.0/8: {}
        10.0.0.0/16: {}
        10.0.5.0/24: {}
        10.0.5.128/25: {}
        10.0.6.0/24: {}
        10.0.6.5/24: {}
",
            )
            .unwrap();
            for (ip, expected) in [
                ([10, 1, 0, 1], "10.0.0.0/8"),
                ([10, 0, 1, 1], "10.0.0.0/16"),
                ([10, 0, 5, 1], "10.0.5.0/24"),
                ([10, 0, 5, 200], "10.0.5.128/25"),
                // one network under two keys
                ([10, 0, 6, 1], "10.0.6.5/24"),
            ] {
                let net = cfg.network(ip).unwrap();
                assert_eq!(net.full_subnet().to_string(), expected);
                for other in cfg.networks().values() {
                    let same_prefix = other.full_subnet().trunc() == net.full_subnet().trunc();
                    assert_eq!(other.owns(ip.into()), same_prefix, "{other:?}");
                }
            }
            assert_eq!(cfg.network([11, 0, 0, 1]), None);
        }
    }

    /// Many keys for one network share one list, which has only the networks
    /// directly nested in it.
    #[test]
    fn nested_networks_are_stored_once() {
        let net = |addr: [u8; 4], len| Ipv4Net::new(addr.into(), len).unwrap();
        let mut networks = HashMap::new();
        for i in 0..5_000u16 {
            let [hi, lo] = i.to_be_bytes();
            networks.insert(net([10, hi, lo, 1], 8), Network::default());
            networks.insert(net([10, hi, lo, 0], 24), Network::default());
            networks.insert(net([10, hi, lo, 9], 32), Network::default());
        }
        set_nested(&mut networks);
        let first = networks[&net([10, 0, 0, 1], 8)].nested.clone();
        assert_eq!(first.len(), 5_000);
        assert!(first.is_sorted());
        for (subnet, network) in &networks {
            match subnet.prefix_len() {
                8 => assert!(Arc::ptr_eq(&network.nested, &first)),
                24 => assert_eq!(network.nested.len(), 1),
                _ => assert!(network.nested.is_empty()),
            }
        }
    }

    /// The addresses that are warned about: configured in one network, but part of
    /// another one that is nested in it.
    #[test]
    fn addresses_of_a_nested_network_are_found() {
        let first_not_owned = |ranges: &str, reserved: &str| {
            let cfg = Config::new(format!(
                "
v4:
    networks:
        10.0.5.0/24: {{}}
        10.0.7.0/30: {{}}
        10.0.0.0/16:
            ranges: [{ranges}]
            reservations: [{reserved}]
"
            ))
            .unwrap();
            let net = cfg.network([10, 0, 0, 1]).unwrap();
            net.first_not_owned().map(|ip| ip.to_string())
        };
        let range = |start: &str, end: &str, except: &str| {
            format!(
                "{{ start: {start}, end: {end}, except: [{except}], options: {{ values: {{}} }} }}"
            )
        };
        let reserved = |ip: &str| {
            format!(
                "{{ ip: {ip}, match: {{ chaddr: 'aa:bb:cc:dd:ee:ff' }}, options: {{ values: {{}} }} }}"
            )
        };
        let nested = "10.0.7.0, 10.0.7.1, 10.0.7.2, 10.0.7.3";
        for (ranges, reservations, expected) in [
            (String::new(), String::new(), None),
            (
                range("10.0.1.0", "10.0.4.255", ""),
                reserved("10.0.6.1"),
                None,
            ),
            // not in this network, but not in a nested one either
            (String::new(), reserved("10.1.5.1"), None),
            (String::new(), reserved("10.0.5.9"), Some("10.0.5.9")),
            (
                range("10.0.4.0", "10.0.5.0", ""),
                String::new(),
                Some("10.0.5.0"),
            ),
            (
                range("10.0.5.7", "10.0.5.9", ""),
                String::new(),
                Some("10.0.5.7"),
            ),
            (
                range("10.0.6.0", "10.0.8.0", ""),
                String::new(),
                Some("10.0.7.0"),
            ),
            // the nested network is left out of the range
            (range("10.0.6.0", "10.0.8.0", nested), String::new(), None),
        ] {
            let found = first_not_owned(&ranges, &reservations);
            assert_eq!(found.as_deref(), expected, "{ranges} {reservations}");
        }
    }
}
