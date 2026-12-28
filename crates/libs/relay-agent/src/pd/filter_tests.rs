use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

use ipnet::Ipv6Net;

use super::{
    super::store::tests::Dir, Entry, FEW, Installed, Links, MAX_KNOWN, ONE_IN, Outline, Settings,
    State, Wanted, found,
};
use crate::{
    config::{
        AllowedPrefix, ClientPrefixDelegation, MAX_BINDINGS, NextHopChange, PrefixDelegation, V6,
    },
    iface::{AddressV6, Interface},
    link_layer::Mac,
};

const MAC: Mac = [2, 0, 0, 0, 0, 0xa];
const SECOND: Duration = Duration::from_secs(1);

fn net(text: &str) -> Ipv6Net {
    text.parse().unwrap()
}

/// The first two interfaces have prefixes of 48 and 56 bits, the third has none.
fn config(ingress_filter: bool, loop_filter: bool) -> V6 {
    let mut config = crate::v6::tests::config();
    let mut third = config.client_interfaces[0].clone();
    third.name = "eth9".to_owned();
    config.client_interfaces.truncate(2);
    for (i, client) in config.client_interfaces.iter_mut().enumerate() {
        client.name = format!("eth{}", i + 1);
        let allowed = |length| AllowedPrefix {
            prefix: net(&format!("2001:db8:{}000::/36", 4 + i)),
            min_length: length,
            max_length: length,
        };
        client.prefix_delegation = Some(ClientPrefixDelegation {
            allowed: vec![allowed(48), allowed(56)],
            max_bindings: 1000,
            max_bindings_per_client: 100,
            allowed_sources: match i {
                0 => vec![net("2001:db8:7::/48"), net("2001:db8:1:0:1::/80")],
                _ => vec![],
            },
        });
    }
    config.client_interfaces.push(third);
    config.prefix_delegation = Some(PrefixDelegation {
        state_file: "/nowhere/bindings.json".into(),
        control_socket: "/nowhere/control.sock".into(),
        max_bindings: 1000,
        next_hop_change: NextHopChange::Probe,
        routes: None,
        ingress_filter,
        loop_filter,
        loop_filter_exclude: vec![net("2001:db8:4000:1::/64"), net("2001:db8:4000::/48")],
    });
    config
}

fn iface(name: &str, addresses: &[&str]) -> Interface {
    let v6 = addresses.iter().map(|address| AddressV6 {
        net: net(address),
        flags: 0,
    });
    Interface {
        name: name.to_owned(),
        index: 3,
        loopback: false,
        ethernet: name != "eth2",
        point_to_point: name == "eth2",
        v4: vec![],
        v6: v6.collect(),
        mtu: None,
    }
}

fn host() -> [Interface; 3] {
    [
        iface(
            "eth1",
            &["fe80::1/64", "2001:db8:1::1/64", "2001:db8:1::2/64"],
        ),
        iface("eth2", &["fe80::1/64", "2001:db8:2::1/128"]),
        iface("eth9", &["2001:db8:3::1/64"]),
    ]
}

struct Test {
    settings: Settings,
    now: Instant,
    wanted: Wanted,
    installed: Installed,
}

impl Test {
    fn new(ingress: bool, loops: bool) -> Self {
        let settings = Settings::new(&config(ingress, loops)).unwrap();
        let wanted = Wanted {
            links: settings.links(&host(), &Links::default()),
            entries: Arc::default(),
        };
        let now = Instant::now();
        let installed = settings.complete(&wanted, now).installed;
        Self {
            settings,
            now,
            wanted,
            installed,
        }
    }

    fn entry(&self, prefix: &str, client: usize, seconds: u64) -> Entry {
        Entry {
            prefix: net(prefix),
            client,
            next_hop: "fe80::1".parse().unwrap(),
            link_layer: Some(MAC),
            expires: Some(self.now + Duration::from_secs(seconds)),
        }
    }

    fn want(&mut self, entries: &[Entry]) {
        self.wanted.entries = entries.into();
    }

    /// The script for what changed, taken as run, and whether it is a whole table.
    fn change(&mut self) -> Option<(bool, String)> {
        let changes = self
            .settings
            .changes(&self.installed, &self.wanted, self.now);
        let update = changes?;
        self.installed = update.installed;
        Some((update.whole, update.script))
    }

    fn states(&self, entry: &Entry) -> (Option<State>, Option<State>) {
        self.settings.states(&self.installed, entry, self.now)
    }
}

#[test]
fn only_if_it_is_on() {
    assert!(Settings::new(&crate::v6::tests::config()).is_none());
    assert!(Settings::new(&config(false, false)).is_none());
    let settings = Settings::new(&config(true, false)).unwrap();
    assert_eq!(settings.names().collect::<Vec<_>>(), ["eth1", "eth2"]);
}

/// T-pd-filter: the exact script. The integration tests run such ones.
#[test]
fn the_whole_table() {
    let mut test = Test::new(true, true);
    let mut forever = test.entry("2001:db8:4000:100::/56", 0, 0);
    forever.expires = None;
    let mut unknown = test.entry("2001:db8:4000:200::/56", 0, 3600);
    unknown.link_layer = None;
    test.want(&[
        // the next two are in it
        test.entry("2001:db8:4000::/48", 0, 90_061),
        forever,
        unknown,
        test.entry("2001:db8:5000::/48", 1, u64::from(u32::MAX) - 1),
        // no such client
        test.entry("2001:db8:6000::/48", 3, 60),
        // over
        test.entry("2001:db8:4001::/48", 0, 0),
    ]);
    let update = test.settings.complete(&test.wanted, test.now);
    let expected = r#"add table inet dora_relay
delete table inet dora_relay
table inet dora_relay {
set clients { type ifname; }
set always { type ifname . ipv6_addr; flags interval; }
set exclude { type ipv6_addr; flags interval; }
set source_48 { type ifname . ipv6_addr; flags interval, timeout; }
set loop_48 { type ifname . ifname . ipv6_addr; flags interval, timeout; }
set loop_ether_48 { type ifname . ifname . ipv6_addr . ether_addr; flags interval, timeout; }
set source_56 { type ifname . ipv6_addr; flags interval, timeout; }
set loop_56 { type ifname . ifname . ipv6_addr; flags interval, timeout; }
set loop_ether_56 { type ifname . ifname . ipv6_addr . ether_addr; flags interval, timeout; }
chain loops {
ip6 daddr @exclude return
iifname . oifname . ip6 daddr @loop_48 counter drop
iifname . oifname . ip6 daddr . ether saddr @loop_ether_48 counter drop
iifname . oifname . ip6 daddr @loop_56 counter drop
iifname . oifname . ip6 daddr . ether saddr @loop_ether_56 counter drop
}
chain sources {
iifname . ip6 saddr @source_48 return
iifname . ip6 saddr @source_56 return
iifname . ip6 saddr @always return
counter drop
}
chain forward {
type filter hook forward priority filter - 10; policy accept;
meta nfproto ipv6 iifname @clients jump loops
meta nfproto ipv6 iifname @clients jump sources
}
}
add element inet dora_relay clients {
"eth1",
"eth2",
}
add element inet dora_relay always {
"eth1" . 2001:db8:1::/64,
"eth1" . 2001:db8:7::/48,
"eth2" . 2001:db8:2::1/128,
}
add element inet dora_relay exclude {
2001:db8:4000::/48,
}
add element inet dora_relay loop_48 {
"eth2" . "eth2" . 2001:db8:5000::/48 timeout 49710d6h28m14s,
}
add element inet dora_relay loop_ether_48 {
"eth1" . "eth1" . 2001:db8:4000::/48 . 02:00:00:00:00:0a timeout 1d1h1m1s,
}
add element inet dora_relay loop_ether_56 {
"eth1" . "eth1" . 2001:db8:4000:100::/56 . 02:00:00:00:00:0a,
}
add element inet dora_relay source_48 {
"eth1" . 2001:db8:4000::/48 timeout 1d1h1m1s,
"eth2" . 2001:db8:5000::/48 timeout 49710d6h28m14s,
}
add element inet dora_relay source_56 {
"eth1" . 2001:db8:4000:100::/56,
"eth1" . 2001:db8:4000:200::/56 timeout 0d1h0m0s,
}
"#;
    assert_eq!(update.script, expected);
    assert!(update.whole);
}

/// One filter alone has nothing of the other one.
#[test]
fn one_of_the_filters() {
    let active = Some(State::Active);
    for (ingress, there, missing, states) in [
        (true, "source", "loop", (active, None)),
        (false, "loop", "source", (None, active)),
    ] {
        let mut test = Test::new(ingress, !ingress);
        let entry = test.entry("2001:db8:4000::/48", 0, 60);
        test.want(&[entry]);
        let whole = test.settings.complete(&test.wanted, test.now).script;
        assert!(whole.contains(there) && !whole.contains(missing), "{whole}");
        assert_eq!(whole.contains("exclude"), !ingress, "{whole}");
        let (_, script) = test.change().unwrap();
        assert!(script.contains(there) && !script.contains(missing));
        assert_eq!(test.states(&entry), states);
    }
}

#[test]
fn only_what_changed() {
    let mut test = Test::new(true, true);
    assert!(test.change().is_none());
    let first = test.entry("2001:db8:4000::/48", 0, 60);
    let second = test.entry("2001:db8:5000::/56", 1, 60);
    test.want(&[first, second]);
    let pending = Some(State::Pending);
    assert_eq!(test.states(&first), (pending, pending));
    let expected = r#"add element inet dora_relay loop_56 {
"eth2" . "eth2" . 2001:db8:5000::/56 timeout 0d0h1m0s,
}
add element inet dora_relay loop_ether_48 {
"eth1" . "eth1" . 2001:db8:4000::/48 . 02:00:00:00:00:0a timeout 0d0h1m0s,
}
add element inet dora_relay source_48 {
"eth1" . 2001:db8:4000::/48 timeout 0d0h1m0s,
}
add element inet dora_relay source_56 {
"eth2" . 2001:db8:5000::/56 timeout 0d0h1m0s,
}
"#;
    assert_eq!(test.change(), Some((false, expected.to_owned())));
    assert!(test.change().is_none());
    let active = (Some(State::Active), Some(State::Active));
    assert_eq!(test.states(&first), active);

    // Renewed, with another link-layer address: the old entry goes, whether it is still there
    // or not. The second one was released.
    test.now += 30 * SECOND;
    let mut renewed = test.entry("2001:db8:4000::/48", 0, 60);
    renewed.link_layer = Some([2, 0, 0, 0, 0, 0xb]);
    test.want(&[renewed]);
    assert_eq!(test.states(&renewed).0, pending);
    let both = |set: &str, element: &str| {
        let set = format!("element inet dora_relay {set} {{\n{element},\n}}\n");
        format!("add {set}delete {set}")
    };
    let expected = [
        both("loop_56", r#""eth2" . "eth2" . 2001:db8:5000::/56"#),
        both(
            "loop_ether_48",
            r#""eth1" . "eth1" . 2001:db8:4000::/48 . 02:00:00:00:00:0a"#,
        ),
        both("source_48", r#""eth1" . 2001:db8:4000::/48"#),
        both("source_56", r#""eth2" . 2001:db8:5000::/56"#),
        r#"add element inet dora_relay loop_ether_48 {
"eth1" . "eth1" . 2001:db8:4000::/48 . 02:00:00:00:00:0b timeout 0d0h1m0s,
}
add element inet dora_relay source_48 {
"eth1" . 2001:db8:4000::/48 timeout 0d0h1m0s,
}
"#
        .to_owned(),
    ];
    assert_eq!(test.change(), Some((false, expected.concat())));
    assert_eq!(test.states(&renewed), active);
}

/// The kernel ends an entry by itself, so that needs no script. For a while it may still have
/// it, and then a new one for the same prefix has to replace it.
#[test]
fn after_the_end() {
    let mut test = Test::new(true, false);
    let entry = test.entry("2001:db8:4000::/48", 0, 60);
    test.want(&[entry]);
    test.change().unwrap();
    // less than a second is left
    test.now += 59 * SECOND + SECOND / 2;
    test.want(&[]);
    assert!(test.change().is_none());
    test.now += SECOND;
    assert_eq!(test.states(&entry).0, Some(State::Pending));
    // not even if it isn't known yet that it is over
    test.installed = Test::new(true, false).installed;
    test.want(&[entry]);
    assert!(test.change().is_none());
    let mut test = Test::new(true, false);
    test.want(&[test.entry("2001:db8:4000::/48", 0, 60)]);
    test.change().unwrap();
    test.now += 60 * SECOND + SECOND / 2;
    let other = test.entry("2001:db8:4001::/48", 0, 6000);
    test.want(&[other]);
    test.change().unwrap();
    let again = test.entry("2001:db8:4000::/48", 0, 2);
    test.want(&[other, again]);
    let (_, script) = test.change().unwrap();
    assert_eq!(script.matches("delete element").count(), 1, "{script}");
    // a minute after the end nothing is left of it
    test.now += 63 * SECOND;
    let third = test.entry("2001:db8:4003::/48", 0, 6000);
    test.want(&[other, third]);
    test.change().unwrap();
    let again = test.entry("2001:db8:4000::/48", 0, 60);
    test.want(&[other, third, again]);
    let (_, script) = test.change().unwrap();
    assert!(!script.contains("delete"), "{script}");
}

/// Many changes cost more than a new table.
#[test]
fn many_changes() {
    let mut test = Test::new(true, false);
    let entries = |test: &Test, count: usize| -> Vec<_> {
        let prefix =
            |i: usize| format!("2001:db8:{:x}:{:x}::/56", 0x4000 + (i >> 8), (i & 255) << 8);
        (0..count).map(|i| test.entry(&prefix(i), 0, 60)).collect()
    };
    for (count, whole) in [(FEW, false), (2 * FEW + 1, true), (5000, true)] {
        let all = entries(&test, count);
        test.want(&all);
        assert_eq!(test.change().unwrap().0, whole, "{count}");
    }
    // of a full table a part
    for (count, whole) in [(5000 / ONE_IN, false), (5000 / ONE_IN + 1, true)] {
        let mut some = entries(&test, 5000);
        for entry in &mut some[..count] {
            entry.expires = Some(test.now + 90 * SECOND);
        }
        test.want(&some);
        assert_eq!(test.change().unwrap().0, whole, "{count}");
        let all = entries(&test, 5000);
        test.want(&all);
        test.change().unwrap();
    }
}

/// What has ended is known for a while, but doesn't make other changes seem few, and doesn't
/// pile up.
#[test]
fn many_that_have_ended() {
    let mut test = Test::new(true, false);
    let entries = |test: &Test, range: std::ops::Range<usize>, seconds| -> Vec<_> {
        let prefix = |i: usize| {
            let (high, low) = (0x4000 + (i >> 8), (i & 255) << 8);
            format!("2001:db8:{high:x}:{low:x}::/56")
        };
        range.map(|i| test.entry(&prefix(i), 0, seconds)).collect()
    };
    let limit = 1000 / ONE_IN;
    let stay = entries(&test, 0..1000, 6000);
    test.want(&[&stay[..], &entries(&test, 1000..2000, 2)].concat());
    test.change().unwrap();
    test.now += 3 * SECOND;
    for (count, whole) in [(FEW.max(limit), false), (FEW.max(limit) + 1, true)] {
        let mut some = stay.clone();
        for entry in &mut some[..count] {
            entry.expires = Some(test.now + 90 * SECOND);
        }
        test.want(&some);
        let update = test
            .settings
            .changes(&test.installed, &test.wanted, test.now);
        assert_eq!(update.unwrap().whole, whole, "{count}");
    }

    // each second 900 that end soon
    let stay = entries(&test, 0..MAX_BINDINGS - 1384, 6000);
    let mut known = 0;
    let mut wholes = 0;
    for turn in 0..30 {
        let first = MAX_BINDINGS + turn * 900;
        let short = entries(&test, first..first + 900, 1);
        test.want(&[&stay[..], &short].concat());
        wholes += usize::from(test.change().unwrap().0);
        known = known.max(test.installed.elements.len());
        test.now += SECOND;
    }
    assert!(known > MAX_BINDINGS && known <= MAX_KNOWN, "{known}");
    // at first, and after 18 times 900 more than fit
    assert_eq!(wholes, 2);
}

/// Each warning with what is needed for it, and without a part of that.
#[test]
fn settings_of_the_host() {
    const BRIDGE_NF: &str = "proc/sys/net/bridge/bridge-nf-call-ip6tables";
    const ACCEPT_RA: &str = "proc/sys/net/ipv6/conf/eth1/accept_ra";
    let bridge = "sys/class/net/eth1/bridge/nf_call_ip6tables";
    let ingress = Settings::new(&config(true, false)).unwrap();
    let loops = Settings::new(&config(false, true)).unwrap();
    for (i, (files, by_ingress, by_loops)) in [
        (&[][..], "", ""),
        (&[(ACCEPT_RA, "2\n")], "accept_ra is 2 on eth1", ""),
        (&[(ACCEPT_RA, "1\n")], "", ""),
        (&[(BRIDGE_NF, "1\n")], "", ""),
        (&[(BRIDGE_NF, "0\n"), (bridge, "0\n")], "", ""),
        (
            &[(BRIDGE_NF, "1\n"), (bridge, "0\n")],
            "eth1 is a bridge",
            "eth1 is a bridge",
        ),
        (
            &[(BRIDGE_NF, "0\n"), (bridge, "1\n")],
            "eth1 is a bridge",
            "eth1 is a bridge",
        ),
        (
            &[("sys/class/net/eth2/master", "")],
            "eth2 belongs to",
            "eth2 belongs to",
        ),
        // nothing is filtered there
        (&[("sys/class/net/eth9/master", "")], "", ""),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = Dir::new(&format!("host-{i}"));
        for (path, text) in files {
            let path = dir.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        for (settings, expected) in [(&ingress, by_ingress), (&loops, by_loops)] {
            let warnings = settings.host_warnings(&dir.0);
            let count = usize::from(!expected.is_empty());
            assert_eq!(warnings.len(), count, "{warnings:?}");
            assert!(warnings.concat().contains(expected), "{warnings:?}");
        }
    }
}

/// Something that can't be read, here a directory, is no reason to fail, nor a warning.
#[test]
fn settings_that_cannot_be_read() {
    let settings = Settings::new(&config(true, true)).unwrap();
    let dir = Dir::new("host-unreadable");
    fs::create_dir_all(dir.0.join("proc/sys/net/ipv6/conf/eth1/accept_ra")).unwrap();
    assert!(settings.host_warnings(&dir.0).is_empty());
    let missing = dir.0.join("missing");
    assert_eq!(found(&missing, fs::read_to_string(&missing)), None);
    fs::write(&missing, "1").unwrap();
    let text = found(&missing, fs::read_to_string(&missing));
    assert_eq!(text.as_deref(), Some("1"));
}

/// What `nft` lists for our table is known as ours, and nothing else is.
#[test]
fn ours_or_not() {
    let test = Test::new(true, false);
    let script = test.settings.complete(&test.wanted, test.now).script;
    let ours = Outline::of(&script);
    let listing = "\
table inet dora_relay { # handle 7
	set clients { # handle 1
		type ifname
	}

	set always { # handle 2
		type ifname . ipv6_addr
		flags interval
	}

	set source_48 { # handle 3
		type ifname . ipv6_addr
		flags interval,timeout
	}

	set source_56 { # handle 4
		type ifname . ipv6_addr
		flags interval,timeout
	}

	chain sources { # handle 5
		iifname . ip6 saddr @source_48 return # handle 7
		iifname . ip6 saddr @source_56 return # handle 8
		iifname . ip6 saddr @always return # handle 9
		counter drop # handle 10
	}

	chain forward { # handle 6
		type filter hook forward priority filter - 10; policy accept;
		meta nfproto ipv6 iifname @clients jump sources # handle 11
	}
}
";
    assert_eq!(Outline::of(listing), ours);
    let boot = "\
	chain boot { # handle 12
		type filter hook forward priority filter; policy accept;
		meta nfproto ipv6 iifname { \"eth1\", \"eth2\" } counter drop # handle 14
	}
";
    let end = "}\n";
    let whole = listing.strip_suffix(end).unwrap();
    let rule = "		counter drop # handle 10\n";
    let first = "dora_relay { # handle 7\n";
    let foreign = [
        // the firewall of docs/relay.md, beside our table and instead of it
        format!("{whole}\n{boot}{end}"),
        format!("table inet dora_relay {{ # handle 9\n{boot}{end}"),
        // an empty chain, a set, a flag
        format!("{whole}\n	chain boot {{ # handle 12\n	}}\n{end}"),
        format!("{whole}\n	set boot {{ # handle 12\n		type ifname\n	}}\n{end}"),
        listing.replace(first, &format!("{first}	flags dormant\n")),
        // a rule more or less
        listing.replace(rule, &format!("{rule}		accept # handle 12\n")),
        listing.replace(rule, ""),
        listing.replace("source_56 {", "source_57 {"),
        String::new(),
    ];
    for listing in foreign {
        assert_ne!(Outline::of(&listing), ours, "{listing}");
    }
    // with other filters it is another table
    for (ingress, loops) in [(false, true), (true, true)] {
        let test = Test::new(ingress, loops);
        let update = test.settings.complete(&test.wanted, test.now);
        assert_ne!(Outline::of(&update.script), ours);
    }
    let test = Test::new(true, true);
    let both = Outline::of(&test.settings.complete(&test.wanted, test.now).script);
    let rules = ["loops", "sources", "forward"].map(|chain| both.0[&format!("chain {chain}")]);
    assert_eq!((both.0.len(), rules), (12, [5, 4, 2]));
}

/// Prefixes on the link, as the interfaces change.
#[test]
fn links() {
    let mut test = Test::new(true, true);
    let mut host = host();
    let links = |test: &Test, host: &[Interface]| test.settings.links(host, &test.wanted.links);
    // another index means nothing
    host[0].index = 77;
    assert_eq!(links(&test, &host), test.wanted.links);
    // gone: nothing can come from there, and it may return
    assert_eq!(links(&test, &host[1..]), test.wanted.links);
    assert_eq!(
        test.settings.links(&[], &Links::default()).0[0].sources,
        [net("2001:db8:1:0:1::/80"), net("2001:db8:7::/48")]
    );
    host[0].v6.push(AddressV6 {
        net: net("2001:db8:ff::1/64"),
        flags: AddressV6::TENTATIVE,
    });
    test.wanted.links = links(&test, &host);
    let (whole, script) = test.change().unwrap();
    assert!(whole && script.contains("\"eth1\" . 2001:db8:ff::/64,\n"));
    host[0].v6.clear();
    test.wanted.links = links(&test, &host);
    let (_, script) = test.change().unwrap();
    assert!(!script.contains("2001:db8:1::/64") && script.contains("2001:db8:1:0:1::/80"));
}

#[test]
fn without_a_link_layer_address() {
    let mut test = Test::new(true, true);
    let mut entry = test.entry("2001:db8:4000::/48", 0, 60);
    entry.link_layer = None;
    let mut tunnel = test.entry("2001:db8:5000::/48", 1, 60);
    tunnel.link_layer = None;
    test.want(&[entry, tunnel]);
    assert_eq!(test.states(&entry).1, Some(State::NoLinkLayer));
    test.change().unwrap();
    let states = (Some(State::Active), Some(State::NoLinkLayer));
    assert_eq!(test.states(&entry), states);
    assert_eq!(test.states(&tunnel).1, Some(State::Active));
    // from before the interface was another one: no packet can have it
    let mut host = host();
    host[0].ethernet = false;
    test.wanted.links = test.settings.links(&host, &test.wanted.links);
    let entry = test.entry("2001:db8:4000::/48", 0, 60);
    test.want(&[entry]);
    test.change().unwrap();
    assert_eq!(test.states(&entry).1, Some(State::NoLinkLayer));
}
