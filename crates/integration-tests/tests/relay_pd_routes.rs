//! T-pd-routes: the routes for delegated prefixes (RFC 8987 §4.2, R-1 and R-2), in the routing
//! table of the kernel and with packets that it forwards.
//!
//! See `common/relay_v6.rs` for the links; here the relay agent's host is a router between
//! them. The tests need root, and run themselves again with sudo. Those with a filter also need
//! `nft`, and fail without it.
#[allow(dead_code)]
mod common;

use std::{
    cell::Cell,
    fmt::Write,
    fs::{self, Permissions},
    io::Read,
    os::unix::fs::{PermissionsExt, chown},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

use integration_tests::bin_path;

use common::{
    relay::{NETNS, Port, RelayProcess, Unprivileged, as_root, eventually, mac_in, output, within},
    relay_pd::{
        CLIENT_1, CLIENT_2, DUID, NEIGHBOUR, Net, P, Pd, Q, R, RELEASE, REPLY, SERVER, ia_pd, is,
        message, option, packet, tunnel,
    },
    relay_v6::{ENDS, LINK_1, UPSTREAM, add_link, configure, ip, run_in},
};

const POOL: &str = "2001:db8:4000::/36";
/// without filters, which have tests of their own
const ROUTES: &str = "routes: {}, ingress_filter: false, loop_filter: false";
const OTHER_DUID: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2];
/// How long a packet may take that is forwarded.
const TRANSIT: Duration = Duration::from_millis(300);

fn ip6(args: &str) -> String {
    run_in(NETNS, &format!("ip -6 {args}"))
}

/// The lines about routes with our protocol number, of all tables
fn routes() -> Vec<String> {
    let all = ip6("route show table all proto 87");
    all.lines().map(|line| line.trim().to_owned()).collect()
}

/// The routes for this prefix in the main table, whoever made them
fn routes_for(prefix: &str) -> String {
    ip6(&format!("route show exact {prefix}"))
}

/// The seconds until the route ends, `None` if it doesn't
fn expires(prefix: &str) -> Option<u32> {
    let route = routes_for(prefix);
    let mut words = route.split_whitespace();
    words.find(|word| *word == "expires")?;
    Some(words.next()?.trim_end_matches("sec").parse().unwrap())
}

/// Wait until our routes are exactly these: prefix, next hop and interface.
fn wait_for_routes(expected: &[(&str, &str, &str)]) {
    let there = || {
        let mut there: Vec<_> = routes()
            .iter()
            .map(|route| {
                let words: Vec<_> = route.split_whitespace().collect();
                assert_eq!((words[1], words[3]), ("via", "dev"), "{route}");
                [words[0], words[2], words[4]].map(str::to_owned)
            })
            .collect();
        there.sort();
        there
    };
    let mut expected: Vec<_> = expected
        .iter()
        .map(|(prefix, hop, dev)| [prefix, hop, dev].map(|s| s.to_string()))
        .collect();
    expected.sort();
    assert!(eventually(|| there() == expected), "{:?}", routes());
}

/// The column `ROUTE` of `list` for this prefix
fn state(pd: &Pd, prefix: &str) -> String {
    let list = pd.list();
    let row = list.iter().find(|row| row[0] == prefix);
    row.unwrap_or_else(|| panic!("{prefix}: {list:?}"))[6].clone()
}

fn wait_for_state(pd: &Pd, prefix: &str, expected: &str) {
    let done = eventually(|| state(pd, prefix) == expected);
    assert!(done, "{expected}: {:?}\n{:?}", pd.list(), routes());
}

/// A host that forwards, without any routes to the clients.
fn router() -> Net {
    let net = Net::new();
    run_in(NETNS, "sysctl -qw net.ipv6.conf.all.forwarding=1");
    net
}

fn port(name: &str) -> Port {
    within(ENDS, || Port::open(name))
}

/// Sends from the server into a prefix.
struct Sender {
    server: Port,
    head: Vec<u8>,
    id: Cell<u32>,
}

impl Sender {
    fn new() -> Self {
        let server = port("relaysrv");
        let head = [&mac_in(NETNS, "relayup")[..], &server.mac, &[0x86, 0xdd]].concat();
        Self {
            server,
            head,
            id: Cell::new(0),
        }
    }

    fn send(&self, destination: &str) -> u32 {
        let id = self.id.get() + 1;
        self.id.set(id);
        let packet = packet(SERVER, destination, id);
        self.server.send_frame(&[&self.head[..], &packet].concat());
        id
    }

    /// Whether a packet to this address arrives on a client link.
    fn reaches(&self, destination: &str, to: &Port) -> bool {
        let id = self.send(destination);
        let arrived = |frame: &[u8]| is(frame.get(14..)?, id).then_some(());
        to.receive_as(TRANSIT, arrived).is_some()
    }
}

fn release(net: &Net, prefix: &str) {
    let release = message(RELEASE, 2, DUID, &[ia_pd(1, &[(prefix, 0)])]);
    net.request(CLIENT_1, &release);
}

/// From the Reply to the end of the binding, with and without a relay agent
#[test]
fn life_of_a_route() {
    if !as_root("life_of_a_route") {
        return;
    }
    let net = router();
    let (sender, client) = (Sender::new(), port("relaycli1"));
    let client_2 = port("relaycli2");
    let pd = Pd::new("route-life");
    pd.configure(ROUTES, POOL);
    let mut relay = pd.start("route_life");
    // state file, control socket and routes
    assert_eq!(relay.proc_status("Threads"), "4");
    assert!(!sender.reaches("2001:db8:4000::1", &client));

    net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, u32::MAX)]);
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    let all = [
        (P, CLIENT_1, "relayc1"),
        (Q, CLIENT_1, "relayc1"),
        (R, CLIENT_2, "relayc2"),
    ];
    wait_for_routes(&all);
    assert!(routes_for(P).contains("metric 1024"), "{:?}", routes());
    assert!((890..900).contains(&expires(P).unwrap()));
    assert_eq!(expires(Q), None);
    for prefix in [P, Q, R] {
        wait_for_state(&pd, prefix, "active");
    }
    // the whole prefix, and nothing next to it
    assert!(eventually(|| sender.reaches("2001:db8:4000::1", &client)));
    assert!(sender.reaches("2001:db8:4000:ff:ffff::1", &client));
    assert!(sender.reaches("2001:db8:4001::1", &client));
    assert!(eventually(|| sender.reaches("2001:db8:5000::1", &client_2)));
    assert!(!sender.reaches("2001:db8:4000:100::1", &client));

    // longer, shorter, for ever, and with an end again
    for (seconds, expected) in [
        (3000, Some(2900..3000)),
        (300, Some(200..300)),
        (u32::MAX, None),
        // The largest that isn't for ever. The kernel shows 2^31 - 1 hundredths at most, though
        // it counts to the end.
        (u32::MAX - 1, Some(21_474_836..21_474_837)),
        (600, Some(500..600)),
    ] {
        net.delegate(CLIENT_1, DUID, &[(P, seconds)]);
        let right = || match (&expected, expires(P)) {
            (Some(range), Some(left)) => range.contains(&left),
            (None, None) => !routes_for(P).is_empty(),
            _ => false,
        };
        assert!(eventually(right), "{seconds}: {:?}", routes());
    }

    release(&net, P);
    wait_for_routes(&all[1..]);
    assert!(!sender.reaches("2001:db8:4000::1", &client));
    // a Reply with the lifetime 0
    net.delegate(CLIENT_1, DUID, &[(Q, 0)]);
    wait_for_routes(&all[2..]);
    // cleared by the operator
    assert!(pd.bindings(&["clear", "--interface", "relayc2"]).0);
    wait_for_routes(&[]);

    // the end of a lifetime
    net.delegate(CLIENT_1, DUID, &[(P, 6)]);
    let start = Instant::now();
    assert!(eventually(|| sender.reaches("2001:db8:4000::1", &client)));
    assert!(eventually(|| !sender.reaches("2001:db8:4000::1", &client)));
    let life = start.elapsed();
    assert!((3..8).contains(&life.as_secs()), "{life:?}");
    wait_for_routes(&[]);
    // also if nobody is there to remove it
    net.delegate(CLIENT_1, DUID, &[(P, 6), (Q, 900)]);
    assert!(eventually(|| sender.reaches("2001:db8:4000::1", &client)));
    relay.kill();
    assert!(sender.reaches("2001:db8:4001::1", &client));
    assert!(eventually(|| !sender.reaches("2001:db8:4000::1", &client)));
    assert!(sender.reaches("2001:db8:4001::1", &client));
    let log = relay.log();
    assert!(!log.contains("ERROR") && !log.contains("WARN"), "{log}");
}

/// Restarts, with the same and with other settings
#[test]
fn restarts() {
    if !as_root("restarts") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-restart");
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_restart_1");
    net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, 900)]);
    let both = [(P, CLIENT_1, "relayc1"), (Q, CLIENT_1, "relayc1")];
    wait_for_routes(&both);
    relay.stop();
    assert_eq!(routes().len(), 2);

    // Nobody notices this Release. Leftovers of ours go, and those of others stay.
    for left in [
        "2001:db8:4002::/56 via fe80::c1 dev relayc1 proto 87",
        "2001:db8:4000::/56 via fe80::c1 dev relayc1 proto 87 metric 7",
        "2001:db8:4003::/56 via fe80::c1 dev relayc1 proto 88",
        "2001:db8:4004::/56 via fe80::c1 dev relayc1 proto 87 table 100",
    ] {
        ip6(&format!("route add {left}"));
    }
    let mut relay = pd.start("route_restart_2");
    wait_for_state(&pd, P, "active");
    let there = eventually(|| routes().len() == 3);
    assert!(there, "{:?}", routes());
    assert!(!routes_for(P).contains("metric 7"));
    assert!(routes_for("2001:db8:4003::/56").contains("proto 88"));
    ip6("route del 2001:db8:4004::/56 table 100");
    pd.wait_until_saved(2);
    relay.kill();
    wait_for_routes(&both);

    // another table and protocol number: the old ones go
    pd.configure(
        "routes: {table: 100, protocol: 90, metric: 5}, ingress_filter: false, loop_filter: false",
        POOL,
    );
    let relay = pd.start("route_restart_3");
    let new = || ip6("route show table 100");
    assert!(eventually(|| new().lines().count() == 2), "{}", new());
    assert!(new().contains("proto 90 metric 5"), "{}", new());
    wait_for_routes(&[]);
    relay.stop();

    // without `routes`
    pd.configure("next_hop_change: probe", POOL);
    let relay = pd.start("route_restart_4");
    assert!(eventually(|| new().is_empty()), "{}", new());
    assert_eq!(relay.proc_status("Threads"), "3");
    assert_eq!(pd.list()[0].len(), 7);
    pd.wait_until_saved(2);
    let noted = || {
        fs::read_to_string(pd.state_file())
            .unwrap()
            .contains("routes")
    };
    assert!(eventually(|| !noted()));
    relay.stop();

    // a state file that is gone
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_restart_5");
    wait_for_routes(&both);
    relay.stop();
    fs::remove_file(pd.state_file()).unwrap();
    let relay = pd.start("route_restart_6");
    wait_for_routes(&[]);
    relay.stop();
}

/// The prefix goes to another client address. There is always exactly one next hop.
#[test]
fn moves() {
    if !as_root("moves") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-move");
    pd.configure(&format!("{ROUTES}, next_hop_change: follow"), POOL);
    let relay = pd.start("route_move_1");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    wait_for_routes(&[(P, CLIENT_1, "relayc1")]);
    let mut monitor = Command::new("ip")
        .args(["netns", "exec", NETNS, "ip", "-6", "monitor", "route"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(500));
    for hop in [NEIGHBOUR, CLIENT_1, NEIGHBOUR] {
        net.delegate(hop, DUID, &[(P, 900)]);
        wait_for_routes(&[(P, hop, "relayc1")]);
    }
    monitor.kill().unwrap();
    let seen = monitor.wait_with_output().unwrap().stdout;
    let seen = String::from_utf8(seen).unwrap();
    let ours: Vec<_> = seen.lines().filter(|line| line.contains(P)).collect();
    assert_eq!(ours.len(), 3, "{seen}");
    assert!(!ours.iter().any(|line| line.contains("Deleted")), "{seen}");
    relay.stop();

    // The old client still answers, so it keeps the traffic, as decided for `probe`.
    pd.configure(ROUTES, POOL);
    let mut relay = pd.start("route_move_2");
    net.delegate(CLIENT_1, OTHER_DUID, &[(P, 900)]);
    relay.wait_for_log("the one before still answers");
    wait_for_routes(&[(P, NEIGHBOUR, "relayc1")]);
    // cleared: the next Reply counts
    assert!(pd.bindings(&["clear", "--prefix", P]).0);
    wait_for_routes(&[]);
    net.delegate(CLIENT_1, OTHER_DUID, &[(P, 900)]);
    wait_for_routes(&[(P, CLIENT_1, "relayc1")]);
    // it doesn't answer any more
    run_in(ENDS, "ip -6 addr del fe80::c1/64 dev relaycli1");
    net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
    wait_for_routes(&[(P, NEIGHBOUR, "relayc1")]);
}

/// Routes of others with the same prefix, before ours and after it
#[test]
fn conflicts() {
    if !as_root("conflicts") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-conflict");
    pd.configure(ROUTES, POOL);
    let theirs = format!("{P} via fe80::f dev relayup proto static");
    let same = |expected: &str| {
        let found = routes_for(P);
        assert!(!found.contains("proto 87"), "{found}");
        assert_eq!(found, expected);
    };
    for (i, metric) in ["metric 1024", "metric 5", "metric 5000"]
        .iter()
        .enumerate()
    {
        ip6(&format!("route add {theirs} {metric}"));
        let before = routes_for(P);
        let mut relay = pd.start(&format!("route_conflict_{i}"));
        net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, 900)]);
        wait_for_state(&pd, Q, "active");
        wait_for_state(&pd, P, "conflict");
        relay.wait_for_log("there is another route for it");
        net.delegate(CLIENT_1, DUID, &[(P, 1800)]);
        thread::sleep(Duration::from_secs(2));
        same(&before);
        release(&net, P);
        thread::sleep(Duration::from_secs(2));
        same(&before);
        relay.stop();
        same(&before);
        ip6(&format!("route del {theirs} {metric}"));
        fs::remove_file(pd.state_file()).unwrap();
    }

    // Ours is there, and somebody adds a next hop to it. Only ours goes.
    let mut relay = pd.start("route_conflict_4");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    wait_for_state(&pd, P, "active");
    ip6(&format!("route append {theirs} metric 1024"));
    wait_for_state(&pd, P, "conflict");
    let left = eventually(|| !routes_for(P).contains(CLIENT_1));
    let found = routes_for(P);
    assert!(left && found.contains("fe80::f dev relayup"), "{found}");
    ip6(&format!("route flush exact {P}"));

    // somebody deletes ours, or replaces it
    net.delegate(CLIENT_1, DUID, &[(Q, 900)]);
    wait_for_state(&pd, Q, "active");
    ip6(&format!("route del {Q}"));
    assert!(eventually(|| routes_for(Q).contains("proto 87")));
    let mine = format!("{Q} via fe80::f dev relayup proto static metric 1024");
    ip6(&format!("route replace {mine}"));
    let before = routes_for(Q);
    net.delegate(CLIENT_1, DUID, &[(Q, 1800)]);
    wait_for_state(&pd, Q, "conflict");
    assert_eq!(routes_for(Q), before);
    // an address of this host in a delegated prefix
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    wait_for_state(&pd, R, "active");
    run_in(NETNS, "ip -6 addr add 2001:db8:5000::1/128 dev lo nodad");
    wait_for_state(&pd, R, "conflict");
    assert!(!routes_for(R).contains("proto 87"));
    relay.wait_for_log("this host has an address in it");
}

/// The new client was refused, since the old one still answers. The route ends with the old
/// lifetime, although the new one has a lease, until its next Reply.
#[test]
fn a_refused_client() {
    if !as_root("a_refused_client") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-refused");
    pd.configure(ROUTES, POOL);
    let mut relay = pd.start("route_refused");
    net.delegate(CLIENT_1, DUID, &[(P, 10)]);
    wait_for_routes(&[(P, CLIENT_1, "relayc1")]);
    net.delegate(NEIGHBOUR, OTHER_DUID, &[(P, 900)]);
    relay.wait_for_log("the one before still answers");
    wait_for_routes(&[(P, CLIENT_1, "relayc1")]);
    assert!(expires(P).unwrap() < 10);
    relay.wait_for_log("a delegated prefix expired");
    wait_for_routes(&[]);
    net.delegate(NEIGHBOUR, OTHER_DUID, &[(P, 900)]);
    wait_for_routes(&[(P, NEIGHBOUR, "relayc1")]);
}

/// A link without link-layer addresses, where the kernel can't look for the next hop.
#[test]
fn a_tunnel() {
    if !as_root("a_tunnel") {
        return;
    }
    let net = router();
    run_in(NETNS, "ip link del relayc1");
    let mut tunnel = tunnel("relayc1");
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    let pd = Pd::new("route-tunnel");
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_tunnel");
    let header = [&[13, 0][..], &ip(LINK_1).octets(), &ip(CLIENT_1).octets()].concat();
    let reply = message(REPLY, 1, DUID, &[ia_pd(1, &[(P, 900)])]);
    let options = [option(18, b"relayc1"), option(9, &reply)].concat();
    net.server
        .send(SERVER, UPSTREAM, 547, &[header, options].concat());
    wait_for_routes(&[(P, CLIENT_1, "relayc1")]);
    let id = Sender::new().send("2001:db8:4000::1");
    let end = Instant::now() + Duration::from_secs(5);
    let mut buf = [0; 1500];
    loop {
        assert!(Instant::now() < end, "{}", relay.log());
        match tunnel.read(&mut buf) {
            Ok(len) if is(&buf[..len], id) => break,
            Ok(_) => {}
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// Links that go down, and that return with another index
#[test]
fn links() {
    if !as_root("links") {
        return;
    }
    let net = router();
    let (sender, client) = (Sender::new(), port("relaycli1"));
    let pd = Pd::new("route-links");
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_links");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    let both = [(P, CLIENT_1, "relayc1"), (R, CLIENT_2, "relayc2")];
    wait_for_routes(&both);

    run_in(NETNS, "ip link set relayc1 down");
    wait_for_routes(&both[1..]);
    wait_for_state(&pd, P, "no-interface");
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    let start = Instant::now();
    wait_for_routes(&both);
    println!("back after {:?}", start.elapsed());
    assert!(eventually(|| sender.reaches("2001:db8:4000::1", &client)));

    // only without a carrier: Linux keeps the route
    run_in(ENDS, "ip link set relaycli2 down");
    thread::sleep(Duration::from_secs(6));
    wait_for_routes(&both);
    assert_eq!(state(&pd, R), "active");

    let index = || run_in(NETNS, "cat /sys/class/net/relayc1/ifindex");
    let before = index();
    run_in(NETNS, "ip link del relayc1");
    wait_for_state(&pd, P, "no-interface");
    add_link((ENDS, "relaycli1"), (NETNS, "relayc1"));
    configure(ENDS, "relaycli1", &["fe80::c1/64"]);
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    assert_ne!(index(), before);
    wait_for_routes(&both);
    wait_for_state(&pd, P, "active");
    let client = port("relaycli1");
    assert!(eventually(|| sender.reaches("2001:db8:4000::1", &client)));
    let log = relay.log();
    assert!(!log.contains("ERROR"), "{log}");
}

/// A route begins after its filter entry, and ends before it.
#[test]
fn after_the_filter() {
    if !as_root("after_the_filter") {
        return;
    }
    const NFT: &str = "/usr/sbin/nft";
    let net = router();
    let pd = Pd::new("route-filter");
    pd.configure("routes: {}", POOL);
    // an `nft` that takes its time
    let (real, slow) = (pd.0.join("real"), pd.0.join("nft"));
    fs::copy(NFT, &real).unwrap();
    let script = format!("#!/bin/sh\n/bin/sleep 1\nexec {} \"$@\"\n", real.display());
    fs::write(&slow, script).unwrap();
    fs::set_permissions(&slow, Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new("ip");
    let mount = format!("mount --bind {} {NFT} && exec \"$@\"", slow.display());
    command.args(["netns", "exec", NETNS, "sh", "-c", &mount, "sh"]);
    command.args(pd.command().get_args().skip(3));
    command.env("NO_COLOR", "1");
    let relay = RelayProcess::spawn(command, "relay_pd_route_filter");
    assert_eq!(relay.proc_status("Threads"), "5");

    let filtered = || run_in(NETNS, &format!("{NFT} list table inet dora_relay")).contains(P);
    for _ in 0..2 {
        net.request(CLIENT_1, &message(3, 1, DUID, &[ia_pd(1, &[(P, 900)])]));
        net.delegate(CLIENT_1, DUID, &[(P, 900)]);
        // read in this order: a route that is there had its entry before
        let end = Instant::now() + Duration::from_secs(10);
        let mut waited = false;
        while routes_for(P).is_empty() {
            assert!(Instant::now() < end, "{}", relay.log());
            waited |= state(&pd, P) == "pending";
        }
        assert!(filtered() && waited);
        wait_for_state(&pd, P, "active");
        release(&net, P);
        while filtered() {
            assert!(Instant::now() < end, "{}", relay.log());
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(routes_for(P), "");
    }
    // released, but the filter still has it: the route is gone already
    net.request(CLIENT_1, &message(3, 1, DUID, &[ia_pd(1, &[(P, 900)])]));
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    wait_for_state(&pd, P, "active");
    release(&net, P);
    assert!(eventually(|| routes_for(P).is_empty()));
    assert!(filtered());
}

/// The kernel refuses a route, and the host isn't set up for any.
#[test]
fn what_the_host_needs() {
    if !as_root("what_the_host_needs") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-rights");
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_rights_1");
    net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, 900)]);
    wait_for_state(&pd, P, "active");
    relay.stop();
    // The next hop is an address of this host now.
    run_in(NETNS, "ip -6 addr add fe80::c1/64 dev relayc1 nodad");
    let mut relay = pd.start("route_rights_2");
    wait_for_state(&pd, P, "refused");
    relay.wait_for_log("the kernel refuses it: Invalid argument");
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    wait_for_state(&pd, R, "active");
    relay.stop();
    run_in(NETNS, "ip -6 addr del fe80::c1/64 dev relayc1");

    let check = || {
        let mut command = pd.command();
        command.arg("--check");
        output(command)
    };
    let (status, out) = check();
    assert!(status.success() && !out.contains("warning"), "{out}");
    run_in(NETNS, "sysctl -qw net.ipv6.conf.all.forwarding=0");
    let (status, out) = check();
    assert!(status.success(), "{out}");
    assert!(out.contains("doesn't forward IPv6"), "{out}");

    // as another user, with and without the capability
    let user = Unprivileged::new("relay_v6_server.yaml");
    let configure = |general: &str| {
        pd.configure(general, POOL);
        fs::copy(pd.config(), user.dir().join("relay.yaml")).unwrap();
        for path in [pd.state(), pd.state_file()] {
            chown(path, Some(Unprivileged::UID), Some(Unprivileged::UID)).unwrap();
        }
    };
    configure(ROUTES);
    let few = "net_bind_service,net_raw";
    let (status, out) = output(user.command(few));
    assert!(!status.success(), "{out}");
    assert!(out.contains("routes needs CAP_NET_ADMIN"), "{out}");
    let relay = RelayProcess::spawn(
        user.command("net_bind_service,net_raw,net_admin"),
        "relay_pd_route_rights_3",
    );
    wait_for_state(&pd, P, "active");
    relay.stop();
    // switched off, but the capability was taken away too early
    configure("next_hop_change: probe");
    let mut relay = RelayProcess::spawn(user.command(few), "relay_pd_route_rights_4");
    relay.wait_for_log("ip -6 route flush table 254 proto 87");
    assert_eq!(routes().len(), 3);
    pd.wait_until_saved(3);
    let saved = fs::read_to_string(pd.state_file()).unwrap();
    assert!(saved.contains("\"protocol\":87"), "{saved}");
}

/// As many bindings as are possible, from the state file, and meanwhile messages that have to be
/// relayed. The times are in the output.
#[test]
fn a_full_table() {
    if !as_root("a_full_table") {
        return;
    }
    // with the one of the second client
    const COUNT: usize = 16_384;
    let net = router();
    let pd = Pd::new("route-full");
    let general = format!("{ROUTES}, max_bindings: {COUNT}");
    pd.configure_client(&general, POOL, &format!("max_bindings: {COUNT}"));
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = now.unwrap().as_secs();
    let mut saved = format!("{{\"version\":1,\"written_at\":{now},\"bindings\":[");
    for i in 0..COUNT - 1 {
        let comma = if i == 0 { "" } else { "," };
        write!(
            saved,
            "{comma}{{\"prefix\":\"2001:db8:40{:02x}:{:x}00::/56\",\"interface\":\"relayc1\",\
             \"next_hop\":\"{CLIENT_1}\",\"client\":\"0003{i:08x}\",\"iaid\":1,\
             \"link_layer\":null,\"expires_at\":{}}}",
            i / 256,
            i % 256,
            now + 3000
        )
        .unwrap();
    }
    saved.push_str("]}");
    fs::write(pd.state_file(), saved).unwrap();
    fs::set_permissions(pd.state_file(), Permissions::from_mode(0o600)).unwrap();

    let start = Instant::now();
    let relay = pd.start("route_full_1");
    let mut longest = Duration::ZERO;
    let mut relayed = |time: Duration| {
        let end = Instant::now() + time;
        while Instant::now() < end {
            let sent = Instant::now();
            net.delegate(CLIENT_2, DUID, &[(R, 900)]);
            longest = longest.max(sent.elapsed());
            thread::sleep(Duration::from_millis(20));
        }
    };
    while !relay.log().contains("installing routes") {
        thread::sleep(Duration::from_millis(5));
    }
    println!("relays after {:?}", start.elapsed());
    let end = start + Duration::from_secs(300);
    while routes().len() < COUNT {
        assert!(Instant::now() < end, "{}", routes().len());
        relayed(Duration::from_secs(1));
    }
    println!("all routes after {:?}", start.elapsed());
    // the table is listed several times, while R is renewed all the time
    relayed(Duration::from_secs(20));
    println!("the longest time for a Reply: {longest:?}");
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    assert_eq!(routes().len(), COUNT);
    println!("VmHWM {}", relay.proc_status("VmHWM"));
    relay.stop();

    // a restart renews all of them, and `clear` removes them
    let start = Instant::now();
    let relay = pd.start("route_full_2");
    let start_took = start.elapsed();
    // more than fits into a pipe, so it has to be read while the command runs
    let active = || {
        let mut list = Command::new(bin_path("dora-relay"));
        list.args(["bindings", "list", "-c"]).arg(pd.config());
        let list = String::from_utf8(list.output().unwrap().stdout).unwrap();
        list.matches(" active ").count()
    };
    // With time for a slow machine. Reading the list is a lot of work for the relay agent too, so
    // most of the time is left for the routes.
    let within_five_minutes = |done: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(300);
        loop {
            let look = Instant::now();
            if done() {
                return true;
            }
            if Instant::now() > end {
                return false;
            }
            thread::sleep((look.elapsed() * 3).max(Duration::from_secs(1)));
        }
    };
    let start = Instant::now();
    assert!(within_five_minutes(&|| active() == COUNT), "{}", active());
    println!("renewed after {:?}", start.elapsed());
    let start = Instant::now();
    assert!(pd.bindings(&["clear", "--all"]).0);
    let gone = within_five_minutes(&|| routes().is_empty());
    assert!(gone, "{}", routes().len());
    println!("removed after {:?}", start.elapsed());
    let log = relay.log();
    // It warns about `max_bindings`, which this test has as it wants it. And if the 10 s are over
    // that the start has for routes, it says so once, and does the rest later.
    let is_late = |line: &str| {
        line.contains("can't read or remove the routes of delegated prefixes yet")
            && line.ends_with("no answer from the kernel about routes: timed out")
    };
    let (late, warnings): (Vec<_>, Vec<_>) = log
        .lines()
        .filter(|line| line.contains("WARN") && !line.contains("add up to"))
        .partition(|line| is_late(line));
    assert!(warnings.is_empty(), "{log}");
    let may_be_late = start_took >= Duration::from_secs(10);
    assert!(
        late.len() <= usize::from(may_be_late),
        "{start_took:?}: {log}"
    );
    println!("the start had no time for the routes: {}", !late.is_empty());
    assert!(!log.contains("ERROR"), "{log}");
}

/// Others keep the kernel busy with interfaces and routes. That may delay routes, but no
/// message.
#[test]
fn a_busy_kernel() {
    if !as_root("a_busy_kernel") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-busy");
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_busy");
    let script = "while :; do ip link add busy1 type veth peer name busy2; ip link del busy1; \
                  ip -6 route add 2001:db8:4fff::/56 via fe80::c1 dev relayc1 proto static; \
                  ip -6 route del 2001:db8:4fff::/56; done";
    let mut busy: Vec<_> = (0..2)
        .map(|_| {
            Command::new("ip")
                .args(["netns", "exec", NETNS, "sh", "-c", script])
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    let end = Instant::now() + Duration::from_secs(15);
    let mut longest = Duration::ZERO;
    while Instant::now() < end {
        for prefix in [P, Q] {
            let sent = Instant::now();
            net.delegate(CLIENT_1, DUID, &[(prefix, 900)]);
            longest = longest.max(sent.elapsed());
        }
        thread::sleep(Duration::from_millis(10));
    }
    for child in &mut busy {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    println!("the longest time for a Reply: {longest:?}");
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    wait_for_state(&pd, P, "active");
    wait_for_state(&pd, Q, "active");
    let log = relay.log();
    assert!(!log.contains("can't change the routes"), "{log}");
}

/// The router above sends the whole pool here, and the default route leads back to it. Without a
/// route for the pool, what nobody has goes to and fro. The command is that of `docs/relay.md`.
#[test]
fn a_route_for_the_pool() {
    if !as_root("a_route_for_the_pool") {
        return;
    }
    const POOL_ROUTE: &str = "unreachable 2001:db8:4000::/36 table 254";
    const UNUSED: &str = "2001:db8:4777::1";
    let net = router();
    ip6(&format!("route add default via {SERVER} dev relayup"));
    let (sender, client) = (Sender::new(), port("relaycli1"));
    let returns = |destination: &str| {
        let id = sender.send(destination);
        let back = |frame: &[u8]| is(frame.get(14..)?, id).then_some(());
        sender.server.receive_as(TRANSIT, back).is_some()
    };
    let pd = Pd::new("route-pool");
    pd.configure(ROUTES, POOL);
    let relay = pd.start("route_pool");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    wait_for_routes(&[(P, CLIENT_1, "relayc1")]);
    assert!(eventually(|| returns(UNUSED)));
    release(&net, P);
    wait_for_routes(&[]);
    assert!(eventually(|| returns("2001:db8:4000::1")));

    ip6(&format!("route add {POOL_ROUTE}"));
    let before = routes_for("2001:db8:4000::/36");
    assert!(before.contains("unreachable"), "{before}");
    assert!(!returns(UNUSED) && !returns("2001:db8:4000::1"));
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    wait_for_state(&pd, P, "active");
    assert!(eventually(|| sender.reaches("2001:db8:4000::1", &client)));
    assert!(!returns("2001:db8:4000:100::1"));
    release(&net, P);
    wait_for_routes(&[]);
    assert!(!returns("2001:db8:4000::1"));
    relay.stop();
    assert_eq!(routes_for("2001:db8:4000::/36"), before);
}

/// While `nft` fails, routes end in time, there are no new ones, and messages are relayed.
#[test]
fn without_a_filter() {
    if !as_root("without_a_filter") {
        return;
    }
    const NFT: &str = "/usr/sbin/nft";
    let net = router();
    let pd = Pd::new("route-no-filter");
    pd.configure("routes: {}", POOL);
    let (real, wrapper, broken) = (pd.0.join("real"), pd.0.join("nft"), pd.0.join("broken"));
    fs::copy(NFT, &real).unwrap();
    let script = format!(
        "#!/bin/sh\n[ -e {} ] && exit 1\nexec {} \"$@\"\n",
        broken.display(),
        real.display()
    );
    fs::write(&wrapper, script).unwrap();
    fs::set_permissions(&wrapper, Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new("ip");
    let mount = format!("mount --bind {} {NFT} && exec \"$@\"", wrapper.display());
    command.args(["netns", "exec", NETNS, "sh", "-c", &mount, "sh"]);
    command.args(pd.command().get_args().skip(3));
    command.env("NO_COLOR", "1");
    let mut relay = RelayProcess::spawn(command, "relay_pd_route_no_filter");
    net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, 10)]);
    wait_for_routes(&[(P, CLIENT_1, "relayc1"), (Q, CLIENT_1, "relayc1")]);

    fs::write(&broken, "").unwrap();
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    relay.wait_for_log("can't change the filters");
    wait_for_state(&pd, R, "pending");
    release(&net, P);
    wait_for_routes(&[(Q, CLIENT_1, "relayc1")]);
    wait_for_routes(&[]);
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    assert_eq!(state(&pd, R), "pending");

    fs::remove_file(&broken).unwrap();
    wait_for_routes(&[(R, CLIENT_2, "relayc2")]);
    wait_for_state(&pd, R, "active");
}

/// SIGKILL while many routes are installed or removed. The next start has them right.
#[test]
fn killed_while_it_changes() {
    if !as_root("killed_while_it_changes") {
        return;
    }
    let net = router();
    let pd = Pd::new("route-killed");
    let general = format!("{ROUTES}, max_bindings: 256");
    let limits = "max_bindings: 256\n        max_bindings_per_client: 256";
    pd.configure_client(&general, POOL, limits);
    let prefixes: Vec<_> = (0..250)
        .map(|i| format!("2001:db8:4000:{i:x}00::/56"))
        .collect();
    let all = |seconds| -> Vec<_> { prefixes.iter().map(|p| (p.as_str(), seconds)).collect() };
    // more than may fit into a pipe, so not with `Pd::list`
    let list = || {
        let mut list = Command::new(bin_path("dora-relay"));
        list.args(["bindings", "list", "-c"]).arg(pd.config());
        String::from_utf8(list.output().unwrap().stdout).unwrap()
    };
    let count = || list().matches(" active ").count();
    for (round, wait) in [0, 5, 20, 80].into_iter().enumerate() {
        let wait = Duration::from_millis(wait);
        let mut relay = pd.start(&format!("route_killed_{round}_1"));
        net.delegate(CLIENT_1, DUID, &all(u32::MAX));
        assert!(eventually(|| !routes().is_empty()));
        thread::sleep(wait);
        relay.kill();
        let mut relay = pd.start(&format!("route_killed_{round}_2"));
        // the Reply comes again, whether or not the state file had the bindings
        net.delegate(CLIENT_1, DUID, &all(u32::MAX));
        assert!(eventually(|| count() == 250), "{}", count());
        assert_eq!(routes().len(), 250);
        pd.wait_until_saved(250);
        net.delegate(CLIENT_1, DUID, &all(0));
        assert!(eventually(|| routes().len() < 250));
        thread::sleep(wait);
        relay.kill();
        let relay = pd.start(&format!("route_killed_{round}_3"));
        // what isn't saved yet comes back, but never a route without a binding
        let agree = || {
            let list = list();
            let bound = list.lines().skip(1);
            let bound: Vec<_> = bound
                .filter_map(|row| row.split_whitespace().next())
                .collect();
            let there = routes();
            there.len() == bound.len() && bound.iter().all(|p| !routes_for(p).is_empty())
        };
        assert!(eventually(agree), "{}: {}", routes().len(), list());
        assert!(pd.bindings(&["clear", "--all"]).0);
        wait_for_routes(&[]);
        relay.stop();
    }
}
