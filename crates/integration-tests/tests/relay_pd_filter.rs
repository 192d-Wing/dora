//! T-pd-filter: the filters for delegated prefixes (RFC 8987 §4.2, R-3 and R-5), with packets
//! that the kernel really forwards, and with an `nft` that doesn't do its part.
//!
//! See `common/relay_v6.rs` for the links; here the relay agent's host is a router between
//! them. The tests need root, and run themselves again with sudo. They also need `nft`, and
//! fail without it.
#[allow(dead_code)]
mod common;

use std::{
    cell::Cell,
    fs::{self, Permissions},
    os::unix::fs::{PermissionsExt, chown},
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant},
};

use common::{
    relay::{NETNS, Port, RelayProcess, Unprivileged, as_root, eventually, mac_in, output, within},
    relay_pd::{
        CLIENT_1, CLIENT_2, DUID, NEIGHBOUR, Net, P, Pd, Q, R, RELEASE, REPLY, SERVER, ia_pd,
        message, tunnel,
    },
    relay_v6::{CLIENTS, ENDS, LINK_1, Udp, add_link, configure, ip, run_in},
};

const NFT: &str = "/usr/sbin/nft";
const POOL: &str = "2001:db8:4000::/36";
const BOTH: &str = "ingress_filter: true, loop_filter: true";
/// a host on the first link
const ON_LINK: &str = "2001:db8:1::99";
/// Another customer on the first link, by the address of its interface
const OTHER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
/// How long a packet may take that isn't dropped.
const TRANSIT: Duration = Duration::from_millis(300);

fn nft(args: &str) -> String {
    run_in(NETNS, &format!("{NFT} {args}"))
}

fn table() -> String {
    nft("list table inet dora_relay")
}

/// An IPv6 packet with UDP and a number.
fn packet(source: &str, destination: &str, id: u32) -> Vec<u8> {
    let (source, destination) = (ip(source).octets(), ip(destination).octets());
    let mut udp = [
        &[0x27, 0x0f, 0x27, 0x0f, 0, 12, 0, 0][..],
        &id.to_be_bytes(),
    ]
    .concat();
    let summed = [&source[..], &destination, &[0, 0, 0, 12, 0, 0, 0, 17], &udp].concat();
    let words = summed.chunks(2);
    let mut sum: u32 = words.map(|w| u32::from(w[0]) << 8 | u32::from(w[1])).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    udp[6..8].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let head = [0x60, 0, 0, 0, 0, 12, 17, 64];
    [&head[..], &source, &destination, &udp].concat()
}

/// Whether it is the packet with this number.
fn is(packet: &[u8], id: u32) -> bool {
    packet.len() == 52 && packet[6] == 17 && packet[48..] == id.to_be_bytes()
}

/// The links with packets on them.
struct Router {
    net: Net,
    client: Port,
    client_2: Port,
    server: Port,
    id: Cell<u32>,
}

impl Router {
    fn new() -> Self {
        // Without it nothing is tested, so that is no reason to skip.
        let version = Command::new(NFT).arg("--version").output();
        let version = version.unwrap_or_else(|err| panic!("these tests need {NFT}: {err}"));
        assert!(version.status.success(), "{version:?}");
        let net = Net::new();
        run_in(NETNS, "sysctl -qw net.ipv6.conf.all.forwarding=1");
        for (prefix, hop, link) in [
            (POOL, CLIENT_1, "relayc1"),
            ("2001:db8:5000::/36", CLIENT_2, "relayc2"),
        ] {
            run_in(
                NETNS,
                &format!("ip -6 route add {prefix} via {hop} dev {link}"),
            );
        }
        let port = |name| within(ENDS, || Port::open(name));
        Self {
            client: port("relaycli1"),
            client_2: port("relaycli2"),
            server: port("relaysrv"),
            net,
            id: Cell::new(0),
        }
    }

    /// Whether a packet arrives at `to` that was sent from `from`, with this link-layer
    /// address, to the relay's interface `inside`.
    fn arrives(
        &self,
        (from, mac, inside): (&Port, [u8; 6], &str),
        to: &Port,
        (source, destination): (&str, &str),
    ) -> bool {
        let id = self.id.get() + 1;
        self.id.set(id);
        let head = [&mac_in(NETNS, inside)[..], &mac, &[0x86, 0xdd]].concat();
        let frame = [head, packet(source, destination, id)].concat();
        from.send_frame(&frame);
        let arrived = |frame: &[u8]| is(frame.get(14..)?, id).then_some(());
        to.receive_as(TRANSIT, arrived).is_some()
    }

    /// Whether a packet from a client link gets to the server.
    fn passes(&self, link: u8, source: &str) -> bool {
        let from = match link {
            1 => (&self.client, self.client.mac, "relayc1"),
            _ => (&self.client_2, self.client_2.mac, "relayc2"),
        };
        self.arrives(from, &self.server, (source, SERVER))
    }

    /// Everything of `yes` arrives, soon at least, and nothing of `no`.
    fn check(&self, link: u8, yes: &[&str], no: &[&str]) {
        for source in yes {
            let passes = eventually(|| self.passes(link, source));
            assert!(passes, "{source} on {link}\n{}", table());
        }
        for source in no {
            assert!(
                !self.passes(link, source),
                "{source} on {link}\n{}",
                table()
            );
        }
    }

    /// Send packets with a forged source from the first link while `work` runs. None may arrive.
    fn nothing_passes_while<T: Send>(&self, work: impl FnOnce() -> T + Send) -> T {
        const ID: u32 = u32::MAX;
        let head = [
            &mac_in(NETNS, "relayc1")[..],
            &self.client.mac,
            &[0x86, 0xdd],
        ]
        .concat();
        let frame = [head, packet("2001:db8:bad::1", SERVER, ID)].concat();
        let result = thread::scope(|scope| {
            let work = scope.spawn(work);
            while !work.is_finished() {
                self.client.send_frame(&frame);
                thread::sleep(Duration::from_millis(1));
            }
            work.join().unwrap()
        });
        let arrived = |frame: &[u8]| is(frame.get(14..)?, ID).then_some(());
        let arrived = self.server.receive_as(TRANSIT, arrived);
        assert!(arrived.is_none(), "{}", table());
        result
    }

    /// The first client asks, so that its link-layer address is known, and gets these.
    fn delegate(&self, prefixes: &[(&str, u32)]) {
        let ask = message(3, 1, DUID, &[ia_pd(1, prefixes)]);
        self.net.request(CLIENT_1, &ask);
        self.net.delegate(CLIENT_1, DUID, prefixes);
    }

    fn release(&self, prefix: &str) {
        let release = message(RELEASE, 2, DUID, &[ia_pd(1, &[(prefix, 0)])]);
        self.net.request(CLIENT_1, &release);
    }
}

/// The columns of the filters in `list`, for each prefix
fn states(pd: &Pd) -> Vec<(String, String, String)> {
    let list = pd.list().into_iter();
    list.map(|row| (row[0].clone(), row[6].clone(), row[7].clone()))
        .collect()
}

fn wait_for_states(pd: &Pd, expected: &[(&str, &str, &str)]) {
    let expected = expected.iter();
    let expected: Vec<_> = expected
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
        .collect();
    let done = eventually(|| states(pd) == expected);
    assert!(done, "{:?}\n{}", states(pd), table());
}

/// Which sources may send, from the Reply to the end of the binding
#[test]
fn sources() {
    if !as_root("sources") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("sources");
    pd.configure_client(
        "ingress_filter: true",
        POOL,
        "allowed_sources: ['2001:db8:7::/48']",
    );
    // nothing is filtered before that
    router.check(1, &["2001:db8:4000::1", "2001:db8:bad::1"], &[]);
    let relay = pd.start("sources");
    let always = [ON_LINK, "2001:db8:7:1::1"];
    router.check(
        1,
        &always,
        &["2001:db8:4000::1", "2001:db8:bad::1", "fd00::1"],
    );
    // each link by itself
    router.check(2, &["2001:db8:2::99"], &[ON_LINK, "2001:db8:7:1::1"]);

    // the prefix, but not its neighbours, nor the shorter one around it, nor elsewhere
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1", "2001:db8:4000:ff:ffff::1"], &[]);
    router.check(
        1,
        &always,
        &["2001:db8:4000:100::1", "2001:db8:3fff:ffff::1"],
    );
    router.check(2, &["2001:db8:2::99"], &["2001:db8:4000::1"]);
    let entry = format!("\"relayc1\" . {P} timeout 1");
    assert!(table().contains(&entry), "{}", table());
    assert_eq!(pd.list()[0][6], "active");
    // to the client, and from it to this host, nothing is filtered
    let to_client = (&router.server, router.server.mac, "relayup");
    let addresses = ("2001:db8:bad::1", "2001:db8:4000::1");
    assert!(eventually(|| {
        router.arrives(to_client, &router.client, addresses)
    }));
    let host = Udp::open(NETNS, "relayc1", 9999);
    let to_host = (&router.client, router.client.mac, "relayc1");
    router.arrives(to_host, &router.server, ("2001:db8:bad::1", LINK_1));
    let got = host.receive(TRANSIT, |_| true).expect("not filtered");
    assert_eq!(got.source, ip("2001:db8:bad::1"));

    // a part of it by itself, which stays without the rest
    let part = "2001:db8:4000:7::/64";
    router.delegate(&[(P, 900), (part, 900)]);
    assert!(eventually(|| table().contains(part)), "{}", table());
    router.release(P);
    assert!(eventually(|| !router.passes(1, "2001:db8:4000::1")));
    router.check(1, &["2001:db8:4000:7::1"], &["2001:db8:4000:8::1"]);
    router.release(part);
    assert!(eventually(|| !router.passes(1, "2001:db8:4000:7::1")));

    // the end of a lifetime, unless it is renewed, also without a relay agent
    router.delegate(&[(P, 6), (Q, 6)]);
    let start = Instant::now();
    let sources = ["2001:db8:4000::1", "2001:db8:4001::1"];
    router.check(1, &sources, &[]);
    router.delegate(&[(P, 900)]);
    assert!(eventually(|| !router.passes(1, sources[1])));
    assert!(start.elapsed() > Duration::from_secs(3), "{start:?}");
    assert!(start.elapsed() < Duration::from_secs(9), "{start:?}");
    router.check(1, &sources[..1], &[]);
    router.delegate(&[(Q, 5)]);
    router.check(1, &[sources[1]], &[]);
    let mut relay = relay;
    relay.kill();
    router.check(1, &[ON_LINK, sources[0]], &["2001:db8:bad::1"]);
    assert!(eventually(|| !router.passes(1, sources[1])));
    router.check(1, &[ON_LINK, sources[0]], &[]);
    let log = relay.log();
    assert!(!log.contains("ERROR"), "{log}");
}

/// Packets that come back from the client whose prefix they are for
#[test]
fn loops() {
    if !as_root("loops") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("loops");
    let exclude = "ingress_filter: false, loop_filter: true, loop_filter_exclude: \
                   ['2001:db8:4000:7::/64']";
    pd.configure(exclude, POOL);
    let relay = pd.start("loops");
    let from = |mac| (&router.client, mac, "relayc1");
    let first = router.client.mac;
    let to = |mac, destination| router.arrives(from(mac), &router.client, (ON_LINK, destination));
    // before the delegation it is not known whose prefix that is
    assert!(eventually(|| to(first, "2001:db8:4000::1")));
    router.delegate(&[(P, 900), (Q, u32::MAX)]);
    let active = |prefix| (prefix, "active");
    let done = eventually(|| {
        let list = pd.list().into_iter();
        let list: Vec<_> = list.map(|row| (row[0].clone(), row[6].clone())).collect();
        list == [active(P), active(Q)].map(|(p, state)| (p.to_owned(), state.to_owned()))
    });
    assert!(done, "{:?}\n{}", pd.list(), table());
    assert!(!to(first, "2001:db8:4000::1"), "{}", table());
    assert!(!to(first, "2001:db8:4001::1"), "{}", table());
    // another customer on the same link
    assert!(to(OTHER_MAC, "2001:db8:4000::1"), "{}", table());
    assert!(to(OTHER_MAC, "2001:db8:4001::1"), "{}", table());
    // what isn't delegated, and what the operator excludes
    assert!(to(first, "2001:db8:4002::1"), "{}", table());
    assert!(to(first, "2001:db8:4000:7::1"), "{}", table());
    // from other links, and to elsewhere with any source: the other filter is off
    let elsewhere = (&router.client_2, router.client_2.mac, "relayc2");
    let there = ("2001:db8:2::99", "2001:db8:4000::1");
    assert!(router.arrives(elsewhere, &router.client, there));
    router.check(1, &["2001:db8:bad::1"], &[]);

    // nobody has asked there, so its link-layer address isn't known
    router.net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    assert!(eventually(|| pd.list()[2][6] == "no-link-layer"));
    let from = (&router.client_2, router.client_2.mac, "relayc2");
    let there = ("2001:db8:2::99", "2001:db8:5000::1");
    assert!(router.arrives(from, &router.client_2, there));

    router.release(P);
    assert!(eventually(|| to(first, "2001:db8:4000::1")));
    relay.stop();
    assert!(!to(first, "2001:db8:4001::1"), "{}", table());
}

/// On a point-to-point link the interface alone tells it.
#[test]
fn loops_in_a_tunnel() {
    use std::io::{Read, Write};
    if !as_root("loops_in_a_tunnel") {
        return;
    }
    let router = Router::new();
    run_in(NETNS, "ip link del relayc1");
    let mut tunnel = tunnel("relayc1");
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    run_in(
        NETNS,
        &format!("ip -6 route add {POOL} via {CLIENT_1} dev relayc1"),
    );
    let pd = Pd::new("loop-tunnel");
    pd.configure(BOTH, POOL);
    let relay = pd.start("loops_in_a_tunnel");
    let mut returns = |id, destination| {
        tunnel.write_all(&packet(ON_LINK, destination, id)).unwrap();
        let end = Instant::now() + TRANSIT;
        let mut buf = [0; 1500];
        while Instant::now() < end {
            match tunnel.read(&mut buf) {
                Ok(len) if is(&buf[..len], id) => return true,
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        false
    };
    assert!(returns(1, "2001:db8:4000::1"));
    let header = [&[13, 0][..], &ip(LINK_1).octets(), &ip(CLIENT_1).octets()].concat();
    let reply = message(REPLY, 1, DUID, &[ia_pd(1, &[(P, 900)])]);
    let option = common::relay_pd::option;
    let options = [option(18, b"relayc1"), option(9, &reply)].concat();
    let relayed = [header, options].concat();
    let server = &router.net.server;
    server.send(SERVER, common::relay_v6::UPSTREAM, 547, &relayed);
    let done = eventually(|| states(&pd) == [(P.into(), "active".into(), "active".into())]);
    assert!(done, "{:?}\n{}", states(&pd), relay.log());
    assert!(!returns(2, "2001:db8:4000::1"), "{}", table());
    assert!(returns(3, "2001:db8:4000:100::1"), "{}", table());
    tunnel
        .write_all(&packet("2001:db8:4000::1", SERVER, 4))
        .unwrap();
    let arrived = |frame: &[u8]| is(frame.get(14..)?, 4).then_some(());
    assert!(router.server.receive_as(TRANSIT, arrived).is_some());
    relay.stop();
}

/// The table over restarts, and its end when the filters are switched off. Other tables are
/// never touched.
#[test]
fn restarts() {
    if !as_root("restarts") {
        return;
    }
    let router = Router::new();
    nft("add table inet mine");
    nft("add chain inet mine forward { type filter hook forward priority 0 ; policy accept ; }");
    nft("add rule inet mine forward ip6 saddr 2001:db8:1::66 counter drop");
    let mine = nft("-a -s list table inet mine");
    let fake = FakeNft::new("restart-nft");
    let pd = Pd::new("filter-restart");
    let start = |name: &str| RelayProcess::spawn(fake.command(&pd), &format!("relay_pd_{name}"));
    // Without the keys no process is started, and there is no table.
    let relay = start("filter_restart_1");
    router.delegate(&[(P, 900)]);
    assert_eq!(pd.list()[0].len(), 7);
    relay.stop();
    assert_eq!(fake.calls(), "");
    let saved = fs::read_to_string(pd.state_file()).unwrap();
    assert!(!saved.contains("nft"), "{saved}");
    router.check(1, &["2001:db8:4000::1", "2001:db8:bad::1"], &[]);

    pd.configure(BOTH, POOL);
    let mut relay = start("filter_restart_2");
    // from the state file, before the first message
    router.check(
        1,
        &["2001:db8:4000::1"],
        &["2001:db8:bad::1", "2001:db8:4001::1"],
    );
    // that rule of the host still counts
    router.check(1, &[ON_LINK], &["2001:db8:1::66"]);
    router.delegate(&[(Q, 900)]);
    router.check(1, &["2001:db8:4001::1"], &[]);
    pd.wait_until_saved(2);
    relay.kill();
    // The next one makes the same again; what was released meanwhile isn't known.
    let relay = start("filter_restart_3");
    let expected = [(P, "active", "active"), (Q, "active", "active")];
    wait_for_states(&pd, &expected);
    router.release(Q);
    // at once: the last change is written at the end
    relay.stop();
    router.check(
        1,
        &["2001:db8:4000::1"],
        &["2001:db8:4001::1", "2001:db8:bad::1"],
    );
    assert_eq!(nft("-a -s list table inet mine"), mine);

    // Switched off, with an `nft` that fails first: relaying goes on.
    pd.configure("ingress_filter: false", POOL);
    fake.set("fail");
    let relay = start("filter_restart_4");
    let log = relay.log();
    assert!(
        log.contains("can't remove the nftables table") && log.contains("delete table inet dora"),
        "{log}"
    );
    router.delegate(&[(P, 900)]);
    relay.stop();
    fake.set("ok");
    let relay = start("filter_restart_5");
    assert!(relay.log().contains("removed the nftables table"));
    router.check(1, &["2001:db8:bad::1"], &["2001:db8:1::66"]);
    let tables = nft("list tables");
    assert_eq!(tables.trim(), "table inet mine");
    assert_eq!(nft("-a -s list table inet mine"), mine);
    relay.stop();
    // and that was all
    let calls = fake.calls();
    start("filter_restart_6").stop();
    assert_eq!(fake.calls(), calls);
    let saved = fs::read_to_string(pd.state_file()).unwrap();
    assert!(!saved.contains("nft"), "{saved}");
}

/// Something in the place of `nft`, for the relay agent only. It writes down how it is called,
/// and then does what it is told.
struct FakeNft(PathBuf);

impl FakeNft {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("dora-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::copy(NFT, dir.join("real")).unwrap();
        let at = dir.display();
        let script = format!(
            "#!/bin/sh
/bin/cat /proc/$$/environ >> {at}/environ
/bin/ls -l /proc/$$/fd >> {at}/fds
[ -d /proc/$(/bin/cat {at}/pid) ] && echo two >> {at}/two
echo $$ > {at}/pid
echo \"$@\" >> {at}/calls
case $(/bin/cat {at}/mode) in
ok) exec {at}/real \"$@\" ;;
fail) echo 'Error: it is broken' >&2; exit 1 ;;
hang) exec /bin/sleep 1000 ;;
loud) exec /bin/cat /dev/zero >&2 ;;
reload)
    {at}/real \"$@\" || exit
    [ \"$*\" != '-f -' ] || {at}/real -f {at}/rules ;;
esac
"
        );
        fs::write(dir.join("nft"), script).unwrap();
        fs::write(dir.join("pid"), "none").unwrap();
        for name in ["real", "nft"] {
            fs::set_permissions(dir.join(name), Permissions::from_mode(0o755)).unwrap();
        }
        let this = Self(dir);
        this.set("ok");
        this
    }

    fn set(&self, mode: &str) {
        // never empty in between
        fs::write(self.0.join("new"), mode).unwrap();
        fs::rename(self.0.join("new"), self.0.join("mode")).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }

    fn calls(&self) -> String {
        self.read("calls")
    }

    fn command(&self, pd: &Pd) -> Command {
        self.command_as(pd, "mount --bind \"$0/nft\" /usr/sbin/nft")
    }

    /// The relay agent in a mount namespace that `mount` changes.
    fn command_as(&self, pd: &Pd, mount: &str) -> Command {
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NETNS, "sh", "-c"])
            .arg(format!("{mount} && exec \"$@\""))
            .arg(&self.0);
        // without `ip netns exec` and its namespace
        command.args(pd.command().get_args().skip(3));
        command.env("NO_COLOR", "1").env("SECRET", "of the test");
        command
    }

    /// Whether the process that was started last is gone, not only dead.
    fn is_gone(&self) -> bool {
        !fs::exists(format!("/proc/{}", self.read("pid").trim())).unwrap()
    }
}

impl Drop for FakeNft {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whatever `nft` does while the relay agent runs, that relays every message at once.
#[test]
fn nft_fails_while_it_runs() {
    if !as_root("nft_fails_while_it_runs") {
        return;
    }
    const LOST: &str = "can't change the filters of delegated prefixes. With";
    const AGAIN: &str = "are up to date again";
    let router = Router::new();
    let pd = Pd::new("filter-fails");
    pd.configure(BOTH, POOL);
    let fake = FakeNft::new("fails-nft");
    let mut relay = RelayProcess::spawn(fake.command(&pd), "relay_pd_filter_fails");
    assert_eq!(relay.proc_status("Threads"), "4");
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1"], &[]);
    let old = (P, "active", "active");
    for (i, mode) in ["fail", "hang", "loud"].into_iter().enumerate() {
        fake.set(mode);
        // What it had stays, and what is new is blocked.
        let start = Instant::now();
        let mut longest = Duration::ZERO;
        let limit = Duration::from_secs(4);
        while start.elapsed() < limit {
            let sent = Instant::now();
            router.delegate(&[(Q, 900)]);
            longest = longest.max(sent.elapsed());
            // the limit is 1000 in a second
            std::thread::sleep(Duration::from_millis(2));
        }
        println!("{mode}: a request and its reply took {longest:?} at most");
        assert!(longest < Duration::from_millis(500), "{longest:?}");
        assert_eq!(states(&pd)[1].1, "pending");
        let news = ["2001:db8:4001::1", "2001:db8:bad::1"];
        router.check(1, &["2001:db8:4000::1", ON_LINK], &news);
        // It is killed after its time, and there is never a second one.
        let failed = || relay.log().matches(LOST).count() == i + 1;
        assert!((0..4).any(|_| eventually(failed)), "{}", relay.log());
        if mode != "fail" {
            assert!(relay.log().contains("took too long and was killed"));
        }
        fake.set("ok");
        relay.wait_for_count(AGAIN, i + 1);
        wait_for_states(&pd, &[old, (Q, "active", "active")]);
        router.check(1, &["2001:db8:4001::1"], &[]);
        router.release(Q);
        assert!(eventually(|| !router.passes(1, "2001:db8:4001::1")));
    }
    assert!(relay.log().contains("nft refuses it: Error: it is broken"));
    // the end doesn't wait for one that hangs, and leaves none behind
    fake.set("hang");
    router.release(P);
    assert!(eventually(|| !fake.is_gone()));
    let start = Instant::now();
    let log = relay.stop();
    assert!(start.elapsed() < Duration::from_secs(8), "{start:?}");
    assert!(log.contains("nft still runs"), "{log}");
    assert!(fake.is_gone());
    assert_eq!(fake.read("two"), "");
    // no environment, and no descriptors but its own three
    assert_eq!(fake.read("environ"), "");
    let fds = fake.read("fds");
    assert!(
        !fds.contains("socket:") && !fds.contains("control"),
        "{fds}"
    );
    assert!(
        log.contains("filters of delegated prefixes failures="),
        "{log}"
    );
    router.check(1, &[ON_LINK], &["2001:db8:bad::1"]);
}

/// Without a working `nft` nothing starts, and `--check` says so.
#[test]
fn nft_fails_at_the_start() {
    if !as_root("nft_fails_at_the_start") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-start");
    let fake = FakeNft::new("start-nft");
    let empty = fake.0.join("empty");
    fs::create_dir(&empty).unwrap();
    let missing = "mount --bind \"$0/empty\" /usr/sbin";
    let present = "mount --bind \"$0/nft\" /usr/sbin/nft";
    pd.configure(BOTH, POOL);
    for (mode, mount, reason) in [
        ("ok", missing, "can't start /usr/sbin/nft"),
        ("fail", present, "nft refuses it: Error: it is broken"),
        ("hang", present, "took too long and was killed"),
    ] {
        fake.set(mode);
        for check in [true, false] {
            let mut command = fake.command_as(&pd, mount);
            if check {
                command.arg("--check");
            }
            let log = format!("relay_pd_filter_{mode}_{check}");
            // `output` doesn't wait that long
            command.stdout(fs::File::create(fake.0.join(&log)).unwrap());
            command.stderr(fs::File::create(fake.0.join("stderr")).unwrap());
            let status = command.status().unwrap();
            let text = fake.read(&log) + &fake.read("stderr");
            assert_eq!(status.code(), Some(1), "{text}");
            for text_part in [reason, "ingress_filter", "CAP_NET_ADMIN"] {
                assert!(text.contains(text_part), "{text_part:?} not in\n{text}");
            }
            assert!(!text.contains("dora-relay started"), "{text}");
        }
    }
    assert_eq!(nft("list tables"), "");
    router.check(1, &["2001:db8:bad::1"], &[]);
    // it changes nothing if it is right either
    fake.set("ok");
    let mut command = fake.command(&pd);
    let (status, text) = output({
        command.arg("--check");
        command
    });
    assert!(status.success() && text.contains("is valid"), "{text}");
    assert_eq!(nft("list tables"), "");
    // and nobody needs it without the filters
    pd.configure("next_hop_change: probe", POOL);
    let command = fake.command_as(&pd, missing);
    RelayProcess::spawn(command, "relay_pd_filter_without").stop();
}

/// Somebody else deletes the table, or changes it.
#[test]
fn somebody_else_deletes_the_table() {
    if !as_root("somebody_else_deletes_the_table") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-deleted");
    pd.configure(BOTH, POOL);
    let mut relay = pd.start("filter_deleted");
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1"], &["2001:db8:bad::1"]);
    for (i, command) in [
        "flush ruleset",
        "flush chain inet dora_relay sources",
        "add rule inet dora_relay forward accept",
    ]
    .into_iter()
    .enumerate()
    {
        nft(command);
        relay.wait_for_count("somebody else deleted or changed the nftables table", i + 1);
        wait_for_states(&pd, &[(P, "active", "active")]);
        router.check(1, &["2001:db8:4000::1", ON_LINK], &["2001:db8:bad::1"]);
        assert!(!table().contains("accept\n\t}"), "{}", table());
    }
    // the same with the same content, which is another table
    let ours = table();
    fs::write(pd.0.join("saved"), format!("flush ruleset\n{ours}")).unwrap();
    nft(&format!("-f {}", pd.0.join("saved").display()));
    relay.wait_for_count("somebody else deleted or changed", 4);
    let log = relay.stop();
    assert!(log.contains("failures=0 restored=4"), "{log}");
}

/// `CAP_NET_ADMIN` is needed for the filters only, and then `nft` inherits it.
#[test]
fn rights() {
    if !as_root("rights") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-rights");
    let user = Unprivileged::new("relay_v6.yaml");
    chown(pd.state(), Some(Unprivileged::UID), Some(Unprivileged::UID)).unwrap();
    let configure = |general: &str| {
        pd.configure(general, POOL);
        fs::copy(pd.config(), user.dir().join("relay.yaml")).unwrap();
    };
    configure(BOTH);
    let (status, out) = output(user.command("net_bind_service,net_raw"));
    assert!(!status.success(), "{out}");
    assert!(
        out.contains("CAP_NET_ADMIN") && out.contains("nft refuses it"),
        "{out}"
    );
    let all = "net_bind_service,net_raw,net_admin";
    let relay = RelayProcess::spawn(user.command(all), "relay_pd_filter_rights_1");
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1"], &["2001:db8:bad::1"]);
    relay.stop();
    // Switched off together with the right: it says what is left, and relays.
    configure("ingress_filter: false");
    let without = user.command("net_bind_service,net_raw");
    let relay = RelayProcess::spawn(without, "relay_pd_filter_rights_2");
    let log = relay.log();
    assert!(log.contains("can't remove the nftables table"), "{log}");
    router.delegate(&[(P, 900)]);
    relay.stop();
    let relay = RelayProcess::spawn(user.command(all), "relay_pd_filter_rights_3");
    assert!(relay.log().contains("removed the nftables table"));
    relay.stop();
}

/// The interface goes away and comes back with another index, and gets other addresses.
#[test]
fn an_interface_returns() {
    if !as_root("an_interface_returns") {
        return;
    }
    let mut router = Router::new();
    let pd = Pd::new("filter-returns");
    pd.configure(BOTH, POOL);
    let mut relay = pd.start("filter_returns");
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1"], &[]);
    let index = || run_in(NETNS, "cat /sys/class/net/relayc1/ifindex");
    let before = index();
    let handle = nft("-a -t list table inet dora_relay");
    run_in(NETNS, "ip link del relayc1");
    relay.wait_for_log("not relaying");
    add_link((ENDS, "relaycli1"), (NETNS, "relayc1"));
    configure(ENDS, "relaycli1", &["fe80::c1/64", "fe80::c9/64"]);
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    assert_ne!(index(), before);
    router.client = within(ENDS, || Port::open("relaycli1"));
    // at once, not only after the interfaces were read again
    let foreign = ["2001:db8:4001::1", "2001:db8:bad::1"];
    assert!(!router.passes(1, foreign[0]) && !router.passes(1, foreign[1]));
    router.check(1, &["2001:db8:4000::1", ON_LINK], &foreign);
    let first = |text: &str| text.lines().next().unwrap().to_owned();
    assert_eq!(
        first(&nft("-a -t list table inet dora_relay")),
        first(&handle)
    );

    // another network on the link
    let new = "2001:db8:11::99";
    assert!(!router.passes(1, new));
    run_in(NETNS, "ip -6 addr add 2001:db8:11::1/64 dev relayc1 nodad");
    router.check(1, &[new, ON_LINK, "2001:db8:4000::1"], &foreign);
    run_in(NETNS, "ip -6 addr del 2001:db8:11::1/64 dev relayc1");
    assert!(eventually(|| !router.passes(1, new)));
    relay.stop();
}

/// A binding that moves takes its source with it, and names of interfaces are only names.
#[test]
fn moves_and_strange_names() {
    if !as_root("moves_and_strange_names") {
        return;
    }
    let router = Router::new();
    let strange = "a'$`;{}#|&<>";
    let pd = Pd::new("filter-names");
    pd.configure(&format!("{BOTH}, next_hop_change: follow"), POOL);
    let yaml = fs::read_to_string(pd.config()).unwrap();
    let yaml = yaml.replace("name: relayc2", &format!("name: \"{strange}\""));
    fs::write(pd.config(), yaml).unwrap();
    // not with `run_in`, which would take the name apart
    let ip = |args: &[&str]| {
        let mut command = Command::new("ip");
        command.args(["-n", NETNS]).args(args);
        assert!(command.status().unwrap().success(), "{args:?}");
    };
    ip(&["link", "set", "relayc2", "down"]);
    ip(&["link", "set", "relayc2", "name", strange]);
    ip(&["link", "set", strange, "up"]);
    for address in ["2001:db8:2::1/64", "fe80::1/64"] {
        ip(&["-6", "addr", "replace", address, "dev", strange, "nodad"]);
    }
    let relay = pd.start("filter_names");
    assert!(table().contains(strange), "{}", table());
    router.delegate(&[(P, 900)]);
    wait_for_states(&pd, &[(P, "active", "active")]);
    // on the same link, by another address: the source stays permitted
    let ask = message(3, 1, &[1, 2, 3], &[ia_pd(1, &[(P, 900)])]);
    router.net.client.send(NEIGHBOUR, CLIENTS, 547, &ask);
    router.net.delegate(NEIGHBOUR, &[1, 2, 3], &[(P, 900)]);
    let moved = eventually(|| {
        let list = pd.list();
        list[0][2] == NEIGHBOUR && list[0][6] == "active"
    });
    assert!(moved, "{:?}", pd.list());
    router.check(1, &["2001:db8:4000::1"], &["2001:db8:4001::1"]);
    relay.stop();
}

/// The table that docs/relay.md proposes for the firewall, with the interfaces of the tests
fn firewall() -> String {
    let docs = include_str!("../../../docs/relay.md");
    let (_, rules) = docs.split_once("```text\ntable inet dora_relay {").unwrap();
    let (rules, _) = rules.split_once("```").unwrap();
    let rules = rules.replace("eth1", "relayc1").replace("eth2", "relayc2");
    assert!(rules.contains("{ \"relayc1\", \"relayc2\" }"), "{rules}");
    format!("table inet dora_relay {{{rules}")
}

/// The firewall blocks the clients from the boot on, until the relay agent replaces its
/// table. It goes on blocking if the start fails.
#[test]
fn a_table_of_the_firewall() {
    if !as_root("a_table_of_the_firewall") {
        return;
    }
    const FORGED: &str = "2001:db8:bad::1";
    const CHANGED: &str = "somebody else deleted or changed the nftables table";
    let router = Router::new();
    let pd = Pd::new("filter-boot");
    pd.configure(BOTH, POOL);
    let file = |name: &str, text: &str| {
        let path = pd.0.join(name);
        fs::write(&path, text).unwrap();
        format!("-f {}", path.display())
    };
    let only_ours = file("rules", &firewall());
    let flush = file("flush", &format!("flush ruleset\n{}", firewall()));
    let listing = || nft("-a -s list table inet dora_relay");
    router.check(1, &[FORGED], &[]);
    nft(&flush);
    let before = listing();
    let blocked = || {
        router.check(1, &[], &[ON_LINK, FORGED, "2001:db8:4000::1"]);
        router.check(2, &[], &["2001:db8:2::99", FORGED]);
        assert_eq!(listing(), before);
    };
    blocked();

    // a start that fails
    fs::write(pd.state_file(), "damaged").unwrap();
    fs::set_permissions(pd.state_file(), Permissions::from_mode(0o600)).unwrap();
    let (status, text) = output(pd.command());
    assert!(!status.success() && text.contains("state_file"), "{text}");
    blocked();
    fs::remove_file(pd.state_file()).unwrap();
    let mut check = pd.command();
    check.arg("--check");
    let (status, text) = output(check);
    assert!(status.success() && text.contains("is valid"), "{text}");
    blocked();

    // one that works
    let mut relay = router.nothing_passes_while(|| pd.start("filter_boot"));
    assert!(!table().contains("boot"), "{}", table());
    router.check(1, &[ON_LINK], &[FORGED]);
    router.check(2, &["2001:db8:2::99"], &[FORGED]);
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1"], &[FORGED]);
    // it finds only what it has made itself
    let restored = || relay.log().contains(CHANGED);
    thread::sleep(Duration::from_secs(6));
    assert!(!restored(), "{}", relay.log());

    // the firewall is loaded again
    for (i, rules) in [&flush, &only_ours].into_iter().enumerate() {
        router.nothing_passes_while(|| {
            nft(rules);
            relay.wait_for_count(CHANGED, i + 1);
        });
        wait_for_states(&pd, &[(P, "active", "active")]);
        assert!(!table().contains("boot"), "{}", table());
        router.check(1, &[ON_LINK, "2001:db8:4000::1"], &[FORGED]);
    }
    let log = relay.stop();
    assert!(log.contains("failures=0 restored=2"), "{log}");

    // With both filters off, nobody removes it, since nothing says that they were ever on.
    fs::remove_file(pd.state_file()).unwrap();
    pd.configure("ingress_filter: false", POOL);
    nft(&flush);
    let before = listing();
    pd.start("filter_boot_off").stop();
    assert_eq!(listing(), before);
    router.check(1, &[], &[ON_LINK, FORGED]);
}

/// The firewall adds its chain right after each write of the table, before the relay agent has
/// looked at that. The chain must not pass for ours, or the clients would stay blocked.
#[test]
fn a_reload_after_each_write() {
    if !as_root("a_reload_after_each_write") {
        return;
    }
    const CHANGED: &str = "somebody else deleted or changed the nftables table";
    let router = Router::new();
    let pd = Pd::new("filter-reload");
    pd.configure(BOTH, POOL);
    let fake = FakeNft::new("reload-nft");
    fs::write(fake.0.join("rules"), firewall()).unwrap();
    let writes = || fake.calls().lines().filter(|call| *call == "-f -").count();
    fake.set("reload");
    // DHCP doesn't wait until that is over
    let mut relay = RelayProcess::spawn(fake.command(&pd), "relay_pd_filter_reload");
    let (start, before) = (Instant::now(), writes());
    while start.elapsed() < Duration::from_secs(16) {
        // each time something else to write
        router.delegate(&[(P, 900)]);
        thread::sleep(Duration::from_millis(100));
    }
    // one at once, and then one each 5 seconds
    let more = writes() - before;
    assert!((3..=5).contains(&more), "{more}\n{}", relay.log());
    assert_eq!(states(&pd)[0].1, "pending");
    assert!(table().contains("chain boot"), "{}", table());
    router.check(1, &[], &[ON_LINK, "2001:db8:4000::1"]);
    // logged once as an error
    let log = relay.log();
    let errors = log.lines().filter(|line| line.contains("ERROR"));
    let errors: Vec<_> = errors.collect();
    assert!(
        errors.len() == 1 && errors[0].contains(CHANGED),
        "{errors:?}"
    );

    fake.set("ok");
    relay.wait_for_log("are up to date again");
    assert!(!table().contains("boot"), "{}", table());
    wait_for_states(&pd, &[(P, "active", "active")]);
    router.check(1, &[ON_LINK, "2001:db8:4000::1"], &["2001:db8:bad::1"]);
    let log = relay.stop();
    assert!(log.contains("failures=0 restored="), "{log}");
}

/// What the host is set to can open the filter.
#[test]
fn router_advertisements() {
    if !as_root("router_advertisements") {
        return;
    }
    let _router = Router::new();
    let pd = Pd::new("filter-ra");
    pd.configure(BOTH, POOL);
    for (value, warned) in [("2", true), ("0", false)] {
        let key = "net.ipv6.conf.relayc1.accept_ra";
        run_in(NETNS, &format!("sysctl -qw {key}={value}"));
        let mut check = pd.command();
        check.arg("--check");
        let (status, text) = output(check);
        assert!(status.success(), "{text}");
        let log = pd.start(&format!("filter_ra_{value}")).stop();
        for text in [text, log] {
            let found = text.contains("accept_ra is 2 on relayc1");
            assert_eq!(found, warned, "{text}");
            assert!(!text.contains("on relayc2, so"), "{text}");
        }
    }
}

/// T-pd-filter with as much as the config permits: how long it takes, and that relaying
/// doesn't notice.
#[test]
fn a_full_table() {
    const COUNT: u32 = 16_384;
    if !as_root("a_full_table") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-full");
    pd.configure_client(
        &format!("{BOTH}, max_bindings: {COUNT}"),
        POOL,
        &format!("max_bindings: {COUNT}"),
    );
    let now = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_secs();
    let entry = |i: u32| {
        format!(
            "{{\"prefix\":\"2001:db8:4{:03x}:{:x}::/56\",\"interface\":\"relayc1\",\"next_hop\":\
             \"fe80::c1\",\"client\":\"0003{i:08x}\",\"iaid\":1,\"link_layer\":\
             \"02:00:00:00:{:02x}:{:02x}\",\"expires_at\":{}}}",
            i >> 8,
            (i & 255) << 8,
            i >> 8,
            i & 255,
            now + 90_000
        )
    };
    let entries: Vec<_> = (0..COUNT).map(entry).collect();
    let state = format!(
        "{{\"version\":1,\"written_at\":{now},\"bindings\":[{}]}}",
        entries.join(",")
    );
    fs::write(pd.state_file(), state).unwrap();
    fs::set_permissions(pd.state_file(), Permissions::from_mode(0o600)).unwrap();
    let start = Instant::now();
    let relay = pd.start("filter_full");
    println!("the start took {:?}", start.elapsed());
    assert!(relay.log().contains("restored=16384"), "{}", relay.log());
    let last = "2001:db8:403f:ff00::1";
    router.check(1, &[last, "2001:db8:4000::1"], &["2001:db8:4040::1"]);
    // a new network on the link has the whole table written again
    let rewrite = |i: u8| {
        run_in(
            NETNS,
            &format!("ip -6 addr add 2001:db8:1{i}::1/64 dev relayc1 nodad"),
        );
    };
    let mut times = Vec::new();
    let start = Instant::now();
    let mut rewrites = 0;
    while start.elapsed() < Duration::from_secs(20) {
        if start.elapsed().as_secs() / 6 >= rewrites {
            rewrites += 1;
            rewrite(rewrites as u8);
        }
        // Every second one is refused by the limit, and relayed too.
        let sent = Instant::now();
        let duid = [0, 3, 0, 0, 0, 0];
        router
            .net
            .delegate(CLIENT_1, &duid, &[("2001:db8:4100::/56", 900)]);
        router
            .net
            .delegate(CLIENT_1, &duid, &[("2001:db8:4000::/56", 900)]);
        times.push(sent.elapsed() / 2);
    }
    times.sort();
    let of = |part: usize| times[(times.len() - 1) * part / 1000];
    println!(
        "{} replies: median {:?}, 99.9 % {:?}, longest {:?}",
        times.len() * 2,
        of(500),
        of(999),
        of(1000)
    );
    assert!(of(1000) < Duration::from_millis(500), "{:?}", of(1000));
    router.check(1, &[last, "2001:db8:12::99"], &["2001:db8:4040::1"]);
    let start = Instant::now();
    // more than fits into a pipe, so not with `Pd::list`
    let file = pd.0.join("list");
    let mut command = Command::new(integration_tests::bin_path("dora-relay"));
    command.args(["bindings", "list", "--json", "-c"]);
    command
        .arg(pd.config())
        .stdout(fs::File::create(&file).unwrap());
    assert!(command.status().unwrap().success());
    println!("`list` took {:?}", start.elapsed());
    let list = fs::read_to_string(file).unwrap();
    let active = |filter: &str| list.matches(&format!("\"{filter}\": \"active\"")).count();
    let count = usize::try_from(COUNT).unwrap();
    // one may have been renewed since the last change
    for filter in ["ingress_filter", "loop_filter"] {
        assert!(active(filter) >= count - 1, "{}", active(filter));
    }
    let start = Instant::now();
    let log = relay.stop();
    println!("the end took {:?}", start.elapsed());
    assert!(!log.contains("ERROR"), "{log}");
}

/// A client goes on sending while its prefix is renewed and others come and go.
#[test]
fn nothing_is_lost_while_it_changes() {
    if !as_root("nothing_is_lost_while_it_changes") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-lossless");
    pd.configure(BOTH, POOL);
    let relay = pd.start("filter_lossless");
    router.delegate(&[(P, 900)]);
    router.check(1, &["2001:db8:4000::1"], &[]);
    let start = Instant::now();
    let mut sent = 0;
    while start.elapsed() < Duration::from_secs(8) {
        // the rounds of the filter take about a second, so each has something to write
        if sent % 20 == 0 {
            let other = if sent % 40 == 0 { 900 } else { 0 };
            router.delegate(&[(P, 900 + sent), (Q, other)]);
        }
        assert!(router.passes(1, "2001:db8:4000::1"), "after {sent}");
        assert!(!sent.is_multiple_of(100) || !router.passes(1, "2001:db8:bad::1"));
        sent += 1;
    }
    println!("{sent} packets, none lost");
    let log = relay.stop();
    assert!(!log.contains("ERROR"), "{log}");
}

/// The largest listing of our own table is still known as ours: so it isn't cut off, and the
/// table isn't written again and again.
#[test]
fn the_widest_range_of_lengths() {
    if !as_root("the_widest_range_of_lengths") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-widest");
    pd.configure(BOTH, "fc00::/8");
    let yaml = fs::read_to_string(pd.config()).unwrap();
    let yaml = yaml.replacen("min_length: 48", "min_length: 8", 1);
    assert!(yaml.contains("min_length: 8,"), "{yaml}");
    fs::write(pd.config(), yaml).unwrap();
    let relay = pd.start("filter_widest");
    let listing = || nft("-a -s -t list table inet dora_relay");
    let before = listing();
    println!("the listing has {} bytes", before.len());
    assert!(before.contains("set loop_ether_8 {") && before.contains("set source_64 {"));
    // `MAX_OUTPUT` is 64 KiB. At /3, the shortest that the config permits, it is a tenth more.
    assert!(before.len() < 48 * 1024, "{}", before.len());
    // more than two rounds of the comparison
    thread::sleep(Duration::from_secs(11));
    router.delegate(&[("fc12::/16", 900)]);
    router.check(1, &["fc12:ffff::1"], &["fc13::1"]);
    // the handles would be others
    assert_eq!(listing(), before);
    let log = relay.stop();
    assert!(!log.contains("ERROR"), "{log}");
}

/// A stop while `nft` hangs ends that, starts no other one, and doesn't claim that it couldn't.
/// Without the check for that, nearly each of these stops was wrong in one way or the other.
#[test]
fn a_stop_while_nft_hangs() {
    if !as_root("a_stop_while_nft_hangs") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-hangs");
    pd.configure(BOTH, POOL);
    let fake = FakeNft::new("hangs-nft");
    for turn in 0..8 {
        fake.set("ok");
        let name = format!("relay_pd_filter_hangs_{turn}");
        let relay = RelayProcess::spawn(fake.command(&pd), &name);
        fake.set("hang");
        router.delegate(&[(P, 900 + turn)]);
        let hangs = || {
            let pid = fake.read("pid");
            let command = fs::read(format!("/proc/{}/cmdline", pid.trim()));
            command.is_ok_and(|command| command.starts_with(b"/bin/sleep"))
        };
        assert!(eventually(hangs), "{turn}: {}", relay.log());
        let hanging = fake.calls();
        let start = Instant::now();
        let log = relay.stop();
        assert!(start.elapsed() < Duration::from_secs(7), "{start:?}");
        assert!(fake.is_gone(), "{turn}: {log}");
        assert_eq!(fake.calls(), hanging, "{turn}: {log}");
        assert!(log.contains("nft still runs"), "{turn}: {log}");
        assert!(!log.contains("can't be ended"), "{turn}: {log}");
        thread::sleep(Duration::from_millis(1200));
        assert_eq!(fake.calls(), hanging, "{turn}");
    }
}

/// A stop tries once more what has failed, and doesn't wait for the timer.
#[test]
fn a_stop_after_a_failure() {
    if !as_root("a_stop_after_a_failure") {
        return;
    }
    let router = Router::new();
    let pd = Pd::new("filter-stop");
    pd.configure(BOTH, POOL);
    let fake = FakeNft::new("stop-nft");
    let mut relay = RelayProcess::spawn(fake.command(&pd), "relay_pd_filter_stop");
    fake.set("fail");
    router.delegate(&[(P, 900)]);
    relay.wait_for_log("can't change the filters of delegated prefixes");
    router.check(1, &[ON_LINK], &["2001:db8:4000::1"]);
    fake.set("ok");
    let start = Instant::now();
    let log = relay.stop();
    assert!(start.elapsed() < Duration::from_millis(1500), "{start:?}");
    assert!(!log.contains("nft still runs"), "{log}");
    router.check(1, &["2001:db8:4000::1"], &["2001:db8:bad::1"]);
}
