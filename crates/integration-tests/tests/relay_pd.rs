//! What `dora-relay` remembers of delegated prefixes (RFC 8987): what it learns, and from
//! whom, over a restart, and with a disk or a user of the control socket that doesn't do its
//! part. No routes and no filters are installed.
//!
//! See `common/relay_v6.rs` for the links. The tests need root and run themselves again
//! with sudo.
#[allow(dead_code)]
mod common;

use std::{
    fs::{self, File, Permissions},
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown},
        net::UnixStream,
    },
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use common::{
    env::{DhcpServerEnv, run_cmd, run_cmd_ignore_failure},
    relay::{NETNS, Port, RelayProcess, Unprivileged, as_root, eventually, mac_in, output, within},
    relay_v6::{CLIENTS, ENDS, LINK_1, LINK_2, LinksV6, UPSTREAM, Udp, configure, ip, run_in},
};
use integration_tests::bin_path;

/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
const SERVER: &str = "2001:db8::1";
const CLIENT_1: &str = "fe80::c1";
/// on the link of the first one
const NEIGHBOUR: &str = "fe80::c9";
const CLIENT_2: &str = "fe80::c2";
/// allowed on the first link
const P: &str = "2001:db8:4000::/56";
const Q: &str = "2001:db8:4001::/56";
/// on the second
const R: &str = "2001:db8:5000::/56";
const DUID: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
const DUID_TEXT: &str = "00030001020000000001";
const RELEASE: u8 = 8;
const REPLY: u8 = 7;

fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

/// An IA_PD with prefixes and their valid lifetimes
fn ia_pd(iaid: u32, prefixes: &[(&str, u32)]) -> Vec<u8> {
    let mut data = [iaid, 0, 0].map(u32::to_be_bytes).concat();
    for (prefix, valid) in prefixes {
        let (addr, len) = prefix.split_once('/').unwrap();
        let lifetimes = [(*valid).min(600), *valid].map(u32::to_be_bytes).concat();
        let len = [len.parse().unwrap()];
        data.extend(option(
            26,
            &[&lifetimes[..], &len, &ip(addr).octets()].concat(),
        ));
    }
    option(25, &data)
}

fn message(kind: u8, xid: u8, duid: &[u8], options: &[Vec<u8>]) -> Vec<u8> {
    let ids = [option(1, duid), option(2, &[0, 2, 9])].concat();
    [&[kind, 0, 0, xid][..], &ids, &options.concat()].concat()
}

/// The state of one relay agent: its config, state file and socket. Removed on drop.
struct Pd(PathBuf);

impl Pd {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("dora-pd-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        let this = Self(dir);
        fs::create_dir(this.state()).unwrap();
        fs::set_permissions(this.state(), Permissions::from_mode(0o700)).unwrap();
        this.configure("next_hop_change: probe", "2001:db8:4000::/36");
        this
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    fn state_file(&self) -> PathBuf {
        self.state().join("bindings.json")
    }

    fn socket(&self) -> PathBuf {
        self.state().join("control.sock")
    }

    fn config(&self) -> PathBuf {
        self.0.join("relay.yaml")
    }

    fn configure(&self, general: &str, allowed: &str) {
        // not shorter than `allowed`, which the config doesn't permit
        let (_, len) = allowed.split_once('/').unwrap();
        let min_length = len.parse::<u8>().unwrap().max(48);
        let (state_file, socket) = (self.state_file(), self.socket());
        let (state_file, socket) = (state_file.display(), socket.display());
        let yaml = format!(
            "
upstream_interfaces: [relayup]
v6: {{servers: [{{address: '{SERVER}'}}]}}
prefix_delegation: {{state_file: {state_file}, control_socket: {socket}, {general}}}
client_interfaces:
  - name: relayc1
    v6:
      prefix_delegation:
        allowed: [{{prefix: '{allowed}', min_length: {min_length}, max_length: 64}}]
  - name: relayc2
    v6:
      prefix_delegation:
        allowed: [{{prefix: '2001:db8:5000::/36', min_length: 48, max_length: 64}}]
"
        );
        fs::write(self.config(), yaml).unwrap();
        fs::set_permissions(self.config(), Permissions::from_mode(0o644)).unwrap();
    }

    fn command(&self) -> Command {
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NETNS, &bin_path("dora-relay"), "-c"])
            .arg(self.config())
            .args(["--dora-log", "debug"])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        command
    }

    fn start(&self, name: &str) -> RelayProcess {
        RelayProcess::spawn(self.command(), &format!("relay_pd_{name}"))
    }

    /// `dora-relay bindings …`: whether that worked, and what it says
    fn bindings(&self, args: &[&str]) -> (bool, String) {
        let mut command = Command::new(bin_path("dora-relay"));
        command.arg("bindings").args(args).arg("-c");
        command.arg(self.config());
        let (status, out) = output(command);
        (status.success(), out)
    }

    /// The columns of `list`
    fn list(&self) -> Vec<Vec<String>> {
        let (ok, out) = self.bindings(&["list"]);
        assert!(ok, "{out}");
        assert!(out.starts_with("PREFIX "), "{out}");
        let words = |line: &str| line.split_whitespace().map(str::to_owned).collect();
        out.lines().skip(1).map(words).collect()
    }

    /// The prefixes and next hops of `list`
    fn hops(&self) -> Vec<(String, String)> {
        let list = self.list().into_iter();
        list.map(|row| (row[0].clone(), row[2].clone())).collect()
    }

    fn has(&self, expected: &[(&str, &str)]) {
        let expected = expected
            .iter()
            .map(|(p, hop)| (p.to_string(), hop.to_string()));
        assert_eq!(self.hops(), expected.collect::<Vec<_>>());
    }

    /// Wait until the file has `count` bindings.
    fn wait_until_saved(&self, count: usize) {
        let saved = || fs::read_to_string(self.state_file()).unwrap_or_default();
        let done = eventually(|| saved().matches("\"prefix\"").count() == count);
        assert!(done, "{}", saved());
    }
}

impl Drop for Pd {
    fn drop(&mut self) {
        run_cmd_ignore_failure(&format!("umount {}", self.state().display()));
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The links, and who sends on them.
struct Net {
    server: Udp,
    client: Udp,
    client_2: Udp,
    _links: LinksV6,
}

impl Net {
    fn new() -> Self {
        let links = LinksV6::new();
        run_in(ENDS, "ip -6 addr add fe80::c9/64 dev relaycli1 nodad");
        Self {
            server: links.fake_servers(&[SERVER]),
            client: Udp::open(ENDS, "relaycli1", 546),
            client_2: Udp::open(ENDS, "relaycli2", 546),
            _links: links,
        }
    }

    /// The server sends this to the client, which has to get exactly that.
    fn reply(&self, peer: &str, message: &[u8]) {
        let (link, interface, client) = match peer {
            CLIENT_2 => (LINK_2, "relayc2", &self.client_2),
            _ => (LINK_1, "relayc1", &self.client),
        };
        let header = [&[13, 0][..], &ip(link).octets(), &ip(peer).octets()].concat();
        let options = [option(18, interface.as_bytes()), option(9, message)].concat();
        let relayed = [header, options].concat();
        self.server.send(SERVER, UPSTREAM, 547, &relayed);
        let got = client.receive(WAIT, |_| true).expect("the reply");
        assert_eq!((got.payload, got.destination), (message.to_vec(), ip(peer)));
    }

    /// The server delegates prefixes to the client.
    fn delegate(&self, peer: &str, duid: &[u8], prefixes: &[(&str, u32)]) {
        self.reply(peer, &message(REPLY, 1, duid, &[ia_pd(1, prefixes)]));
    }

    /// The client sends this, and the server has to get it.
    fn request(&self, source: &str, message: &[u8]) {
        let client = match source {
            CLIENT_2 => &self.client_2,
            _ => &self.client,
        };
        client.send(source, CLIENTS, 547, message);
        let got = self.server.receive(WAIT, |_| true).expect("the request");
        assert!(got.payload.ends_with(&option(9, message)), "{got:?}");
    }
}

/// T-pd-learn, T-pd-release, T-pd-steer, T-pd-limit: from the Reply to the Release
#[test]
fn learned_and_released() {
    if !as_root("learned_and_released") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("learn");
    let mut relay = pd.start("learn");
    // three threads, two of which wait
    assert_eq!(relay.proc_status("Threads"), "3");
    pd.has(&[]);
    // only the Reply counts
    net.request(CLIENT_1, &message(3, 1, DUID, &[ia_pd(1, &[(P, 0)])]));
    net.reply(CLIENT_1, &message(2, 1, DUID, &[ia_pd(1, &[(P, 900)])]));
    pd.has(&[]);
    let forever = [ia_pd(7, &[(P, 900), (Q, u32::MAX)])];
    net.reply(CLIENT_1, &message(REPLY, 1, DUID, &forever));
    // one identifier on two links is two clients
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    let list = pd.list();
    let mac = mac_in(ENDS, "relaycli1")
        .map(|b| format!("{b:02x}"))
        .join(":");
    let left: u32 = list[0][3].parse().unwrap();
    assert!((880..=900).contains(&left), "{list:?}");
    let expected = [P, "relayc1", CLIENT_1, &list[0][3], "7", &mac, DUID_TEXT];
    assert_eq!(list[0], expected);
    assert_eq!(list[1][..5], [Q, "relayc1", CLIENT_1, "infinite", "7"]);
    // nobody asked there
    assert_eq!(
        list[2][1..],
        ["relayc2", CLIENT_2, &list[2][3], "1", "-", DUID_TEXT]
    );
    let (ok, json) = pd.bindings(&["list", "--json"]);
    assert!(
        ok && json.contains("\"remaining_lifetime\": null"),
        "{json}"
    );
    assert_eq!(json.matches("\"prefix\"").count(), 3);

    // the right identifiers from elsewhere
    let release = message(RELEASE, 2, DUID, &[ia_pd(7, &[(P, 0)])]);
    net.request(CLIENT_2, &release);
    net.request(NEIGHBOUR, &release);
    assert_eq!(pd.list().len(), 3);
    // before the server says anything, and once more
    net.request(CLIENT_1, &release);
    pd.has(&[(Q, CLIENT_1), (R, CLIENT_2)]);
    net.request(CLIENT_1, &release);
    net.request(CLIENT_1, &message(RELEASE, 3, DUID, &[ia_pd(7, &[])]));
    pd.has(&[(R, CLIENT_2)]);
    net.delegate(CLIENT_2, DUID, &[(R, 0)]);
    pd.has(&[]);

    // hostile ones are relayed like the others
    net.reply(
        CLIENT_1,
        &[&message(REPLY, 1, DUID, &forever)[..], &[0, 25, 9]].concat(),
    );
    net.delegate(
        CLIENT_1,
        DUID,
        &[(R, 900), ("2001:db8:4000::/47", 900), ("::/0", 900)],
    );
    pd.has(&[]);
    let many: Vec<_> = (0..40)
        .map(|i| format!("2001:db8:4000:{i:x}::/64"))
        .collect();
    let many: Vec<_> = many.iter().map(|prefix| (&prefix[..], 900)).collect();
    net.delegate(CLIENT_1, DUID, &many);
    assert_eq!(pd.list().len(), 8);
    // it takes a second until it is gone
    net.delegate(CLIENT_2, DUID, &[(R, 1)]);
    relay.wait_for_log("a delegated prefix expired");
    assert_eq!(pd.list().len(), 8);

    let mode = |path| fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!((mode(pd.state_file()), mode(pd.socket())), (0o600, 0o600));
    let log = relay.stop();
    assert!(!pd.socket().exists());
    assert!(log.contains("prefixes_refused=36 dropped="), "{log}");
    assert!(
        log.contains("the client has `max_bindings_per_client`"),
        "{log}"
    );
    assert!(!log.contains(DUID_TEXT), "{log}");
}

/// A Neighbor Advertisement as the old next hop would send it, as a frame
fn advertisement(source_mac: [u8; 6], to_mac: [u8; 6], hop_limit: u8) -> Vec<u8> {
    let (old, relay) = (ip(CLIENT_1).octets(), ip("fe80::1").octets());
    let mut icmp = [&[136, 0, 0, 0, 0x60, 0, 0, 0][..], &old].concat();
    let summed = [&old[..], &relay, &[0, 0, 0, 24, 0, 0, 0, 58], &icmp].concat();
    let mut sum: u32 = summed
        .chunks(2)
        .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    icmp[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let head = [0x86, 0xdd, 0x60, 0, 0, 0, 0, 24, 58, hop_limit];
    [&to_mac[..], &source_mac, &head, &old, &relay, &icmp].concat()
}

/// T-pd-move: a prefix moves only if its old next hop is gone. A copied identifier isn't
/// enough.
#[test]
fn moves_if_the_old_next_hop_is_gone() {
    if !as_root("moves_if_the_old_next_hop_is_gone") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("move");
    let mut relay = pd.start("move");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    // another client in the same place is no question
    net.delegate(CLIENT_1, &[1, 2, 3], &[(P, 900)]);
    assert_eq!(pd.list()[0][6], "010203");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);

    net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
    relay.wait_for_log("still answers");
    pd.has(&[(P, CLIENT_1)]);

    // Somebody sends so much that an answer could be lost: then it isn't known either.
    let done = std::sync::atomic::AtomicBool::new(false);
    let port = within(ENDS, || Port::open("relaycli1"));
    let relay_mac = mac_in(NETNS, "relayc1");
    let mac = [2, 0, 0, 0, 0, 0xa];
    run_in(ENDS, "ip -6 addr del fe80::c1/64 dev relaycli1");
    thread::scope(|scope| {
        let flood = scope.spawn(|| {
            let mut frame = advertisement(mac, relay_mac, 255);
            // for nobody's question, and with a wrong checksum
            let last = frame.len() - 1;
            frame[last] ^= 1;
            let end = Instant::now() + 4 * WAIT;
            while !done.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < end {
                port.send_frame(&frame);
                thread::sleep(Duration::from_millis(1));
            }
        });
        net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
        let unknown = eventually(|| relay.log().contains("isn't known whether"));
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        flood.join().unwrap();
        assert!(unknown, "{}", relay.log());
    });
    pd.has(&[(P, CLIENT_1)]);

    // Now it is gone, and what was not sent on this link doesn't count.
    let other_port = within(ENDS, || Port::open("relaycli2"));
    let other_mac = mac_in(NETNS, "relayc2");
    net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
    let moved = eventually(|| {
        port.send_frame(&advertisement(mac, relay_mac, 64));
        other_port.send_frame(&advertisement(mac, other_mac, 255));
        pd.hops() == [(P.to_owned(), NEIGHBOUR.to_owned())]
    });
    assert!(moved, "{}", relay.log());

    // The link goes down while the question is open. That says nothing about who is there.
    run_in(ENDS, "ip -6 addr add fe80::c1/64 dev relaycli1 nodad");
    run_in(ENDS, "ip -6 addr del fe80::c9/64 dev relaycli1");
    let unknown = "isn't known whether";
    let before = relay.log().matches(unknown).count();
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    run_in(ENDS, "ip link set relaycli1 down");
    relay.wait_for_count(unknown, before + 1);
    pd.has(&[(P, NEIGHBOUR)]);
    let log = relay.stop();
    assert!(log.contains("prefixes_refused=3 "), "{log}");
}

/// A tunnel with this end in the namespace of the relay agent. The other end is the file: a
/// read gives an IPv6 packet, or an error if there is none.
fn tunnel(name: &str) -> File {
    within(NETNS, || {
        let mut options = File::options();
        options.read(true).write(true);
        options.custom_flags(nix::libc::O_NONBLOCK);
        let file = options.open("/dev/net/tun").unwrap();
        // a `struct ifreq`: the name, then IFF_TUN and IFF_NO_PI
        let mut request = [0_u8; 40];
        request[..name.len()].copy_from_slice(name.as_bytes());
        request[16..18].copy_from_slice(&0x1001_u16.to_ne_bytes());
        const TUNSETIFF: u32 = 0x4004_54ca;
        // SAFETY: the descriptor is open, and the request takes a `struct ifreq`, which has
        // 40 bytes. The kernel only reads and writes those before it returns.
        let result =
            unsafe { nix::libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, request.as_mut_ptr()) };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        file
    })
}

/// In a tunnel, which has no link-layer addresses, the old next hop is asked too. It isn't
/// taken for gone because the interface looks different.
#[test]
fn asks_in_a_tunnel() {
    if !as_root("asks_in_a_tunnel") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("tunnel");
    run_in(NETNS, "ip link del relayc1");
    let mut tunnel = tunnel("relayc1");
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    let relay = pd.start("tunnel");
    let delegate = |peer: &str| {
        let header = [&[13, 0][..], &ip(LINK_1).octets(), &ip(peer).octets()].concat();
        let message = message(REPLY, 1, DUID, &[ia_pd(1, &[(P, 900)])]);
        let options = [option(18, b"relayc1"), option(9, &message)].concat();
        net.server
            .send(SERVER, UPSTREAM, 547, &[header, options].concat());
    };
    let has = |peer: &str| eventually(|| pd.hops() == [(P.to_owned(), peer.to_owned())]);
    delegate(CLIENT_1);
    assert!(has(CLIENT_1), "{}", relay.log());
    delegate(NEIGHBOUR);
    // nobody answers
    assert!(has(NEIGHBOUR), "{}", relay.log());
    let mut packet = [0; 1500];
    let mut asked = 0;
    while let Ok(len) = tunnel.read(&mut packet) {
        let target = ip(CLIENT_1).octets();
        // a Neighbor Solicitation right after the IPv6 header
        asked += u32::from(len >= 64 && packet[40] == 135 && packet[48..64] == target);
    }
    assert_eq!(asked, 3, "{}", relay.log());
    relay.stop();
}

/// `follow` needs no right that DHCPv6 doesn't need, and `probe` names the one it needs. The
/// state belongs to the user of the relay agent.
#[test]
fn follow_and_probe_without_rights() {
    if !as_root("follow_and_probe_without_rights") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("follow");
    let user = Unprivileged::new("relay_v6.yaml");
    chown(pd.state(), Some(Unprivileged::UID), Some(Unprivileged::UID)).unwrap();
    let configure = |change: &str| {
        pd.configure(&format!("next_hop_change: {change}"), "2001:db8:4000::/36");
        let yaml = fs::read_to_string(pd.config()).unwrap();
        let plain = "v6:\n      client_link_layer_address: false\n";
        fs::write(pd.config(), yaml.replace("v6:\n", plain)).unwrap();
        fs::copy(pd.config(), user.dir().join("relay.yaml")).unwrap();
    };
    configure("probe");
    let (status, out) = output(user.command("net_bind_service"));
    assert!(!status.success(), "{out}");
    assert!(out.contains("prefix_delegation.next_hop_change"), "{out}");
    assert!(out.contains("CAP_NET_RAW"), "{out}");

    configure("follow");
    let relay = RelayProcess::spawn(user.command("net_bind_service"), "relay_pd_follow");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
    // at once, although the old one is there; and root may ask too
    pd.has(&[(P, NEIGHBOUR)]);
    let owner = |path| fs::metadata(path).unwrap().uid();
    assert_eq!(owner(pd.state_file()), Unprivileged::UID);
    assert_eq!(owner(pd.socket()), Unprivileged::UID);

    // another user can't, also if the directory lets him in, and the socket
    fs::set_permissions(pd.state(), Permissions::from_mode(0o711)).unwrap();
    let ask = || {
        let mut command = Command::new("setpriv");
        command
            .args(["--reuid=4711", "--regid=4711", "--clear-groups"])
            .arg(user.dir().join("dora-relay"))
            .args(["bindings", "list", "-c"])
            .arg(pd.config());
        output(command)
    };
    let (status, out) = ask();
    assert!(
        !status.success() && out.contains("Permission denied"),
        "{out}"
    );
    fs::set_permissions(pd.socket(), Permissions::from_mode(0o666)).unwrap();
    let (status, out) = ask();
    assert!(!status.success() && !out.contains(P), "{out}");
    let log = relay.stop();
    assert!(
        log.contains("a connection to the control socket failed"),
        "{log}"
    );
}

/// T-pd-store: restarts, also after SIGKILL, with another config, and with a file that can't
/// be used
#[test]
fn restarts() {
    if !as_root("restarts") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("restart");
    let relay = pd.start("restart_1");
    net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, u32::MAX)]);
    // at once after that: the last changes are saved at the end
    net.delegate(CLIENT_2, DUID, &[(R, 2)]);
    relay.stop();
    pd.wait_until_saved(3);
    let written = Instant::now();
    assert!(eventually(|| written.elapsed() > Duration::from_secs(3)));

    let mut relay = pd.start("restart_2");
    assert!(
        relay.log().contains("restored=2 expired=1 dropped=0"),
        "{}",
        relay.log()
    );
    pd.has(&[(P, CLIENT_1), (Q, CLIENT_1)]);
    let left: u32 = pd.list()[0][3].parse().unwrap();
    assert!((870..=897).contains(&left), "{left}");
    net.delegate(CLIENT_1, DUID, &[(P, 1000)]);
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    pd.wait_until_saved(3);
    relay.kill();
    assert!(pd.socket().exists());

    // the first link has other prefixes now, and what is left of the socket doesn't matter
    pd.configure("next_hop_change: probe", "2001:db8:4001::/48");
    let mut relay = pd.start("restart_3");
    let log = relay.log();
    assert!(log.contains("restored=2 expired=0 dropped=1"), "{log}");
    assert!(
        log.contains("a saved binding is dropped: 2001:db8:4000::/56 on relayc1"),
        "{log}"
    );
    pd.has(&[(Q, CLIENT_1), (R, CLIENT_2)]);
    relay.kill();

    let good = fs::read_to_string(pd.state_file()).unwrap();
    for (bad, reason) in [
        (&good[..good.len() / 2], "it is damaged"),
        ("", "it is damaged"),
        (
            &good.replace("\"version\":1", "\"version\":2"),
            "it has version 2",
        ),
    ] {
        fs::write(pd.state_file(), bad).unwrap();
        let (status, out) = output(pd.command());
        assert!(!status.success(), "{out}");
        for text in ["prefix_delegation.state_file", reason, "move the file away"] {
            assert!(out.contains(text), "{text:?} not in\n{out}");
        }
        // it is left as it is
        assert_eq!(fs::read_to_string(pd.state_file()).unwrap(), bad);
    }
    // and nobody else could have changed it
    fs::write(pd.state_file(), &good).unwrap();
    fs::set_permissions(pd.state(), Permissions::from_mode(0o770)).unwrap();
    let (status, out) = output(pd.command());
    assert!(
        !status.success() && out.contains("needs mode 0700"),
        "{out}"
    );
    // nor anybody who owns the directory or the file
    fs::set_permissions(pd.state(), Permissions::from_mode(0o700)).unwrap();
    let somebody = Some(Unprivileged::UID);
    for path in [pd.state(), pd.state_file()] {
        chown(&path, somebody, somebody).unwrap();
        let (status, out) = output(pd.command());
        assert!(
            !status.success() && out.contains("belongs to another user"),
            "{out}"
        );
        chown(&path, Some(0), Some(0)).unwrap();
    }
}

/// T-pd-cli
#[test]
fn clear_and_errors() {
    if !as_root("clear_and_errors") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("clear");
    let refused = |args: &[&str], text: &str| {
        let (ok, out) = pd.bindings(args);
        assert!(
            !ok && out.contains(text),
            "{args:?}: {text:?} not in\n{out}"
        );
    };
    refused(&["list"], "can't ask the relay agent through");
    let mut relay = pd.start("clear");
    let fill = || {
        net.delegate(CLIENT_1, DUID, &[(P, 900), (Q, 900)]);
        net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    };
    for (args, cleared) in [
        (&["--prefix", P][..], 1),
        (&["--prefix", "2001:db8:4000::/36"], 0),
        (&["--client", DUID_TEXT], 3),
        (&["--client", "00:03:00:01:02:00:00:00:00:01"], 3),
        (&["--client", "010203"], 0),
        (&["--interface", "relayc1"], 2),
        (&["--all"], 3),
    ] {
        fill();
        let (ok, out) = pd.bindings(&[&["clear"], args].concat());
        assert!(ok, "{out}");
        assert_eq!(out, format!("cleared {cleared}\n"), "{args:?}");
        assert_eq!(pd.list().len(), 3 - cleared);
    }
    refused(
        &["clear", "--interface", "relayup"],
        "not a client interface",
    );
    refused(&["clear"], "required");
    refused(&["clear", "--all", "--prefix", P], "cannot be used with");
    refused(&["clear", "--client", "xy"], "hexadecimal");

    // Somebody who says nothing, or nonsense, holds up others for 5 seconds at most, and the
    // relaying not at all.
    let silent = UnixStream::connect(pd.socket()).unwrap();
    let mut long = UnixStream::connect(pd.socket()).unwrap();
    // it may be closed before all is written
    let _ = long.write_all(&[b' '; 100_000]);
    for _ in 0..20 {
        let start = Instant::now();
        fill();
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    let start = Instant::now();
    // the client gives up at the same time, so perhaps not the first time
    assert!(eventually(|| pd.bindings(&["list"]).0));
    assert!(start.elapsed() < 3 * WAIT);
    let mut end = String::new();
    // an end or an error, but no answer
    let _ = (&silent).read_to_string(&mut end);
    assert_eq!(end, "");
    relay.wait_for_log("bindings of delegated prefixes were cleared");
    let log = relay.stop();
    for text in [
        "uid=0 what=prefix 2001:db8:4000::/56 removed=1",
        "what=a client removed=3",
    ] {
        assert!(log.contains(text), "{text:?} not in\n{log}");
    }
    assert!(!log.contains(DUID_TEXT), "{log}");

    // it isn't running any more, and a config without it
    refused(&["list"], "can't ask the relay agent through");
    fs::write(
        pd.config(),
        "upstream_interfaces: [a]\nclient_interfaces: []\n",
    )
    .unwrap();
    refused(&["list"], "the config has no `prefix_delegation`");
}

/// A full disk ends neither the relaying nor the program, not even at the start.
#[test]
fn a_full_disk() {
    if !as_root("a_full_disk") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("disk");
    let state = pd.state();
    let dir = state.display();
    run_cmd(&format!("mount -t tmpfs -o size=64k,mode=0700 tmpfs {dir}"));
    let filler = state.join("filler");
    let fill = || {
        let mut file = File::create(&filler).unwrap();
        // until there is no room
        while file.write_all(&[0; 4096]).is_ok() {}
    };
    fill();
    let mut relay = pd.start("disk");
    assert!(relay.log().contains("can't write the state file now"));
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    pd.has(&[(P, CLIENT_1)]);
    relay.wait_for_log("can't write the state file; a restart would lose");
    fs::remove_file(&filler).unwrap();
    relay.wait_for_log("the state file is written again");
    pd.wait_until_saved(1);
    // and again while it runs: what is there stays
    fill();
    net.delegate(CLIENT_1, DUID, &[(Q, 900)]);
    relay.wait_for_count("can't write the state file; a restart would lose", 2);
    pd.wait_until_saved(1);
    assert!(!state.join("bindings.json.tmp").exists());
    let log = relay.stop();
    assert!(log.contains("the last changes are not saved"), "{log}");
    assert!(log.contains("requests=0 replies=2 send_errors=0"), "{log}");
    fs::remove_file(&filler).unwrap();

    // a disk that can never be written is a mistake in the config
    run_cmd(&format!("mount -o remount,ro {dir}"));
    let (status, out) = output(pd.command());
    assert!(!status.success(), "{out}");
    assert!(out.contains("prefix_delegation."), "{out}");
}

/// Without it there is nothing: no thread, no socket, no file.
#[test]
fn nothing_without_prefix_delegation() {
    if !as_root("nothing_without_prefix_delegation") {
        return;
    }
    let net = Net::new();
    let relay = RelayProcess::start("relay_v6_defaults.yaml", "relay_pd_without");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    net.request(CLIENT_1, &message(RELEASE, 2, DUID, &[ia_pd(1, &[(P, 0)])]));
    assert_eq!(relay.proc_status("Threads"), "1");
    assert!(!PathBuf::from("/run/dora-relay").exists());
    assert!(!PathBuf::from("/var/lib/dora-relay").exists());
    let log = relay.stop();
    assert!(!log.contains("prefix"), "{log}");
}

/// Real leases of dora, from the Solicit to the Release
fn with_dora(embedded: bool) {
    let links = LinksV6::new();
    let name = format!("relay_pd_dora_{embedded}");
    let _srv = DhcpServerEnv::start_v6_with_links(embedded, "relay_v6_server.yaml", &name, || {
        links.connect_servers()
    });
    let pd = Pd::new("dora");
    pd.configure("next_hop_change: probe", "2001:db8:100::/56");
    let relay = pd.start(&name);
    let client = Udp::open(ENDS, "relaycli1", 546);
    let exchange = |kind: u8, server: &[u8], ia: Vec<u8>| {
        let ids = [option(1, DUID), option(8, &[0, 0])].concat();
        let msg = [&[kind, 0, 0, kind][..], &ids, server, &ia].concat();
        client.send(CLIENT_1, CLIENTS, 547, &msg);
        let answer = client.receive(WAIT, |answer| answer.payload[1..4] == [0, 0, kind]);
        answer.expect("an answer").payload
    };
    // the options of a message, or of an IA_PD after its 12 bytes
    let find = |mut options: &[u8], code: u16| loop {
        let len = usize::from(u16::from_be_bytes([options[2], options[3]]));
        if options[..2] == code.to_be_bytes() {
            break options[..4 + len].to_vec();
        }
        options = &options[4 + len..];
    };
    let advertise = exchange(1, &[], ia_pd(5, &[]));
    assert_eq!(advertise[0], 2);
    pd.has(&[]);
    let (server, ia) = (find(&advertise[4..], 2), find(&advertise[4..], 25));
    assert_eq!(exchange(3, &server, ia.clone())[0], REPLY);
    let list = pd.list();
    let prefix = &find(&ia[16..], 26)[4..];
    let expected = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&prefix[9..25]).unwrap());
    assert_eq!(list[0][0], format!("{expected}/64"));
    let mac = mac_in(ENDS, "relaycli1")
        .map(|b| format!("{b:02x}"))
        .join(":");
    assert_eq!(list[0][1..3], ["relayc1", CLIENT_1]);
    assert_eq!(list[0][4..], ["5", &mac, DUID_TEXT]);
    // renewed after a restart
    relay.stop();
    let relay = pd.start(&format!("{name}_2"));
    assert_eq!(pd.list().len(), 1);
    assert_eq!(exchange(5, &server, ia.clone())[0], REPLY);
    assert_eq!(pd.list().len(), 1);
    assert_eq!(exchange(RELEASE, &server, ia)[0], REPLY);
    pd.has(&[]);
    relay.stop();
    pd.wait_until_saved(0);
}

#[test]
fn with_dora_postgres() {
    if as_root("with_dora_postgres") {
        with_dora(false);
    }
}

#[test]
fn with_dora_redb() {
    if as_root("with_dora_redb") {
        with_dora(true);
    }
}

impl Pd {
    /// The config with other limits: of a client, of an interface, and of all together
    fn limit(&self, client: usize, interface: usize, all: usize) {
        let yaml = fs::read_to_string(self.config()).unwrap();
        let general = format!("next_hop_change: probe, max_bindings: {all}");
        let of_interface = format!(
            "prefix_delegation:\n        max_bindings: {interface}\n        \
             max_bindings_per_client: {client}\n        allowed"
        );
        let yaml = yaml
            .replace("next_hop_change: probe", &general)
            .replace("prefix_delegation:\n        allowed", &of_interface);
        assert_eq!(yaml.matches("max_bindings:").count(), 3, "{yaml}");
        fs::write(self.config(), yaml).unwrap();
    }
}

/// T-pd-limit: each limit is reached, and then there is one more, which is relayed too.
#[test]
fn at_the_limits() {
    if !as_root("at_the_limits") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("limits");
    pd.limit(2, 3, 4);
    let relay = pd.start("limits");
    let other = |n: u8| [DUID, &[n]].concat();
    let on_1 = |n: u32| format!("2001:db8:4000:{n}::/64");
    let count = |expected| assert_eq!(pd.list().len(), expected, "{}", relay.log());

    net.delegate(CLIENT_1, DUID, &[(&on_1(1), 900), (&on_1(2), 900)]);
    count(2);
    net.delegate(CLIENT_1, DUID, &[(&on_1(3), 900)]);
    count(2);
    // what is there is still updated, and only that
    net.delegate(CLIENT_1, DUID, &[(&on_1(1), u32::MAX), (&on_1(3), 900)]);
    let left: Vec<_> = pd.list().into_iter().map(|row| row[3].clone()).collect();
    assert_eq!((left.len(), &left[0][..]), (2, "infinite"));

    net.delegate(CLIENT_1, &other(1), &[(&on_1(3), 900)]);
    count(3);
    net.delegate(CLIENT_1, &other(2), &[(&on_1(4), 900)]);
    count(3);

    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    count(4);
    net.delegate(CLIENT_2, &other(1), &[("2001:db8:5001::/56", 900)]);
    count(4);
    // room again
    net.delegate(CLIENT_1, &other(1), &[(&on_1(3), 0)]);
    net.delegate(CLIENT_2, &other(1), &[("2001:db8:5001::/56", 900)]);
    count(4);
    let log = relay.stop();
    assert_eq!(log.matches("prefixes_refused=3 ").count(), 1, "{log}");
    assert_eq!(log.matches("prefixes_refused=1 ").count(), 1, "{log}");
}

/// What is in the place of the control socket is never removed, unless it is a socket on
/// which nobody listens.
#[test]
fn something_else_in_the_place_of_the_socket() {
    if !as_root("something_else_in_the_place_of_the_socket") {
        return;
    }
    let _net = Net::new();
    let pd = Pd::new("place");
    let path = pd.socket();
    let target = pd.0.join("target");
    fs::write(&target, "not ours").unwrap();
    let refused = |what: &str| {
        let before = fs::symlink_metadata(&path).unwrap();
        let (status, out) = output(pd.command());
        assert!(!status.success(), "{what}: {out}");
        assert!(out.contains("prefix_delegation.control_socket"), "{out}");
        let after = fs::symlink_metadata(&path).expect(what);
        assert_eq!(
            (after.ino(), after.len(), after.mtime_nsec()),
            (before.ino(), before.len(), before.mtime_nsec()),
            "{what}"
        );
    };
    fs::write(&path, "not ours").unwrap();
    refused("a file");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    refused("a symbolic link");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    refused("a directory");
    fs::remove_dir(&path).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    refused("the socket of another program");
    drop(listener);

    // now nobody listens on it
    let relay = pd.start("place");
    pd.has(&[]);
    fs::remove_file(&path).unwrap();
    fs::write(&path, "not ours").unwrap();
    relay.stop();
    assert_eq!(fs::read_to_string(&path).unwrap(), "not ours");
    assert_eq!(fs::read_to_string(&target).unwrap(), "not ours");
}

/// Whenever it is killed, the file is a whole one, and the next start works.
#[test]
fn killed_while_it_writes() {
    if !as_root("killed_while_it_writes") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("kill");
    for round in 0..8_u32 {
        let mut relay = pd.start(&format!("kill_{round}"));
        let start = Instant::now();
        // so the end is at another moment between two writes each time
        let end = Duration::from_millis(u64::from(900 + 150 * round));
        let mut lifetime = 900 + 100 * round;
        while start.elapsed() < end {
            lifetime += 1;
            net.delegate(CLIENT_1, DUID, &[(P, lifetime), (Q, lifetime)]);
        }
        relay.kill();
        let saved = fs::read_to_string(pd.state_file()).unwrap();
        assert!(saved.starts_with("{\"version\":1,"), "{saved}");
        assert!(saved.ends_with("]}"), "{saved}");
    }
    let relay = pd.start("kill_end");
    pd.has(&[(P, CLIENT_1), (Q, CLIENT_1)]);
    relay.stop();
    assert!(!pd.state().join("bindings.json.tmp").exists());
}

/// If the file system becomes read-only, relaying goes on, and the table is saved later.
#[test]
fn read_only_while_it_runs() {
    if !as_root("read_only_while_it_runs") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("readonly");
    let dir = pd.state().display().to_string();
    run_cmd(&format!("mount -t tmpfs -o size=1m,mode=0700 tmpfs {dir}"));
    let mut relay = pd.start("readonly");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    pd.wait_until_saved(1);
    run_cmd(&format!("mount -o remount,ro {dir}"));
    net.delegate(CLIENT_1, DUID, &[(Q, 900)]);
    relay.wait_for_log("can't write the state file; a restart would lose");
    net.delegate(CLIENT_2, DUID, &[(R, 900)]);
    pd.has(&[(P, CLIENT_1), (Q, CLIENT_1), (R, CLIENT_2)]);
    run_cmd(&format!("mount -o remount,rw {dir}"));
    relay.wait_for_log("the state file is written again");
    pd.wait_until_saved(3);
    relay.stop();
}

/// Only a flood of Neighbor Advertisements makes the answer uncertain. Pings don't, so nobody
/// can keep a prefix from its new next hop with them.
#[test]
fn moves_among_pings() {
    if !as_root("moves_among_pings") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("pings");
    let relay = pd.start("pings");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    run_in(ENDS, "ip -6 addr del fe80::c1/64 dev relaycli1");
    // an answer to a ping that nobody sent: not even the kernel does anything with it
    let mut frame = advertisement([2, 0, 0, 0, 0, 0xa], mac_in(NETNS, "relayc1"), 255);
    let icmp = 14 + 40;
    let (kind, sum) = (frame[icmp], icmp + 2);
    frame[icmp] = 129;
    // one's complement (RFC 1624): the type is the high byte of its word
    let old = !u16::from_be_bytes([frame[sum], frame[sum + 1]]);
    let changed = u32::from(old) + u32::from(!(u16::from(kind) << 8)) + (129 << 8);
    let changed = (changed & 0xffff) + (changed >> 16);
    let changed = (changed & 0xffff) + (changed >> 16);
    frame[sum..sum + 2].copy_from_slice(&(!(changed as u16)).to_be_bytes());
    let port = within(ENDS, || Port::open("relaycli1"));
    let done = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        let flood = scope.spawn(|| {
            let end = Instant::now() + 4 * WAIT;
            while !done.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < end {
                for _ in 0..5 {
                    port.send_frame(&frame);
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
        let moved = eventually(|| pd.hops() == [(P.to_owned(), NEIGHBOUR.to_owned())]);
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        flood.join().unwrap();
        assert!(moved, "{}", relay.log());
    });
    relay.stop();
}

/// A question whose reason is gone doesn't count for the next one: the old next hop, which is
/// back by then, is asked anew.
#[test]
fn asks_again_from_the_beginning() {
    if !as_root("asks_again_from_the_beginning") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("again");
    let mut relay = pd.start("again");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    run_in(ENDS, "ip -6 addr del fe80::c1/64 dev relaycli1");
    // it ends when all solicitations are sent, but before that is taken for silence
    net.delegate(NEIGHBOUR, DUID, &[(P, 3)]);
    let asked = Instant::now();
    assert!(eventually(|| asked.elapsed() > WAIT));
    pd.has(&[(P, CLIENT_1)]);
    run_in(ENDS, "ip -6 addr add fe80::c1/64 dev relaycli1 nodad");
    net.delegate(NEIGHBOUR, DUID, &[(P, 900)]);
    relay.wait_for_log("still answers");
    pd.has(&[(P, CLIENT_1)]);
    relay.stop();
}

/// Renewals wait for a minute, but not at a normal stop. And what couldn't be saved at the
/// start is saved later, if the disk was full, or else the start fails.
#[test]
fn saved_at_the_end_and_at_the_start() {
    if !as_root("saved_at_the_end_and_at_the_start") {
        return;
    }
    let net = Net::new();
    let pd = Pd::new("end");
    let dir = pd.state().display().to_string();
    run_cmd(&format!("mount -t tmpfs -o size=64k,mode=0700 tmpfs {dir}"));
    let relay = pd.start("end_1");
    net.delegate(CLIENT_1, DUID, &[(P, 900)]);
    pd.wait_until_saved(1);
    net.delegate(CLIENT_1, DUID, &[(P, u32::MAX)]);
    relay.stop();
    let saved = fs::read_to_string(pd.state_file()).unwrap();
    assert!(saved.contains("\"expires_at\":null"), "{saved}");

    // nothing changes after this start, except what it drops
    pd.configure("next_hop_change: probe", "2001:db8:4001::/48");
    let filler = pd.state().join("filler");
    let mut file = File::create(&filler).unwrap();
    while file.write_all(&[0; 4096]).is_ok() {}
    drop(file);
    let mut relay = pd.start("end_2");
    assert!(
        relay.log().contains("can't write the state file now"),
        "{}",
        relay.log()
    );
    fs::remove_file(&filler).unwrap();
    relay.wait_for_log("the state file is written again");
    pd.wait_until_saved(0);
    // the address needn't be that of the network
    net.delegate(CLIENT_1, DUID, &[(Q, 900)]);
    let (ok, out) = pd.bindings(&["clear", "--prefix", "2001:db8:4001::1/56"]);
    assert_eq!((ok, &out[..]), (true, "cleared 1\n"));
    relay.stop();

    // that isn't the fault of the disk
    fs::create_dir(pd.state().join("bindings.json.tmp")).unwrap();
    let (status, out) = output(pd.command());
    assert!(
        !status.success() && out.contains("can't be written"),
        "{out}"
    );
}
