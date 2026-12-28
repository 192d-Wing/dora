//! `dora-relay` in a network namespace of its own, and packet sockets on the
//! links around it.
//!
//! ```text
//!  test                     dora_relay                          test or dora_test
//!  relaycli1 ---- relayc1 198.51.100.1/24
//!  relaycli2 ---- relayc2 203.0.113.1/24   relayup 192.0.2.2/24 ---- relaysrv
//! ```
//!
//! The test's ends of the links have no address, like a client that asks for its
//! first one. A packet socket sees what arrives there anyway, with its link-layer
//! destination, whatever the reverse-path filter of the host is.

use std::{
    fs::{self, File, Permissions},
    io::Read,
    net::Ipv4Addr,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::PermissionsExt,
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use integration_tests::bin_path;
use nix::{
    net::if_::if_nametoindex,
    sys::socket::{
        AddressFamily, LinkAddr, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrLike, bind,
        getsockopt, setsockopt, socket,
        sockopt::{RcvBuf, ReceiveTimeout, SndBuf},
    },
};

use super::env::{run_cmd, run_cmd_ignore_failure};

pub const NETNS: &str = "dora_relay";
/// `giaddr` of the two client links
pub const GIADDR_1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
pub const GIADDR_2: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
/// the server at the other end of `relayup`
pub const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

const TEST_ENDS: [&str; 3] = ["relaycli1", "relaycli2", "relaysrv"];

/// Whether this test is running as root. If not, it is run again with sudo, and
/// the caller has nothing to do.
pub fn as_root(test: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        return true;
    }
    let mut command = std::process::Command::new("sudo");
    command.arg("env");
    // sudo resets the environment
    for name in ["DATABASE_URL", "DORA_TEST_DB_HOST"] {
        if let Ok(value) = std::env::var(name) {
            command.arg(format!("{name}={value}"));
        }
    }
    let status = command
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .status()
        .expect("failed to run sudo");
    assert!(status.success(), "{test} failed as root: {status:?}");
    false
}

/// The namespace and its links. Removed on drop.
pub struct Links(());

impl Links {
    pub fn new() -> Self {
        Self::remove();
        let links = Self(());
        run_cmd(&format!("ip netns add {NETNS}"));
        for (end, inside, addr) in [
            ("relaycli1", "relayc1", "198.51.100.1/24"),
            ("relaycli2", "relayc2", "203.0.113.1/24"),
            ("relaysrv", "relayup", "192.0.2.2/24"),
        ] {
            run_cmd(&format!(
                "ip link add {end} type veth peer name {inside} netns {NETNS}"
            ));
            run_cmd(&format!("ip link set {end} up"));
            in_netns(&format!("ip addr add {addr} dev {inside}"));
            in_netns(&format!("ip link set {inside} up"));
        }
        in_netns("ip link set lo up");
        in_netns("sysctl -qw net.ipv4.ip_forward=1");
        links
    }

    /// Move the server's end into the namespace of the dora servers, which reach
    /// the client links through the relay's host.
    pub fn connect_servers(&self) {
        run_cmd("ip link set relaysrv netns dora_test");
        for cmd in [
            "ip addr add 192.0.2.1/24 dev relaysrv",
            "ip link set relaysrv up",
            "ip route add 198.51.100.0/24 via 192.0.2.2",
            "ip route add 203.0.113.0/24 via 192.0.2.2",
        ] {
            run_cmd(&format!("ip netns exec dora_test {cmd}"));
        }
    }

    fn remove() {
        run_cmd_ignore_failure(&format!("ip netns del {NETNS}"));
        for end in TEST_ENDS {
            run_cmd_ignore_failure(&format!("ip link del {end}"));
        }
    }
}

impl Drop for Links {
    fn drop(&mut self) {
        Self::remove();
    }
}

/// Run a command in the relay's namespace.
pub fn in_netns(cmd: &str) -> String {
    run_cmd(&format!("ip netns exec {NETNS} {cmd}"))
}

/// The link-layer address in the output of `ip -br link show`: name, state,
/// address, flags.
fn parse_mac(link: &str) -> [u8; 6] {
    let mac = link.split_whitespace().nth(2).expect("an address");
    let bytes: Vec<u8> = mac
        .split(':')
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// The link-layer address of an interface in a namespace.
pub fn mac_in(netns: &str, name: &str) -> [u8; 6] {
    let show = format!("ip netns exec {netns} ip -br link show dev {name}");
    parse_mac(&run_cmd(&show))
}

/// The link-layer address of an interface in the relay's namespace.
pub fn mac_in_netns(name: &str) -> [u8; 6] {
    mac_in(NETNS, name)
}

/// A running `dora-relay`, killed on drop.
pub struct RelayProcess {
    child: Child,
    log: String,
}

fn command(netns: &str, config: &str, args: &[&str]) -> Command {
    let config = format!("{}/tests/test_configs/{config}", env!("CARGO_MANIFEST_DIR"));
    // `ip` replaces itself with the program, so signals reach it
    let mut command = Command::new("ip");
    command
        .args(["netns", "exec", netns, &bin_path("dora-relay"), "-c"])
        .args([&config, "--dora-log", "debug"])
        .args(args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    command
}

/// Poll until `done` is true, for up to 10 seconds. Returns whether it was.
pub fn eventually(done: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if done() {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The sizes of send and receive buffer that this host grants to a socket that asks
/// for as much as possible: `net.core.wmem_max` and `rmem_max`, doubled.
pub fn largest_buffers() -> (usize, usize) {
    let fd = socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .unwrap();
    setsockopt(&fd, SndBuf, &(1 << 30)).unwrap();
    setsockopt(&fd, RcvBuf, &(1 << 30)).unwrap();
    (
        getsockopt(&fd, SndBuf).unwrap(),
        getsockopt(&fd, RcvBuf).unwrap(),
    )
}

/// Wait up to 10 seconds for the end of a process, then kill it and return `None`.
fn wait(child: &mut Child) -> Option<ExitStatus> {
    for _ in 0..100 {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(100));
    }
    child.kill().unwrap();
    None
}

/// Run `dora-relay` until it exits: status, stdout and stderr.
pub fn run_relay(config: &str, args: &[&str]) -> (ExitStatus, String) {
    output(command(NETNS, config, args))
}

pub fn output(mut command: Command) -> (ExitStatus, String) {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let status = wait(&mut child);
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&[&out.stdout[..], &out.stderr].concat()).into_owned();
    // if it runs although it should have refused to, fail instead of waiting
    assert!(status.is_some(), "dora-relay did not exit:\n{text}");
    (out.status, text)
}

/// `dora-relay` for a user without any rights: copies of the binary and a config
/// where that user can read them, removed on drop.
pub struct Unprivileged(PathBuf);

impl Unprivileged {
    /// "nobody"
    pub const UID: u32 = 65534;

    pub fn new(config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("dora-relay-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let this = Self(dir);
        let config = format!("{}/tests/test_configs/{config}", env!("CARGO_MANIFEST_DIR"));
        for (from, to) in [
            (bin_path("dora-relay"), "dora-relay"),
            (config, "relay.yaml"),
        ] {
            fs::copy(from, this.0.join(to)).unwrap();
            fs::set_permissions(this.0.join(to), Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&this.0, Permissions::from_mode(0o755)).unwrap();
        this
    }

    /// With exactly `capabilities`, separated by commas: no others are left in the
    /// bounding set either.
    pub fn command(&self, capabilities: &str) -> Command {
        let (set, _) = Self::sets(capabilities);
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NETNS, "setpriv"])
            .arg(format!("--reuid={}", Self::UID))
            .arg(format!("--regid={}", Self::UID))
            .args(["--clear-groups", "--no-new-privs"])
            .arg(format!("--bounding-set=-all{set}"))
            .arg(format!("--inh-caps=-all{set}"))
            .arg(format!("--ambient-caps=-all{set}"))
            .arg(self.0.join("dora-relay"))
            .arg("-c")
            .arg(self.0.join("relay.yaml"))
            .args(["--dora-log", "debug"])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        command
    }

    /// The entrypoint of the container image as root of a container that has these
    /// capabilities, or as `user`. `DORA_BIN` is the relay agent, and there is a user
    /// `dhcpd` with [`Self::UID`], as in the image.
    pub fn entrypoint(&self, capabilities: &str, user: Option<u32>, args: &[&str]) -> Command {
        let copy = |from: &str, to: &str, mode| {
            fs::copy(from, self.0.join(to)).unwrap();
            fs::set_permissions(self.0.join(to), Permissions::from_mode(mode)).unwrap();
        };
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../infra-build/entrypoint.sh"
        );
        copy(source, "entrypoint.sh", 0o755);
        let uid = Self::UID;
        let passwd = format!("root:x:0:0::/root:/bin/sh\ndhcpd:x:{uid}:{uid}::/:/bin/false\n");
        fs::write(self.0.join("passwd"), passwd).unwrap();
        let group = format!("root:x:0:\ndhcpd:x:{uid}:\n");
        fs::write(self.0.join("group"), group).unwrap();

        let (set, _) = Self::sets(capabilities);
        let start = match user {
            // the bounding set limits what root gets
            None => format!("--bounding-set=-all{set}"),
            Some(user) => format!(
                "--reuid={user} --regid={user} --clear-groups --bounding-set=-all{set} \
                 --inh-caps=-all{set} --ambient-caps=-all{set}"
            ),
        };
        // `ip netns exec` gives it a mount namespace of its own. Everything replaces itself
        // with the next program, so signals reach the last one.
        let script = format!(
            "mount --bind {dir}/passwd /etc/passwd && mount --bind {dir}/group /etc/group && \
             exec setpriv {start} {dir}/entrypoint.sh \"$@\"",
            dir = self.0.display()
        );
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NETNS, "sh", "-c", &script, "sh"])
            .args(args)
            .env("DORA_SERVICE", "relay")
            .env("DORA_BIN", self.0.join("dora-relay"))
            .env("DORA_RELAY_CONFIG", self.0.join("relay.yaml"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        command
    }

    /// Names of capabilities, separated by commas, as `setpriv` takes them, and as the
    /// kernel shows them in `/proc/<pid>/status`.
    pub fn sets(capabilities: &str) -> (String, String) {
        let names = || capabilities.split(',').filter(|name| !name.is_empty());
        let bits = names().map(|name| match name {
            "setgid" => 1 << 6,
            "setuid" => 1 << 7,
            "setpcap" => 1 << 8,
            "net_bind_service" => 1 << 10,
            "net_admin" => 1 << 12,
            "net_raw" => 1 << 13,
            _ => panic!("{name}"),
        });
        let bits: u64 = bits.sum();
        let set = names().map(|name| format!(",+{name}")).collect();
        (set, format!("{bits:016x}"))
    }

    /// The directory with the binary and the config.
    pub fn dir(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Unprivileged {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run `f` in the relay's namespace.
pub fn within_netns<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    within(NETNS, f)
}

/// Run `f` in a namespace. The namespace belongs to the thread, so that of the test
/// doesn't change; a socket opened in `f` stays where it was opened.
pub fn within<T: Send>(netns: &str, f: impl FnOnce() -> T + Send) -> T {
    thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let netns = File::open(format!("/var/run/netns/{netns}")).unwrap();
            // SAFETY: a plain system call with a descriptor that is open
            let result = unsafe { nix::libc::setns(netns.as_raw_fd(), nix::libc::CLONE_NEWNET) };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
            f()
        });
        thread.join().unwrap()
    })
}

impl RelayProcess {
    /// Start it and wait until its sockets are open.
    pub fn start(config: &str, name: &str) -> Self {
        Self::start_in(NETNS, config, name)
    }

    pub fn start_in(netns: &str, config: &str, name: &str) -> Self {
        Self::spawn(command(netns, config, &[]), name)
    }

    pub fn spawn(mut command: Command, name: &str) -> Self {
        let log = format!("{}/{name}.log", env!("CARGO_TARGET_TMPDIR"));
        let out = File::create(&log).unwrap_or_else(|err| panic!("{log}: {err}"));
        command.stdout(out.try_clone().unwrap()).stderr(out);
        let child = command.spawn().unwrap();
        let mut relay = Self { child, log };
        relay.wait_for_log("dora-relay started");
        relay
    }

    pub fn log(&self) -> String {
        let mut log = String::new();
        File::open(&self.log)
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        log
    }

    /// Wait until the log contains `text`.
    pub fn wait_for_log(&mut self, text: &str) {
        self.wait_for_count(text, 1);
    }

    /// Wait until `count` messages were dropped, before the counters are checked: it
    /// isn't known how fast the relay agent is.
    pub fn wait_for_drops(&mut self, count: usize) {
        self.wait_for_count("dropped a message", count);
    }

    /// Wait until the log contains `text` at least `count` times. A slow machine can take more
    /// than 10 s for a start with a full table, so there is a minute.
    pub fn wait_for_count(&mut self, text: &str, count: usize) {
        for _ in 0..600 {
            if self.log().matches(text).count() >= count {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("dora-relay exited: {status}\n{}", self.log());
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("{text:?} not logged {count} times:\n{}", self.log());
    }

    /// Wait until it ends by itself, which has to be with an error. Returns its log.
    pub fn wait_for_failure(mut self) -> String {
        let status = wait(&mut self.child).and_then(|status| status.code());
        assert_eq!(status, Some(1), "{}", self.log());
        self.log()
    }

    /// A line of `/proc/<pid>/status`, without its name.
    pub fn proc_status(&self, name: &str) -> String {
        let status = fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().trim_start_matches(':').trim().to_owned()
    }

    /// End it without a chance to do anything about it.
    pub fn kill(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Stop it as a service manager does. Returns its log.
    pub fn stop(self) -> String {
        self.stop_with("TERM")
    }

    pub fn stop_with(mut self, signal: &str) -> String {
        run_cmd(&format!("kill -{signal} {}", self.child.id()));
        let status = wait(&mut self.child);
        assert!(
            status.is_some_and(|status| status.success()),
            "{status:?}\n{}",
            self.log()
        );
        self.log()
    }
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An IPv4 packet with UDP that arrived on a [`Port`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub to_mac: [u8; 6],
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub source_port: u16,
    pub destination_port: u16,
    /// more fragments follow
    pub fragmented: bool,
    /// The UDP checksum as it is in the packet. The kernel leaves it unfinished in
    /// what it sends over a veth itself.
    pub checksum_valid: bool,
    pub payload: Vec<u8>,
}

/// The sum of RFC 1071 over 16-bit words, folded but not inverted: 0xffff if the
/// data contains its valid checksum.
fn sum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

impl Packet {
    fn parse(frame: &[u8]) -> Option<Self> {
        let (eth, ip) = frame.split_at_checked(14)?;
        if eth[12..] != [8, 0] || ip.len() < 28 || ip[0] != 0x45 || ip[9] != 17 {
            return None;
        }
        // short frames are padded
        let ip = &ip[..usize::from(u16::from_be_bytes([ip[2], ip[3]]))];
        assert_eq!(sum(&ip[..20]), 0xffff, "IP header checksum");
        let fragment = u16::from_be_bytes([ip[6], ip[7]]);
        if fragment & 0x1fff != 0 {
            return None; // not the first one, so without a UDP header
        }
        let udp = &ip[20..];
        let pseudo = [&ip[12..20], &[0, 17], &udp[4..6]].concat();
        Some(Self {
            to_mac: eth[..6].try_into().unwrap(),
            source: <[u8; 4]>::try_from(&ip[12..16]).unwrap().into(),
            destination: <[u8; 4]>::try_from(&ip[16..20]).unwrap().into(),
            source_port: u16::from_be_bytes([udp[0], udp[1]]),
            destination_port: u16::from_be_bytes([udp[2], udp[3]]),
            fragmented: fragment & 0x2000 != 0,
            checksum_valid: sum(&[&pseudo, udp].concat()) == 0xffff,
            payload: udp[8..].to_vec(),
        })
    }

    fn frame(&self, from_mac: [u8; 6]) -> Vec<u8> {
        let udp_len = 8 + self.payload.len() as u16;
        let mut ip = vec![0x45, 0];
        ip.extend((20 + udp_len).to_be_bytes());
        ip.extend([0, 0, 0, 0, 64, 17, 0, 0]);
        ip.extend(self.source.octets());
        ip.extend(self.destination.octets());
        let checksum = !sum(&ip);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        let mut udp = Vec::new();
        udp.extend(self.source_port.to_be_bytes());
        udp.extend(self.destination_port.to_be_bytes());
        udp.extend(udp_len.to_be_bytes());
        udp.extend([0, 0]); // no checksum (RFC 768)
        [
            &self.to_mac[..],
            &from_mac,
            &[8, 0],
            &ip,
            &udp,
            &self.payload,
        ]
        .concat()
    }
}

/// A packet socket on one end of a link.
pub struct Port {
    fd: OwnedFd,
    pub mac: [u8; 6],
}

impl Port {
    pub fn open(name: &str) -> Self {
        let fd = socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::EthAll,
        )
        .unwrap();
        let addr = nix::libc::sockaddr_ll {
            sll_family: nix::libc::AF_PACKET as u16,
            sll_protocol: (nix::libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: if_nametoindex(name).unwrap() as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        // as much as the host grants, so that little is lost while the test waits for the
        // processor
        setsockopt(&fd, RcvBuf, &(4 << 20)).unwrap();
        // SAFETY: `addr` is an initialized `sockaddr_ll` and is only copied
        let addr = unsafe {
            LinkAddr::from_raw(
                (&raw const addr).cast(),
                Some(size_of::<nix::libc::sockaddr_ll>() as u32),
            )
        };
        bind(fd.as_raw_fd(), &addr.unwrap()).unwrap();
        let mac = parse_mac(&run_cmd(&format!("ip -br link show dev {name}")));
        Self { fd, mac }
    }

    pub fn send(&self, packet: &Packet) {
        self.send_frame(&packet.frame(self.mac));
    }

    /// A finished frame, whatever is in it.
    pub fn send_frame(&self, frame: &[u8]) {
        let sent = nix::sys::socket::send(self.fd.as_raw_fd(), frame, MsgFlags::empty());
        assert_eq!(sent, Ok(frame.len()));
    }

    /// The next DHCP packet for which `wanted` is true, if one comes in time. What
    /// this port sent itself is skipped.
    pub fn receive(&self, wait: Duration, wanted: impl Fn(&Packet) -> bool) -> Option<Packet> {
        self.receive_as(wait, |frame| {
            let packet = Packet::parse(frame)?;
            ([67, 68].contains(&packet.destination_port) && wanted(&packet)).then_some(packet)
        })
    }

    /// The same for any frame: what `parse` makes of the first one that it wants.
    pub fn receive_as<T>(&self, wait: Duration, parse: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
        let end = Instant::now() + wait;
        let mut buf = vec![0; 65_536];
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let left = left.max(Duration::from_millis(1));
            let timeout =
                nix::sys::time::TimeVal::new(left.as_secs() as _, left.subsec_micros() as _);
            setsockopt(&self.fd, ReceiveTimeout, &timeout).unwrap();
            let Ok((len, Some(from))) =
                nix::sys::socket::recvfrom::<LinkAddr>(self.fd.as_raw_fd(), &mut buf)
            else {
                continue;
            };
            if i32::from(from.pkttype()) == i32::from(nix::libc::PACKET_OUTGOING) {
                continue;
            }
            if let Some(parsed) = parse(&buf[..len]) {
                return Some(parsed);
            }
        }
        None
    }
}
