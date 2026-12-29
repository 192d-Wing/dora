//! What the tests of delegated prefixes have in common: messages with IA_PD, a relay agent with
//! its state, and who sends on its links.

use std::{
    fs::{self, File, Permissions},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

use integration_tests::bin_path;

use super::{
    env::run_cmd_ignore_failure,
    relay::{NETNS, RelayProcess, eventually, output, within},
    relay_v6::{CLIENTS, ENDS, LINK_1, LINK_2, LinksV6, UPSTREAM, Udp, ip, run_in},
};

/// For what has to arrive. It takes that long only if something is wrong.
pub const WAIT: Duration = Duration::from_secs(5);
pub const SERVER: &str = "2001:db8::1";
pub const CLIENT_1: &str = "fe80::c1";
/// on the link of the first one
pub const NEIGHBOUR: &str = "fe80::c9";
pub const CLIENT_2: &str = "fe80::c2";
/// allowed on the first link
pub const P: &str = "2001:db8:4000::/56";
pub const Q: &str = "2001:db8:4001::/56";
/// on the second
pub const R: &str = "2001:db8:5000::/56";
pub const DUID: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
pub const DUID_TEXT: &str = "00030001020000000001";
pub const RELEASE: u8 = 8;
pub const REPLY: u8 = 7;

pub fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

/// An IA_PD with prefixes and their valid lifetimes
pub fn ia_pd(iaid: u32, prefixes: &[(&str, u32)]) -> Vec<u8> {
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

pub fn message(kind: u8, xid: u8, duid: &[u8], options: &[Vec<u8>]) -> Vec<u8> {
    let ids = [option(1, duid), option(2, &[0, 2, 9])].concat();
    [&[kind, 0, 0, xid][..], &ids, &options.concat()].concat()
}

/// The state of one relay agent: its config, state file and socket. Removed on drop.
pub struct Pd(pub PathBuf);

impl Pd {
    pub fn new(name: &str) -> Self {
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

    pub fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    pub fn state_file(&self) -> PathBuf {
        self.state().join("bindings.json")
    }

    pub fn socket(&self) -> PathBuf {
        self.state().join("control.sock")
    }

    pub fn config(&self) -> PathBuf {
        self.0.join("relay.yaml")
    }

    pub fn configure(&self, general: &str, allowed: &str) {
        self.configure_client(general, allowed, "");
    }

    /// With more keys for `prefix_delegation` of the first link.
    pub fn configure_client(&self, general: &str, allowed: &str, client: &str) {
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
        {client}
  - name: relayc2
    v6:
      prefix_delegation:
        allowed: [{{prefix: '2001:db8:5000::/36', min_length: 48, max_length: 64}}]
"
        );
        fs::write(self.config(), yaml).unwrap();
        fs::set_permissions(self.config(), Permissions::from_mode(0o644)).unwrap();
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NETNS, &bin_path("dora-relay"), "-c"])
            .arg(self.config())
            .args(["--dora-log", "debug"])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        command
    }

    pub fn start(&self, name: &str) -> RelayProcess {
        RelayProcess::spawn(self.command(), &format!("relay_pd_{name}"))
    }

    /// `dora-relay bindings …`: whether that worked, and what it says
    pub fn bindings(&self, args: &[&str]) -> (bool, String) {
        let mut command = Command::new(bin_path("dora-relay"));
        command.arg("bindings").args(args).arg("-c");
        command.arg(self.config());
        let (status, out) = output(command);
        (status.success(), out)
    }

    /// The columns of `list`
    pub fn list(&self) -> Vec<Vec<String>> {
        let (ok, out) = self.bindings(&["list"]);
        assert!(ok, "{out}");
        assert!(out.starts_with("PREFIX "), "{out}");
        let words = |line: &str| line.split_whitespace().map(str::to_owned).collect();
        out.lines().skip(1).map(words).collect()
    }

    /// The prefixes and next hops of `list`
    pub fn hops(&self) -> Vec<(String, String)> {
        let list = self.list().into_iter();
        list.map(|row| (row[0].clone(), row[2].clone())).collect()
    }

    pub fn has(&self, expected: &[(&str, &str)]) {
        let expected = expected
            .iter()
            .map(|(p, hop)| (p.to_string(), hop.to_string()));
        assert_eq!(self.hops(), expected.collect::<Vec<_>>());
    }

    /// Wait until the file has `count` bindings.
    pub fn wait_until_saved(&self, count: usize) {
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
pub struct Net {
    pub server: Udp,
    pub client: Udp,
    pub client_2: Udp,
    pub links: LinksV6,
}

impl Net {
    pub fn new() -> Self {
        let links = LinksV6::new();
        run_in(ENDS, "ip -6 addr add fe80::c9/64 dev relaycli1 nodad");
        Self {
            server: links.fake_servers(&[SERVER]),
            client: Udp::open(ENDS, "relaycli1", 546),
            client_2: Udp::open(ENDS, "relaycli2", 546),
            links,
        }
    }

    /// The server sends this to the client, which has to get exactly that.
    pub fn reply(&self, peer: &str, message: &[u8]) {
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
    pub fn delegate(&self, peer: &str, duid: &[u8], prefixes: &[(&str, u32)]) {
        self.reply(peer, &message(REPLY, 1, duid, &[ia_pd(1, prefixes)]));
    }

    /// The client sends this, and the server has to get it.
    pub fn request(&self, source: &str, message: &[u8]) {
        let client = match source {
            CLIENT_2 => &self.client_2,
            _ => &self.client,
        };
        client.send(source, CLIENTS, 547, message);
        let got = self.server.receive(WAIT, |_| true).expect("the request");
        assert!(got.payload.ends_with(&option(9, message)), "{got:?}");
    }
}

/// An IPv6 packet with UDP and a number.
pub fn packet(source: &str, destination: &str, id: u32) -> Vec<u8> {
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
pub fn is(packet: &[u8], id: u32) -> bool {
    packet.len() == 52 && packet[6] == 17 && packet[48..] == id.to_be_bytes()
}

/// A tunnel with this end in the namespace of the relay agent. The other end is the file: a
/// read gives an IPv6 packet, or an error if there is none.
pub fn tunnel(name: &str) -> File {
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
