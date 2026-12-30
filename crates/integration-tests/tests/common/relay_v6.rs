//! The same links as in [`super::relay`] with IPv6, and UDP sockets at their ends.
//!
//! ```text
//!  dora_relay_ends                  dora_relay              dora_relay_ends or dora_test
//!  relaycli1 fe80::c1 ---- relayc1 2001:db8:1::1/64
//!  relaycli2 fe80::c2 ---- relayc2 2001:db8:2::1/64   relayup 2001:db8::2/64 ---- relaysrv
//! ```
//!
//! The interfaces of the relay have fe80::1 (clients) and fe80::2 (servers). All other
//! ends are in a namespace of their own too, so nothing depends on whether the host has
//! IPv6. No address is checked for duplicates, so all can be used at once.

use std::{
    ffi::OsString,
    io::{IoSlice, IoSliceMut},
    net::{Ipv6Addr, SocketAddrV6, UdpSocket},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::fchown,
    },
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    libc,
    net::if_::if_nametoindex,
    sys::{
        socket::{
            AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType,
            SockaddrIn6, bind, recvmsg, sendmsg, setsockopt, socket,
            sockopt::{
                BindToDevice, Ipv6RecvHopLimit, Ipv6RecvPacketInfo, Ipv6V6Only, RcvBuf,
                ReceiveTimeout, ReuseAddr, ReusePort,
            },
        },
        time::TimeVal,
    },
};

use super::{
    env::{run_cmd, run_cmd_ignore_failure},
    relay::{NETNS, Port, within},
};

pub const ENDS: &str = "dora_relay_ends";
/// for a second relay agent, see [`LinksV6::nested`]
pub const NESTED: &str = "dora_relay_nested";
pub const CLIENTS: &str = "ff02::1:2";
pub const LINK_1: &str = "2001:db8:1::1";
pub const LINK_2: &str = "2001:db8:2::1";
pub const UPSTREAM: &str = "2001:db8::2";

pub fn ip(addr: &str) -> Ipv6Addr {
    addr.parse().unwrap()
}

/// Run a command in a namespace.
pub fn run_in(netns: &str, cmd: &str) -> String {
    run_cmd(&format!("ip netns exec {netns} {cmd}"))
}

fn add_netns(name: &str) {
    run_cmd(&format!("ip netns add {name}"));
    run_in(name, "sysctl -qw net.ipv6.conf.all.disable_ipv6=0");
    run_in(name, "sysctl -qw net.ipv6.conf.default.disable_ipv6=0");
    run_in(name, "ip link set lo up");
}

/// Give an interface exactly these addresses, and set it up.
pub fn configure(netns: &str, name: &str, addresses: &[&str]) {
    run_in(netns, &format!("ip link set {name} addrgenmode none"));
    run_in(netns, &format!("ip link set {name} up"));
    for addr in addresses {
        run_in(netns, &format!("ip -6 addr add {addr} dev {name} nodad"));
    }
}

/// A link between two namespaces.
pub fn add_link((netns, name): (&str, &str), (peer_netns, peer): (&str, &str)) {
    run_cmd(&format!(
        "ip link add {name} netns {netns} type veth peer name {peer} netns {peer_netns}"
    ));
}

/// The namespaces and their links. Removed on drop.
pub struct LinksV6(());

impl LinksV6 {
    pub fn new() -> Self {
        Self::remove();
        let links = Self(());
        add_netns(NETNS);
        add_netns(ENDS);
        for (end, end_addr, inside, addresses) in [
            (
                "relaycli1",
                "fe80::c1/64",
                "relayc1",
                ["2001:db8:1::1/64", "fe80::1/64"],
            ),
            (
                "relaycli2",
                "fe80::c2/64",
                "relayc2",
                ["2001:db8:2::1/64", "fe80::1/64"],
            ),
            (
                "relaysrv",
                "fe80::f/64",
                "relayup",
                ["2001:db8::2/64", "fe80::2/64"],
            ),
        ] {
            add_link((ENDS, end), (NETNS, inside));
            configure(ENDS, end, &[end_addr]);
            configure(NETNS, inside, &addresses);
        }
        links
    }

    /// Move the server's end into the namespace of the dora servers.
    pub fn connect_servers(&self) {
        run_in(ENDS, "ip link set relaysrv netns dora_test");
        run_in("dora_test", "sysctl -qw net.ipv6.conf.all.disable_ipv6=0");
        configure("dora_test", "relaysrv", &["2001:db8::1/64", "fe80::f/64"]);
    }

    /// Give the servers that the test plays their addresses.
    pub fn fake_servers(&self, addresses: &[&str]) -> Udp {
        for addr in addresses {
            run_in(
                ENDS,
                &format!("ip -6 addr add {addr}/64 dev relaysrv nodad"),
            );
        }
        Udp::open(ENDS, "relaysrv", 547)
    }

    /// Put another router in the place of the first client. The client is behind it:
    /// `nestcli` (fe80::c3) is linked to `nestc` (2001:db8:9::1).
    pub fn nested(&self) {
        run_cmd_ignore_failure(&format!("ip netns del {NESTED}"));
        add_netns(NESTED);
        run_in(ENDS, &format!("ip link set relaycli1 netns {NESTED}"));
        configure(NESTED, "relaycli1", &["2001:db8:1::77/64", "fe80::77/64"]);
        add_link((ENDS, "nestcli"), (NESTED, "nestc"));
        configure(ENDS, "nestcli", &["fe80::c3/64"]);
        configure(NESTED, "nestc", &["2001:db8:9::1/64", "fe80::1/64"]);
    }

    fn remove() {
        for netns in [NETNS, ENDS, NESTED] {
            run_cmd_ignore_failure(&format!("ip netns del {netns}"));
        }
    }
}

impl Drop for LinksV6 {
    fn drop(&mut self) {
        Self::remove();
    }
}

/// A UDP datagram that arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub source: Ipv6Addr,
    pub source_port: u16,
    pub destination: Ipv6Addr,
    pub hop_limit: i32,
    pub payload: Vec<u8>,
}

/// A UDP socket on one interface.
pub struct Udp {
    netns: String,
    fd: OwnedFd,
    index: u32,
}

impl Udp {
    pub fn open(netns: &str, interface: &str, port: u16) -> Self {
        within(netns, || {
            let flags = SockFlag::SOCK_CLOEXEC;
            let fd = socket(AddressFamily::Inet6, SockType::Datagram, flags, None).unwrap();
            setsockopt(&fd, Ipv6V6Only, &true).unwrap();
            setsockopt(&fd, BindToDevice, &OsString::from(interface)).unwrap();
            setsockopt(&fd, Ipv6RecvPacketInfo, &true).unwrap();
            setsockopt(&fd, Ipv6RecvHopLimit, &true).unwrap();
            setsockopt(&fd, RcvBuf, &(4 << 20)).unwrap();
            bind(fd.as_raw_fd(), &address(Ipv6Addr::UNSPECIFIED, port, 0)).unwrap();
            let index = if_nametoindex(interface).unwrap();
            let netns = netns.to_owned();
            Self { netns, fd, index }
        })
    }

    pub fn join(&self, group: &str) {
        let socket = UdpSocket::from(self.fd.try_clone().unwrap());
        socket.join_multicast_v6(&ip(group), self.index).unwrap();
    }

    /// From an address of the interface.
    pub fn send(&self, source: &str, to: &str, port: u16, payload: &[u8]) {
        let info = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: ip(source).octets(),
            },
            ipi6_ifindex: self.index,
        };
        let sent = sendmsg(
            self.fd.as_raw_fd(),
            &[IoSlice::new(payload)],
            &[ControlMessage::Ipv6PacketInfo(&info)],
            MsgFlags::empty(),
            Some(&address(ip(to), port, self.index)),
        );
        // EINVAL can mean that the neighbour table is full, which all namespaces share
        assert_eq!(
            sent,
            Ok(payload.len()),
            "{source} to {to}\n{}\n{}",
            run_in(&self.netns, "ip -6 addr"),
            run_in(&self.netns, "ip -6 neigh show nud all"),
        );
    }

    /// The next datagram for which `wanted` is true, if one comes in time.
    pub fn receive(&self, wait: Duration, wanted: impl Fn(&Datagram) -> bool) -> Option<Datagram> {
        let end = Instant::now() + wait;
        let mut buf = vec![0; 65_536];
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let left = left.max(Duration::from_millis(1));
            let timeout = TimeVal::new(left.as_secs() as _, left.subsec_micros() as _);
            setsockopt(&self.fd, ReceiveTimeout, &timeout).unwrap();
            let mut control = nix::cmsg_space!(libc::in6_pktinfo, i32);
            let mut iov = [IoSliceMut::new(&mut buf)];
            let received = recvmsg::<SockaddrIn6>(
                self.fd.as_raw_fd(),
                &mut iov,
                Some(&mut control),
                MsgFlags::empty(),
            );
            let msg = match received {
                Ok(msg) => msg,
                Err(Errno::EAGAIN | Errno::EINTR) => continue,
                Err(err) => panic!("{err}"),
            };
            let from = msg.address.unwrap();
            let mut datagram = Datagram {
                source: from.ip(),
                source_port: from.port(),
                destination: Ipv6Addr::UNSPECIFIED,
                hop_limit: 0,
                payload: vec![],
            };
            for cmsg in msg.cmsgs().unwrap() {
                match cmsg {
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        datagram.destination = info.ipi6_addr.s6_addr.into();
                    }
                    ControlMessageOwned::Ipv6HopLimit(limit) => datagram.hop_limit = limit,
                    _ => {}
                }
            }
            let len = msg.bytes;
            datagram.payload = buf[..len].to_vec();
            if wanted(&datagram) {
                return Some(datagram);
            }
        }
        None
    }
}

/// An IPv6 packet from UDP port 547, or a fragment of any UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketV6 {
    /// of the whole packet, with the IPv6 header
    pub len: usize,
    pub fragment: Option<Fragment>,
}

/// What the fragment header says (RFC 8200 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment {
    pub id: u32,
    /// where the data after the header belongs, in bytes
    pub offset: usize,
    /// whether it isn't the last one
    pub more: bool,
}

impl PacketV6 {
    fn parse(frame: &[u8]) -> Option<Self> {
        const UDP: u8 = 17;
        const FRAGMENT: u8 = 44;
        let (eth, ip) = frame.split_at_checked(14)?;
        if eth[12..] != [0x86, 0xdd] || ip.len() < 48 {
            return None;
        }
        let len = 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let next = &ip[40..];
        let fragment = match ip[6] {
            UDP if next[..2] == 547_u16.to_be_bytes() => None,
            FRAGMENT if next[0] == UDP => {
                let offset = u16::from_be_bytes([next[2], next[3]]);
                Some(Fragment {
                    id: u32::from_be_bytes(next[4..8].try_into().unwrap()),
                    offset: usize::from(offset & !7),
                    more: offset & 1 == 1,
                })
            }
            _ => return None,
        };
        Some(Self { len, fragment })
    }
}

/// Sees the packets that arrive at one end of a link, fragments one by one.
pub struct Wire(Port);

impl Wire {
    pub fn open(netns: &str, interface: &str) -> Self {
        Self(within(netns, || Port::open(interface)))
    }

    /// The next packet, if one comes in time.
    pub fn next(&self, wait: Duration) -> Option<PacketV6> {
        self.0.receive_as(wait, PacketV6::parse)
    }

    /// All that have arrived and weren't returned yet. If a UDP socket behind this
    /// interface has the datagram, all its packets are here.
    pub fn arrived(&self) -> Vec<PacketV6> {
        std::iter::from_fn(|| self.next(Duration::from_millis(50))).collect()
    }
}

fn address(addr: Ipv6Addr, port: u16, scope: u32) -> SockaddrIn6 {
    SocketAddrV6::new(addr, port, 0, scope).into()
}

/// Try to open port 547 in the relay's namespace again and again until `done`, or until
/// that worked: with these ways to share it, as this user.
pub fn port_rival(
    reuse_addr: bool,
    reuse_port: bool,
    uid: u32,
    done: &AtomicBool,
) -> Option<OwnedFd> {
    within(NETNS, || {
        let flags = SockFlag::SOCK_CLOEXEC;
        let fd = socket(AddressFamily::Inet6, SockType::Datagram, flags, None).unwrap();
        setsockopt(&fd, Ipv6V6Only, &true).unwrap();
        setsockopt(&fd, ReuseAddr, &reuse_addr).unwrap();
        setsockopt(&fd, ReusePort, &reuse_port).unwrap();
        fchown(&fd, Some(uid), None).unwrap();
        let address = address(Ipv6Addr::UNSPECIFIED, 547, 0);
        while !done.load(Relaxed) {
            match bind(fd.as_raw_fd(), &address) {
                Ok(()) => return Some(fd),
                Err(err) => assert_eq!(err, Errno::EADDRINUSE),
            }
        }
        None
    })
}

/// A socket on port 547 in the relay's namespace, as another server would open it: with
/// everything that lets sockets share a port.
pub fn other_server(addr: &str, shared: bool, v6_only: bool) -> nix::Result<OwnedFd> {
    within(NETNS, || {
        let flags = SockFlag::SOCK_CLOEXEC;
        let fd = socket(AddressFamily::Inet6, SockType::Datagram, flags, None).unwrap();
        setsockopt(&fd, Ipv6V6Only, &v6_only).unwrap();
        setsockopt(&fd, ReuseAddr, &shared).unwrap();
        setsockopt(&fd, ReusePort, &shared).unwrap();
        bind(fd.as_raw_fd(), &address(ip(addr), 547, 0)).map(|()| fd)
    })
}
