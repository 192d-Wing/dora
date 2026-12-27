//! Asks whether the old next hop of a delegated prefix still answers, with Neighbor
//! Solicitations (RFC 4861 §7.2.2).
//!
//! Only silence moves a prefix. An answer can be forged by anybody on the link, but that
//! keeps the prefix where it is. So whatever could hide an answer has to count as "not
//! known", or it could be used to take over the prefix.

use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    io::{self, IoSliceMut},
    net::{Ipv6Addr, SocketAddrV6},
    os::fd::{AsRawFd, OwnedFd},
};

use nix::{
    errno::Errno,
    ifaddrs::getifaddrs,
    net::if_::InterfaceFlags,
    sys::socket::{
        AddressFamily, ControlMessageOwned, LinkAddr, MsgFlags, SockProtocol, SockType,
        SockaddrIn6, recvmsg, sendto, setsockopt, socket, sockopt,
    },
};
use tracing::{debug, warn};

use super::{
    Neighbors,
    table::{Hop, Neighbor},
};
use crate::{
    link_layer::Mac,
    socket::{NONBLOCKING, len_of},
};

const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;
/// Type, code, checksum, 4 bytes, and the target address (RFC 4861 §4.3, §4.4)
const HEADER: usize = 24;
/// "The IP Hop Limit field has a value of 255, i.e., the packet could not possibly have been
/// forwarded by a router" (RFC 4861 §7.1.2)
const HOP_LIMIT: i32 = 255;
/// MAX_MULTICAST_SOLICIT (RFC 4861 §10). [`Neighbors::check`] is called once a second, which
/// is RETRANS_TIMER.
const SOLICITATIONS: u8 = 3;
/// Advertisements that are read for one probe and second. If there are more, the one that is
/// needed may be among those that are left.
const MAX_READS: usize = 256;

/// The option of a packet socket for ICMPv6 that isn't in `libc` for every target.
const ICMP6_FILTER: libc::c_int = 1;

/// What the kernel knows of an interface.
#[derive(Debug)]
struct Link {
    up: bool,
    /// if it is Ethernet
    mac: Option<Mac>,
}

/// All interfaces of this host.
fn links() -> io::Result<HashMap<String, Link>> {
    let mut links = HashMap::new();
    for entry in getifaddrs()? {
        // Every interface has one entry of its own, see `iface::interfaces`. That of a tunnel
        // has no address, which must not look as if the interface were gone.
        let address = match &entry.address {
            Some(address) => match address.as_link_addr() {
                Some(address) => Some(*address),
                None => continue,
            },
            None => None,
        };
        let ethernet = |a: &LinkAddr| a.hatype() == libc::ARPHRD_ETHER && a.halen() == 6;
        let up = InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING;
        links.entry(entry.interface_name).or_insert(Link {
            up: entry.flags.contains(up),
            mac: address.filter(ethernet).and_then(|address| address.addr()),
        });
    }
    Ok(links)
}

/// ff02::1:ff00:0/104 with the last 3 bytes of the address (RFC 4291 §2.7.1)
fn solicited_node(target: Ipv6Addr) -> Ipv6Addr {
    let [.., a, b, c] = target.octets();
    Ipv6Addr::from([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a, b, c])
}

/// Without the checksum, which the kernel fills in.
fn solicitation(target: Ipv6Addr, mac: Option<Mac>) -> Vec<u8> {
    let mut packet = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    packet.extend(target.octets());
    // "on link layers that have addresses this option MUST be included in multicast
    // solicitations" (RFC 4861 §4.3): Source Link-Layer Address, 8 bytes. It is missing on
    // links that have addresses and aren't Ethernet, such as InfiniBand. There the target has
    // to ask for ours before it can answer.
    if let Some(mac) = mac {
        packet.extend([1, 1]);
        packet.extend(mac);
    }
    packet
}

/// Whether this is a valid advertisement for `target` (RFC 4861 §7.1.2). The kernel has
/// checked the checksum.
fn is_answer(
    packet: &[u8],
    hop_limit: Option<i32>,
    destination: Option<Ipv6Addr>,
    target: Ipv6Addr,
) -> bool {
    let Some((header, mut options)) = packet.split_first_chunk::<HEADER>() else {
        return false;
    };
    let [kind, code, _, _, flags, _, _, _, address @ ..] = *header;
    let solicited = flags & 0x40 != 0;
    // every turn takes at least 8 bytes of the packet
    while let Some(&[_, units]) = options.first_chunk::<2>() {
        let rest = options.split_at_checked(usize::from(units).saturating_mul(8));
        match rest {
            Some((option, rest)) if !option.is_empty() => options = rest,
            _ => return false,
        }
    }
    (kind, code) == (NEIGHBOR_ADVERTISEMENT, 0)
        && options.is_empty()
        && hop_limit == Some(HOP_LIMIT)
        && destination.is_some_and(|to| !(to.is_multicast() && solicited))
        && Ipv6Addr::from(address) == target
}

/// Let only advertisements in, so that pings can't fill the buffer.
fn only_advertisements(fd: &OwnedFd) -> io::Result<()> {
    // a bit for each type, which is set if the type is blocked (RFC 3542 §3.2)
    let mut blocked = [u32::MAX; 8];
    let word = blocked.get_mut(usize::from(NEIGHBOR_ADVERTISEMENT >> 5));
    *word.ok_or(io::ErrorKind::InvalidInput)? = !(1 << (NEIGHBOR_ADVERTISEMENT & 31));
    let len = len_of::<[u32; 8]>()?;
    // SAFETY: the descriptor is open. The option takes a `struct icmp6_filter`, which is 8
    // words of 32 bits, as `blocked` is. The kernel copies it before the call returns.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_ICMPV6,
            ICMP6_FILTER,
            (&raw const blocked).cast(),
            len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// How many packets the socket has lost since it was opened, because its buffer was full or
/// their checksum was wrong.
fn lost(fd: &OwnedFd) -> io::Result<u32> {
    const DROPS: usize = libc::SK_MEMINFO_DROPS as usize;
    let mut info = [0_u32; DROPS + 1];
    let mut len = len_of::<[u32; DROPS + 1]>()?;
    // SAFETY: the descriptor is open. The kernel writes at most `len` bytes, the size of
    // `info`, for which every value is valid, and nothing after the call returns.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if len != len_of::<[u32; DROPS + 1]>()? {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(info[DROPS])
}

/// One address on one interface that is asked.
#[derive(Debug)]
struct Probe {
    fd: OwnedFd,
    target: Ipv6Addr,
    solicitation: Vec<u8>,
    /// how many were sent
    sent: u8,
}

impl Probe {
    /// Needs `CAP_NET_RAW`.
    fn socket() -> io::Result<OwnedFd> {
        let (raw, icmp) = (SockType::Raw, SockProtocol::IcmpV6);
        Ok(socket(AddressFamily::Inet6, raw, NONBLOCKING, icmp)?)
    }

    fn open(interface: &str, target: Ipv6Addr, mac: Option<Mac>) -> io::Result<Self> {
        let fd = Self::socket()?;
        only_advertisements(&fd)?;
        setsockopt(&fd, sockopt::BindToDevice, &OsString::from(interface))?;
        setsockopt(&fd, sockopt::Ipv6MulticastHops, &HOP_LIMIT)?;
        setsockopt(&fd, sockopt::Ipv6RecvHopLimit, &true)?;
        setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)?;
        Ok(Self {
            fd,
            target,
            solicitation: solicitation(target, mac),
            sent: 0,
        })
    }

    /// Whether the next packet is an answer.
    fn receive(&self) -> nix::Result<bool> {
        // the rest of a longer one is lost, and then it is no answer
        let mut packet = [0; 1500];
        let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::c_int);
        let (len, hop_limit, destination) = {
            let mut iov = [IoSliceMut::new(&mut packet)];
            let fd = self.fd.as_raw_fd();
            let msg = recvmsg::<SockaddrIn6>(fd, &mut iov, Some(&mut control), MsgFlags::empty())?;
            let (mut hop_limit, mut destination) = (None, None);
            for cmsg in msg.cmsgs()? {
                match cmsg {
                    ControlMessageOwned::Ipv6HopLimit(limit) => hop_limit = Some(limit),
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        destination = Some(info.ipi6_addr.s6_addr.into());
                    }
                    _ => {}
                }
            }
            (msg.bytes, hop_limit, destination)
        };
        let packet = packet.get(..len).unwrap_or_default();
        Ok(is_answer(packet, hop_limit, destination, self.target))
    }

    /// Read what has arrived, then ask once more, or decide.
    fn check(&mut self) -> io::Result<Neighbor> {
        let mut all = false;
        for _ in 0..MAX_READS {
            match self.receive() {
                Ok(true) => return Ok(Neighbor::Alive),
                Ok(false) | Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => {
                    all = true;
                    break;
                }
                Err(err) => return Err(err.into()),
            }
        }
        if !all || lost(&self.fd)? > 0 {
            return Ok(Neighbor::Unknown);
        }
        if self.sent >= SOLICITATIONS {
            return Ok(Neighbor::Gone);
        }
        // the socket is bound to the interface, so that needs no index here
        let to = SocketAddrV6::new(solicited_node(self.target), 0, 0, 0);
        let to = SockaddrIn6::from(to);
        let fd = self.fd.as_raw_fd();
        sendto(fd, &self.solicitation, &to, MsgFlags::empty())?;
        self.sent = self.sent.saturating_add(1);
        Ok(Neighbor::Pending)
    }
}

/// Asks the old next hops on the client interfaces with these names.
#[derive(Debug)]
pub struct Probes {
    names: Vec<String>,
    /// The interfaces of this host, read once before the checks of each second and only if
    /// there are any: that is slow if there are many.
    links: io::Result<HashMap<String, Link>>,
    /// as many as [`super::table::MAX_CANDIDATES`] at most
    running: HashMap<Hop, Probe>,
    /// The client interfaces on which asking failed. That is logged once until it works
    /// again, since clients can cause any number of questions.
    failing: HashSet<usize>,
}

impl Probes {
    /// An error if it can't work at all.
    pub fn new(names: Vec<String>) -> io::Result<Self> {
        // the kernel can tell what was lost since Linux 4.12
        lost(&Probe::socket()?)?;
        Ok(Self {
            names,
            links: Ok(HashMap::new()),
            running: HashMap::new(),
            failing: HashSet::new(),
        })
    }

    fn try_check(&mut self, hop: Hop) -> io::Result<Neighbor> {
        let name = self.names.get(hop.client).ok_or(io::ErrorKind::NotFound)?;
        let links = self.links.as_ref();
        let links = links.map_err(|err| io::Error::new(err.kind(), err.to_string()))?;
        // Nobody can answer there. The old and the new next hop are on the same link, so that
        // says nothing about which of them is still there.
        let Some(&Link { up: true, mac }) = links.get(name) else {
            return Ok(Neighbor::Unknown);
        };
        if let Some(probe) = self.running.get_mut(&hop) {
            return probe.check();
        }
        let mut probe = Probe::open(name, hop.address, mac)?;
        let answer = probe.check()?;
        self.running.insert(hop, probe);
        Ok(answer)
    }
}

impl Neighbors for Probes {
    fn check(&mut self, hop: Hop) -> Neighbor {
        let answer = match self.try_check(hop) {
            Ok(answer) => {
                self.failing.remove(&hop.client);
                answer
            }
            Err(err) => {
                let interface = self.names.get(hop.client).map_or("", String::as_str);
                if self.failing.insert(hop.client) {
                    warn!(%interface, %err, "can't ask whether a client still answers");
                } else {
                    debug!(%interface, %err, "can't ask whether a client still answers");
                }
                Neighbor::Unknown
            }
        };
        if answer != Neighbor::Pending {
            self.running.remove(&hop);
        }
        answer
    }

    fn retain(&mut self, wanted: &HashSet<Hop>) {
        self.running.retain(|hop, _| wanted.contains(hop));
        self.links = if wanted.is_empty() {
            Ok(HashMap::new())
        } else {
            links()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x12, 0x3456);
    const HERE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

    #[test]
    fn asks_the_right_group() {
        let group: Ipv6Addr = "ff02::1:ff12:3456".parse().unwrap();
        assert_eq!(solicited_node(TARGET), group);
        let start = [&[135, 0, 0, 0, 0, 0, 0, 0][..], &TARGET.octets()].concat();
        assert_eq!(solicitation(TARGET, None), start);
        let with_mac = solicitation(TARGET, Some([2, 0, 0, 0, 0, 9]));
        assert_eq!(with_mac, [&start[..], &[1, 1, 2, 0, 0, 0, 0, 9]].concat());
    }

    /// RFC 4861 §7.1.2
    #[test]
    fn valid_advertisements() {
        let packet = |edit: fn(&mut Vec<u8>)| {
            let mut packet = vec![136, 0, 1, 2, 0x60, 0, 0, 0];
            packet.extend(TARGET.octets());
            edit(&mut packet);
            packet
        };
        let good = packet(|_| {});
        let here = Some(HERE);
        assert!(is_answer(&good, Some(255), here, TARGET));
        let valid: [fn(&mut Vec<u8>); 3] = [
            |p| p.extend([2, 1, 2, 0, 0, 0, 0, 9]),
            |p| p.extend([[99, 1, 0, 0, 0, 0, 0, 0], [2, 1, 0, 0, 0, 0, 0, 0]].concat()),
            |p| p[4] = 0,
        ];
        for edit in valid {
            assert!(is_answer(&packet(edit), Some(255), here, TARGET));
        }
        let wrong: [fn(&mut Vec<u8>); 8] = [
            |p| p[0] = 135,
            |p| p[1] = 1,
            |p| p[23] ^= 1,
            |p| p.truncate(23),
            |p| p.clear(),
            |p| p.extend([2, 0, 0, 0, 0, 0, 0, 0]),
            |p| p.extend([2, 2, 0, 0, 0, 0, 0, 0]),
            |p| p.push(2),
        ];
        for (i, edit) in wrong.into_iter().enumerate() {
            assert!(!is_answer(&packet(edit), Some(255), here, TARGET), "{i}");
        }
        assert!(!is_answer(&good, Some(254), here, TARGET));
        assert!(!is_answer(&good, None, here, TARGET));
        assert!(!is_answer(&good, Some(255), None, TARGET));
        // unsolicited ones go to a group, solicited ones don't
        let all = Some(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1));
        assert!(!is_answer(&good, Some(255), all, TARGET));
        assert!(is_answer(&packet(|p| p[4] = 0x20), Some(255), all, TARGET));
    }

    #[test]
    fn interfaces_of_this_host() {
        let links = links().unwrap();
        assert_eq!(links["lo"].mac, None);
        assert!(!links.contains_key("dora-no-link"));
    }

    /// That says nothing about who is there. They are read only if somebody is asked for.
    #[test]
    fn no_link() {
        let hop = |client| Hop {
            client,
            address: TARGET,
        };
        let link = |up| Link { up, mac: None };
        let mut probes = Probes {
            names: vec!["down".to_owned(), "missing".to_owned()],
            links: Ok([("down".to_owned(), link(false))].into()),
            running: HashMap::new(),
            failing: HashSet::new(),
        };
        for client in [0, 1] {
            assert_eq!(probes.check(hop(client)), Neighbor::Unknown);
        }
        assert!(probes.running.is_empty() && probes.failing.is_empty());
        probes.retain(&HashSet::from([hop(0)]));
        assert!(probes.links.as_ref().unwrap().contains_key("lo"));
        probes.retain(&HashSet::new());
        assert!(probes.links.as_ref().unwrap().is_empty());
        probes.links = Err(io::ErrorKind::OutOfMemory.into());
        assert_eq!(probes.check(hop(0)), Neighbor::Unknown);
        assert_eq!(probes.failing, HashSet::from([0]));
    }
}
