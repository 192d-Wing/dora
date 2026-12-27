//! The interfaces of this host and their addresses.

use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
};

use ipnet::{Ipv4Net, Ipv6Net};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub loopback: bool,
    /// link-layer addresses are those of Ethernet
    pub ethernet: bool,
    /// there can be only one other host on the link
    pub point_to_point: bool,
    /// addresses with the prefix length of their subnet
    pub v4: Vec<Ipv4Net>,
    /// the same for IPv6; read only if it is relayed, see `read_v6`
    pub v6: Vec<AddressV6>,
    /// size of the largest IP packet; read only if it is needed, see `read_mtu`
    pub mtu: Option<u32>,
}

/// An IPv6 address of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressV6 {
    /// with the prefix length of its subnet
    pub net: Ipv6Net,
    /// `IFA_F_*` of the kernel, as far as they are in one byte
    pub flags: u8,
}

impl AddressV6 {
    pub const TEMPORARY: u8 = 0x01;
    pub const DAD_FAILED: u8 = 0x08;
    pub const DEPRECATED: u8 = 0x20;
    pub const TENTATIVE: u8 = 0x40;

    pub fn addr(&self) -> Ipv6Addr {
        self.net.addr()
    }

    /// Replaced by another one from time to time, for privacy (RFC 8981).
    pub fn is_temporary(&self) -> bool {
        self.flags & Self::TEMPORARY != 0
    }

    /// Another host on the link has it (RFC 4862 §5.4).
    pub fn is_duplicate(&self) -> bool {
        self.flags & Self::DAD_FAILED != 0
    }

    /// Still valid, but on its way out (RFC 4862 §5.5.4).
    pub fn is_deprecated(&self) -> bool {
        self.flags & Self::DEPRECATED != 0
    }

    /// Whether it may be used: not a duplicate, nor still being checked for that.
    pub fn is_assigned(&self) -> bool {
        self.flags & (Self::DAD_FAILED | Self::TENTATIVE) == 0
    }
}

impl Interface {
    pub fn has_v4(&self, addr: Ipv4Addr) -> bool {
        self.v4.iter().any(|net| net.addr() == addr)
    }

    /// Whether `addr` is an address of this interface that may be used.
    pub fn has_v6(&self, addr: Ipv6Addr) -> bool {
        self.v6
            .iter()
            .any(|v6| v6.addr() == addr && v6.is_assigned())
    }
}

/// The addresses that mean this host, or every host of a link it is on.
#[derive(Debug, Clone, Default)]
pub struct HostAddresses {
    local: HashSet<Ipv4Addr>,
    broadcast: HashSet<Ipv4Addr>,
}

impl HostAddresses {
    pub fn new(interfaces: &[Interface]) -> Self {
        let nets = || interfaces.iter().flat_map(|iface| &iface.v4);
        Self {
            local: nets().map(Ipv4Net::addr).collect(),
            // subnets of one or two addresses have no broadcast address (RFC 3021)
            broadcast: nets()
                .filter(|net| net.prefix_len() < 31)
                .map(Ipv4Net::broadcast)
                .collect(),
        }
    }

    pub fn is_local(&self, addr: Ipv4Addr) -> bool {
        self.local.contains(&addr)
    }

    /// 255.255.255.255, or the broadcast address of a subnet of this host.
    pub fn is_broadcast(&self, addr: Ipv4Addr) -> bool {
        addr.is_broadcast() || self.broadcast.contains(&addr)
    }
}

/// Whether one host in the network can have this address. Link-local addresses
/// count; callers that need a routable one exclude them.
pub fn is_unicast(addr: Ipv4Addr) -> bool {
    // 0.0.0.0/8 is "this network"; 224.0.0.0/4 multicast; 240.0.0.0/4 reserved,
    // with 255.255.255.255 in it
    !(addr.octets()[0] == 0 || addr.is_loopback() || addr.octets()[0] >= 224)
}

/// Whether one host can have this address, on some link.
pub fn is_unicast_v6(addr: Ipv6Addr) -> bool {
    // ::ffff:0:0/96 stands for an IPv4 address, and an IPv6 socket can't send to it
    !(addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.to_ipv4_mapped().is_some())
}

/// Whether this is a "globally scoped unicast address (i.e., GUA or ULA)" (RFC 9915
/// §19.1.1).
pub fn is_global_v6(addr: Ipv6Addr) -> bool {
    // fec0::/10 are the site-local addresses that RFC 3879 abolished
    is_unicast_v6(addr) && !addr.is_unicast_link_local() && addr.segments()[0] & 0xffc0 != 0xfec0
}

/// Every IPv6 address of this host.
pub(crate) fn addresses_v6(interfaces: &[Interface]) -> HashSet<Ipv6Addr> {
    interfaces
        .iter()
        .flat_map(|iface| iface.v6.iter().map(AddressV6::addr))
        .collect()
}

/// The IPv6 addresses of this host. A link-local one means this host only on the link of
/// its own interface: elsewhere another host can have it (RFC 4007 §5).
#[derive(Debug, Default, Clone)]
pub struct HostAddressesV6 {
    addresses: HashSet<Ipv6Addr>,
    /// by the name of the interface
    link_local: HashMap<String, HashSet<Ipv6Addr>>,
}

impl HostAddressesV6 {
    pub fn new(interfaces: &[Interface]) -> Self {
        let mut addresses = addresses_v6(interfaces);
        addresses.retain(|addr| !addr.is_unicast_link_local());
        let link_local = interfaces.iter().map(|iface| {
            let addresses = iface.v6.iter().map(AddressV6::addr);
            let link_local = addresses.filter(Ipv6Addr::is_unicast_link_local);
            (iface.name.clone(), link_local.collect())
        });
        Self {
            addresses,
            link_local: link_local.collect(),
        }
    }

    /// Whether `addr`, as seen on the link of `interface`, is this host.
    pub fn contains(&self, addr: Ipv6Addr, interface: &str) -> bool {
        if addr.is_unicast_link_local() {
            let link_local = self.link_local.get(interface);
            link_local.is_some_and(|addresses| addresses.contains(&addr))
        } else {
            self.addresses.contains(&addr)
        }
    }
}

/// The addresses in `/proc/net/if_inet6`, with the index of their interface. A line
/// is `20010db8000000000000000000000001 02 40 00 80 eth0`: address, index, prefix
/// length, scope and flags in hexadecimal, and the name.
#[cfg(any(target_os = "linux", test))]
fn parse_if_inet6(text: &str) -> Option<Vec<(u32, AddressV6)>> {
    text.lines()
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let addr = u128::from_str_radix(fields.next()?, 16).ok()?;
            let index = u32::from_str_radix(fields.next()?, 16).ok()?;
            let prefix = u8::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u8::from_str_radix(fields.nth(1)?, 16).ok()?;
            let net = Ipv6Net::new(addr.into(), prefix).ok()?;
            Some((index, AddressV6 { net, flags }))
        })
        .collect()
}

/// The interfaces that are in `group`, from `/proc/net/igmp6`. A line is
/// `2    eth0            ff020000000000000000000000010002     1 00000004 0`: index
/// in decimal, name, group, and what doesn't matter here.
#[cfg(any(target_os = "linux", test))]
fn parse_igmp6(text: &str, group: Ipv6Addr) -> Option<HashSet<u32>> {
    let mut members = HashSet::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let index = fields.next()?.parse().ok()?;
        if u128::from_str_radix(fields.nth(1)?, 16).ok()? == group.to_bits() {
            members.insert(index);
        }
    }
    Some(members)
}

/// The inodes of the UDP sockets on `port`, from `/proc/net/udp6`. A line is
/// `  9: 0000…0000:0223 0000…0000:0000 07 00000000:00000000 00:00000000 00000000 0 0 4711
/// …`: slot, address and port in hexadecimal, the same of the peer, five more, and the
/// inode in decimal.
#[cfg(any(target_os = "linux", test))]
fn parse_udp6(text: &str, port: u16) -> Option<HashSet<u64>> {
    let mut inodes = HashSet::new();
    // the first line has the names of the columns
    for line in text.lines().skip(1) {
        let mut fields = line.split_ascii_whitespace();
        let (_, local_port) = fields.nth(1)?.split_once(':')?;
        if u16::from_str_radix(local_port, 16).ok()? == port {
            inodes.insert(fields.nth(7)?.parse().ok()?);
        }
    }
    Some(inodes)
}

/// The inodes of the IPv6 UDP sockets on `port`, whoever they belong to.
#[cfg(target_os = "linux")]
pub(crate) fn sockets_on_port(port: u16) -> std::io::Result<HashSet<u64>> {
    let text = std::fs::read_to_string("/proc/net/udp6")?;
    parse_udp6(&text, port).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// Add the IPv6 addresses to `interfaces`. Not from `getifaddrs`, because that leaves
/// out the flags, and an address must not be used while the kernel still checks it.
#[cfg(target_os = "linux")]
pub fn read_v6(interfaces: &mut [Interface]) -> std::io::Result<()> {
    let text = match std::fs::read_to_string("/proc/net/if_inet6") {
        // the kernel has no IPv6
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        text => text?,
    };
    let addresses = parse_if_inet6(&text).ok_or(std::io::ErrorKind::InvalidData)?;
    for iface in interfaces {
        let of_iface = addresses.iter().filter(|(index, _)| *index == iface.index);
        iface.v6 = of_iface.map(|(_, address)| *address).collect();
    }
    Ok(())
}

/// The interfaces that are in the IPv6 multicast `group`.
#[cfg(target_os = "linux")]
pub(crate) fn members_v6(group: Ipv6Addr) -> std::io::Result<HashSet<u32>> {
    let text = std::fs::read_to_string("/proc/net/igmp6")?;
    parse_igmp6(&text, group).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// Read the MTU of those `interfaces` that `names` has. One that disappeared in the
/// meantime keeps `None`.
#[cfg(target_os = "linux")]
pub fn read_mtu(interfaces: &mut [Interface], names: &[String]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};

    // any socket will do (netdevice(7))
    let flags = SockFlag::SOCK_CLOEXEC;
    let fd = socket(AddressFamily::Inet, SockType::Datagram, flags, None)?;
    let wanted = interfaces
        .iter_mut()
        .filter(|iface| names.contains(&iface.name));
    for iface in wanted {
        let mut request = libc::ifreq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_ifru: libc::__c_anonymous_ifr_ifru { ifru_mtu: 0 },
        };
        // The last byte stays 0. The kernel has no longer names.
        let to = request.ifr_name.iter_mut().take(libc::IFNAMSIZ - 1);
        for (to, from) in to.zip(iface.name.bytes()) {
            *to = libc::c_char::from_ne_bytes([from]);
        }
        // SAFETY: the descriptor is open. The pointer is to an `ifreq`, the size that the
        // kernel copies in and out before the call returns. For this request it uses only the
        // name, which is initialized and ends with a 0.
        let result =
            unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFMTU as _, &raw mut request) };
        if result < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENODEV) {
                continue;
            }
            return Err(err);
        }
        // SAFETY: this member was written above, and by the kernel if the call succeeded.
        // Every value is a valid integer.
        let mtu = unsafe { request.ifr_ifru.ifru_mtu };
        iface.mtu = u32::try_from(mtu).ok();
    }
    Ok(())
}

/// Read the interfaces and their IPv4 addresses from the kernel.
#[cfg(target_os = "linux")]
pub fn interfaces() -> std::io::Result<Vec<Interface>> {
    use nix::{
        ifaddrs::getifaddrs,
        net::if_::{InterfaceFlags, if_nametoindex},
    };

    let entries: Vec<_> = getifaddrs()?.collect();
    // Every interface has one entry of its own, with its link-layer address and its index. If
    // it has no such address, as a tunnel, the entry has none at all.
    let mut interfaces: Vec<Interface> = entries
        .iter()
        .filter_map(|entry| {
            let link = match &entry.address {
                Some(address) => Some(address.as_link_addr()?),
                None => None,
            };
            let index = match link {
                Some(link) => u32::try_from(link.ifindex()).ok()?,
                // fails if it was removed just now
                None => if_nametoindex(entry.interface_name.as_str()).ok()?,
            };
            Some(Interface {
                name: entry.interface_name.clone(),
                index,
                loopback: entry.flags.contains(InterfaceFlags::IFF_LOOPBACK),
                ethernet: link.is_some_and(|link| link.hatype() == libc::ARPHRD_ETHER),
                point_to_point: entry.flags.contains(InterfaceFlags::IFF_POINTOPOINT),
                v4: Vec::new(),
                v6: Vec::new(),
                mtu: None,
            })
        })
        .collect();
    for entry in &entries {
        let addr = entry.address.as_ref().and_then(|a| a.as_sockaddr_in());
        let mask = entry.netmask.as_ref().and_then(|a| a.as_sockaddr_in());
        let Some(addr) = addr else { continue };
        let prefix = mask.map_or(32, |mask| {
            u8::try_from(mask.ip().to_bits().leading_ones()).unwrap_or(32)
        });
        // an IPv4 address comes with its label, which can be `eth0:1`; a name
        // can't have a colon
        let name = entry.interface_name.split(':').next().unwrap_or_default();
        if let Some(iface) = interfaces.iter_mut().find(|iface| iface.name == name)
            && let Ok(net) = Ipv4Net::new(addr.ip(), prefix)
        {
            iface.v4.push(net);
        }
    }
    Ok(interfaces)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicast_addresses() {
        for addr in ["192.0.2.1", "10.0.0.255", "169.254.1.1", "223.255.255.255"] {
            assert!(is_unicast(addr.parse().unwrap()), "{addr}");
        }
        for addr in [
            "0.0.0.0",
            "0.0.0.1",
            "127.0.0.1",
            "224.0.0.1",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_unicast(addr.parse().unwrap()), "{addr}");
        }
    }

    /// The kernel's list has an entry for each address besides that of the interface.
    #[cfg(target_os = "linux")]
    #[test]
    fn each_interface_once() {
        let interfaces = interfaces().unwrap();
        let names: HashSet<_> = interfaces.iter().map(|iface| &iface.name).collect();
        assert_eq!(names.len(), interfaces.len(), "{interfaces:?}");
        let lo = interfaces.iter().find(|iface| iface.name == "lo").unwrap();
        assert!(lo.index > 0 && !lo.ethernet);
    }

    #[test]
    fn small_subnets_have_no_broadcast_address() {
        let iface = Interface {
            name: "eth0".into(),
            index: 2,
            loopback: false,
            ethernet: true,
            point_to_point: false,
            v4: ["192.0.2.1/24", "198.51.100.0/31", "203.0.113.7/32"]
                .iter()
                .map(|net| net.parse().unwrap())
                .collect(),
            v6: Vec::new(),
            mtu: Some(1500),
        };
        let host = HostAddresses::new(&[iface]);
        assert!(host.is_broadcast(Ipv4Addr::BROADCAST));
        assert!(host.is_broadcast(Ipv4Addr::new(192, 0, 2, 255)));
        assert!(!host.is_broadcast(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(!host.is_broadcast(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(host.is_local(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(!host.is_local(Ipv4Addr::new(192, 0, 2, 2)));
    }

    #[test]
    fn ipv6_addresses() {
        let check = |addrs: &[&str], check: fn(Ipv6Addr) -> bool, expected: bool| {
            for addr in addrs {
                assert_eq!(check(addr.parse().unwrap()), expected, "{addr}");
            }
        };
        let global = ["2001:db8::1", "fd00::1", "fc00::"];
        let local = ["fe80::1", "febf::1", "fec0::1"];
        let none = ["::", "::1", "ff02::1:2", "ff05::1:3", "::ffff:192.0.2.1"];
        check(&global, is_unicast_v6, true);
        check(&local, is_unicast_v6, true);
        check(&none, is_unicast_v6, false);
        check(&global, is_global_v6, true);
        check(&local, is_global_v6, false);
        check(&none, is_global_v6, false);
    }

    #[test]
    fn proc_files() {
        let text = "\
20010db8000000000000000000000001 02 40 00 80     eth0
fe800000000000000000000000000001 0a 40 20 c8 eth1.100
";
        let addresses = parse_if_inet6(text).unwrap();
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].0, 2);
        assert_eq!(addresses[0].1.net, "2001:db8::1/64".parse().unwrap());
        assert!(addresses[0].1.is_assigned());
        assert_eq!(addresses[1].0, 10);
        assert!(addresses[1].1.is_duplicate() && !addresses[1].1.is_assigned());
        assert_eq!(parse_if_inet6(""), Some(vec![]));
        // never half of them
        for bad in ["x 02 40 00 80 eth0", "0 02 81 00 80 eth0", "0 02 40", "\n"] {
            assert_eq!(parse_if_inet6(&format!("{text}{bad}")), None, "{bad:?}");
        }

        let text = "\
1    lo              ff020000000000000000000000000001     1 0000000C 0
2    eth0            ff020000000000000000000000010002     1 00000004 0
12   eth1.100        ff020000000000000000000000010002     1 00000004 0
12   eth1.100        ff020000000000000000000000000001     1 0000000C 0
";
        let members = parse_igmp6(text, "ff02::1:2".parse().unwrap());
        assert_eq!(members, Some(HashSet::from([2, 12])));
        assert_eq!(
            parse_igmp6("", "ff02::1:2".parse().unwrap()),
            Some([].into())
        );
        // never half of them: the others would look like lost memberships
        for bad in ["\n", "x eth0 00 1", "3 eth2", "3 eth2 ff02::1:2 1"] {
            let text = format!("{text}{bad}");
            let members = parse_igmp6(&text, "ff02::1:2".parse().unwrap());
            assert_eq!(members, None, "{bad:?}");
        }
    }

    #[test]
    fn sockets_in_proc() {
        let head = "  sl  local_address remote_address st tx_queue rx_queue tr tm->when \
                    retrnsmt   uid  timeout inode ref pointer drops\n";
        let line = |slot: u32, port: &str, inode: &str| {
            let none = "0".repeat(32);
            format!(
                "{slot:5}: {none}:{port} {none}:0000 07 00000000:00000000 00:00000000 00000000 \
                 65534        0 {inode} 2 0000000000000000 0\n"
            )
        };
        let text = [
            head.to_owned(),
            line(17, "0223", "4711"),
            line(17, "0223", "4712"),
            line(18, "0224", "4713"),
        ];
        let text = text.concat();
        assert_eq!(parse_udp6(&text, 547), Some([4711, 4712].into()));
        assert_eq!(parse_udp6(&text, 546), Some([].into()));
        // never half of them
        for bad in ["\n", "  1: x", "  1: 00:0223 00:0", &line(1, "0223", "-")] {
            assert_eq!(parse_udp6(&(text.clone() + bad), 547), None, "{bad:?}");
        }
    }

    /// The real file: a socket is found by its inode.
    #[cfg(target_os = "linux")]
    #[test]
    fn own_sockets() {
        use std::os::{fd::OwnedFd, unix::fs::MetadataExt};

        let socket = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let inode = std::fs::File::from(OwnedFd::from(socket)).metadata();
        let inode = inode.unwrap().ino();
        // the descriptor was closed
        assert!(!sockets_on_port(port).unwrap().contains(&inode));
        let socket = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let file = std::fs::File::from(OwnedFd::from(socket));
        let inode = file.metadata().unwrap().ino();
        assert_eq!(sockets_on_port(port).unwrap(), [inode].into());
    }

    #[test]
    fn link_local_addresses_belong_to_their_link() {
        let iface = |name: &str, nets: [&str; 2]| Interface {
            name: name.into(),
            index: 1,
            loopback: false,
            ethernet: true,
            point_to_point: false,
            v4: vec![],
            v6: nets
                .map(|net| AddressV6 {
                    net: net.parse().unwrap(),
                    flags: 0x80,
                })
                .into(),
            mtu: Some(1500),
        };
        let host = HostAddressesV6::new(&[
            iface("eth0", ["2001:db8::1/64", "fe80::2/64"]),
            iface("eth1", ["2001:db8:1::1/64", "fe80::1/64"]),
        ]);
        for (addr, eth0, eth1) in [
            ("2001:db8::1", true, true),
            ("2001:db8:1::1", true, true),
            ("2001:db8:1::2", false, false),
            ("fe80::2", true, false),
            ("fe80::1", false, true),
            ("fe80::3", false, false),
        ] {
            let addr = addr.parse().unwrap();
            let own = ["eth0", "eth1", "eth2"].map(|name| host.contains(addr, name));
            assert_eq!(own, [eth0, eth1, eth0 && eth1], "{addr}");
        }
    }

    #[test]
    fn address_flags() {
        let address = |flags| AddressV6 {
            net: "2001:db8::1/64".parse().unwrap(),
            flags,
        };
        // permanent, tentative, optimistic and tentative, failed, deprecated, temporary
        let assigned = [0x80, 0xc0, 0xc4, 0x88, 0xa0, 0x01].map(|f| address(f).is_assigned());
        assert_eq!(assigned, [true, false, false, false, true, true]);
        assert!(address(0xa0).is_deprecated() && !address(0xa0).is_temporary());
        assert!(address(0x01).is_temporary() && !address(0x01).is_deprecated());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_the_loopback_interface() {
        let mut interfaces = interfaces().unwrap();
        read_v6(&mut interfaces).unwrap();
        let lo = interfaces.iter().find(|iface| iface.name == "lo").unwrap();
        assert!(lo.loopback && !lo.ethernet && lo.index > 0);
        assert!(lo.v4.contains(&"127.0.0.1/8".parse().unwrap()));
    }
}
