//! The interfaces of this host and their addresses.

use std::{collections::HashSet, net::Ipv4Addr};

use ipnet::Ipv4Net;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub loopback: bool,
    /// link-layer addresses are those of Ethernet
    pub ethernet: bool,
    /// addresses with the prefix length of their subnet
    pub v4: Vec<Ipv4Net>,
}

impl Interface {
    pub fn has_v4(&self, addr: Ipv4Addr) -> bool {
        self.v4.iter().any(|net| net.addr() == addr)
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

/// Read the interfaces from the kernel.
#[cfg(target_os = "linux")]
pub fn interfaces() -> std::io::Result<Vec<Interface>> {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};

    let entries: Vec<_> = getifaddrs()?.collect();
    // every interface has one link-layer entry, which also has its index
    let mut interfaces: Vec<Interface> = entries
        .iter()
        .filter_map(|entry| {
            let link = entry.address.as_ref()?.as_link_addr()?;
            Some(Interface {
                name: entry.interface_name.clone(),
                index: u32::try_from(link.ifindex()).ok()?,
                loopback: entry.flags.contains(InterfaceFlags::IFF_LOOPBACK),
                ethernet: link.hatype() == libc::ARPHRD_ETHER,
                v4: Vec::new(),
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

    #[test]
    fn small_subnets_have_no_broadcast_address() {
        let iface = Interface {
            name: "eth0".into(),
            index: 2,
            loopback: false,
            ethernet: true,
            v4: ["192.0.2.1/24", "198.51.100.0/31", "203.0.113.7/32"]
                .iter()
                .map(|net| net.parse().unwrap())
                .collect(),
        };
        let host = HostAddresses::new(&[iface]);
        assert!(host.is_broadcast(Ipv4Addr::BROADCAST));
        assert!(host.is_broadcast(Ipv4Addr::new(192, 0, 2, 255)));
        assert!(!host.is_broadcast(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(!host.is_broadcast(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(host.is_local(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(!host.is_local(Ipv4Addr::new(192, 0, 2, 2)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_the_loopback_interface() {
        let interfaces = interfaces().unwrap();
        let lo = interfaces.iter().find(|iface| iface.name == "lo").unwrap();
        assert!(lo.loopback && !lo.ethernet && lo.index > 0);
        assert!(lo.v4.contains(&"127.0.0.1/8".parse().unwrap()));
    }
}
