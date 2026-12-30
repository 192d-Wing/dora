//! Replies and the MTU: for DHCPv4 that of the link they are sent on, for DHCPv6 that of
//! the path to the receiver.
use std::{
    fs,
    net::{IpAddr, SocketAddr},
};

use anyhow::{Context, Result, bail};
use nix::{getsockopt_impl, setsockopt_impl, sockopt_impl, sys::socket::getsockopt};
use pnet::datalink::NetworkInterface;
use socket2::{Domain, Socket, Type};
use unix_udp_sock::Source;

/// The headers of IPv4, without options, and of UDP.
const HEADERS: usize = 20 + 8;
/// The most that a UDP datagram can have in IPv4, whatever the MTU is.
const MAX_PAYLOAD: usize = u16::MAX as usize - HEADERS;
/// The longest DHCP message in an IP datagram of 576 bytes, which every client has to
/// accept (RFC 2131 §2).
pub(super) const SMALL: usize = 576 - HEADERS;

/// The headers of IPv6, without extension headers, and of UDP.
const HEADERS_V6: usize = 40 + 8;
/// Every link has at least this MTU in IPv6 (RFC 8200 §5).
pub(super) const MIN_MTU_V6: libc::c_int = 1280;
/// The longest DHCPv6 message that fits [`MIN_MTU_V6`], and so in one packet everywhere.
pub(super) const SMALL_V6: usize = 1280 - HEADERS_V6;

sockopt_impl!(
    /// What the kernel does with an IPv4 datagram that is larger than the MTU.
    MtuDiscover,
    Both,
    libc::IPPROTO_IP,
    libc::IP_MTU_DISCOVER,
    // the kernel reads and writes an `int` for this option
    libc::c_int
);

sockopt_impl!(
    /// What the kernel does with an IPv6 datagram that is larger than the MTU.
    MtuDiscoverV6,
    Both,
    libc::IPPROTO_IPV6,
    libc::IPV6_MTU_DISCOVER,
    // an `int`, as above
    libc::c_int
);

sockopt_impl!(
    /// Two things: what is set is the largest size of a fragment. What is read is the path
    /// MTU to the address that the socket is connected to.
    MtuV6,
    Both,
    libc::IPPROTO_IPV6,
    libc::IPV6_MTU,
    // an `int`, as above
    libc::c_int
);

/// The interface that a reply to a message from `arrived`, which is one of `served`,
/// leaves by, as far as that can be told from the interfaces that dora serves.
///
/// The socket is bound to the interface if the server has only one. With more, a reply
/// from an address is routed by the kernel: a broadcast leaves by the interface that has
/// this address, anything else by the one with the network of `dst`. So `None` if that
/// isn't `arrived`, or not it alone. The addresses are those at the start of the server.
///
/// If none of the networks has `dst`, it is behind a router. Then `arrived` is taken if it
/// is the only one but for loopback interfaces, which are served too if the configuration
/// names no interfaces. That is an assumption: the socket isn't bound then, and the route
/// can be by an interface that dora doesn't serve. If so, a reply may be overloaded, or
/// lose an option 82 that came without a relay agent, although it would have fit, or be
/// sent in fragments with a wrong warning or none. It is sent in any case.
pub(super) fn reply_interface<'a>(
    served: &[NetworkInterface],
    arrived: &'a NetworkInterface,
    source: &Source,
    dst: IpAddr,
) -> Option<&'a NetworkInterface> {
    debug_assert!(served.iter().any(|int| int.index == arrived.index));
    let source = match source {
        _ if served.len() == 1 => return Some(arrived),
        Source::Interface(index) => return (*index == arrived.index).then_some(arrived),
        Source::Ip(source) => source,
        Source::InterfaceV6(..) => return None,
    };
    let broadcast = matches!(dst, IpAddr::V4(dst) if dst.is_broadcast());
    let is_route = |int: &&NetworkInterface| {
        int.ips.iter().any(|net| {
            if broadcast {
                net.ip() == *source
            } else {
                net.contains(dst)
            }
        })
    };
    let mut routes = served.iter().filter(is_route).peekable();
    // an interface is listed twice if one of its addresses has a label
    let is_arrived = |int: &NetworkInterface| int.index == arrived.index;
    let found = if routes.peek().is_some() {
        routes.all(is_arrived)
    } else {
        !broadcast
            && !source.is_loopback()
            && !dst.is_loopback()
            && !arrived.is_loopback()
            && served
                .iter()
                .all(|int| int.is_loopback() || is_arrived(int))
    };
    found.then_some(arrived)
}

/// The longest DHCPv4 message that is sent over this interface in one packet.
pub(super) fn max_message(iname: &str) -> Result<usize> {
    // the name becomes part of a path
    if iname.contains('/') || iname.bytes().all(|byte| byte == b'.') {
        bail!("not the name of an interface");
    }
    let path = format!("/sys/class/net/{iname}/mtu");
    // no disk is involved: the kernel makes the content, one number, when it is read
    let mtu = fs::read_to_string(&path).context(path)?;
    let mtu: usize = mtu.trim().parse().context("not a number")?;
    let max = mtu
        .checked_sub(HEADERS)
        .with_context(|| format!("{mtu} bytes have no room for the headers"))?;
    Ok(max.min(MAX_PAYLOAD))
}

/// The longest DHCPv6 message that is sent to `dst` in one packet, as far as the kernel
/// knows the path now. `device` is the interface that the server's socket is bound to, if
/// it is.
///
/// The kernel is asked, because the MTU of an interface isn't enough: a route, a router
/// advertisement or a Packet Too Big message (RFC 8201 §4) can set a smaller one.
pub(super) fn max_message_v6(dst: SocketAddr, device: Option<&str>) -> Result<usize> {
    // only a connected socket has a path MTU, and the server's has to stay unconnected
    let soc = Socket::new(Domain::IPV6, Type::DGRAM, None).context("can't open a socket")?;
    if let Some(device) = device {
        // otherwise this could take another route than the reply
        soc.bind_device(Some(device.as_bytes()))
            .context("can't bind to the interface")?;
    }
    // for UDP this looks up the route: it sends nothing and waits for nobody
    soc.connect(&dst.into()).context("can't find a route")?;
    let mtu = getsockopt(&soc, MtuV6).context("can't get the path MTU")?;
    usize::try_from(mtu)
        .ok()
        .and_then(|mtu| mtu.checked_sub(HEADERS_V6))
        .with_context(|| format!("{mtu} bytes have no room for the headers"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, index: u32, ips: &[&str]) -> NetworkInterface {
        NetworkInterface {
            name: name.to_owned(),
            description: String::new(),
            index,
            mac: None,
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            flags: 0,
        }
    }

    #[test]
    fn link_limit_of_unknown_interface() {
        for name in [
            "",
            ".",
            "..",
            "...",
            "no-such-if",
            "../net/lo",
            "/lo",
            "lo/",
            "lo\0",
        ] {
            assert!(max_message(name).is_err(), "{name:?}");
        }
        let mtu = fs::read_to_string("/sys/class/net/lo/mtu").unwrap();
        let mtu: usize = mtu.trim().parse().unwrap();
        // 65,536 by default, which is more than an IPv4 packet can have
        assert_eq!(max_message("lo").unwrap(), (mtu - 28).min(65_507));
    }

    #[test]
    fn path_limit_of_v6_destinations() {
        assert_eq!(usize::try_from(MIN_MTU_V6).unwrap(), SMALL_V6 + 48);

        let mtu = fs::read_to_string("/sys/class/net/lo/mtu").unwrap();
        let mtu: usize = mtu.trim().parse().unwrap();
        let local = "[::1]:546".parse().unwrap();
        for device in [None, Some("lo")] {
            assert_eq!(max_message_v6(local, device).unwrap(), mtu - 48);
        }

        // nothing outside this host is reached by `lo`
        let remote = "[2001:db8::1]:546".parse().unwrap();
        for (dst, device, text) in [
            (remote, Some("lo"), "can't find a route"),
            (local, Some("no-such-if"), "can't bind to the interface"),
        ] {
            let err = max_message_v6(dst, device).unwrap_err();
            assert_eq!(err.to_string(), text);
        }
    }

    #[test]
    fn interface_that_a_reply_leaves_by() {
        let a = interface("a", 1, &["192.0.2.1/24", "2001:db8::1/64"]);
        let label = interface("a:1", 1, &["198.51.100.1/24"]);
        let b = interface("b", 2, &["203.0.113.1/24"]);
        // the network of `a` is part of this one
        let wide = interface("wide", 3, &["192.0.0.1/16"]);
        // an address of `a` again
        let twin = interface("twin", 4, &["192.0.2.1/32"]);
        let all = "255.255.255.255";
        let own = "192.0.2.1";
        for (served, source, dst, found) in [
            (vec![&a, &b], own, all, true),
            (vec![&a, &b], own, "192.0.2.77", true),
            (vec![&b, &a, &label], own, "198.51.100.77", true),
            (vec![&a, &label, &b], "198.51.100.1", all, true),
            // by another one, or by a route that isn't known here
            (vec![&a, &b], "203.0.113.1", all, false),
            (vec![&a, &b], own, "203.0.113.77", false),
            (vec![&a, &b], own, "10.0.0.1", false),
            (vec![&a, &b], "10.0.0.1", all, false),
            // by either
            (vec![&a, &wide], own, "192.0.2.77", false),
            (vec![&a, &wide], own, all, true),
            (vec![&a, &twin], own, all, false),
            // the socket is bound to it
            (vec![&a], "10.0.0.1", "10.0.0.2", true),
        ] {
            let served: Vec<_> = served.into_iter().cloned().collect();
            let source = Source::Ip(source.parse().unwrap());
            let int = reply_interface(&served, &a, &source, dst.parse().unwrap());
            assert_eq!(int.is_some(), found, "{served:?} {source:?} {dst}");
            assert!(int.is_none_or(|int| *int == a));
        }
        // without `interfaces` in the configuration
        let mut lo = interface("lo", 9, &["127.0.0.1/8", "10.53.0.1/32"]);
        lo.flags = libc::IFF_LOOPBACK as u32;
        for (served, arrived, source, dst, found) in [
            // behind a router: the only one that isn't a loopback interface
            (vec![&lo, &a], &a, own, "10.0.0.1", true),
            (vec![&lo, &a, &label], &a, own, "10.0.0.1", true),
            (vec![&lo, &a], &a, "10.53.0.1", "10.0.0.1", true),
            // more than one is left, or it isn't the one
            (vec![&lo, &a, &b], &a, own, "10.0.0.1", false),
            (vec![&lo, &a], &lo, own, "10.0.0.1", false),
            // on the link
            (vec![&lo, &a], &a, own, "192.0.2.77", true),
            (vec![&lo, &a], &a, own, all, true),
            // a broadcast leaves by the interface with the source address
            (vec![&lo, &a], &a, "10.53.0.1", all, false),
            (vec![&lo, &a], &a, "10.0.0.1", all, false),
            // on this host
            (vec![&lo, &a], &lo, "127.0.0.1", "127.0.0.1", true),
            (vec![&lo, &a], &a, own, "127.0.0.1", false),
            (vec![&lo, &a], &a, own, "10.53.0.1", false),
            (vec![&lo, &a], &a, "127.0.0.1", "10.0.0.1", false),
        ] {
            let served: Vec<_> = served.into_iter().cloned().collect();
            let from = Source::Ip(source.parse().unwrap());
            let int = reply_interface(&served, arrived, &from, dst.parse().unwrap());
            assert_eq!(int.is_some(), found, "{served:?} {source} {dst}");
        }

        let served = [a.clone(), b];
        for (index, found) in [(1, true), (2, false)] {
            let dst = all.parse().unwrap();
            let int = reply_interface(&served, &a, &Source::Interface(index), dst);
            assert_eq!(int.is_some(), found);
        }
    }
}
