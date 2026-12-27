//! The sockets for DHCPv4: UDP port 67 with packet info, and frames to clients that
//! have no address yet.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::{AsRawFd, OwnedFd},
};

use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, LinkAddr, MsgFlags, SockFlag, SockType,
    SockaddrIn, SockaddrLike, bind, getsockopt, recvmsg, sendmsg, sendto, setsockopt, socket,
    sockopt,
};
use tokio::{io::Interest, net::UdpSocket};

use crate::{
    config::MAX_SERVERS,
    relay::Network,
    v4::{CLIENT_PORT, RxMeta, SERVER_PORT},
};

/// Larger than any UDP datagram.
pub const BUFFER_SIZE: usize = 65_536;

/// While the kernel looks for the hardware address of a next hop, messages to it
/// wait, up to this many bytes (default of `net.ipv4.neigh.*.unres_qlen_bytes`).
/// They count against the send buffer of the socket, which all servers and links
/// share. If the next hop is down, such a queue stays full.
const STALLED_QUEUE: usize = 212_992;
/// What the kernel is asked for; it grants up to `net.core.rmem_max`. A burst on
/// one link takes less from the others if there is more room.
pub(crate) const RECEIVE_BUFFER: usize = 1 << 20;

/// The send buffer with which one of `servers` still gets every message while the
/// others are down: a full queue for each of those, and as much for the rest.
pub(crate) const fn needed_send_buffer(servers: usize) -> usize {
    servers.saturating_mul(STALLED_QUEUE)
}

/// If a send buffer of `size` bytes is too small for that many servers, the
/// `net.core.wmem_max` that is needed.
pub fn needed_wmem_max(size: usize, servers: usize) -> Option<usize> {
    let needed = needed_send_buffer(servers);
    // the kernel doubles what is requested, after limiting it (socket(7))
    (size < needed).then_some(needed.div_ceil(2))
}

pub(crate) const NONBLOCKING: SockFlag = SockFlag::SOCK_NONBLOCK.union(SockFlag::SOCK_CLOEXEC);

/// Every address of this host, UDP port 67.
///
/// One socket for all interfaces, because messages to the servers have to follow
/// the routing table. Without `SO_REUSEADDR`: if a DHCP server has the port, the
/// start fails, instead of each getting some of the messages.
#[derive(Debug)]
pub struct DhcpSocket(UdpSocket);

impl DhcpSocket {
    /// Must be called within a tokio runtime.
    pub fn bind() -> io::Result<Self> {
        let fd = socket(AddressFamily::Inet, SockType::Datagram, NONBLOCKING, None)?;
        setsockopt(&fd, sockopt::Broadcast, &true)?;
        // before `bind`, so that no message arrives without it
        setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)?;
        // Both are limited by the kernel without an error. One server more than there
        // can be, since this costs nothing until it is used.
        let send_buffer = needed_send_buffer(MAX_SERVERS + 1) / 2;
        setsockopt(&fd, sockopt::SndBuf, &send_buffer)?;
        setsockopt(&fd, sockopt::RcvBuf, &RECEIVE_BUFFER)?;
        let any = SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SERVER_PORT));
        bind(fd.as_raw_fd(), &any)?;
        UdpSocket::from_std(fd.into()).map(Self)
    }

    /// The size of the send buffer that the kernel granted.
    pub fn send_buffer(&self) -> io::Result<usize> {
        Ok(getsockopt(&self.0, sockopt::SndBuf)?)
    }

    /// Wait for a message. Returns its length in `buf`, and how it arrived.
    /// Cancel safe: no message is taken from the kernel before this completes.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, RxMeta)> {
        self.0
            .async_io(Interest::READABLE, || self.try_recv(buf))
            .await
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<(usize, RxMeta)> {
        let mut control = nix::cmsg_space!(libc::in_pktinfo);
        let mut iov = [IoSliceMut::new(buf)];
        let msg = recvmsg::<SockaddrIn>(
            self.0.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let mut meta = RxMeta {
            ifindex: 0,
            source: msg.address.map_or(Ipv4Addr::UNSPECIFIED, |addr| addr.ip()),
            source_port: msg.address.map_or(0, |addr| addr.port()),
            destination: Ipv4Addr::UNSPECIFIED,
            truncated: msg.flags.contains(MsgFlags::MSG_TRUNC),
        };
        for cmsg in msg.cmsgs()? {
            if let ControlMessageOwned::Ipv4PacketInfo(info) = cmsg {
                meta.ifindex = u32::try_from(info.ipi_ifindex).unwrap_or(0);
                meta.destination = Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr));
            }
        }
        Ok((msg.bytes, meta))
    }

    /// Send from `source`. The kernel refuses it if that isn't an address of this
    /// host. With `ifindex` 0 the route decides the interface.
    fn send(
        &self,
        ifindex: u32,
        source: Ipv4Addr,
        to: SocketAddrV4,
        message: &[u8],
    ) -> io::Result<()> {
        let info = libc::in_pktinfo {
            ipi_ifindex: ifindex.try_into().map_err(io::Error::other)?,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from(source).to_be(),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        };
        sendmsg(
            self.0.as_raw_fd(),
            &[IoSlice::new(message)],
            &[ControlMessage::Ipv4PacketInfo(&info)],
            MsgFlags::empty(),
            Some(&SockaddrIn::from(to)),
        )?;
        Ok(())
    }
}

/// The size of a type, as system calls take it.
pub(crate) fn len_of<T>() -> io::Result<libc::socklen_t> {
    size_of::<T>().try_into().map_err(io::Error::other)
}

/// The address of a packet socket: a protocol on an interface, and a hardware address to
/// send to.
pub(crate) fn packet_address(
    protocol: libc::c_int,
    ifindex: u32,
    to: Option<[u8; 6]>,
) -> io::Result<LinkAddr> {
    let mut sll_addr = [0; 8];
    sll_addr[..6].copy_from_slice(&to.unwrap_or_default());
    let addr = libc::sockaddr_ll {
        sll_family: u16::try_from(libc::AF_PACKET).map_err(io::Error::other)?,
        sll_protocol: u16::try_from(protocol).map_err(io::Error::other)?.to_be(),
        sll_ifindex: ifindex.try_into().map_err(io::Error::other)?,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: if to.is_some() { 6 } else { 0 },
        sll_addr,
    };
    let len = len_of::<libc::sockaddr_ll>()?;
    // SAFETY: the pointer is to an initialized `sockaddr_ll`, which lives until after the
    // call, with the family and the length of that type. `from_raw` only copies it.
    let addr = unsafe { LinkAddr::from_raw((&raw const addr).cast(), Some(len)) };
    addr.ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

/// Sends IPv4 packets to hardware addresses. It receives nothing: its protocol is
/// 0.
#[derive(Debug)]
pub struct PacketSocket(OwnedFd);

impl PacketSocket {
    /// Needs `CAP_NET_RAW`.
    pub fn open() -> io::Result<Self> {
        let fd = socket(AddressFamily::Packet, SockType::Datagram, NONBLOCKING, None)?;
        Ok(Self(fd))
    }

    fn send(&self, ifindex: u32, to: [u8; 6], packet: &[u8]) -> io::Result<()> {
        let addr = packet_address(libc::ETH_P_IP, ifindex, Some(to))?;
        sendto(self.0.as_raw_fd(), packet, &addr, MsgFlags::empty())?;
        Ok(())
    }
}

/// What [`crate::Relay`] sends through.
#[derive(Debug)]
pub struct Sockets {
    pub udp: DhcpSocket,
    /// `None` with `client_reply: broadcast`
    pub packet: Option<PacketSocket>,
}

impl Network for Sockets {
    fn to_server(&self, source: Ipv4Addr, server: Ipv4Addr, message: &[u8]) -> io::Result<()> {
        self.udp
            .send(0, source, SocketAddrV4::new(server, SERVER_PORT), message)
    }

    fn broadcast(&self, ifindex: u32, source: Ipv4Addr, message: &[u8]) -> io::Result<()> {
        let to = SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT);
        self.udp.send(ifindex, source, to, message)
    }

    fn frame(&self, ifindex: u32, to: [u8; 6], packet: &[u8]) -> io::Result<()> {
        match &self.packet {
            Some(socket) => socket.send(ifindex, to, packet),
            None => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_buffer_for_the_servers() {
        // the common default of `net.core.wmem_max` is enough for two servers
        let default = 2 * 212_992;
        assert_eq!(needed_wmem_max(default, 1), None);
        assert_eq!(needed_wmem_max(default, 2), None);
        assert_eq!(needed_wmem_max(default - 1, 2), Some(212_992));
        assert_eq!(needed_wmem_max(default, 3), Some(319_488));
        assert_eq!(needed_wmem_max(default, MAX_SERVERS), Some(851_968));
        assert_eq!(needed_wmem_max(2 * 851_968, MAX_SERVERS), None);
    }
}
