//! The sockets for DHCPv6: UDP port 547 with packet info, and one to send from for each
//! client link.

use std::{
    collections::HashSet,
    ffi::OsString,
    fs::File,
    io::{self, IoSlice, IoSliceMut},
    net::{Ipv6Addr, SocketAddrV6},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};

use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockType, SockaddrIn6, bind,
    getsockopt, recvmsg, sendmsg, setsockopt, socket, sockopt,
};
use tokio::{io::Interest, net::UdpSocket};
use tracing::warn;

use crate::{
    config::MAX_SERVERS,
    iface,
    relay_v6::{Network, Peer},
    socket::{NONBLOCKING, RECEIVE_BUFFER, len_of, needed_send_buffer},
    v6::{ALL_DHCP_RELAY_AGENTS_AND_SERVERS, MULTICAST_HOP_LIMIT, RxMeta, SERVER_PORT},
};

/// Receives everything, and sends to the servers: every address of this host, UDP port
/// 547.
///
/// To clients another socket sends, one for each link, for two reasons:
///
/// - It is bound to the interface, so what it sends leaves there or not at all. The
///   interface in the packet info alone doesn't do that: if there is no route to an address
///   on it, the kernel takes another interface. The peer address can be made up, so anybody
///   could have replies sent to any host.
/// - While the kernel looks for the hardware address of a peer, messages to it count
///   against the send buffer. With a shared socket, made-up peers on one link would stop
///   the replies to all links, and the requests to the servers too.
#[derive(Debug)]
pub struct SocketsV6 {
    udp: UdpSocket,
    /// in the order of [`crate::config::V6::client_interfaces`]
    clients: Vec<Option<LinkSocket>>,
    /// the interfaces on which `udp` is in the multicast group
    joined: HashSet<u32>,
    /// those of them that could not join
    failed: HashSet<u32>,
    /// the names of the client interfaces that have no socket, though they exist
    without_socket: HashSet<String>,
    /// whether the kernel's list of memberships could not be read the last time
    members_unknown: bool,
}

#[derive(Debug)]
struct LinkSocket {
    fd: OwnedFd,
    /// of the interface it is bound to
    index: u32,
}

/// Room for all that the kernel tells about a message. It has the extension headers in it,
/// each of at least 8 bytes and with 16 more for its head, and they are in a packet of at most
/// 65535 bytes. The rest is for the packet info and the size of the fragments.
const CONTROL_BUFFER: usize = 3 * 65_535 + 64;

/// For [`SocketsV6::recv`].
#[derive(Debug)]
pub struct ControlBuffer(Vec<u8>);

impl Default for ControlBuffer {
    fn default() -> Self {
        Self(vec![0; CONTROL_BUFFER])
    }
}

/// Have the kernel tell with each message whether it had this.
fn enable(fd: &OwnedFd, option: libc::c_int) -> io::Result<()> {
    let on: libc::c_int = 1;
    let len = len_of::<libc::c_int>()?;
    // SAFETY: the descriptor is open. The pointer is to an initialized `int` of this length,
    // which these options take, and the kernel copies it before it returns.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            option,
            (&raw const on).cast(),
            len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn udp_socket() -> io::Result<OwnedFd> {
    let fd = socket(AddressFamily::Inet6, SockType::Datagram, NONBLOCKING, None)?;
    // DHCPv4 has nothing to do with it
    setsockopt(&fd, sockopt::Ipv6V6Only, &true)?;
    Ok(fd)
}

fn bind_to(fd: &impl AsRawFd, address: Ipv6Addr) -> io::Result<()> {
    let address = SockaddrIn6::from(SocketAddrV6::new(address, SERVER_PORT, 0, 0));
    Ok(bind(fd.as_raw_fd(), &address)?)
}

/// The number of a socket in `/proc/net/udp6`.
fn inode(fd: &impl AsFd) -> io::Result<u64> {
    let fd = fd.as_fd().try_clone_to_owned()?;
    Ok(File::from(fd).metadata()?.ino())
}

/// How often the list of sockets is read before it is believed. The kernel hands it out in
/// pieces, and leaves out some sockets if others are closed meanwhile, on whatever port.
/// With a process that did only that, about one reading in three missed a socket.
const PORT_READINGS: usize = 10;

/// Whether the sockets that `read` lists are `main` and `clients` and no others. One that
/// is in any of the readings counts, since there is no reading that is surely complete.
fn only_ours(
    main: u64,
    clients: &HashSet<u64>,
    mut read: impl FnMut() -> io::Result<HashSet<u64>>,
) -> io::Result<()> {
    let mut listed = false;
    for _ in 0..PORT_READINGS {
        for inode in read()? {
            if inode == main {
                listed = true;
            } else if !clients.contains(&inode) {
                return Err(io::Error::other(
                    "another process opened the port at the same moment",
                ));
            }
        }
    }
    // if not even this one is listed, the list isn't what it should be
    if !listed {
        return Err(io::Error::other("/proc/net/udp6 doesn't list our socket"));
    }
    Ok(())
}

/// Open `count` more sockets on the port that `udp` has: bound to ::1, where no DHCP
/// message arrives, so that they take none away from it. An error of the whole means that
/// the port may still be shared.
///
/// The kernel allows that only if both sockets have `SO_REUSEPORT` when the second one is
/// bound, and belong to the same user. `udp` got the port without it, and has it only as
/// long as this takes. (`SO_REUSEADDR` would let other users join as well.)
fn share_port(udp: &impl AsFd, count: usize) -> io::Result<Vec<io::Result<OwnedFd>>> {
    let mut sockets: Vec<_> = (0..count)
        .map(|_| {
            let fd = udp_socket()?;
            setsockopt(&fd, sockopt::ReusePort, &true)?;
            // it receives nothing
            setsockopt(&fd, sockopt::RcvBuf, &0)?;
            Ok(fd)
        })
        .collect();
    setsockopt(udp, sockopt::ReusePort, &true)?;
    for socket in &mut sockets {
        if let Ok(fd) = socket
            && let Err(err) = bind_to(fd, Ipv6Addr::LOCALHOST)
        {
            *socket = Err(err);
        }
    }
    setsockopt(udp, sockopt::ReusePort, &false)?;
    for socket in sockets.iter().flatten() {
        setsockopt(socket, sockopt::ReusePort, &false)?;
    }
    Ok(sockets)
}

impl SocketsV6 {
    /// Only the socket that receives. Must be called within a tokio runtime.
    pub fn open() -> io::Result<Self> {
        let fd = udp_socket()?;
        // before `bind`, so that no message arrives without it
        setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)?;
        // All that makes a packet differ from what the tap accepts, see `RxMeta::extended`.
        for option in [
            libc::IPV6_RECVFRAGSIZE,
            libc::IPV6_RECVHOPOPTS,
            libc::IPV6_RECVDSTOPTS,
            libc::IPV6_RECVRTHDR,
        ] {
            enable(&fd, option)?;
        }
        setsockopt(&fd, sockopt::Ipv6MulticastHops, &MULTICAST_HOP_LIMIT.into())?;
        // the kernel limits both without an error
        setsockopt(
            &fd,
            sockopt::SndBuf,
            &(needed_send_buffer(MAX_SERVERS + 1) / 2),
        )?;
        setsockopt(&fd, sockopt::RcvBuf, &RECEIVE_BUFFER)?;
        // Without `SO_REUSEADDR` and `SO_REUSEPORT`: if a DHCPv6 server has the port, this
        // fails.
        bind_to(&fd, Ipv6Addr::UNSPECIFIED)?;

        Ok(Self {
            udp: UdpSocket::from_std(fd.into())?,
            clients: Vec::new(),
            joined: HashSet::new(),
            failed: HashSet::new(),
            without_socket: HashSet::new(),
            members_unknown: false,
        })
    }

    /// Have a socket for each of the client interfaces `links` that exists. An interface
    /// that returned with another index needs a new one: only `CAP_NET_RAW` allows to bind
    /// a socket to another interface. Returns whether all have one; until then nothing is
    /// sent there.
    ///
    /// An error means that others have the port too, or that this can't be ruled out. Then
    /// none of the sockets may be used any more.
    pub fn update_links(&mut self, links: &[(&str, Option<u32>)]) -> io::Result<bool> {
        self.clients.resize_with(links.len(), || None);
        let mut missing = Vec::new();
        for (client, &(name, index)) in self.clients.iter_mut().zip(links) {
            if client.as_ref().map(|socket| socket.index) != index {
                *client = None;
            }
            match index {
                Some(index) if client.is_none() => missing.push((client, name, index)),
                Some(_) => {}
                None => {
                    self.without_socket.remove(name);
                }
            }
        }
        if missing.is_empty() {
            return Ok(true);
        }

        let opened = share_port(&self.udp, missing.len())?;
        for ((client, name, index), fd) in missing.into_iter().zip(opened) {
            // Not by the index: if the name is another interface by now, sending with the
            // old index fails, and the next time that is seen here.
            let bound = fd.and_then(|fd| {
                setsockopt(&fd, sockopt::BindToDevice, &OsString::from(name))?;
                Ok(fd)
            });
            match bound {
                Ok(fd) => {
                    self.without_socket.remove(name);
                    *client = Some(LinkSocket { fd, index });
                }
                Err(err) => {
                    if self.without_socket.insert(name.to_owned()) {
                        warn!(
                            interface = %name,
                            %err,
                            "can't open the socket for replies, so none are sent there; trying again"
                        );
                    }
                }
            }
        }
        self.check_port()?;
        Ok(self.without_socket.is_empty())
    }

    /// Whether the port is only ours. Somebody could have joined it while it was shared,
    /// and would keep getting messages. Nobody can join any more when this is called.
    fn check_port(&self) -> io::Result<()> {
        let main = inode(&self.udp)?;
        let clients = self.clients.iter().flatten();
        let clients = clients.map(|client| inode(&client.fd));
        let clients = clients.collect::<io::Result<_>>()?;
        only_ours(main, &clients, || iface::sockets_on_port(SERVER_PORT))
    }

    /// The size of the send buffer that the kernel granted for the servers.
    pub fn send_buffer(&self) -> io::Result<usize> {
        Ok(getsockopt(&self.udp, sockopt::SndBuf)?)
    }

    /// Be in the group ff02::1:2 on exactly the interfaces in `wanted` (RFC 9915 §7.1).
    /// Returns whether that is so.
    ///
    /// The kernel ends a membership when an interface is removed, or loses IPv6 for a
    /// while, but the socket still has it on record. If the interface comes back with
    /// the same index, joining fails because of that. So compare with what the kernel
    /// has, and leave before joining again.
    pub fn update_groups(&mut self, wanted: &HashSet<u32>) -> bool {
        let group = ALL_DHCP_RELAY_AGENTS_AND_SERVERS;
        let members = match iface::members_v6(group) {
            Ok(members) => {
                self.members_unknown = false;
                members
            }
            Err(err) => {
                if !std::mem::replace(&mut self.members_unknown, true) {
                    warn!(
                        %err,
                        "can't read /proc/net/igmp6; a client interface that lost IPv6 for a \
                         while may get no more DHCPv6 messages"
                    );
                }
                self.joined.clone()
            }
        };
        let current: HashSet<_> = self.joined.intersection(&members).copied().collect();
        for index in self.joined.difference(wanted) {
            // fails if the interface is gone
            let _ = self.udp.leave_multicast_v6(&group, *index);
        }
        self.joined = self.joined.intersection(wanted).copied().collect();
        self.failed.retain(|index| wanted.contains(index));
        for &index in wanted.difference(&current) {
            let _ = self.udp.leave_multicast_v6(&group, index);
            match self.udp.join_multicast_v6(&group, index) {
                Ok(()) => {
                    self.joined.insert(index);
                    self.failed.remove(&index);
                }
                Err(err) => {
                    self.joined.remove(&index);
                    if self.failed.insert(index) {
                        warn!(
                            ifindex = index,
                            %err,
                            "can't join ff02::1:2, so no DHCPv6 message arrives there; trying again"
                        );
                    }
                }
            }
        }
        self.failed.is_empty()
    }

    /// Wait for a message. Returns its length in `buf`, and how it arrived.
    /// Cancel safe: no message is taken from the kernel before this completes.
    pub async fn recv(
        &self,
        buf: &mut [u8],
        control: &mut ControlBuffer,
    ) -> io::Result<(usize, RxMeta)> {
        self.udp
            .async_io(Interest::READABLE, || self.try_recv(buf, control))
            .await
    }

    fn try_recv(&self, buf: &mut [u8], control: &mut ControlBuffer) -> io::Result<(usize, RxMeta)> {
        let mut iov = [IoSliceMut::new(buf)];
        let msg = recvmsg::<SockaddrIn6>(
            self.udp.as_raw_fd(),
            &mut iov,
            Some(&mut control.0),
            MsgFlags::empty(),
        )?;
        let mut meta = RxMeta {
            ifindex: 0,
            source: msg.address.map_or(Ipv6Addr::UNSPECIFIED, |addr| addr.ip()),
            destination: Ipv6Addr::UNSPECIFIED,
            truncated: msg.flags.contains(MsgFlags::MSG_TRUNC),
            extended: false,
        };
        for cmsg in msg.cmsgs()? {
            match cmsg {
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    meta.ifindex = info.ipi6_ifindex;
                    meta.destination = info.ipi6_addr.s6_addr.into();
                }
                // nothing else was asked for
                _ => meta.extended = true,
            }
        }
        Ok((msg.bytes, meta))
    }
}

/// Send from `source`. The kernel refuses it if that isn't an address of this host. It
/// chooses one if that is `None`, and the interface by the route if `ifindex` is 0.
fn send(
    fd: &impl AsFd,
    ifindex: u32,
    source: Option<Ipv6Addr>,
    to: (Ipv6Addr, u16),
    message: &[u8],
) -> io::Result<()> {
    let info = libc::in6_pktinfo {
        ipi6_addr: libc::in6_addr {
            s6_addr: source.unwrap_or(Ipv6Addr::UNSPECIFIED).octets(),
        },
        ipi6_ifindex: ifindex,
    };
    let (address, port) = to;
    sendmsg(
        fd.as_fd().as_raw_fd(),
        &[IoSlice::new(message)],
        &[ControlMessage::Ipv6PacketInfo(&info)],
        MsgFlags::empty(),
        Some(&SockaddrIn6::from(SocketAddrV6::new(
            address, port, 0, ifindex,
        ))),
    )?;
    Ok(())
}

impl Network for SocketsV6 {
    fn to_server(
        &self,
        ifindex: u32,
        source: Option<Ipv6Addr>,
        server: Ipv6Addr,
        message: &[u8],
    ) -> io::Result<()> {
        send(&self.udp, ifindex, source, (server, SERVER_PORT), message)
    }

    fn to_peer(&self, peer: Peer, message: &[u8]) -> io::Result<()> {
        // never through another socket: that could take another way
        let Some(Some(socket)) = self.clients.get(peer.client) else {
            return Err(io::Error::other("the interface has no socket"));
        };
        let to = (peer.address, peer.port);
        send(&socket.fd, peer.ifindex, Some(peer.source), to, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Our sockets are 1, and 2 and 3 for the clients. The readings after those in the
    /// list are complete, unless there are 10 already.
    fn check(readings: &[&[u64]]) -> (Result<(), String>, usize) {
        let mut count = 0;
        let result = only_ours(1, &[2, 3].into(), || {
            let listed = readings.get(count).copied().unwrap_or(&[1, 2, 3]);
            count += 1;
            Ok(listed.iter().copied().collect())
        });
        (result.map_err(|err| err.to_string()), count)
    }

    #[test]
    fn sockets_missing_in_some_readings() {
        // one alone missed our socket in a third of the starts, under load
        assert_eq!(check(&[]), (Ok(()), 10));
        // the client sockets needn't be in any
        for listed in [&[][..], &[1], &[2], &[2, 3]] {
            let mut readings = [listed; PORT_READINGS];
            readings[PORT_READINGS - 1] = &[1];
            assert_eq!(check(&readings), (Ok(()), PORT_READINGS), "{listed:?}");
        }
        for listed in [&[][..], &[2, 3]] {
            let (result, _) = check(&[listed; PORT_READINGS]);
            assert!(result.unwrap_err().contains("doesn't list our socket"));
        }
    }

    #[test]
    fn a_foreign_socket_in_any_reading() {
        for at in 0..PORT_READINGS {
            for listed in [&[1, 2, 3, 4][..], &[4]] {
                let mut readings = [&[1, 2, 3][..]; PORT_READINGS];
                readings[at] = listed;
                let (result, count) = check(&readings);
                assert!(result.unwrap_err().contains("another process"), "{at}");
                assert_eq!(count, at + 1);
            }
        }
    }

    #[test]
    fn a_list_that_cannot_be_read() {
        for at in 0..PORT_READINGS {
            let mut count = 0;
            let result = only_ours(1, &HashSet::new(), || {
                count += 1;
                if count > at {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok([1].into())
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
}
