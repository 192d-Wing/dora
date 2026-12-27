//! Sees the frames of DHCPv6 clients, for the link-layer address they come from: see
//! [`crate::link_layer`].
//!
//! Each client link has a socket of its own, so a flood on one takes nothing from another.
//! It only gets copies. The messages themselves come from the UDP socket, for which the
//! kernel has checked and reassembled them.
//!
//! The protocol has to be `ETH_P_ALL`. The kernel gives a frame to these sockets first and
//! then to IPv6, but to those for `ETH_P_IPV6` on one interface after IPv6. So with this
//! one, the frame of every message that can be received is already here, or was lost and
//! counted.

use std::{
    collections::HashSet,
    io::{self, IoSliceMut},
    net::Ipv6Addr,
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    sys::socket::{
        AddressFamily, LinkAddr, MsgFlags, SockType, SockaddrStorage, bind, getsockname, recvmsg,
        setsockopt, socket, sockopt,
    },
};
use tracing::{debug, warn};

use crate::{
    link_layer::{Frames, Key, Mac, PACKET_START, TapLink},
    relay_v6::LinkLayer,
    socket::{NONBLOCKING, len_of, packet_address},
    v6::{ALL_DHCP_RELAY_AGENTS_AND_SERVERS, RELAY_FORW, SERVER_PORT},
};

/// What the kernel is asked for; it doubles it. Room for some 200 to 350 frames. With 1024 links,
/// all of them flooded, it adds up to 256 MiB.
const RECEIVE_BUFFER: usize = 128 << 10;
/// More than fit into the buffer, so that all are read at once, with some that arrive
/// meanwhile. If there are still more, that is a flood.
const MAX_READS: usize = 512;

/// See [`Taps::read`].
pub const READ_INTERVAL: Duration = Duration::from_millis(250);

/// One instruction of the filter: what to do, with what, and how many instructions to skip
/// if a comparison is true or false.
const fn instruction(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    // all codes are below 0x100
    let [low, high, ..] = code.to_le_bytes();
    let code = u16::from_le_bytes([low, high]);
    libc::sock_filter { code, jt, jf, k }
}

const LOAD_WORD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
const LOAD_HALF: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_ABS;
const LOAD_BYTE: u32 = libc::BPF_LD | libc::BPF_B | libc::BPF_ABS;
const AND: u32 = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
const AT_LEAST: u32 = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

/// How much of a packet the socket gets: [`PACKET_START`].
const COPIED: u32 = 52;
const _: () = assert!(COPIED as usize == PACKET_START);

/// The offset by which a filter reads what the kernel knows of a frame.
const fn known(what: libc::c_int) -> u32 {
    libc::SKF_AD_OFF.wrapping_add(what).cast_unsigned()
}

const REFUSE: libc::sock_filter = instruction(RETURN, 0, 0, 0);

/// Accept only frames that can have the message of a client for the UDP socket on this link:
/// to ff02::1:2 or one of `addresses`. Others would only take the room of those. The offsets
/// count from the IPv6 header. One that goes past the end refuses the packet.
///
/// What it can't see is whether the checksum is right.
fn filter(addresses: &[Option<Ipv6Addr>]) -> Vec<libc::sock_filter> {
    let mut filter = vec![
        instruction(LOAD_WORD, known(libc::SKF_AD_PROTOCOL), 0, 0),
        instruction(EQUAL, libc::ETH_P_IPV6 as u32, 1, 0),
        REFUSE,
        // 3 and above: for another host, or sent by this one
        instruction(LOAD_WORD, known(libc::SKF_AD_PKTTYPE), 0, 0),
        instruction(AT_LEAST, libc::PACKET_OTHERHOST as u32, 0, 1),
        REFUSE,
        // Of a VLAN: that is another link, which has a tap of its own if it is relayed. But
        // VLAN 0 is only a priority.
        instruction(LOAD_WORD, known(libc::SKF_AD_VLAN_TAG_PRESENT), 0, 0),
        instruction(EQUAL, 0, 4, 0),
        instruction(LOAD_WORD, known(libc::SKF_AD_VLAN_TAG), 0, 0),
        instruction(AND, 0xfff, 0, 0),
        instruction(EQUAL, 0, 1, 0),
        REFUSE,
        // UDP right after the header, to port 547
        instruction(LOAD_BYTE, 6, 0, 0),
        instruction(EQUAL, libc::IPPROTO_UDP as u32, 1, 0),
        REFUSE,
        instruction(LOAD_HALF, 42, 0, 0),
        instruction(EQUAL, SERVER_PORT.into(), 1, 0),
        REFUSE,
        instruction(LOAD_BYTE, 48, 0, 0),
        instruction(EQUAL, RELAY_FORW.into(), 0, 1),
        REFUSE,
        // the last byte that is needed, so that all that is read has a key and is counted
        instruction(LOAD_BYTE, COPIED - 1, 0, 0),
    ];
    let group = [Some(ALL_DHCP_RELAY_AGENTS_AND_SERVERS)];
    for address in group.iter().chain(addresses).flatten() {
        // the 4 words of the destination; at the first that differs, on to the next address
        let octets = address.octets();
        let (words, _) = octets.as_chunks::<4>();
        for ((word, offset), skip) in words.iter().zip([24, 28, 32, 36]).zip([7, 5, 3, 1]) {
            filter.push(instruction(LOAD_WORD, offset, 0, 0));
            filter.push(instruction(EQUAL, u32::from_be_bytes(*word), 0, skip));
        }
        filter.push(instruction(RETURN, COPIED, 0, 0));
    }
    filter.push(REFUSE);
    filter
}

/// How many frames that the filter accepted were lost since the last call.
fn lost_frames(fd: &OwnedFd) -> io::Result<u32> {
    let mut statistics = libc::tpacket_stats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut len = len_of::<libc::tpacket_stats>()?;
    // SAFETY: the descriptor is open. The kernel writes at most `len` bytes, the size of
    // `statistics`, for which every value is valid, and nothing after it returns.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            (&raw mut statistics).cast(),
            &raw mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(statistics.tp_drops)
}

fn attach_filter(fd: &OwnedFd, mut filter: Vec<libc::sock_filter>) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len().try_into().map_err(io::Error::other)?,
        filter: filter.as_mut_ptr(),
    };
    let len = len_of::<libc::sock_fprog>()?;
    // SAFETY: the descriptor is open. The option takes a `sock_fprog` of this size, whose
    // pointer and length are those of `filter`. The kernel copies both before it returns.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const program).cast(),
            len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Debug)]
struct Tap {
    fd: OwnedFd,
    /// what it was opened for
    link: TapLink,
    frames: Frames,
    /// why it has to be opened again
    broken: Option<io::Error>,
}

impl Tap {
    /// Needs `CAP_NET_RAW`.
    fn open(link: TapLink) -> io::Result<Self> {
        // it receives nothing before it is bound, so nothing gets past the filter
        let fd = socket(AddressFamily::Packet, SockType::Datagram, NONBLOCKING, None)?;
        attach_filter(&fd, filter(&link.addresses))?;
        setsockopt(&fd, sockopt::RcvBuf, &RECEIVE_BUFFER)?;
        let address = packet_address(libc::ETH_P_ALL, link.index, None)?;
        bind(fd.as_raw_fd(), &address)?;
        Ok(Self {
            fd,
            link,
            frames: Frames::default(),
            broken: None,
        })
    }

    /// Whether it sees the frames for `link`. The kernel unbinds it when the interface is
    /// removed, and one that comes later can have the same index. An interface that is only
    /// down for a while keeps its socket. An error is why it can't be used any more.
    fn is_on(&mut self, link: TapLink) -> io::Result<bool> {
        if let Some(err) = self.broken.take() {
            return Err(err);
        }
        // not as a `LinkAddr`: that fails, since the kernel leaves out unused bytes at the end
        let bound = getsockname::<SockaddrStorage>(self.fd.as_raw_fd())?;
        let bound = bound.as_link_addr().map(|to| to.ifindex());
        let bound = bound.and_then(|index| u32::try_from(index).ok());
        Ok(self.link == link && bound == Some(link.index))
    }

    fn receive(&self) -> nix::Result<(Option<Key>, Option<Mac>)> {
        let mut packet = [0; PACKET_START];
        let mut iov = [IoSliceMut::new(&mut packet)];
        let fd = self.fd.as_raw_fd();
        let msg = recvmsg::<LinkAddr>(fd, &mut iov, None, MsgFlags::empty())?;
        let (len, from) = (msg.bytes, msg.address);
        let from = from.filter(|from| from.hatype() == libc::ARPHRD_ETHER && from.halen() == 6);
        let key = packet.get(..len).and_then(Key::of_packet);
        Ok((key, from.and_then(|from| from.addr())))
    }

    /// Take over all frames that have arrived, unless there are far too many. Never waits.
    fn read(&mut self, now: Instant) {
        if !self.frames.begin(now) {
            return;
        }
        let mut all = false;
        for _ in 0..MAX_READS {
            match self.receive() {
                Ok((Some(key), address)) => self.frames.add(key, address, now),
                // too short; the filter lets none of those in
                Ok((None, _)) => {}
                Err(Errno::EAGAIN) => {
                    all = true;
                    break;
                }
                // reported once after the interface went down
                Err(Errno::ENETDOWN | Errno::EINTR) => {}
                Err(err) => {
                    self.broken = Some(err.into());
                    break;
                }
            }
        }
        let lost = match lost_frames(&self.fd) {
            Ok(count) => count > 0,
            Err(err) => {
                self.broken = Some(err);
                true
            }
        };
        self.frames.end(lost || !all, now);
    }
}

/// The taps of all client links that need one.
#[derive(Debug, Default)]
pub struct Taps {
    /// in the order of [`crate::config::V6::client_interfaces`]
    links: Vec<Option<Tap>>,
    /// the names of the interfaces that should have a tap, and couldn't get one
    failed: HashSet<String>,
    /// the names of those whose tap broke, until it is seen to work again
    broken: HashSet<String>,
}

impl Taps {
    /// Have a tap for each of `links` that needs one. Returns the first error; the others get
    /// theirs anyway.
    pub fn update(&mut self, links: &[(&str, Option<TapLink>)], now: Instant) -> io::Result<()> {
        // At the start no message can be waiting. Later one can, whose frame came before the
        // tap was there.
        let running = !self.links.is_empty();
        self.links.resize_with(links.len(), || None);
        let mut result = Ok(());
        for (tap, &(name, link)) in self.links.iter_mut().zip(links) {
            let Some(link) = link else {
                *tap = None;
                self.failed.remove(name);
                self.broken.remove(name);
                continue;
            };
            match tap.as_mut().map(|tap| tap.is_on(link)) {
                Some(Ok(true)) => {
                    self.broken.remove(name);
                    continue;
                }
                Some(Err(err)) if self.broken.insert(name.to_owned()) => {
                    warn!(interface = %name, %err, "can't read link-layer addresses; trying again");
                }
                Some(result) => {
                    debug!(interface = %name, ?result, "opening the packet socket again");
                }
                None => {}
            }
            // closed first: there may be no file descriptor left
            *tap = None;
            match Tap::open(link) {
                Ok(mut opened) => {
                    if running {
                        opened.frames.incomplete(now);
                    }
                    *tap = Some(opened);
                    self.failed.remove(name);
                }
                Err(err) => {
                    if self.failed.insert(name.to_owned()) {
                        warn!(
                            interface = %name,
                            %err,
                            "can't see link-layer addresses, so option 79 is missing"
                        );
                    }
                    result = result.and(Err(err));
                }
            }
        }
        result
    }

    /// Whether there is any.
    pub fn is_empty(&self) -> bool {
        self.links.iter().all(Option::is_none)
    }

    /// Read all taps. To be called every [`READ_INTERVAL`], so that frames without a message
    /// that the UDP socket gets, for example with a wrong checksum, don't fill the buffer of a
    /// quiet link.
    pub fn read(&mut self, now: Instant) {
        for tap in self.links.iter_mut().flatten() {
            tap.read(now);
        }
    }
}

impl LinkLayer for Taps {
    fn address(&mut self, client: usize, key: &Key, now: Instant) -> Option<Mac> {
        let tap = self.links.get_mut(client)?.as_mut()?;
        tap.read(now);
        tap.frames.address(key, now)
    }
}
