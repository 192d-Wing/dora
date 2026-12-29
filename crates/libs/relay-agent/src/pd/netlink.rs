//! IPv6 routes of the kernel, over rtnetlink (rtnetlink(7)): only what [`super::routes`]
//! needs.
//!
//! One request at a time, and the answer is read before the next one. So nothing piles up in
//! the socket or here.

use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

use super::routes::{Change, Route, Via};

const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const AF_INET6: u8 = 10;
const RTN_UNICAST: u8 = 1;
/// not a route, but what the kernel remembers of a destination
const RTM_F_CLONED: u32 = 0x200;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RTA_EXPIRES: u16 = 23;
/// The upper bits of the type of an attribute are flags.
const NLA_TYPE_MASK: u16 = 0x3fff;

/// `struct nlmsghdr`
const HEADER: usize = 16;
/// `struct rtmsg`
const ROUTE_HEADER: usize = 12;

/// Append an attribute, padded to 4 bytes. Ours have 16 bytes at most.
fn attribute(message: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = u16::try_from(data.len().saturating_add(4)).unwrap_or(u16::MAX);
    message.extend(len.to_ne_bytes());
    message.extend(kind.to_ne_bytes());
    message.extend(data);
    message.resize(message.len().next_multiple_of(4), 0);
}

/// A request about routes. The fields of `struct rtmsg` that aren't here are 0.
fn request(
    (kind, flags, seq): (u16, u16, u32),
    (length, protocol, route_type): (u8, u8, u8),
    table: u32,
    attributes: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut body = vec![AF_INET6, length, 0, 0];
    // RT_TABLE_UNSPEC: the table is in its attribute, since here it has only 8 bits
    body.extend([0, protocol, 0, route_type, 0, 0, 0, 0]);
    attribute(&mut body, RTA_TABLE, &table.to_ne_bytes());
    attributes(&mut body);
    let len = u32::try_from(body.len().saturating_add(HEADER)).unwrap_or(u32::MAX);
    let mut message = Vec::from(len.to_ne_bytes());
    message.extend(kind.to_ne_bytes());
    message.extend((flags | NLM_F_REQUEST).to_ne_bytes());
    message.extend(seq.to_ne_bytes());
    // from whom: the kernel knows
    message.extend([0; 4]);
    message.extend(body);
    message
}

/// The request to change a route.
fn change_request(change: Change, table: u32, route: &Route, seq: u32) -> Vec<u8> {
    let (kind, flags, expires) = match change {
        // fails if there is one with this metric
        Change::Add(expires) => (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, expires),
        // without NLM_F_CREATE: fails if there is none
        Change::Replace(expires) => (RTM_NEWROUTE, NLM_F_REPLACE, expires),
        // The kernel compares everything that is in the request with the route. So this never
        // deletes one of somebody else, nor the next hops that others have added to it.
        Change::Delete => (RTM_DELROUTE, 0, None),
    };
    let length = route.prefix.prefix_len();
    request(
        (kind, flags | NLM_F_ACK, seq),
        (length, route.protocol, RTN_UNICAST),
        table,
        |body| {
            attribute(body, RTA_DST, &route.prefix.addr().octets());
            attribute(body, RTA_PRIORITY, &route.metric.to_ne_bytes());
            if let Some(via) = route.via {
                attribute(body, RTA_GATEWAY, &via.gateway.octets());
                attribute(body, RTA_OIF, &via.interface.to_ne_bytes());
            }
            if let Some(expires) = expires {
                attribute(body, RTA_EXPIRES, &expires.to_ne_bytes());
            }
        },
    )
}

/// The request to list the routes of a table, or only those with a protocol number. An older
/// kernel ignores both and lists all.
fn dump_request(table: u32, protocol: Option<u8>, seq: u32) -> Vec<u8> {
    let head = (0, protocol.unwrap_or(0), 0);
    request((RTM_GETROUTE, NLM_F_DUMP, seq), head, table, |_| {})
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u16::from_ne_bytes(*bytes))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_ne_bytes(*bytes))
}

/// Split what has its length `len` at the beginning, and its padding, from the rest. `None`
/// if that isn't possible. The rest is always shorter than before.
fn split(bytes: &[u8], len: usize, header: usize) -> Option<(&[u8], &[u8])> {
    let first = bytes.get(header..len)?;
    // the last one may come without its padding
    let rest = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
    Some((first, rest))
}

/// One message of the kernel.
#[derive(Debug, PartialEq, Eq)]
struct Message<'a> {
    kind: u16,
    flags: u16,
    seq: u32,
    body: &'a [u8],
}

/// The first message, and what follows it.
fn message(bytes: &[u8]) -> Option<(Message<'_>, &[u8])> {
    let len = usize::try_from(u32_at(bytes, 0)?).ok()?;
    let (body, rest) = split(bytes, len, HEADER)?;
    let message = Message {
        kind: u16_at(bytes, 4)?,
        flags: u16_at(bytes, 6)?,
        seq: u32_at(bytes, 8)?,
        body,
    };
    Some((message, rest))
}

/// A route and its table. The outer `None` is for what makes no sense, the inner one for what
/// is no route of a table.
fn route(body: &[u8]) -> Option<Option<(u32, Route)>> {
    let (header, mut attributes) = body.split_first_chunk::<ROUTE_HEADER>()?;
    let [family, length, _, _, table, protocol, _, kind, flags @ ..] = *header;
    if family != AF_INET6 || u32::from_ne_bytes(flags) & RTM_F_CLONED != 0 {
        return Some(None);
    }
    let mut table = u32::from(table);
    let mut address = Ipv6Addr::UNSPECIFIED;
    let (mut metric, mut gateway, mut interface) = (0, None, None);
    // every turn takes at least 4 bytes
    while !attributes.is_empty() {
        let len = usize::from(u16_at(attributes, 0)?);
        let (data, rest) = split(attributes, len, 4)?;
        let ipv6 = || <[u8; 16]>::try_from(data).ok().map(Ipv6Addr::from);
        match u16_at(attributes, 2)? & NLA_TYPE_MASK {
            RTA_DST => address = ipv6()?,
            RTA_GATEWAY => gateway = Some(ipv6()?),
            RTA_OIF => interface = Some(u32_at(data, 0)?),
            RTA_PRIORITY => metric = u32_at(data, 0)?,
            RTA_TABLE => table = u32_at(data, 0)?,
            _ => {}
        }
        attributes = rest;
    }
    // One with several next hops has them elsewhere, so it has none here. A route of ours never
    // looks like that.
    let via = gateway.zip(interface).filter(|_| kind == RTN_UNICAST);
    let route = Route {
        prefix: Ipv6Net::new(address, length).ok()?,
        metric,
        protocol,
        via: via.map(|(gateway, interface)| Via { gateway, interface }),
    };
    Some(Some((table, route)))
}

/// What a message at the end of an answer says: 0, or the number of an error.
fn error(body: &[u8]) -> Option<i32> {
    let code = body.first_chunk()?;
    i32::from_ne_bytes(*code).checked_neg()
}

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// The table changed while it was listed, so something can be missing or be there twice.
const NLM_F_DUMP_INTR: u16 = 0x10;

/// What an answer has said so far.
#[derive(Debug, PartialEq, Eq)]
enum Progress {
    More,
    /// with the number of an error, or 0
    End(i32),
}

/// Give the messages of a datagram to `read` that answer the request `seq`. `None` if one makes no
/// sense.
fn answers(
    mut bytes: &[u8],
    seq: u32,
    mut read: impl FnMut(&Message<'_>) -> Option<Progress>,
) -> Option<Progress> {
    // every turn takes at least the header of a message
    while !bytes.is_empty() {
        let (message, rest) = message(bytes)?;
        bytes = rest;
        // a late answer to another one
        if message.seq != seq {
            continue;
        }
        let progress = read(&message)?;
        if progress != Progress::More {
            return Some(progress);
        }
    }
    Some(Progress::More)
}

/// One message of a list of routes. `complete` becomes false if the list was interrupted.
fn listed(
    message: &Message<'_>,
    (table, protocol): (u32, Option<u8>),
    complete: &mut bool,
    found: &mut impl FnMut(Route),
) -> Option<Progress> {
    *complete &= message.flags & NLM_F_DUMP_INTR == 0;
    match message.kind {
        NLMSG_DONE | NLMSG_ERROR => return error(message.body).map(Progress::End),
        RTM_NEWROUTE => {
            let route = route(message.body)?;
            let route = route
                .filter(|(of, route)| *of == table && protocol.is_none_or(|p| p == route.protocol));
            if let Some((_, route)) = route {
                found(route);
            }
        }
        _ => {}
    }
    Some(Progress::More)
}

#[cfg(target_os = "linux")]
pub use socket::RouteSocket;

#[cfg(target_os = "linux")]
mod socket {
    use std::{
        io,
        os::fd::{AsRawFd, OwnedFd},
        time::Instant,
    };

    use nix::{
        errno::Errno,
        sys::{
            socket::{
                AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, connect,
                recv, send, setsockopt, socket, sockopt,
            },
            time::{TimeVal, TimeValLike},
        },
    };

    use super::{NLMSG_ERROR, Progress, answers, change_request, dump_request, error, listed};
    use crate::{
        pd::routes::{Change, Failure, Kernel, LIST_TIME, Route},
        socket::len_of,
    };

    /// The kernel never sends more at once.
    const BUFFER: usize = 65_536;
    /// How many seconds to wait for a part of an answer. It is there when the request was sent.
    const PATIENCE: i64 = 5;

    /// Has the kernel list only what was asked for. Before Linux 4.20 it can't.
    fn only_what_is_asked(fd: &OwnedFd) -> io::Result<()> {
        let on: libc::c_int = 1;
        let len = len_of::<libc::c_int>()?;
        // SAFETY: the descriptor is open. The option takes an `int`, as `on` is. The kernel
        // copies it before the call returns.
        let result = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_GET_STRICT_CHK,
                (&raw const on).cast(),
                len,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open() -> io::Result<OwnedFd> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkRoute,
        )?;
        let patience = TimeVal::seconds(PATIENCE);
        setsockopt(&fd, sockopt::ReceiveTimeout, &patience)?;
        // then nobody but the kernel can send anything to it
        connect(fd.as_raw_fd(), &NetlinkAddr::new(0, 0))?;
        if let Err(err) = only_what_is_asked(&fd) {
            tracing::debug!(%err, "the kernel lists all routes; reading them takes longer");
        }
        Ok(fd)
    }

    /// Our connection to the kernel. It is opened when it is needed, and again after a failure,
    /// so that no late answer is taken for another one.
    #[derive(Debug, Default)]
    pub struct RouteSocket {
        fd: Option<OwnedFd>,
        seq: u32,
        buffer: Vec<u8>,
    }

    impl RouteSocket {
        /// Send a request, and give each message of the answer to `read` until it is complete.
        /// Returns the number of an error, or 0. Our own failures are other errors. The answer
        /// has to be complete at `end`, up to [`PATIENCE`] later.
        fn ask(
            &mut self,
            end: Instant,
            make: impl FnOnce(u32) -> Vec<u8>,
            mut read: impl FnMut(&super::Message<'_>) -> Option<Progress>,
        ) -> io::Result<i32> {
            let fd = match self.fd.take() {
                Some(fd) => fd,
                None => open()?,
            };
            self.seq = self.seq.wrapping_add(1);
            self.buffer.resize(BUFFER, 0);
            let request = make(self.seq);
            // It does what it is asked for before this returns, and nothing can limit how long
            // that takes. So this has a thread of its own, once relaying has begun.
            let sent = send(fd.as_raw_fd(), &request, MsgFlags::empty())?;
            if sent != request.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            while Instant::now() < end {
                let len = match recv(fd.as_raw_fd(), &mut self.buffer, MsgFlags::MSG_TRUNC) {
                    Err(Errno::EINTR) => continue,
                    Err(Errno::EAGAIN) => return Err(io::ErrorKind::TimedOut.into()),
                    len => len?,
                };
                let bytes = self.buffer.get(..len).ok_or(io::ErrorKind::InvalidData)?;
                let progress = answers(bytes, self.seq, &mut read);
                if let Progress::End(code) = progress.ok_or(io::ErrorKind::InvalidData)? {
                    self.fd = Some(fd);
                    return Ok(code);
                }
            }
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    fn broken(err: &io::Error) -> Failure {
        Failure::Broken(format!("no answer from the kernel about routes: {err}"))
    }

    /// What the kernel means by the number of an error.
    fn answer(code: i32) -> Result<(), Failure> {
        Err(match code {
            0 => return Ok(()),
            libc::EEXIST => Failure::Exists,
            libc::ENOENT | libc::ESRCH => Failure::Missing,
            libc::ENODEV | libc::ENETDOWN => Failure::NoInterface,
            code => Failure::Refused(io::Error::from_raw_os_error(code).to_string()),
        })
    }

    impl Kernel for RouteSocket {
        fn list(
            &mut self,
            table: u32,
            protocol: Option<u8>,
            end: Instant,
            mut found: impl FnMut(Route),
        ) -> Result<bool, Failure> {
            let mut complete = true;
            let code = self.ask(
                end,
                |seq| dump_request(table, protocol, seq),
                |message| listed(message, (table, protocol), &mut complete, &mut found),
            );
            match answer(code.map_err(|err| broken(&err))?) {
                // there is no such table yet
                Err(Failure::Missing) => Ok(true),
                result => result.map(|()| complete),
            }
        }

        fn change(&mut self, change: Change, table: u32, route: &Route) -> Result<(), Failure> {
            let now = Instant::now();
            let code = self.ask(
                now.checked_add(LIST_TIME).unwrap_or(now),
                |seq| change_request(change, table, route, seq),
                |message| match message.kind {
                    NLMSG_ERROR => error(message.body).map(Progress::End),
                    _ => Some(Progress::More),
                },
            );
            answer(code.map_err(|err| broken(&err))?)
        }
    }
}

#[cfg(test)]
#[path = "netlink_tests.rs"]
mod tests;
