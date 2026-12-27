//! What to do with a DHCPv4 message, without any I/O.
//!
//! Both functions work on the bytes of the UDP datagram. A request is patched in
//! place; a reply is only read, since "the relay agent MUST NOT modify any BOOTP
//! field of the BOOTREPLY message" (RFC 1542 §4.1.2). Option 82 is added and removed
//! in [`crate::option82`].

use std::net::Ipv4Addr;

use crate::{
    config::{ClientReply, ClientV4, V4},
    counters::DropReason,
    iface::{HostAddresses, is_unicast},
    option82,
};

/// BOOTPS, where servers and relay agents listen
pub const SERVER_PORT: u16 = 67;
/// BOOTPC, where clients listen
pub const CLIENT_PORT: u16 = 68;

/// The fixed fields, up to and including `file`.
pub(crate) const HEADER: usize = 236;
/// "the minimal BOOTP header of 300 octets" (RFC 1542 §2.1). For requests only,
/// see [`forward_reply`].
pub(crate) const MIN_MESSAGE: usize = 300;
pub(crate) const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

// offsets of the fields
const OP: usize = 0;
const HTYPE: usize = 1;
const HLEN: usize = 2;
const HOPS: usize = 3;
const FLAGS: usize = 10;
const YIADDR: usize = 16;
pub(crate) const GIADDR: usize = 24;
const CHADDR: usize = 28;
const SNAME: usize = 44;
const FILE: usize = 108;

const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
/// size of `chaddr`
const MAX_HLEN: u8 = 16;
const HTYPE_ETHERNET: u8 = 1;
/// the first byte of `flags`
const FLAG_BROADCAST: u8 = 0x80;

pub(crate) const PAD: u8 = 0;
const OVERLOAD: u8 = 52;
pub(crate) const RELAY_INFO: u8 = 82;
pub(crate) const END: u8 = 255;

/// How a message arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxMeta {
    /// index of the interface; 0 if the kernel didn't tell
    pub ifindex: u32,
    pub source: Ipv4Addr,
    pub source_port: u16,
    /// destination address in the IP header
    pub destination: Ipv4Addr,
    /// the message didn't fit into the buffer
    pub truncated: bool,
}

/// Whether another relay agent, or a device on the client link, has already described
/// where a request comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Neither: it had no `giaddr` and has no option 82.
    Client,
    /// It had one of them, so no option 82 may be added (RFC 3046 §2.1, §2.1.1).
    Downstream,
}

/// Where a reply goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    /// position in [`V4::client_interfaces`]
    pub client: usize,
    pub delivery: Delivery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// 255.255.255.255 and the broadcast address of the link
    Broadcast,
    Unicast {
        yiaddr: Ipv4Addr,
        chaddr: [u8; 6],
    },
}

/// The address field at offset `AT`.
fn addr<const AT: usize>(header: &[u8; HEADER]) -> Ipv4Addr {
    const { assert!(AT + 4 <= HEADER, "the field is outside the header") };
    Ipv4Addr::new(header[AT], header[AT + 1], header[AT + 2], header[AT + 3])
}

/// The fixed fields, if they are all there and well-formed (RFC 1542 §2.1, §4.1).
fn check_header(buf: &[u8], op: u8) -> Result<&[u8; HEADER], DropReason> {
    let header = buf.first_chunk::<HEADER>().ok_or(DropReason::TooShort)?;
    if header[OP] != op {
        return Err(DropReason::BadOpcode);
    }
    if header[HLEN] > MAX_HLEN {
        return Err(DropReason::BadHlen);
    }
    Ok(header)
}

/// Whether the datagram was meant for this host ("locally delivered", RFC 1542
/// §4.1).
fn check_destination(meta: &RxMeta, host: &HostAddresses) -> Result<(), DropReason> {
    if host.is_local(meta.destination) || host.is_broadcast(meta.destination) {
        Ok(())
    } else {
        Err(DropReason::BadDestination)
    }
}

/// Decide about a message from the link of `client`, and prepare it for the
/// servers.
pub fn forward_request(
    buf: &mut [u8],
    meta: &RxMeta,
    client: &ClientV4,
    v4: &V4,
    host: &HostAddresses,
) -> Result<Origin, DropReason> {
    if buf.len() < MIN_MESSAGE && !v4.accept_short_messages {
        return Err(DropReason::TooShort);
    }
    let header = check_header(buf, BOOTREQUEST).map_err(|reason| {
        if reason == DropReason::BadOpcode && buf.first() == Some(&BOOTREPLY) {
            DropReason::ReplyFromClientLink
        } else {
            reason
        }
    })?;
    check_destination(meta, host)?;
    let has_relay_info = has_relay_info(buf, header)?;

    let hops = header[HOPS];
    if hops > v4.max_hops {
        return Err(DropReason::TooManyHops);
    }
    let hops = hops.checked_add(1).ok_or(DropReason::TooManyHops)?;

    let giaddr = addr::<GIADDR>(header);
    let origin = if giaddr.is_unspecified() {
        // "Relay agents receiving a DHCP packet from an untrusted circuit with
        // giaddr set to zero […] but with a Relay Agent Information option
        // already present in the packet SHALL discard the packet" (RFC 3046 §2.1)
        if has_relay_info && !client.downstream_relays {
            return Err(DropReason::UntrustedRelayInfo);
        }
        write(buf, GIADDR, &client.giaddr.octets())?;
        if has_relay_info {
            Origin::Downstream
        } else {
            Origin::Client
        }
    } else {
        // "SHALL discard the packet if the giaddr spoofs a giaddr address
        // implemented by the local agent itself" (RFC 3046 §2.1.1)
        if host.is_local(giaddr) {
            return Err(DropReason::GiaddrIsOurs);
        }
        // The server answers to giaddr, so this lets the sender choose where the
        // reply goes. RFC 3046 §2.1.1 forwards it from any link.
        if !client.downstream_relays {
            return Err(DropReason::AlreadyRelayed);
        }
        if !is_unicast(giaddr) || host.is_broadcast(giaddr) {
            return Err(DropReason::BadGiaddr);
        }
        // otherwise giaddr MUST NOT be modified (RFC 1542 §4.1.1)
        Origin::Downstream
    };
    write(buf, HOPS, &[hops])?;
    Ok(origin)
}

pub(crate) fn write(buf: &mut [u8], at: usize, bytes: &[u8]) -> Result<(), DropReason> {
    buf.get_mut(at..)
        .and_then(|rest| rest.get_mut(..bytes.len()))
        .ok_or(DropReason::TooShort)?
        .copy_from_slice(bytes);
    Ok(())
}

/// The interface that a reply with this `giaddr` is for.
///
/// "If the content of the 'giaddr' field does not match one of the relay agent's
/// directly-connected logical interfaces, the BOOTREPLY messsage MUST be silently
/// discarded" (RFC 1542 §4.1.2). Validation made sure that no two interfaces have the
/// same, and that the address for link selection is none of them.
fn find_client(buf: &[u8], giaddr: Ipv4Addr, v4: &V4) -> Result<usize, DropReason> {
    let clients = &v4.client_interfaces;
    if let Some(client) = clients.iter().position(|client| client.giaddr == giaddr) {
        return Ok(client);
    }
    let mut link_selection = clients.iter().filter_map(ClientV4::link_selection);
    if link_selection.any(|address| address == giaddr) {
        return option82::find_client(buf, clients);
    }
    Err(DropReason::UnknownGiaddr)
}

/// Decide about a message from an upstream interface. It is forwarded unchanged, except
/// for [`option82::remove`].
///
/// Replies are accepted from the fixed fields on, whatever `accept_short_messages`
/// is. RFC 1542 §2.1 recommends to check for 300 bytes here too, but RFC 2131 has
/// no minimum, and servers such as Kea don't pad: a DHCPNAK has about 260 bytes.
pub fn forward_reply(
    buf: &[u8],
    meta: &RxMeta,
    v4: &V4,
    host: &HostAddresses,
) -> Result<Reply, DropReason> {
    if !v4.reply_from.iter().any(|net| net.contains(&meta.source)) {
        return Err(DropReason::UnknownServer);
    }
    // Servers send from their own port. Any other could belong to a process
    // without privileges on the server's host.
    if meta.source_port != SERVER_PORT {
        return Err(DropReason::BadSourcePort);
    }
    let header = check_header(buf, BOOTREPLY)?;
    check_destination(meta, host)?;

    let client = find_client(buf, addr::<GIADDR>(header), v4)?;

    let yiaddr = addr::<YIADDR>(header);
    // no address in a NAK or in the answer to an INFORM
    let no_address = yiaddr.is_unspecified();
    if !no_address && (!is_unicast(yiaddr) || host.is_local(yiaddr) || host.is_broadcast(yiaddr)) {
        return Err(DropReason::BadClientAddress);
    }
    let chaddr: Option<[u8; 6]> = (header[HTYPE] == HTYPE_ETHERNET && header[HLEN] == 6)
        .then(|| header[CHADDR..].first_chunk().copied())
        .flatten();
    // zero, or a group address
    if chaddr.is_some_and(|mac| mac == [0; 6] || mac[0] & 1 != 0) {
        return Err(DropReason::BadClientAddress);
    }

    // RFC 1542 §4.1.2, RFC 2131 §4.1
    let broadcast = header[FLAGS] & FLAG_BROADCAST != 0
        || no_address
        || v4.client_reply == ClientReply::Broadcast;
    let delivery = match chaddr {
        Some(chaddr) if !broadcast => Delivery::Unicast { yiaddr, chaddr },
        _ => Delivery::Broadcast,
    };
    Ok(Reply { client, delivery })
}

/// The options of one field. Ends at the End option or at the end of the field;
/// an option that goes past it is an error, and the last item.
pub(crate) struct OptionWalker<'a> {
    pub rest: &'a [u8],
}

/// Code of an option that doesn't fit into its field.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Overrun(u8);

impl<'a> Iterator for OptionWalker<'a> {
    type Item = Result<(u8, &'a [u8]), Overrun>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (&code, rest) = self.rest.split_first()?;
            self.rest = rest;
            match code {
                PAD => continue,
                END => {
                    self.rest = &[];
                    return None;
                }
                _ => {}
            }
            let option = rest
                .split_first()
                .and_then(|(&len, rest)| rest.split_at_checked(len.into()));
            let Some((data, rest)) = option else {
                self.rest = &[];
                return Some(Err(Overrun(code)));
            };
            self.rest = rest;
            return Some(Ok((code, data)));
        }
    }
}

/// Whether a request has a relay agent information option (82) anywhere a server
/// might read it. `BadOptions` if the options can't be walked.
///
/// A client could hide one in `sname` or `file`, which hold options if option 52
/// is present (RFC 2132 §9.3).
fn has_relay_info(buf: &[u8], header: &[u8; HEADER]) -> Result<bool, DropReason> {
    let options = buf.get(HEADER..).unwrap_or_default();
    // without the cookie it is a plain BOOTP message, without options
    let Some(options) = options.strip_prefix(&MAGIC_COOKIE) else {
        return Ok(false);
    };
    let mut found = false;
    // the fields that option 52 names; if it is repeated, servers may take any
    let mut named = 0;
    // whether servers could read option 52 differently
    let mut unclear = false;
    for option in (OptionWalker { rest: options }) {
        let (code, data) = option.map_err(|_| DropReason::BadOptions)?;
        found |= code == RELAY_INFO;
        if code == OVERLOAD {
            named |= data.iter().fold(0, |all, value| all | value);
            unclear |= !matches!(data, [1..=3]);
        }
    }
    let fields = [(&header[FILE..], 1), (&header[SNAME..FILE], 2)];
    // another option 52 within a field, where it doesn't belong
    unclear |= fields
        .iter()
        .filter(|(_, flag)| named & flag != 0)
        .flat_map(|(rest, _)| OptionWalker { rest })
        .any(|option| matches!(option, Ok((OVERLOAD, _))));

    for (field, flag) in fields {
        // A field that isn't named holds a name, in which `R` is 82. Look at it
        // only if a server might take it for options.
        if !unclear && named & flag == 0 {
            continue;
        }
        for option in (OptionWalker { rest: field }) {
            match option {
                Ok((code, _)) | Err(Overrun(code)) if code == RELAY_INFO => found = true,
                Err(_) if named & flag != 0 => return Err(DropReason::BadOptions),
                _ => {}
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
#[path = "v4_tests.rs"]
pub(crate) mod tests;
