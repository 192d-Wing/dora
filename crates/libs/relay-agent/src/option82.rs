//! The relay agent information option (82, RFC 3046): what to put into a request, and
//! taking it out of the reply.
//!
//! The rest of a message stays as it is, byte for byte. That is why options are found
//! by their offset here, and not decoded.

use std::{borrow::Cow, net::Ipv4Addr, ops::Range};

use crate::{
    config::{ClientV4, Option82},
    counters::DropReason,
    v4::{
        END, GIADDR, HEADER, MAGIC_COOKIE, MIN_MESSAGE, OptionWalker, Overrun, PAD, RELAY_INFO,
        write,
    },
};

const CIRCUIT_ID: u8 = 1;
const REMOTE_ID: u8 = 2;
/// RFC 3527
const LINK_SELECTION: u8 = 5;
/// RFC 5010
const FLAGS: u8 = 10;
/// RFC 5107
const SERVER_ID_OVERRIDE: u8 = 11;
/// the message was received as unicast (RFC 5010 §3)
const FLAG_UNICAST: u8 = 0x80;

/// The headers of IPv4, without options, and UDP
const IP_AND_UDP: usize = 28;
/// Where the options begin
const OPTIONS: usize = HEADER + MAGIC_COOKIE.len();

/// What the option depends on besides the config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Context {
    /// the address of the client link's subnet, with the host bits 0
    pub subnet: Ipv4Addr,
    /// the client sent the message by unicast
    pub unicast: bool,
    /// The largest IP packet that may go to the servers; `None` if that isn't known.
    /// `max_packet_size` replaces it.
    pub mtu: Option<usize>,
}

/// The option for a message from the link with this `giaddr`, with its code and length.
/// Validation made sure that it has 1 to 255 bytes.
fn encode(config: &Option82, giaddr: Ipv4Addr, context: &Context) -> Option<Vec<u8>> {
    let subnet = config.link_selection.map(|_| context.subnet.octets());
    // "MUST include this suboption in every Relay Agent Information Option" (RFC 5010 §4)
    let flags = [if context.unicast { FLAG_UNICAST } else { 0 }];
    let giaddr = giaddr.octets();
    let mut data = Vec::new();
    for (code, value) in [
        (CIRCUIT_ID, config.circuit_id.as_deref()),
        (REMOTE_ID, config.remote_id.as_deref()),
        (LINK_SELECTION, subnet.as_ref().map(<[u8; 4]>::as_slice)),
        (FLAGS, config.relay_flags.then_some(&flags[..])),
        (
            SERVER_ID_OVERRIDE,
            config.server_id_override.then_some(&giaddr[..]),
        ),
    ] {
        let Some(value) = value else { continue };
        data.extend([code, u8::try_from(value.len()).ok()?]);
        data.extend(value);
    }
    let len = u8::try_from(data.len()).ok()?;
    data.splice(..0, [RELAY_INFO, len]);
    Some(data)
}

/// The length that the option will have, without its code and length.
pub(crate) fn encoded_len(config: &Option82) -> usize {
    [
        config.circuit_id.as_ref().map(Vec::len),
        config.remote_id.as_ref().map(Vec::len),
        config.link_selection.map(|_| 4),
        config.relay_flags.then_some(1),
        config.server_id_override.then_some(4),
    ]
    .into_iter()
    .flatten()
    .map(|len| len.saturating_add(2))
    .sum()
}

/// The option field of a DHCP message. A plain BOOTP message has none.
fn options(msg: &[u8]) -> Option<&[u8]> {
    msg.get(HEADER..)?.strip_prefix(&MAGIC_COOKIE)
}

/// The options of the main field with their position in `msg`, code and length included.
fn located(msg: &[u8]) -> impl Iterator<Item = Result<(u8, Range<usize>), Overrun>> {
    let mut walker = OptionWalker {
        rest: options(msg).unwrap_or_default(),
    };
    std::iter::from_fn(move || {
        let option = walker.next()?;
        Some(option.map(|(code, data)| {
            // `rest` is the end of `msg`, and the option lies right before it, so neither
            // difference is below 0
            let end = msg.len().saturating_sub(walker.rest.len());
            let start = end.saturating_sub(data.len().saturating_add(2));
            (code, start..end)
        }))
    })
}

/// `msg` with our option, and in `giaddr` the address for link selection if that is
/// used. `None` if the option can't be added: the message is plain BOOTP, or it would be
/// too large. Then it has to be "forwarded WITHOUT adding the Agent Information option"
/// (RFC 3046 §2.1), and keep the `giaddr` of the client link, or the server would take
/// the client for one on the link of the other address.
///
/// `msg` must not have an option 82 yet.
pub(crate) fn add(msg: &[u8], client: &ClientV4, context: &Context) -> Option<Vec<u8>> {
    let config = client.option_82.as_ref()?;
    let info = encode(config, client.giaddr, context)?;
    let max_message = config
        .max_packet_size
        .map(usize::from)
        .or(context.mtu)?
        .checked_sub(IP_AND_UDP)?;
    let mut msg = insert(msg, &info, max_message)?;
    if let Some(giaddr) = config.link_selection {
        write(&mut msg, GIADDR, &giaddr.octets()).ok()?;
    }
    Some(msg)
}

/// Add `info` "as the last option (but before 'End Option' 255, if present)" (RFC 3046
/// §2.1). It takes the place of padding at the end of the message, so that most messages
/// don't grow.
fn insert(msg: &[u8], info: &[u8], max_message: usize) -> Option<Vec<u8>> {
    options(msg)?;
    let mut last = OPTIONS;
    for option in located(msg) {
        last = option.ok()?.1.end;
    }
    let rest = msg.get(last..)?;
    // what is left is padding, then End and whatever the client sent after it
    let end = rest.iter().position(|&byte| byte != PAD);
    debug_assert!(end.is_none_or(|end| rest.get(end) == Some(&END)));
    let (before, after) = rest.split_at_checked(end.unwrap_or(0))?;
    // the End stays
    let padding = after.get(usize::from(end.is_some())..).unwrap_or_default();
    let padding = padding.iter().rev().take_while(|&&byte| byte == PAD);
    let replaced = padding.count().min(info.len());
    let kept = after.get(..after.len().checked_sub(replaced)?)?;

    let start = msg.get(..last.checked_add(before.len())?)?;
    let len = start.len().checked_add(info.len())?;
    if len.checked_add(kept.len())? > max_message {
        return None;
    }
    Some([start, info, kept].concat())
}

/// The options 82 in the main field of a reply: where they are, and their contents
/// together. If there are several they are the parts of one (RFC 3396 §7).
///
/// "It SHALL NOT parse or remove Relay Agent Information options that may appear in the
/// sname or file fields" (RFC 3046 §2.1), so those aren't looked for.
fn find(msg: &[u8]) -> Result<(Vec<Range<usize>>, Vec<u8>), DropReason> {
    let (mut ranges, mut info) = (Vec::new(), Vec::new());
    for option in located(msg) {
        let (code, range) = option.map_err(|_| DropReason::BadOptions)?;
        if code == RELAY_INFO {
            let data = msg.get(range.clone()).and_then(|option| option.get(2..));
            info.extend(data.unwrap_or_default());
            ranges.push(range);
        }
    }
    Ok((ranges, info))
}

/// The circuit IDs in the contents of an option 82; none if it is malformed.
fn circuit_ids(info: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut rest = info;
    // ends, because each turn takes at least two bytes
    while let [code, len, tail @ ..] = rest {
        let Some((value, tail)) = tail.split_at_checked(usize::from(*len)) else {
            return Vec::new();
        };
        if *code == CIRCUIT_ID {
            found.push(value);
        }
        rest = tail;
    }
    if rest.is_empty() { found } else { Vec::new() }
}

/// The position in `clients` of the interface that a reply to the address for link
/// selection is for. The circuit ID is "for use by agents in relaying DHCP responses
/// back to the proper circuit" (RFC 3046 §3.1), and has to be exactly one of ours. What
/// the server did with the link selection itself makes no difference (RFC 3527 §3).
pub(crate) fn find_client(msg: &[u8], clients: &[ClientV4]) -> Result<usize, DropReason> {
    let (_, info) = find(msg)?;
    let [circuit_id] = circuit_ids(&info)[..] else {
        return Err(DropReason::UnknownCircuitId);
    };
    clients
        .iter()
        .position(|client| {
            client.option_82.as_ref().is_some_and(|config| {
                config.link_selection.is_some() && config.circuit_id.as_deref() == Some(circuit_id)
            })
        })
        .ok_or(DropReason::UnknownCircuitId)
}

/// A reply without the option 82 that this relay agent added: it "MUST be removed by
/// either the relay agent or the trusted downstream network element which added it" (RFC
/// 3046 §2.1). Nothing else changes, except that a message that was padded to 300 bytes
/// is again.
pub(crate) fn remove<'a>(msg: &'a [u8], client: &ClientV4) -> Result<Cow<'a, [u8]>, DropReason> {
    let Some(config) = &client.option_82 else {
        return Ok(Cow::Borrowed(msg));
    };
    let (ranges, info) = find(msg)?;
    // Without such devices nobody else can have added one. With them, validation made
    // sure that we have a circuit ID to tell ours by.
    let ours = !client.downstream_relays
        || circuit_ids(&info)
            .into_iter()
            .any(|circuit_id| config.circuit_id.as_deref() == Some(circuit_id));
    if ranges.is_empty() || !ours {
        return Ok(Cow::Borrowed(msg));
    }
    let mut without = Vec::with_capacity(msg.len());
    let mut from = 0;
    for range in ranges {
        without.extend(msg.get(from..range.start).unwrap_or_default());
        from = range.end;
    }
    without.extend(msg.get(from..).unwrap_or_default());
    without.resize(without.len().max(msg.len().min(MIN_MESSAGE)), PAD);
    Ok(Cow::Owned(without))
}

#[cfg(test)]
#[path = "option82_tests.rs"]
mod tests;
