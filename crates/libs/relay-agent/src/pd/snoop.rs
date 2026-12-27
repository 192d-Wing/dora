//! What a Reply delegates and a Release gives back. Only reads; the messages are relayed as
//! they are, whatever is found here.
//!
//! Everything in them is a claim of the client or the server. What follows from it is
//! decided in [`super::table`].

use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

use crate::v6::{
    OPTION_RELAY_MSG, OptionWalker, Overrun, RELAY_FORW, RELAY_HEADER, RELAY_REPL, RELEASE, REPLY,
    link_and_peer,
};

const OPTION_CLIENTID: u16 = 1;
const OPTION_SERVERID: u16 = 2;
const OPTION_STATUS_CODE: u16 = 13;
const OPTION_IA_PD: u16 = 25;
const OPTION_IAPREFIX: u16 = 26;

/// A message passes through at most 8 relay agents after this one (RFC 9915 §7.6).
const MAX_LEVELS: usize = 9;
/// Of one message. More than a client may have, see `max_bindings_per_client`.
pub const MAX_IAS: usize = 256;
pub const MAX_PREFIXES: usize = 256;
/// The type, and 1 to 128 bytes (RFC 9915 §11.1)
pub const DUID_LEN: std::ops::RangeInclusive<usize> = 3..=130;

/// The message can't be read as the RFC defines it, so nothing in it counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl From<Overrun> for Malformed {
    fn from(_: Overrun) -> Self {
        Self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefix {
    pub net: Ipv6Net,
    /// in seconds; `u32::MAX` is for ever (RFC 9915 §7.7). In a Release it means nothing.
    pub valid: u32,
}

/// An IA_PD
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ia {
    pub iaid: u32,
    pub prefixes: Vec<Prefix>,
}

/// The part of a message that is about delegated prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation<'a> {
    pub transaction_id: [u8; 3],
    pub duid: &'a [u8],
    pub ias: Vec<Ia>,
    /// there are more than [`MAX_IAS`] or [`MAX_PREFIXES`], which were left out
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sender {
    Client,
    Server,
}

/// What the server delegates with `message`, which goes to `peer` on a client link. `None`
/// if it isn't about that, or the client isn't on the link itself.
pub fn reply(message: &[u8], peer: Ipv6Addr) -> Result<Option<Delegation<'_>>, Malformed> {
    // not an Advertise: the client hasn't taken that yet
    match innermost(message, peer, RELAY_REPL)? {
        Some(message) if message.first() == Some(&REPLY) => delegation(message, Sender::Server),
        _ => Ok(None),
    }
}

/// What the client gives back with `message`, which came from `source` on a client link. An
/// IA_PD can be without prefixes.
pub fn release(message: &[u8], source: Ipv6Addr) -> Result<Option<Delegation<'_>>, Malformed> {
    match innermost(message, source, RELAY_FORW)? {
        Some(message) if message.first() == Some(&RELEASE) => delegation(message, Sender::Client),
        _ => Ok(None),
    }
}

/// The message between client and server, if the client has the address `peer` on our own
/// link. Then every relay agent between is a switch, an LDRA: it has no link-address, and
/// keeps the address of the client (RFC 6221 §6.1). Behind a router, the next hop to the
/// client is the business of that router.
fn innermost(mut message: &[u8], peer: Ipv6Addr, relayed: u8) -> Result<Option<&[u8]>, Malformed> {
    if !peer.is_unicast_link_local() {
        return Ok(None);
    }
    for _ in 0..MAX_LEVELS {
        if message.first() != Some(&relayed) {
            return Ok(Some(message));
        }
        let (header, options) = message
            .split_first_chunk::<RELAY_HEADER>()
            .ok_or(Malformed)?;
        if link_and_peer(header) != (Ipv6Addr::UNSPECIFIED, peer) {
            return Ok(None);
        }
        let mut inner = None;
        for option in (OptionWalker { rest: options }) {
            let (code, data) = option?;
            if code == OPTION_RELAY_MSG && inner.replace(data).is_some() {
                return Err(Malformed);
            }
        }
        message = inner.ok_or(Malformed)?;
    }
    Err(Malformed)
}

fn delegation(message: &[u8], from: Sender) -> Result<Option<Delegation<'_>>, Malformed> {
    let (&[_, a, b, c], options) = message.split_first_chunk::<4>().ok_or(Malformed)?;
    let mut duid = None;
    let mut server = None;
    let mut failed = false;
    let mut found = Delegation {
        transaction_id: [a, b, c],
        duid: &[],
        ias: Vec::new(),
        truncated: false,
    };
    let mut prefixes = 0_usize;
    for option in (OptionWalker { rest: options }) {
        let (code, data) = option?;
        match code {
            // RFC 9915 §21: these appear once
            OPTION_CLIENTID if duid.replace(data).is_some() => return Err(Malformed),
            OPTION_SERVERID if server.replace(data).is_some() => return Err(Malformed),
            OPTION_STATUS_CODE => failed |= is_failure(data)?,
            OPTION_IA_PD if found.ias.len() >= MAX_IAS => found.truncated = true,
            OPTION_IA_PD => {
                let left = MAX_PREFIXES.saturating_sub(prefixes);
                let (ia, truncated) = ia_pd(data, from, left)?;
                found.truncated |= truncated;
                // one of which nothing is left must not look as if it named no prefix
                let ia = ia.filter(|ia| !(truncated && ia.prefixes.is_empty()));
                if let Some(ia) = ia {
                    prefixes = prefixes.saturating_add(ia.prefixes.len());
                    found.ias.push(ia);
                }
            }
            _ => {}
        }
    }
    // the client can't use anything of a Reply that says so
    if found.ias.is_empty() || (failed && from == Sender::Server) {
        return Ok(None);
    }
    // Without them, client or server discard the message (RFC 9915 §16.9, §16.10).
    found.duid = duid
        .filter(|duid| DUID_LEN.contains(&duid.len()))
        .ok_or(Malformed)?;
    server.ok_or(Malformed)?;
    Ok(Some(found))
}

/// Whether a Status Code option has another status than Success (RFC 9915 §21.13).
fn is_failure(data: &[u8]) -> Result<bool, Malformed> {
    let status = data.first_chunk::<2>().ok_or(Malformed)?;
    Ok(*status != [0, 0])
}

/// An IA_PD (RFC 9915 §21.21) with at most `max` prefixes, and whether there were more.
/// `None` if the client has to ignore it.
fn ia_pd(data: &[u8], from: Sender, max: usize) -> Result<(Option<Ia>, bool), Malformed> {
    let (header, options) = data.split_first_chunk::<12>().ok_or(Malformed)?;
    let [i1, i2, i3, i4, t1 @ .., _, _, _, _] = *header;
    let [_, _, _, _, _, _, _, _, t2 @ ..] = *header;
    let (t1, t2) = (u32::from_be_bytes(t1), u32::from_be_bytes(t2));
    let mut ia = Ia {
        iaid: u32::from_be_bytes([i1, i2, i3, i4]),
        prefixes: Vec::new(),
    };
    let mut truncated = false;
    // "If a client receives an IA_PD with T1 greater than T2 and both T1 and T2 are greater
    // than 0, the client discards the IA_PD option"
    let mut ignored = t2 > 0 && t1 > t2;
    for option in (OptionWalker { rest: options }) {
        let (code, data) = option?;
        match code {
            OPTION_STATUS_CODE => ignored |= is_failure(data)?,
            OPTION_IAPREFIX => match ia_prefix(data, from)? {
                Some(_) if ia.prefixes.len() >= max => truncated = true,
                Some(prefix) => ia.prefixes.push(prefix),
                None => {}
            },
            _ => {}
        }
    }
    let usable = from == Sender::Client || !ignored;
    Ok((usable.then_some(ia), truncated))
}

/// An IA Prefix (RFC 9915 §21.22). `None` if the client has to ignore it.
fn ia_prefix(data: &[u8], from: Sender) -> Result<Option<Prefix>, Malformed> {
    let (header, options) = data.split_first_chunk::<25>().ok_or(Malformed)?;
    let [p1, p2, p3, p4, v1, v2, v3, v4, len, address @ ..] = *header;
    let preferred = u32::from_be_bytes([p1, p2, p3, p4]);
    let valid = u32::from_be_bytes([v1, v2, v3, v4]);
    // "MUST discard any prefixes for which the preferred lifetime is greater than the valid
    // lifetime"
    let mut ignored = preferred > valid;
    for option in (OptionWalker { rest: options }) {
        let (code, data) = option?;
        if code == OPTION_STATUS_CODE {
            ignored |= is_failure(data)?;
        }
    }
    let net = Ipv6Net::new(address.into(), len).map_err(|_| Malformed)?;
    // the bits after the length mean nothing
    let net = net.trunc();
    let usable = from == Sender::Client || !ignored;
    Ok(usable.then_some(Prefix { net, valid }))
}

#[cfg(test)]
#[path = "snoop_tests.rs"]
pub(crate) mod tests;
