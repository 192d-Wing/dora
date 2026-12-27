//! What to do with a DHCPv6 message, without any I/O.
//!
//! A message to the servers is wrapped as it came, and one to a client is unwrapped as
//! it is: relay agents "MUST NOT change anything in the message being encapsulated"
//! (RFC 9915 §19.4) and "MUST NOT modify the message" on the way back (§19.2). So
//! nothing here looks into the client's message beyond its type.

use std::net::Ipv6Addr;

use crate::{
    config::{ClientV6, V6},
    counters::DropReason,
    iface::{HostAddressesV6, is_global_v6, is_unicast_v6},
};

/// where servers and relay agents listen (RFC 9915 §7.2)
pub const SERVER_PORT: u16 = 547;
/// where clients listen
pub const CLIENT_PORT: u16 = 546;
/// All_DHCP_Relay_Agents_and_Servers (RFC 9915 §7.1)
pub const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
/// All_DHCP_Servers (RFC 9915 §7.1)
pub const ALL_DHCP_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3);
/// "If the relay agent relays messages to the All_DHCP_Servers multicast address or
/// other multicast addresses, it sets the Hop Limit field to 8" (RFC 9915 §19)
pub const MULTICAST_HOP_LIMIT: u8 = 8;

/// `msg-type` and `transaction-id` of a message between client and server (RFC 9915
/// §8)
const CLIENT_HEADER: usize = 4;
/// `msg-type`, `hop-count`, `link-address` and `peer-address` (RFC 9915 §9)
const RELAY_HEADER: usize = 34;
/// what fits into a UDP datagram (without jumbograms)
const MAX_MESSAGE: usize = 65_535 - 8;
/// "Max hop count in a Relay-forward message" (RFC 9915 §7.6)
const HOP_COUNT_LIMIT: u8 = 8;

// offsets of the fields of a relay message
const HOP_COUNT: usize = 1;
const LINK_ADDRESS: usize = 2;
const PEER_ADDRESS: usize = 18;

// Message types (RFC 9915 §7.3, RFC 5007 §4.1.1, RFC 6977 §6.1). All others are relayed
// without a condition, whether they were defined since or not (RFC 7283 §4): their RFCs
// have no rule against relaying them.
const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const CONFIRM: u8 = 4;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const RELEASE: u8 = 8;
const DECLINE: u8 = 9;
const RECONFIGURE: u8 = 10;
const INFORMATION_REQUEST: u8 = 11;
const RELAY_FORW: u8 = 12;
const RELAY_REPL: u8 = 13;
const LEASEQUERY: u8 = 14;
const LEASEQUERY_REPLY: u8 = 15;
const RECONFIGURE_REPLY: u8 = 19;

const OPTION_RELAY_MSG: u16 = 9;
const OPTION_INTERFACE_ID: u16 = 18;

/// How a message arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxMeta {
    /// index of the interface; 0 if the kernel didn't tell
    pub ifindex: u32,
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    /// the message didn't fit into the buffer
    pub truncated: bool,
}

/// What a Relay-reply is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply<'a> {
    /// position in [`V6::client_interfaces`]
    pub client: usize,
    pub peer: Ipv6Addr,
    pub port: u16,
    pub message: &'a [u8],
}

/// Whether a client or relay agent on the link of `client` can have this address.
fn is_peer(addr: Ipv6Addr, client: &ClientV6, host: &HostAddressesV6) -> bool {
    is_unicast_v6(addr) && !host.contains(addr, &client.name)
}

/// The Relay-forward message for what arrived on the link of `client` (RFC 9915
/// §19.1).
///
/// A type that isn't known is relayed (RFC 7283 §4). Some that are known are not, because
/// the RFC that defines them says so.
pub fn forward_request(
    message: &[u8],
    meta: &RxMeta,
    client: &ClientV6,
    host: &HostAddressesV6,
) -> Result<Vec<u8>, DropReason> {
    if message.len() < CLIENT_HEADER {
        return Err(DropReason::TooShort);
    }
    if !is_peer(meta.source, client, host) {
        return Err(DropReason::BadSource);
    }
    let (hop_count, link_address) = match message.first() {
        // What only servers send comes from none here, or from a rogue one. "Servers and
        // relay agents MUST discard any received" Advertise, Reply and Reconfigure (RFC
        // 9915 §16.3, §16.10, §16.11) and LEASEQUERY-REPLY (RFC 5007 §4.2.2). A
        // Reconfigure-Reply MUST be discarded if it answers no Reconfigure-Request of the
        // relay agent (RFC 6977 §6.2.2), and this one sends none.
        Some(
            &(ADVERTISE | REPLY | RECONFIGURE | RELAY_REPL | LEASEQUERY_REPLY | RECONFIGURE_REPLY),
        ) => return Err(DropReason::ReplyFromClientLink),
        // Relaying those of untrusted requestors "SHOULD be prevented at least at the
        // perimeter relay agents" (RFC 5007 §5)
        Some(&LEASEQUERY) if !client.downstream_relays => {
            return Err(DropReason::UntrustedLeasequery);
        }
        // "Relay agents SHOULD NOT accept unicast messages from clients." That is for the
        // types defined there; "Messages defined in other and future documents may have
        // different rules" (RFC 9915 §16). DHCPV4-QUERY may be unicast (RFC 7341 §9).
        Some(
            &(SOLICIT | REQUEST | CONFIRM | RENEW | REBIND | RELEASE | DECLINE
            | INFORMATION_REQUEST),
        ) if !meta.destination.is_multicast() => {
            return Err(DropReason::UnicastFromClient);
        }
        Some(&RELAY_FORW) => {
            // The sender chooses the link-address by which the server selects the
            // network. RFC 6221 §6.1.2 has the same rule for LDRAs.
            if !client.downstream_relays {
                return Err(DropReason::AlreadyRelayed);
            }
            if message.len() < RELAY_HEADER {
                return Err(DropReason::TooShort);
            }
            // RFC 9915 §19.1.2
            let hop_count = message
                .get(HOP_COUNT)
                .filter(|&&hop_count| hop_count < HOP_COUNT_LIMIT)
                .and_then(|hop_count| hop_count.checked_add(1))
                .ok_or(DropReason::TooManyHops)?;
            // An LDRA keeps the link-local address of the client as source, so its
            // messages get our address, like the client's own.
            let link_address = if is_global_v6(meta.source) {
                Ipv6Addr::UNSPECIFIED
            } else {
                client.link_address
            };
            (hop_count, link_address)
        }
        // RFC 9915 §19.1.1
        _ => (0, client.link_address),
    };

    let len = RELAY_HEADER + 4 + client.interface_id.len() + 4 + message.len();
    if len > MAX_MESSAGE {
        return Err(DropReason::TooLarge);
    }
    let mut relayed = Vec::with_capacity(len);
    relayed.extend([RELAY_FORW, hop_count]);
    relayed.extend(link_address.octets());
    relayed.extend(meta.source.octets());
    // Always, so that the way back doesn't depend on link-address, which can be 0 (RFC
    // 9915 §19.1.1, §21.18)
    push_option(&mut relayed, OPTION_INTERFACE_ID, &client.interface_id)?;
    // TODO(gap): the Client Link-Layer Address option, a SHOULD in RFC 9915 §19.1.1
    push_option(&mut relayed, OPTION_RELAY_MSG, message)?;
    Ok(relayed)
}

fn push_option(message: &mut Vec<u8>, code: u16, data: &[u8]) -> Result<(), DropReason> {
    let len = u16::try_from(data.len()).map_err(|_| DropReason::TooLarge)?;
    message.extend(code.to_be_bytes());
    message.extend(len.to_be_bytes());
    message.extend(data);
    Ok(())
}

/// Decide about a message from an upstream interface (RFC 9915 §19.2). Only the
/// outermost level is unwrapped; what is in it can be a Relay-reply for the next relay
/// agent.
///
/// The source port may be any: servers MAY send from others than 547 (RFC 9915 §7.2).
pub fn forward_reply<'a>(
    message: &'a [u8],
    meta: &RxMeta,
    v6: &V6,
    host: &HostAddressesV6,
) -> Result<Reply<'a>, DropReason> {
    if !v6.reply_from.iter().any(|net| net.contains(&meta.source)) {
        return Err(DropReason::UnknownServer);
    }
    if message.first().is_some_and(|&kind| kind != RELAY_REPL) {
        return Err(DropReason::BadMessageType);
    }
    let (header, options) = message
        .split_first_chunk::<RELAY_HEADER>()
        .ok_or(DropReason::TooShort)?;

    let mut relay_message = None;
    let mut interface_id = None;
    for option in (OptionWalker { rest: options }) {
        let (code, data) = option.map_err(|Overrun| DropReason::BadOptions)?;
        let slot = match code {
            OPTION_RELAY_MSG => &mut relay_message,
            OPTION_INTERFACE_ID => &mut interface_id,
            _ => continue,
        };
        // which of them would count?
        if slot.replace(data).is_some() {
            return Err(DropReason::RepeatedOption);
        }
    }
    // the first byte decides the port, so there has to be one
    let message = relay_message.ok_or(DropReason::NoRelayMessage)?;
    let kind = message.first().ok_or(DropReason::NoRelayMessage)?;

    let link_address = address::<LINK_ADDRESS>(header);
    let mut clients = v6.client_interfaces.iter();
    let position = match interface_id {
        // "the relay agent relays the message […] on the link identified by the
        // Interface-Id option. Otherwise, if the link-address field is not set to 0,
        // […] on the link identified by the link-address field" (RFC 9915 §19.2).
        // Validation made sure that no two interfaces have the same.
        Some(id) => clients.position(|client| client.interface_id == id),
        None => clients.position(|client| client.link_address == link_address),
    }
    .ok_or(DropReason::UnknownLink)?;
    let client = v6.client_interfaces.get(position);
    let client = client.ok_or(DropReason::UnknownLink)?;

    let peer = address::<PEER_ADDRESS>(header);
    if !is_peer(peer, client, host) {
        return Err(DropReason::BadPeerAddress);
    }
    Ok(Reply {
        client: position,
        peer,
        // RFC 9915 §7.2; whatever else the type is (RFC 7283 §4.3)
        port: if *kind == RELAY_REPL {
            SERVER_PORT
        } else {
            CLIENT_PORT
        },
        message,
    })
}

/// The address field at offset `AT`.
fn address<const AT: usize>(header: &[u8; RELAY_HEADER]) -> Ipv6Addr {
    const { assert!(AT + 16 <= RELAY_HEADER, "the field is outside the header") };
    let mut octets = [0; 16];
    octets.copy_from_slice(&header[AT..AT + 16]);
    octets.into()
}

/// The options of one level (RFC 9915 §21.1). One that goes past the end is an error,
/// and the last item.
struct OptionWalker<'a> {
    rest: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
struct Overrun;

impl<'a> Iterator for OptionWalker<'a> {
    type Item = Result<(u16, &'a [u8]), Overrun>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let option = self
            .rest
            .split_first_chunk::<4>()
            .and_then(|(&[c1, c2, l1, l2], rest)| {
                let len = u16::from_be_bytes([l1, l2]).into();
                let (data, rest) = rest.split_at_checked(len)?;
                Some((u16::from_be_bytes([c1, c2]), data, rest))
            });
        let Some((code, data, rest)) = option else {
            self.rest = &[];
            return Some(Err(Overrun));
        };
        self.rest = rest;
        Some(Ok((code, data)))
    }
}

#[cfg(test)]
#[path = "v6_tests.rs"]
pub(crate) mod tests;
