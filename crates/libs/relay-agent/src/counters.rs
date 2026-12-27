//! What happened to the messages, by interface.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! drop_reasons {
    ($($(#[$doc:meta])* $variant:ident => $name:literal,)*) => {
        /// Why a message was not forwarded.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum DropReason {
            $($(#[$doc])* $variant,)*
        }

        impl DropReason {
            pub const ALL: &[Self] = &[$(Self::$variant,)*];

            /// The name in logs.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }
        }
    };
}

drop_reasons! {
    /// arrived on an interface that isn't in the config
    UnknownInterface => "unknown_interface",
    /// the interface, or the address the relay uses on it, is gone
    InterfaceUnavailable => "interface_unavailable",
    /// larger than the receive buffer
    Truncated => "truncated",
    /// above the `rate_limit` of the interface
    RateLimited => "rate_limited",
    /// shorter than the header of a message, or than the minimum for BOOTP
    TooShort => "too_short",
    /// not a request from a client link, not a reply from a server
    BadOpcode => "bad_opcode",
    /// a message of a server from a client link: a rogue server
    ReplyFromClientLink => "reply_from_client_link",
    /// `hlen` above the 16 bytes of `chaddr`
    BadHlen => "bad_hlen",
    /// sent neither to this host nor by broadcast
    BadDestination => "bad_destination",
    /// the options can't be walked
    BadOptions => "bad_options",
    /// `hops` above `max_hops`
    TooManyHops => "too_many_hops",
    /// a request with an address of this host in `giaddr`
    GiaddrIsOurs => "giaddr_is_ours",
    /// a request with a `giaddr`, and the interface has no `downstream_relays`
    AlreadyRelayed => "already_relayed",
    /// `giaddr` is not an address a relay agent can have
    BadGiaddr => "bad_giaddr",
    /// option 82 from a client, and the interface has no `downstream_relays`
    UntrustedRelayInfo => "untrusted_relay_info",
    /// source address not in `reply_from`
    UnknownServer => "unknown_server",
    /// a reply that wasn't sent from port 67
    BadSourcePort => "bad_source_port",
    /// a reply whose `giaddr` is that of no client interface
    UnknownGiaddr => "unknown_giaddr",
    /// a reply to `upstream_address` whose circuit ID in option 82 is that of no client
    /// interface, or that has none
    UnknownCircuitId => "unknown_circuit_id",
    /// `yiaddr` or `chaddr` in a reply can't be that of a client
    BadClientAddress => "bad_client_address",
    /// DHCPv6: a request whose source address can't be answered
    BadSource => "bad_source",
    /// DHCPv6: a client's message that wasn't sent by multicast
    UnicastFromClient => "unicast_from_client",
    /// DHCPv6: a Leasequery, and the interface has no `downstream_relays`
    UntrustedLeasequery => "untrusted_leasequery",
    /// DHCPv6: with what a relay agent adds, larger than a UDP datagram can be
    TooLarge => "too_large",
    /// DHCPv6: from an upstream interface, but not a Relay-reply
    BadMessageType => "bad_message_type",
    /// DHCPv6: a Relay-reply without a message in it
    NoRelayMessage => "no_relay_message",
    /// DHCPv6: a Relay-reply with two messages or two Interface-Ids
    RepeatedOption => "repeated_option",
    /// DHCPv6: a reply whose Interface-Id, or link-address without one, is that of no
    /// client interface
    UnknownLink => "unknown_link",
    /// DHCPv6: `peer-address` in a reply can't be that of a client or relay agent
    BadPeerAddress => "bad_peer_address",
}

/// Counters of one interface.
#[derive(Debug)]
pub struct InterfaceCounters {
    name: String,
    /// requests that went to at least one server
    pub requests: AtomicU64,
    /// replies sent to clients of this interface
    pub replies: AtomicU64,
    /// messages the kernel didn't accept, for each destination
    pub send_errors: AtomicU64,
    /// requests that were relayed without the configured option 82, because they would
    /// have been too large or are plain BOOTP
    pub option_82_omitted: AtomicU64,
    /// DHCPv6 messages of clients that were relayed without option 79 although it is
    /// configured, because the link-layer address isn't known
    pub option_79_omitted: AtomicU64,
    /// how often a prefix was delegated that got no binding, or not its own
    pub prefixes_refused: AtomicU64,
    dropped: [AtomicU64; DropReason::ALL.len()],
}

impl InterfaceCounters {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            requests: AtomicU64::new(0),
            replies: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            option_82_omitted: AtomicU64::new(0),
            option_79_omitted: AtomicU64::new(0),
            prefixes_refused: AtomicU64::new(0),
            dropped: [const { AtomicU64::new(0) }; DropReason::ALL.len()],
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn slot(&self, reason: DropReason) -> &AtomicU64 {
        // `ALL` lists every variant in order, so the discriminant is in range
        &self.dropped[reason as usize]
    }

    pub fn count_drop(&self, reason: DropReason) {
        self.slot(reason).fetch_add(1, Relaxed);
    }

    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.slot(reason).load(Relaxed)
    }

    /// The reasons that occurred, as `reason=count`.
    pub fn drops(&self) -> String {
        DropReason::ALL
            .iter()
            .map(|&reason| (reason.name(), self.dropped(reason)))
            .filter(|(_, count)| *count > 0)
            .map(|(name, count)| format!("{name}={count}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The number of events counted so far.
    pub fn total(&self) -> u64 {
        [
            &self.requests,
            &self.replies,
            &self.send_errors,
            &self.option_82_omitted,
            &self.option_79_omitted,
            &self.prefixes_refused,
        ]
        .into_iter()
        .chain(&self.dropped)
        .fold(0, |sum, counter| sum.wrapping_add(counter.load(Relaxed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_has_its_own_counter() {
        let counters = InterfaceCounters::new("eth1");
        assert_eq!(counters.drops(), "");
        for &reason in DropReason::ALL {
            assert_eq!(counters.dropped(reason), 0);
            counters.count_drop(reason);
            assert_eq!(counters.dropped(reason), 1);
        }
        assert_eq!(counters.total(), DropReason::ALL.len() as u64);
        assert!(counters.drops().starts_with("unknown_interface=1 "));
    }
}
