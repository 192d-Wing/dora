//! From which link-layer address clients asked, until the answer comes.
//!
//! It has to be noted when the request is relayed. When the Reply comes, another host may
//! have sent a frame that looks like that of the client.

use std::{
    collections::HashMap,
    net::Ipv6Addr,
    time::{Duration, Instant},
};

use crate::{
    link_layer::Mac,
    v6::{REBIND, RENEW, REQUEST, SOLICIT},
};

/// Longer than a server takes, unless something is wrong with it.
const LIFETIME: Duration = Duration::from_secs(5);
/// For each interface. If more ask at a time, their bindings lack the address, and nothing
/// else changes.
const MAX_ASKED: usize = 512;
/// The types to which a Reply can delegate a prefix; Solicit with Rapid Commit.
const KINDS: [u8; 4] = [REQUEST, RENEW, REBIND, SOLICIT];

/// Source address, `msg-type` and `transaction-id`
type Key = (Ipv6Addr, [u8; 4]);

#[derive(Debug)]
struct Sender {
    /// `None` if it isn't certain
    mac: Option<Mac>,
    until: Instant,
}

/// The requests on one interface.
#[derive(Debug, Default)]
pub struct Asked(HashMap<Key, Sender>);

impl Asked {
    /// A message was relayed.
    pub fn note(&mut self, source: Ipv6Addr, message: &[u8], mac: Option<Mac>, now: Instant) {
        let (Some(&id), Some(until)) = (message.first_chunk::<4>(), now.checked_add(LIFETIME))
        else {
            return;
        };
        let [kind, ..] = id;
        if !KINDS.contains(&kind) {
            return;
        }
        let full = self.0.len() >= MAX_ASKED;
        match self.0.get_mut(&(source, id)) {
            Some(sender) => {
                // again, or somebody else with the same
                let over = sender.until <= now;
                sender.mac = mac.filter(|_| over || sender.mac == mac);
                sender.until = until;
            }
            None if full => {}
            None => {
                self.0.insert((source, id), Sender { mac, until });
            }
        }
    }

    /// Where the message came from that a Reply answers.
    pub fn sender(&self, client: Ipv6Addr, transaction_id: [u8; 3], now: Instant) -> Option<Mac> {
        let [a, b, c] = transaction_id;
        let mut senders = KINDS
            .iter()
            .filter_map(|&kind| self.0.get(&(client, [kind, a, b, c])))
            .filter(|sender| sender.until > now);
        let first = senders.next()?.mac;
        // with the same id in two types it isn't known which one this answers
        first.filter(|_| senders.all(|sender| sender.mac == first))
    }

    /// Forget what is too old.
    pub fn expire(&mut self, now: Instant) {
        self.0.retain(|_, sender| sender.until > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xc1);
    const A: Mac = [2, 0, 0, 0, 0, 0xa];
    const B: Mac = [2, 0, 0, 0, 0, 0xb];
    const ID: [u8; 3] = [1, 2, 3];

    #[test]
    fn who_asked() {
        let now = Instant::now();
        for kind in 0..=u8::MAX {
            let mut asked = Asked::default();
            asked.note(CLIENT, &[kind, 1, 2, 3, 9], Some(A), now);
            asked.note(CLIENT, &[kind, 1, 2], Some(B), now);
            let expected = [1, 3, 5, 6].contains(&kind).then_some(A);
            assert_eq!(asked.sender(CLIENT, ID, now), expected, "{kind}");
            assert_eq!(asked.sender(CLIENT, [1, 2, 4], now), None);
            assert_eq!(asked.sender(Ipv6Addr::LOCALHOST, ID, now), None);
        }
    }

    /// In whatever order they ask.
    #[test]
    fn only_a_certain_address() {
        let now = Instant::now();
        let senders = [(Some(A), Some(B)), (Some(A), None), (None, Some(B))];
        for (first, second) in senders {
            for kinds in [[3, 3], [3, 1], [1, 6]] {
                let mut asked = Asked::default();
                asked.note(CLIENT, &[kinds[0], 1, 2, 3], first, now);
                asked.note(CLIENT, &[kinds[1], 1, 2, 3], second, now);
                asked.note(CLIENT, &[kinds[1], 1, 2, 3], second, now);
                assert_eq!(asked.sender(CLIENT, ID, now), None, "{first:?} {second:?}");
            }
        }
    }

    #[test]
    fn forgets() {
        let start = Instant::now();
        let mut asked = Asked::default();
        asked.note(CLIENT, &[3, 1, 2, 3], Some(A), start);
        asked.note(CLIENT, &[3, 1, 2, 3], Some(A), start);
        let before = start + LIFETIME - Duration::from_millis(1);
        asked.expire(before);
        assert_eq!(asked.sender(CLIENT, ID, before), Some(A));
        let after = start + LIFETIME;
        assert_eq!(asked.sender(CLIENT, ID, after), None);
        // what is over doesn't matter any more
        asked.note(CLIENT, &[3, 1, 2, 3], Some(B), after);
        assert_eq!(asked.sender(CLIENT, ID, after), Some(B));
        asked.expire(after + LIFETIME);
        assert!(asked.0.is_empty());
    }

    /// A flood takes nothing from those that asked before.
    #[test]
    fn bounded() {
        let now = Instant::now();
        let mut asked = Asked::default();
        for i in 0..5000_u16 {
            let [a, b] = i.to_be_bytes();
            asked.note(CLIENT, &[3, 0, a, b], Some(A), now);
        }
        assert_eq!(asked.0.len(), MAX_ASKED);
        assert_eq!(asked.sender(CLIENT, [0, 0, 0], now), Some(A));
        assert_eq!(asked.sender(CLIENT, [0, 0x13, 0], now), None);
        asked.note(CLIENT, &[3, 0, 0, 0], Some(B), now);
        assert_eq!(asked.sender(CLIENT, [0, 0, 0], now), None);
    }
}
