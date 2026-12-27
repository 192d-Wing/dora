//! Which link-layer address a DHCPv6 message came from, for the Client Link-Layer Address
//! option (RFC 6939).
//!
//! The UDP socket doesn't tell. So a packet socket sees the same frames, and what it saw
//! is looked up here by what frame and message have in common. The address is what the
//! frame claims, as `chaddr` is in DHCPv4. What must not happen is that a message gets the
//! address of another frame: if that can't be ruled out, there is no address.

use std::net::Ipv6Addr;
#[cfg(any(target_os = "linux", test))]
use std::{
    collections::{HashMap, hash_map::Entry},
    time::{Duration, Instant},
};

/// An Ethernet address
pub type Mac = [u8; 6];

/// Where a tap has to listen, on one client link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapLink {
    /// of the interface
    pub index: u32,
    /// Besides ff02::1:2, the addresses to which clients on the link may send: `link-address`
    /// and our link-local address there, if there is one. Messages to other addresses of this
    /// host have no option 79.
    pub addresses: [Option<Ipv6Addr>; 2],
}

/// How long a frame is remembered. Its message is already waiting when the frame is read,
/// so this only has to be longer than the relay agent needs for all that wait.
#[cfg(any(target_os = "linux", test))]
const LIFETIME: Duration = Duration::from_secs(1);
/// For each link, twice what the default `rate_limit` admits in [`LIFETIME`]. A link with
/// more messages than this has no option 79, also if its `rate_limit` is higher.
#[cfg(any(target_os = "linux", test))]
const MAX_FRAMES: usize = 2048;

/// Frames that are read from one link in [`LIFETIME`], also those that say the same again.
/// More are a flood, and reading on would only cost time that the other links need.
#[cfg(any(target_os = "linux", test))]
const MAX_READ: usize = 2 * MAX_FRAMES;
/// How long nothing is read from a link after frames were missed. No message there has an
/// address for [`LIFETIME`] anyway.
#[cfg(any(target_os = "linux", test))]
const PAUSE: Duration = Duration::from_secs(1);

/// If nothing was read for longer, a frame may be forgotten while its message still waits.
/// Taps are read four times a second, so this is one missed turn. And it leaves half of
/// [`LIFETIME`] for the messages that have piled up meanwhile.
#[cfg(any(target_os = "linux", test))]
const MAX_GAP: Duration = Duration::from_millis(500);

// offsets in an IPv6 packet without extension headers
#[cfg(any(target_os = "linux", test))]
const SOURCE: usize = 8;
#[cfg(any(target_os = "linux", test))]
const DESTINATION: usize = 24;
#[cfg(any(target_os = "linux", test))]
const MESSAGE: usize = 48;
/// What is needed of a packet: up to `msg-type` and `transaction-id`
#[cfg(any(target_os = "linux", test))]
pub(crate) const PACKET_START: usize = MESSAGE + 4;

/// What a message and its frame have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    source: Ipv6Addr,
    destination: Ipv6Addr,
    /// `msg-type` and `transaction-id`
    id: [u8; 4],
}

impl Key {
    pub fn of_message(source: Ipv6Addr, destination: Ipv6Addr, message: &[u8]) -> Option<Self> {
        let id = *message.first_chunk()?;
        Some(Self {
            source,
            destination,
            id,
        })
    }

    /// Of an IPv6 packet that has UDP right after its header.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn of_packet(packet: &[u8]) -> Option<Self> {
        let source: [u8; 16] = *packet.get(SOURCE..)?.first_chunk()?;
        let destination: [u8; 16] = *packet.get(DESTINATION..)?.first_chunk()?;
        let message = packet.get(MESSAGE..)?;
        Self::of_message(source.into(), destination.into(), message)
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
struct Seen {
    /// `None` if the frames had different ones, or one that nobody can have
    address: Option<Mac>,
    until: Instant,
}

/// The frames that one link had lately.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Default)]
pub(crate) struct Frames {
    seen: HashMap<Key, Seen>,
    /// There were frames that aren't in `seen`. Until then, any message can be of one of
    /// them, while another host sent what `seen` has.
    incomplete_until: Option<Instant>,
    /// Nothing is read before. `Some` until the first look after that.
    paused_until: Option<Instant>,
    /// when the frames were last read
    last_read: Option<Instant>,
    /// since when [`Self::read`] counts
    counting_since: Option<Instant>,
    /// frames that were read, or were too many for `seen`, which counts as [`MAX_READ`]
    read: usize,
}

#[cfg(any(target_os = "linux", test))]
impl Frames {
    /// Begin to read the frames that have arrived. Returns `false` if that isn't worth it now:
    /// then there are no addresses either.
    pub fn begin(&mut self, now: Instant) -> bool {
        if self.paused_until.is_some_and(|until| until > now) {
            return false;
        }
        let counts = |since| now.saturating_duration_since(since) < LIFETIME;
        if !self.counting_since.is_some_and(counts) {
            self.counting_since = Some(now);
            self.read = 0;
        }
        // With no frame in `seen` there is none to forget, so on an idle link a late turn
        // costs nothing.
        let gap = self.last_read.replace(now);
        let gap = gap.map(|last| now.saturating_duration_since(last));
        if gap.is_some_and(|gap| gap > MAX_GAP) && !self.seen.is_empty() {
            self.incomplete(now);
        }
        self.expire(now);
        true
    }

    /// All frames that have arrived were read, unless `missed` says that some were lost since
    /// the last time or are left.
    pub fn end(&mut self, missed: bool, now: Instant) {
        if self.paused_until.take().is_some() {
            // Of course some were lost in the pause. From now on they are complete, but a
            // message from before can still be waiting.
            self.incomplete(now);
        } else if missed || self.read >= MAX_READ {
            self.paused_until = now.checked_add(PAUSE);
            self.incomplete(now);
        }
    }

    /// Forget what is too old.
    fn expire(&mut self, now: Instant) {
        self.seen.retain(|_, seen| seen.until > now);
        self.incomplete_until = self.incomplete_until.filter(|&until| until > now);
    }

    /// A frame with this source address. A client that sends its message again uses the
    /// same `transaction-id` (RFC 9915 §16.1), and the same address.
    pub fn add(&mut self, key: Key, address: Option<Mac>, now: Instant) {
        // the group bit, and no address at all
        let address = address.filter(|mac| mac[0] & 1 == 0 && *mac != [0; 6]);
        let until = now.checked_add(LIFETIME).unwrap_or(now);
        let full = self.seen.len() >= MAX_FRAMES;
        self.read = self.read.saturating_add(1);
        match self.seen.entry(key) {
            Entry::Occupied(mut seen) => {
                let seen = seen.get_mut();
                seen.address = seen.address.filter(|_| seen.address == address);
                seen.until = until;
            }
            Entry::Vacant(_) if full => self.read = MAX_READ,
            Entry::Vacant(place) => {
                place.insert(Seen { address, until });
            }
        }
    }

    /// Some frames weren't seen.
    pub fn incomplete(&mut self, now: Instant) {
        self.incomplete_until = now.checked_add(LIFETIME);
    }

    /// The address that the frame of a message came from, if that is certain.
    pub fn address(&self, key: &Key, now: Instant) -> Option<Mac> {
        if self.incomplete_until.is_some_and(|until| until > now) {
            return None;
        }
        let seen = self.seen.get(key).filter(|seen| seen.until > now)?;
        seen.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = [2, 0, 0, 0, 0, 0xa];
    const B: Mac = [2, 0, 0, 0, 0, 0xb];

    fn ip(addr: &str) -> Ipv6Addr {
        addr.parse().unwrap()
    }

    fn key(xid: u16) -> Key {
        let [a, b] = xid.to_be_bytes();
        Key::of_message(ip("fe80::c1"), ip("ff02::1:2"), &[1, 0, a, b, 9]).unwrap()
    }

    #[test]
    fn keys() {
        let mut packet = vec![0; 60];
        packet[8..24].copy_from_slice(&ip("fe80::c1").octets());
        packet[24..40].copy_from_slice(&ip("ff02::1:2").octets());
        packet[48..52].copy_from_slice(&[1, 0, 0, 7]);
        assert_eq!(Key::of_packet(&packet), Some(key(7)));
        assert_eq!(Key::of_packet(&packet[..PACKET_START]), Some(key(7)));
        for len in 0..PACKET_START {
            assert_eq!(Key::of_packet(&packet[..len]), None);
        }
        let any = Ipv6Addr::UNSPECIFIED;
        assert_eq!(Key::of_message(any, any, &[1, 2, 3]), None);
        // each part counts
        for i in [8, 23, 24, 39, 48, 51] {
            let mut other = packet.clone();
            other[i] ^= 1;
            assert_ne!(Key::of_packet(&other), Some(key(7)), "{i}");
        }
    }

    #[test]
    fn only_a_certain_address() {
        let now = Instant::now();
        let mut frames = Frames::default();
        assert_eq!(frames.address(&key(1), now), None);
        frames.add(key(1), Some(A), now);
        frames.add(key(2), Some(B), now);
        // sent again
        frames.add(key(1), Some(A), now);
        assert_eq!(frames.address(&key(1), now), Some(A));
        assert_eq!(frames.address(&key(2), now), Some(B));
        // two hosts claim to have sent it, whoever comes first, and however often
        for mac in [B, A, A] {
            frames.add(key(1), Some(mac), now);
            assert_eq!(frames.address(&key(1), now), None);
        }
        assert_eq!(frames.address(&key(2), now), Some(B));
        for (xid, mac) in [(3, None), (4, Some([0; 6])), (5, Some([1, 0, 0, 0, 0, 1]))] {
            frames.add(key(xid), mac, now);
            assert_eq!(frames.address(&key(xid), now), None, "{mac:?}");
            frames.add(key(xid), Some(A), now);
            assert_eq!(frames.address(&key(xid), now), None);
        }
    }

    #[test]
    fn forgets() {
        let now = Instant::now();
        let mut frames = Frames::default();
        frames.add(key(1), Some(A), now);
        let later = now + LIFETIME - Duration::from_nanos(1);
        assert_eq!(frames.address(&key(1), later), Some(A));
        assert_eq!(frames.address(&key(1), now + LIFETIME), None);
        frames.expire(later);
        assert_eq!(frames.seen.len(), 1);
        // sent again meanwhile, so it is remembered from then on
        frames.add(key(1), Some(A), later);
        frames.expire(now + LIFETIME);
        assert_eq!(frames.address(&key(1), now + LIFETIME), Some(A));
        frames.expire(later + LIFETIME);
        assert_eq!(frames.seen.len(), 0);
    }

    /// If a frame was lost, that of another host could be taken for it.
    #[test]
    fn nothing_after_a_loss() {
        let now = Instant::now();
        let mut frames = Frames::default();
        frames.add(key(1), Some(A), now);
        frames.incomplete(now);
        frames.add(key(2), Some(A), now);
        frames.expire(now);
        assert_eq!(frames.address(&key(1), now), None);
        assert_eq!(frames.address(&key(2), now), None);
        let later = now + LIFETIME;
        frames.expire(later);
        frames.add(key(3), Some(A), later);
        assert_eq!(frames.address(&key(3), later), Some(A));
    }

    /// Look for frames, of which `read` are there.
    fn look(frames: &mut Frames, read: impl IntoIterator<Item = u16>, missed: bool, now: Instant) {
        if frames.begin(now) {
            for xid in read {
                frames.add(key(xid), Some(A), now);
            }
            frames.end(missed, now);
        }
    }

    /// After a loss nothing is read for a while. What is lost then doesn't count, or a busy
    /// link would never have addresses again. What is lost later does.
    #[test]
    fn a_pause_after_a_loss() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut frames = Frames::default();
        look(&mut frames, [1], false, start);
        assert_eq!(frames.address(&key(1), start), Some(A));
        look(&mut frames, [2], true, start);
        for key in [key(1), key(2)] {
            assert_eq!(frames.address(&key, start), None);
        }
        for now in [start, at(999)] {
            assert!(!frames.begin(now));
        }
        // the first look: a message can still be waiting whose frame was lost
        look(&mut frames, [3], true, at(1000));
        assert_eq!(frames.address(&key(3), at(1000)), None);
        for millis in [1250, 1500, 1750] {
            look(&mut frames, [], false, at(millis));
        }
        // the next one is no pause again
        look(&mut frames, [4], false, at(1999));
        assert_eq!(frames.address(&key(4), at(1999)), None);
        look(&mut frames, [], false, at(2000));
        assert_eq!(frames.address(&key(4), at(2000)), Some(A));
        // lost after the first look
        look(&mut frames, [5], true, at(2001));
        assert_eq!(frames.address(&key(5), at(2001)), None);
        assert!(!frames.begin(at(3000)));
        look(&mut frames, [], false, at(3001));
        look(&mut frames, [6], true, at(3002));
        assert!(!frames.begin(at(4001)), "a loss while it is incomplete");
    }

    /// The relay agent stood still. The frame of a message that waits is forgotten, and what
    /// another host sent meanwhile isn't.
    #[test]
    fn a_standstill() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let forged = |frames: &mut Frames, now| {
            assert!(frames.begin(now));
            frames.add(key(1), Some(B), now);
            frames.end(false, now);
            frames.address(&key(1), now)
        };
        for gap in [501, 999, 1000, 60_000] {
            let mut frames = Frames::default();
            look(&mut frames, [1], false, start);
            assert_eq!(forged(&mut frames, at(gap)), None, "{gap}");
            // also for messages that are handled later, when the first frame is forgotten
            for later in [1, 250, 500, 750, 999] {
                let address = forged(&mut frames, at(gap + later));
                assert_eq!(address, None, "{gap} {later}");
            }
            look(&mut frames, [2], false, at(gap + 1000));
            assert_eq!(frames.address(&key(2), at(gap + 1000)), Some(A), "{gap}");
        }

        // A short one: the first frame is forgotten only afterwards, while many messages wait.
        let mut frames = Frames::default();
        look(&mut frames, [1], false, start);
        for now in [501, 750, 1000, 1250] {
            look(&mut frames, [], false, at(now));
        }
        assert_eq!(forged(&mut frames, at(1400)), None);

        // in time, or late by nearly as much again
        for gap in [250, 500] {
            let mut frames = Frames::default();
            for i in 0..20 {
                look(&mut frames, [i], false, at(u64::from(i) * gap));
                let address = frames.address(&key(i), at(u64::from(i) * gap));
                assert_eq!(address, Some(A), "{gap} {i}");
            }
        }

        // nothing was there to forget: at the start, and on an idle link
        let mut frames = Frames::default();
        for now in [start, at(5000), at(60_000)] {
            look(&mut frames, [3], false, now);
            assert_eq!(frames.address(&key(3), now), Some(A));
            for tick in 1..=4 {
                look(
                    &mut frames,
                    [],
                    false,
                    now + tick * Duration::from_millis(250),
                );
            }
            assert!(frames.seen.is_empty());
        }
    }

    /// However many frames there are, only so many are read in a second.
    #[test]
    fn a_flood() {
        let start = Instant::now();
        let mut frames = Frames::default();
        let mut read = 0;
        // 100 of the same frames each millisecond, none of them lost, for 10 seconds
        for millis in 0..10_000 {
            let now = start + Duration::from_millis(millis);
            if frames.begin(now) {
                read += 100;
                for _ in 0..100 {
                    frames.add(key(1), Some(A), now);
                }
                frames.end(false, now);
            }
        }
        // once a second, or at the first look after a pause
        assert!((MAX_READ..11 * (MAX_READ + 200)).contains(&read), "{read}");

        // each new, so the table is full before
        let mut frames = Frames::default();
        look(&mut frames, 0..MAX_FRAMES as u16, false, start);
        assert_eq!(frames.address(&key(0), start), Some(A));
        look(&mut frames, [5000], false, start);
        assert_eq!(frames.address(&key(0), start), None);
        assert!(!frames.begin(start));
    }

    /// A link that is as busy as the default `rate_limit` allows still has all addresses.
    #[test]
    fn a_busy_link() {
        let start = Instant::now();
        let mut frames = Frames::default();
        for xid in 0..5000 {
            let now = start + Duration::from_millis(xid.into());
            // everybody asks twice
            look(&mut frames, [xid, xid], false, now);
            assert_eq!(frames.address(&key(xid), now), Some(A), "{xid}");
        }
    }

    #[test]
    fn bounded() {
        let now = Instant::now();
        let mut frames = Frames::default();
        for xid in 0..MAX_FRAMES as u16 {
            frames.add(key(xid), Some(A), now);
        }
        // one that is there already needs no room
        frames.add(key(0), Some(A), now);
        assert_eq!(frames.address(&key(0), now), Some(A));
        for xid in 0..5000 {
            frames.add(key(xid), Some(A), now);
        }
        frames.end(false, now);
        assert_eq!(frames.seen.len(), MAX_FRAMES);
        assert_eq!(frames.address(&key(0), now), None);
    }
}
