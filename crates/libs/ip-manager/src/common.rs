//! Helpers shared by every [`Storage`](crate::Storage) backend.
//!
//! Address stepping and timestamp conversion live here (rather than in a
//! backend module) so that every backend allocates identically: the
//! conformance suite in `storage_tests` relies on that.

use std::{
    collections::HashSet,
    net::IpAddr,
    time::{Duration, SystemTime},
};

use crate::{ClientInfo, State};

/// Seconds since the Unix epoch as an `i64`, which is how every backend stores
/// timestamps. Panics on a time before 1970.
pub fn systime_epoch(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .expect("failed to get system time")
        .as_secs() as i64
}

/// Inverse of [`systime_epoch`].
pub fn to_systime(time: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(time as u64)
}

/// How far away, in seconds, the end of a lease may be for a new lease of the same
/// client to keep it. Longer than usual lease times, and far shorter than a BOOTP
/// entry, which would otherwise outlast every DHCP lease that replaces it.
const KEPT_LEASE_SECS: i64 = 365 * 24 * 60 * 60;

/// The latest end of a running lease that a new lease of the same client keeps if
/// its own is earlier: the client may still rely on the old end (RFC 2131 §3.2,
/// §3.7; RFC 8415 §18.2.5).
pub fn kept_until(now: i64) -> i64 {
    now.saturating_add(KEPT_LEASE_SECS)
}

/// The first address in `[start, end]` that is not excluded. Used when a range
/// is empty so the excluded start of a range is not handed out.
pub fn first_available(start: IpAddr, end: IpAddr, exclusions: &HashSet<IpAddr>) -> Option<IpAddr> {
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) => ipnet::Ipv4AddrRange::new(start, end)
            .map(IpAddr::V4)
            .find(|ip| !exclusions.contains(ip)),
        (IpAddr::V6(start), IpAddr::V6(end)) => ipnet::Ipv6AddrRange::new(start, end)
            .map(IpAddr::V6)
            .find(|ip| !exclusions.contains(ip)),
        _ => None,
    }
}

/// The next address after `max` (the current highest allocated address) up to
/// and including `end`, skipping any exclusions. `None` when `max` is the end
/// of the range or everything above it is excluded.
///
/// `max` itself is skipped unconditionally: it already has a row. Filtering it
/// through the exclusion set first (as an earlier version did) lost one address
/// whenever `max` was excluded, see #62.
pub fn inc_ip(max: IpAddr, end: IpAddr, exclusions: &HashSet<IpAddr>) -> Option<IpAddr> {
    match (max, end) {
        (IpAddr::V4(ip), IpAddr::V4(end)) => ipnet::Ipv4AddrRange::new(ip, end)
            .map(IpAddr::V4)
            .skip(1)
            .find(|ip| !exclusions.contains(ip)),
        (IpAddr::V6(ip), IpAddr::V6(end)) => ipnet::Ipv6AddrRange::new(ip, end)
            .map(IpAddr::V6)
            .skip(1)
            .find(|ip| !exclusions.contains(ip)),
        _ => None,
    }
}

/// Finds the lowest address in `[start, end]` that is neither taken nor
/// excluded, given the taken addresses in ascending order. They can be fed in
/// batches, so a backend can stop reading at the first gap.
pub struct GapFinder<'a> {
    candidate: Option<IpAddr>,
    end: IpAddr,
    exclusions: &'a HashSet<IpAddr>,
}

impl<'a> GapFinder<'a> {
    pub fn new(start: IpAddr, end: IpAddr, exclusions: &'a HashSet<IpAddr>) -> Self {
        Self {
            candidate: first_available(start, end, exclusions),
            end,
            exclusions,
        }
    }

    /// The lowest address not ruled out so far; `None` once the range is full.
    pub fn candidate(&self) -> Option<IpAddr> {
        self.candidate
    }

    /// Feed the next taken address. Returns `true` when the answer is settled:
    /// `taken` lies beyond the candidate, or no candidate is left.
    pub fn taken(&mut self, taken: IpAddr) -> bool {
        match self.candidate {
            Some(candidate) if taken == candidate => {
                self.candidate = inc_ip(candidate, self.end, self.exclusions);
                self.candidate.is_none()
            }
            Some(candidate) => taken > candidate,
            None => true,
        }
    }
}

/// Decode the stored `(leased, probation)` flags into a [`State`].
pub fn into_clientinfo(info: ClientInfo, leased: bool, probation: bool) -> State {
    if leased {
        State::Leased(info)
    } else if probation {
        State::Probated(info)
    } else {
        State::Reserved(info)
    }
}
