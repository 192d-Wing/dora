//! Rate limit for the messages of one client link.

use std::time::Instant;

/// One token, in units of nanoseconds × tokens per second.
const TOKEN: u64 = 1_000_000_000;
/// A message costs one token for each started 1500 bytes, about what one packet
/// on the way to the servers can hold. Otherwise large messages would let a client
/// link use many times the bandwidth that its limit suggests, once per server.
const TOKEN_BYTES: usize = 1500;

/// A token bucket that holds the tokens of one second.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    /// tokens per second
    rate: u32,
    level: u64,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(rate: u32, now: Instant) -> Self {
        Self {
            rate,
            level: Self::capacity(rate),
            last: now,
        }
    }

    fn capacity(rate: u32) -> u64 {
        TOKEN.saturating_mul(rate.into())
    }

    /// The tokens for a message of `len` bytes. Never more than the bucket holds,
    /// or a low rate would make large messages impossible instead of rare. Never 0,
    /// or a rate of 0, which the config refuses, would let everything pass.
    fn cost(&self, len: usize) -> u64 {
        let tokens = len.div_ceil(TOKEN_BYTES).max(1);
        TOKEN
            .saturating_mul(u64::try_from(tokens).unwrap_or(u64::MAX))
            .min(Self::capacity(self.rate))
            .max(1)
    }

    /// Whether a message of `len` bytes may pass at `now`.
    pub fn allow(&mut self, len: usize, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_nanos();
        self.last = self.last.max(now);
        let gain = u64::try_from(elapsed)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.rate.into());
        self.level = self
            .level
            .saturating_add(gain)
            .min(Self::capacity(self.rate));
        match self.level.checked_sub(self.cost(len)) {
            Some(level) => {
                self.level = level;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn allows_the_rate_and_refills() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(3, start);
        let passed =
            |bucket: &mut TokenBucket, now| (0..10).filter(|_| bucket.allow(300, now)).count();
        assert_eq!(passed(&mut bucket, start), 3);
        // a third of a second is just short of one message
        let third = Duration::from_nanos(333_333_333);
        assert_eq!(passed(&mut bucket, start + third), 0);
        assert_eq!(
            passed(&mut bucket, start + third + Duration::from_nanos(1)),
            1
        );
        // however long the pause was, no more than one second's worth
        assert_eq!(
            passed(&mut bucket, start + Duration::from_secs(1_000_000)),
            3
        );
    }

    #[test]
    fn rate_of_zero_lets_nothing_pass() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(0, start);
        for len in [0, 300, 65_507] {
            assert!(!bucket.allow(len, start), "{len}");
            assert!(!bucket.allow(len, start + Duration::from_secs(10)), "{len}");
        }
    }

    #[test]
    fn clock_going_back_gives_nothing() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(1, start + Duration::from_secs(5));
        assert!(bucket.allow(300, start + Duration::from_secs(5)));
        assert!(!bucket.allow(300, start));
        assert!(!bucket.allow(300, start + Duration::from_secs(5)));
        assert!(bucket.allow(300, start + Duration::from_secs(6)));
    }

    #[test]
    fn large_messages_cost_more() {
        let start = Instant::now();
        for (len, passed) in [
            (0, 100),
            (1, 100),
            (1500, 100),
            (1501, 50),
            (3000, 50),
            (3001, 33),
            (60_000, 2),
        ] {
            let mut bucket = TokenBucket::new(100, start);
            let count = (0..200).filter(|_| bucket.allow(len, start)).count();
            assert_eq!(count, passed, "{len}");
        }
    }

    /// 65507 bytes are 44 tokens, more than these buckets ever hold.
    #[test]
    fn large_messages_pass_at_a_low_rate() {
        let start = Instant::now();
        for rate in [1, 2, 43] {
            let mut bucket = TokenBucket::new(rate, start);
            assert!(bucket.allow(65_507, start), "{rate}");
            // it took all there was
            assert!(!bucket.allow(300, start), "{rate}");
            assert!(bucket.allow(65_507, start + Duration::from_secs(1)));
        }
    }
}
