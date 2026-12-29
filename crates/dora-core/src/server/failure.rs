//! Requests that get no reply because something went wrong, and how they are logged.
use std::{
    fmt,
    net::SocketAddr,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use tracing::{debug, error, warn};

/// Lines per [`WINDOW`] and kind of failure.
const MAX_LINES: u32 = 10;
/// The time that [`MAX_LINES`] applies to.
const WINDOW: Duration = Duration::from_secs(10);

/// Why a request that should have been handled got no reply.
#[derive(Debug)]
pub(crate) enum Failure {
    /// the plugins took longer than this
    Timeout(Duration),
    /// a plugin returned an error
    Handler(anyhow::Error),
    /// the reply can't be encoded
    Encode(anyhow::Error),
    /// the reply was not accepted for sending
    Send(anyhow::Error),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `{:#}` has the causes as well, in one line
        match self {
            Self::Timeout(limit) => write!(f, "not handled within {limit:?}"),
            Self::Handler(err) => write!(f, "handling failed: {err:#}"),
            Self::Encode(err) => write!(f, "failed to encode the reply: {err:#}"),
            Self::Send(err) => write!(f, "failed to send the reply: {err:#}"),
        }
    }
}

/// Logs failures: at most [`MAX_LINES`] of a kind per [`WINDOW`], because clients can
/// cause them, and all requests fail while the database is away. The kinds are counted
/// separately, so that one can't hide another.
#[derive(Debug, Default)]
pub(crate) struct FailureLog {
    timeout: LineLimit,
    handler: LineLimit,
    encode: LineLimit,
    send: LineLimit,
}

impl FailureLog {
    /// Log one line for the request, or none above the limit. Then it is logged at
    /// `debug` level, and the next line has the number of those left out.
    pub(crate) fn log(&self, failure: &Failure, msg_id: usize, src_addr: SocketAddr) {
        let limit = match failure {
            Failure::Timeout(_) => &self.timeout,
            Failure::Handler(_) => &self.handler,
            Failure::Encode(_) => &self.encode,
            Failure::Send(_) => &self.send,
        };
        let Some(left_out) = limit.next_line(Instant::now()) else {
            debug!(msg_id, %src_addr, "request not answered: {failure}");
            return;
        };
        match failure {
            Failure::Timeout(_) | Failure::Handler(_) => {
                warn!(msg_id, %src_addr, left_out, "request not answered: {failure}");
            }
            Failure::Encode(_) | Failure::Send(_) => {
                error!(msg_id, %src_addr, left_out, "request not answered: {failure}");
            }
        }
    }
}

/// Counts the lines of one kind.
#[derive(Debug, Default)]
struct LineLimit(Mutex<Lines>);

#[derive(Debug, Default)]
struct Lines {
    /// when the current window began
    since: Option<Instant>,
    /// lines logged in it
    logged: u32,
    /// lines left out since the last one that was logged
    left_out: u64,
}

impl LineLimit {
    /// Whether a line may be logged now. If so, how many were left out before it.
    fn next_line(&self, now: Instant) -> Option<u64> {
        // the counters are valid whatever happened to another holder
        let mut lines = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let in_window = lines
            .since
            .is_some_and(|since| now.saturating_duration_since(since) < WINDOW);
        if !in_window {
            lines.since = Some(now);
            lines.logged = 0;
        }
        if lines.logged >= MAX_LINES {
            lines.left_out = lines.left_out.saturating_add(1);
            return None;
        }
        lines.logged = lines.logged.saturating_add(1);
        Some(std::mem::take(&mut lines.left_out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_limited_and_counted() {
        let limit = LineLimit::default();
        let start = Instant::now();
        for _ in 0..MAX_LINES {
            assert_eq!(limit.next_line(start), Some(0));
        }
        for _ in 0..3 {
            assert_eq!(limit.next_line(start + WINDOW / 2), None);
        }
        // the next window: the first line tells how many are missing
        assert_eq!(limit.next_line(start + WINDOW), Some(3));
        assert_eq!(limit.next_line(start + WINDOW), Some(0));
    }
}
