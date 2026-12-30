//! Requests that get no reply because something went wrong, or one that may not arrive,
//! and how they are logged.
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
    fragments: LineLimit,
    relay_info: LineLimit,
    mtu: LineLimit,
}

impl FailureLog {
    /// Log one line for the request, or none above the limit. The last line before
    /// that says so. What is above it is logged at `debug` level, and the next line
    /// has the number of those left out.
    pub(crate) fn log(&self, failure: &Failure, msg_id: usize, src_addr: SocketAddr) {
        let limit = match failure {
            Failure::Timeout(_) => &self.timeout,
            Failure::Handler(_) => &self.handler,
            Failure::Encode(_) => &self.encode,
            Failure::Send(_) => &self.send,
        };
        let Some(Line { left_out, last }) = limit.next_line(Instant::now()) else {
            debug!(msg_id, %src_addr, "request not answered: {failure}");
            return;
        };
        let note = note(last);
        match failure {
            Failure::Timeout(_) | Failure::Handler(_) => {
                warn!(msg_id, %src_addr, left_out, "request not answered: {failure}{note}");
            }
            Failure::Encode(_) | Failure::Send(_) => {
                error!(msg_id, %src_addr, left_out, "request not answered: {failure}{note}");
            }
        }
    }

    /// Log, with the same limit, that a reply of `len` bytes was sent in fragments.
    pub(crate) fn log_fragments(&self, len: usize, msg_id: usize, src_addr: SocketAddr) {
        let text = format!(
            "reply of {len} bytes is larger than the MTU and was sent in fragments, which not \
             every client or relay agent can receive"
        );
        self.fragments.warn(&text, msg_id, src_addr);
    }

    /// Log, with the same limit, that a reply was sent without option 82.
    pub(crate) fn log_relay_info_omitted(&self, msg_id: usize, src_addr: SocketAddr) {
        let text = "relay agent information does not fit; replied without it";
        self.relay_info.warn(text, msg_id, src_addr);
    }

    /// Log, with the same limit, that it isn't known whether a reply fits in one packet.
    /// `what` says whose MTU can't be read.
    pub(crate) fn log_unknown_mtu(
        &self,
        what: fmt::Arguments<'_>,
        err: &anyhow::Error,
        msg_id: usize,
        src_addr: SocketAddr,
    ) {
        let text =
            format!("can't read the MTU of {what}, so the reply may be sent in fragments: {err:#}");
        self.mtu.warn(&text, msg_id, src_addr);
    }
}

/// What the last line of a kind in a window adds.
fn note(last: bool) -> String {
    if last {
        format!("; leaving out further lines of this kind for up to {WINDOW:?}")
    } else {
        String::new()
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

/// A line that may be logged.
#[derive(Debug, PartialEq, Eq)]
struct Line {
    /// how many were left out before it
    left_out: u64,
    /// whether it is the last one in this window
    last: bool,
}

impl LineLimit {
    /// Log `text` as a warning, or at `debug` level above the limit.
    fn warn(&self, text: &str, msg_id: usize, src_addr: SocketAddr) {
        match self.next_line(Instant::now()) {
            Some(Line { left_out, last }) => {
                warn!(msg_id, %src_addr, left_out, "{text}{}", note(last));
            }
            None => debug!(msg_id, %src_addr, "{text}"),
        }
    }

    /// The line that may be logged now, if any.
    fn next_line(&self, now: Instant) -> Option<Line> {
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
        Some(Line {
            left_out: std::mem::take(&mut lines.left_out),
            last: lines.logged == MAX_LINES,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::run_tests::Lines;

    #[test]
    fn lines_are_limited_and_counted() {
        let limit = LineLimit::default();
        let start = Instant::now();
        let line = |left_out, last| Some(Line { left_out, last });
        for i in 1..=MAX_LINES {
            assert_eq!(limit.next_line(start), line(0, i == MAX_LINES));
        }
        for _ in 0..3 {
            assert_eq!(limit.next_line(start + WINDOW / 2), None);
        }
        // the next window: the first line tells how many are missing
        assert_eq!(limit.next_line(start + WINDOW), line(3, false));
        assert_eq!(limit.next_line(start + WINDOW), line(0, false));
    }

    /// Many failures of one kind don't hide the others, and each line says which
    /// request it is about.
    #[test]
    fn kinds_are_limited_separately() {
        let (lines, _guard) = Lines::capture();
        let log = FailureLog::default();
        let addr = "192.0.2.7:68".parse().unwrap();
        let timeout = Failure::Timeout(Duration::from_secs(3));
        for id in 0..50 {
            log.log(&timeout, id, addr);
        }
        let logged = lines.take();
        assert_eq!(logged.len(), 10, "{logged:?}");
        assert!(logged[9].contains("not handled within 3s"), "{logged:?}");
        for field in ["msg_id=9", "src_addr=192.0.2.7:68", "left_out=0"] {
            assert!(logged[9].contains(field), "{field}: {logged:?}");
        }
        // only the last one says that there will be no more for now
        for (i, line) in logged.iter().enumerate() {
            let says_so = line.contains("leaving out further lines of this kind for up to 10s");
            assert_eq!(says_so, i == 9, "{line}");
        }

        let err = || anyhow::anyhow!("cause");
        for (failure, level) in [
            (Failure::Handler(err()), "WARN"),
            (Failure::Encode(err()), "ERROR"),
            (Failure::Send(err()), "ERROR"),
        ] {
            log.log(&failure, 50, addr);
            let logged = lines.take();
            assert_eq!(logged.len(), 1, "{failure}: {logged:?}");
            assert!(logged[0].contains(level), "{logged:?}");
            assert!(logged[0].contains("left_out=0"), "{logged:?}");
        }

        let err = err();
        let path = "[2001:db8::7]:547";
        let warnings: [(&dyn Fn(usize), &str); 4] = [
            (
                &|id| log.log_fragments(2000, id, addr),
                "reply of 2000 bytes",
            ),
            (
                &|id| log.log_relay_info_omitted(id, addr),
                "relay agent information does not fit",
            ),
            (
                &|id| log.log_unknown_mtu(format_args!("interface {:?}", "eth7"), &err, id, addr),
                "can't read the MTU of interface \"eth7\", so the reply may be sent in \
                 fragments: cause",
            ),
            (
                &|id| log.log_unknown_mtu(format_args!("the path to {path}"), &err, id, addr),
                "can't read the MTU of the path to [2001:db8::7]:547, so the reply may be sent \
                 in fragments: cause",
            ),
        ];
        for (log_it, text) in warnings {
            // as if the window had passed, for the kinds that were used before
            log.mtu.0.lock().unwrap().since = None;
            for id in 0..12 {
                log_it(id);
            }
            let logged = lines.take();
            assert_eq!(logged.len(), 10, "{logged:?}");
            for text in ["WARN", text, "msg_id=9", "leaving out"] {
                assert!(logged[9].contains(text), "{text}: {logged:?}");
            }
            assert!(!logged[8].contains("leaving out"), "{logged:?}");
        }

        // as if the window had passed: the first line has the number of those left out
        log.timeout.0.lock().unwrap().since = None;
        log.log(&timeout, 51, addr);
        log.log(&timeout, 52, addr);
        let logged = lines.take();
        assert_eq!(logged.len(), 2, "{logged:?}");
        assert!(logged[0].contains("left_out=40"), "{logged:?}");
        assert!(logged[1].contains("left_out=0"), "{logged:?}");
    }
}
