//! Room in the send buffer of the sockets that replies are sent on.
use std::{io, net::SocketAddr, time::Duration};

use anyhow::{Context, Result};
use socket2::SockRef;
use tokio::time;
use tracing::{info, warn};
use unix_udp_sock::UdpSocket;

/// What the kernel is asked for. It uses twice as much, but not more than twice
/// `net.core.wmem_max`.
///
/// While the kernel looks for the hardware address of a relay agent or client, the replies
/// to it wait in this buffer, which all replies of the protocol share. The common default of
/// 212992 has little room for others next to those that wait for one address.
const SEND_BUFFER: usize = 1 << 20;

/// How long a reply may wait for room in the buffer. An ordinary burst needs some time to
/// leave the interface, so a reply isn't given up at once. A client asks again after about
/// a second at the earliest, and a waiting reply counts as a message in work.
///
/// Once the kernel has refused a reply, tokio waits until less than half of the buffer is in
/// use. Until then replies are given up although there may be some room.
const SEND_WAIT: Duration = Duration::from_millis(100);

/// Ask for a send buffer of [`SEND_BUFFER`], and log what the kernel granted.
pub(super) fn enlarge_buffer(soc: &UdpSocket) -> Result<()> {
    let soc = SockRef::from(soc);
    let wanted = 2 * SEND_BUFFER;
    let size = || soc.send_buffer_size().context("can't get the send buffer");
    // A default of the host that is large enough stays. A smaller one that is above twice
    // `wmem_max` is lowered to that, which the log then shows.
    if size()? < wanted {
        soc.set_send_buffer_size(SEND_BUFFER)
            .context("failed to enlarge the send buffer")?;
    }
    let addr = soc.local_addr()?.as_socket();
    log_buffer(size()?, wanted, addr);
    Ok(())
}

/// The kernel grants less than it is asked for without an error, so this is the only sign.
fn log_buffer(granted: usize, wanted: usize, addr: Option<SocketAddr>) {
    if granted < wanted {
        warn!(
            ?addr,
            granted,
            wanted,
            "send buffer is smaller than wanted: the kernel grants at most twice \
             net.core.wmem_max, set that to {SEND_BUFFER} or more on the host"
        );
    } else {
        info!(?addr, granted, "send buffer");
    }
}

/// Send a reply, or give it up after [`SEND_WAIT`]. `send` has to be a single system call
/// that sends a whole datagram or nothing, so that nothing is sent after it was dropped.
pub(super) async fn within_limit<T>(send: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    time::timeout(SEND_WAIT, send).await.unwrap_or_else(|_| {
        let text = format!("no room in the send buffer within {SEND_WAIT:?}");
        Err(io::Error::new(io::ErrorKind::TimedOut, text))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::run_tests::Lines;

    #[tokio::test(start_paused = true)]
    async fn a_send_without_room_is_given_up() {
        let start = time::Instant::now();
        let never = std::future::pending::<io::Result<()>>();
        let err = within_limit(never).await.unwrap_err();
        assert_eq!(start.elapsed().as_millis(), 100);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "no room in the send buffer within 100ms");
    }

    #[tokio::test(start_paused = true)]
    async fn the_result_in_time_is_passed_on() {
        let after = |ms, res| async move {
            time::sleep(Duration::from_millis(ms)).await;
            res
        };
        assert_eq!(within_limit(after(0, Ok(300))).await.unwrap(), 300);
        assert_eq!(within_limit(after(99, Ok(300))).await.unwrap(), 300);
        let refused = io::Error::from_raw_os_error(libc::EINVAL);
        let err = within_limit(after(99, Err(refused))).await;
        assert_eq!(err.unwrap_err().raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn a_limited_buffer_is_logged_with_the_setting() {
        let (lines, _guard) = Lines::capture();
        let addr = "192.0.2.1:67".parse().ok();
        log_buffer(425_984, 2_097_152, addr);
        log_buffer(2_097_152, 2_097_152, addr);
        let logged = lines.take();
        assert_eq!(logged.len(), 2, "{logged:?}");
        for text in ["425984", "192.0.2.1:67", "net.core.wmem_max", "1048576"] {
            assert!(logged[0].contains(text), "{text}: {logged:?}");
        }
        assert!(logged[0].contains("WARN"), "{logged:?}");
        assert!(logged[1].contains("INFO"), "{logged:?}");
        assert!(logged[1].contains("granted=2097152"), "{logged:?}");
        assert!(!logged[1].contains("wmem_max"), "{logged:?}");
    }
}
