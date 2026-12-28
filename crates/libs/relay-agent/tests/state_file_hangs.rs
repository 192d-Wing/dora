//! What the log says if the disk hangs while the state file is written. In a process of its
//! own, because tests that run beside it without a subscriber can switch the log events off.

use std::{
    io,
    path::Path,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant, SystemTime},
};

use relay_agent::pd::store::{Slot, Snapshot, write_all};

/// Longer than anything here takes, so that a mistake ends the test.
const PATIENCE: Duration = Duration::from_secs(20);

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// How many lines there are since the last call. Each has to contain `text`.
    fn count(&self, text: &str) -> usize {
        let log = String::from_utf8(std::mem::take(&mut self.0.lock().unwrap())).unwrap();
        assert!(log.lines().all(|line| line.contains(text)), "{log}");
        log.lines().count()
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        names: Vec::new().into(),
        now: Instant::now(),
        wall: SystemTime::now(),
        nft_table: false,
        routes: vec![],
        bindings: Vec::new(),
    }
}

#[test]
fn logged_once_until_it_works_again() {
    const HANGS: &str = "writing the state file has taken more than 30 seconds";
    const AGAIN: &str = "the state file is written again";
    let log = Log::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    let path = Path::new("/nowhere/bindings.json");
    let slot = Slot::default();
    // each write says that it has begun, and ends when it is told how
    let (begin, begun) = mpsc::channel();
    let (end, ended) = mpsc::channel::<io::Result<()>>();
    let begun = || begun.recv_timeout(PATIENCE).unwrap();
    // as if so many seconds had passed
    let watch = |seconds: &[u64]| {
        for &seconds in seconds {
            slot.watch(path, Instant::now() + Duration::from_secs(seconds));
        }
    };
    thread::scope(|scope| {
        let slot = &slot;
        scope.spawn(move || {
            write_all(path, slot, |_, _| {
                begin.send(()).unwrap();
                ended.recv_timeout(PATIENCE).unwrap()
            });
        });
        // nothing to write isn't hanging
        watch(&[3600]);
        slot.put(snapshot());
        begun();
        watch(&[0, 29]);
        assert_eq!(log.count(""), 0);
        watch(&[31, 32]);
        // the next one waits meanwhile
        slot.put(snapshot());
        watch(&[33, 3600]);
        assert_eq!(log.count(HANGS), 1);

        end.send(Ok(())).unwrap();
        begun();
        assert_eq!(log.count(AGAIN), 1);
        // the time begins anew, and what is fast isn't worth a line
        watch(&[29]);
        slot.put(snapshot());
        end.send(Ok(())).unwrap();
        begun();
        assert_eq!(log.count(""), 0);

        // it hangs, and then fails: it still doesn't work
        watch(&[31]);
        assert_eq!(log.count(HANGS), 1);
        slot.put(snapshot());
        end.send(Err(io::ErrorKind::TimedOut.into())).unwrap();
        begun();
        assert_eq!(log.count("can't write the state file"), 1);
        watch(&[31]);
        assert_eq!(log.count(""), 0);
        slot.put(snapshot());
        end.send(Ok(())).unwrap();
        begun();
        assert_eq!(log.count(AGAIN), 1);

        slot.stop();
        end.send(Ok(())).unwrap();
    });
    // it isn't writing any more
    watch(&[3600]);
    assert_eq!(log.count(""), 0);
}
