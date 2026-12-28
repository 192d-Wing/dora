//! The state file: the bindings, so that they survive a restart (RFC 8987 §4.3, S-1).
//!
//! It is written by a thread of its own, which can hang with the disk without anything else
//! noticing. It always writes the newest table, so nothing piles up meanwhile.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::Ipv6Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime},
};

use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use super::{
    routes::Origin,
    snoop::DUID_LEN,
    table::{Binding, Duid},
};
use crate::{config::MAX_BINDINGS, link_layer::Mac};

const VERSION: u32 = 1;
/// More than the largest possible table needs: 1000 bytes for each binding.
const MAX_FILE: u64 = MAX_BINDINGS as u64 * 1000;
/// The pause after a failure to write.
const RETRY: Duration = Duration::from_secs(5);
/// If it takes longer to write the file, that is logged.
const HANGS: Duration = Duration::from_secs(30);

/// The table at one moment.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// of the client interfaces
    pub names: Arc<[String]>,
    /// the moment, on both clocks
    pub now: Instant,
    pub wall: SystemTime,
    /// there can be an nftables table of ours
    pub nft_table: bool,
    /// there can be routes of ours
    pub routes: Vec<Origin>,
    pub bindings: Vec<Binding>,
}

impl Snapshot {
    pub fn interface(&self, binding: &Binding) -> &str {
        self.names
            .get(binding.hop.client)
            .map_or("", String::as_str)
    }

    /// The seconds that a binding still has, rounded up. `None` is for ever.
    pub fn seconds_left(&self, binding: &Binding) -> Option<u64> {
        let left = binding.expires?.saturating_duration_since(self.now);
        let started = u64::from(left.subsec_nanos() > 0);
        Some(left.as_secs().saturating_add(started))
    }
}

/// What the file has in it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    version: u32,
    /// seconds since 1970, as all times here
    written_at: u64,
    /// left out if the filters weren't used
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    nft_table: bool,
    /// left out if there are none of ours
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    routes: Vec<Origin>,
    bindings: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    prefix: Ipv6Net,
    interface: String,
    next_hop: Ipv6Addr,
    /// the DUID in hexadecimal
    client: String,
    iaid: u32,
    link_layer: Option<String>,
    /// `null` is never
    expires_at: Option<u64>,
}

/// A file that was read. Its entries are possible, but may not fit the config.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Saved {
    pub written_at: u64,
    pub nft_table: bool,
    pub routes: Vec<Origin>,
    pub bindings: Vec<SavedBinding>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SavedBinding {
    pub prefix: Ipv6Net,
    pub interface: String,
    pub next_hop: Ipv6Addr,
    pub duid: Duid,
    pub iaid: u32,
    pub link_layer: Option<Mac>,
    pub expires_at: Option<u64>,
}

/// 0 for a time before 1970.
pub(crate) fn unix_seconds(wall: SystemTime) -> u64 {
    let since = wall.duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Two digits for each byte.
pub(crate) fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits = text.chars().map(|c| u8::try_from(c.to_digit(16)?).ok());
    let digits: Vec<_> = digits.collect::<Option<_>>()?;
    let bytes = digits.chunks(2).map(|pair| match *pair {
        [high, low] => Some(high << 4 | low),
        _ => None,
    });
    bytes.collect()
}

pub(crate) fn mac_text(mac: Mac) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

impl Entry {
    /// `None` if this can't have been written here.
    fn check(self, written_at: u64) -> Option<SavedBinding> {
        let duid = parse_hex(&self.client)?;
        let link_layer = match self.link_layer {
            None => None,
            Some(text) => {
                let bytes = parse_hex(&text.replace(':', ""))?;
                Some(bytes.try_into().ok()?)
            }
        };
        // no lifetime is longer
        let latest = written_at.saturating_add(u32::MAX.into());
        let possible = self.prefix == self.prefix.trunc()
            && self.next_hop.is_unicast_link_local()
            && DUID_LEN.contains(&duid.len())
            && self.expires_at.is_none_or(|at| at <= latest);
        possible.then(|| SavedBinding {
            prefix: self.prefix,
            interface: self.interface,
            next_hop: self.next_hop,
            duid: duid.into(),
            iaid: self.iaid,
            link_layer,
            expires_at: self.expires_at,
        })
    }
}

fn parse(text: &str) -> Result<Saved, String> {
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    let damaged = |err: serde_json::Error| format!("it is damaged: {err}");
    // first, since the rest may look different in another version
    let Version { version } = serde_json::from_str(text).map_err(damaged)?;
    if version != VERSION {
        return Err(format!("it has version {version}, not {VERSION}"));
    }
    let contents: Contents = serde_json::from_str(text).map_err(damaged)?;
    let written_at = contents.written_at;
    let mut bindings = Vec::with_capacity(contents.bindings.len());
    for (i, entry) in contents.bindings.into_iter().enumerate() {
        let binding = entry.check(written_at);
        bindings.push(binding.ok_or_else(|| format!("it is damaged: binding {i}"))?);
    }
    Ok(Saved {
        written_at,
        nft_table: contents.nft_table,
        routes: contents.routes,
        bindings,
    })
}

/// Whether nobody but the user `me`, who this process runs as, and root can change the rights
/// of a file.
pub(super) fn is_ours(metadata: &fs::Metadata, me: u32) -> bool {
    [0, me].contains(&metadata.uid())
}

/// Read the file; this process runs as the user `me`. Without one there is nothing to
/// restore; one that can't be read is an error, since to start without it would silently
/// forget who has which prefix.
pub fn load(path: &Path, me: u32) -> Result<Saved, String> {
    // Nobody else may replace the file.
    let dir = path.parent().unwrap_or(Path::new("/"));
    let metadata = fs::metadata(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    if metadata.mode() & 0o022 != 0 {
        return Err(format!("others can write to {}", dir.display()));
    }
    if !is_ours(&metadata, me) {
        return Err(format!("{} belongs to another user", dir.display()));
    }
    // doesn't wait if it is a pipe
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path);
    let file = match file {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Saved::default()),
        file => file.map_err(|err| err.to_string())?,
    };
    let metadata = file.metadata().map_err(|err| err.to_string())?;
    if !metadata.is_file() || metadata.mode() & 0o022 != 0 {
        return Err("it isn't a file that only its owner can write".to_owned());
    }
    if !is_ours(&metadata, me) {
        return Err("it belongs to another user".to_owned());
    }
    let mut text = String::new();
    let read = file.take(MAX_FILE).read_to_string(&mut text);
    let read = read.map_err(|err| err.to_string())?;
    if read as u64 >= MAX_FILE {
        return Err(format!("it has {MAX_FILE} bytes or more"));
    }
    parse(&text)
}

/// Replace the file: after a crash it is the old or the new one, and never half of one.
pub fn save(path: &Path, snapshot: &Snapshot) -> io::Result<()> {
    let written_at = unix_seconds(snapshot.wall);
    let bindings = snapshot.bindings.iter().map(|binding| Entry {
        prefix: binding.prefix,
        interface: snapshot.interface(binding).to_owned(),
        next_hop: binding.hop.address,
        client: hex(&binding.duid),
        iaid: binding.iaid,
        link_layer: binding.link_layer.map(mac_text),
        expires_at: snapshot
            .seconds_left(binding)
            .map(|left| written_at.saturating_add(left)),
    });
    let contents = Contents {
        version: VERSION,
        written_at,
        nft_table: snapshot.nft_table,
        routes: snapshot.routes.clone(),
        bindings: bindings.collect(),
    };
    let text = serde_json::to_vec(&contents)?;

    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    // of an earlier process that didn't get to the end
    remove_if_there(&temporary)?;
    let written = write_new(&temporary, &text).and_then(|()| fs::rename(&temporary, path));
    if let Err(err) = written {
        // A part of it may take the room that is missing.
        if let Err(err) = remove_if_there(&temporary) {
            debug!(%err, "the temporary file stays; the next attempt removes it");
        }
        return Err(err);
    }
    // the new name has to be on the disk too
    File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
}

fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Whether the disk is the problem, and not the config or the rights of this process.
pub fn is_disk_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSPC | libc::EDQUOT | libc::EIO)
    )
}

/// What the writing thread has to do.
#[derive(Debug, Default)]
struct Job {
    newest: Option<Snapshot>,
    stop: bool,
    /// since when the thread has been writing one
    writing: Option<Instant>,
    /// It was logged that this takes too long, and nothing has been written since.
    hangs: bool,
}

/// Hands the newest table to the thread that writes it.
#[derive(Debug, Clone, Default)]
pub struct Slot(Arc<(Mutex<Job>, Condvar)>);

impl Slot {
    // held only to look or to swap a value, never while anything is written
    fn lock(&self) -> MutexGuard<'_, Job> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Instead of one that isn't written yet.
    pub fn put(&self, snapshot: Snapshot) {
        self.lock().newest = Some(snapshot);
        self.0.1.notify_one();
    }

    /// Write what is there, and end.
    pub fn stop(&self) {
        self.lock().stop = true;
        self.0.1.notify_one();
    }

    /// Log it once if the disk hangs, until something is written again. To be called now and
    /// then, but not by the thread that writes, which can't say anything while it hangs.
    pub fn watch(&self, path: &Path, now: Instant) {
        let mut job = self.lock();
        let since = job.writing;
        let hangs = since.is_some_and(|since| now.saturating_duration_since(since) > HANGS);
        if !hangs || std::mem::replace(&mut job.hangs, true) {
            return;
        }
        drop(job);
        warn!(
            path = %path.display(),
            "writing the state file has taken more than {} seconds; a restart would lose what \
             changed since the last time. Still waiting",
            HANGS.as_secs()
        );
    }

    /// The thread has written a snapshot, or failed. Returns whether it was logged before that
    /// this takes too long, and it has worked now.
    fn finished(&self, written: bool) -> bool {
        let mut job = self.lock();
        job.writing = None;
        written && std::mem::take(&mut job.hangs)
    }

    /// Wait for the next snapshot, which is written then. `None` if there is none any more.
    fn next(&self) -> Option<Snapshot> {
        let idle = |job: &mut Job| job.newest.is_none() && !job.stop;
        let job = self.0.1.wait_while(self.lock(), idle);
        let mut job = job.unwrap_or_else(PoisonError::into_inner);
        let snapshot = job.newest.take()?;
        job.writing = Some(Instant::now());
        Some(snapshot)
    }

    /// Wait for a while, or until there is something new to do. Returns whether to stop.
    fn pause(&self, pause: Duration) -> bool {
        let idle = |job: &mut Job| job.newest.is_none() && !job.stop;
        let waited = self.0.1.wait_timeout_while(self.lock(), pause, idle);
        waited.unwrap_or_else(PoisonError::into_inner).0.stop
    }

    /// `snapshot` wasn't written: try it again, unless there is a newer one.
    fn put_back(&self, snapshot: Snapshot) {
        self.lock().newest.get_or_insert(snapshot);
    }
}

/// Write each snapshot from `slot` with `save`, until that is stopped. A failure is tried
/// again, and logged once.
pub fn write_all(
    path: &Path,
    slot: &Slot,
    mut save: impl FnMut(&Path, &Snapshot) -> io::Result<()>,
) {
    let mut failing = false;
    // one turn for each snapshot, or after `RETRY`
    while let Some(snapshot) = slot.next() {
        let result = save(path, &snapshot);
        let hung = slot.finished(result.is_ok());
        match result {
            Ok(()) => {
                if std::mem::replace(&mut failing, false) || hung {
                    info!(path = %path.display(), "the state file is written again");
                }
            }
            Err(err) => {
                if !std::mem::replace(&mut failing, true) {
                    warn!(
                        path = %path.display(),
                        %err,
                        "can't write the state file; a restart would lose what changed since the \
                         last time. Trying again"
                    );
                }
                if slot.pause(RETRY) {
                    // The table of the end may be a newer one.
                    let last = slot.lock().newest.take().unwrap_or(snapshot);
                    if let Err(err) = save(path, &last) {
                        warn!(path = %path.display(), %err, "the last changes are not saved");
                    }
                    return;
                }
                slot.put_back(snapshot);
            }
        }
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
pub(super) mod tests;
