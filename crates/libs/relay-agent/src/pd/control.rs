//! The control socket, by which `dora-relay bindings` asks the running relay agent (RFC 8987
//! §4.4). It is a Unix socket, so nobody reaches it over the network.
//!
//! One JSON value to the relay agent, one back, then the connection ends.

use std::{
    fs::{self, Permissions},
    io::{self, Read, Write},
    net::Ipv6Addr,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use tracing::debug;

use super::{
    filter::{Entry, State},
    routes,
    snoop::DUID_LEN,
    store::{self, Snapshot},
};
use crate::config::MAX_BINDINGS;

const MAX_REQUEST: u64 = 4096;
/// More than the largest possible table needs.
const MAX_RESPONSE: u64 = MAX_BINDINGS as u64 * 1000;
/// For all of a connection, on either side.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Of that for the request. [`ANSWER_TIME`] comes after it, and at least a second is left to
/// send the response.
const REQUEST_TIME: Duration = Duration::from_secs(1);
/// How long the function that [`serve`] calls may take.
pub const ANSWER_TIME: Duration = Duration::from_secs(3);

/// A client identifier, written as hexadecimal digits, with or without colons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClientId(pub Vec<u8>);

impl std::str::FromStr for ClientId {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        store::parse_hex(&text.replace(':', ""))
            .filter(|duid| DUID_LEN.contains(&duid.len()))
            .map(Self)
            .ok_or_else(|| "needs 3 to 130 bytes in hexadecimal".to_owned())
    }
}

impl TryFrom<String> for ClientId {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl From<ClientId> for String {
    fn from(id: ClientId) -> Self {
        store::hex(&id.0)
    }
}

/// Which bindings to clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selector {
    /// exactly this one
    Prefix(Ipv6Net),
    /// on all interfaces
    Client(ClientId),
    Interface(String),
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    List,
    Clear(Selector),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Bindings(Vec<Listed>),
    /// how many
    Cleared(usize),
    Error(String),
}

/// A binding as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    pub prefix: Ipv6Net,
    pub interface: String,
    pub next_hop: Ipv6Addr,
    /// the DUID in hexadecimal
    pub client: String,
    pub iaid: u32,
    pub link_layer: Option<String>,
    /// in seconds; `None` is for ever
    pub remaining_lifetime: Option<u64>,
    /// Left out if this filter is off, like the next one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_filter: Option<State>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_filter: Option<State>,
    /// Left out if no routes are installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<routes::State>,
}

/// What the kernel has for a binding, `None` for what is off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct States {
    pub ingress_filter: Option<State>,
    pub loop_filter: Option<State>,
    pub route: Option<routes::State>,
}

impl Response {
    /// `states` tells what the kernel has for a binding.
    pub fn bindings(snapshot: &Snapshot, states: impl Fn(&Entry) -> States) -> Self {
        let bindings = snapshot.bindings.iter().map(|binding| {
            let States {
                ingress_filter,
                loop_filter,
                route,
            } = states(&binding.into());
            Listed {
                prefix: binding.prefix,
                interface: snapshot.interface(binding).to_owned(),
                next_hop: binding.hop.address,
                client: store::hex(&binding.duid),
                iaid: binding.iaid,
                link_layer: binding.link_layer.map(store::mac_text),
                remaining_lifetime: snapshot.seconds_left(binding),
                ingress_filter,
                loop_filter,
                route,
            }
        });
        Self::Bindings(bindings.collect())
    }
}

/// A connection that ends at a fixed time, however slowly the other side is.
struct Limited<'a> {
    stream: &'a UnixStream,
    end: Instant,
}

impl<'a> Limited<'a> {
    fn new(stream: &'a UnixStream, start: Instant, time: Duration) -> io::Result<Self> {
        let end = start.checked_add(time);
        let end = end.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self { stream, end })
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.end.saturating_duration_since(Instant::now());
        // a timeout of 0 would be none
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Some(left))
    }
}

impl Read for Limited<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buf)
    }
}

impl Write for Limited<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Read up to the end, which the other side marks by closing its half.
fn read_all(stream: &mut Limited<'_>, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let read = stream.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if read as u64 > max {
        return Err(io::Error::other(format!("more than {max} bytes")));
    }
    Ok(bytes)
}

/// Connect, or fail with `WouldBlock` at once if too many wait already. A plain `connect`
/// waits then, for ever if the relay agent is stopped.
#[cfg(target_os = "linux")]
fn connect(path: &Path) -> io::Result<UnixStream> {
    use nix::sys::socket::{AddressFamily, SockType, UnixAddr, connect, socket};
    use std::os::fd::AsRawFd;
    let stream = SockType::Stream;
    let fd = socket(
        AddressFamily::Unix,
        stream,
        crate::socket::NONBLOCKING,
        None,
    )?;
    connect(fd.as_raw_fd(), &UnixAddr::new(path)?)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// The relay agent runs on Linux only.
#[cfg(not(target_os = "linux"))]
fn connect(_: &Path) -> io::Result<UnixStream> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Ask the relay agent behind the socket `path`.
pub fn ask(path: &Path, request: &Request) -> io::Result<Response> {
    let start = Instant::now();
    let stream = connect(path)?;
    let mut limited = Limited::new(&stream, start, TIMEOUT)?;
    limited.write_all(&serde_json::to_vec(request)?)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let response = read_all(&mut limited, MAX_RESPONSE)?;
    Ok(serde_json::from_slice(&response)?)
}

/// Answer one request. `answer` is called only if it is one, and may take [`ANSWER_TIME`].
pub fn serve(stream: &UnixStream, answer: impl FnOnce(Request) -> Response) -> io::Result<()> {
    let start = Instant::now();
    let request = read_all(&mut Limited::new(stream, start, REQUEST_TIME)?, MAX_REQUEST)?;
    let response = match serde_json::from_slice(&request) {
        Ok(request) => answer(request),
        Err(err) => Response::Error(format!("not a request: {err}")),
    };
    Limited::new(stream, start, TIMEOUT)?.write_all(&serde_json::to_vec(&response)?)
}

/// What `dora-relay bindings list --json` prints.
pub fn json(bindings: &[Listed]) -> io::Result<String> {
    Ok(serde_json::to_string_pretty(bindings)?)
}

/// The user at the other end.
#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)?.uid())
}

/// The user this process runs as.
#[cfg(target_os = "linux")]
pub fn own_uid() -> io::Result<u32> {
    let (ours, _theirs) = UnixStream::pair()?;
    peer_uid(&ours)
}

/// The socket in the file system. Removed on drop.
#[derive(Debug)]
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
    /// device and inode, by which we recognize it
    file: (u64, u64),
}

impl ControlSocket {
    /// Only root and the user `me` can use it, who this process runs as.
    pub fn open(path: &Path, me: u32) -> io::Result<Self> {
        let dir = path.parent().unwrap_or(Path::new("/"));
        let at = |err: io::Error| io::Error::new(err.kind(), format!("{}: {err}", dir.display()));
        // Until the mode of the socket is set, only that of the directory protects it.
        let metadata = fs::metadata(dir).map_err(at)?;
        if metadata.mode() & 0o077 != 0 {
            let reason = "others have access to it; it needs mode 0700";
            return Err(at(io::Error::other(reason)));
        }
        if !store::is_ours(&metadata, me) {
            return Err(at(io::Error::other("it belongs to another user")));
        }
        remove_leftover(path)?;
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            file: (metadata.dev(), metadata.ino()),
        })
    }

    pub fn listener(&self) -> io::Result<UnixListener> {
        self.listener.try_clone()
    }
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.file);
        if ours && let Err(err) = fs::remove_file(&self.path) {
            debug!(%err, "the control socket stays; the next start removes it");
        }
    }
}

/// Remove a socket on which nobody listens: that of a process that was killed.
fn remove_leftover(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        metadata => metadata?,
    };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::other("there is a file that isn't a socket"));
    }
    match connect(path) {
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path),
        Err(err) if err.kind() != io::ErrorKind::WouldBlock => Err(err),
        // it listens, or has done so and is stopped
        _ => Err(io::Error::other("another process listens on it")),
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
