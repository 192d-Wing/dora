//! In-process TLS + optional mTLS termination for the management API.
//!
//! dora terminates TLS itself (Cilium passes TLS through). The server
//! certificate (from an external ACME client) and the client-certificate trust
//! anchors (from an external TAMP client) arrive as PEM files on disk; a
//! background task polls them and hot-swaps the whole rustls `ServerConfig` when
//! they rotate, so renewals take effect without a restart. mTLS is optional at
//! the transport layer — a client may present a certificate or not — and
//! [`crate`]'s `authorize` accepts either a valid client certificate or a Bearer
//! token.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::{Mutex, RwLock};
use tokio::{net::TcpListener, sync::watch, time::Instant};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        crypto::{CryptoProvider, aws_lc_rs},
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        server::WebPkiClientVerifier,
    },
};
use tracing::{debug, info, warn};

/// Operational TLS settings: paths to the PEM files delivered by the external
/// ACME (server cert/key) and TAMP (client-cert trust anchors) clients.
#[derive(Clone, Debug)]
pub struct TlsConfig {
    /// server certificate chain (PEM)
    pub cert: PathBuf,
    /// server private key (PEM)
    pub key: PathBuf,
    /// trust anchors for verifying client certificates (PEM). `None` disables
    /// mTLS; a bundle enables mTLS (a presented cert is always verified).
    pub client_ca: Option<PathBuf>,
    /// require a valid client certificate at the TLS layer (mandatory mTLS). When
    /// false, mTLS is *optional* — a client may connect without a cert and
    /// authenticate by Bearer token instead. `ExternalApi::with_tls` sets this to
    /// true when a client-CA is configured but no Bearer token is, so a
    /// `client_ca` alone can't leave the API open to certless clients.
    pub require_client_auth: bool,
    /// how often to re-read the files and hot-swap on rotation
    pub reload_interval: Duration,
}

impl TlsConfig {
    /// From the command line options; `None` if TLS is not configured at all.
    /// Options that only make sense together are an error when one is missing:
    /// the alternative is an API that serves plaintext, or without mTLS, while
    /// its operator believes otherwise.
    pub fn from_options(
        cert: Option<PathBuf>,
        key: Option<PathBuf>,
        client_ca: Option<PathBuf>,
        reload_interval: Duration,
    ) -> Result<Option<Self>> {
        match (cert, key) {
            (Some(cert), Some(key)) => Ok(Some(Self {
                cert,
                key,
                client_ca,
                // decided in `ExternalApi::with_tls`
                require_client_auth: false,
                reload_interval,
            })),
            (None, None) if client_ca.is_none() => Ok(None),
            (None, None) => bail!(
                "--external-api-tls-client-ca needs --external-api-tls-cert and \
                 --external-api-tls-key"
            ),
            _ => bail!("--external-api-tls-cert and --external-api-tls-key need each other"),
        }
    }
}

/// The raw bytes last loaded from the TLS files, used to detect rotation cheaply
/// (the files are small, so re-reading and comparing is fine).
#[derive(PartialEq, Eq)]
struct Fingerprint {
    cert: Vec<u8>,
    key: Vec<u8>,
    client_ca: Option<Vec<u8>>,
}

/// Shared TLS state: the current `ServerConfig` (swapped atomically on reload)
/// plus what's needed to rebuild it.
pub struct TlsState {
    config: RwLock<Arc<ServerConfig>>,
    fingerprint: RwLock<Fingerprint>,
    tls: TlsConfig,
    provider: Arc<CryptoProvider>,
    /// notified when the client trust anchors change
    client_ca_changed: watch::Sender<()>,
}

impl fmt::Debug for TlsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // never print the fingerprint — it holds raw private-key bytes
        f.debug_struct("TlsState")
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl TlsState {
    /// Load the TLS files and build the initial server config.
    pub fn load(tls: TlsConfig) -> Result<Arc<Self>> {
        let provider = Arc::new(crypto_provider());
        let (config, fingerprint) = build_config(&tls, read_fingerprint(&tls)?, &provider)?;
        info!(
            cert = %tls.cert.display(),
            mtls = tls.client_ca.is_some(),
            "management API TLS enabled"
        );
        Ok(Arc::new(Self {
            config: RwLock::new(config),
            fingerprint: RwLock::new(fingerprint),
            tls,
            provider,
            client_ca_changed: watch::Sender::new(()),
        }))
    }

    /// The current server config (cheap Arc clone).
    fn current(&self) -> Arc<ServerConfig> {
        self.config.read().clone()
    }

    /// Re-read the files; if any changed, rebuild and swap the config. Returns
    /// whether a reload happened. Errors leave the current config in place.
    fn reload_if_changed(&self) -> Result<bool> {
        let fingerprint = read_fingerprint(&self.tls)?;
        if *self.fingerprint.read() == fingerprint {
            return Ok(false);
        }
        let (config, fingerprint) = build_config(&self.tls, fingerprint, &self.provider)?;
        *self.config.write() = config;
        let old = std::mem::replace(&mut *self.fingerprint.write(), fingerprint);
        if old.client_ca != self.fingerprint.read().client_ca {
            self.client_ca_changed.send_replace(());
        }
        Ok(true)
    }

    /// The reload interval, floored at 1s so a misconfigured `0` can't busy-loop.
    fn interval(&self) -> Duration {
        self.tls.reload_interval.max(Duration::from_secs(1))
    }
}

/// Poll the TLS files periodically and hot-swap the config on rotation. Runs
/// until `shutdown` fires. Spawn under the API's shared cancellation token.
pub async fn reload_task(state: Arc<TlsState>, shutdown: tokio_util::sync::CancellationToken) {
    let interval = state.interval();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(interval) => match state.reload_if_changed() {
                Ok(true) => info!("reloaded management API TLS certificates"),
                Ok(false) => {}
                Err(err) => warn!(?err, "failed to reload TLS certificates; keeping current"),
            },
        }
    }
}

/// Per-connection info injected into each request's extensions: the peer
/// address and whether the client authenticated with a trusted certificate
/// (mTLS). Handlers reach it via the `ClientAuth` middleware.
#[derive(Clone, Debug)]
pub struct ConnData {
    /// remote peer address
    pub addr: SocketAddr,
    /// a trusted client certificate was presented and verified at the TLS layer
    pub mtls_authenticated: bool,
}

/// Serve the axum `Router` on `tcp` until `shutdown` fires, over TLS when `tls`
/// is set and in plaintext otherwise.
///
/// We run the accept loop ourselves rather than use `axum::serve`, which can
/// neither terminate TLS nor bound the number of connections: for each
/// connection we perform the rustls handshake with the current (hot-reloadable)
/// config, note whether a verified client certificate was presented, inject that
/// [`ConnData`] into the request extensions, and hand the connection to hyper. On
/// shutdown we stop accepting and let in-flight connections drain gracefully.
pub async fn serve(
    tcp: TcpListener,
    tls: Option<Arc<TlsState>>,
    app: axum::Router,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<()> {
    /// abort a stalled TLS handshake so slow-loris clients can't tie up a slot
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    /// bound concurrent connections so unfinished handshakes can't exhaust memory/FDs
    const MAX_CONNECTIONS: usize = 1024;
    /// and how many of them one address may have, so that it can't take them all
    const MAX_CONNECTIONS_PER_IP: usize = 128;
    /// how long to let in-flight connections drain after shutdown is requested
    const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
    /// pause after a failed accept (e.g. out of file descriptors)
    const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let per_ip = PerIp::default();
    let mut conns = tokio::task::JoinSet::new();

    loop {
        let (stream, addr) = tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = tcp.accept() => match accepted {
                Ok(conn) => conn,
                Err(err) => {
                    debug!(?err, "tcp accept failed");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            },
        };

        // acquire a slot; if we're at the cap, drop the connection rather than
        // queue unboundedly
        let permit = match Arc::clone(&limit).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                warn!(%addr, "connection limit reached; dropping connection");
                continue;
            }
        };

        let Some(per_ip_slot) = per_ip.acquire(addr.ip(), MAX_CONNECTIONS_PER_IP) else {
            debug!(%addr, "too many connections from this address; dropping connection");
            continue;
        };

        // subscribed before the config is read, so that no change is missed
        let acceptor = tls.as_ref().map(|tls| {
            let client_ca_changed = tls.client_ca_changed.subscribe();
            (TlsAcceptor::from(tls.current()), client_ca_changed)
        });
        let app = app.clone();
        let conn_shutdown = shutdown.clone();
        conns.spawn(async move {
            let _held = (permit, per_ip_slot); // for the connection's lifetime
            let expired = tokio::time::sleep(MAX_CONNECTION_AGE);
            let Some((acceptor, mut client_ca_changed)) = acceptor else {
                let conn_data = ConnData {
                    addr,
                    mtls_authenticated: false,
                };
                return serve_connection(stream, conn_data, app, conn_shutdown, expired).await;
            };
            let tls_stream =
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        debug!(?err, %addr, "tls handshake failed");
                        return;
                    }
                    Err(_) => {
                        debug!(%addr, "tls handshake timed out");
                        return;
                    }
                };
            let mtls_authenticated = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .is_some_and(|certs| !certs.is_empty());
            let conn_data = ConnData {
                addr,
                mtls_authenticated,
            };
            // whoever issued the certificate may no longer be trusted
            let expired = async move {
                tokio::select! {
                    _ = expired => {}
                    Ok(()) = client_ca_changed.changed(), if mtls_authenticated => {}
                }
            };
            serve_connection(tls_stream, conn_data, app, conn_shutdown, expired).await;
        });

        // reap finished connections so the JoinSet doesn't grow unbounded
        while conns.try_join_next().is_some() {}
    }

    // shutdown requested: give in-flight connections a bounded window to drain
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

/// Open connections by address.
#[derive(Clone, Default)]
struct PerIp(Arc<Mutex<HashMap<IpAddr, usize>>>);

impl PerIp {
    /// Count one more connection from `ip` until the slot is dropped, or `None`
    /// if there are `max` already.
    fn acquire(&self, ip: IpAddr, max: usize) -> Option<PerIpSlot> {
        // an IPv4 client of a dual-stack socket
        let ip = ip.to_canonical();
        let mut open = self.0.lock();
        let count = open.entry(ip).or_default();
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(PerIpSlot {
            ip,
            open: self.clone(),
        })
    }
}

struct PerIpSlot {
    ip: IpAddr,
    open: PerIp,
}

impl Drop for PerIpSlot {
    fn drop(&mut self) {
        let mut open = self.open.0.lock();
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// The requests in progress on a connection, and when that last changed.
struct Activity {
    requests: usize,
    since: Instant,
}

/// Counts a request in [`Activity`] while it is alive, whether it completes or
/// the client goes away.
struct InProgress(Arc<Mutex<Activity>>);

impl InProgress {
    fn new(activity: Arc<Mutex<Activity>>) -> Self {
        activity.lock().requests += 1;
        Self(activity)
    }
}

impl Drop for InProgress {
    fn drop(&mut self) {
        let mut activity = self.0.lock();
        activity.requests -= 1;
        activity.since = Instant::now();
    }
}

/// Wait until the connection has had no request in progress for `timeout`.
async fn idle(activity: &Mutex<Activity>, timeout: Duration) {
    loop {
        let wait = {
            let activity = activity.lock();
            if activity.requests > 0 {
                timeout
            } else {
                timeout.saturating_sub(activity.since.elapsed())
            }
        };
        if wait.is_zero() {
            return;
        }
        tokio::time::sleep(wait).await;
    }
}

/// Close a connection that has been idle this long, whatever the protocol and
/// also before the first byte, when hyper has no timeout yet.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Close any connection after this long. A client certificate is only checked
/// when a connection is made, and may expire.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(60 * 60);

/// Serve HTTP on one connection: stamp `conn_data` onto every request, then run
/// it through the shared `Router`. Once `expired` completes, no new requests are
/// taken.
async fn serve_connection<IO>(
    io: IO,
    conn_data: ConnData,
    app: axum::Router,
    shutdown: tokio_util::sync::CancellationToken,
    expired: impl Future<Output = ()>,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder;

    /// close a connection that doesn't deliver a request head in time
    const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
    /// how long an idle connection gets to close in an orderly way
    const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
    /// concurrent HTTP/2 requests per connection, each of which may buffer a body
    const MAX_HTTP2_STREAMS: u32 = 16;

    let addr = conn_data.addr;
    let activity = Arc::new(Mutex::new(Activity {
        requests: 0,
        since: Instant::now(),
    }));
    let requests = activity.clone();
    let hyper_service =
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(conn_data.clone());
            let app = app.clone();
            let in_progress = InProgress::new(requests.clone());
            async move {
                use tower::ServiceExt;
                let _in_progress = in_progress;
                app.oneshot(req).await
            }
        });

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_HTTP2_STREAMS);
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), hyper_service);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(err) = res {
                debug!(?err, %addr, "error serving connection");
            }
        }
        _ = idle(&activity, IDLE_TIMEOUT) => {
            debug!(%addr, "closing idle connection");
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, conn).await;
        }
        _ = expired => {
            debug!(%addr, "closing connection: too old, or its client CA was replaced");
            conn.as_mut().graceful_shutdown();
            // for the requests in progress
            let _ = tokio::time::timeout(IDLE_TIMEOUT, conn).await;
        }
        _ = shutdown.cancelled() => {
            // begin a graceful shutdown of this connection, then finish
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

/// The aws-lc-rs provider with an explicit key exchange list: ML-KEM-1024 (the
/// CNSA 2.0 parameter set) first, hybrid then pure, followed by the classical
/// groups for clients without it. The provider's default list has only
/// X25519MLKEM768, which is not CNSA 2.0.
fn crypto_provider() -> CryptoProvider {
    use aws_lc_rs::kx_group::{MLKEM1024, SECP256R1, SECP384R1, SECP384R1MLKEM1024, X25519};

    CryptoProvider {
        kx_groups: vec![SECP384R1MLKEM1024, MLKEM1024, SECP384R1, X25519, SECP256R1],
        ..aws_lc_rs::default_provider()
    }
}

/// Build a `ServerConfig` from an already-read `fingerprint` (the file bytes),
/// returning it with that fingerprint. Taking the bytes in avoids a second read
/// that could pair a freshly-rotated cert with a stale key.
fn build_config(
    tls: &TlsConfig,
    fingerprint: Fingerprint,
    provider: &Arc<CryptoProvider>,
) -> Result<(Arc<ServerConfig>, Fingerprint)> {
    let certs = load_certs(&fingerprint.cert)
        .with_context(|| format!("loading server certificate {}", tls.cert.display()))?;
    let key = load_key(&fingerprint.key)
        .with_context(|| format!("loading server key {}", tls.key.display()))?;

    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("no supported TLS protocol versions")?;

    let config = match &fingerprint.client_ca {
        Some(ca_bytes) => {
            let mut roots = RootCertStore::empty();
            for cert in load_certs(ca_bytes).with_context(|| {
                format!(
                    "loading client-cert trust anchors {}",
                    tls.client_ca.as_ref().unwrap().display()
                )
            })? {
                roots.add(cert).context("adding client-cert trust anchor")?;
            }
            let verifier_builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
            // mandatory vs optional mTLS. Mandatory: the client MUST present a
            // valid cert (used when a client-CA is set but no Bearer token, so
            // a certless client can't slip through). Optional: a presented cert
            // is verified, but a client may connect without one and use Bearer.
            let verifier = if tls.require_client_auth {
                verifier_builder.build()
            } else {
                verifier_builder.allow_unauthenticated().build()
            }
            .context("building client-cert verifier")?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .context("invalid server certificate/key")?
        }
        None => builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("invalid server certificate/key")?,
    };

    Ok((Arc::new(config), fingerprint))
}

/// Read the current bytes of the TLS files (the change-detection fingerprint).
fn read_fingerprint(tls: &TlsConfig) -> Result<Fingerprint> {
    Ok(Fingerprint {
        cert: read_file(&tls.cert)?,
        key: read_file(&tls.key)?,
        client_ca: tls.client_ca.as_deref().map(read_file).transpose()?,
    })
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

fn load_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    // rustls-pki-types' PEM support (via rustls) replaces the unmaintained
    // rustls-pemfile crate (RUSTSEC-2025-0134)
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in PEM");
    }
    Ok(certs)
}

fn load_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    // accepts PKCS#8, PKCS#1 (RSA) and SEC1 (EC) sections, like rustls-pemfile did
    match PrivateKeyDer::from_pem_slice(pem) {
        Ok(key) => Ok(key),
        Err(tokio_rustls::rustls::pki_types::pem::Error::NoItemsFound) => {
            Err(anyhow!("no private key found in PEM"))
        }
        Err(err) => Err(anyhow!(err)).context("parsing PEM private key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_tls_options_are_an_error() {
        let path = || Some(PathBuf::from("x.pem"));
        let config = |cert, key, ca| TlsConfig::from_options(cert, key, ca, Duration::ZERO);
        assert!(config(None, None, None).unwrap().is_none());
        assert!(config(path(), path(), None).unwrap().is_some());
        let mtls = config(path(), path(), path()).unwrap().unwrap();
        assert!(mtls.client_ca.is_some());
        for (cert, key, ca) in [
            (path(), None, None),
            (None, path(), None),
            (None, None, path()),
            (path(), None, path()),
            (None, path(), path()),
        ] {
            assert!(config(cert, key, ca).is_err());
        }
    }

    #[test]
    fn connections_per_address_are_limited() {
        let per_ip = PerIp::default();
        let (a, b): (IpAddr, IpAddr) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        let first = per_ip.acquire(a, 2).unwrap();
        let _second = per_ip.acquire(a, 2).unwrap();
        assert!(per_ip.acquire(a, 2).is_none());
        assert!(
            per_ip
                .acquire("::ffff:10.0.0.1".parse().unwrap(), 2)
                .is_none()
        );
        let other = per_ip.acquire(b, 2).unwrap();
        drop(first);
        assert!(per_ip.acquire(a, 2).is_some());
        drop(other);
        assert_eq!(per_ip.0.lock().len(), 1, "addresses are forgotten");
    }

    /// A connection without requests is closed, before and after its first one,
    /// but not while a request takes long.
    #[tokio::test(start_paused = true)]
    async fn idle_connections_are_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const SLOW: Duration = Duration::from_secs(300);
        let app = axum::Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .route(
                "/slow",
                axum::routing::get(|| async {
                    tokio::time::sleep(SLOW).await;
                    "done"
                }),
            );
        let connect = || {
            let (client, server) = tokio::io::duplex(4096);
            let conn_data = ConnData {
                addr: ([127, 0, 0, 1], 1).into(),
                mtls_authenticated: false,
            };
            tokio::spawn(serve_connection(
                server,
                conn_data,
                app.clone(),
                tokio_util::sync::CancellationToken::new(),
                tokio::time::sleep(MAX_CONNECTION_AGE),
            ));
            client
        };
        for (request, at_least, expected) in [
            ("", Duration::from_secs(30), ""),
            ("GET / HTTP/1.1\r\nhost: a\r\n\r\n", Duration::ZERO, "ok"),
            ("GET /slow HTTP/1.1\r\nhost: a\r\n\r\n", SLOW, "done"),
            // the HTTP/2 preface, then silence
            (
                "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
                IDLE_TIMEOUT,
                "",
            ),
        ] {
            let mut client = connect();
            let start = Instant::now();
            client.write_all(request.as_bytes()).await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            let open = start.elapsed();
            assert!(open >= at_least, "{request:?} closed after {open:?}");
            assert!(open < SLOW + 2 * IDLE_TIMEOUT, "{request:?} open {open:?}");
            assert!(String::from_utf8_lossy(&received).ends_with(expected) || expected.is_empty());
        }

        // one that is never idle is closed in the end
        let mut client = connect();
        let start = Instant::now();
        let mut buf = [0; 1024];
        loop {
            // fails once the server has closed the connection
            let sent = client.write_all(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
            if sent.is_err() || !matches!(client.read(&mut buf).await, Ok(1..)) {
                break;
            }
            tokio::time::sleep(IDLE_TIMEOUT / 2).await;
        }
        let open = start.elapsed();
        assert!(open >= MAX_CONNECTION_AGE && open < MAX_CONNECTION_AGE + IDLE_TIMEOUT);
    }
    use tokio_rustls::{
        TlsConnector,
        rustls::{
            ClientConfig, NamedGroup, crypto::SupportedKxGroup, pki_types::ServerName, version,
        },
    };

    /// Handshake against `build_config` with a client offering only `groups`,
    /// and return the key exchange group the two sides negotiated.
    async fn negotiate(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static tokio_rustls::rustls::SupportedProtocolVersion],
    ) -> Result<NamedGroup> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let tls = TlsConfig {
            cert: "cert.pem".into(),
            key: "key.pem".into(),
            client_ca: None,
            require_client_auth: false,
            reload_interval: Duration::from_secs(60),
        };
        let fingerprint = Fingerprint {
            cert: cert.cert.pem().into_bytes(),
            key: cert.signing_key.serialize_pem().into_bytes(),
            client_ca: None,
        };
        let (server, _) = build_config(&tls, fingerprint, &Arc::new(crypto_provider()))?;

        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let client = ClientConfig::builder_with_provider(Arc::new(CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        }))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = TlsConnector::from(Arc::new(client));
        let (client, server) = tokio::join!(
            connector.connect(ServerName::try_from("localhost")?, client_io),
            TlsAcceptor::from(server).accept(server_io),
        );
        client?;
        let server = server?;
        let group = server
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .context("no key exchange group negotiated")?;
        Ok(group.name())
    }

    #[tokio::test]
    async fn test_prefers_ml_kem_1024() -> Result<()> {
        use aws_lc_rs::kx_group::*;

        // the server's preference wins over the client's order
        assert_eq!(
            negotiate(vec![X25519, SECP384R1MLKEM1024], &[&version::TLS13]).await?,
            NamedGroup::secp384r1MLKEM1024
        );
        assert_eq!(
            negotiate(vec![X25519, MLKEM1024], &[&version::TLS13]).await?,
            NamedGroup::MLKEM1024
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_classical_clients_still_connect() -> Result<()> {
        use aws_lc_rs::kx_group::*;

        // offers the hybrid the server does not accept, then falls back
        assert_eq!(
            negotiate(vec![X25519MLKEM768, X25519], &[&version::TLS13]).await?,
            NamedGroup::X25519
        );
        assert_eq!(
            negotiate(vec![SECP256R1], &[&version::TLS12]).await?,
            NamedGroup::secp256r1
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_rejects_ml_kem_768_only_client() {
        use aws_lc_rs::kx_group::*;

        assert!(
            negotiate(vec![X25519MLKEM768], &[&version::TLS13])
                .await
                .is_err()
        );
    }
}
