//! Shared bootstrap for the split dora services.
//!
//! `dora` used to be a single process that ran the v4 server, the v6 server, and
//! the management API together. It is now three separate binaries (`dora-v4`,
//! `dora-v6`, `dora-api`) plus a `dora-migrate` job. Everything those binaries have in
//! common — building the tokio runtime, connecting to Postgres, warm-loading the
//! runtime reservations, and the shutdown plumbing — lives here so each service's
//! `main` only has to wire its own role on top.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use config::{DhcpConfig, reservations::RuntimeReservations};
use dora_core::{
    config::cli,
    mode::{ServerMode, SharedMode},
    tokio::{self, runtime::Builder, signal, task::JoinHandle},
    tracing::*,
};
use ip_manager::{IpManager, Storage};
use tokio_util::sync::CancellationToken;

/// State shared by every service: the parsed DHCP config, the IP manager backed
/// by the storage backend `S`, the API-managed server mode, the API-managed
/// runtime reservations, and the process-wide cancellation token.
///
/// In the split deployment `mode` and `reservations` are per-process — the API
/// process mutating them no longer reaches the v4/v6 datapaths in memory; the
/// datapaths coordinate through the database (reservations are DB-backed and
/// warm-loaded below). Each service still constructs both so the shared plugin
/// and API code keeps its existing shape. A single-process deployment
/// (`dora-embedded`) hands the same handles to every role, so there the API's
/// writes are visible to the datapath immediately.
pub struct Shared<S: Storage> {
    pub dhcp_cfg: Arc<DhcpConfig>,
    pub ip_mgr: Arc<IpManager<S>>,
    pub mode: SharedMode,
    pub reservations: RuntimeReservations,
    pub token: CancellationToken,
}

/// Build the multi-threaded tokio runtime the way every service wants it: named
/// worker threads, all IO/time drivers enabled, and the configured worker-thread
/// count (defaulting to the number of logical CPUs when unset).
pub fn build_runtime(config: &cli::Config) -> Result<tokio::runtime::Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.thread_name(&config.thread_name).enable_all();
    if let Some(num) = config.threads {
        builder.worker_threads(num);
    }
    Ok(builder.build()?)
}

/// Parse and validate `DATABASE_URL` for the Postgres-backed split services.
/// A `redb://` URL is a configuration error here: that store is single-process
/// and served by `dora-embedded`.
#[cfg(feature = "postgres")]
pub fn postgres_url(config: &cli::Config) -> Result<String> {
    use anyhow::Context;
    use ip_manager::url::StorageUrl;

    let url: StorageUrl = config
        .database_url
        .parse()
        .context("invalid DATABASE_URL / --database-url")?;
    url.into_postgres().map_err(Into::into)
}

/// The Postgres startup used by `dora-v4` / `dora-v6` / `dora-api`: validate
/// the URL, connect **without** migrating (the run-once `dora-migrate` job
/// owns the schema, so replicas never race on migrations — see
/// [`PostgresDb::connect`](ip_manager::postgres::PostgresDb::connect)), then
/// [`bootstrap_with`].
#[cfg(feature = "postgres")]
pub async fn bootstrap(config: &cli::Config) -> Result<Shared<ip_manager::postgres::PostgresDb>> {
    use anyhow::Context;
    use ip_manager::postgres::PostgresDb;

    let database_url = postgres_url(config)?;
    info!(
        database_url = %ip_manager::url::redact_url(&database_url),
        "connecting to database"
    );
    let store = PostgresDb::connect(database_url)
        .await
        .context("failed to connect to the database")?;
    bootstrap_with(config, store).await
}

/// The role- and backend-agnostic startup shared by every service: publish
/// `DORA_ID` for the plugins, parse the DHCP config, wrap `store` in an
/// [`IpManager`], and warm-load the server mode and runtime reservations from
/// storage into the in-memory handles.
pub async fn bootstrap_with<S: Storage>(config: &cli::Config, store: S) -> Result<Shared<S>> {
    let dora_id = config.dora_id.clone();
    info!(?dora_id, "using id");
    // setting DORA_ID for other plugins
    // TODO: Audit that the environment access only happens in single-threaded code.
    unsafe { std::env::set_var("DORA_ID", &dora_id) };

    debug!("parsing DHCP config");
    let dhcp_cfg = Arc::new(DhcpConfig::parse(&config.config_path)?);
    let ip_mgr = Arc::new(IpManager::new(store)?);
    // shared server mode: the management API sets it (maintenance / drain /
    // shutdown) and the DHCP datapath reads it to decide whether to answer. In
    // the split deployment the API is a separate process, so the mode is durably
    // stored in the database; warm the in-memory handle from there on startup and
    // keep it converged via `spawn_state_refresher`.
    let mode = SharedMode::new(ServerMode::Normal);
    match ip_mgr.get_server_mode().await {
        Ok(Some(s)) => {
            let m = ServerMode::from_db_str(&s);
            info!(?m, "loaded server mode from database");
            mode.set(m);
        }
        Ok(None) => {}
        Err(err) => warn!(?err, "failed to load server mode; defaulting to normal"),
    }
    // shared runtime (API-managed) reservations: the management API mutates them
    // (and persists them) and the DHCP datapath reads them, overriding config
    // reservations and the pool. Warm the in-memory store from the database.
    let reservations = RuntimeReservations::new();
    if let Err(err) = ip_mgr.load_reservations(&reservations).await {
        error!(?err, "failed to load runtime reservations from database");
    }

    Ok(Shared {
        dhcp_cfg,
        ip_mgr,
        mode,
        reservations,
        token: CancellationToken::new(),
    })
}

/// How often the services re-read the API-managed state (mode + runtime
/// reservations) from the database into their in-memory handles.
const STATE_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Spawn a background task that keeps a service's in-memory state converged with
/// the database, so changes made through the management API (a separate process,
/// possibly with several replicas) take effect without a restart. Every [`STATE_REFRESH_INTERVAL`] it
/// re-reads the server mode and the runtime reservations. Stops when the shared
/// token is cancelled.
pub fn spawn_state_refresher<S: Storage>(shared: &Shared<S>) -> JoinHandle<()> {
    let ip_mgr = Arc::clone(&shared.ip_mgr);
    let mode = shared.mode.clone();
    let reservations = shared.reservations.clone();
    let token = shared.token.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(STATE_REFRESH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stored = mode.get();
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = ticker.tick() => {
                    match ip_mgr.get_server_mode().await {
                        // a shutdown of this process is final and only known here
                        // (the database says "drain"), see the API's `shutdown`
                        Ok(Some(_)) if mode.get() == ServerMode::ShuttingDown
                            && stored != ServerMode::ShuttingDown => {}
                        Ok(Some(s)) => {
                            stored = ServerMode::from_db_str(&s);
                            mode.set(stored);
                        }
                        Ok(None) => {}
                        Err(err) => warn!(?err, "server mode refresh failed"),
                    }
                    if let Err(err) = ip_mgr.load_reservations(&reservations).await {
                        error!(?err, "failed to load runtime reservations from database");
                    }
                }
            }
        }
    })
}

/// Run a service to its end on a worker thread, logging why it stopped. An error
/// must reach the caller of `main`: a supervisor such as systemd only restarts a
/// service that failed.
pub async fn run<F>(service: F) -> Result<()>
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let result = flatten(tokio::spawn(service)).await;
    match &result {
        Ok(()) => debug!("exiting..."),
        Err(err) => error!(?err, "exited with error"),
    }
    result
}

/// Resolve on either Ctrl-C or a cancellation of the shared token (e.g. another
/// service's shutdown). A DHCP server task waits on this rather than the token
/// directly so a local Ctrl-C also propagates out to the rest of the system.
pub async fn shutdown_signal(token: CancellationToken) -> Result<()> {
    tokio::select! {
        ret = signal::ctrl_c() => {
            // propagate the Ctrl-C to the rest of the system
            token.cancel();
            ret.map_err(|err| anyhow!(err))
        }
        _ = token.cancelled() => Ok(()),
    }
}

/// Flatten a `JoinHandle<Result<T>>` into a `Result<T>`, turning a join error
/// (panic / cancellation) into an `anyhow` error.
pub async fn flatten<T>(handle: JoinHandle<Result<T, anyhow::Error>>) -> Result<T, anyhow::Error> {
    match handle.await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(err)) => Err(err),
        Err(err) => Err(anyhow!(err)),
    }
}
