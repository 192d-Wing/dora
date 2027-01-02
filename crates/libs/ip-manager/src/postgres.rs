use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Instant, SystemTime},
};

use async_trait::async_trait;
use sqlx::{
    AssertSqlSafe, ConnectOptions, Connection, PgConnection, Postgres,
    postgres::{PgConnectOptions, PgPool},
};
use tracing::debug;

use crate::{
    ClientInfo, ConfigCandidateRecord, DnsRecord, IpState, OperationRecord, OperationStatus,
    RuntimeReservationRecord, State, Storage, delegated_len,
};

#[derive(Debug)]
pub struct PostgresDb {
    inner: PgPool,
    clock: Arc<DbClock>,
}

/// How far the database's clock is ahead of ours, in seconds.
///
/// Every server decides on its own when a lease has expired. By its own clock,
/// one that runs fast would give away leases other servers consider valid, so
/// expiry times are stored and compared in the database's time.
#[derive(Debug)]
struct DbClock {
    offset: AtomicI64,
    epoch: Instant,
    /// when to compare the clocks next, in seconds since `epoch`
    next_check: AtomicU64,
}

impl DbClock {
    const CHECK_INTERVAL: u64 = 60;
    /// Timestamps have a resolution of a second, so clocks that agree can
    /// still seem to be one apart.
    const TOLERANCE: i64 = 1;

    fn new() -> Self {
        Self {
            offset: AtomicI64::new(0),
            epoch: Instant::now(),
            next_check: AtomicU64::new(0),
        }
    }

    fn set(&self, offset: i64) {
        let offset = if offset.abs() <= Self::TOLERANCE {
            0
        } else {
            offset
        };
        let old = self.offset.swap(offset, Ordering::Relaxed);
        if offset != 0 && old.abs_diff(offset) > Self::TOLERANCE as u64 {
            tracing::warn!(
                seconds = -offset,
                "the clock of this host is ahead of the database's by this much (behind if \
                 negative); using the database's for leases"
            );
        }
    }

    /// Compare the clocks if that is due. Keeps the last offset on failure.
    async fn check(&self, pool: &PgPool) {
        let elapsed = self.epoch.elapsed().as_secs();
        let due = self.next_check.load(Ordering::Relaxed);
        if elapsed < due
            || self
                .next_check
                .compare_exchange(
                    due,
                    elapsed + Self::CHECK_INTERVAL,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return;
        }
        let before = util::systime_epoch(SystemTime::now());
        match sqlx::query_scalar::<_, i64>(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::BIGINT",
        )
        .fetch_one(pool)
        .await
        {
            Ok(theirs) => {
                let after = util::systime_epoch(SystemTime::now());
                // the answer is from some time in between
                self.set(theirs - theirs.clamp(before.min(after), after));
            }
            Err(err) => debug!(?err, "failed to read the database's clock"),
        }
    }
}

impl Clone for PostgresDb {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            clock: self.clock.clone(),
        }
    }
}

/// Whether traffic to the server stays on this host or is protected by TLS with
/// a verified server name. The default (`prefer`) silently falls back to
/// plaintext, and `require` accepts any certificate.
fn link_is_protected(opts: &PgConnectOptions) -> bool {
    let host = opts.get_host();
    matches!(opts.get_ssl_mode(), sqlx::postgres::PgSslMode::VerifyFull)
        || opts.get_socket().is_some()
        || host.starts_with('/')
        || host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl PostgresDb {
    /// Connect a pool to `uri` **without** running migrations.
    ///
    /// In the split-service deployment the schema is owned by the run-once
    /// `dora-migrate` job, not by the servers: having every v4/v6/api process
    /// race to migrate the shared database on boot is exactly what we want to
    /// avoid. Services call this; the migrator (and unit tests) call
    /// [`PostgresDb::migrate`] / [`PostgresDb::new`].
    pub async fn connect(uri: impl AsRef<str>) -> Result<Self, sqlx::Error> {
        // log queries at trace level so we don't get a bloated log on `info`
        // (sqlx 0.7+: ConnectOptions setters consume and return Self)
        let opts = PgConnectOptions::from_str(uri.as_ref())?
            .log_statements(tracing::log::LevelFilter::Trace);
        if !link_is_protected(&opts) {
            tracing::warn!(
                host = opts.get_host(),
                "the connection to PostgreSQL is not authenticated: the password and lease \
                 data can be read or changed on the network. Set \
                 `?sslmode=verify-full&sslrootcert=/path/to/ca.crt` in DATABASE_URL"
            );
        }

        Ok(Self::from_pool(PgPool::connect_with(opts).await?).await)
    }

    /// Connect a pool to `uri` and run the embedded migrations against it.
    ///
    /// Kept for in-process users that own their database (e.g. unit tests). The
    /// split services use [`PostgresDb::connect`] instead and rely on the
    /// `dora-migrate` job having already applied the schema.
    pub async fn new(uri: impl AsRef<str>) -> Result<Self, sqlx::Error> {
        let db = Self::connect(uri).await?;
        sqlx::migrate!("../../../migrations").run(&db.inner).await?;
        Ok(db)
    }

    /// Run the embedded migrations against `uri` and return.
    ///
    /// This is the entry point for the run-once `dora-migrate` binary: it
    /// connects, applies any pending migrations, and drops the pool. Idempotent
    /// — re-running against an up-to-date database is a no-op.
    pub async fn migrate(uri: impl AsRef<str>) -> Result<(), sqlx::Error> {
        let db = Self::connect(uri).await?;
        sqlx::migrate!("../../../migrations").run(&db.inner).await?;
        Ok(())
    }

    /// Create an isolated Postgres database for a single test/dev run.
    ///
    /// In-memory SQLite is gone, so each test needs its own database. This
    /// reads an admin/base URL from `DATABASE_URL` (defaulting to the local
    /// dev DB), connects to it, and issues `CREATE DATABASE dora_test_<pid>_<n>`
    /// where `n` comes from a process-wide atomic counter. That yields a unique
    /// database name without pulling in rand/uuid. It then builds a fresh URL
    /// pointing at that database, connects a pool, and runs migrations.
    ///
    /// NOTE: `CREATE DATABASE` cannot run inside a transaction, so it is issued
    /// on a plain pooled connection (sqlx does not wrap bare `execute` in a
    /// transaction).
    #[doc(hidden)]
    pub async fn new_test() -> Result<Self, sqlx::Error> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let base_url = admin_base_url();

        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let db_name = format!("dora_test_{}_{}", std::process::id(), n);

        // create the fresh test database (serialized cluster-wide, see helper)
        create_database(&db_name, false).await?;

        // build a new URL pointing at the fresh database by swapping the path
        // segment (the part after the last '/', before any query string)
        let test_url = swap_db_name(&base_url, &db_name);

        let opts =
            PgConnectOptions::from_str(&test_url)?.log_statements(tracing::log::LevelFilter::Trace);
        let inner = PgPool::connect_with(opts).await?;
        sqlx::migrate!("../../../migrations").run(&inner).await?;
        Ok(Self::from_pool(inner).await)
    }

    /// From now on every call on this store and its clones fails.
    #[doc(hidden)]
    pub async fn fail_for_test(&self) {
        self.inner.close().await;
    }

    /// From now on no IPv4 lease can be added, for another reason than that there
    /// is one already.
    #[cfg(test)]
    pub(crate) async fn fail_inserts_for_test(&self) {
        sqlx::query("ALTER TABLE leases ADD CONSTRAINT no_more CHECK (FALSE) NOT VALID")
            .execute(&self.inner)
            .await
            .expect("add a constraint");
    }

    async fn from_pool(inner: PgPool) -> Self {
        let clock = Arc::new(DbClock::new());
        clock.check(&inner).await;
        Self { inner, clock }
    }

    /// The current time by the database's clock.
    async fn now(&self) -> i64 {
        self.clock.check(&self.inner).await;
        self.stored(SystemTime::now())
    }

    /// A time of ours as stored in the lease tables.
    fn stored(&self, time: SystemTime) -> i64 {
        util::systime_epoch(time).saturating_add(self.clock.offset.load(Ordering::Relaxed))
    }

    /// The reverse of [`PostgresDb::stored`], for an entry read from there.
    fn local_info(&self, mut info: ClientInfo) -> ClientInfo {
        let offset = self.clock.offset.load(Ordering::Relaxed);
        if offset != 0 {
            let expires_at = util::systime_epoch(info.expires_at).saturating_sub(offset);
            info.expires_at = util::to_systime(expires_at.max(0));
        }
        info
    }

    fn local(&self, state: State) -> State {
        match state {
            State::Reserved(info) => State::Reserved(self.local_info(info)),
            State::Leased(info) => State::Leased(self.local_info(info)),
            State::Probated(info) => State::Probated(self.local_info(info)),
        }
    }
}

/// Create a fresh, empty database named `db_name` for out-of-process integration
/// tests: the dora binary is spawned as a separate process and connects to this
/// database by URL, so a caller cannot use [`PostgresDb::new_test`] (which hands
/// back a live pool). Any pre-existing database of that name is dropped first
/// (`WITH (FORCE)` evicts a lingering connection from a killed prior run) so each
/// test starts clean. Uses the admin/base `DATABASE_URL` (defaulting to the local
/// dev DB). Migrations are run by the spawned dora process on startup, not here.
#[doc(hidden)]
pub async fn create_test_database(db_name: &str) -> Result<(), sqlx::Error> {
    create_database(db_name, true).await
}

/// Create database `db_name` (optionally dropping any prior one first), on a
/// single admin connection holding a cluster-wide advisory lock.
///
/// An identifier can't be a bind parameter, so `db_name` becomes part of the SQL:
/// it must come from test code, never from input.
///
/// `CREATE DATABASE` copies `template1`, and two of them running at once can
/// transiently fail with SQLSTATE 55006 ("source database ... is being accessed
/// by other users"). Parallel test processes each provision their own database,
/// so we serialize the operation with `pg_advisory_lock` on a fixed key: Postgres
/// itself queues concurrent callers server-side (no client-side polling). The
/// session lock is released automatically when the connection closes.
///
/// Uses a single [`PgConnection`] (not a pool) so the lock and the `CREATE` run
/// on the same session — a pool could route them to different connections and
/// the lock would not apply. Neither statement may run inside a transaction.
async fn create_database(db_name: &str, drop_first: bool) -> Result<(), sqlx::Error> {
    // arbitrary fixed key shared by all callers; "dora" in hex
    const CREATE_DB_LOCK: i64 = 0x646f_7261;
    let mut admin = PgConnection::connect(&admin_base_url()).await?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(CREATE_DB_LOCK)
        .execute(&mut admin)
        .await?;
    if drop_first {
        sqlx::query(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"
        )))
        .execute(&mut admin)
        .await?;
    }
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
        .execute(&mut admin)
        .await?;
    // closing the session releases the advisory lock
    admin.close().await?;
    Ok(())
}

/// Drop a database created by [`create_test_database`]. Best-effort cleanup.
#[doc(hidden)]
pub async fn drop_test_database(db_name: &str) -> Result<(), sqlx::Error> {
    let admin = PgPool::connect(&admin_base_url()).await?;
    sqlx::query(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await?;
    admin.close().await;
    Ok(())
}

/// The admin/base connection URL used to create and drop transient test
/// databases, from `DATABASE_URL` or the local dev default.
fn admin_base_url() -> String {
    std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://dora:dora@localhost/dora".to_string())
}

/// Replace the database-name path segment of a Postgres connection URL,
/// preserving any query string.
fn swap_db_name(url: &str, db_name: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (url, None),
    };
    let prefix = match base.rfind('/') {
        Some(idx) => &base[..=idx],
        None => base,
    };
    match query {
        Some(q) => format!("{prefix}{db_name}?{q}"),
        None => format!("{prefix}{db_name}"),
    }
}

#[async_trait]
impl Storage for PostgresDb {
    // TODO: consider alternate error type
    type Error = sqlx::Error;

    /// find the IP in the range where client_id matches, or else the one that
    /// expired first, and update it with the new client_id & expiry & state
    /// NOTE: always sets probation = false
    async fn next_expired(
        &self,
        range: RangeInclusive<IpAddr>,
        exclusions: &HashSet<IpAddr>,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<Option<IpAddr>, Self::Error> {
        let excluded = exclusions.iter().filter(|ip| range.contains(*ip));
        match (*range.start(), *range.end(), network) {
            (IpAddr::V4(start), IpAddr::V4(end), IpAddr::V4(_network)) => {
                let start_ip = u32::from(start) as i64;
                let end_ip = u32::from(end) as i64;
                let now = self.now().await;
                let (leased, _probate) = state.unwrap_or(IpState::Reserve).into();

                Ok(util::update_next_expired(
                    &self.inner,
                    now,
                    id,
                    start_ip,
                    end_ip,
                    &excluded.map(|ip| util::to_i64(*ip)).collect::<Vec<_>>(),
                    self.stored(expires_at),
                    leased,
                )
                .await?)
            }
            (IpAddr::V6(start), IpAddr::V6(end), IpAddr::V6(_network)) => {
                let now = self.now().await;
                let (leased, _probate) = state.unwrap_or(IpState::Reserve).into();
                Ok(util_v6::update_next_expired(
                    &self.inner,
                    now,
                    id,
                    &util_v6::to_bytes(start),
                    &util_v6::to_bytes(end),
                    &excluded
                        .filter_map(|ip| match ip {
                            IpAddr::V6(ip) => Some(util_v6::to_bytes(*ip).to_vec()),
                            IpAddr::V4(_) => None,
                        })
                        .collect::<Vec<_>>(),
                    self.stored(expires_at),
                    leased,
                )
                .await?)
            }
            _ => panic!("mixed v4/v6 address families in next_expired"),
        }
    }

    /// find next available IP in the range and insert an entry for this id
    async fn insert_max_in_range(
        &self,
        range: RangeInclusive<IpAddr>,
        exclusions: &HashSet<IpAddr>,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<Option<IpAddr>, Self::Error> {
        // a different Error type here would let us remove Option
        // Option is currently doing work as the method to say "can't find an IP in the range",
        // this should probably be an error variant
        match (*range.start(), *range.end(), network) {
            (IpAddr::V4(start), IpAddr::V4(end), IpAddr::V4(network)) => {
                let start_ip = u32::from(start) as i64;
                let end_ip = u32::from(end) as i64;
                // allocation needed for future
                let id = id.to_vec();

                debug!("no expired entries, finding start of range");
                // TRANSACTION START
                let mut conn = self.inner.begin().await?;
                util::lock_allocation(&mut conn, start_ip).await?;
                // we only use this IP to find what the next available should be
                let ip = match util::max_in_range(&mut *conn, start_ip, end_ip).await? {
                    Some(State::Leased(cur) | State::Reserved(cur) | State::Probated(cur)) => {
                        let start = cur.ip;
                        let end = *range.end();
                        debug!(?start, "get next IP starting from");
                        match util::inc_ip(start, end, exclusions) {
                            Some(ip) => Some(ip),
                            // the last address is taken; look for a gap below it
                            None => {
                                util::lowest_gap(&mut conn, *range.start(), end, exclusions).await?
                            }
                        }
                    }
                    None => {
                        debug!(start = ?range.start(), "using start of range");
                        // range is empty; use the first non-excluded address
                        util::first_available(*range.start(), *range.end(), exclusions)
                    }
                };
                if let Some(IpAddr::V4(v4_ip)) = ip {
                    util::insert(
                        &mut *conn,
                        u32::from(v4_ip) as i64,
                        u32::from(network) as i64,
                        &id,
                        self.stored(expires_at),
                        state.map(|s| s.into()),
                    )
                    .await?;
                    // TRANSACTION COMMIT
                    conn.commit().await?;
                    Ok(ip)
                } else {
                    debug!("unable to find start of range");
                    // TRANSACTION ROLLBACK
                    conn.rollback().await?;
                    Ok(None)
                }
            }
            (IpAddr::V6(start), IpAddr::V6(end), IpAddr::V6(network)) => {
                let id = id.to_vec();
                debug!("no expired v6 entries, finding start of range");
                let mut conn = self.inner.begin().await?;
                let key = u128::from(start);
                util::lock_allocation(&mut conn, (key ^ (key >> 64)) as i64).await?;
                // find the highest allocated address in the range, then step to the
                // next available one; if the range is empty, use its start
                let ip = match util_v6::max_in_range(
                    &mut *conn,
                    &util_v6::to_bytes(start),
                    &util_v6::to_bytes(end),
                )
                .await?
                {
                    Some(State::Leased(cur) | State::Reserved(cur) | State::Probated(cur)) => {
                        match util_v6::inc_ip(cur.ip, IpAddr::V6(end), exclusions) {
                            Some(ip) => Some(ip),
                            // the last address is taken; look for a gap below it
                            None => util_v6::lowest_gap(&mut conn, start, end, exclusions).await?,
                        }
                    }
                    // range is empty; use the first non-excluded address
                    None => util::first_available(*range.start(), *range.end(), exclusions),
                };
                if let Some(IpAddr::V6(v6_ip)) = ip {
                    util_v6::insert(
                        &mut *conn,
                        &util_v6::to_bytes(v6_ip),
                        &util_v6::to_bytes(network),
                        &id,
                        self.stored(expires_at),
                        state.map(|s| s.into()),
                    )
                    .await?;
                    conn.commit().await?;
                    Ok(ip)
                } else {
                    debug!("unable to find start of v6 range");
                    conn.rollback().await?;
                    Ok(None)
                }
            }
            _ => panic!("mixed v4/v6 address families in insert_max_in_range"),
        }
    }

    async fn update_expired(
        &self,
        ip: IpAddr,
        state: Option<IpState>,
        id: &[u8],
        expires_at: SystemTime,
    ) -> Result<bool, Self::Error> {
        let (lease, probation) = state.unwrap_or(IpState::Reserve).into();
        match ip {
            IpAddr::V4(ip) => Ok(util::update_expired(
                &self.inner,
                u32::from(ip) as i64,
                id,
                self.stored(expires_at),
                self.now().await,
                lease,
                probation,
            )
            .await?
            .is_some()),
            IpAddr::V6(ip) => Ok(util_v6::update_expired(
                &self.inner,
                &util_v6::to_bytes(ip),
                id,
                self.stored(expires_at),
                self.now().await,
                lease,
                probation,
            )
            .await?
            .is_some()),
        }
    }

    async fn update_unexpired(
        &self,
        ip: IpAddr,
        state: IpState,
        id: &[u8],
        expires_at: SystemTime,
        new_id: Option<&[u8]>,
    ) -> Result<Option<IpAddr>, Self::Error> {
        let (lease, probation) = state.into();
        match ip {
            IpAddr::V4(ip) => {
                util::update_unexpired(
                    &self.inner,
                    u32::from(ip) as i64,
                    id,
                    self.stored(expires_at),
                    self.now().await,
                    lease,
                    probation,
                    new_id,
                )
                .await
            }
            IpAddr::V6(ip) => {
                util_v6::update_unexpired(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    id,
                    self.stored(expires_at),
                    self.now().await,
                    lease,
                    probation,
                    new_id,
                )
                .await
            }
        }
    }

    async fn update_ip(
        &self,
        ip: IpAddr,
        state: IpState,
        id: Option<&[u8]>,
        expires_at: SystemTime,
    ) -> Result<Option<State>, Self::Error> {
        let (lease, probation) = state.into();
        let state = match ip {
            IpAddr::V4(ip) => {
                util::update_ip(
                    &self.inner,
                    u32::from(ip) as i64,
                    id,
                    self.stored(expires_at),
                    lease,
                    probation,
                )
                .await?
            }
            IpAddr::V6(ip) => {
                util_v6::update_ip(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    id,
                    self.stored(expires_at),
                    lease,
                    probation,
                )
                .await?
            }
        };
        Ok(state.map(|state| self.local(state)))
    }

    async fn insert(
        &self,
        ip: IpAddr,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<(), Self::Error> {
        match (ip, network) {
            (IpAddr::V4(ip), IpAddr::V4(network)) => {
                let ip = u32::from(ip) as i64;
                let network = u32::from(network) as i64;
                let expires_at = self.stored(expires_at);
                let state = state.map(|s| s.into());
                util::insert(&self.inner, ip, network, id, expires_at, state).await
            }
            (IpAddr::V6(ip), IpAddr::V6(network)) => {
                util_v6::insert(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    &util_v6::to_bytes(network),
                    id,
                    self.stored(expires_at),
                    state.map(|s| s.into()),
                )
                .await
            }
            _ => panic!("mixed v4/v6 address families in insert"),
        }
    }

    async fn get(&self, ip: IpAddr) -> Result<Option<State>, Self::Error> {
        let state = match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip) as i64;
                util::find(&self.inner, ip).await?
            }
            IpAddr::V6(ip) => util_v6::find(&self.inner, &util_v6::to_bytes(ip)).await?,
        };
        Ok(state.map(|state| self.local(state)))
    }

    async fn get_id(&self, id: &[u8]) -> Result<Option<IpAddr>, Self::Error> {
        util::find_by_id(&self.inner, id, self.now().await).await
    }

    async fn held_v6(&self, id: &[u8]) -> Result<Vec<State>, Self::Error> {
        let held = util_v6::held(&self.inner, id, false, self.now().await).await?;
        Ok(held.into_iter().map(|state| self.local(state)).collect())
    }

    async fn get_pd(&self, prefix: IpAddr, prefix_len: u8) -> Result<Option<State>, Self::Error> {
        match prefix {
            IpAddr::V6(ip) => {
                let state =
                    util_v6::find_pd(&self.inner, &util_v6::to_bytes(ip), prefix_len as i64)
                        .await?;
                Ok(state.map(|state| self.local(state)))
            }
            IpAddr::V4(_) => Ok(None),
        }
    }

    async fn upsert_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<(), Self::Error> {
        match (prefix, network) {
            (IpAddr::V6(ip), IpAddr::V6(net)) => {
                util_v6::upsert_pd(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    prefix_len as i64,
                    &util_v6::to_bytes(net),
                    id,
                    self.stored(expires_at),
                    state.map(|s| s.into()),
                )
                .await
            }
            // IA_PD is v6-only; a mismatched family is a no-op (like the other
            // v6 arms returning Ok(None)) rather than a panic
            _ => Ok(()),
        }
    }

    async fn claim_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<bool, Self::Error> {
        match (prefix, network) {
            (IpAddr::V6(ip), IpAddr::V6(net)) => {
                util_v6::claim_pd(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    prefix_len as i64,
                    &util_v6::to_bytes(net),
                    id,
                    self.stored(expires_at),
                    self.now().await,
                    state.map(|s| s.into()),
                )
                .await
            }
            // IA_PD is v6-only; a mismatched family can never be claimed
            _ => Ok(false),
        }
    }

    async fn taken_pds(
        &self,
        range: RangeInclusive<Ipv6Addr>,
        prefix_len: u8,
        id: &[u8],
        limit: usize,
    ) -> Result<Vec<Ipv6Addr>, Self::Error> {
        let addrs: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT addr FROM leases_v6 \
             WHERE prefix_len = $1 AND addr >= $2 AND addr <= $3 \
               AND expires_at >= $4 AND client_id IS DISTINCT FROM $5 \
             ORDER BY addr LIMIT $6",
        )
        .bind(prefix_len as i64)
        .bind(util_v6::to_bytes(*range.start()).to_vec())
        .bind(util_v6::to_bytes(*range.end()).to_vec())
        .bind(self.now().await)
        .bind(id)
        .bind(limit as i64)
        .fetch_all(&self.inner)
        .await?;
        Ok(addrs
            .iter()
            .filter_map(|addr| match util_v6::from_bytes(addr) {
                IpAddr::V6(ip) => Some(ip),
                IpAddr::V4(_) => None,
            })
            .collect())
    }

    async fn held_pd(&self, id: &[u8]) -> Result<Vec<State>, Self::Error> {
        let held = util_v6::held(&self.inner, id, true, self.now().await).await?;
        Ok(held.into_iter().map(|state| self.local(state)).collect())
    }

    async fn renew_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        id: &[u8],
        expires_at: SystemTime,
    ) -> Result<Option<IpAddr>, Self::Error> {
        match prefix {
            IpAddr::V6(ip) => {
                util_v6::renew_pd(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    prefix_len as i64,
                    id,
                    self.stored(expires_at),
                    self.now().await,
                )
                .await
            }
            IpAddr::V4(_) => Ok(None),
        }
    }

    async fn release_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        id: &[u8],
    ) -> Result<Option<ClientInfo>, Self::Error> {
        match prefix {
            IpAddr::V6(ip) => {
                let info =
                    util_v6::release_pd(&self.inner, &util_v6::to_bytes(ip), prefix_len as i64, id)
                        .await?;
                Ok(info.map(|info| self.local_info(info)))
            }
            IpAddr::V4(_) => Ok(None),
        }
    }

    async fn release_ip(&self, ip: IpAddr, id: &[u8]) -> Result<Option<ClientInfo>, Self::Error> {
        let info = match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip) as i64;
                util::release_ip(&self.inner, ip, id).await?
            }
            IpAddr::V6(ip) => util_v6::release_ip(&self.inner, &util_v6::to_bytes(ip), id).await?,
        };
        Ok(info.map(|info| self.local_info(info)))
    }

    async fn delete(&self, ip: IpAddr) -> Result<(), Self::Error> {
        match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip) as i64;
                let mut conn = self.inner.begin().await?;
                util::delete(&mut *conn, ip).await?;
                conn.commit().await?;
                Ok(())
            }
            IpAddr::V6(ip) => {
                let mut conn = self.inner.begin().await?;
                util_v6::delete(&mut *conn, &util_v6::to_bytes(ip)).await?;
                conn.commit().await?;
                Ok(())
            }
        }
    }

    async fn held_in_range(
        &self,
        range: RangeInclusive<Ipv4Addr>,
        id: &[u8],
    ) -> Result<Vec<State>, Self::Error> {
        let held = util::held_in_range(
            &self.inner,
            u32::from(*range.start()) as i64,
            u32::from(*range.end()) as i64,
            id,
            self.now().await,
        )
        .await?;
        Ok(held.into_iter().map(|state| self.local(state)).collect())
    }

    async fn release_others(
        &self,
        range: RangeInclusive<Ipv4Addr>,
        id: &[u8],
        keep: Ipv4Addr,
        leases: bool,
    ) -> Result<Vec<Ipv4Addr>, Self::Error> {
        util::release_others(
            &self.inner,
            (
                u32::from(*range.start()) as i64,
                u32::from(*range.end()) as i64,
            ),
            id,
            u32::from(keep) as i64,
            leases,
            self.now().await,
        )
        .await
    }

    async fn swap_dns_record(
        &self,
        ip: Ipv4Addr,
        new: Option<DnsRecord>,
    ) -> Result<Option<DnsRecord>, Self::Error> {
        util::swap_dns_record(&self.inner, u32::from(ip) as i64, new).await
    }

    async fn take_stale_dns_records(
        &self,
        limit: usize,
    ) -> Result<Vec<(Ipv4Addr, DnsRecord)>, Self::Error> {
        util::take_stale_dns_records(&self.inner, limit as i64, self.now().await).await
    }

    async fn count(&self, state: IpState) -> Result<usize, Self::Error> {
        let (lease, probation) = state.into();
        let now = self.now().await;
        // count both v4 and v6 bindings
        let v4 = util::count(&self.inner, lease, probation, now).await?;
        let v6 = util_v6::count(&self.inner, lease, probation, now).await?;
        Ok(v4 + v6)
    }

    async fn select_all(&self) -> Result<Vec<State>, Self::Error> {
        let mut all = util::select_all(&self.inner).await?;
        all.extend(util_v6::select_all(&self.inner).await?);
        Ok(all.into_iter().map(|state| self.local(state)).collect())
    }

    async fn insert_operation(&self, op: &OperationRecord) -> Result<(), Self::Error> {
        let status = op.status.as_str();
        let actor = op.actor.as_deref();
        let input_summary = op.input_summary.as_deref();
        let result = op.result.as_deref();
        let error_code = op.error_code.as_deref();
        let error_message = op.error_message.as_deref();
        let created_at = util::systime_epoch(op.created_at);
        let started_at = op.started_at.map(util::systime_epoch);
        let completed_at = op.completed_at.map(util::systime_epoch);
        sqlx::query!(
            "INSERT INTO operations \
             (operation_id, action, status, actor, input_summary, result, \
              error_code, error_message, created_at, started_at, completed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            op.operation_id,
            op.action,
            status,
            actor,
            input_summary,
            result,
            error_code,
            error_message,
            created_at,
            started_at,
            completed_at,
        )
        .execute(&self.inner)
        .await?;
        Ok(())
    }

    async fn update_operation(&self, op: &OperationRecord) -> Result<(), Self::Error> {
        let status = op.status.as_str();
        let actor = op.actor.as_deref();
        let input_summary = op.input_summary.as_deref();
        let result = op.result.as_deref();
        let error_code = op.error_code.as_deref();
        let error_message = op.error_message.as_deref();
        let started_at = op.started_at.map(util::systime_epoch);
        let completed_at = op.completed_at.map(util::systime_epoch);
        sqlx::query!(
            "UPDATE operations SET \
             action = $2, status = $3, actor = $4, input_summary = $5, \
             result = $6, error_code = $7, error_message = $8, \
             started_at = $9, completed_at = $10 \
             WHERE operation_id = $1",
            op.operation_id,
            op.action,
            status,
            actor,
            input_summary,
            result,
            error_code,
            error_message,
            started_at,
            completed_at,
        )
        .execute(&self.inner)
        .await?;
        Ok(())
    }

    async fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationRecord>, Self::Error> {
        let row = sqlx::query!(
            r#"SELECT
                 operation_id  AS "operation_id!",
                 action        AS "action!",
                 status        AS "status!",
                 actor         AS "actor?",
                 input_summary AS "input_summary?",
                 result        AS "result?",
                 error_code    AS "error_code?",
                 error_message AS "error_message?",
                 created_at    AS "created_at!",
                 started_at    AS "started_at?",
                 completed_at  AS "completed_at?"
               FROM operations WHERE operation_id = $1"#,
            operation_id,
        )
        .fetch_optional(&self.inner)
        .await?;

        let Some(row) = row else { return Ok(None) };
        let status = OperationStatus::from_db_str(&row.status).ok_or_else(|| {
            sqlx::Error::Decode(format!("invalid operation status: {}", row.status).into())
        })?;
        Ok(Some(OperationRecord {
            operation_id: row.operation_id,
            action: row.action,
            status,
            actor: row.actor,
            input_summary: row.input_summary,
            result: row.result,
            error_code: row.error_code,
            error_message: row.error_message,
            created_at: util::to_systime(row.created_at),
            started_at: row.started_at.map(util::to_systime),
            completed_at: row.completed_at.map(util::to_systime),
        }))
    }

    async fn upsert_reservation(&self, res: &RuntimeReservationRecord) -> Result<(), Self::Error> {
        let prefix = res.prefix.as_deref();
        let network = res.network.as_deref();
        let created_at = util::systime_epoch(res.created_at);
        let options_json = res.options_json.as_deref();
        let class = res.class.as_deref();
        sqlx::query!(
            "INSERT INTO runtime_reservations \
             (family, ip, prefix, network, match_json, options_json, class, lease_time, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (family, ip) DO UPDATE SET \
             prefix = EXCLUDED.prefix, network = EXCLUDED.network, \
             match_json = EXCLUDED.match_json, options_json = EXCLUDED.options_json, \
             class = EXCLUDED.class, lease_time = EXCLUDED.lease_time, \
             created_at = EXCLUDED.created_at",
            res.family,
            res.ip,
            prefix,
            network,
            res.match_json,
            options_json,
            class,
            res.lease_time,
            created_at,
        )
        .execute(&self.inner)
        .await?;
        Ok(())
    }

    async fn delete_reservation(&self, family: &str, ip: &str) -> Result<bool, Self::Error> {
        let result = sqlx::query!(
            "DELETE FROM runtime_reservations WHERE family = $1 AND ip = $2",
            family,
            ip
        )
        .execute(&self.inner)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_reservation(
        &self,
        family: &str,
        ip: &str,
    ) -> Result<Option<RuntimeReservationRecord>, Self::Error> {
        let row = sqlx::query!(
            r#"SELECT family AS "family!", ip AS "ip!", prefix AS "prefix?",
                      network AS "network?", match_json AS "match_json!",
                      options_json AS "options_json?", class AS "class?",
                      lease_time AS "lease_time?", created_at AS "created_at!"
               FROM runtime_reservations WHERE family = $1 AND ip = $2"#,
            family,
            ip,
        )
        .fetch_optional(&self.inner)
        .await?;
        Ok(row.map(|r| RuntimeReservationRecord {
            family: r.family,
            ip: r.ip,
            prefix: r.prefix,
            network: r.network,
            match_json: r.match_json,
            options_json: r.options_json,
            class: r.class,
            lease_time: r.lease_time,
            created_at: util::to_systime(r.created_at),
        }))
    }

    async fn list_reservations(&self) -> Result<Vec<RuntimeReservationRecord>, Self::Error> {
        let rows = sqlx::query!(
            r#"SELECT family AS "family!", ip AS "ip!", prefix AS "prefix?",
                      network AS "network?", match_json AS "match_json!",
                      options_json AS "options_json?", class AS "class?",
                      lease_time AS "lease_time?", created_at AS "created_at!"
               FROM runtime_reservations ORDER BY family, ip"#
        )
        .fetch_all(&self.inner)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| RuntimeReservationRecord {
                family: r.family,
                ip: r.ip,
                prefix: r.prefix,
                network: r.network,
                match_json: r.match_json,
                options_json: r.options_json,
                class: r.class,
                lease_time: r.lease_time,
                created_at: util::to_systime(r.created_at),
            })
            .collect())
    }

    async fn upsert_config_candidate(
        &self,
        candidate: &ConfigCandidateRecord,
    ) -> Result<(), Self::Error> {
        let message = candidate.message.as_deref();
        let validation = candidate.validation.as_deref();
        let created_at = util::systime_epoch(candidate.created_at);
        let activated_at = candidate.activated_at.map(util::systime_epoch);
        sqlx::query!(
            "INSERT INTO config_candidates \
             (candidate_id, status, document, message, validation, created_at, activated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (candidate_id) DO UPDATE SET \
             status = EXCLUDED.status, document = EXCLUDED.document, \
             message = EXCLUDED.message, validation = EXCLUDED.validation, \
             created_at = EXCLUDED.created_at, activated_at = EXCLUDED.activated_at",
            candidate.candidate_id,
            candidate.status,
            candidate.document,
            message,
            validation,
            created_at,
            activated_at,
        )
        .execute(&self.inner)
        .await?;
        Ok(())
    }

    async fn get_config_candidate(
        &self,
        candidate_id: &str,
    ) -> Result<Option<ConfigCandidateRecord>, Self::Error> {
        let row = sqlx::query!(
            r#"SELECT candidate_id AS "candidate_id!", status AS "status!",
                      document AS "document!", message AS "message?",
                      validation AS "validation?", created_at AS "created_at!",
                      activated_at AS "activated_at?"
               FROM config_candidates WHERE candidate_id = $1"#,
            candidate_id,
        )
        .fetch_optional(&self.inner)
        .await?;
        Ok(row.map(|r| ConfigCandidateRecord {
            candidate_id: r.candidate_id,
            status: r.status,
            document: r.document,
            message: r.message,
            validation: r.validation,
            created_at: util::to_systime(r.created_at),
            activated_at: r.activated_at.map(util::to_systime),
        }))
    }

    async fn list_config_candidates(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<ConfigCandidateRecord>, usize), Self::Error> {
        type Row = (
            String,
            String,
            Option<String>,
            Option<String>,
            i64,
            Option<i64>,
        );
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM config_candidates")
            .fetch_one(&self.inner)
            .await?;
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT candidate_id, status, message, validation, created_at, activated_at \
             FROM config_candidates ORDER BY created_at DESC, candidate_id DESC \
             LIMIT $1 OFFSET $2",
        )
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .bind(i64::try_from(offset).unwrap_or(i64::MAX))
        .fetch_all(&self.inner)
        .await?;
        let page = rows
            .into_iter()
            .map(
                |(candidate_id, status, message, validation, created_at, activated_at)| {
                    ConfigCandidateRecord {
                        candidate_id,
                        status,
                        document: String::new(),
                        message,
                        validation,
                        created_at: util::to_systime(created_at),
                        activated_at: activated_at.map(util::to_systime),
                    }
                },
            )
            .collect();
        Ok((page, total as usize))
    }

    async fn prune_config_candidates(&self, keep: usize) -> Result<usize, Self::Error> {
        let deleted = sqlx::query(
            "DELETE FROM config_candidates WHERE candidate_id IN ( \
                 SELECT candidate_id FROM config_candidates WHERE activated_at IS NULL \
                 ORDER BY created_at DESC, candidate_id DESC OFFSET $1)",
        )
        .bind(i64::try_from(keep).unwrap_or(i64::MAX))
        .execute(&self.inner)
        .await?;
        Ok(deleted.rows_affected() as usize)
    }

    async fn active_config_candidate(&self) -> Result<Option<ConfigCandidateRecord>, Self::Error> {
        let row = sqlx::query!(
            r#"SELECT candidate_id AS "candidate_id!", status AS "status!",
                      document AS "document!", message AS "message?",
                      validation AS "validation?", created_at AS "created_at!",
                      activated_at AS "activated_at?"
               FROM config_candidates WHERE status = 'activated'
               ORDER BY activated_at DESC LIMIT 1"#
        )
        .fetch_optional(&self.inner)
        .await?;
        Ok(row.map(|r| ConfigCandidateRecord {
            candidate_id: r.candidate_id,
            status: r.status,
            document: r.document,
            message: r.message,
            validation: r.validation,
            created_at: util::to_systime(r.created_at),
            activated_at: r.activated_at.map(util::to_systime),
        }))
    }

    async fn activate_config_candidate(
        &self,
        candidate_id: &str,
        activated_at: SystemTime,
    ) -> Result<(), Self::Error> {
        let ts = util::systime_epoch(activated_at);
        let mut tx = self.inner.begin().await?;
        sqlx::query!(
            "UPDATE config_candidates SET status = 'superseded' WHERE status = 'activated'"
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "UPDATE config_candidates SET status = 'activated', activated_at = $2 \
             WHERE candidate_id = $1",
            candidate_id,
            ts,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // Runtime-checked queries (not the `query!` macro) so the new `server_state`
    // table needs no regeneration of the committed sqlx offline cache.
    async fn get_server_mode(&self) -> Result<Option<String>, Self::Error> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT mode FROM server_state WHERE id = TRUE")
                .fetch_optional(&self.inner)
                .await?;
        Ok(row.map(|(mode,)| mode))
    }

    async fn set_server_mode(&self, mode: &str) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO server_state (id, mode, updated_at) VALUES (TRUE, $1, now()) \
             ON CONFLICT (id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = now()",
        )
        .bind(mode)
        .execute(&self.inner)
        .await?;
        Ok(())
    }

    async fn server_duid_or_insert(&self, candidate: &[u8]) -> Result<Vec<u8>, Self::Error> {
        sqlx::query_scalar(
            "INSERT INTO server_state (id, server_duid) VALUES (TRUE, $1) \
             ON CONFLICT (id) DO UPDATE \
             SET server_duid = COALESCE(server_state.server_duid, EXCLUDED.server_duid) \
             RETURNING server_duid",
        )
        .bind(candidate)
        .fetch_one(&self.inner)
        .await
    }
}

mod util {
    use super::*;
    // address stepping + timestamp helpers are shared by every backend
    pub use crate::common::{
        GapFinder, first_available, inc_ip, into_clientinfo, kept_until, systime_epoch, to_systime,
    };

    /// An IPv4 address as stored in the `leases` table.
    pub fn to_i64(ip: IpAddr) -> i64 {
        match ip {
            IpAddr::V4(ip) => u32::from(ip) as i64,
            IpAddr::V6(_) => panic!("v6 address in the v4 lease table"),
        }
    }

    /// Wait for other allocations of new addresses from the range identified by
    /// `key` to be committed. Without this they all find the same next address
    /// and all but one fail. Released at the end of the transaction. Ranges that
    /// share a key only wait for each other needlessly.
    pub async fn lock_allocation(
        conn: &mut sqlx::PgConnection,
        key: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(key)
            .execute(conn)
            .await?;
        Ok(())
    }

    /// Rows read per query while looking for a gap in a range.
    pub const GAP_PAGE: i64 = 1_000;

    pub async fn delete<'a, E>(conn: E, ip: i64) -> Result<(), sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        sqlx::query!("DELETE FROM leases WHERE ip = $1", ip)
            .execute(conn)
            .await?;
        Ok(())
    }

    /// Release `ip` if `id` holds it, returning the entry as it was.
    ///
    /// The row is expired and unassigned instead of deleted: a deleted row below
    /// the allocator's high-water mark is only revisited once the range is used
    /// up to its end (`insert_max_in_range` steps upward from MAX first), while
    /// an expired one is reclaimable by `next_expired` at once.
    ///
    /// One statement, with the owner checked on the locked row: with a separate
    /// check, the address could go to another client in between, and that
    /// client's lease would be the one released.
    pub async fn release_ip(
        conn: &PgPool,
        ip: i64,
        id: &[u8],
    ) -> Result<Option<ClientInfo>, sqlx::Error> {
        let cur: Option<(i64, i64)> = sqlx::query_as(
            r#"
            WITH cur AS (
                SELECT ip, network, expires_at FROM leases
                WHERE ip = $1 AND client_id = $2
                FOR UPDATE
            )
            UPDATE leases
            SET client_id = NULL, expires_at = 0, leased = FALSE, probation = FALSE
            FROM cur
            WHERE leases.ip = cur.ip AND leases.client_id = $2
            RETURNING cur.network, cur.expires_at
            "#,
        )
        .bind(ip)
        .bind(id)
        .fetch_optional(conn)
        .await?;
        Ok(cur.map(|(network, expires_at)| ClientInfo {
            ip: IpAddr::V4(Ipv4Addr::from(ip as u32)),
            id: Some(id.to_vec()),
            network: IpAddr::V4(Ipv4Addr::from(network as u32)),
            expires_at: to_systime(expires_at),
            delegated_len: None,
        }))
    }

    pub async fn held_in_range(
        pool: &PgPool,
        start: i64,
        end: i64,
        id: &[u8],
        now: i64,
    ) -> Result<Vec<State>, sqlx::Error> {
        let rows: Vec<(i64, i64, i64, bool, bool)> = sqlx::query_as(
            "SELECT ip, network, expires_at, leased, probation FROM leases \
             WHERE client_id = $1 AND expires_at > $2 AND ip >= $3 AND ip <= $4 ORDER BY ip",
        )
        .bind(id)
        .bind(now)
        .bind(start)
        .bind(end)
        .fetch_all(pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(ip, network, expires_at, leased, probation)| {
                into_clientinfo(
                    ClientInfo {
                        ip: IpAddr::V4(Ipv4Addr::from(ip as u32)),
                        id: Some(id.to_vec()),
                        network: IpAddr::V4(Ipv4Addr::from(network as u32)),
                        expires_at: to_systime(expires_at),
                        delegated_len: None,
                    },
                    leased,
                    probation,
                )
            })
            .collect())
    }

    pub async fn release_others(
        pool: &PgPool,
        (start, end): (i64, i64),
        id: &[u8],
        keep: i64,
        leases: bool,
        now: i64,
    ) -> Result<Vec<Ipv4Addr>, sqlx::Error> {
        let ips: Vec<i64> = sqlx::query_scalar(
            r#"
            UPDATE leases
            SET client_id = NULL, expires_at = 0, leased = FALSE
            WHERE client_id = $1 AND expires_at > $2 AND ip >= $3 AND ip <= $4
                AND ip <> $5 AND NOT probation AND ($6 OR NOT leased)
            RETURNING ip
            "#,
        )
        .bind(id)
        .bind(now)
        .bind(start)
        .bind(end)
        .bind(keep)
        .bind(leases)
        .fetch_all(pool)
        .await?;
        Ok(ips
            .into_iter()
            .map(|ip| Ipv4Addr::from(ip as u32))
            .collect())
    }

    type DnsRow = (String, i16, Vec<u8>, bool);

    fn dns_record((name, dhcid_type, dhcid, forward): DnsRow) -> DnsRecord {
        DnsRecord {
            name,
            dhcid_type: dhcid_type as u8,
            dhcid,
            forward,
        }
    }

    pub async fn swap_dns_record(
        pool: &PgPool,
        ip: i64,
        new: Option<DnsRecord>,
    ) -> Result<Option<DnsRecord>, sqlx::Error> {
        let mut trans = pool.begin().await?;
        let old = sqlx::query_as::<_, DnsRow>(
            "SELECT name, dhcid_type, dhcid, forward FROM dns_records WHERE ip = $1 FOR UPDATE",
        )
        .bind(ip)
        .fetch_optional(&mut *trans)
        .await?
        .map(dns_record);
        if old == new {
            return Ok(None);
        }
        match new {
            Some(new) => {
                sqlx::query(
                    r#"INSERT INTO dns_records (ip, name, dhcid_type, dhcid, forward)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT (ip) DO UPDATE SET
                        name = $2, dhcid_type = $3, dhcid = $4, forward = $5"#,
                )
                .bind(ip)
                .bind(new.name)
                .bind(i16::from(new.dhcid_type))
                .bind(new.dhcid)
                .bind(new.forward)
                .execute(&mut *trans)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM dns_records WHERE ip = $1")
                    .bind(ip)
                    .execute(&mut *trans)
                    .await?;
            }
        }
        trans.commit().await?;
        Ok(old)
    }

    pub async fn take_stale_dns_records(
        pool: &PgPool,
        limit: i64,
        now: i64,
    ) -> Result<Vec<(Ipv4Addr, DnsRecord)>, sqlx::Error> {
        let rows: Vec<(i64, String, i16, Vec<u8>, bool)> = sqlx::query_as(
            r#"
            DELETE FROM dns_records WHERE ip IN (
                SELECT d.ip FROM dns_records d
                WHERE NOT EXISTS (
                    SELECT 1 FROM leases l
                    WHERE l.ip = d.ip AND l.leased AND l.expires_at > $1
                )
                ORDER BY d.ip LIMIT $2
                FOR UPDATE SKIP LOCKED
            )
            RETURNING ip, name, dhcid_type, dhcid, forward
            "#,
        )
        .bind(now)
        .bind(limit)
        .fetch_all(pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(ip, name, ty, id, forward)| {
                (
                    Ipv4Addr::from(ip as u32),
                    dns_record((name, ty, id, forward)),
                )
            })
            .collect())
    }

    /// Inserts ip/network/client_id/expires_at into db.
    /// If state is Some, we will insert the leased/probation state too.
    /// if None then we use the default column type
    pub async fn insert<'a, E>(
        conn: E,
        ip: i64,
        network: i64,
        client_id: &[u8],
        expires_at: i64,
        state: Option<(bool, bool)>,
    ) -> Result<(), sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        match state {
            Some((leased, probation)) => {
                sqlx::query!(
                    r#"INSERT INTO leases
                    (ip, client_id, expires_at, network, leased, probation)
                VALUES
                    ($1, $2, $3, $4, $5, $6)"#,
                    ip,
                    client_id,
                    expires_at,
                    network,
                    leased,
                    probation
                )
                .execute(conn)
                .await?;
            }
            None => {
                sqlx::query!(
                "INSERT INTO leases (ip, client_id, expires_at, network) VALUES ($1, $2, $3, $4)",
                ip,
                client_id,
                expires_at,
                network,
            )
                .execute(conn)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn find(pool: &PgPool, ip: i64) -> Result<Option<State>, sqlx::Error> {
        Ok(sqlx::query!("SELECT * FROM leases WHERE ip = $1", ip)
            .fetch_optional(pool)
            .await?
            .map(|cur| {
                let info = ClientInfo {
                    ip: IpAddr::V4(Ipv4Addr::from(cur.ip as u32)),
                    id: cur.client_id.map(|v| v.to_vec()),
                    network: IpAddr::V4(Ipv4Addr::from(cur.network as u32)),
                    expires_at: to_systime(cur.expires_at),
                    delegated_len: None,
                };
                into_clientinfo(info, cur.leased, cur.probation)
            }))
    }

    /// select all values in leases table and return them
    pub async fn select_all(pool: &PgPool) -> Result<Vec<State>, sqlx::Error> {
        Ok(sqlx::query!("SELECT * FROM leases")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|cur| {
                let info = ClientInfo {
                    ip: IpAddr::V4(Ipv4Addr::from(cur.ip as u32)),
                    id: cur.client_id.map(|v| v.to_vec()),
                    network: IpAddr::V4(Ipv4Addr::from(cur.network as u32)),
                    expires_at: to_systime(cur.expires_at),
                    delegated_len: None,
                };
                into_clientinfo(info, cur.leased, cur.probation)
            })
            .collect())
    }

    /// return a count of all rows where leased & probation & un-expired
    pub async fn count(
        pool: &PgPool,
        leased: bool,
        probation: bool,
        expires_at: i64,
    ) -> Result<usize, sqlx::Error> {
        Ok(sqlx::query_scalar!(
            r#"SELECT COUNT(ip) as "count_ip!" FROM leases WHERE leased = $1 AND probation = $2 AND expires_at > $3"#,
            leased,
            probation,
            expires_at
        )
        .fetch_one(pool)
        .await? as usize)
    }

    /// return the info for this client_id and if it's un-expired
    pub async fn find_by_id(
        pool: &PgPool,
        id: &[u8],
        now: i64,
    ) -> Result<Option<IpAddr>, sqlx::Error> {
        Ok(sqlx::query!(
            "SELECT ip
            FROM
                leases
            WHERE
                client_id = $1 AND expires_at > $2
            LIMIT 1",
            id,
            now
        )
        .fetch_optional(pool)
        .await?
        .map(|cur| IpAddr::V4(Ipv4Addr::from(cur.ip as u32))))
    }

    /// Takes the row of `client_id` in the range, or else the one that expired
    /// first. Two lookups, because no index serves "expired or owned by" in one:
    /// the first uses `idx_client_id`, and the second, which runs only if that
    /// finds nothing, reads `idx_expires_ip` up to the first live entry.
    /// Of several rows of the client, the one that expires last wins, so that a
    /// running offer comes before an old lease.
    /// `$8` is [`kept_until`].
    ///
    /// The id-match branch is range-bounded (`ip >= $2 AND ip <= $3`) just
    /// like the expired branch: without it, a client that holds a lease in a
    /// DIFFERENT range/network could have that out-of-range row matched,
    /// mutated, and returned here -- the caller would then see it out of range
    /// and release it, destroying the client's other binding.
    ///
    /// Each subselect locks the row it picks and skips rows another allocation
    /// holds: without the lock, two concurrent callers pick the same row, and
    /// the second overwrites the first's fresh binding.
    pub const NEXT_EXPIRED: &str = r#"
        UPDATE leases
        SET
            client_id = $4, probation = FALSE,
            leased = $5 OR (leased AND expires_at > $1
                            AND client_id IS NOT DISTINCT FROM $4),
            expires_at = CASE WHEN leased AND expires_at > $1
                                   AND client_id IS NOT DISTINCT FROM $4
                                   AND (NOT $5 OR expires_at <= $8)
                              THEN GREATEST(expires_at, $6) ELSE $6 END
        WHERE ip = COALESCE(
            (
                SELECT ip FROM leases
                WHERE client_id = $4 AND ip >= $2 AND ip <= $3
                    AND ip NOT IN (SELECT unnest($7::bigint[]))
                ORDER BY expires_at DESC, ip LIMIT 1
                FOR UPDATE SKIP LOCKED
            ),
            (
                SELECT ip FROM leases
                WHERE expires_at < $1 AND ip >= $2 AND ip <= $3
                    AND ip NOT IN (SELECT unnest($7::bigint[]))
                ORDER BY expires_at, ip LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
        )
        RETURNING ip
    "#;

    /// returns the IP in a range where the id matches, or else the one that
    /// expired first
    /// expires_at can refer to IPs under probation
    /// An offer does not replace a live lease, and a lease keeps the later end, see
    /// [`update_expired`].
    pub async fn update_next_expired<'a, E>(
        conn: E,
        // select
        now: i64,
        id: &[u8],
        start_ip: i64,
        end_ip: i64,
        excluded: &[i64],
        // update
        expires_at: i64,
        leased: bool,
    ) -> Result<Option<IpAddr>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        // leased = false -> we got a discover but not yet ACK'd
        // leased = true -> we have ACK'd
        //
        // Runtime query (not the `query!` macro) so no offline sqlx cache entry
        // is needed for this SQL; matches the pattern used elsewhere in this file.
        //
        // Not kept as a prepared statement: after a few calls PostgreSQL would plan
        // it once for any range, guess that a range is small, and read all of its
        // leases by address instead of using `idx_expires_ip`.
        let ip: Option<i64> = sqlx::query_scalar(NEXT_EXPIRED)
            .persistent(false)
            .bind(now)
            .bind(start_ip)
            .bind(end_ip)
            .bind(id)
            .bind(leased)
            .bind(expires_at)
            .bind(excluded)
            .bind(kept_until(now))
            .fetch_optional(conn)
            .await?;
        Ok(ip.map(|ip| IpAddr::V4(Ipv4Addr::from(ip as u32))))
    }

    /// updates an entry if the ip & id match and not expired
    /// An offer (neither `leased` nor `probation`) does not replace a lease, which
    /// stays that of `client_id`, but extends one that ends before it. A lease over a
    /// lease keeps the later end, see [`kept_until`].
    pub async fn update_unexpired<'a, E>(
        conn: E,
        ip: i64,
        client_id: &[u8],
        expires_at: i64,
        now: i64,
        leased: bool,
        probation: bool,
        new_id: Option<&[u8]>,
    ) -> Result<Option<IpAddr>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        // The conditions sit on the UPDATE itself, not in a subselect: a statement
        // that waited for a concurrent one re-checks only its own WHERE, so with a
        // subselect both callers would take the same row. The choice in SET reads the
        // row as the concurrent one left it, too. The WHERE has checked owner and
        // expiry.
        let updated: Option<i64> = sqlx::query_scalar(
            "UPDATE leases \
             SET leased = $4 OR (NOT $6 AND leased), probation = $6, \
                 expires_at = CASE WHEN leased AND NOT $6 AND (NOT $4 OR expires_at <= $8) \
                                   THEN GREATEST(expires_at, $5) ELSE $5 END, \
                 client_id = CASE WHEN NOT $4 AND NOT $6 AND leased \
                                  THEN client_id ELSE $7 END \
             WHERE ip = $3 AND expires_at > $1 AND client_id = $2 \
             RETURNING ip",
        )
        .bind(now)
        .bind(client_id)
        .bind(ip)
        .bind(leased)
        .bind(expires_at)
        .bind(probation)
        .bind(new_id)
        .bind(kept_until(now))
        .fetch_optional(conn)
        .await?;
        Ok(updated.map(|ip| IpAddr::V4(Ipv4Addr::from(ip as u32))))
    }

    /// updates an entry if the ip & id match
    /// or if the entry is expired and the ip matches
    /// An offer (neither `leased` nor `probation`) does not replace a live lease of
    /// this client, but extends one that ends before it. A lease over a live lease of
    /// this client keeps the later end, see [`kept_until`].
    pub async fn update_expired<'a, E>(
        conn: E,
        ip: i64,
        client_id: &[u8],
        expires_at: i64,
        now: i64,
        leased: bool,
        probation: bool,
    ) -> Result<Option<IpAddr>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        // The conditions sit on the UPDATE itself, not in a subselect: a statement
        // that waited for a concurrent one re-checks only its own WHERE, so with a
        // subselect both callers would take the same row. So does the choice in SET,
        // which reads the row as the concurrent one left it. The owner can be NULL,
        // `leased` can't, hence IS NOT DISTINCT FROM.
        let updated: Option<i64> = sqlx::query_scalar(
            "UPDATE leases \
             SET client_id = $2, probation = $6, \
                 leased = $4 OR (NOT $6 AND leased AND expires_at > $1 \
                                 AND client_id IS NOT DISTINCT FROM $2), \
                 expires_at = CASE WHEN leased AND NOT $6 AND expires_at > $1 \
                                        AND client_id IS NOT DISTINCT FROM $2 \
                                        AND (NOT $4 OR expires_at <= $7) \
                                   THEN GREATEST(expires_at, $5) ELSE $5 END \
             WHERE ip = $3 AND (expires_at < $1 OR client_id = $2) \
             RETURNING ip",
        )
        .bind(now)
        .bind(client_id)
        .bind(ip)
        .bind(leased)
        .bind(expires_at)
        .bind(probation)
        .bind(kept_until(now))
        .fetch_optional(conn)
        .await?;
        Ok(updated.map(|ip| IpAddr::V4(Ipv4Addr::from(ip as u32))))
    }

    /// The lowest address in the range with no row and no exclusion. Reads the
    /// taken addresses in pages, stopping at the first gap.
    pub async fn lowest_gap(
        conn: &mut sqlx::PgConnection,
        start: IpAddr,
        end: IpAddr,
        exclusions: &HashSet<IpAddr>,
    ) -> Result<Option<IpAddr>, sqlx::Error> {
        let mut gap = GapFinder::new(start, end, exclusions);
        while let Some(from) = gap.candidate() {
            let taken: Vec<i64> = sqlx::query_scalar(
                "SELECT ip FROM leases WHERE ip >= $1 AND ip <= $2 ORDER BY ip LIMIT $3",
            )
            .bind(to_i64(from))
            .bind(to_i64(end))
            .bind(GAP_PAGE)
            .fetch_all(&mut *conn)
            .await?;
            let settled = taken
                .iter()
                .any(|ip| gap.taken(IpAddr::V4(Ipv4Addr::from(*ip as u32))));
            if settled || (taken.len() as i64) < GAP_PAGE {
                break;
            }
        }
        Ok(gap.candidate())
    }

    /// get the max IP in a given range
    pub async fn max_in_range<'a, E>(
        conn: E,
        start_ip: i64,
        end_ip: i64,
    ) -> Result<Option<State>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        Ok(sqlx::query!(
            r#"
            SELECT
                *
            FROM
                leases
            WHERE
                ip >= $1 AND ip <= $2
            ORDER BY
                ip DESC
            LIMIT 1
            "#,
            start_ip,
            end_ip
        )
        .fetch_optional(conn)
        .await?
        .map(|cur| {
            let info = ClientInfo {
                ip: IpAddr::V4(Ipv4Addr::from(cur.ip as u32)),
                id: cur.client_id.map(|v| v.to_vec()),
                network: IpAddr::V4(Ipv4Addr::from(cur.network as u32)),
                expires_at: to_systime(cur.expires_at),
                delegated_len: None,
            };
            into_clientinfo(info, cur.leased, cur.probation)
        }))
    }

    pub async fn update_ip<'a, E>(
        conn: E,
        ip: i64,
        client_id: Option<&[u8]>,
        expires_at: i64,
        leased: bool,
        probation: bool,
    ) -> Result<Option<State>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        Ok(sqlx::query!(
            r#"
            UPDATE leases
            SET
                client_id = $2, expires_at = $3, leased = $4, probation = $5
            WHERE
                ip = $1
            RETURNING *
            "#,
            ip,
            client_id,
            expires_at,
            leased,
            probation
        )
        .fetch_optional(conn)
        .await?
        .map(|cur| {
            let info = ClientInfo {
                ip: IpAddr::V4(Ipv4Addr::from(cur.ip as u32)),
                id: cur.client_id.map(|v| v.to_vec()),
                network: IpAddr::V4(Ipv4Addr::from(cur.network as u32)),
                expires_at: to_systime(cur.expires_at),
                delegated_len: None,
            };
            into_clientinfo(info, cur.leased, cur.probation)
        }))
    }
}

/// DHCPv6 storage helpers. Mirror the v4 `util` queries but operate on the
/// `leases_v6` table where the address is a 16-byte BLOB. IA_NA addresses use
/// `prefix_len = 128`; IA_PD prefixes (a later phase) will use other lengths.
/// Because IPv6 octets are big-endian, SQLite's bytewise BLOB comparison
/// matches numeric address ordering, so range queries and ORDER BY work directly.
mod util_v6 {
    use super::util::{GAP_PAGE, GapFinder, into_clientinfo, kept_until, to_systime};
    use super::*;

    /// encode an IPv6 address to its 16-byte big-endian BLOB form.
    /// Returns a fixed array (no heap allocation); `&bytes` coerces to `&[u8]`
    /// for the sqlx bindings.
    pub fn to_bytes(ip: Ipv6Addr) -> [u8; 16] {
        ip.octets()
    }

    /// decode a 16-byte BLOB back into an `IpAddr::V6`. Every writer stores
    /// exactly 16 bytes, so a wrong width signals corruption and must fail loudly
    /// rather than silently decode to a bogus address.
    pub fn from_bytes(b: &[u8]) -> IpAddr {
        let octets: [u8; 16] = b
            .try_into()
            .expect("leases_v6 address BLOB must be exactly 16 bytes");
        IpAddr::V6(Ipv6Addr::from(octets))
    }

    // stepping and tri-state mapping are family-neutral; reuse the shared helpers
    pub use super::util::inc_ip;

    fn to_state(
        addr: &[u8],
        prefix_len: i64,
        client_id: Option<Vec<u8>>,
        network: &[u8],
        expires_at: i64,
        leased: bool,
        probation: bool,
    ) -> State {
        let info = ClientInfo {
            ip: from_bytes(addr),
            id: client_id,
            network: from_bytes(network),
            expires_at: to_systime(expires_at),
            delegated_len: delegated_len(prefix_len as u8),
        };
        into_clientinfo(info, leased, probation)
    }

    pub async fn insert<'a, E>(
        conn: E,
        addr: &[u8],
        network: &[u8],
        client_id: &[u8],
        expires_at: i64,
        state: Option<(bool, bool)>,
    ) -> Result<(), sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        let (leased, probation) = state.unwrap_or((false, false));
        // prefix_len 128: IA_NA is always a full /128 (IA_PD prefixes: later phase)
        sqlx::query!(
            r#"INSERT INTO leases_v6
                (addr, prefix_len, client_id, expires_at, network, leased, probation)
               VALUES ($1, 128, $2, $3, $4, $5, $6)"#,
            addr,
            client_id,
            expires_at,
            network,
            leased,
            probation
        )
        .execute(conn)
        .await?;
        Ok(())
    }

    pub async fn find(pool: &PgPool, addr: &[u8]) -> Result<Option<State>, sqlx::Error> {
        Ok(sqlx::query!(
            "SELECT * FROM leases_v6 WHERE addr = $1 AND prefix_len = 128",
            addr
        )
        .fetch_optional(pool)
        .await?
        .map(|cur| {
            to_state(
                &cur.addr,
                cur.prefix_len,
                cur.client_id,
                &cur.network,
                cur.expires_at,
                cur.leased,
                cur.probation,
            )
        }))
    }

    /// The unexpired rows of `id`: delegated prefixes, or else addresses. Runtime
    /// query (not `query!`) so it needs no offline sqlx cache.
    pub async fn held(
        pool: &PgPool,
        id: &[u8],
        prefixes: bool,
        now: i64,
    ) -> Result<Vec<State>, sqlx::Error> {
        type Row = (Vec<u8>, i64, Vec<u8>, i64, bool, bool);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT addr, prefix_len, network, expires_at, leased, probation FROM leases_v6 \
             WHERE client_id = $1 AND expires_at > $2 AND (prefix_len <> 128) = $3 \
             ORDER BY addr, prefix_len",
        )
        .bind(id)
        .bind(now)
        .bind(prefixes)
        .fetch_all(pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(addr, len, network, expires_at, leased, probation)| {
                let id = Some(id.to_vec());
                to_state(&addr, len, id, &network, expires_at, leased, probation)
            })
            .collect())
    }

    pub async fn delete<'a, E>(conn: E, addr: &[u8]) -> Result<(), sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        sqlx::query!(
            "DELETE FROM leases_v6 WHERE addr = $1 AND prefix_len = 128",
            addr
        )
        .execute(conn)
        .await?;
        Ok(())
    }

    /// v6 counterpart of the v4 `release_ip`.
    pub async fn release_ip(
        pool: &PgPool,
        addr: &[u8],
        id: &[u8],
    ) -> Result<Option<ClientInfo>, sqlx::Error> {
        let cur: Option<(Vec<u8>, i64)> = sqlx::query_as(
            r#"
            WITH cur AS (
                SELECT addr, network, expires_at FROM leases_v6
                WHERE addr = $1 AND prefix_len = 128 AND client_id = $2
                FOR UPDATE
            )
            UPDATE leases_v6
            SET client_id = NULL, expires_at = 0, leased = FALSE, probation = FALSE
            FROM cur
            WHERE leases_v6.addr = cur.addr AND leases_v6.prefix_len = 128
                AND leases_v6.client_id = $2
            RETURNING cur.network, cur.expires_at
            "#,
        )
        .bind(addr)
        .bind(id)
        .fetch_optional(pool)
        .await?;
        Ok(cur.map(|(network, expires_at)| ClientInfo {
            ip: from_bytes(addr),
            id: Some(id.to_vec()),
            network: from_bytes(&network),
            expires_at: to_systime(expires_at),
            delegated_len: None,
        }))
    }

    /// v6 counterpart of the v4 `lowest_gap` (single addresses, not prefixes).
    pub async fn lowest_gap(
        conn: &mut sqlx::PgConnection,
        start: Ipv6Addr,
        end: Ipv6Addr,
        exclusions: &HashSet<IpAddr>,
    ) -> Result<Option<IpAddr>, sqlx::Error> {
        let mut gap = GapFinder::new(IpAddr::V6(start), IpAddr::V6(end), exclusions);
        while let Some(IpAddr::V6(from)) = gap.candidate() {
            let taken: Vec<Vec<u8>> = sqlx::query_scalar(
                "SELECT addr FROM leases_v6 WHERE prefix_len = 128 AND addr >= $1 AND addr <= $2 \
                 ORDER BY addr LIMIT $3",
            )
            .bind(to_bytes(from).to_vec())
            .bind(to_bytes(end).to_vec())
            .bind(GAP_PAGE)
            .fetch_all(&mut *conn)
            .await?;
            let settled = taken.iter().any(|addr| gap.taken(from_bytes(addr)));
            if settled || (taken.len() as i64) < GAP_PAGE {
                break;
            }
        }
        Ok(gap.candidate())
    }

    pub async fn max_in_range<'a, E>(
        conn: E,
        start: &[u8],
        end: &[u8],
    ) -> Result<Option<State>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        Ok(sqlx::query!(
            r#"SELECT * FROM leases_v6
               WHERE prefix_len = 128 AND addr >= $1 AND addr <= $2
               ORDER BY addr DESC LIMIT 1"#,
            start,
            end
        )
        .fetch_optional(conn)
        .await?
        .map(|cur| {
            to_state(
                &cur.addr,
                cur.prefix_len,
                cur.client_id,
                &cur.network,
                cur.expires_at,
                cur.leased,
                cur.probation,
            )
        }))
    }

    /// Takes the row of `client_id` in the range, or else the one that expired
    /// first, like the v4 `NEXT_EXPIRED`: the same two lookups, range bounds and
    /// row locks, and the same `$8`. `prefix_len = 128` has to be a literal, or the
    /// planner can't use the partial index `idx_v6_expires_addr`.
    pub const NEXT_EXPIRED: &str = r#"
        UPDATE leases_v6
        SET client_id = $4, probation = FALSE,
            leased = $5 OR (leased AND expires_at > $1
                            AND client_id IS NOT DISTINCT FROM $4),
            expires_at = CASE WHEN leased AND expires_at > $1
                                   AND client_id IS NOT DISTINCT FROM $4
                                   AND (NOT $5 OR expires_at <= $8)
                              THEN CASE WHEN $5 THEN GREATEST(expires_at, $6)
                                        ELSE expires_at END
                              ELSE $6 END
        WHERE prefix_len = 128 AND addr = COALESCE(
            (
                SELECT addr FROM leases_v6
                WHERE prefix_len = 128 AND client_id = $4 AND addr >= $2 AND addr <= $3
                    AND addr NOT IN (SELECT unnest($7::bytea[]))
                ORDER BY expires_at DESC, addr LIMIT 1
                FOR UPDATE SKIP LOCKED
            ),
            (
                SELECT addr FROM leases_v6
                WHERE prefix_len = 128 AND expires_at < $1 AND addr >= $2 AND addr <= $3
                    AND addr NOT IN (SELECT unnest($7::bytea[]))
                ORDER BY expires_at, addr LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
        )
        RETURNING addr
    "#;

    /// returns the address in a range where the id matches, or else the one that
    /// expired first.
    /// An offer leaves a live lease as it is, and a lease keeps the later end, see
    /// [`update_expired`].
    pub async fn update_next_expired<'a, E>(
        conn: E,
        now: i64,
        id: &[u8],
        start: &[u8],
        end: &[u8],
        excluded: &[Vec<u8>],
        expires_at: i64,
        leased: bool,
    ) -> Result<Option<IpAddr>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        // Runtime query (not `query!`) so the SQL needs no offline sqlx cache, and
        // planned for each range, see the v4 `update_next_expired`.
        let addr: Option<Vec<u8>> = sqlx::query_scalar(NEXT_EXPIRED)
            .persistent(false)
            .bind(now)
            .bind(start)
            .bind(end)
            .bind(id)
            .bind(leased)
            .bind(expires_at)
            .bind(excluded)
            .bind(kept_until(now))
            .fetch_optional(conn)
            .await?;
        Ok(addr.map(|addr| from_bytes(&addr)))
    }

    /// updates an entry if the addr & id match and not expired
    /// A lease over a lease keeps the later end, see [`kept_until`].
    #[allow(clippy::too_many_arguments)]
    pub async fn update_unexpired<'a, E>(
        conn: E,
        addr: &[u8],
        client_id: &[u8],
        expires_at: i64,
        now: i64,
        leased: bool,
        probation: bool,
        new_id: Option<&[u8]>,
    ) -> Result<Option<IpAddr>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        // The conditions sit on the UPDATE itself, not in a subselect: a statement
        // that waited for a concurrent one re-checks only its own WHERE, so with a
        // subselect both callers would take the same row. The choice in SET reads the
        // row as the concurrent one left it, too. The WHERE has checked owner and
        // expiry.
        let updated: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE leases_v6 \
             SET leased = $4, probation = $6, client_id = $7, \
                 expires_at = CASE WHEN $4 AND leased AND expires_at <= $8 \
                                   THEN GREATEST(expires_at, $5) ELSE $5 END \
             WHERE addr = $3 AND prefix_len = 128 AND expires_at > $1 AND client_id = $2 \
             RETURNING addr",
        )
        .bind(now)
        .bind(client_id)
        .bind(addr)
        .bind(leased)
        .bind(expires_at)
        .bind(probation)
        .bind(new_id)
        .bind(kept_until(now))
        .fetch_optional(conn)
        .await?;
        Ok(updated.map(|addr| from_bytes(&addr)))
    }

    /// updates an entry if the addr & id match, or if expired and addr matches.
    /// An offer (neither `leased` nor `probation`) leaves a live lease of this
    /// client as it is and returns its address. A lease over one keeps the later end,
    /// see [`kept_until`].
    pub async fn update_expired<'a, E>(
        conn: E,
        addr: &[u8],
        client_id: &[u8],
        expires_at: i64,
        now: i64,
        leased: bool,
        probation: bool,
    ) -> Result<Option<IpAddr>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        // The conditions sit on the UPDATE itself, not in a subselect: a statement
        // that waited for a concurrent one re-checks only its own WHERE, so with a
        // subselect both callers would take the same row. So does the choice in SET,
        // which reads the row as the concurrent one left it. The owner can be NULL,
        // `leased` can't, hence IS NOT DISTINCT FROM.
        let updated: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE leases_v6 \
             SET client_id = $2, probation = $6, \
                 leased = $4 OR (NOT $6 AND leased AND expires_at > $1 \
                                 AND client_id IS NOT DISTINCT FROM $2), \
                 expires_at = CASE WHEN leased AND NOT $6 AND expires_at > $1 \
                                        AND client_id IS NOT DISTINCT FROM $2 \
                                        AND (NOT $4 OR expires_at <= $7) \
                                   THEN CASE WHEN $4 THEN GREATEST(expires_at, $5) \
                                             ELSE expires_at END \
                                   ELSE $5 END \
             WHERE addr = $3 AND prefix_len = 128 AND (expires_at < $1 OR client_id = $2) \
             RETURNING addr",
        )
        .bind(now)
        .bind(client_id)
        .bind(addr)
        .bind(leased)
        .bind(expires_at)
        .bind(probation)
        .bind(kept_until(now))
        .fetch_optional(conn)
        .await?;
        Ok(updated.map(|addr| from_bytes(&addr)))
    }

    pub async fn update_ip<'a, E>(
        conn: E,
        addr: &[u8],
        client_id: Option<&[u8]>,
        expires_at: i64,
        leased: bool,
        probation: bool,
    ) -> Result<Option<State>, sqlx::Error>
    where
        E: sqlx::Executor<'a, Database = Postgres>,
    {
        Ok(sqlx::query!(
            r#"
            UPDATE leases_v6
            SET client_id = $2, expires_at = $3, leased = $4, probation = $5
            WHERE addr = $1 AND prefix_len = 128
            RETURNING *
            "#,
            addr,
            client_id,
            expires_at,
            leased,
            probation
        )
        .fetch_optional(conn)
        .await?
        .map(|cur| {
            to_state(
                &cur.addr,
                cur.prefix_len,
                cur.client_id,
                &cur.network,
                cur.expires_at,
                cur.leased,
                cur.probation,
            )
        }))
    }

    // ---- IA_PD (prefix delegation) ------------------------------------------
    // Delegated prefixes live in the same table, keyed by (addr = prefix base,
    // prefix_len = delegated length != 128). These mirror the IA_NA helpers but
    // take the prefix length as a parameter.

    /// find a delegated-prefix binding by its base and length.
    pub async fn find_pd(
        pool: &PgPool,
        addr: &[u8],
        prefix_len: i64,
    ) -> Result<Option<State>, sqlx::Error> {
        Ok(sqlx::query!(
            "SELECT * FROM leases_v6 WHERE addr = $1 AND prefix_len = $2",
            addr,
            prefix_len
        )
        .fetch_optional(pool)
        .await?
        .map(|cur| {
            to_state(
                &cur.addr,
                cur.prefix_len,
                cur.client_id,
                &cur.network,
                cur.expires_at,
                cur.leased,
                cur.probation,
            )
        }))
    }

    /// insert or replace a delegated-prefix binding. The caller must have already
    /// checked the prefix is free / expired / owned by this client.
    pub async fn upsert_pd(
        pool: &PgPool,
        addr: &[u8],
        prefix_len: i64,
        network: &[u8],
        client_id: &[u8],
        expires_at: i64,
        state: Option<(bool, bool)>,
    ) -> Result<(), sqlx::Error> {
        let (leased, probation) = state.unwrap_or((false, false));
        sqlx::query!(
            r#"INSERT INTO leases_v6
                (addr, prefix_len, client_id, expires_at, network, leased, probation)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               ON CONFLICT (addr, prefix_len) DO UPDATE SET
                 client_id = EXCLUDED.client_id, expires_at = EXCLUDED.expires_at,
                 network = EXCLUDED.network, leased = EXCLUDED.leased,
                 probation = EXCLUDED.probation"#,
            addr,
            prefix_len,
            client_id,
            expires_at,
            network,
            leased,
            probation
        )
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Atomically claim a delegated prefix for `client_id`, but only if the
    /// prefix is currently free, expired (`expires_at < now`), or already owned
    /// by this client. Returns `true` if claimed. The whole check-and-write is a
    /// single `INSERT … ON CONFLICT DO UPDATE … WHERE … RETURNING` statement:
    /// Postgres row-locks the conflicting row, so a second concurrent claimer
    /// re-evaluates the `WHERE` after the first commits and gets no row back
    /// (blocked) instead of silently overwriting the first winner. An offer leaves a
    /// live lease of this client as it is, and a lease keeps the later end, see
    /// [`update_expired`].
    ///
    /// Uses the runtime (unchecked) query builder deliberately — the same
    /// pattern already used elsewhere in this file — so no offline sqlx cache
    /// entry is required.
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_pd(
        pool: &PgPool,
        addr: &[u8],
        prefix_len: i64,
        network: &[u8],
        client_id: &[u8],
        expires_at: i64,
        now: i64,
        state: Option<(bool, bool)>,
    ) -> Result<bool, sqlx::Error> {
        let (leased, probation) = state.unwrap_or((false, false));
        let claimed = sqlx::query(
            r#"INSERT INTO leases_v6
                (addr, prefix_len, client_id, expires_at, network, leased, probation)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               ON CONFLICT (addr, prefix_len) DO UPDATE SET
                 client_id = EXCLUDED.client_id, probation = EXCLUDED.probation,
                 leased = EXCLUDED.leased
                   OR (NOT EXCLUDED.probation AND leases_v6.leased
                       AND leases_v6.expires_at > $8
                       AND leases_v6.client_id IS NOT DISTINCT FROM EXCLUDED.client_id),
                 expires_at = CASE
                   WHEN leases_v6.leased AND NOT EXCLUDED.probation
                     AND leases_v6.expires_at > $8
                     AND leases_v6.client_id IS NOT DISTINCT FROM EXCLUDED.client_id
                     AND (NOT EXCLUDED.leased OR leases_v6.expires_at <= $9)
                   THEN CASE WHEN EXCLUDED.leased
                             THEN GREATEST(leases_v6.expires_at, EXCLUDED.expires_at)
                             ELSE leases_v6.expires_at END
                   ELSE EXCLUDED.expires_at END,
                 network = CASE
                   WHEN NOT EXCLUDED.leased AND NOT EXCLUDED.probation AND leases_v6.leased
                     AND leases_v6.expires_at > $8
                     AND leases_v6.client_id IS NOT DISTINCT FROM EXCLUDED.client_id
                   THEN leases_v6.network ELSE EXCLUDED.network END
               WHERE leases_v6.expires_at < $8 OR leases_v6.client_id = EXCLUDED.client_id
               RETURNING addr"#,
        )
        .bind(addr)
        .bind(prefix_len)
        .bind(client_id)
        .bind(expires_at)
        .bind(network)
        .bind(leased)
        .bind(probation)
        .bind(now)
        .bind(kept_until(now))
        .fetch_optional(pool)
        .await?;
        Ok(claimed.is_some())
    }

    /// extend an existing, unexpired delegated prefix if the id matches.
    /// A lease keeps the later end, see [`kept_until`].
    pub async fn renew_pd(
        pool: &PgPool,
        addr: &[u8],
        prefix_len: i64,
        client_id: &[u8],
        expires_at: i64,
        now: i64,
    ) -> Result<Option<IpAddr>, sqlx::Error> {
        // Runtime query, so that it needs no offline sqlx cache, see `claim_pd`. The
        // choice in SET relies on the WHERE, which has checked owner and expiry.
        let renewed: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE leases_v6 \
             SET leased = TRUE, probation = FALSE, \
                 expires_at = CASE WHEN leased AND expires_at <= $6 \
                                   THEN GREATEST(expires_at, $4) ELSE $4 END \
             WHERE addr = $1 AND prefix_len = $2 AND client_id = $3 AND expires_at > $5 \
             RETURNING addr",
        )
        .bind(addr)
        .bind(prefix_len)
        .bind(client_id)
        .bind(expires_at)
        .bind(now)
        .bind(kept_until(now))
        .fetch_optional(pool)
        .await?;
        Ok(renewed.map(|addr| from_bytes(&addr)))
    }

    /// release a delegated prefix if the (addr, len, id) all match.
    pub async fn release_pd(
        pool: &PgPool,
        addr: &[u8],
        prefix_len: i64,
        id: &[u8],
    ) -> Result<Option<ClientInfo>, sqlx::Error> {
        let cur: Option<(Vec<u8>, i64)> = sqlx::query_as(
            "DELETE FROM leases_v6 WHERE addr = $1 AND prefix_len = $2 AND client_id = $3 \
             RETURNING network, expires_at",
        )
        .bind(addr)
        .bind(prefix_len)
        .bind(id)
        .fetch_optional(pool)
        .await?;
        Ok(cur.map(|(network, expires_at)| ClientInfo {
            ip: from_bytes(addr),
            id: Some(id.to_vec()),
            network: from_bytes(&network),
            expires_at: to_systime(expires_at),
            delegated_len: delegated_len(prefix_len as u8),
        }))
    }

    /// count leases_v6 rows in the given state that are un-expired
    pub async fn count(
        pool: &PgPool,
        leased: bool,
        probation: bool,
        now: i64,
    ) -> Result<usize, sqlx::Error> {
        Ok(sqlx::query_scalar!(
            r#"SELECT COUNT(addr) as "count_addr!" FROM leases_v6 WHERE leased = $1 AND probation = $2 AND expires_at > $3"#,
            leased,
            probation,
            now
        )
        .fetch_one(pool)
        .await? as usize)
    }

    /// all leases_v6 bindings (IA_NA addresses and IA_PD prefixes)
    pub async fn select_all(pool: &PgPool) -> Result<Vec<State>, sqlx::Error> {
        Ok(sqlx::query!("SELECT * FROM leases_v6")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|cur| {
                to_state(
                    &cur.addr,
                    cur.prefix_len,
                    cur.client_id,
                    &cur.network,
                    cur.expires_at,
                    cur.leased,
                    cur.probation,
                )
            })
            .collect())
    }
}

#[cfg(test)]
mod conformance {
    storage_conformance_tests!(crate::postgres::PostgresDb::new_test());
}

#[cfg(test)]
mod link_tests {
    use super::*;

    #[test]
    fn clocks_a_second_apart_agree() {
        let clock = DbClock::new();
        for (measured, used) in [(0, 0), (1, 0), (-1, 0), (90, 90), (-90, -90), (1, 0)] {
            clock.set(measured);
            assert_eq!(clock.offset.load(Ordering::Relaxed), used, "{measured}");
        }
    }

    /// Two servers whose clocks differ by ten minutes agree on what has expired.
    #[tokio::test]
    async fn leases_expire_by_the_clock_of_the_database() -> Result<(), sqlx::Error> {
        let db = PostgresDb::new_test().await?;
        let (ip, net) = ("10.0.0.5".parse().unwrap(), "10.0.0.0".parse().unwrap());
        let in_five_minutes = util::to_systime(util::systime_epoch(SystemTime::now()) + 300);
        db.insert(ip, net, b"a", in_five_minutes, Some(IpState::Lease))
            .await?;

        // our clock is behind the database's: the lease has expired by then
        db.clock.set(600);
        assert_eq!(db.get_id(b"a").await?, None);
        // and what is written now is in the time of the database
        assert!(
            db.update_expired(ip, Some(IpState::Lease), b"b", in_five_minutes)
                .await?
        );
        assert_eq!(db.get_id(b"b").await?, Some(ip));
        let read = db.get(ip).await?.unwrap();
        assert_eq!(read.as_ref().expires_at(), in_five_minutes);
        let stored: i64 = sqlx::query_scalar("SELECT expires_at FROM leases")
            .fetch_one(&db.inner)
            .await?;
        assert_eq!(stored, util::systime_epoch(in_five_minutes) + 600);
        Ok(())
    }

    /// Clients that need a new address at the same moment all get one at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_allocations_need_no_retries() -> Result<(), sqlx::Error> {
        let db = PostgresDb::new_test().await?;
        for (start, end, net) in [
            ("10.0.0.1", "10.0.0.254", "10.0.0.0"),
            ("2001:db8::1", "2001:db8::ff", "2001:db8::"),
        ] {
            let range: RangeInclusive<IpAddr> = start.parse().unwrap()..=end.parse().unwrap();
            let net = net.parse().unwrap();
            let expires_at = SystemTime::now() + std::time::Duration::from_secs(60);
            let mut tasks = tokio::task::JoinSet::new();
            for id in 0u8..40 {
                let (db, range) = (db.clone(), range.clone());
                tasks.spawn(async move {
                    db.insert_max_in_range(range, &HashSet::new(), net, &[id], expires_at, None)
                        .await
                });
            }
            let mut seen = HashSet::new();
            while let Some(ip) = tasks.join_next().await {
                assert!(seen.insert(ip.unwrap()?.unwrap()));
            }
            assert_eq!(seen.len(), 40);
        }
        Ok(())
    }

    /// Neither family reads the live leases of a range to find an address. The rows
    /// are stored in order of address, like those of a range that filled up, which
    /// makes reading them by address look cheap.
    #[tokio::test]
    async fn next_expired_uses_the_indexes() -> Result<(), sqlx::Error> {
        use sqlx::Row;
        let db = PostgresDb::new_test().await?;
        sqlx::raw_sql(
            "INSERT INTO leases (ip, client_id, leased, expires_at, network)
                SELECT n, int4send(n), TRUE, 4000000000 + n, 0
                FROM generate_series(1, 20000) n;
            INSERT INTO leases_v6 (addr, client_id, leased, expires_at, network)
                SELECT int8send(0) || int8send(n), int4send(n::int), TRUE, 4000000000 + n,
                    int8send(0) || int8send(0)
                FROM generate_series(1::bigint, 20000) n;
            ANALYZE leases; ANALYZE leases_v6;",
        )
        .execute(&db.inner)
        .await?;
        let (now, later) = (2_000_000_000_i64, 2_000_000_060_i64);
        let (none, none_v6): ([i64; 0], [Vec<u8>; 0]) = ([], []);
        let v6 = |n: u16| util_v6::to_bytes(Ipv6Addr::from(u128::from(n)));

        let explain = |sql| sqlx::AssertSqlSafe(format!("EXPLAIN {sql}"));
        let v4_plan = sqlx::query(explain(util::NEXT_EXPIRED))
            .persistent(false)
            .bind(now)
            .bind(1_i64)
            .bind(20_000_i64)
            .bind(&b"new"[..])
            .bind(false)
            .bind(later)
            .bind(&none[..])
            .bind(util::kept_until(now))
            .fetch_all(&db.inner)
            .await?;
        let v6_plan = sqlx::query(explain(util_v6::NEXT_EXPIRED))
            .persistent(false)
            .bind(now)
            .bind(&v6(1)[..])
            .bind(&v6(20_000)[..])
            .bind(&b"new"[..])
            .bind(false)
            .bind(later)
            .bind(&none_v6[..])
            .bind(util::kept_until(now))
            .fetch_all(&db.inner)
            .await?;
        for (plan, indexes) in [
            (v4_plan, ["idx_client_id", "idx_expires_ip"]),
            (v6_plan, ["idx_v6_client_id", "idx_v6_expires_addr"]),
        ] {
            let plan: Vec<String> = plan.iter().map(|row| row.get(0)).collect();
            let plan = plan.join("\n");
            for index in indexes {
                assert!(plan.contains(index), "{index} is not used:\n{plan}");
            }
            assert!(!plan.contains("Seq Scan"), "reads the table:\n{plan}");
        }

        // that is the plan for one range: a statement kept for all of them gets
        // another after a few calls
        let mut conn = db.inner.acquire().await?;
        for _ in 0..10 {
            let got =
                util::update_next_expired(&mut *conn, now, b"new", 1, 20_000, &none, later, false);
            assert_eq!(got.await?, None);
            let (start, end) = (v6(1), v6(20_000));
            let got = util_v6::update_next_expired(
                &mut *conn, now, b"new", &start, &end, &none_v6, later, false,
            );
            assert_eq!(got.await?, None);
        }
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_prepared_statements WHERE statement LIKE '%COALESCE(%'",
        )
        .persistent(false)
        .fetch_one(&mut *conn)
        .await?;
        assert_eq!(kept, 0);
        Ok(())
    }

    /// The expiry indexes are added to a database that is in use: no row changes, and
    /// `next_expired` finds the right one afterwards.
    #[tokio::test]
    async fn expiry_indexes_are_added_to_a_populated_database()
    -> Result<(), Box<dyn std::error::Error>> {
        const BEFORE: i64 = 20261223120000;
        const ROWS: &str = "SELECT string_agg(r, ';' ORDER BY r) FROM (
            SELECT l::text AS r FROM leases l UNION ALL SELECT l::text FROM leases_v6 l) t";
        const INDEXES: &str = "SELECT indexname::text FROM pg_indexes
            WHERE tablename IN ('leases', 'leases_v6') AND indexname LIKE 'idx%' ORDER BY 1";
        let name = format!("dora_test_upgrade_{}", std::process::id());
        create_database(&name, true).await?;
        let pool = PgPool::connect(&swap_db_name(&admin_base_url(), &name)).await?;
        let migrator = sqlx::migrate!("../../../migrations");
        migrator.run_to(BEFORE, &pool).await?;
        let indexes: Vec<String> = sqlx::query_scalar(INDEXES).fetch_all(&pool).await?;
        let old = [
            "idx_client_id",
            "idx_ip_expires",
            "idx_v6_addr_expires",
            "idx_v6_client_id",
        ];
        assert_eq!(indexes, old);

        // 1 is live, 2 expired, 3 expired before that, 4 released, 5 on probation;
        // then a delegated /56 that expired before all of them, and a live one
        sqlx::raw_sql(
            "INSERT INTO leases (ip, client_id, leased, expires_at, network, probation) VALUES
                (1, 'a', TRUE, 4000000000, 0, FALSE), (2, 'b', TRUE, 2000, 0, FALSE),
                (3, 'c', TRUE, 1000, 0, FALSE), (4, NULL, FALSE, 0, 0, FALSE),
                (5, NULL, FALSE, 4000000000, 0, TRUE);
            INSERT INTO leases_v6 (addr, client_id, leased, expires_at, network, probation)
                SELECT int8send(0) || int8send(ip), client_id, leased, expires_at,
                    int8send(0) || int8send(0), probation
                FROM leases;
            INSERT INTO leases_v6 (addr, prefix_len, client_id, leased, expires_at, network) VALUES
                (int8send(0) || int8send(1), 56, 'p', TRUE, 0, int8send(0) || int8send(0)),
                (int8send(0) || int8send(6), 56, 'p', TRUE, 4000000000, int8send(0) || int8send(0));",
        )
        .execute(&pool)
        .await?;
        let before: String = sqlx::query_scalar(ROWS).fetch_one(&pool).await?;

        // the second time there is nothing left to do
        for _ in 0..2 {
            migrator.run(&pool).await?;
            let indexes: Vec<String> = sqlx::query_scalar(INDEXES).fetch_all(&pool).await?;
            let new = [
                "idx_client_id",
                "idx_expires_ip",
                "idx_v6_client_id",
                "idx_v6_expires_addr",
            ];
            assert_eq!(indexes, new);
            let after: String = sqlx::query_scalar(ROWS).fetch_one(&pool).await?;
            assert_eq!(after, before);
        }

        let db = PostgresDb::from_pool(pool).await;
        let (exp, none) = (
            SystemTime::now() + std::time::Duration::from_secs(60),
            HashSet::new(),
        );
        let v4 = |n: u8| IpAddr::from(Ipv4Addr::from(u32::from(n)));
        let v6 = |n: u8| IpAddr::from(Ipv6Addr::from(u128::from(n)));
        for ip in [v4, v6] {
            for (id, expected) in [
                ("a", Some(1)),
                ("x", Some(4)),
                ("y", Some(3)),
                ("z", Some(2)),
                ("0", None),
            ] {
                let got = db.next_expired(ip(1)..=ip(9), &none, ip(0), id.as_bytes(), exp, None);
                assert_eq!(got.await?, expected.map(ip), "client {id}");
            }
        }
        for (n, left) in [(1, 0), (6, 4_000_000_000)] {
            let State::Leased(info) = db.get_pd(v6(n), 56).await?.expect("the prefix") else {
                panic!("the prefix is no longer leased");
            };
            assert_eq!(info.id(), Some(&b"p"[..]));
            assert_eq!(util::systime_epoch(info.expires_at()), left);
        }
        db.inner.close().await;
        drop_test_database(&name).await?;
        Ok(())
    }

    /// A client whose own row is being written elsewhere is not made to wait.
    #[tokio::test]
    async fn next_expired_skips_the_locked_row_of_the_client() -> Result<(), sqlx::Error> {
        let db = PostgresDb::new_test().await?;
        for (net, own, other) in [
            ("10.0.0.0", "10.0.0.1", "10.0.0.2"),
            ("2001:db8::", "2001:db8::1", "2001:db8::2"),
        ] {
            let [net, own, other]: [IpAddr; 3] = [net, own, other].map(|ip| ip.parse().unwrap());
            let past = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
            db.insert(own, net, b"a", past, None).await?;
            db.insert(other, net, b"b", past, None).await?;
            let mut writer = db.inner.begin().await?;
            let lock = if own.is_ipv4() {
                "SELECT 1 FROM leases WHERE client_id = 'a' FOR UPDATE"
            } else {
                "SELECT 1 FROM leases_v6 WHERE client_id = 'a' FOR UPDATE"
            };
            sqlx::query(lock).fetch_one(&mut *writer).await?;
            let expires_at = SystemTime::now() + std::time::Duration::from_secs(60);
            let exclusions = HashSet::new();
            let pick = db.next_expired(own..=other, &exclusions, net, b"a", expires_at, None);
            let got = tokio::time::timeout(std::time::Duration::from_secs(10), pick)
                .await
                .expect("does not wait for the lock")?;
            assert_eq!(got, Some(other));
            writer.rollback().await?;
        }
        Ok(())
    }

    /// The limit is exact: an end 365 days away is kept, one a second later is not.
    #[tokio::test]
    async fn lease_end_is_kept_up_to_the_limit() -> Result<(), sqlx::Error> {
        let db = PostgresDb::new_test().await?;
        let (db, id) = (&db.inner, &b"a"[..]);
        sqlx::raw_sql(
            "INSERT INTO leases (ip, client_id, leased, expires_at, network)
                VALUES (1, 'a', TRUE, 0, 0);
            INSERT INTO leases_v6 (addr, prefix_len, client_id, leased, expires_at, network)
                SELECT int8send(0) || int8send(1), len, 'a', TRUE, 0, int8send(0) || int8send(0)
                FROM unnest(ARRAY[64, 128]) len;",
        )
        .execute(db)
        .await?;
        let addr = &util_v6::to_bytes(Ipv6Addr::from(1))[..];
        let now = 2_000_000_000_i64;
        let (limit, end) = (now + 365 * 24 * 60 * 60, now + 60);
        for (stored, expected) in [(limit, limit), (limit + 1, end)] {
            for write in 0..8 {
                for reset in [
                    "UPDATE leases SET expires_at = $1",
                    "UPDATE leases_v6 SET expires_at = $1",
                ] {
                    sqlx::query(reset).bind(stored).execute(db).await?;
                }
                let (yes, no, new_id) = (true, false, Some(id));
                let lease = Some((yes, no));
                let written = match write {
                    0 => util::update_unexpired(db, 1, id, end, now, yes, no, new_id).await?,
                    1 => util::update_expired(db, 1, id, end, now, yes, no).await?,
                    2 => util::update_next_expired(db, now, id, 1, 1, &[], end, yes).await?,
                    3 => util_v6::update_unexpired(db, addr, id, end, now, yes, no, new_id).await?,
                    4 => util_v6::update_expired(db, addr, id, end, now, yes, no).await?,
                    5 => {
                        util_v6::update_next_expired(db, now, id, addr, addr, &[], end, yes).await?
                    }
                    6 => util_v6::claim_pd(db, addr, 64, addr, id, end, now, lease)
                        .await?
                        .then_some(Ipv6Addr::from(1).into()),
                    _ => util_v6::renew_pd(db, addr, 64, id, end, now).await?,
                };
                assert!(written.is_some(), "{write} {stored}");
                let select = match write {
                    0..=2 => "SELECT expires_at FROM leases",
                    3..=5 => "SELECT expires_at FROM leases_v6 WHERE prefix_len = 128",
                    _ => "SELECT expires_at FROM leases_v6 WHERE prefix_len = 64",
                };
                let got: i64 = sqlx::query_scalar(select).fetch_one(db).await?;
                assert_eq!(got, expected, "{write} {stored}");
            }
        }
        Ok(())
    }

    /// A lease that had to wait for a longer one to be committed doesn't end before it.
    #[tokio::test]
    async fn lease_waits_for_a_longer_one() -> Result<(), Box<dyn std::error::Error>> {
        const WAITING: &str = "SELECT count(*) FROM pg_stat_activity
            WHERE datname = current_database() AND wait_event_type = 'Lock'";
        let db = PostgresDb::new_test().await?;
        let in_secs = |secs| SystemTime::now() + std::time::Duration::from_secs(secs);
        let (v4, v6): (IpAddr, IpAddr) = ("10.0.0.1".parse()?, "2001:db8::".parse()?);
        let lease = IpState::Lease;
        for (write, ip) in [
            ("update_unexpired", v4),
            ("update_unexpired", v6),
            ("update_expired", v4),
            ("update_expired", v6),
            ("claim_pd", v6),
            ("renew_pd", v6),
        ] {
            let what = format!("{write} {ip}");
            let prefix = write.ends_with("_pd");
            if prefix {
                db.upsert_pd(ip, 64, ip, b"a", in_secs(100), Some(lease))
                    .await?;
            } else {
                db.delete(ip).await?;
                db.insert(ip, ip, b"a", in_secs(100), Some(lease)).await?;
            }
            let mut longer = db.inner.begin().await?;
            let extend = if ip.is_ipv4() {
                "UPDATE leases SET expires_at = expires_at + 900"
            } else {
                "UPDATE leases_v6 SET expires_at = expires_at + 900"
            };
            sqlx::query(extend).execute(&mut *longer).await?;

            let (writer, end) = (db.clone(), in_secs(60));
            let shorter = tokio::spawn(async move {
                match write {
                    "update_unexpired" => writer
                        .update_unexpired(ip, lease, b"a", end, Some(b"a"))
                        .await
                        .map(|ip| ip.is_some()),
                    "update_expired" => writer.update_expired(ip, Some(lease), b"a", end).await,
                    "claim_pd" => writer.claim_pd(ip, 64, ip, b"a", end, Some(lease)).await,
                    _ => writer
                        .renew_pd(ip, 64, b"a", end)
                        .await
                        .map(|ip| ip.is_some()),
                }
            });
            let mut waiting = 0_i64;
            for _ in 0..500 {
                waiting = sqlx::query_scalar(WAITING).fetch_one(&db.inner).await?;
                if waiting > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert_eq!(waiting, 1, "{what} waits for the row");
            longer.commit().await?;
            assert!(shorter.await??, "{what}");
            let stored = if prefix {
                db.get_pd(ip, 64).await?
            } else {
                db.get(ip).await?
            };
            let Some(State::Leased(info)) = stored else {
                panic!("{what}: {stored:?}");
            };
            assert!(info.expires_at() > in_secs(900), "{what}: {info:?}");
        }
        Ok(())
    }

    #[test]
    fn remote_plaintext_links_are_recognized() {
        for (url, protected) in [
            ("postgres://u:p@db/d", false),
            ("postgres://u:p@db/d?sslmode=require", false),
            ("postgres://u:p@db/d?sslmode=verify-full", true),
            ("postgres://u:p@localhost/d", true),
            ("postgres://u:p@127.0.0.1/d", true),
            ("postgres://u:p@10.0.0.1/d", false),
        ] {
            let opts = PgConnectOptions::from_str(url).unwrap();
            assert_eq!(link_is_protected(&opts), protected, "{url}");
        }
    }
}
