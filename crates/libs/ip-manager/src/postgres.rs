use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    str::FromStr,
    time::SystemTime,
};

use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use sqlx::{
    ConnectOptions, Connection, PgConnection, Postgres,
    postgres::{PgConnectOptions, PgPool},
};
use tracing::debug;

use crate::{
    ClientInfo, ConfigCandidateRecord, DnsRecord, IpState, OperationRecord, OperationStatus,
    RuntimeReservationRecord, State, Storage,
};

#[derive(Debug)]
pub struct PostgresDb {
    inner: PgPool,
}

impl Clone for PostgresDb {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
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

        let inner = PgPool::connect_with(opts).await?;
        Ok(Self { inner })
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
        Ok(Self { inner })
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
        sqlx::query(&format!("DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"))
            .execute(&mut admin)
            .await?;
    }
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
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
    sqlx::query(&format!("DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"))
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

    /// find the next expired IP in the range, or where client_id matches,
    /// and update it with the new client_id & expiry & state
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
                let now = util::systime_epoch(SystemTime::now());
                let (leased, _probate) = state.unwrap_or(IpState::Reserve).into();

                Ok(util::update_next_expired(
                    &self.inner,
                    now,
                    id,
                    start_ip,
                    end_ip,
                    &excluded.map(|ip| util::to_i64(*ip)).collect::<Vec<_>>(),
                    util::systime_epoch(expires_at),
                    leased,
                )
                .await?)
            }
            (IpAddr::V6(start), IpAddr::V6(end), IpAddr::V6(_network)) => {
                let now = util::systime_epoch(SystemTime::now());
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
                    util::systime_epoch(expires_at),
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
                        util::systime_epoch(expires_at),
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
                        util::systime_epoch(expires_at),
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
                util::systime_epoch(expires_at),
                util::systime_epoch(SystemTime::now()),
                lease,
                probation,
            )
            .await?
            .is_some()),
            IpAddr::V6(ip) => Ok(util_v6::update_expired(
                &self.inner,
                &util_v6::to_bytes(ip),
                id,
                util::systime_epoch(expires_at),
                util::systime_epoch(SystemTime::now()),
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
                    util::systime_epoch(expires_at),
                    util::systime_epoch(SystemTime::now()),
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
                    util::systime_epoch(expires_at),
                    util::systime_epoch(SystemTime::now()),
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
        match ip {
            IpAddr::V4(ip) => {
                util::update_ip(
                    &self.inner,
                    u32::from(ip) as i64,
                    id,
                    util::systime_epoch(expires_at),
                    lease,
                    probation,
                )
                .await
            }
            IpAddr::V6(ip) => {
                util_v6::update_ip(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    id,
                    util::systime_epoch(expires_at),
                    lease,
                    probation,
                )
                .await
            }
        }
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
                let expires_at = util::systime_epoch(expires_at);
                let state = state.map(|s| s.into());
                util::insert(&self.inner, ip, network, id, expires_at, state).await
            }
            (IpAddr::V6(ip), IpAddr::V6(network)) => {
                util_v6::insert(
                    &self.inner,
                    &util_v6::to_bytes(ip),
                    &util_v6::to_bytes(network),
                    id,
                    util::systime_epoch(expires_at),
                    state.map(|s| s.into()),
                )
                .await
            }
            _ => panic!("mixed v4/v6 address families in insert"),
        }
    }

    async fn get(&self, ip: IpAddr) -> Result<Option<State>, Self::Error> {
        match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip) as i64;
                util::find(&self.inner, ip).await
            }
            IpAddr::V6(ip) => util_v6::find(&self.inner, &util_v6::to_bytes(ip)).await,
        }
    }

    async fn get_id(&self, id: &[u8]) -> Result<Option<IpAddr>, Self::Error> {
        util::find_by_id(&self.inner, id, util::systime_epoch(SystemTime::now())).await
    }

    async fn get_id_v6(&self, id: &[u8]) -> Result<Option<IpAddr>, Self::Error> {
        util_v6::find_by_id(&self.inner, id, util::systime_epoch(SystemTime::now())).await
    }

    async fn get_pd(&self, prefix: IpAddr, prefix_len: u8) -> Result<Option<State>, Self::Error> {
        match prefix {
            IpAddr::V6(ip) => {
                util_v6::find_pd(&self.inner, &util_v6::to_bytes(ip), prefix_len as i64).await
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
                    util::systime_epoch(expires_at),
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
                    util::systime_epoch(expires_at),
                    util::systime_epoch(SystemTime::now()),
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
        .bind(util::systime_epoch(SystemTime::now()))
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

    async fn get_id_pd(&self, id: &[u8]) -> Result<Option<(IpAddr, u8)>, Self::Error> {
        util_v6::find_by_id_pd(&self.inner, id, util::systime_epoch(SystemTime::now())).await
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
                    util::systime_epoch(expires_at),
                    util::systime_epoch(SystemTime::now()),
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
                util_v6::release_pd(&self.inner, &util_v6::to_bytes(ip), prefix_len as i64, id)
                    .await
            }
            IpAddr::V4(_) => Ok(None),
        }
    }

    async fn release_ip(&self, ip: IpAddr, id: &[u8]) -> Result<Option<ClientInfo>, Self::Error> {
        match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip) as i64;
                util::release_ip(&self.inner, ip, id).await
            }
            IpAddr::V6(ip) => util_v6::release_ip(&self.inner, &util_v6::to_bytes(ip), id).await,
        }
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
        util::held_in_range(
            &self.inner,
            u32::from(*range.start()) as i64,
            u32::from(*range.end()) as i64,
            id,
            util::systime_epoch(SystemTime::now()),
        )
        .await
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
            util::systime_epoch(SystemTime::now()),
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
        util::take_stale_dns_records(
            &self.inner,
            limit as i64,
            util::systime_epoch(SystemTime::now()),
        )
        .await
    }

    async fn count(&self, state: IpState) -> Result<usize, Self::Error> {
        let (lease, probation) = state.into();
        let now = util::systime_epoch(SystemTime::now());
        // count both v4 and v6 bindings
        let v4 = util::count(&self.inner, lease, probation, now).await?;
        let v6 = util_v6::count(&self.inner, lease, probation, now).await?;
        Ok(v4 + v6)
    }

    async fn select_all(&self) -> Result<Vec<State>, Self::Error> {
        let mut all = util::select_all(&self.inner).await?;
        all.extend(util_v6::select_all(&self.inner).await?);
        Ok(all)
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

    async fn list_config_candidates(&self) -> Result<Vec<ConfigCandidateRecord>, Self::Error> {
        let rows = sqlx::query!(
            r#"SELECT candidate_id AS "candidate_id!", status AS "status!",
                      document AS "document!", message AS "message?",
                      validation AS "validation?", created_at AS "created_at!",
                      activated_at AS "activated_at?"
               FROM config_candidates ORDER BY created_at DESC"#
        )
        .fetch_all(&self.inner)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| ConfigCandidateRecord {
                candidate_id: r.candidate_id,
                status: r.status,
                document: r.document,
                message: r.message,
                validation: r.validation,
                created_at: util::to_systime(r.created_at),
                activated_at: r.activated_at.map(util::to_systime),
            })
            .collect())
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
}

mod util {
    use super::*;
    // address stepping + timestamp helpers are shared by every backend
    pub use crate::common::{
        GapFinder, first_available, inc_ip, into_clientinfo, systime_epoch, to_systime,
    };

    /// An IPv4 address as stored in the `leases` table.
    pub fn to_i64(ip: IpAddr) -> i64 {
        match ip {
            IpAddr::V4(ip) => u32::from(ip) as i64,
            IpAddr::V6(_) => panic!("v6 address in the v4 lease table"),
        }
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

    /// returns the first expired IP in a range, or where the id matches
    /// expires_at can refer to IPs under probation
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
        // The id-match branch is range-bounded (`ip >= $2 AND ip <= $3`) just
        // like the expired branch: without it, a client that holds a lease in a
        // DIFFERENT range/network could have that out-of-range row matched,
        // mutated, and returned here -- the caller would then see it out of range
        // and release it, destroying the client's other binding.
        //
        // The subselect locks the row it picks and skips rows another allocation
        // holds: without the lock, two concurrent callers pick the same row, and
        // the second overwrites the first's fresh binding.
        //
        // Runtime query (not the `query!` macro) so no offline sqlx cache entry
        // is needed for this modified SQL; matches the pattern used elsewhere in
        // this file.
        let ip: Option<i64> = sqlx::query_scalar(
            r#"
            UPDATE leases
            SET
                client_id = $4, leased = $5, expires_at = $6, probation = FALSE
            WHERE ip =
               (
                   SELECT ip
                    FROM leases
                    WHERE
                        ip >= $2 AND ip <= $3
                        AND (expires_at < $1 OR client_id = $4)
                        AND ip <> ALL($7)
                    ORDER BY ip LIMIT 1
                    FOR UPDATE SKIP LOCKED
                )
            RETURNING ip
            "#,
        )
        .bind(now)
        .bind(start_ip)
        .bind(end_ip)
        .bind(id)
        .bind(leased)
        .bind(expires_at)
        .bind(excluded)
        .fetch_optional(conn)
        .await?;
        Ok(ip.map(|ip| IpAddr::V4(Ipv4Addr::from(ip as u32))))
    }

    /// updates an entry if the ip & id match and not expired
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
        // subselect both callers would take the same row.
        let updated: Option<i64> = sqlx::query_scalar(
            "UPDATE leases \
             SET leased = $4, expires_at = $5, probation = $6, client_id = $7 \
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
        .fetch_optional(conn)
        .await?;
        Ok(updated.map(|ip| IpAddr::V4(Ipv4Addr::from(ip as u32))))
    }

    /// updates an entry if the ip & id match
    /// or if the entry is expired and the ip matches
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
        // subselect both callers would take the same row.
        let updated: Option<i64> = sqlx::query_scalar(
            "UPDATE leases \
             SET client_id = $2, leased = $4, expires_at = $5, probation = $6 \
             WHERE ip = $3 AND (expires_at < $1 OR client_id = $2) \
             RETURNING ip",
        )
        .bind(now)
        .bind(client_id)
        .bind(ip)
        .bind(leased)
        .bind(expires_at)
        .bind(probation)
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
    use super::util::{GAP_PAGE, GapFinder, into_clientinfo, to_systime};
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
                cur.client_id,
                &cur.network,
                cur.expires_at,
                cur.leased,
                cur.probation,
            )
        }))
    }

    pub async fn find_by_id(
        pool: &PgPool,
        id: &[u8],
        now: i64,
    ) -> Result<Option<IpAddr>, sqlx::Error> {
        Ok(sqlx::query!(
            "SELECT addr FROM leases_v6
             WHERE client_id = $1 AND expires_at > $2 AND prefix_len = 128
             LIMIT 1",
            id,
            now
        )
        .fetch_optional(pool)
        .await?
        .map(|cur| from_bytes(&cur.addr)))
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
                cur.client_id,
                &cur.network,
                cur.expires_at,
                cur.leased,
                cur.probation,
            )
        }))
    }

    /// returns the first expired address in a range, or where the id matches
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
        // The id-match branch is range-bounded (`addr >= $2 AND addr <= $3`)
        // like the expired branch, so a client's binding in another range can't
        // be matched/mutated/returned and then released by the caller. The row
        // lock makes the pick exclusive (see the v4 `update_next_expired`). Runtime
        // query (not `query!`) so the modified SQL needs no offline sqlx cache.
        let addr: Option<Vec<u8>> = sqlx::query_scalar(
            r#"
            UPDATE leases_v6
            SET client_id = $4, leased = $5, expires_at = $6, probation = FALSE
            WHERE prefix_len = 128 AND addr =
               (
                   SELECT addr FROM leases_v6
                   WHERE prefix_len = 128
                     AND addr >= $2 AND addr <= $3
                     AND (expires_at < $1 OR client_id = $4)
                     AND addr <> ALL($7)
                   ORDER BY addr LIMIT 1
                   FOR UPDATE SKIP LOCKED
               )
            RETURNING addr
            "#,
        )
        .bind(now)
        .bind(start)
        .bind(end)
        .bind(id)
        .bind(leased)
        .bind(expires_at)
        .bind(excluded)
        .fetch_optional(conn)
        .await?;
        Ok(addr.map(|addr| from_bytes(&addr)))
    }

    /// updates an entry if the addr & id match and not expired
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
        // subselect both callers would take the same row.
        let updated: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE leases_v6 \
             SET leased = $4, expires_at = $5, probation = $6, client_id = $7 \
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
        .fetch_optional(conn)
        .await?;
        Ok(updated.map(|addr| from_bytes(&addr)))
    }

    /// updates an entry if the addr & id match, or if expired and addr matches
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
        // subselect both callers would take the same row.
        let updated: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE leases_v6 \
             SET client_id = $2, leased = $4, expires_at = $5, probation = $6 \
             WHERE addr = $3 AND prefix_len = 128 AND (expires_at < $1 OR client_id = $2) \
             RETURNING addr",
        )
        .bind(now)
        .bind(client_id)
        .bind(addr)
        .bind(leased)
        .bind(expires_at)
        .bind(probation)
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
    /// (blocked) instead of silently overwriting the first winner.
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
                 client_id = EXCLUDED.client_id, expires_at = EXCLUDED.expires_at,
                 network = EXCLUDED.network, leased = EXCLUDED.leased,
                 probation = EXCLUDED.probation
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
        .fetch_optional(pool)
        .await?;
        Ok(claimed.is_some())
    }

    /// look up a client's delegated prefix (base + length) by identity. Never
    /// returns IA_NA rows (prefix_len 128).
    pub async fn find_by_id_pd(
        pool: &PgPool,
        id: &[u8],
        now: i64,
    ) -> Result<Option<(IpAddr, u8)>, sqlx::Error> {
        Ok(sqlx::query!(
            "SELECT addr, prefix_len FROM leases_v6
             WHERE client_id = $1 AND expires_at > $2 AND prefix_len != 128
             LIMIT 1",
            id,
            now
        )
        .fetch_optional(pool)
        .await?
        .map(|cur| (from_bytes(&cur.addr), cur.prefix_len as u8)))
    }

    /// extend an existing, unexpired delegated prefix if the id matches.
    pub async fn renew_pd(
        pool: &PgPool,
        addr: &[u8],
        prefix_len: i64,
        client_id: &[u8],
        expires_at: i64,
        now: i64,
    ) -> Result<Option<IpAddr>, sqlx::Error> {
        Ok(sqlx::query!(
            r#"UPDATE leases_v6 SET leased = TRUE, expires_at = $4, probation = FALSE
               WHERE addr = $1 AND prefix_len = $2 AND client_id = $3 AND expires_at > $5
               RETURNING addr"#,
            addr,
            prefix_len,
            client_id,
            expires_at,
            now
        )
        .fetch_optional(pool)
        .await?
        .map(|cur| from_bytes(&cur.addr)))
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
