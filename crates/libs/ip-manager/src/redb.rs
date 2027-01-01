//! Embedded [`redb`] implementation of [`Storage`] for the single-process
//! `dora-embedded` binary.
//!
//! One process owns the database file (redb takes an exclusive file lock), so
//! the only concurrency is between tokio tasks inside that process. Every
//! mutation is one serialized redb write transaction, which is what gives the
//! allocator its atomicity: where the Postgres backend relies on
//! `UPDATE … WHERE … RETURNING` and `ON CONFLICT`, this backend does the same
//! read-modify-write inside a single write transaction.
//!
//! Layout (all values are `postcard`-encoded records, see the `*Rec` structs):
//!
//! | table                  | key                               | value          |
//! |------------------------|-----------------------------------|----------------|
//! | `meta`                 | `"schema_version"`                | `u32`          |
//! | `leases_v4`            | `u32` host-order address          | [`LeaseRec`]   |
//! | `leases_v6_na`         | `[u8; 16]` IA_NA address          | [`LeaseRec`]   |
//! | `leases_v6_pd`         | `([u8; 16], u8)` prefix + length  | [`LeaseRec`]   |
//! | `clients_v4`, `clients_v6_na`, `clients_v6_pd` | client identity | keys of its leases |
//! | `expiry_v4`            | `(i64 expires_at, u32 address)`   | `()`           |
//! | `expiry_v6_na`         | `(i64 expires_at, [u8; 16] address)` | `()`        |
//! | `operations`           | operation id                      | [`OperationRec`] |
//! | `runtime_reservations` | `(family, ip)`                    | [`ReservationRec`] |
//! | `config_candidates`    | candidate id                      | [`CandidateRec`] |
//! | `server_state`         | `"mode"`, `"server_duid"`         | mode, DUID hex |
//!
//! redb orders integer keys numerically and byte arrays lexicographically, so
//! the scans the allocator needs (highest allocated address, address that
//! expired first) are plain key ranges. IA_NA and IA_PD bindings live in
//! separate tables, which replaces the Postgres `prefix_len = 128` filters.
//!
//! redb calls are blocking, so every operation runs on the tokio blocking pool
//! (`spawn_blocking`). Writes additionally take an async mutex first, so at
//! most one write transaction occupies a blocking thread while the rest of the
//! waiters stay cheap futures.

use std::{
    borrow::Borrow,
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use redb::{
    Database, Durability, Key, MultimapTableDefinition, ReadTransaction, ReadableDatabase,
    ReadableMultimapTable, ReadableTable, Table, TableDefinition, Value, WriteTransaction,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use tracing::{debug, trace, warn};

use crate::{
    ClientInfo, ConfigCandidateRecord, DnsRecord, IpState, OperationRecord, OperationStatus,
    RuntimeReservationRecord, State, Storage,
    common::{GapFinder, inc_ip, into_clientinfo, kept_until, systime_epoch, to_systime},
    delegated_len,
};

/// Bump when the encoding of any table changes; add an entry to [`UPGRADES`].
const SCHEMA_VERSION: u32 = 3;

const META: TableDefinition<&str, u32> = TableDefinition::new("meta");
const LEASES_V4: TableDefinition<u32, &[u8]> = TableDefinition::new("leases_v4");
const LEASES_V6: TableDefinition<[u8; 16], &[u8]> = TableDefinition::new("leases_v6_na");
const LEASES_PD: TableDefinition<([u8; 16], u8), &[u8]> = TableDefinition::new("leases_v6_pd");
/// Which addresses each client identity holds, so finding a client's lease does
/// not read a whole lease table. [`write_rec`] and [`remove_rec`] keep them, and
/// the expiry tables below, in step with the lease tables.
const CLIENTS_V4: MultimapTableDefinition<&[u8], u32> = MultimapTableDefinition::new("clients_v4");
const CLIENTS_V6: MultimapTableDefinition<&[u8], [u8; 16]> =
    MultimapTableDefinition::new("clients_v6_na");
const CLIENTS_PD: MultimapTableDefinition<&[u8], ([u8; 16], u8)> =
    MultimapTableDefinition::new("clients_v6_pd");
/// The addresses in order of expiry, so finding an expired one does not read the
/// live leases. Prefixes have none: `next_expired` does not look for them.
const EXPIRY_V4: TableDefinition<(i64, u32), ()> = TableDefinition::new("expiry_v4");
const EXPIRY_V6: TableDefinition<(i64, [u8; 16]), ()> = TableDefinition::new("expiry_v6_na");
const DNS_RECORDS: TableDefinition<u32, &[u8]> = TableDefinition::new("dns_records");
const OPERATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("operations");
const RESERVATIONS: TableDefinition<(&str, &str), &[u8]> =
    TableDefinition::new("runtime_reservations");
const CONFIG_CANDIDATES: TableDefinition<&str, &[u8]> = TableDefinition::new("config_candidates");
const SERVER_STATE: TableDefinition<&str, &str> = TableDefinition::new("server_state");

const SCHEMA_VERSION_KEY: &str = "schema_version";
const MODE_KEY: &str = "mode";
const SERVER_DUID_KEY: &str = "server_duid";
const IA_NA_PREFIX_LEN: u8 = 128;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum RedbError {
    #[error("redb database error")]
    Database(#[from] redb::DatabaseError),
    #[error("redb transaction error")]
    Transaction(#[from] redb::TransactionError),
    #[error("redb table error")]
    Table(#[from] redb::TableError),
    #[error("redb storage error")]
    Storage(#[from] redb::StorageError),
    #[error("redb commit error")]
    Commit(#[from] redb::CommitError),
    #[error("redb durability error")]
    Durability(#[from] redb::SetDurabilityError),
    #[error("failed to encode record")]
    Encode(#[source] postcard::Error),
    #[error("failed to decode record from table `{table}`")]
    Decode {
        table: &'static str,
        #[source]
        source: postcard::Error,
    },
    #[error("unknown operation status {0:?} in table `operations`")]
    InvalidStatus(String),
    #[error("malformed address of {0} bytes in a stored record")]
    InvalidAddress(usize),
    #[error("malformed server DUID in table `server_state`")]
    InvalidServerDuid(#[source] hex::FromHexError),
    #[error("key already exists: {0}")]
    AlreadyExists(String),
    #[error("database schema version {found} is newer than this build supports ({supported})")]
    SchemaTooNew { found: u32, supported: u32 },
    #[error("storage task panicked or was cancelled")]
    Poisoned(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

type Result<T, E = RedbError> = std::result::Result<T, E>;

// ---------------------------------------------------------------------------
// options
// ---------------------------------------------------------------------------

/// How commits reach the disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SyncMode {
    /// Every commit is fsynced before it returns: a lease is on disk before the
    /// ACK goes out. Costs one fsync per DHCP write (2–3 per DORA exchange).
    #[default]
    Immediate,
    /// Commits are not fsynced; a background tick issues a durable commit every
    /// [`RedbOptions::flush_interval`]. Bounds loss after a crash to that
    /// window, during which a client may hold an address the server forgot.
    Lazy,
}

impl std::str::FromStr for SyncMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "immediate" => Ok(SyncMode::Immediate),
            "lazy" => Ok(SyncMode::Lazy),
            other => Err(format!(
                "unknown sync mode `{other}` (expected immediate|lazy)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RedbOptions {
    pub sync: SyncMode,
    /// Flush period for [`SyncMode::Lazy`].
    pub flush_interval: Duration,
    /// redb page cache. redb's own default is 1 GiB, far too much for an
    /// embedded box.
    pub cache_size_bytes: usize,
    /// Enable redb's two-phase commit (slower, survives more exotic storage
    /// failures).
    pub two_phase_commit: bool,
}

impl Default for RedbOptions {
    fn default() -> Self {
        Self {
            sync: SyncMode::Immediate,
            flush_interval: Duration::from_secs(1),
            cache_size_bytes: 64 * 1024 * 1024,
            two_phase_commit: false,
        }
    }
}

// ---------------------------------------------------------------------------
// records
// ---------------------------------------------------------------------------

/// Value of every lease table. The key carries the address (and prefix
/// length); `network` is 4 or 16 bytes depending on the family.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeaseRec {
    client_id: Option<Vec<u8>>,
    network: Vec<u8>,
    expires_at: i64,
    leased: bool,
    probation: bool,
}

impl LeaseRec {
    fn is_expired(&self, now: i64) -> bool {
        self.expires_at < now
    }
    fn is_live(&self, now: i64) -> bool {
        self.expires_at > now
    }
    fn owned_by(&self, id: &[u8]) -> bool {
        self.client_id.as_deref() == Some(id)
    }
    /// Whether this is a live lease of `id`, which an offer does not replace.
    fn is_lease_of(&self, id: &[u8], now: i64) -> bool {
        self.leased && self.is_live(now) && self.owned_by(id)
    }
    /// The end to store when `id` takes over or renews this entry, as a lease if
    /// `leased`: a lease keeps the later end of its live lease, see [`kept_until`].
    fn new_end(&self, id: &[u8], leased: bool, now: i64, expires_at: SystemTime) -> i64 {
        let expires_at = systime_epoch(expires_at);
        if leased && self.is_lease_of(id, now) && self.expires_at <= kept_until(now) {
            self.expires_at.max(expires_at)
        } else {
            expires_at
        }
    }
    fn set_state(&mut self, state: Option<IpState>) {
        let (leased, probation) = flags(state);
        self.leased = leased;
        self.probation = probation;
    }
    fn into_state(self, ip: IpAddr) -> Result<State> {
        self.into_pd_state(ip, IA_NA_PREFIX_LEN)
    }
    /// Like [`Self::into_state`], for the prefix `ip`/`prefix_len`.
    fn into_pd_state(self, ip: IpAddr, prefix_len: u8) -> Result<State> {
        let network = ip_from_bytes(&self.network)?;
        Ok(into_clientinfo(
            ClientInfo {
                ip,
                id: self.client_id,
                network,
                expires_at: to_systime(self.expires_at),
                delegated_len: delegated_len(prefix_len),
            },
            self.leased,
            self.probation,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperationRec {
    action: String,
    status: String,
    actor: Option<String>,
    input_summary: Option<String>,
    result: Option<String>,
    error_code: Option<String>,
    error_message: Option<String>,
    created_at: i64,
    started_at: Option<i64>,
    completed_at: Option<i64>,
}

impl OperationRec {
    fn from_record(op: &OperationRecord) -> Self {
        Self {
            action: op.action.clone(),
            status: op.status.as_str().to_owned(),
            actor: op.actor.clone(),
            input_summary: op.input_summary.clone(),
            result: op.result.clone(),
            error_code: op.error_code.clone(),
            error_message: op.error_message.clone(),
            created_at: systime_epoch(op.created_at),
            started_at: op.started_at.map(systime_epoch),
            completed_at: op.completed_at.map(systime_epoch),
        }
    }
    fn into_record(self, operation_id: String) -> Result<OperationRecord> {
        let status = OperationStatus::from_db_str(&self.status)
            .ok_or_else(|| RedbError::InvalidStatus(self.status.clone()))?;
        Ok(OperationRecord {
            operation_id,
            action: self.action,
            status,
            actor: self.actor,
            input_summary: self.input_summary,
            result: self.result,
            error_code: self.error_code,
            error_message: self.error_message,
            created_at: to_systime(self.created_at),
            started_at: self.started_at.map(to_systime),
            completed_at: self.completed_at.map(to_systime),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReservationRec {
    prefix: Option<String>,
    network: Option<String>,
    match_json: String,
    options_json: Option<String>,
    class: Option<String>,
    lease_time: Option<i64>,
    created_at: i64,
}

impl ReservationRec {
    fn from_record(r: &RuntimeReservationRecord) -> Self {
        Self {
            prefix: r.prefix.clone(),
            network: r.network.clone(),
            match_json: r.match_json.clone(),
            options_json: r.options_json.clone(),
            class: r.class.clone(),
            lease_time: r.lease_time,
            created_at: systime_epoch(r.created_at),
        }
    }
    fn into_record(self, family: String, ip: String) -> RuntimeReservationRecord {
        RuntimeReservationRecord {
            family,
            ip,
            prefix: self.prefix,
            network: self.network,
            match_json: self.match_json,
            options_json: self.options_json,
            class: self.class,
            lease_time: self.lease_time,
            created_at: to_systime(self.created_at),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CandidateRec {
    status: String,
    document: String,
    message: Option<String>,
    validation: Option<String>,
    created_at: i64,
    activated_at: Option<i64>,
}

impl CandidateRec {
    fn from_record(c: &ConfigCandidateRecord) -> Self {
        Self {
            status: c.status.clone(),
            document: c.document.clone(),
            message: c.message.clone(),
            validation: c.validation.clone(),
            created_at: systime_epoch(c.created_at),
            activated_at: c.activated_at.map(systime_epoch),
        }
    }
    fn into_record(self, candidate_id: String) -> ConfigCandidateRecord {
        ConfigCandidateRecord {
            candidate_id,
            status: self.status,
            document: self.document,
            message: self.message,
            validation: self.validation,
            created_at: to_systime(self.created_at),
            activated_at: self.activated_at.map(to_systime),
        }
    }
}

// ---------------------------------------------------------------------------
// encoding helpers
// ---------------------------------------------------------------------------

fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    postcard::to_allocvec(v).map_err(RedbError::Encode)
}

fn decode<T: DeserializeOwned>(table: &'static str, bytes: &[u8]) -> Result<T> {
    postcard::from_bytes(bytes).map_err(|source| RedbError::Decode { table, source })
}

/// `(leased, probation)` for a state; `None` means Reserve.
fn flags(state: Option<IpState>) -> (bool, bool) {
    state.unwrap_or(IpState::Reserve).into()
}

fn now_epoch() -> i64 {
    systime_epoch(SystemTime::now())
}

fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn ip_from_bytes(b: &[u8]) -> Result<IpAddr> {
    match b.len() {
        4 => Ok(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).unwrap()))),
        16 => Ok(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap()))),
        n => Err(RedbError::InvalidAddress(n)),
    }
}

fn v6_octets(ip: IpAddr) -> Option<[u8; 16]> {
    match ip {
        IpAddr::V6(a) => Some(a.octets()),
        IpAddr::V4(_) => None,
    }
}

type LeaseTable<K> = TableDefinition<'static, K, &'static [u8]>;
type ClientIndex<K> = MultimapTableDefinition<'static, &'static [u8], K>;
type ExpiryIndex<K> = TableDefinition<'static, (i64, K), ()>;

/// Key of a lease table, with the indexes of its rows by client identity and, for
/// addresses, by expiry.
trait LeaseKey: Key + for<'a> Value<SelfType<'a> = Self> + Copy + 'static {
    const TABLE: LeaseTable<Self>;
    const CLIENTS: ClientIndex<Self>;
    const EXPIRY: Option<ExpiryIndex<Self>>;
    fn state_of(key: Self::SelfType<'_>, rec: LeaseRec) -> Result<State>;
}

impl LeaseKey for u32 {
    const TABLE: LeaseTable<Self> = LEASES_V4;
    const CLIENTS: ClientIndex<Self> = CLIENTS_V4;
    const EXPIRY: Option<ExpiryIndex<Self>> = Some(Self::BY_EXPIRY);
    fn state_of(key: u32, rec: LeaseRec) -> Result<State> {
        rec.into_state(Self::ip_of(key))
    }
}

impl LeaseKey for [u8; 16] {
    const TABLE: LeaseTable<Self> = LEASES_V6;
    const CLIENTS: ClientIndex<Self> = CLIENTS_V6;
    const EXPIRY: Option<ExpiryIndex<Self>> = Some(Self::BY_EXPIRY);
    fn state_of(key: [u8; 16], rec: LeaseRec) -> Result<State> {
        rec.into_state(Self::ip_of(key))
    }
}

impl LeaseKey for ([u8; 16], u8) {
    const TABLE: LeaseTable<Self> = LEASES_PD;
    const CLIENTS: ClientIndex<Self> = CLIENTS_PD;
    const EXPIRY: Option<ExpiryIndex<Self>> = None;
    fn state_of((base, prefix_len): ([u8; 16], u8), rec: LeaseRec) -> Result<State> {
        rec.into_pd_state(IpAddr::V6(Ipv6Addr::from(base)), prefix_len)
    }
}

/// The two single-address lease tables (v4, v6 IA_NA) share every allocator
/// operation; this trait is what lets those operations be written once.
trait AddrKey: LeaseKey {
    /// The expiry index, which every address table has: [`LeaseKey::EXPIRY`].
    const BY_EXPIRY: ExpiryIndex<Self>;
    /// Caller guarantees `ip` is of this family (`Storage` panics on a mixed
    /// family, like the Postgres backend).
    fn key_of(ip: IpAddr) -> Self::SelfType<'static>;
    fn ip_of(key: Self::SelfType<'_>) -> IpAddr;
}

impl AddrKey for u32 {
    const BY_EXPIRY: ExpiryIndex<Self> = EXPIRY_V4;
    fn key_of(ip: IpAddr) -> u32 {
        match ip {
            IpAddr::V4(a) => u32::from(a),
            IpAddr::V6(_) => panic!("v6 address in the v4 lease table"),
        }
    }
    fn ip_of(key: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(key))
    }
}

impl AddrKey for [u8; 16] {
    const BY_EXPIRY: ExpiryIndex<Self> = EXPIRY_V6;
    fn key_of(ip: IpAddr) -> [u8; 16] {
        match ip {
            IpAddr::V6(a) => a.octets(),
            IpAddr::V4(_) => panic!("v4 address in the v6 lease table"),
        }
    }
    fn ip_of(key: [u8; 16]) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(key))
    }
}

/// Run `$body` with `K` bound to the lease-table key type of `$ip`'s family.
macro_rules! by_family {
    ($ip:expr, |$K:ident| $body:expr) => {
        match $ip {
            IpAddr::V4(_) => {
                type $K = u32;
                $body
            }
            IpAddr::V6(_) => {
                type $K = [u8; 16];
                $body
            }
        }
    };
}

fn read_rec<'k, K, T>(table: &T, key: impl Borrow<K::SelfType<'k>>) -> Result<Option<LeaseRec>>
where
    K: Key + 'static,
    T: ReadableTable<K, &'static [u8]>,
{
    match table.get(key)? {
        Some(guard) => Ok(Some(decode("leases", guard.value())?)),
        None => Ok(None),
    }
}

/// Store `rec` at `key` and index it under its owner and its expiry.
fn write_rec<'k, K: LeaseKey>(
    txn: &WriteTransaction,
    table: &mut Table<'_, K, &'static [u8]>,
    key: impl Borrow<K::SelfType<'k>>,
    rec: &LeaseRec,
) -> Result<()> {
    let key = key.borrow();
    let bytes = encode(rec)?;
    let old: Option<LeaseRec> = table
        .insert(key, bytes.as_slice())?
        .map(|old| decode("leases", old.value()))
        .transpose()?;
    let old_expiry = old.as_ref().map(|old| old.expires_at);
    let old_id = old.and_then(|old| old.client_id);
    if old_id != rec.client_id {
        let mut clients = txn.open_multimap_table(K::CLIENTS)?;
        if let Some(id) = &old_id {
            clients.remove(id.as_slice(), key)?;
        }
        if let Some(id) = &rec.client_id {
            clients.insert(id.as_slice(), key)?;
        }
    }
    move_expiry::<K>(txn, *key, old_expiry, Some(rec.expires_at))
}

/// Replace the entry of `key` in the expiry index, if its table has one. `None`
/// stands for no record.
fn move_expiry<K: LeaseKey>(
    txn: &WriteTransaction,
    key: K,
    old: Option<i64>,
    new: Option<i64>,
) -> Result<()> {
    let Some(index) = K::EXPIRY.filter(|_| old != new) else {
        return Ok(());
    };
    let mut expiry = txn.open_table(index)?;
    if let Some(old) = old {
        let removed = expiry.remove((old, key))?;
        debug_assert!(removed.is_some(), "every address has an expiry entry");
    }
    if let Some(new) = new {
        expiry.insert((new, key), ())?;
    }
    Ok(())
}

/// Delete the record at `key` and its index entries.
fn remove_rec<'k, K: LeaseKey>(
    txn: &WriteTransaction,
    key: impl Borrow<K::SelfType<'k>>,
) -> Result<()> {
    let key = key.borrow();
    let mut table = txn.open_table(K::TABLE)?;
    let old: Option<LeaseRec> = table
        .remove(key)?
        .map(|old| decode("leases", old.value()))
        .transpose()?;
    let Some(old) = old else {
        return Ok(());
    };
    if let Some(id) = old.client_id {
        txn.open_multimap_table(K::CLIENTS)?
            .remove(id.as_slice(), key)?;
    }
    move_expiry::<K>(txn, *key, Some(old.expires_at), None)
}

/// Outcome of a write closure: whether to commit (fsync) or abort.
enum Txn<R> {
    Commit(R),
    /// Nothing changed; skip the commit (and its fsync).
    Abort(R),
}

// ---------------------------------------------------------------------------
// the store
// ---------------------------------------------------------------------------

/// An embedded redb-backed [`Storage`]. Cheap to clone (shared handle).
#[derive(Clone, Debug)]
pub struct RedbDb {
    inner: Arc<Inner>,
}

struct Inner {
    // declared before `_tmp` so the file is closed before the directory goes
    db: Database,
    write_lock: tokio::sync::Mutex<()>,
    durability: Durability,
    two_phase_commit: bool,
    path: PathBuf,
    _tmp: Option<tempfile::TempDir>,
    /// set by [`RedbDb::fail_for_test`]
    failing: AtomicBool,
    /// set by [`RedbDb::fail_inserts_for_test`]
    #[cfg(test)]
    failing_inserts: AtomicBool,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbDb")
            .field("path", &self.path)
            .field("durability", &self.durability)
            .finish_non_exhaustive()
    }
}

impl Inner {
    fn check_failing(&self) -> Result<()> {
        if self.failing.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("store fails for a test").into());
        }
        Ok(())
    }
}

impl RedbDb {
    /// Open (or create) the database file at `path` and apply any pending
    /// schema upgrades. Blocking: call it during startup (or from
    /// `spawn_blocking`). The parent directory must exist. Fails if another
    /// process holds the file.
    ///
    /// With [`SyncMode::Lazy`] a periodic flusher is spawned onto the current
    /// tokio runtime if there is one.
    pub fn open(path: impl AsRef<Path>, opts: RedbOptions) -> Result<Self> {
        Self::open_inner(path.as_ref().to_path_buf(), opts, None)
    }

    /// Open a store from a `redb:///absolute/path` URL (see
    /// [`crate::url::StorageUrl`]).
    pub fn open_url(url: &str, opts: RedbOptions) -> Result<Self> {
        let parsed: crate::url::StorageUrl = url
            .parse()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{e}")))?;
        let path = parsed
            .into_redb()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{e}")))?;
        Self::open(path, opts)
    }

    /// A fresh store in a temporary directory that lives as long as the store.
    /// Lazy sync so tests do not fsync on every commit.
    #[doc(hidden)]
    pub fn new_test() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("dora-test.redb");
        Self::open_inner(
            path,
            RedbOptions {
                sync: SyncMode::Lazy,
                flush_interval: Duration::from_secs(3600),
                ..RedbOptions::default()
            },
            Some(tmp),
        )
    }

    /// From now on every call on this store and its clones fails.
    #[doc(hidden)]
    pub async fn fail_for_test(&self) {
        self.inner.failing.store(true, Ordering::Relaxed);
    }

    /// From now on no lease can be added, for another reason than that there is
    /// one already.
    #[cfg(test)]
    pub(crate) async fn fail_inserts_for_test(&self) {
        self.inner.failing_inserts.store(true, Ordering::Relaxed);
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    fn open_inner(
        path: PathBuf,
        opts: RedbOptions,
        tmp: Option<tempfile::TempDir>,
    ) -> Result<Self> {
        debug!(path = %path.display(), ?opts, "opening redb store");
        restrict_to_owner(&path)?;
        let db = Database::builder()
            .set_cache_size(opts.cache_size_bytes)
            .create(&path)?;
        {
            let txn = db.begin_write()?;
            migrate(&txn)?;
            txn.commit()?;
        }
        let durability = match opts.sync {
            SyncMode::Immediate => Durability::Immediate,
            SyncMode::Lazy => Durability::None,
        };
        let inner = Arc::new(Inner {
            db,
            write_lock: tokio::sync::Mutex::new(()),
            durability,
            two_phase_commit: opts.two_phase_commit,
            path,
            _tmp: tmp,
            failing: AtomicBool::new(false),
            #[cfg(test)]
            failing_inserts: AtomicBool::new(false),
        });
        if opts.sync == SyncMode::Lazy {
            spawn_flusher(Arc::downgrade(&inner), opts.flush_interval);
        }
        Ok(Self { inner })
    }

    async fn with_read<R, F>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&ReadTransaction) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        inner.check_failing()?;
        tokio::task::spawn_blocking(move || {
            let txn = inner.db.begin_read()?;
            f(&txn)
        })
        .await?
    }

    async fn with_write<R, F>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&WriteTransaction) -> Result<Txn<R>> + Send + 'static,
        R: Send + 'static,
    {
        self.with_write_durability(self.inner.durability, f).await
    }

    async fn with_write_durability<R, F>(&self, durability: Durability, f: F) -> Result<R>
    where
        F: FnOnce(&WriteTransaction) -> Result<Txn<R>> + Send + 'static,
        R: Send + 'static,
    {
        // held across the blocking call: at most one write txn in the pool,
        // every other writer waits as a cheap future (FIFO)
        let _serialize = self.inner.write_lock.lock().await;
        let inner = Arc::clone(&self.inner);
        inner.check_failing()?;
        tokio::task::spawn_blocking(move || {
            let mut txn = inner.db.begin_write()?;
            txn.set_durability(durability)?;
            txn.set_two_phase_commit(inner.two_phase_commit);
            match f(&txn)? {
                Txn::Commit(r) => {
                    txn.commit()?;
                    Ok(r)
                }
                Txn::Abort(r) => {
                    txn.abort()?;
                    Ok(r)
                }
            }
            // an `Err` from `f` drops the transaction, which aborts it
        })
        .await?
    }
}

/// Make the database file readable by its owner only, creating it if needed: it
/// holds client identities and staged configs, which carry TSIG keys.
fn restrict_to_owner(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0
            && let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(mode & 0o700))
        {
            // the file of another user, on which the group may let us write
            warn!(?err, path = %path.display(), "database file is readable by other users");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Periodically issue an empty durable commit so `Durability::None` commits
/// reach the disk. Stops once the store is dropped.
fn spawn_flusher(inner: Weak<Inner>, every: Duration) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        warn!("redb lazy sync requested outside a tokio runtime; commits will not be flushed");
        return;
    };
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Some(inner) = inner.upgrade() else { break };
            let db = RedbDb { inner };
            if let Err(err) = db
                .with_write_durability(Durability::Immediate, |_| Ok(Txn::Commit(())))
                .await
            {
                warn!(?err, "redb flush failed");
            }
            trace!("redb flushed");
        }
    });
}

// ---------------------------------------------------------------------------
// schema
// ---------------------------------------------------------------------------

type Upgrade = fn(&WriteTransaction) -> Result<()>;

/// `UPGRADES[n]` migrates a store at schema version `n` to `n + 1`.
const UPGRADES: [Upgrade; SCHEMA_VERSION as usize] = [create_v1, create_v2, create_v3];

fn migrate(txn: &WriteTransaction) -> Result<()> {
    let found = txn
        .open_table(META)?
        .get(SCHEMA_VERSION_KEY)?
        .map(|g| g.value())
        .unwrap_or(0);
    if found > SCHEMA_VERSION {
        return Err(RedbError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    for (from, upgrade) in UPGRADES.iter().enumerate().skip(found as usize) {
        debug!(from, to = from + 1, "upgrading redb schema");
        upgrade(txn)?;
    }
    txn.open_table(META)?
        .insert(SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
    Ok(())
}

/// 0 → 1: create every table (so reads never hit `TableDoesNotExist`) and seed
/// the server mode, like the Postgres `server_state` migration does.
fn create_v1(txn: &WriteTransaction) -> Result<()> {
    txn.open_table(LEASES_V4)?;
    txn.open_table(LEASES_V6)?;
    txn.open_table(LEASES_PD)?;
    txn.open_table(OPERATIONS)?;
    txn.open_table(RESERVATIONS)?;
    txn.open_table(CONFIG_CANDIDATES)?;
    let mut state = txn.open_table(SERVER_STATE)?;
    if state.get(MODE_KEY)?.is_none() {
        state.insert(MODE_KEY, "normal")?;
    }
    Ok(())
}

/// 1 → 2: index the lease tables by client identity, and remember the DNS name
/// of each leased address.
fn create_v2(txn: &WriteTransaction) -> Result<()> {
    index_clients::<u32>(txn)?;
    index_clients::<[u8; 16]>(txn)?;
    index_clients::<([u8; 16], u8)>(txn)?;
    txn.open_table(DNS_RECORDS)?;
    Ok(())
}

fn index_clients<K: LeaseKey>(txn: &WriteTransaction) -> Result<()> {
    let table = txn.open_table(K::TABLE)?;
    let mut clients = txn.open_multimap_table(K::CLIENTS)?;
    for item in table.iter()? {
        let (key, rec) = item?;
        let rec: LeaseRec = decode("leases", rec.value())?;
        if let Some(id) = rec.client_id {
            clients.insert(id.as_slice(), key.value())?;
        }
    }
    Ok(())
}

/// 2 → 3: index the addresses by expiry.
fn create_v3(txn: &WriteTransaction) -> Result<()> {
    index_expiry::<u32>(txn)?;
    index_expiry::<[u8; 16]>(txn)
}

fn index_expiry<K: AddrKey>(txn: &WriteTransaction) -> Result<()> {
    let table = txn.open_table(K::TABLE)?;
    let mut expiry = txn.open_table(K::BY_EXPIRY)?;
    for item in table.iter()? {
        let (key, rec) = item?;
        let rec: LeaseRec = decode("leases", rec.value())?;
        expiry.insert((rec.expires_at, key.value()), ())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// family-generic lease operations (v4 and v6 IA_NA)
// ---------------------------------------------------------------------------

fn get_in<K: AddrKey>(txn: &ReadTransaction, ip: IpAddr) -> Result<Option<State>> {
    let table = txn.open_table(K::TABLE)?;
    match read_rec::<K, _>(&table, K::key_of(ip))? {
        Some(rec) => Ok(Some(rec.into_state(ip)?)),
        None => Ok(None),
    }
}

/// The rows owned by `id` that are still live, in key order.
fn held_by<K: LeaseKey>(txn: &ReadTransaction, id: &[u8]) -> Result<Vec<State>> {
    let table = txn.open_table(K::TABLE)?;
    let now = now_epoch();
    let mut held = Vec::new();
    for key in txn.open_multimap_table(K::CLIENTS)?.get(id)? {
        let key = key?;
        if let Some(rec) = read_rec::<K, _>(&table, key.value())?
            && rec.owned_by(id)
            && rec.is_live(now)
        {
            held.push(K::state_of(key.value(), rec)?);
        }
    }
    Ok(held)
}

fn insert_in<K: AddrKey>(
    txn: &WriteTransaction,
    ip: IpAddr,
    network: IpAddr,
    id: &[u8],
    expires_at: SystemTime,
    state: Option<IpState>,
) -> Result<Txn<()>> {
    let mut table = txn.open_table(K::TABLE)?;
    let key = K::key_of(ip);
    if table.get(&key)?.is_some() {
        return Err(RedbError::AlreadyExists(ip.to_string()));
    }
    let (leased, probation) = flags(state);
    let rec = LeaseRec {
        client_id: Some(id.to_vec()),
        network: ip_to_bytes(network),
        expires_at: systime_epoch(expires_at),
        leased,
        probation,
    };
    write_rec(txn, &mut table, key, &rec)?;
    Ok(Txn::Commit(()))
}

/// An offer met a live lease of the client: it stays one. In DHCPv4 it lasts at
/// least until `offered_until`, so that the client can still request the address.
fn keep_lease<K: AddrKey, R>(
    txn: &WriteTransaction,
    table: &mut Table<'_, K, &'static [u8]>,
    ip: IpAddr,
    mut rec: LeaseRec,
    offered_until: SystemTime,
    result: R,
) -> Result<Txn<R>> {
    let offered_until = systime_epoch(offered_until);
    if ip.is_ipv6() || rec.expires_at >= offered_until {
        return Ok(Txn::Abort(result));
    }
    rec.expires_at = offered_until;
    write_rec(txn, table, K::key_of(ip), &rec)?;
    Ok(Txn::Commit(result))
}

/// Take over the row at `ip` if it is expired or already ours; never inserts. An
/// offer does not replace our live lease, see [`keep_lease`].
fn update_expired_in<K: AddrKey>(
    txn: &WriteTransaction,
    ip: IpAddr,
    state: Option<IpState>,
    id: &[u8],
    expires_at: SystemTime,
) -> Result<Txn<bool>> {
    let mut table = txn.open_table(K::TABLE)?;
    let key = K::key_of(ip);
    let Some(mut rec) = read_rec::<K, _>(&table, &key)? else {
        return Ok(Txn::Abort(false));
    };
    let now = now_epoch();
    if !(rec.owned_by(id) || rec.is_expired(now)) {
        return Ok(Txn::Abort(false));
    }
    if flags(state) == (false, false) && rec.is_lease_of(id, now) {
        return keep_lease(txn, &mut table, ip, rec, expires_at, true);
    }
    rec.expires_at = rec.new_end(id, flags(state).0, now, expires_at);
    rec.client_id = Some(id.to_vec());
    rec.set_state(state);
    write_rec(txn, &mut table, key, &rec)?;
    Ok(Txn::Commit(true))
}

/// Update our own live row; `new_id = None` clears the owner (probation). A v4
/// offer does not replace a lease, which stays that of `id`, see [`keep_lease`].
fn update_unexpired_in<K: AddrKey>(
    txn: &WriteTransaction,
    ip: IpAddr,
    state: IpState,
    id: &[u8],
    expires_at: SystemTime,
    new_id: Option<&[u8]>,
) -> Result<Txn<Option<IpAddr>>> {
    let mut table = txn.open_table(K::TABLE)?;
    let key = K::key_of(ip);
    let Some(mut rec) = read_rec::<K, _>(&table, &key)? else {
        return Ok(Txn::Abort(None));
    };
    let now = now_epoch();
    if !(rec.owned_by(id) && rec.is_live(now)) {
        return Ok(Txn::Abort(None));
    }
    if ip.is_ipv4() && flags(Some(state)) == (false, false) && rec.leased {
        return keep_lease(txn, &mut table, ip, rec, expires_at, Some(ip));
    }
    rec.expires_at = rec.new_end(id, flags(Some(state)).0, now, expires_at);
    rec.client_id = new_id.map(<[u8]>::to_vec);
    rec.set_state(Some(state));
    write_rec(txn, &mut table, key, &rec)?;
    Ok(Txn::Commit(Some(ip)))
}

/// Unconditional update of an existing row.
fn update_ip_in<K: AddrKey>(
    txn: &WriteTransaction,
    ip: IpAddr,
    state: IpState,
    id: Option<&[u8]>,
    expires_at: SystemTime,
) -> Result<Txn<Option<State>>> {
    let mut table = txn.open_table(K::TABLE)?;
    let key = K::key_of(ip);
    let Some(mut rec) = read_rec::<K, _>(&table, &key)? else {
        return Ok(Txn::Abort(None));
    };
    rec.client_id = id.map(<[u8]>::to_vec);
    rec.expires_at = systime_epoch(expires_at);
    rec.set_state(Some(state));
    write_rec(txn, &mut table, key, &rec.clone())?;
    Ok(Txn::Commit(Some(rec.into_state(ip)?)))
}

/// Release keeps the row (expired, unowned, reserved) so the allocator can hand
/// it out again: `insert_max_in_range` moves upward from the highest allocated
/// address first, so a deleted row would only be revisited once the range is
/// used up to its end.
fn release_ip_in<K: AddrKey>(
    txn: &WriteTransaction,
    ip: IpAddr,
    id: &[u8],
) -> Result<Txn<Option<ClientInfo>>> {
    let mut table = txn.open_table(K::TABLE)?;
    let key = K::key_of(ip);
    let Some(mut rec) = read_rec::<K, _>(&table, &key)? else {
        return Ok(Txn::Abort(None));
    };
    if !rec.owned_by(id) {
        return Ok(Txn::Abort(None));
    }
    let prior = rec.clone().into_state(ip)?.into();
    rec.client_id = None;
    rec.expires_at = 0;
    rec.leased = false;
    rec.probation = false;
    write_rec(txn, &mut table, key, &rec)?;
    Ok(Txn::Commit(Some(prior)))
}

fn delete_in<K: AddrKey>(txn: &WriteTransaction, ip: IpAddr) -> Result<Txn<()>> {
    remove_rec::<K>(txn, K::key_of(ip))?;
    Ok(Txn::Commit(()))
}

/// The non-excluded address in `range` that `id` owns, live or not. With several,
/// the one that expires last, so that a running offer comes before an old lease,
/// and the lowest of those that expire together.
fn own_in_range<K: AddrKey>(
    txn: &WriteTransaction,
    table: &Table<'_, K, &'static [u8]>,
    range: &RangeInclusive<IpAddr>,
    exclusions: &HashSet<IpAddr>,
    id: &[u8],
) -> Result<Option<(IpAddr, LeaseRec)>> {
    let mut own: Option<(IpAddr, LeaseRec)> = None;
    // in order of address, and only the client's own rows
    for key in txn.open_multimap_table(K::CLIENTS)?.get(id)? {
        let key = key?.value();
        let ip = K::ip_of(key);
        if !range.contains(&ip) || exclusions.contains(&ip) {
            continue;
        }
        if let Some(rec) = read_rec::<K, _>(table, key)?
            && rec.owned_by(id)
            && own
                .as_ref()
                .is_none_or(|(_, best)| rec.expires_at > best.expires_at)
        {
            own = Some((ip, rec));
        }
    }
    Ok(own)
}

/// The non-excluded address in `range` that expired first, the lowest one of
/// those that expired together.
///
/// Reads the expiry index and the rows of `range` in step. The index ends at the
/// first live entry, but it has the expired addresses of all ranges, and there can
/// be many of them. So whichever ends first has the answer: the cost is at most
/// twice the shorter one, and a single entry if nothing has expired.
fn first_expired<K: AddrKey>(
    txn: &WriteTransaction,
    table: &Table<'_, K, &'static [u8]>,
    range: &RangeInclusive<IpAddr>,
    exclusions: &HashSet<IpAddr>,
    now: i64,
) -> Result<Option<(IpAddr, LeaseRec)>> {
    let usable = |ip: &IpAddr| range.contains(ip) && !exclusions.contains(ip);
    let mut rows = table.range(K::key_of(*range.start())..=K::key_of(*range.end()))?;
    // of the rows read so far
    let mut first: Option<(IpAddr, LeaseRec)> = None;
    for item in txn.open_table(K::BY_EXPIRY)?.iter()? {
        let (expires_at, key) = item?.0.value();
        if expires_at >= now {
            break;
        }
        let ip = K::ip_of(key);
        if usable(&ip)
            && let Some(rec) = read_rec::<K, _>(table, key)?
            && rec.is_expired(now)
        {
            return Ok(Some((ip, rec)));
        }

        let Some(row) = rows.next() else {
            return Ok(first);
        };
        let (key, value) = row?;
        let ip = K::ip_of(key.value());
        if !usable(&ip) {
            continue;
        }
        match decode::<LeaseRec>("leases", value.value()) {
            Ok(rec) => {
                if rec.is_expired(now)
                    && first
                        .as_ref()
                        .is_none_or(|(_, best)| rec.expires_at < best.expires_at)
                {
                    first = Some((ip, rec));
                }
            }
            // it may well be live, which is no reason to refuse the others
            Err(err) => debug!(?err, %ip, "skipping an unreadable lease record"),
        }
    }
    Ok(None)
}

/// Take over the address in `range` that `id` owns, or else the one that expired
/// first, see [`own_in_range`] and [`first_expired`]. The id match is range-bounded
/// on purpose so a client's binding in another range is left alone. `probation` is
/// always cleared (Postgres parity); `network` is left untouched. An offer does not
/// replace a live lease of `id`, see [`keep_lease`].
fn next_expired_in<K: AddrKey>(
    txn: &WriteTransaction,
    range: RangeInclusive<IpAddr>,
    exclusions: &HashSet<IpAddr>,
    id: &[u8],
    expires_at: SystemTime,
    state: Option<IpState>,
) -> Result<Txn<Option<IpAddr>>> {
    let mut table = txn.open_table(K::TABLE)?;
    let now = now_epoch();
    let found = match own_in_range(txn, &table, &range, exclusions, id)? {
        Some(own) => Some(own),
        None => first_expired(txn, &table, &range, exclusions, now)?,
    };
    let Some((ip, mut rec)) = found else {
        return Ok(Txn::Abort(None));
    };
    let leased = flags(state).0;
    if !leased && rec.is_lease_of(id, now) {
        return keep_lease(txn, &mut table, ip, rec, expires_at, Some(ip));
    }
    rec.expires_at = rec.new_end(id, leased, now, expires_at);
    rec.client_id = Some(id.to_vec());
    rec.leased = leased;
    rec.probation = false;
    write_rec(txn, &mut table, K::key_of(ip), &rec)?;
    Ok(Txn::Commit(Some(ip)))
}

/// Allocate the address after the highest one in `range`, or the lowest free one
/// when the range is empty or its last address is taken, honouring `exclusions`.
fn insert_max_in_range_in<K: AddrKey>(
    txn: &WriteTransaction,
    range: RangeInclusive<IpAddr>,
    exclusions: &HashSet<IpAddr>,
    network: IpAddr,
    id: &[u8],
    expires_at: SystemTime,
    state: Option<IpState>,
) -> Result<Txn<Option<IpAddr>>> {
    let mut table = txn.open_table(K::TABLE)?;
    let (start, end) = (*range.start(), *range.end());
    let max = {
        let mut iter = table.range(K::key_of(start)..=K::key_of(end))?;
        match iter.next_back() {
            Some(item) => Some(K::ip_of(item?.0.value())),
            None => None,
        }
    };
    let candidate = match max.and_then(|max| inc_ip(max, end, exclusions)) {
        Some(ip) => Some(ip),
        None => {
            let mut gap = GapFinder::new(start, end, exclusions);
            for item in table.range(K::key_of(start)..=K::key_of(end))? {
                if gap.taken(K::ip_of(item?.0.value())) {
                    break;
                }
            }
            gap.candidate()
        }
    };
    let Some(ip) = candidate else {
        return Ok(Txn::Abort(None));
    };
    let key = K::key_of(ip);
    if table.get(&key)?.is_some() {
        // cannot happen under the serialized write lock; kept as a guard
        return Err(RedbError::AlreadyExists(ip.to_string()));
    }
    let (leased, probation) = flags(state);
    let rec = LeaseRec {
        client_id: Some(id.to_vec()),
        network: ip_to_bytes(network),
        expires_at: systime_epoch(expires_at),
        leased,
        probation,
    };
    write_rec(txn, &mut table, key, &rec)?;
    Ok(Txn::Commit(Some(ip)))
}

fn select_all_in<K: AddrKey>(txn: &ReadTransaction, out: &mut Vec<State>) -> Result<()> {
    let table = txn.open_table(K::TABLE)?;
    for item in table.iter()? {
        let (k, v) = item?;
        let rec: LeaseRec = decode("leases", v.value())?;
        out.push(rec.into_state(K::ip_of(k.value()))?);
    }
    Ok(())
}

fn count_in<K: AddrKey>(txn: &ReadTransaction, want: (bool, bool), now: i64) -> Result<usize> {
    let table = txn.open_table(K::TABLE)?;
    let mut n = 0;
    for item in table.iter()? {
        let (_, v) = item?;
        let rec: LeaseRec = decode("leases", v.value())?;
        if (rec.leased, rec.probation) == want && rec.is_live(now) {
            n += 1;
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// prefix-delegation helpers (IA_PD table, or the IA_NA table for /128)
// ---------------------------------------------------------------------------

/// Where a `(prefix, prefix_len)` binding lives: Postgres keeps IA_NA and
/// IA_PD in one table keyed by `(addr, prefix_len)`, so a `/128` "prefix"
/// addresses the IA_NA row. Mirror that.
enum PdSlot {
    Na([u8; 16]),
    Pd(([u8; 16], u8)),
}

fn pd_slot(prefix: IpAddr, prefix_len: u8) -> Option<PdSlot> {
    let octets = v6_octets(prefix)?;
    Some(if prefix_len == IA_NA_PREFIX_LEN {
        PdSlot::Na(octets)
    } else {
        PdSlot::Pd((octets, prefix_len))
    })
}

fn pd_read(txn: &impl PdTables, slot: &PdSlot) -> Result<Option<LeaseRec>> {
    match slot {
        PdSlot::Na(k) => txn.read_na(k),
        PdSlot::Pd(k) => txn.read_pd(k),
    }
}

/// Read access to the two v6 tables from either transaction kind.
trait PdTables {
    fn read_na(&self, key: &[u8; 16]) -> Result<Option<LeaseRec>>;
    fn read_pd(&self, key: &([u8; 16], u8)) -> Result<Option<LeaseRec>>;
}

impl PdTables for ReadTransaction {
    fn read_na(&self, key: &[u8; 16]) -> Result<Option<LeaseRec>> {
        read_rec::<[u8; 16], _>(&self.open_table(LEASES_V6)?, key)
    }
    fn read_pd(&self, key: &([u8; 16], u8)) -> Result<Option<LeaseRec>> {
        read_rec::<([u8; 16], u8), _>(&self.open_table(LEASES_PD)?, key)
    }
}

impl PdTables for WriteTransaction {
    fn read_na(&self, key: &[u8; 16]) -> Result<Option<LeaseRec>> {
        read_rec::<[u8; 16], _>(&self.open_table(LEASES_V6)?, key)
    }
    fn read_pd(&self, key: &([u8; 16], u8)) -> Result<Option<LeaseRec>> {
        read_rec::<([u8; 16], u8), _>(&self.open_table(LEASES_PD)?, key)
    }
}

fn pd_write(txn: &WriteTransaction, slot: &PdSlot, rec: &LeaseRec) -> Result<()> {
    match slot {
        PdSlot::Na(k) => write_rec(txn, &mut txn.open_table(LEASES_V6)?, k, rec),
        PdSlot::Pd(k) => write_rec(txn, &mut txn.open_table(LEASES_PD)?, k, rec),
    }
}

fn pd_remove(txn: &WriteTransaction, slot: &PdSlot) -> Result<()> {
    match slot {
        PdSlot::Na(k) => remove_rec::<[u8; 16]>(txn, k),
        PdSlot::Pd(k) => remove_rec::<([u8; 16], u8)>(txn, k),
    }
}

// ---------------------------------------------------------------------------
// Storage impl
// ---------------------------------------------------------------------------

#[async_trait]
impl Storage for RedbDb {
    type Error = RedbError;

    async fn update_expired(
        &self,
        ip: IpAddr,
        state: Option<IpState>,
        id: &[u8],
        expires_at: SystemTime,
    ) -> Result<bool> {
        let id = id.to_vec();
        self.with_write(move |txn| {
            by_family!(ip, |K| update_expired_in::<K>(
                txn, ip, state, &id, expires_at
            ))
        })
        .await
    }

    async fn insert(
        &self,
        ip: IpAddr,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<()> {
        assert_eq!(
            ip.is_ipv4(),
            network.is_ipv4(),
            "insert: address and network must be the same family"
        );
        #[cfg(test)]
        if self.inner.failing_inserts.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("inserts fail for a test").into());
        }
        let id = id.to_vec();
        self.with_write(move |txn| {
            by_family!(ip, |K| insert_in::<K>(
                txn, ip, network, &id, expires_at, state
            ))
        })
        .await
    }

    async fn get(&self, ip: IpAddr) -> Result<Option<State>> {
        self.with_read(move |txn| by_family!(ip, |K| get_in::<K>(txn, ip)))
            .await
    }

    async fn get_id(&self, id: &[u8]) -> Result<Option<IpAddr>> {
        let id = id.to_vec();
        let held = self.with_read(move |txn| held_by::<u32>(txn, &id)).await?;
        Ok(held.first().map(|state| state.as_ref().ip()))
    }

    async fn held_v6(&self, id: &[u8]) -> Result<Vec<State>> {
        let id = id.to_vec();
        self.with_read(move |txn| held_by::<[u8; 16]>(txn, &id))
            .await
    }

    async fn get_pd(&self, prefix: IpAddr, prefix_len: u8) -> Result<Option<State>> {
        let Some(slot) = pd_slot(prefix, prefix_len) else {
            return Ok(None);
        };
        self.with_read(move |txn| match pd_read(txn, &slot)? {
            Some(rec) => Ok(Some(rec.into_pd_state(prefix, prefix_len)?)),
            None => Ok(None),
        })
        .await
    }

    async fn upsert_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<()> {
        let (Some(slot), Some(_)) = (pd_slot(prefix, prefix_len), v6_octets(network)) else {
            return Ok(());
        };
        let id = id.to_vec();
        self.with_write(move |txn| {
            let (leased, probation) = flags(state);
            let rec = LeaseRec {
                client_id: Some(id),
                network: ip_to_bytes(network),
                expires_at: systime_epoch(expires_at),
                leased,
                probation,
            };
            pd_write(txn, &slot, &rec)?;
            Ok(Txn::Commit(()))
        })
        .await
    }

    async fn claim_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<bool> {
        let (Some(slot), Some(_)) = (pd_slot(prefix, prefix_len), v6_octets(network)) else {
            return Ok(false);
        };
        let id = id.to_vec();
        self.with_write(move |txn| {
            let now = now_epoch();
            let (leased, probation) = flags(state);
            let mut end = systime_epoch(expires_at);
            if let Some(existing) = pd_read(txn, &slot)? {
                if !(existing.is_expired(now) || existing.owned_by(&id)) {
                    return Ok(Txn::Abort(false));
                }
                if !leased && !probation && existing.is_lease_of(&id, now) {
                    return Ok(Txn::Abort(true));
                }
                end = existing.new_end(&id, leased, now, expires_at);
            }
            let rec = LeaseRec {
                client_id: Some(id),
                network: ip_to_bytes(network),
                expires_at: end,
                leased,
                probation,
            };
            pd_write(txn, &slot, &rec)?;
            Ok(Txn::Commit(true))
        })
        .await
    }

    async fn taken_pds(
        &self,
        range: RangeInclusive<Ipv6Addr>,
        prefix_len: u8,
        id: &[u8],
        limit: usize,
    ) -> Result<Vec<Ipv6Addr>> {
        let id = id.to_vec();
        self.with_read(move |txn| {
            let table = txn.open_table(LEASES_PD)?;
            let now = now_epoch();
            let mut taken = Vec::new();
            for item in
                table.range((range.start().octets(), 0)..=(range.end().octets(), u8::MAX))?
            {
                let (k, v) = item?;
                let (addr, len) = k.value();
                if len != prefix_len {
                    continue;
                }
                let rec: LeaseRec = decode("leases_v6_pd", v.value())?;
                if !(rec.is_expired(now) || rec.owned_by(&id)) {
                    taken.push(Ipv6Addr::from(addr));
                    if taken.len() == limit {
                        break;
                    }
                }
            }
            Ok(taken)
        })
        .await
    }

    async fn held_pd(&self, id: &[u8]) -> Result<Vec<State>> {
        let id = id.to_vec();
        self.with_read(move |txn| held_by::<([u8; 16], u8)>(txn, &id))
            .await
    }

    async fn renew_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        id: &[u8],
        expires_at: SystemTime,
    ) -> Result<Option<IpAddr>> {
        let Some(slot) = pd_slot(prefix, prefix_len) else {
            return Ok(None);
        };
        let id = id.to_vec();
        self.with_write(move |txn| {
            let now = now_epoch();
            let Some(mut rec) = pd_read(txn, &slot)? else {
                return Ok(Txn::Abort(None));
            };
            if !(rec.owned_by(&id) && rec.is_live(now)) {
                return Ok(Txn::Abort(None));
            }
            rec.expires_at = rec.new_end(&id, true, now, expires_at);
            rec.leased = true;
            rec.probation = false;
            pd_write(txn, &slot, &rec)?;
            Ok(Txn::Commit(Some(prefix)))
        })
        .await
    }

    async fn release_pd(
        &self,
        prefix: IpAddr,
        prefix_len: u8,
        id: &[u8],
    ) -> Result<Option<ClientInfo>> {
        let Some(slot) = pd_slot(prefix, prefix_len) else {
            return Ok(None);
        };
        let id = id.to_vec();
        self.with_write(move |txn| {
            let Some(rec) = pd_read(txn, &slot)? else {
                return Ok(Txn::Abort(None));
            };
            if !rec.owned_by(&id) {
                return Ok(Txn::Abort(None));
            }
            // unlike release_ip, a released delegation is deleted (Postgres parity)
            pd_remove(txn, &slot)?;
            Ok(Txn::Commit(Some(
                rec.into_pd_state(prefix, prefix_len)?.into(),
            )))
        })
        .await
    }

    async fn select_all(&self) -> Result<Vec<State>> {
        self.with_read(|txn| {
            let mut out = Vec::new();
            select_all_in::<u32>(txn, &mut out)?;
            select_all_in::<[u8; 16]>(txn, &mut out)?;
            let pd = txn.open_table(LEASES_PD)?;
            for item in pd.iter()? {
                let (k, v) = item?;
                let rec: LeaseRec = decode("leases_v6_pd", v.value())?;
                let (base, prefix_len) = k.value();
                out.push(rec.into_pd_state(IpAddr::V6(Ipv6Addr::from(base)), prefix_len)?);
            }
            Ok(out)
        })
        .await
    }

    async fn release_ip(&self, ip: IpAddr, id: &[u8]) -> Result<Option<ClientInfo>> {
        let id = id.to_vec();
        self.with_write(move |txn| by_family!(ip, |K| release_ip_in::<K>(txn, ip, &id)))
            .await
    }

    async fn delete(&self, ip: IpAddr) -> Result<()> {
        self.with_write(move |txn| by_family!(ip, |K| delete_in::<K>(txn, ip)))
            .await
    }

    async fn held_in_range(
        &self,
        range: RangeInclusive<Ipv4Addr>,
        id: &[u8],
    ) -> Result<Vec<State>> {
        let id = id.to_vec();
        self.with_read(move |txn| {
            let table = txn.open_table(LEASES_V4)?;
            let now = now_epoch();
            let mut held = Vec::new();
            for key in txn.open_multimap_table(CLIENTS_V4)?.get(id.as_slice())? {
                let ip = Ipv4Addr::from(key?.value());
                if range.contains(&ip)
                    && let Some(rec) = read_rec::<u32, _>(&table, u32::from(ip))?
                    && rec.owned_by(&id)
                    && rec.is_live(now)
                {
                    held.push(rec.into_state(ip.into())?);
                }
            }
            Ok(held)
        })
        .await
    }

    async fn release_others(
        &self,
        range: RangeInclusive<Ipv4Addr>,
        id: &[u8],
        keep: Ipv4Addr,
        leases: bool,
    ) -> Result<Vec<Ipv4Addr>> {
        let id = id.to_vec();
        self.with_write(move |txn| {
            let mut held = Vec::new();
            for key in txn.open_multimap_table(CLIENTS_V4)?.get(id.as_slice())? {
                held.push(Ipv4Addr::from(key?.value()));
            }
            let mut table = txn.open_table(LEASES_V4)?;
            let now = now_epoch();
            let mut released = Vec::new();
            for ip in held {
                if ip == keep || !range.contains(&ip) {
                    continue;
                }
                let key = u32::from(ip);
                if let Some(mut rec) = read_rec::<u32, _>(&table, key)?
                    && rec.owned_by(&id)
                    && rec.is_live(now)
                    && !rec.probation
                    && (leases || !rec.leased)
                {
                    rec.client_id = None;
                    rec.expires_at = 0;
                    rec.leased = false;
                    write_rec(txn, &mut table, key, &rec)?;
                    released.push(ip);
                }
            }
            Ok(if released.is_empty() {
                Txn::Abort(released)
            } else {
                Txn::Commit(released)
            })
        })
        .await
    }

    async fn swap_dns_record(
        &self,
        ip: Ipv4Addr,
        new: Option<DnsRecord>,
    ) -> Result<Option<DnsRecord>> {
        self.with_write(move |txn| {
            let mut table = txn.open_table(DNS_RECORDS)?;
            let key = u32::from(ip);
            let old: Option<DnsRecord> = table
                .get(key)?
                .map(|old| decode("dns_records", old.value()))
                .transpose()?;
            if old == new {
                return Ok(Txn::Abort(None));
            }
            match &new {
                Some(new) => {
                    table.insert(key, encode(new)?.as_slice())?;
                }
                None => {
                    table.remove(key)?;
                }
            }
            Ok(Txn::Commit(old))
        })
        .await
    }

    async fn take_stale_dns_records(&self, limit: usize) -> Result<Vec<(Ipv4Addr, DnsRecord)>> {
        self.with_write(move |txn| {
            let mut table = txn.open_table(DNS_RECORDS)?;
            let leases = txn.open_table(LEASES_V4)?;
            let now = now_epoch();
            let mut stale = Vec::new();
            for item in table.iter()? {
                if stale.len() == limit {
                    break;
                }
                let (key, record) = item?;
                let leased = read_rec::<u32, _>(&leases, key.value())?
                    .is_some_and(|rec| rec.leased && rec.is_live(now));
                if !leased {
                    stale.push((
                        Ipv4Addr::from(key.value()),
                        decode("dns_records", record.value())?,
                    ));
                }
            }
            for (ip, _) in &stale {
                table.remove(u32::from(*ip))?;
            }
            Ok(if stale.is_empty() {
                Txn::Abort(stale)
            } else {
                Txn::Commit(stale)
            })
        })
        .await
    }

    async fn next_expired(
        &self,
        range: RangeInclusive<IpAddr>,
        exclusions: &HashSet<IpAddr>,
        _network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<Option<IpAddr>> {
        assert_eq!(
            range.start().is_ipv4(),
            range.end().is_ipv4(),
            "next_expired: range bounds must be the same family"
        );
        let id = id.to_vec();
        let exclusions = exclusions.clone();
        self.with_write(move |txn| {
            let start = *range.start();
            by_family!(start, |K| next_expired_in::<K>(
                txn,
                range,
                &exclusions,
                &id,
                expires_at,
                state
            ))
        })
        .await
    }

    async fn insert_max_in_range(
        &self,
        range: RangeInclusive<IpAddr>,
        exclusions: &HashSet<IpAddr>,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
        state: Option<IpState>,
    ) -> Result<Option<IpAddr>> {
        assert!(
            range.start().is_ipv4() == range.end().is_ipv4()
                && range.start().is_ipv4() == network.is_ipv4(),
            "insert_max_in_range: range and network must be the same family"
        );
        let id = id.to_vec();
        let exclusions = exclusions.clone();
        self.with_write(move |txn| {
            let start = *range.start();
            by_family!(start, |K| insert_max_in_range_in::<K>(
                txn,
                range,
                &exclusions,
                network,
                &id,
                expires_at,
                state
            ))
        })
        .await
    }

    async fn update_unexpired(
        &self,
        ip: IpAddr,
        state: IpState,
        id: &[u8],
        expires_at: SystemTime,
        new_id: Option<&[u8]>,
    ) -> Result<Option<IpAddr>> {
        let id = id.to_vec();
        let new_id = new_id.map(<[u8]>::to_vec);
        self.with_write(move |txn| {
            by_family!(ip, |K| update_unexpired_in::<K>(
                txn,
                ip,
                state,
                &id,
                expires_at,
                new_id.as_deref()
            ))
        })
        .await
    }

    async fn update_ip(
        &self,
        ip: IpAddr,
        state: IpState,
        id: Option<&[u8]>,
        expires_at: SystemTime,
    ) -> Result<Option<State>> {
        let id = id.map(<[u8]>::to_vec);
        self.with_write(move |txn| {
            by_family!(ip, |K| update_ip_in::<K>(
                txn,
                ip,
                state,
                id.as_deref(),
                expires_at
            ))
        })
        .await
    }

    async fn count(&self, state: IpState) -> Result<usize> {
        let want: (bool, bool) = state.into();
        self.with_read(move |txn| {
            let now = now_epoch();
            let mut n = count_in::<u32>(txn, want, now)?;
            n += count_in::<[u8; 16]>(txn, want, now)?;
            let pd = txn.open_table(LEASES_PD)?;
            for item in pd.iter()? {
                let (_, v) = item?;
                let rec: LeaseRec = decode("leases_v6_pd", v.value())?;
                if (rec.leased, rec.probation) == want && rec.is_live(now) {
                    n += 1;
                }
            }
            Ok(n)
        })
        .await
    }

    // ----- operations -------------------------------------------------------

    async fn insert_operation(&self, op: &OperationRecord) -> Result<()> {
        let id = op.operation_id.clone();
        let rec = OperationRec::from_record(op);
        self.with_write(move |txn| {
            let mut table = txn.open_table(OPERATIONS)?;
            if table.get(id.as_str())?.is_some() {
                return Err(RedbError::AlreadyExists(id));
            }
            table.insert(id.as_str(), encode(&rec)?.as_slice())?;
            Ok(Txn::Commit(()))
        })
        .await
    }

    async fn update_operation(&self, op: &OperationRecord) -> Result<()> {
        let id = op.operation_id.clone();
        let mut rec = OperationRec::from_record(op);
        self.with_write(move |txn| {
            let mut table = txn.open_table(OPERATIONS)?;
            let existing: Option<OperationRec> = match table.get(id.as_str())? {
                Some(g) => Some(decode("operations", g.value())?),
                None => None,
            };
            let Some(existing) = existing else {
                return Ok(Txn::Abort(()));
            };
            // an UPDATE never rewrites created_at
            rec.created_at = existing.created_at;
            table.insert(id.as_str(), encode(&rec)?.as_slice())?;
            Ok(Txn::Commit(()))
        })
        .await
    }

    async fn get_operation(&self, operation_id: &str) -> Result<Option<OperationRecord>> {
        let id = operation_id.to_owned();
        self.with_read(move |txn| {
            let table = txn.open_table(OPERATIONS)?;
            match table.get(id.as_str())? {
                Some(g) => {
                    let rec: OperationRec = decode("operations", g.value())?;
                    Ok(Some(rec.into_record(id)?))
                }
                None => Ok(None),
            }
        })
        .await
    }

    // ----- runtime reservations ---------------------------------------------

    async fn upsert_reservation(&self, res: &RuntimeReservationRecord) -> Result<()> {
        let (family, ip) = (res.family.clone(), res.ip.clone());
        let rec = ReservationRec::from_record(res);
        self.with_write(move |txn| {
            txn.open_table(RESERVATIONS)?
                .insert((family.as_str(), ip.as_str()), encode(&rec)?.as_slice())?;
            Ok(Txn::Commit(()))
        })
        .await
    }

    async fn delete_reservation(&self, family: &str, ip: &str) -> Result<bool> {
        let (family, ip) = (family.to_owned(), ip.to_owned());
        self.with_write(move |txn| {
            let removed = txn
                .open_table(RESERVATIONS)?
                .remove((family.as_str(), ip.as_str()))?
                .is_some();
            Ok(if removed {
                Txn::Commit(true)
            } else {
                Txn::Abort(false)
            })
        })
        .await
    }

    async fn get_reservation(
        &self,
        family: &str,
        ip: &str,
    ) -> Result<Option<RuntimeReservationRecord>> {
        let (family, ip) = (family.to_owned(), ip.to_owned());
        self.with_read(move |txn| {
            let table = txn.open_table(RESERVATIONS)?;
            match table.get((family.as_str(), ip.as_str()))? {
                Some(g) => {
                    let rec: ReservationRec = decode("runtime_reservations", g.value())?;
                    Ok(Some(rec.into_record(family, ip)))
                }
                None => Ok(None),
            }
        })
        .await
    }

    async fn list_reservations(&self) -> Result<Vec<RuntimeReservationRecord>> {
        self.with_read(|txn| {
            let table = txn.open_table(RESERVATIONS)?;
            let mut out = Vec::new();
            // tuple keys iterate in (family, ip) order == `ORDER BY family, ip`
            for item in table.iter()? {
                let (k, v) = item?;
                let (family, ip) = k.value();
                let rec: ReservationRec = decode("runtime_reservations", v.value())?;
                out.push(rec.into_record(family.to_owned(), ip.to_owned()));
            }
            Ok(out)
        })
        .await
    }

    // ----- config candidates ------------------------------------------------

    async fn upsert_config_candidate(&self, candidate: &ConfigCandidateRecord) -> Result<()> {
        let id = candidate.candidate_id.clone();
        let rec = CandidateRec::from_record(candidate);
        self.with_write(move |txn| {
            txn.open_table(CONFIG_CANDIDATES)?
                .insert(id.as_str(), encode(&rec)?.as_slice())?;
            Ok(Txn::Commit(()))
        })
        .await
    }

    async fn get_config_candidate(
        &self,
        candidate_id: &str,
    ) -> Result<Option<ConfigCandidateRecord>> {
        let id = candidate_id.to_owned();
        self.with_read(move |txn| {
            let table = txn.open_table(CONFIG_CANDIDATES)?;
            match table.get(id.as_str())? {
                Some(g) => {
                    let rec: CandidateRec = decode("config_candidates", g.value())?;
                    Ok(Some(rec.into_record(id)))
                }
                None => Ok(None),
            }
        })
        .await
    }

    async fn list_config_candidates(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<ConfigCandidateRecord>, usize)> {
        self.with_read(move |txn| {
            let mut out = Vec::new();
            for item in txn.open_table(CONFIG_CANDIDATES)?.iter()? {
                let (k, v) = item?;
                let mut rec: CandidateRec = decode("config_candidates", v.value())?;
                rec.document = String::new();
                out.push(rec.into_record(k.value().to_owned()));
            }
            // `ORDER BY created_at DESC`, with the id as a deterministic tie-break
            out.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| b.candidate_id.cmp(&a.candidate_id))
            });
            let total = out.len();
            Ok((out.into_iter().skip(offset).take(limit).collect(), total))
        })
        .await
    }

    async fn prune_config_candidates(&self, keep: usize) -> Result<usize> {
        self.with_write(move |txn| {
            let mut table = txn.open_table(CONFIG_CANDIDATES)?;
            let mut unused = Vec::new();
            for item in table.iter()? {
                let (k, v) = item?;
                let rec: CandidateRec = decode("config_candidates", v.value())?;
                if rec.activated_at.is_none() {
                    unused.push((rec.created_at, k.value().to_owned()));
                }
            }
            unused.sort_unstable_by(|a, b| b.cmp(a));
            let old = unused.split_off(keep.min(unused.len()));
            for (_, id) in &old {
                table.remove(id.as_str())?;
            }
            Ok(Txn::Commit(old.len()))
        })
        .await
    }

    async fn active_config_candidate(&self) -> Result<Option<ConfigCandidateRecord>> {
        self.with_read(|txn| {
            Ok(all_candidates(txn)?
                .into_iter()
                .filter(|c| c.status == "activated")
                .max_by_key(|c| c.activated_at))
        })
        .await
    }

    async fn activate_config_candidate(
        &self,
        candidate_id: &str,
        activated_at: SystemTime,
    ) -> Result<()> {
        let id = candidate_id.to_owned();
        self.with_write(move |txn| {
            let mut table = txn.open_table(CONFIG_CANDIDATES)?;
            // 1. every currently-activated candidate becomes superseded
            let activated: Vec<(String, CandidateRec)> = {
                let mut v = Vec::new();
                for item in table.iter()? {
                    let (k, val) = item?;
                    let rec: CandidateRec = decode("config_candidates", val.value())?;
                    if rec.status == "activated" {
                        v.push((k.value().to_owned(), rec));
                    }
                }
                v
            };
            for (k, mut rec) in activated {
                rec.status = "superseded".to_owned();
                table.insert(k.as_str(), encode(&rec)?.as_slice())?;
            }
            // 2. the target (if it exists) becomes activated. An unknown id
            //    leaves no active candidate, as in Postgres.
            let target: Option<CandidateRec> = match table.get(id.as_str())? {
                Some(g) => Some(decode("config_candidates", g.value())?),
                None => None,
            };
            if let Some(mut rec) = target {
                rec.status = "activated".to_owned();
                rec.activated_at = Some(systime_epoch(activated_at));
                table.insert(id.as_str(), encode(&rec)?.as_slice())?;
            }
            Ok(Txn::Commit(()))
        })
        .await
    }

    // ----- server mode -------------------------------------------------------

    async fn get_server_mode(&self) -> Result<Option<String>> {
        self.with_read(|txn| {
            let table = txn.open_table(SERVER_STATE)?;
            Ok(table.get(MODE_KEY)?.map(|g| g.value().to_owned()))
        })
        .await
    }

    async fn set_server_mode(&self, mode: &str) -> Result<()> {
        let mode = mode.to_owned();
        self.with_write(move |txn| {
            txn.open_table(SERVER_STATE)?
                .insert(MODE_KEY, mode.as_str())?;
            Ok(Txn::Commit(()))
        })
        .await
    }

    async fn server_duid_or_insert(&self, candidate: &[u8]) -> Result<Vec<u8>> {
        let candidate = candidate.to_vec();
        self.with_write(move |txn| {
            let mut table = txn.open_table(SERVER_STATE)?;
            let stored = table.get(SERVER_DUID_KEY)?.map(|g| hex::decode(g.value()));
            if let Some(duid) = stored {
                return Ok(Txn::Abort(duid.map_err(RedbError::InvalidServerDuid)?));
            }
            table.insert(SERVER_DUID_KEY, hex::encode(&candidate).as_str())?;
            Ok(Txn::Commit(candidate))
        })
        .await
    }
}

fn all_candidates(txn: &ReadTransaction) -> Result<Vec<ConfigCandidateRecord>> {
    let table = txn.open_table(CONFIG_CANDIDATES)?;
    let mut out = Vec::new();
    for item in table.iter()? {
        let (k, v) = item?;
        let rec: CandidateRec = decode("config_candidates", v.value())?;
        out.push(rec.into_record(k.value().to_owned()));
    }
    Ok(out)
}

#[cfg(test)]
mod conformance {
    storage_conformance_tests!(async { crate::redb::RedbDb::new_test() });
}

#[cfg(test)]
mod redb_tests {
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
        time::{Duration, SystemTime},
    };

    use super::*;
    use crate::IpState;

    #[tokio::test]
    async fn reopen_preserves_leases() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("persist.redb");
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        let net = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
        let exp = SystemTime::now() + Duration::from_secs(600);
        {
            let db = RedbDb::open(&path, RedbOptions::default())?;
            db.insert(ip, net, &[1, 2, 3], exp, Some(IpState::Lease))
                .await?;
            db.set_server_mode("drain").await?;
            db.server_duid_or_insert(&[0, 1, 2]).await?;
        }
        let db = RedbDb::open(&path, RedbOptions::default())?;
        let all = db.select_all().await?;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].as_ref().ip(), ip);
        assert_eq!(all[0].as_ref().id(), Some(&[1u8, 2, 3][..]));
        assert_eq!(db.get_server_mode().await?, Some("drain".to_owned()));
        assert_eq!(db.server_duid_or_insert(&[9]).await?, [0, 1, 2]);
        Ok(())
    }

    /// The limit is exact, and every condition counts on its own.
    #[test]
    fn new_end_keeps_only_a_running_lease_of_the_client() {
        let now = 2_000_000_000;
        let limit = now + 365 * 24 * 60 * 60;
        // state and end of the entry, its owner, whether a lease is stored, and its end
        for (entry, stored, owner, leased, new, expected) in [
            (IpState::Lease, now + 1000, 1, true, now + 60, now + 1000),
            (IpState::Lease, now + 1000, 1, true, now + 2000, now + 2000),
            (IpState::Lease, limit, 1, true, now + 60, limit),
            (IpState::Lease, limit + 1, 1, true, now + 60, now + 60),
            (IpState::Lease, limit + 1, 1, true, limit + 9, limit + 9),
            (IpState::Lease, now + 1000, 1, false, now + 60, now + 60),
            (IpState::Lease, now + 1000, 2, true, now + 60, now + 60),
            (IpState::Lease, now, 1, true, now - 60, now - 60),
            (IpState::Reserve, now + 1000, 1, true, now + 60, now + 60),
            (IpState::Probate, now + 1000, 1, true, now + 60, now + 60),
        ] {
            let (is_leased, probation) = flags(Some(entry));
            let rec = LeaseRec {
                client_id: Some(vec![owner]),
                network: vec![0; 4],
                expires_at: stored,
                leased: is_leased,
                probation,
            };
            let got = rec.new_end(&[1], leased, now, to_systime(new));
            assert_eq!(got, expected, "{rec:?} {leased} {new}");
        }
        assert_eq!(kept_until(i64::MAX), i64::MAX);
    }

    #[tokio::test]
    async fn version_1_store_is_indexed_on_open() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("v1.redb");
        let later = systime_epoch(SystemTime::now()) + 600;
        let expiring = |id: u8, network: Vec<u8>, expires_at| LeaseRec {
            client_id: Some(vec![id]),
            network,
            expires_at,
            leased: true,
            probation: false,
        };
        let rec = |id, network| expiring(id, network, later);
        let addr = Ipv6Addr::from(0x2001_0db8_u128 << 96);
        {
            let db = Database::create(&path)?;
            let txn = db.begin_write()?;
            create_v1(&txn)?;
            txn.open_table(META)?.insert(SCHEMA_VERSION_KEY, 1)?;
            let v6 = addr.octets();
            txn.open_table(LEASES_V4)?
                .insert(9, encode(&rec(1, vec![0; 4]))?.as_slice())?;
            txn.open_table(LEASES_V6)?
                .insert(v6, encode(&rec(2, v6.to_vec()))?.as_slice())?;
            txn.open_table(LEASES_PD)?
                .insert((v6, 56), encode(&rec(3, v6.to_vec()))?.as_slice())?;
            // expired, one address above the live leases, and a prefix there
            let (next, past) = (Ipv6Addr::from(u128::from(addr) + 1).octets(), later - 700);
            txn.open_table(LEASES_V4)?
                .insert(10, encode(&expiring(4, vec![0; 4], past))?.as_slice())?;
            let old = encode(&expiring(4, v6.to_vec(), past))?;
            txn.open_table(LEASES_V6)?.insert(next, old.as_slice())?;
            txn.open_table(LEASES_PD)?
                .insert((next, 56), old.as_slice())?;
            txn.commit()?;
        }
        let db = RedbDb::open(&path, RedbOptions::default())?;
        assert_expiry_in_step(&db).await?;
        assert_eq!(db.get_id(&[1]).await?, Some(Ipv4Addr::from(9).into()));
        let held = db.held_v6(&[2]).await?;
        assert_eq!(held[0].as_ref().ip(), IpAddr::from(addr));
        let held = db.held_pd(&[3]).await?;
        assert_eq!(held[0].as_ref().ip(), IpAddr::from(addr));
        assert_eq!(held[0].as_ref().delegated_len(), Some(56));
        assert_eq!(db.swap_dns_record(Ipv4Addr::from(9), None).await?, None);
        // the client's own address, the expired one, and then nothing
        let (exp, none) = (SystemTime::now() + Duration::from_secs(60), HashSet::new());
        let v4 = |n: u32| IpAddr::from(Ipv4Addr::from(n));
        let v6 = |n: u32| IpAddr::from(Ipv6Addr::from(u128::from(addr) + u128::from(n)));
        for (range, own) in [(v4(9)..=v4(20), 1), (v6(0)..=v6(20), 2)] {
            let first = *range.start();
            let expired = if first.is_ipv4() { v4(10) } else { v6(1) };
            for (id, expected) in [(own, Some(first)), (8, Some(expired)), (9, None)] {
                let id = [id];
                let got = db.next_expired(range.clone(), &none, first, &id, exp, None);
                assert_eq!(got.await?, expected, "client {id:?}");
            }
        }
        Ok(())
    }

    /// An upgrade that fails leaves the file as it was, for the version before.
    #[tokio::test]
    async fn failed_upgrade_changes_nothing() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("v2.redb");
        {
            let db = Database::create(&path)?;
            let txn = db.begin_write()?;
            create_v1(&txn)?;
            create_v2(&txn)?;
            txn.open_table(META)?.insert(SCHEMA_VERSION_KEY, 2)?;
            let rec = encode(&LeaseRec {
                client_id: None,
                network: vec![0; 4],
                expires_at: 5,
                leased: true,
                probation: false,
            })?;
            txn.open_table(LEASES_V4)?.insert(1, rec.as_slice())?;
            // the last table to be indexed has a record that can't be read
            txn.open_table(LEASES_V6)?.insert([1; 16], &[0xff_u8][..])?;
            txn.commit()?;
        }
        for _ in 0..2 {
            assert!(RedbDb::open(&path, RedbOptions::default()).is_err());
        }
        let db = Database::open(&path)?;
        let txn = db.begin_read()?;
        let meta = txn.open_table(META)?;
        assert_eq!(meta.get(SCHEMA_VERSION_KEY)?.map(|v| v.value()), Some(2));
        assert!(txn.open_table(EXPIRY_V4).is_err(), "no half-made index");
        assert!(txn.open_table(LEASES_V4)?.get(1)?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn version_2_store_is_indexed_on_open() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("v2.redb");
        let now = now_epoch();
        let net = Ipv6Addr::from(0x2001_0db8_u128 << 96);
        let v6 = |n: u8| Ipv6Addr::from(u128::from(net) | u128::from(n));
        // live, expired, expired before that, released
        let expiries = [now + 600, now - 10, now - 100, 0];
        {
            let db = Database::create(&path)?;
            let txn = db.begin_write()?;
            create_v1(&txn)?;
            create_v2(&txn)?;
            txn.open_table(META)?.insert(SCHEMA_VERSION_KEY, 2)?;
            for (n, expires_at) in (1u8..).zip(expiries) {
                let mut rec = LeaseRec {
                    client_id: None,
                    network: vec![0; 4],
                    expires_at,
                    leased: expires_at != 0,
                    probation: false,
                };
                txn.open_table(LEASES_V4)?
                    .insert(u32::from(n), encode(&rec)?.as_slice())?;
                rec.network = net.octets().to_vec();
                txn.open_table(LEASES_V6)?
                    .insert(v6(n).octets(), encode(&rec)?.as_slice())?;
            }
            txn.commit()?;
        }
        let db = RedbDb::open(&path, RedbOptions::default())?;
        assert_expiry_in_step(&db).await?;
        let exp = SystemTime::now() + Duration::from_secs(60);
        let v4 = |n: u8| Ipv4Addr::from(u32::from(n));
        let none = HashSet::new();
        for (id, expected) in [(1, Some(4)), (2, Some(3)), (3, Some(2)), (4, None)] {
            let id = [id];
            let range = IpAddr::from(v4(1))..=IpAddr::from(v4(9));
            let got = db.next_expired(range, &none, v4(0).into(), &id, exp, None);
            assert_eq!(got.await?, expected.map(|n| IpAddr::from(v4(n))));
            let range = IpAddr::from(v6(1))..=IpAddr::from(v6(9));
            let got = db.next_expired(range, &none, net.into(), &id, exp, None);
            assert_eq!(got.await?, expected.map(|n| IpAddr::from(v6(n))));
        }
        Ok(())
    }

    /// The expiry index has exactly one entry per address, with its expiry.
    async fn assert_expiry_in_step(db: &RedbDb) -> Result<()> {
        fn check<K: AddrKey + Ord + std::fmt::Debug>(txn: &ReadTransaction) -> Result<()> {
            let mut leases = Vec::new();
            for item in txn.open_table(K::TABLE)?.iter()? {
                let (key, rec) = item?;
                let rec: LeaseRec = decode("leases", rec.value())?;
                leases.push((rec.expires_at, key.value()));
            }
            leases.sort();
            let mut index = Vec::new();
            for item in txn.open_table(K::BY_EXPIRY)?.iter()? {
                index.push(item?.0.value());
            }
            assert_eq!(index, leases);
            Ok(())
        }
        db.with_read(|txn| {
            check::<u32>(txn)?;
            check::<[u8; 16]>(txn)
        })
        .await
    }

    #[tokio::test]
    async fn expiry_index_follows_every_write() -> Result<(), Box<dyn std::error::Error>> {
        let db = RedbDb::new_test()?;
        let in_secs = |secs| SystemTime::now() + Duration::from_secs(secs);
        let (lease, offer) = (Some(IpState::Lease), Some(IpState::Reserve));
        let none = HashSet::new();
        for (net, a, b) in [
            ("10.0.0.0", "10.0.0.1", "10.0.0.2"),
            ("2001:db8::", "2001:db8::1", "2001:db8::2"),
        ] {
            let [net, a, b]: [IpAddr; 3] = [net, a, b].map(|ip| ip.parse().unwrap());
            db.insert(a, net, &[1], in_secs(20), lease).await?;
            assert_expiry_in_step(&db).await?;
            // an offer extends the lease in DHCPv4
            db.update_expired(a, offer, &[1], in_secs(60)).await?;
            assert_expiry_in_step(&db).await?;
            db.update_expired(a, lease, &[1], in_secs(90)).await?;
            assert_expiry_in_step(&db).await?;
            // one that ends earlier
            db.update_unexpired(a, IpState::Lease, &[1], in_secs(10), Some(&[4]))
                .await?;
            assert_expiry_in_step(&db).await?;
            db.update_expired(a, lease, &[4], in_secs(10)).await?;
            assert_expiry_in_step(&db).await?;
            let got = db.next_expired(a..=b, &none, net, &[4], in_secs(10), lease);
            assert_eq!(got.await?, Some(a));
            assert_expiry_in_step(&db).await?;
            db.update_unexpired(a, IpState::Probate, &[4], in_secs(30), None)
                .await?;
            assert_expiry_in_step(&db).await?;
            db.update_ip(a, IpState::Lease, Some(&[2]), in_secs(40))
                .await?;
            assert_expiry_in_step(&db).await?;
            db.release_ip(a, &[2]).await?;
            assert_expiry_in_step(&db).await?;
            let got = db.next_expired(a..=b, &none, net, &[3], in_secs(50), offer);
            assert_eq!(got.await?, Some(a));
            assert_expiry_in_step(&db).await?;
            let got = db.insert_max_in_range(a..=b, &none, net, &[3], in_secs(70), offer);
            assert_eq!(got.await?, Some(b));
            assert_expiry_in_step(&db).await?;
            if let (IpAddr::V4(a), IpAddr::V4(b)) = (a, b) {
                assert_eq!(db.release_others(a..=b, &[3], b, true).await?, [a]);
                assert_expiry_in_step(&db).await?;
            }
            db.delete(b).await?;
            assert_expiry_in_step(&db).await?;
        }
        // a /128 is an address
        let (net, ip): (IpAddr, IpAddr) = ("2001:db8::".parse()?, "2001:db8::9".parse()?);
        db.upsert_pd(ip, 128, net, &[4], in_secs(20), lease).await?;
        assert_expiry_in_step(&db).await?;
        db.claim_pd(ip, 128, net, &[4], in_secs(30), lease).await?;
        assert_expiry_in_step(&db).await?;
        db.renew_pd(ip, 128, &[4], in_secs(40)).await?;
        assert_expiry_in_step(&db).await?;
        db.claim_pd(ip, 128, net, &[4], in_secs(10), lease).await?;
        assert_expiry_in_step(&db).await?;
        db.renew_pd(ip, 128, &[4], in_secs(10)).await?;
        assert_expiry_in_step(&db).await?;
        db.release_pd(ip, 128, &[4]).await?;
        assert_expiry_in_step(&db).await?;
        Ok(())
    }

    fn rec_until(expires_at: i64) -> LeaseRec {
        LeaseRec {
            client_id: Some(vec![9]),
            network: vec![0; 4],
            expires_at,
            leased: true,
            probation: false,
        }
    }

    /// What [`first_expired`] finds in `range`, as address and expiry.
    fn first_in<K: AddrKey>(
        txn: &WriteTransaction,
        range: RangeInclusive<IpAddr>,
        exclusions: &HashSet<IpAddr>,
        now: i64,
    ) -> Result<Option<(i64, IpAddr)>> {
        let table = txn.open_table(K::TABLE)?;
        let found = first_expired::<K>(txn, &table, &range, exclusions, now)?;
        Ok(found.map(|(ip, rec)| (rec.expires_at, ip)))
    }

    /// Many addresses of other ranges expired before those of a small range: its
    /// own rows give the answer.
    #[tokio::test]
    async fn expired_rows_of_other_ranges_do_not_matter() -> Result<()> {
        fn check<K: AddrKey>(txn: &WriteTransaction, ip: fn(u32) -> IpAddr) -> Result<()> {
            let now = now_epoch();
            let none = HashSet::new();
            let write = |n: u32, expires_at| {
                let mut table = txn.open_table(K::TABLE)?;
                write_rec::<K>(txn, &mut table, K::key_of(ip(n)), &rec_until(expires_at))
            };
            for n in (1..=200).chain(301..=500) {
                write(n, now - 1000)?;
            }
            for n in 251..=254 {
                write(n, now + 600)?;
            }
            let range = || ip(250)..=ip(259);
            assert_eq!(first_in::<K>(txn, range(), &none, now)?, None);
            // a live row that can't be read is passed over
            txn.open_table(K::TABLE)?
                .insert(K::key_of(ip(252)), &[0xff_u8][..])?;
            assert_eq!(first_in::<K>(txn, range(), &none, now)?, None);

            write(251, now - 10)?;
            write(253, now - 20)?;
            write(254, now - 20)?;
            let found = |n, ago| Some((now - ago, ip(n)));
            assert_eq!(first_in::<K>(txn, range(), &none, now)?, found(253, 20));
            let exclusions = [ip(253), ip(254)].into();
            assert_eq!(
                first_in::<K>(txn, range(), &exclusions, now)?,
                found(251, 10)
            );
            // the search ended with the range: it did not get as far as the entries
            // of these addresses in the index
            for (n, ago) in [(251, 10), (253, 20), (254, 20)] {
                let entry = (now - ago, K::key_of(ip(n)));
                assert!(txn.open_table(K::BY_EXPIRY)?.remove(entry)?.is_some());
            }
            assert_eq!(first_in::<K>(txn, range(), &none, now)?, found(253, 20));
            Ok(())
        }
        RedbDb::new_test()?
            .with_write(|txn| {
                check::<u32>(txn, |n| Ipv4Addr::from(n).into())?;
                check::<[u8; 16]>(txn, |n| Ipv6Addr::from(u128::from(n)).into())?;
                Ok(Txn::Abort(()))
            })
            .await
    }

    /// Whichever of the two walks ends first, the answer is the first match in the
    /// order of the index.
    #[tokio::test]
    async fn first_expired_matches_the_order_of_the_index() -> Result<()> {
        const ROWS: u32 = 48;
        fn check<K: AddrKey>(txn: &WriteTransaction, ip: fn(u32) -> IpAddr) -> Result<()> {
            let now = now_epoch();
            // a fixed sequence of numbers that look random
            let mut seed = 7_u32;
            let mut next = |below: u32| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (seed >> 16) % below
            };
            let mut found = 0;
            for round in 0..300 {
                // most writes make the row live, one in ten releases it
                for _ in 0..8 {
                    let expires_at = match next(10) {
                        0..8 => now + i64::from(next(5)),
                        8 => 0,
                        _ => now - 1 - i64::from(next(6)),
                    };
                    let mut table = txn.open_table(K::TABLE)?;
                    let key = K::key_of(ip(next(ROWS)));
                    write_rec::<K>(txn, &mut table, key, &rec_until(expires_at))?;
                }
                let start = next(ROWS);
                let range = ip(start)..=ip(start + next(ROWS / 4));
                let exclusions: HashSet<_> = (0..next(6)).map(|_| ip(next(ROWS))).collect();
                let mut expected = None;
                for item in txn.open_table(K::BY_EXPIRY)?.iter()? {
                    let (expires_at, key) = item?.0.value();
                    let ip = K::ip_of(key);
                    if expires_at < now && range.contains(&ip) && !exclusions.contains(&ip) {
                        expected = Some((expires_at, ip));
                        break;
                    }
                }
                let got = first_in::<K>(txn, range.clone(), &exclusions, now)?;
                assert_eq!(got, expected, "round {round}: {range:?} {exclusions:?}");
                found += u32::from(got.is_some());
            }
            assert!((50..250).contains(&found), "both outcomes occur: {found}");
            Ok(())
        }
        RedbDb::new_test()?
            .with_write(|txn| {
                check::<u32>(txn, |n| Ipv4Addr::from(n).into())?;
                check::<[u8; 16]>(txn, |n| Ipv6Addr::from(u128::from(n)).into())?;
                Ok(Txn::Abort(()))
            })
            .await
    }

    /// The live leases of a range are not read: one that can't be decoded does not
    /// get in the way.
    #[tokio::test]
    async fn next_expired_does_not_read_live_leases() -> Result<(), Box<dyn std::error::Error>> {
        let db = RedbDb::new_test()?;
        let [net, live, expired] = [0, 1, 2].map(|n| IpAddr::V4(Ipv4Addr::from(n)));
        let exp = SystemTime::now() + Duration::from_secs(60);
        db.insert(live, net, &[1], exp, Some(IpState::Lease))
            .await?;
        db.insert(expired, net, &[2], SystemTime::UNIX_EPOCH, None)
            .await?;
        db.with_write(|txn| {
            txn.open_table(LEASES_V4)?.insert(1, &[0xff_u8][..])?;
            Ok(Txn::Commit(()))
        })
        .await?;
        let none = HashSet::new();
        // an expired row, the client's own, and nothing
        for (id, expected) in [([3], Some(expired)), ([3], Some(expired)), ([4], None)] {
            let got = db.next_expired(live..=expired, &none, net, &id, exp, None);
            assert_eq!(got.await?, expected);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn database_file_is_private() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("mode.redb");
        let mode = || std::fs::metadata(&path).map(|m| m.permissions().mode() & 0o777);
        drop(RedbDb::open(&path, RedbOptions::default())?);
        assert_eq!(mode()?, 0o600);
        // a file from an earlier version is tightened
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        drop(RedbDb::open(&path, RedbOptions::default())?);
        assert_eq!(mode()?, 0o600);
        Ok(())
    }

    #[tokio::test]
    async fn schema_too_new_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("future.redb");
        {
            let db = Database::create(&path)?;
            let txn = db.begin_write()?;
            txn.open_table(META)?
                .insert(SCHEMA_VERSION_KEY, SCHEMA_VERSION + 1)?;
            txn.commit()?;
        }
        match RedbDb::open(&path, RedbOptions::default()) {
            Err(RedbError::SchemaTooNew { found, supported }) => {
                assert_eq!(found, SCHEMA_VERSION + 1);
                assert_eq!(supported, SCHEMA_VERSION);
            }
            other => panic!("expected SchemaTooNew, got {other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn second_opener_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("locked.redb");
        let _first = RedbDb::open(&path, RedbOptions::default())?;
        assert!(
            RedbDb::open(&path, RedbOptions::default()).is_err(),
            "redb must refuse a second writer on the same file"
        );
        Ok(())
    }

    #[tokio::test]
    async fn open_url_requires_redb_scheme() {
        assert!(RedbDb::open_url("postgres://x@y/z", RedbOptions::default()).is_err());
        assert!(RedbDb::open_url("redb://relative.redb", RedbOptions::default()).is_err());
    }

    /// Writes are serialized by the store, so a storm of concurrent allocations
    /// never collides and never needs the retry the Postgres backend relies on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_allocations_are_unique_without_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = Arc::new(RedbDb::new_test()?);
        let range =
            IpAddr::V4(Ipv4Addr::new(192, 168, 9, 1))..=IpAddr::V4(Ipv4Addr::new(192, 168, 9, 254));
        let net = IpAddr::V4(Ipv4Addr::new(192, 168, 9, 0));
        let exp = SystemTime::now() + Duration::from_secs(60);
        let excl = HashSet::new();
        let mut handles = Vec::new();
        for i in 0u16..64 {
            let (db, range, excl) = (Arc::clone(&db), range.clone(), excl.clone());
            handles.push(tokio::spawn(async move {
                let id = i.to_be_bytes();
                if let Some(ip) = db
                    .next_expired(range.clone(), &excl, net, &id, exp, Some(IpState::Reserve))
                    .await?
                {
                    return Ok::<_, RedbError>(ip);
                }
                Ok(db
                    .insert_max_in_range(range, &excl, net, &id, exp, Some(IpState::Reserve))
                    .await?
                    .expect("range not exhausted"))
            }));
        }
        let mut seen = HashSet::new();
        for h in handles {
            let ip = h.await??;
            assert!(seen.insert(ip), "duplicate allocation {ip}");
        }
        assert_eq!(seen.len(), 64);
        assert_eq!(db.count(IpState::Reserve).await?, 64);
        Ok(())
    }
}
