# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Update to `sqlx` 0.9, `redb` 5, `syn` 3, `jsonschema` 0.66, `parking_lot` 0.13,
  `phf` 0.14 and `base64` 0.23. Databases need no migration: PostgreSQL and
  `dora-embedded` data from 0.9.0 opens unchanged.

## [0.9.0] - 2026-12-22

This release tightens many defaults. Before upgrading:

- Back up the database. The upgrade changes its schema, and earlier versions can't
  open an upgraded `dora-embedded` file.
- Read the entries marked **Breaking**. Check the config with
  `dora-cfg -p <config> -f internal`, which finds client class expressions and
  `pd_pools` that are no longer accepted.
- Helm: set `db.password`, `db.tls.secretName` and `api.tls.secretName` (or allow
  plaintext explicitly). A database that already exists keeps its password, so set
  `db.password` to the current one.
- Set `bootp_enable: true` if you have BOOTP clients.

### Security

- **Breaking: BOOTP is off by default.** Set `bootp_enable: true` if you have
  BOOTP clients, including ones with reservations. BOOTP requests now also honor
  the `DROP` client class and the drain and maintenance modes.
- Reserved addresses (from the config file or the management API) and reserved
  prefixes are never leased to another client, even when they lie inside a range
  or were leased before the reservation existed.
- **Breaking: client-chosen DNS names are restricted.** DDNS registers only plain
  host names directly below the network's domain name, and never `wpad`,
  `isatap` and similar names. See `docs/ddns.md`.
- **Breaking: the Helm chart requires TLS** for the management API
  (`api.tls.secretName`) and PostgreSQL (`db.tls.secretName`), or an explicit
  `api.allowPlaintext` / `db.allowPlaintext`. The servers log a warning when
  either link is unprotected on a non-loopback address.
- The management API authenticates requests before reading their body, and limits
  connections and request-header time without TLS as it does with it.
- **Breaking: with a client CA, every change through the management API needs a
  client certificate**, not only config changes. The bearer token still reads.
- **Breaking: incomplete TLS options are a startup error** (a certificate without
  key, or a client CA without either) instead of a warning.
- The management API refuses changes sent by web pages of other sites, accepts at
  most 128 connections per client address, and closes idle connections.
- **Breaking: the Helm chart requires `db.password`** and no longer has a default
  for it. Only dora pods can connect to the database, the DHCP config is stored
  in a Secret, and all pods run with reduced privileges.
- The container entrypoint runs the DHCP servers as the owner of the data
  directory instead of root when started without flags. See `docs/docker.md`.
- A client holds one DHCPv4 address per network; taking another releases the
  previous one. At most 3 addresses are probed per request.
- **Breaking: a 6-byte DHCPv4 client identifier (option 61) no longer counts as
  the hardware address of that value.** The few clients that send one get a new
  lease, unless it is their own hardware address.
- The `DROP` client class also drops packets it can't be evaluated for because
  they are malformed.
- Client class expressions are limited to 32 nested levels and 1024 `and`/`or`
  operators.
- DHCPv4 client identifiers over 255 bytes and DHCPv6 DUIDs over 130 bytes are
  rejected.
- The state of the DHCPv4 flood protection no longer grows without bound.
- TSIG keys are kept out of the debug log. The database file of `dora-embedded`
  and config files written by the management API are readable only by their owner
  from the start.
- GitHub Actions, the builder image and the PostgreSQL image are pinned, CI runs
  `cargo audit`, and published images have a signed build provenance. See
  `docs/docker.md`.
- **Breaking: text after a complete client class expression is an error.** It
  used to be ignored, so a mistyped condition could match more than intended.
- **Breaking: `.env` is only read from the working directory**, no longer from
  its parents.
- New `v4.allowed_relays` setting: the relay agents (`giaddr`) to answer.
- The management API records a change before making it, also when it fails, with
  how the caller authenticated and what was asked for (`actor` and `input` of an
  operation). It logs refused requests with their address.
- Replacing the client CA of the management API ends the connections it let in,
  and no connection lasts longer than an hour.
- Errors about an invalid config no longer quote the values in it.
- Config candidates that were never activated are deleted once there are 100
  newer ones. At most two lease listings run at the same time.
- With `cache_threshold`, a renewal is only confirmed from the cache while the
  lease still exists in the database.
- A DHCPv4 message with an invalid hardware address length no longer causes a
  panic when the forensic log is enabled.
- An option requested repeatedly by a DHCPv6 client is returned once.
- At most 8 IA_NA and 8 IA_PD options are processed per DHCPv6 message (was 64),
  and at most 8 addresses or prefixes in each.
- DHCPv6 messages whose options are nested more than 32 levels deep are rejected
  before decoding.
- Address allocation falls back to the lowest free address in a range once the
  range is used up to its end, instead of reporting the range as full. Applies
  to DHCPv4 and DHCPv6 on both storage backends.
- Semver-compatible dependency refresh clearing 19 `cargo audit` findings:
  `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659), `rustls` 0.23.47
  (RUSTSEC-2026-0346 to -0349), `rustls-webpki` 0.103.17 (RUSTSEC-2026-0382),
  `webpki-roots` / `webpki-root-certs` 1.0.12 (RUSTSEC-2026-0381, -0383),
  `url` 2.5.9 (RUSTSEC-2026-0592), and `quinn-proto` / `quinn-udp`, which are
  locked but not built on Linux. Also clears the `tokio` (RUSTSEC-2026-0386)
  and `rustix` (RUSTSEC-2026-0486) soundness warnings and four yanked crates.

### Changed

- **DNS records are removed when a lease ends**: on release, decline and expiry,
  and when the address or name changes. The reverse record is only registered if
  the forward one was accepted. See `docs/ddns.md`.
- **Breaking: client classes treat an absent option as empty.** `substring`,
  `concat` and the like of an absent option no longer make the class fail to
  evaluate, and comparing with one is false.
- The database schema changes: a migration for PostgreSQL, and version 2 of the
  `dora-embedded` file. Earlier versions can't open an upgraded file, so back it
  up first.
- Validating a DHCPv6 config no longer writes the server identifier file; the
  server does when it starts.
- **`aws-lc-rs` replaces `ring`** as the crypto library for the management API's
  TLS, PostgreSQL TLS, DDNS TSIG and DHCID. The management API now prefers
  ML-KEM-1024 key exchange (SecP384r1MLKEM1024, then MLKEM1024); clients without
  it still connect with P-384, X25519 or P-256. X25519MLKEM768 is not accepted.
  Building from source needs a C compiler. `rustls` moves to 0.23.49.
- **Breaking: the services exit with a non-zero status when they fail**, so that a
  supervisor can tell. They used to log the error and exit with 0.
- **Breaking: overlapping `pd_pools` must have the same `delegated_len`.**
- The Helm chart deploys the version of dora it was released with instead of
  `latest`.
- On PostgreSQL, leases expire by the database's clock, so servers whose clocks
  differ agree.
- A TSIG key with `hmac-md5` or `hmac-sha1`, which dora can't sign with, is
  reported when the config is loaded. The examples use `hmac-sha256`.

### Fixed

- On PostgreSQL, clients that ask for a new address at the same moment no longer
  have to retry.
- If activating a config fails, the previous config file is restored.
- `dora-api` sees reservations and mode changes made through other replicas.
- On PostgreSQL, an expired address can no longer be given to two clients that
  ask for it at the same moment.
- A repeated DHCPDISCOVER no longer turns a client's lease into a short offer.
- A lease assigned by DHCPv4 rapid commit is stored for the full lease time, and
  updates DNS.
- Releasing an address can no longer remove the lease of a client that got the
  address at the same moment.
- A slow or unreachable DNS server no longer delays DHCPv4 replies: DDNS updates
  are sent in the background.
- Delegating from a mostly used prefix pool no longer costs a database statement
  per used prefix.
- `register_derive_impl` declares the `syn` `extra-traits` feature it uses,
  instead of relying on another crate in the build to enable it.

## [0.8.2] - 2026-10-11

### Security

- `cargo audit` clean: `h2` 0.4.20 (RUSTSEC-2026-0258) and `rustls` 0.23.45
  (RUSTSEC-2026-0285) via lockfile update; the management API's TLS code reads
  PEM through `rustls-pki-types` instead of the unmaintained `rustls-pemfile`
  (RUSTSEC-2025-0134); `postcard` built without its default `heapless`
  feature, dropping the unmaintained `atomic-polyfill` and the yanked `spin`
  from the lockfile (RUSTSEC-2023-0089). Routine dependency bumps across the
  workspace.

## [0.8.1] - 2026-10-11

### Fixed

- Every binary now loads `.env` **before** parsing its command line, so
  values in it (`DATABASE_URL`, `DORA_LOG`, …) actually reach the `env`-backed
  flags; previously `.env` was read after clap had already resolved them
  (#64). Variables already set in the environment still take precedence.
- `insert_max_in_range` no longer skips one usable address when the highest
  allocated address is itself excluded (#62). Both storage backends share the
  fix via `ip_manager::common::inc_ip`.

## [0.8.0] - 2026-10-11

### Added

- **`usg-dora-embedded` container image** (amd64 + arm64) built and published
  alongside the service images; the Containerfile builds per package so the
  embedded image does not link the Postgres client. New
  [docs/embedded.md](docs/embedded.md) (durability, flash wear, backup,
  upgrades, file ownership); README, architecture and docker docs cover the
  embedded deployment.
- **`dora-embedded` binary**: the DHCPv4 server, the DHCPv6 server and the
  management API in one process on one redb file, for routers and other
  single hosts without PostgreSQL (#57). `DATABASE_URL` defaults to
  `redb:///var/lib/dora/dora.redb`; `--redb-sync immediate|lazy` and
  `--redb-flush-ms` control durability. No `dora-migrate` step (the store
  upgrades itself on open) and no state refresher (API writes are visible to
  the datapath immediately). Integration tests cover DORA through the binary,
  lease survival across SIGTERM and SIGKILL restarts, and the v6 relay path.
- **Embedded `redb` storage backend** (`ip-manager` feature `redb`,
  `ip_manager::redb::RedbDb`) for single-process deployments without
  PostgreSQL (#57). One file, one writer process; every mutation is a single
  serialized write transaction; schema versioned in-file and upgraded on open;
  `SyncMode::Immediate` (fsync per commit, default) or `Lazy` (periodic
  flush). Opened from a `redb:///abs/path` URL. The ip-manager conformance
  suite runs against both backends, and the plugin / external-api tests use
  redb when both features are enabled.

### Changed

- **Storage backend is now a cargo feature** (groundwork for the embedded
  redb backend, #57). `ip-manager` puts the Postgres store behind a default
  `postgres` feature; `dora-runtime` is generic over `Storage` (`Shared<S>`,
  `bootstrap_with`) with the Postgres `bootstrap` behind its `postgres`
  feature. The plugins and `external-api` no longer depend on the Postgres
  backend; their tests obtain a store through `ip_manager::testing`.
- `DATABASE_URL` is parsed as a `StorageUrl` (`postgres://` or `redb:///`);
  the Postgres services and `dora-migrate` reject a `redb://` URL with a
  clear error instead of a connection failure.
- Database credentials are redacted in startup logs.
- ip-manager's unit tests are a backend-neutral conformance suite
  (`storage_conformance_tests!`) instantiated per backend.

### Fixed

- `--database-url` was documented but only `-d` / `DATABASE_URL` existed; the
  long flag is now accepted.

## [0.7.5] - 2026-07-14

### Changed

- **Kustomize → Helm migration** — deployment manifests are now a Helm chart at
  `deploy/chart/`. Old `deploy/base/` and `deploy/overlays/` removed. Site
  configs live under `deploy/chart/sites/<site>/` with per-site `values.yaml`
  and `config.yaml`.
- DHCPv6 `options` and `config` fields on ranges and PD pools are now optional;
  values fall back to the enclosing network-level config when omitted.
- Deployment docs (`docs/kubernetes_deploy.md`, `deploy/README.md`) rewritten
  for Helm.

### Fixed

- Helm templates use `.Release.Namespace` instead of a hardcoded value.
- `dora.databaseUrl` URL-encodes the DB password (special chars no longer break
  the connection string).
- `dora.doraConfig` fails early when neither `site` nor `doraConfig` is set.
- Cilium LB-IPAM and BGP templates require VIP and label values (catches missing
  config at `helm install` time instead of deploying broken resources).
- Removed dead `TryFrom<PdPool>` impl; simplified `PdPool::from_wire` signature.
- `deploy/README.md` restores "Securing the API" section (fail-closed, mTLS).
- Migrate Job reuses the `dora.initMigrate` helper (no inline duplication).

## [0.7.4] - 2026-07-14

### Added

- **Forensic/legal logging plugin** — compliance-grade audit logging of every
  DHCP lease lifecycle event (v4 and v6). Events are emitted to a dedicated
  `forensic_log` tracing target so operators can route them independently to a
  separate file (daily rotation via `DORA_FORENSIC_LOG_PATH` env var), stdout
  for container log shippers, or both. Runs as a `PostResponse` plugin with zero
  latency impact on the DHCP response path. Gated by a `forensic_log:` config
  section with `enabled` (default true) and `format` (`json` or `text`).

## [0.7.3] - 2026-07-14

### Added

- DHCPv6 domain search list (option 24) and NTP server (option 56) option types
  in config.

### Fixed

- An address found in use by duplicate-address detection is now probated outside
  the ping cache, so the hold-out survives a cache eviction.
- Hardened lease, allocation, and classification paths (code review findings).

## [0.7.2] - 2026-07-14

### Security

- The DHCPv4 renew-cache fast path no longer hands a client an address it does
  not hold. Entries are keyed by client-id only and stored a bare remaining
  lease time, so a client within its renew window could send a SELECTING REQUEST
  for any in-pool address and be ACKed it. Cache entries are now bound to the
  granted address; the fast path fires only when the client re-requests that
  exact address.
- IA_PD prefix delegation is now claimed atomically (a single
  `INSERT … ON CONFLICT DO UPDATE … WHERE … RETURNING`). The previous
  check-then-write pair let two concurrent clients be delegated the same prefix.
- IA_NA/IA_PD options are capped per message, bounding the pool reservations, DB
  round-trips, and response size one relayed packet can induce.
- The `next_expired` client-id match is now range-bounded, so a client with a
  lease in another range/network can no longer have that binding matched,
  mutated, and released while serving an unrelated request.

### Fixed

- An address found in use by duplicate-address detection is now held out for the
  full probation period instead of being deleted (which held it out only for the
  ping-cache TTL).
- Released addresses are reclaimed instead of leaking: RELEASE now marks the row
  expired and unowned rather than deleting it, so the address is reused by
  `next_expired` instead of leaving a permanent hole below the allocator's
  high-water mark.
- Recycling a different client's expired lease now runs duplicate-address
  detection (never on the client's own address); an authoritative server
  reclaims an expired row on REQUEST instead of NAKing.
- The renew cache is cleared by client-id (not `chaddr`) on DECLINE.
- Client-classification expressions no longer panic on `split(x, d, 0)` or a
  `substring` length of `isize::MIN`, and a malformed relay sub-option is treated
  as absent rather than turning every relay lookup into an evaluation error.
- `determine_lease` tolerates a misconfigured `min > max` instead of panicking.
- Bumped `usg-dhcproto` to 0.19.1, hardening DHCPv6 option decoding against
  malformed options whose declared length is shorter than their fixed header
  (`StatusCode`, `VendorClass`, `VendorOpts`), reachable via the relay-message
  decode path.

## [0.7.1] - 2026-07-12

### Fixed

- DHCPv4 option 1 (subnet mask) is now derived from the network key's CIDR
  prefix (e.g. `10.1.0.0/24` → `255.255.255.0`) and included in OFFER/ACK
  responses for relayed packets. Previously the mask was only derived from the
  server's local interface, which is on a different subnet for relayed traffic,
  so option 1 was absent unless explicitly configured.
- The interface-derived default router is now dropped from the response when the
  CIDR-derived subnet mask would make it unreachable (e.g. interface on a /16
  but DHCP scope is a /24).

## [0.7.0] - 2026-07-12

### Fixed

- DHCPv4 option 125 (Vendor-Identifying Vendor-Specific Information) is now
  served verbatim. Bumped `usg-dhcproto` to 0.19.0, which stores option 125 as
  opaque bytes instead of parsing it as RFC 3925. Vendor framing that is not
  RFC-3925-shaped (e.g. TEO phones' 2-byte PEN + 1-byte length) previously
  failed to parse and was silently dropped, so the option never reached the
  client.

## [0.6.0] - 2026-07-12

### Changed

- Client-class options now take priority over range/network/policy/global
  options. Previously range options won; now matched client-class options
  override the same option codes from any config scope.

## [0.5.0] - 2026-07-12

### Added

- Type the config document in the management API (`GET/PUT /v1/config`, config
  candidates). The previously opaque `document` object is now the fully typed
  `DhcpConfig` schema in the OpenAPI spec, generated from `config_schema.json`,
  so DHCPv4/v6 **client classes, policies, and global options** (and networks,
  ranges, reservations, ddns, pd_pools, server_id) are first-class and
  discoverable via the API.
- DHCPv4 **runtime (API-managed) reservations** can now carry `options`,
  `class`, and `lease_time`, matching config reservations; a matched client
  receives the reservation's options. Stored in a new
  `runtime_reservations` migration and accepted/returned by the
  create/update/list-reservation endpoints. (v6 reservations remain
  address/prefix pins.)

## [0.4.0] - 2026-07-12

### Added

- DHCPv4/v6 **global options** (`v4.options` / `v6.options`) and named,
  reusable **policies** (`v4.policies` / `v6.policies`) referenced by a `policy`
  key on a network (and, for v4, on ranges/reservations). Precedence is
  most-specific-wins: range/reservation > network > policy > global.
- DHCPv6 **client classes** (`v6.client_classes`) supporting the
  protocol-agnostic expression subset (`option[code]`, `member`, `substring`,
  `concat`, `hexstring`, equality); matched-class options take priority
  over explicitly-configured options.

### Changed

- **DHCPv6 option precedence (behavior change):** when the same option code is
  set both globally (`v6.options`) and on a network (`networks.<subnet>.options`),
  the **network** value now wins. Previously the global value overrode the
  network value. Review any v6 config that sets the same code at both levels.

## [0.3.0] - 2026-07-12

### Security

- Harden the management API: protected routes now **fail closed**, requiring a
  bearer token or mTLS. Neither configured means requests are rejected; set
  `DORA_API_ALLOW_UNAUTHENTICATED=true` to explicitly opt out for trusted local
  development only.
- Upgrade `sqlx` 0.6 → 0.8, closing **RUSTSEC-2024-0363** (binary-protocol
  misinterpretation, patched in 0.8.1) and dropping the transitively vulnerable
  `ring` 0.16.20 it pulled in via `rustls` 0.20.
- Add `.cargo/audit.toml` recording the single reviewed `cargo audit` exception
  (RUSTSEC-2023-0071 `rsa`, which is not present in the resolved
  PostgreSQL-only build graph).

### Changed

- Bump the cargo dependency group (11 crates) and migrate the source to the new
  major APIs:
  - `syn` 1 → 2 — proc-macro `Register` derive (`register_derive_impl`)
  - `jsonschema` 0.16 → 0.47 — `dora-cfg` schema validation
  - `rcgen` 0.13 → 0.14 — `Issuer`-based certificate signing (test PKI)
  - `axum` 0.7 → 0.8 — `/{param}` route parameter syntax
  - plus `criterion`, `socket2`, `ring` 0.17, `phf`, `bytes`, and
    `crossbeam-channel`
- Replace the sqlx `sqlx-data.json` offline query cache with the `.sqlx/`
  directory produced by `cargo sqlx prepare`.
- Unify all workspace crates to a single version via `[workspace.package]`;
  every crate now sets `version.workspace = true` (0.3.0).

[Unreleased]: https://github.com/192d-Wing/dora/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/192d-Wing/dora/compare/v0.8.2...v0.9.0
[0.5.0]: https://github.com/192d-Wing/dora/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/192d-Wing/dora/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/192d-Wing/dora/compare/v0.2.0...v0.3.0
