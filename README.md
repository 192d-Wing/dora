# dora (dhcp server)

![](dora.jpg)

`dora` is a DHCP server written in Rust using tokio. It is built on the [`dhcproto`](https://github.com/bluecatengineering/dhcproto) library. Lease and management state is stored in **PostgreSQL** (split services) or in an **embedded [redb](https://github.com/cberner/redb) file** (`dora-embedded`, for routers and other single hosts — see [docs/embedded.md](./docs/embedded.md)). The goal of `dora` is to provide a complete, performant, and correct implementation of DHCPv4 and DHCPv6; [docs/rfc_compliance.md](./docs/rfc_compliance.md) lists what is implemented and where it deviates from the RFCs. Dora supports duplicate address detection, ping, binding multiple interfaces, static addresses, client classes, DDNS (**new!**), metrics and leases HTTP API [see example.yaml for all options](./example.yaml).

It is, however, in development and may contain bugs. We hope to build a community around this project. To that end, PRs, issues, and constructive comments are welcome.

You can see all the options available by looking through `example.yaml`. `dora` will parse equivalent JSON or YAML formats of the schema.

If started on non-default dhcp port, it is assumed this is for testing, and dora will unicast any response back rather than following the RFC.

## Features

[see example.yaml for all available options](./example.yaml).

## Building dora from source

The split services store their state in PostgreSQL. Their SQL queries are
checked against the database at compile time by `sqlx`, but a checked-in
offline query cache (the workspace-root `.sqlx/` directory) means **you do not
need a database to build** — the build sets `SQLX_OFFLINE=true` (see
`.env`/CI). You only need a running Postgres to run those services or the
Postgres part of the test suite. `dora-embedded` needs no database at all.

To build, just use cargo (below). To run against a local Postgres, create a
database and point `DATABASE_URL` at it, then apply the schema once with
`dora-migrate` (the services no longer migrate on startup):

```
# example: a local dev database
createdb dora   # or: psql -c 'CREATE DATABASE dora;'
export DATABASE_URL=postgres://user:pass@localhost/dora
```

`DATABASE_URL` (or `-d/--database-url`) is the connection string dora uses. To
work on the queries with compile-time checking against a live DB, install
[`sqlx-cli`](https://crates.io/crates/sqlx-cli) (with the `postgres` feature),
unset `SQLX_OFFLINE`, run `sqlx migrate run`, and regenerate the offline cache
with `cargo sqlx prepare` after changing a query.

Use standard cargo subcommands to build (with the `--release` flag for no debug symbols):

```
cargo build
```

dora is split into one binary per service, all in `crates/bins`:

| binary | role |
| --- | --- |
| `dora-v4` | DHCPv4 server |
| `dora-v6` | DHCPv6 server |
| `dora-api` | management/observability HTTP API |
| `dora-migrate` | run-once database schema migrator |
| `dora-embedded` | v4 + v6 + API in **one process** on an embedded redb file (no PostgreSQL) |
| `dora-relay` | DHCPv4 and DHCPv6 relay agent for hosts without a DHCP server, with its own config. It tells the servers about the client: with options 79, 37 and 38 for DHCPv6, and if you switch it on, with option 82 for DHCPv4. For delegated prefixes it can install routes to the clients, and nftables filters against forged sources and loops; both are off by default. It has no ready-made binary, deb or rpm ([docs/relay.md](./docs/relay.md)) |

The services, but not `dora-relay`, share the same CLI flags (config path, database URL, listen
addresses, …). By default a server binds privileged ports, which may require
sudo. Run help for any of them:

```
cargo run --bin dora-v4 -- --help
```

## Running dora

[For an architecture overview (crates, services, deployment) see docs/architecture.md](./docs/architecture.md)

[To build and run dora in docker see docs/docker.md](./docs/docker.md)

[To deploy dora on Kubernetes/K3s with Cilium see docs/kubernetes_deploy.md](./docs/kubernetes_deploy.md)

[To relay DHCP from other networks to a server see docs/relay.md](./docs/relay.md)

[Before you upgrade from 0.9.0 see docs/rfc_compliance.md](./docs/rfc_compliance.md#upgrading-from-090)

`dora` requires a config file to start. See [example.yaml](./example.yaml) for all available options.

Use `DORA_LOG` env var for adjusting log level and which targets, see [here](https://docs.rs/tracing-subscriber/0.2.20/tracing_subscriber/fmt/index.html#filtering-events-with-environment-variables) for more options.

### Run dora from source

(assuming you have a Postgres reachable via `DATABASE_URL`)

First apply the database schema (the services no longer migrate on startup —
`dora-migrate` owns the schema), then run a service. To bring up the v4 server
bound to the default v4 addr (`0.0.0.0:67`) with a particular config:

```
# once, to create/upgrade the schema
cargo run --bin dora-migrate -- -d postgres://user:pass@localhost/dora
# then the v4 server (dora-v6 / dora-api start the same way)
cargo run --bin dora-v4 -- -c path/to/config.json -d postgres://user:pass@localhost/dora
```

### Run the embedded single-process server

No Postgres: `dora-embedded` runs the v4 server, the v6 server (if configured)
and the management API together on one redb file. The store is created and
upgraded on start, so there is no migrate step. The `DATABASE_URL` scheme
selects the backend: `redb:///abs/path` (three slashes) here, `postgres://`
for the split services.

```
cargo run -p embedded --bin dora-embedded -- -c path/to/config.yaml -d redb:///var/lib/dora/dora.redb
```

See [docs/embedded.md](./docs/embedded.md) for durability (`--redb-sync`),
flash-wear and backup guidance.

### Build a dora binary

```
cargo build
```

optional: use `--release` flag for optimized binary without debug symbols

`cargo build` builds the whole workspace; the service binaries will be present at
target/{debug,release}/{dora-v4,dora-v6,dora-api,dora-migrate,dora-embedded,dora-relay}

For an `dora-embedded` binary that does not link the Postgres client at all,
build the package on its own (cargo unifies features across a workspace-wide
build):

```
cargo build --release -p embedded --bin dora-embedded
```

### Cross compiling to ARM

#### Using cross

There is a project called `cross` that does most of the heavy lifting and will build everything in a container, this is the first thing to try. Note that [you will need either docker or podman](https://github.com/cross-rs/cross#dependencies), so we recommend that you install [`docker`](https://docs.docker.com/engine/install/) if you have not yet done so.

```
cargo install cross
# build each service you need; dora-v4 shown, swap in dora-v6/dora-api/dora-migrate
cross build --target armv7-unknown-linux-gnueabihf --bin dora-v4 --release
# the embedded single-process server for a router (no Postgres client linked)
cross build --target aarch64-unknown-linux-gnu -p embedded --bin dora-embedded --release
```

**Note** Remember to pass `--release` to `cross` if you want an optimized version of the binary

You can compile for the `musl` target also, although it will not have `jemallocator`:

```
cross build --target armv7-unknown-linux-musleabihf --bin dora-v4 --release
```

If that works, you should have a `dora-v4` binary in `target/armv7-unknown-linux-gnueabihf/release/dora-v4` or `target/armv7-unknown-linux-musleabihf/release/dora-v4`

#### Not using cross

Firstly, you need the ARM toolchain from rustup:

```
rustup target add armv7-unknown-linux-gnueabihf
```

Notice that `.cargo/config.toml` has an entry for replacing the linker when cross compiling to ARM:

```
[target.armv7-unknown-linux-gnueabihf]
linker = "arm-linux-gnueabihf-gcc"
```

This means `arm-linux-gnueabihf-gcc` must be available on the system and will be used as the linker. Once you have it installed, you can produce an ARMv7 binary using:

```
TARGET_CC=arm-linux-gnueabihf-gcc TARGET_AR=arm-linux-gnueabihf-gcc-ar cargo build --target=armv7-unknown-linux-gnueabihf --bin dora-v4
```

## Dora options & environment vars

Every service shares the same options; run `cargo run --bin dora-v4 -- --help`
(or `dora-v6` / `dora-api` / `dora-migrate` / `dora-embedded`) to see them. Each
flag also has an environment-variable form (see [example.yaml](./example.yaml)
for config options). `-d` / `--database-url` / `DATABASE_URL` selects the store
by URL scheme (`postgres://…` or `redb:///…`); `dora-embedded` adds
`--redb-sync` and `--redb-flush-ms`.

dora uses the [tracing](https://github.com/tokio-rs/tracing) library for stdout logs.

## Config format

There is a tool included in the workspace called `dora-cfg`, you can run it with:

```
cargo run --bin dora-cfg -- <args>
```

It will pretty-print the internal dora config representation as well as parse the wire format so hex encoded values are human-readable.

[see dora-cfg readme](crates/dora-cfg/README.md)

## HTTP API

dora serves a JSON management API. By default it binds to `127.0.0.1:3333`
(override with `--external-api` / `EXTERNAL_API`). The full contract is the
OpenAPI 3.1 document in [`docs/openapi.yaml`](docs/openapi.yaml), also served at
`GET /openapi.json`.

Public (unauthenticated): `GET /health`, `GET /ready`, `GET /openapi.json`.
Everything else requires a Bearer token (`DORA_API_TOKEN`) or verified mTLS client
certificate. Trusted local development can explicitly opt out by setting
`DORA_API_ALLOW_UNAUTHENTICATED=true`. Current
endpoints:

```text
GET /health
GET /ready
GET /openapi.json
GET /v1/server
GET /v1/metrics            (also /v1/metrics/summary, /v1/metrics/prometheus)
GET /metrics, /metrics-text   (Prometheus scrape, authenticated)
GET /v1/leases/v4         (pagination, filters, sort)
GET /v1/leases/v6
GET /v1/reservations/v4
GET /v1/reservations/v6
GET /v1/config            (structured, secrets redacted)
```

Every response carries an `X-Request-ID` header; errors use the envelope
`{ "error": { "code", "message", "request_id" } }`.

```console
❯ curl -s 127.0.0.1:3333/v1/leases/v4 | jq
{
  "meta": { "limit": 100, "offset": 0, "total": 1, "count": 1, "filters": {}, "sort": ["ip"] },
  "items": [
    {
      "family": "v4",
      "state": "leased",
      "ip": "192.168.5.2",
      "network": "192.168.5.0/24",
      "client_id": "c08fd9962fc1",
      "expires_at": "2025-04-06T18:22:21+00:00",
      "source": "database"
    }
  ]
}
```

## DHCP info

-   [v4 FSM](http://www.tcpipguide.com/free/t_DHCPGeneralOperationandClientFiniteStateMachine.htm)
-   [v4 RFC2131](https://datatracker.ietf.org/doc/html/rfc2131)
-   [v4 RFC2132](https://datatracker.ietf.org/doc/html/rfc2132)
-   [v6 RFC8415](https://datatracker.ietf.org/doc/html/rfc8415)
-   [v4 DHCP basics](https://docs.microsoft.com/en-us/windows-server/troubleshoot/dynamic-host-configuration-protocol-basics)
-   [network sorcery v4](http://www.networksorcery.com/enp/protocol/dhcp.htm)
-   [network sorcery v6](http://www.networksorcery.com/enp/protocol/dhcpv6.htm)

### RFCs implemented in dora

Some only in part, see [docs/rfc_compliance.md](./docs/rfc_compliance.md).

#### v4

-   [v4 RFC951](https://datatracker.ietf.org/doc/html/rfc951) and [RFC1542](https://datatracker.ietf.org/doc/html/rfc1542) (BOOTP)
-   [v4 RFC1497](https://datatracker.ietf.org/doc/html/rfc1497)
-   [v4 RFC2131](https://datatracker.ietf.org/doc/html/rfc2131)
-   [v4 RFC2132](https://datatracker.ietf.org/doc/html/rfc2132)
-   [v4 RFC3011](https://datatracker.ietf.org/doc/html/rfc3011)
-   [v4 RFC3527](https://datatracker.ietf.org/doc/html/rfc3527)
-   [v4 RFC4578](https://datatracker.ietf.org/doc/html/rfc4578)
-   [v4 RFC4039](https://datatracker.ietf.org/doc/html/rfc4039)
-   [v4 RFC6842](https://datatracker.ietf.org/doc/html/rfc6842)
-   [v4 RFC3046](https://datatracker.ietf.org/doc/html/rfc3046)
-   [v4 RFC5107](https://datatracker.ietf.org/doc/html/rfc5107)
-   [v4 RFC4701](https://www.rfc-editor.org/rfc/rfc4701)
-   [v4 RFC4702](https://www.rfc-editor.org/rfc/rfc4702)
-   [v4 RFC4703](https://www.rfc-editor.org/rfc/rfc4703)

-   see [dhcproto](https://github.com/bluecatengineering/dhcproto) for protocol level support

#### v6

-   [v6 RFC8415](https://datatracker.ietf.org/doc/html/rfc8415) (IA_NA, IA_PD, relay agents)
-   [v6 RFC3736](https://www.rfc-editor.org/rfc/rfc3736.html)

## Performance

`dora` doesn't keep leases in memory to choose addresses: it asks the store for each one, and every new lease is written there. Throughput therefore depends on the database, or on the disk with `dora-embedded`.

These are results of `perfdhcp` 2.2.0 with new clients, each doing a full four-message exchange. Servers, PostgreSQL 16 with default settings and `perfdhcp` shared the 6 virtual CPUs of one virtual machine on an Apple M2 Max, with one large range per protocol. **They compare two versions and are not capacity figures**: measure on your own hardware.

| Server | Live leases at the start | Offered per second | Completed per second, 0.14.0 | Completed per second, 0.15.0 |
| --- | --- | --- | --- | --- |
| `dora-v4` | 200,000 | 500 | 52 | 500 |
| `dora-v4` | 200,000 | 2000 | not measured | 2000 |
| `dora-v4` | 200,000 | 3000 | not measured | 1164 (*) |
| `dora-v6` | 200,000 | 500 | 20 | 500 (*) |
| `dora-v6` | 200,000 | 2000 | not measured | 2000 |
| `dora-embedded`, DHCPv4 | none | 750 | 626 | 750 |
| `dora-embedded`, DHCPv4 | none | 2000 | 797 | 1158 (*) |

Each figure is from a single run of 5 seconds, or of 30 seconds at 750 per second. (*) Measured with a build from shortly before the last changes to this code. The rows with 3000, and with 2000 for `dora-embedded`, are past saturation: many messages got no answer within a second.

Up to 0.14.0, finding an address for a new client read every live lease of the range if none had expired. Now it doesn't. What still limits the rate:

- New addresses of one range are given out one at a time, also with several replicas. With `dora-embedded` all writes are.
- The search passes over expired addresses of other ranges, so it takes longer if there are very many of them. For `dora-embedded` see [docs/embedded.md](./docs/embedded.md#resources).

Not measured: renewals, `ping_check`, several ranges or replicas, x86, and real networks and disks.

We _could_ go much faster by keeping leases in memory and appending to the db like more traditional DHCP implementations, but this is a trade-off for complexity. I've experimented with the bitmap from `roaring-rs` and it seems pretty fast, although we'd need logic to reload the database into memory again on startup and be able to evict entries after lease expiration. Additional complexity we don't care for at the moment. There may be other ways to squeeze more performance out without having to go down this road.

## Troubleshooting/Testing

### Using dhcpm

[dhcpm](https://github.com/leshow/dhcpm) is a tool built in rust that that will mock dhcp requests and is highly useful for testing dhcp in an isolated manner.

### Using perfdhcp

[perfdhcp](https://kea.readthedocs.io/en/kea-2.0.1/man/perfdhcp.8.html) can be used to test dora. You can use this as a starting point:

`perfdhcp` is a component of `kea-admin` so you'll need to install it to get the binary:

Ubuntu/Debian:
`sudo apt-get install kea-admin`

```
sudo perfdhcp -4 -N 9900 -L 9903 -r 1 -xi -t 1 -o 118,C0000201 -R 100 127.0.0.1
```

This will start perfdhcp using dhcpv4, send messages to `127.0.0.1:9900`, listen on port `9903` at a rate of 1/sec, and using 100 different devices. `dora` must be listening on `9900`.

The command includes the subnet selection option (118), with `C0000201` as the hex encoded value of `192.0.2.1`. dora ignores this option unless `giaddr` is set and in `v4.subnet_selection_from`, so the config needs that key, and a network with a range for `192.0.2.1`:

```yaml
v4:
    subnet_selection_from:
        - 127.0.0.1/32
    networks:
        192.0.2.0/24:
            ranges:
                - start: 192.0.2.100
                  end: 192.0.2.250
                  config:
                      lease_time:
                          default: 3600
                  options:
                      values: {}
```

This assumes that `perfdhcp` puts `127.0.0.1` in `giaddr`, which was not tested. If dora logs `ignored option 118`, the warning shows the `giaddr` that was used. List it only on a test server or for a device that requests addresses for others, never for a relay agent that ordinary clients are behind. See [Which network a DHCPv4 client is on](./docs/rfc_compliance.md#which-network-a-dhcpv4-client-is-on).

### Setting up dora on the PI

See [PI setup](./docs/pi_setup.md)

### Other issues?

If you find a bug, or see something that doesn't look right, please open an issue and let us know. We welcome any and all constructive feedback.

We're still actively working on this. What is missing or simplified is listed in [docs/rfc_compliance.md](./docs/rfc_compliance.md).
