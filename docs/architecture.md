# dora architecture

dora is a DHCPv4/DHCPv6 server with a management/observability HTTP API. It runs
as a set of **independent microservices** — one binary and one container image per
role — that share a single PostgreSQL database, or as a **single embedded
process** (`dora-embedded`) on a local redb file for hosts without a database
server. This document describes how those pieces fit together, from crates to
processes to a Kubernetes deployment.

- [Services at a glance](#services-at-a-glance)
- [Crate layout](#crate-layout)
- [Runtime topology](#runtime-topology)
- [Embedded deployment](#embedded-deployment)
- [Service startup](#service-startup)
- [DHCP request flow](#dhcp-request-flow)
- [Kubernetes deployment](#kubernetes-deployment)
- [Design notes](#design-notes)

## Services at a glance

| Service | Binary | Image | Owns |
| --- | --- | --- | --- |
| DHCPv4 server | `dora-v4` | `usg-dora-v4` | v4 datapath (`MsgType` → `StaticAddr` → `Leases`) |
| DHCPv6 server | `dora-v6` | `usg-dora-v6` | v6 datapath (`MsgType` → `LeasesV6`) |
| Management API | `dora-api` | `usg-dora-api` | health, metrics, mode, runtime reservations |
| Schema migrator | `dora-migrate` | `usg-dora-migrate` | run-once DB migrations |
| Embedded (all roles) | `dora-embedded` | `usg-dora-embedded` | v4 + v6 + API in one process on a redb file |
| Relay agent | `dora-relay` | `usg-dora-relay` | forwards DHCPv4 and DHCPv6 between client links and servers elsewhere; can add option 82, and the DHCPv6 options 37, 38 and 79, and install routes and filters for delegated prefixes |

The servers and the API are thin `main`s built on the shared
[`dora-runtime`](../crates/dora-runtime) library; the DHCP datapath itself lives in
[`dora-core`](../crates/dora-core).

`dora-relay` stands apart. It runs where the clients are, with a config of its own and
without the database, and shares no code with the servers. It can't run on the same host
as a DHCP server of a protocol that it relays, since both need UDP port 67 (DHCPv4) or
547 (DHCPv6). It isn't part of the Helm chart, because it belongs on the router or the
host's network. Its logic is in
[`relay-agent`](../crates/libs/relay-agent). The two protocols are separate tasks with
their own sockets, limits and counters. See [relay.md](./relay.md).

With `prefix_delegation` it remembers which client has which prefix. The DHCPv6 task owns this
table, and learns from a message only after that was relayed. Two threads work around it, for the
state file and for the control socket. They get copies, so while it runs, neither the disk nor a
user of the socket can hold up the task. At the start the state file is read and written before
anything is relayed.

Routes and filters for these prefixes are optional, and each have a thread of their own. These get
lists of bindings too, so neither a slow kernel nor an `nft` that hangs holds up relaying.

- **Routes** are installed by netlink, with messages that `relay-agent` encodes itself. They are
  marked with a protocol number, and routes of others stay as they are, with
  [one exception](./relay.md#routes-for-delegated-prefixes). They switch the filters on by default.
- **Filters** are written into an nftables table of their own, with the program `nft`, one run at a
  time. A start without a working `nft` fails.
- **Order:** a prefix gets its route only when its filter entry is there, and loses the route first.
  So with routes, their thread hands the bindings on to that of the filters.

When `dora-relay` ends, the state file, the routes and the table stay. Routes and table entries end
with the lifetimes of the prefixes, and a boot removes both.

## Crate layout

```mermaid
graph TD
    subgraph bins["crates/bins (binaries)"]
        V4["v4-server<br/><b>dora-v4</b>"]
        V6["v6-server<br/><b>dora-v6</b>"]
        API["api-server<br/><b>dora-api</b>"]
        MIG["migrate<br/><b>dora-migrate</b>"]
        EMB["embedded<br/><b>dora-embedded</b>"]
        REL["relay<br/><b>dora-relay</b>"]
    end

    RT["dora-runtime<br/><i>shared bootstrap</i>"]
    CORE["dora-core<br/><i>Server, config, handler, plugin registry</i>"]
    EXT["external-api<br/><i>HTTP API</i>"]

    subgraph plugins["plugins"]
        MT["message-type"]
        SA["static-addr"]
        LE["leases"]
        LE6["leases-v6"]
    end

    subgraph libs["libs"]
        CFG["config"]
        IPM["ip-manager<br/><i>Storage: PostgresDb | RedbDb</i>"]
        RELA["relay-agent"]
        MISC["ddns · client-classification ·<br/>client-protection · icmp-ping · …"]
    end

    V4 --> RT & MT & SA & LE
    V6 --> RT & MT & LE6
    API --> RT & EXT
    MIG --> IPM
    EMB --> RT & EXT & MT & SA & LE & LE6
    REL --> RELA

    RT --> CORE & CFG & IPM
    CORE --> CFG
    EXT --> CFG & IPM
    MT & SA & LE & LE6 --> CORE & CFG
    LE & LE6 & SA --> IPM
    IPM --> PG[("PostgreSQL")]
    IPM --> RDB[("redb file")]

    classDef bin fill:#2563eb,stroke:#1e40af,color:#fff;
    classDef store fill:#7c3aed,stroke:#5b21b6,color:#fff;
    class V4,V6,API,MIG,EMB,REL bin;
    class PG,RDB store;
```

Each service compiles only the crates its role needs, so the v4 image never links
the v6 plugins, the API image never links the datapath, and so on. The storage
backend is a cargo feature of `ip-manager` (`postgres`, the default, or `redb`);
`dora-embedded` is the only package that selects `redb`, and when built on its own
(`cargo build -p embedded`) it does not link sqlx.

## Runtime topology

Every service is a separate process (and, in production, a separate pod). They do
not talk to each other directly — the **database is the only shared state**.

```mermaid
graph LR
    relay4["DHCPv4 relays"] -->|UDP/67| V4
    relay6["DHCPv6 relays"] -->|UDP/547| V6
    ops["operators /<br/>monitoring"] -->|HTTPS/3333| API

    subgraph processes["dora services (independent processes)"]
        V4["dora-v4"]
        V6["dora-v6"]
        API["dora-api"]
        MIG["dora-migrate<br/><i>run-once</i>"]
    end

    V4 --> PG[("PostgreSQL<br/>leases · reservations ·<br/>operations · config candidates ·<br/>mode · DHCPv6 server DUID")]
    V6 --> PG
    API --> PG
    MIG -->|applies schema| PG

    classDef bin fill:#2563eb,stroke:#1e40af,color:#fff;
    classDef store fill:#7c3aed,stroke:#5b21b6,color:#fff;
    class V4,V6,API,MIG bin;
    class PG store;
```

`dora-migrate` runs to completion **before** the servers start and then exits;
the servers connect assuming the schema already exists (they never migrate).

## Embedded deployment

For a router or any single host without a database server, `dora-embedded` runs
every role in **one process** against **one redb file**. redb permits a single
writer process, so this is the whole deployment: there are no replicas and no
separate API process.

```mermaid
graph LR
    relay4["DHCPv4 clients/relays"] -->|UDP/67| EMB
    relay6["DHCPv6 clients/relays"] -->|UDP/547| EMB
    ops["operators"] -->|HTTP(S)/3333| EMB

    subgraph process["dora-embedded (one process)"]
        EMB["v4 server · v6 server · API<br/><i>shared IpManager, SharedMode,<br/>RuntimeReservations, CancellationToken</i>"]
    end

    EMB --> RDB[("redb file<br/>/var/lib/dora/dora.redb")]

    classDef bin fill:#2563eb,stroke:#1e40af,color:#fff;
    classDef store fill:#7c3aed,stroke:#5b21b6,color:#fff;
    class EMB bin;
    class RDB store;
```

What changes compared to the split services:

- **No `dora-migrate`.** `RedbDb::open` applies its own schema upgrades inside one
  write transaction on start and refuses a file written by a newer build.
- **No state refresher.** The API mutates the same in-memory `SharedMode` and
  `RuntimeReservations` handles the datapath reads (and writes them through to the
  store), so mode changes and runtime reservations apply immediately.
- **Startup** is `RedbDb::open` → `dora_runtime::bootstrap_with(config, store)` →
  the same role wiring the three services use, on one cancellation token. Ctrl-C
  reaches the v4 server's `shutdown_signal`, which cancels the token and stops the
  API and v6 with it.
- **Every write is one serialized redb transaction**, which replaces the Postgres
  `UPDATE … RETURNING` / `ON CONFLICT` atomicity; `--redb-sync` chooses between an
  fsync per commit (default) and periodic flushes.

Operational detail (file ownership, durability, flash wear, backup, upgrades) is
in [embedded.md](./embedded.md).

## Service startup

Each server shares the same bootstrap sequence from `dora-runtime`, then wires its
own role. The v4 server is shown; v6 is identical with the v6 plugin chain, except
that it first settles its server identifier (`init_server_id` in `leases-v6`): from
the config, else from a file, else from the database, where the first server to start
stores the one it generated. If the database can't be read, it exits. The API skips the
datapath entirely.

```mermaid
sequenceDiagram
    autonumber
    participant M as dora-migrate (Job)
    participant S as dora-v4 (main)
    participant RT as dora-runtime
    participant DB as PostgreSQL
    participant SRV as Server&lt;v4::Message&gt;

    M->>DB: apply migrations, exit 0
    Note over S,SRV: servers start only after migrate succeeds

    S->>RT: build_runtime(config)
    S->>RT: bootstrap(config)
    RT->>DB: PostgresDb::connect (no migrate)
    RT->>DB: list_reservations()
    DB-->>RT: reservation records
    RT-->>S: Shared { dhcp_cfg, ip_mgr, mode, reservations, token }
    S->>SRV: Server::new(config, v4 interfaces)
    S->>SRV: register MsgType, StaticAddr, Leases
    S->>SRV: start(shutdown_signal(token))
    Note over SRV: serving UDP until Ctrl-C or token cancel
```

## DHCP request flow

Inside a server, an incoming message runs through an ordered plugin chain managed
by `dora-core`. Each plugin can answer, mutate, or pass the message along.

```mermaid
flowchart LR
    C["client / relay"] -->|DISCOVER / REQUEST| U["UDP listener<br/>(dora-core)"]
    U --> MT["MsgType<br/><i>parse, choose the network,<br/>mode gate</i>"]
    MT --> SA["StaticAddr<br/><i>find reservation</i>"]
    SA --> LE["Leases<br/><i>claim reserved address /<br/>allocate / renew</i>"]
    LE --> IPM["ip-manager"]
    IPM --> PG[("PostgreSQL")]
    LE -->|OFFER / ACK| C

    classDef store fill:#7c3aed,stroke:#5b21b6,color:#fff;
    class PG store;
```

`StaticAddr` only finds the reservation that applies to the client and passes it on.
`Leases` claims the reserved address in the store, like any other lease, and builds
the reply. If the store fails, there is no reply.

The v6 server uses the same shape with `MsgType → LeasesV6`. `MsgType` consults the
API-managed **server mode** (normal / maintenance / drain) to decide whether to
answer at all.

### The network of a DHCPv4 client

`MsgType` also decides which network a DHCPv4 message belongs to. It does so once, and every
later plugin uses the result (`MsgContext::subnet`):

- **With a relay agent** (`giaddr` set), the relay agent says it: by link selection, else by
  `giaddr`. Option 118 comes between the two, but only from requesters in
  `v4.subnet_selection_from`, which is empty by default.
- **Without one**, it is the network of the receiving interface. Only in a renewal, DHCPINFORM
  or DHCPRELEASE does the client's own address (`ciaddr`) say it.

A renewal without a relay agent, for a network that the receiving interface has no address
in, can only extend a lease that is in the store. It never creates one, so `Leases` doesn't
answer if there is none. All of these fields are claims of the sender, not proof of where it
is. The rules in full are in
[rfc_compliance.md](./rfc_compliance.md#which-network-a-dhcpv4-client-is-on).

The forensic log, if enabled, has the network in `subnet`, what decided it in `subnet_source`
(`link_selection`, `subnet_selection`, `giaddr`, `ciaddr` or `interface`), and an option 118
that didn't count in `ignored_subnet_selection`.

### Replies that wait to be sent

All DHCPv4 replies of a server go through one socket, and all DHCPv6 replies through another.
Each socket has a send buffer. If a relay agent or client doesn't answer ARP or neighbour
discovery, for example because it is down, the kernel keeps the replies to it in that buffer
for some seconds.

- **Size.** dora asks for 1 MiB per socket. The kernel uses twice the value, so about 2 MiB,
  but no more than twice `net.core.wmem_max` of the host.
- **Limit.** A reply waits at most 100 ms for room, then dora gives it up. The log has
  `request not answered: failed to send the reply`, with the address and
  `no room in the send buffer within 100ms`. The number of these lines is limited, like that
  of other failed requests.
- **After the buffer was full**, dora sends again only once less than half of it is in use.
  Until then replies are given up although there may be some room.

A full buffer concerns everybody on that protocol: replies to other relay agents and clients
are given up too, until there is room again. The larger buffer makes this much less likely,
but doesn't rule it out.

A reply that was given up is like one lost on the network. The lease is already stored, and
the client asks again. How soon, if it follows the RFCs, depends on what it is doing:

| Client | Asks again |
| --- | --- |
| Gets an address | after a few seconds |
| Renews or rebinds, DHCPv6 | after about 10 seconds at first (RFC 8415 §7.6) |
| Renews, DHCPv4 | after half of the time left until T2, but at least a minute (RFC 2131 §4.4.5) |
| Rebinds, DHCPv4 | after half of the lease time left, but at least a minute |

With long leases, a DHCPv4 renewal can therefore take hours to be repeated. The client keeps
its address until its lease ends. dora keeps the address for it at least as long, also if the
lease time was made shorter since the last reply that arrived. There are exceptions for
leases of more than 365 days and for clients that also use BOOTP, see
[Known deviations](./rfc_compliance.md#client-states).

#### If the host allows less

A common value of `net.core.wmem_max` is 212992. dora then runs with a smaller buffer, and
logs a warning at the start, for each socket:

```text
send buffer is smaller than wanted: the kernel grants at most twice net.core.wmem_max, set that to 1048576 or more on the host
```

Its fields `granted` and `wanted` are what the kernel uses, so twice the setting: 425984 and
2097152 here. If the setting stays low, dora works, but replies to others are more likely to
be lost while relay agents are down.

The setting belongs to the host. A container or pod that has only the rights dora needs can't
change it. As root on the host:

```sh
echo 'net.core.wmem_max = 1048576' > /etc/sysctl.d/90-dora.conf
sysctl -p /etc/sysctl.d/90-dora.conf
```

Then restart dora, which asks for the buffer only at the start. The log line is then
`send buffer`, with `granted=2097152`.

The relay agent `dora-relay` has [its own buffer and advice](./relay.md#send-buffer).

## Kubernetes deployment

In the reference deployment ([`deploy/`](../deploy)), each service is its own
workload. The DHCP servers sit behind **Cilium anycast VIPs** (advertised over BGP);
the API gets a separate site-local VIP. A one-shot `Job` migrates the schema.

```mermaid
graph TD
    subgraph cluster["Kubernetes + Cilium"]
        JOB["Job<br/>usg-dora-migrate"]
        subgraph v4pods["Deployment usg-dora-v4-server"]
            v4a["dora-v4"]
            v4b["dora-v4"]
        end
        subgraph v6pods["Deployment usg-dora-v6-server"]
            v6a["dora-v6"]
            v6b["dora-v6"]
        end
        API["Deployment<br/>usg-dora-api"]
        DB[("StatefulSet<br/>usg-dora-db<br/>PostgreSQL")]

        VIP4["anycast VIP<br/>UDP/67"] --> v4pods
        VIP6["anycast VIP<br/>UDP/547"] --> v6pods
        VIPA["site-local VIP<br/>TCP/3333"] --> API

        JOB -->|schema| DB
        v4a & v4b & v6a & v6b & API --> DB
    end

    R4["v4 relays"] -->|BGP ECMP| VIP4
    R6["v6 relays"] -->|BGP ECMP| VIP6
    OPS["operators"] --> VIPA

    classDef store fill:#7c3aed,stroke:#5b21b6,color:#fff;
    classDef job fill:#059669,stroke:#047857,color:#fff;
    class DB store;
    class JOB job;
```

See [kubernetes_deploy.md](./kubernetes_deploy.md) and [deploy/README.md](../deploy/README.md)
for the full manifests, VIP wiring, and Cilium/BGP prerequisites.

## Design notes

- **Storage is the coordination point.** The services never call each other. Leases,
  runtime reservations, operation/audit records, config candidates, the server mode
  and the generated DHCPv6 server identifier all live in
  the store (Postgres for the split services, a redb file for `dora-embedded`),
  behind the `ip_manager::Storage` trait. A backend-neutral conformance suite in
  `ip-manager` runs against every backend so they allocate identically.
- **Mode & reservations are per-process in memory.** `SharedMode` and the in-memory
  `RuntimeReservations` are populated per process at startup. The API writes changes
  to the DB, and the split services read both again every 5 seconds
  (`spawn_state_refresher`). Until then a server can still use an old reservation;
  the lease in the DB decides who has the address.
- **Migrations are owned by `dora-migrate`.** Servers use `PostgresDb::connect`
  (non-migrating); only the migrator calls `PostgresDb::migrate`. This removes the
  startup race where multiple services/replicas would try to migrate the shared DB
  at once.
- **One binary per image.** The [`Containerfile`](../infra-build/Containerfile) is
  parameterized by a `SERVICE` build-arg (`v4|v6|api|migrate|embedded|relay`) and bakes
  `DORA_BIN`; the entrypoint execs that binary and forwards flag args. For the relay
  agent it gives up root first, or stops ([limits](./docker.md#the-relay-agent-image)). It
  builds with `-p <package>` so the embedded image resolves only the `redb` feature.
- **Tests spawn real binaries.** The [`integration-tests`](../crates/integration-tests)
  crate runs `dora-migrate` then spawns `dora-api` + `dora-v4` (and `dora-v6` for the
  relay test) as child processes, exercising the real split end-to-end. The
  `embedded` tests spawn `dora-embedded` instead and restart it (SIGTERM and
  SIGKILL) to prove leases persist. The `relay` and `relay_v6` tests put `dora-relay` into a
  network namespace between client links and a server, `subnet_selection` tests with them which
  network a DHCPv4 client gets, `relay_pd` tests the
  memory of delegated prefixes, `relay_pd_filter` the filters with real packets and
  `relay_pd_routes` the routes (both need `nft`), and `relay_entrypoint` runs it under the
  entrypoint of the images.
