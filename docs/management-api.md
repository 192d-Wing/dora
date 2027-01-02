# dora management API

dora serves a JSON management/observability API (OpenAPI 3.1 contract:
[`docs/openapi.yaml`](./openapi.yaml), also served unauthenticated at
`GET /openapi.json`). It binds to `127.0.0.1:3333` by default
(`--external-api` / `EXTERNAL_API`).

## Authentication

Two mechanisms, and a request is authorized if **either** succeeds:

- **Bearer token** — set `DORA_API_TOKEN`; clients send
  `Authorization: Bearer <token>`. The compare is constant-time.
- **mTLS client certificate** — when TLS is enabled with a client-CA bundle, a
  request presenting a certificate that verifies against the trust anchors is
  authorized without a bearer token.

With a client-CA configured, the bearer token only **reads**: every request that
changes something (all of `/v1/actions/*` and config uploads) needs a client
certificate, and gets `403` without one.

Changes sent by a web page of another origin are refused with `403`, going by the
`Sec-Fetch-Site` and `Origin` headers that browsers add. This does not protect an
API without authentication from a page that reaches it under a host name of its
own (DNS rebinding): don't run one where browsers can connect to it.

Public routes (no auth): `GET /health`, `GET /ready`, `GET /openapi.json`, and
`GET /docs` (interactive Swagger UI + its assets).

### Interactive docs

`GET /docs` serves a [Swagger UI](https://github.com/swagger-api/swagger-ui)
page rendering the live contract from `GET /openapi.json`. The assets are
vendored into the binary (no CDN), so the page works in an air-gapped
deployment. Use the **Authorize** button to supply a Bearer token before trying
authenticated endpoints from the browser.

### TLS / mTLS deployment

dora terminates TLS in-process (intended to sit behind a TLS-passthrough load
balancer, e.g. Cilium). Certificates are files on disk that dora **hot-reloads**
on rotation — dora does not speak ACME or manage trust anchors itself; an
external ACME client provides the server cert/key and an external TAMP client
provides the client-CA bundle.

| Option (`--flag` / `ENV`) | Purpose |
| --- | --- |
| `--external-api-tls-cert` / `EXTERNAL_API_TLS_CERT` | server certificate chain (PEM) |
| `--external-api-tls-key` / `EXTERNAL_API_TLS_KEY` | server private key (PEM) |
| `--external-api-tls-client-ca` / `EXTERNAL_API_TLS_CLIENT_CA` | client-cert trust anchors (PEM); enables mTLS |
| `--external-api-tls-reload-secs` / `EXTERNAL_API_TLS_RELOAD_SECS` | how often to re-read the files (default 30) |

- TLS is enabled when cert and key are set. Setting one without the other, or a
  client-CA without them, is a startup error. With none of them the API serves
  plaintext (the default for local/dev, intended behind a terminating proxy) and
  logs a warning if the address is not a loopback one.
- The listener accepts up to 1024 connections at once, 128 from one address, with
  or without TLS, and requests are authenticated before their body is read. A
  connection without a request in progress is closed after 60 seconds.
- **Key exchange.** ML-KEM-1024 is preferred (SecP384r1MLKEM1024, then
  MLKEM1024). Clients without it negotiate P-384, X25519 or P-256;
  X25519MLKEM768 is not accepted.
- **Replacing the client CA** takes effect when the files are next read:
  connections that authenticated with a certificate are closed, and clients need
  one that the new CA issued. Any connection is closed after an hour.
- **Optional vs mandatory mTLS.** With a client-CA **and** a bearer token
  configured, mTLS is *optional* — a client may present a cert, or use the bearer
  to read.
  With a client-CA and **no** bearer token, mTLS is *mandatory* at the TLS layer
  (a certless client can't connect), so a `client-ca`-only deployment can never
  be left open to unauthenticated clients.

Protected routes fail closed when neither method is configured. For trusted local
development only, set `DORA_API_ALLOW_UNAUTHENTICATED=true` to explicitly opt out.

Example (production, GitOps orchestrator pushes config over mTLS):

```
dora \
  --external-api 0.0.0.0:3333 \
  --external-api-tls-cert /etc/dora/tls/server.pem \
  --external-api-tls-key  /etc/dora/tls/server.key \
  --external-api-tls-client-ca /etc/dora/tls/trust-anchors.pem
```

## Route surface

The API is versioned under `/v1`. Legacy unversioned routes have been replaced:

- `GET /config` → `GET /v1/config` (structured, redacted JSON — no longer
  YAML-as-a-string).
- The combined `GET /v1/leases` is superseded by `GET /v1/leases/v4` and
  `GET /v1/leases/v6` (with pagination, filters, and sorting). The latter has
  addresses (`lease_type` `ia_na`, in `ip`) and delegated prefixes (`ia_pd`, in
  `prefix`, such as `2001:db8:100::/64`).
- `GET /metrics` / `GET /metrics-text` (Prometheus text) remain for scrapers, but
  the structured equivalents live at `GET /v1/metrics`,
  `GET /v1/metrics/summary`, and `GET /v1/metrics/prometheus`.
- `/ping` was removed (use `GET /health` / `GET /ready`).

## Operational risk

Some actions change server behavior or state — treat them as privileged
operations, and prefer running the API over mTLS in production.

- **`activate-config` / `rollback-config` / `reload`** (config lifecycle): write
  the config file atomically and then **gracefully restart** dora so the datapath
  adopts the new config. In-flight DHCP work is drained (bounded), but the
  process exits and relies on a supervisor (systemd/Kubernetes) to bring it back.
  Candidate validation is parse-level (matches the on-disk loader) and does not
  perform a full dry-run boot, so a config that fails at interface/socket bind
  would surface on the restart.
  TSIG keys are shown as `**REDACTED**`, and a candidate may have that instead of a
  key: activating it keeps the key of the same name that the config file has at that
  time. If there is none, the candidate is invalid, or its activation is refused. To
  rename a key, send the key itself. A candidate is stored as it was sent, so the
  database holds only keys that were sent.
- **`drain` / `maintenance-mode`**: suppress new leases (and, for maintenance,
  renewals) in the DHCP datapath — clients won't get addresses while active.
- **`shutdown`**: begins a graceful shutdown; the process exits after the grace
  period.
- **`{create,update,delete}-reservation`**: change which addresses clients
  receive (runtime reservations override config reservations and the pool). A DHCPv4
  reservation applies only on the network its address belongs to, and inherits that
  network's options. If another client holds a lease of the address, that lease is
  not renewed any more, and the reserved client is served from the pool until it has
  ended. Deleting a reservation leaves the lease in place. The split servers pick up
  changes within about 5 seconds. See
  [Reservations](./rfc_compliance.md#reservations).
- **`release-lease`**: frees a lease immediately; the address may be handed to
  another client. Release a lease early only if the device is gone: the client isn't told,
  and may go on using the address. `ddns_cleanup` also removes the DNS records dora
  registered for the lease. Use it for a reserved address that a replaced device
  still holds. Leave `client_id` out to release whatever lease the address has.
  If the client goes on using a DHCPv4 address and renews through a router, it gets
  no answer until it broadcasts at its rebinding time and a relay agent forwards
  that. See
  [DHCPREQUEST client states](./rfc_compliance.md#dhcprequest-client-states-432).
  Delegated prefixes can't be released this way.

  In the lease list, `expires_at` is the end that is stored. It can be later than the one
  the client was told, if its lease was renewed for a shorter time. For DHCPv4, the
  forensic log has the end the client was told. Leases that were stored while the clock was
  ahead also end too late, and renewals don't correct an end that is up to 365 days away.
  With PostgreSQL this is the clock of the database host, with redb that of the server. Make
  sure that it is right before dora starts.
- **`trigger-ddns-update`**: performs DNS updates/deletes against the configured
  DDNS servers (v4). Its `client_id` is what the client sent as option 61, or its
  hardware address with `id_type: chaddr`. The `client_id` in the lease list can't be
  used for this if the address is reserved: it can be an internal key.

Every change is recorded before it is made, whether it succeeds or not, and
retrievable via `GET /v1/operations/{operation_id}`: how the caller authenticated
(`actor`), what was asked for, status and timestamps. If the record can't be
written, the change is refused. Requests refused for lack of authorization are
logged with the address they came from.

Never-activated config candidates are deleted once there are 100 newer ones.
