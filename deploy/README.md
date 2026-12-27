# Deploying dora on Kubernetes (Cilium)

Helm chart to run dora as four workloads against a shared PostgreSQL,
with the DHCP servers behind an **anycast VIP** and the management API on a
separate **site-local** address. (This chart is the Postgres / split-service
deployment; for a single host without a database use the `dora-embedded`
binary or image instead — see [docs/embedded.md](../docs/embedded.md).)

## Quick start

```sh
# Deploy the windep site
helm install dora deploy/chart/ -f deploy/chart/sites/windep/values.yaml \
  --set-file db.password=db-password.txt

# Deploy with an external config file instead of a bundled site
helm install dora deploy/chart/ --set-file doraConfig=path/to/config.yaml \
  --set-file db.password=db-password.txt

# Upgrade
helm upgrade dora deploy/chart/ -f deploy/chart/sites/windep/values.yaml \
  --set-file db.password=db-password.txt
```

## Site configs

Each site is a directory under `deploy/chart/sites/<site>/` containing:

- **`config.yaml`** — the DHCP config (networks, ranges, options)
- **`values.yaml`** — site-specific Helm values (VIPs, BGP label, storage class)

The site's `config.yaml` is loaded into the `dora-config` Secret via the
`site:` value. The site's `values.yaml` is passed with `-f` to override the
chart defaults.

To add a new site, create a new directory under `deploy/chart/sites/` with both
files. To use a config file outside the chart, pass it with
`--set-file doraConfig=path/to/config.yaml`.

## What you MUST edit

1. **VIPs** — `values.yaml` → `vips.ipv4`, `vips.ipv6`, `vips.api`
2. **DB password** — `db.password`, e.g. `--set-file db.password=<file>`; the chart
   does not render without it
3. **DHCP config** — the site config file in `deploy/chart/sites/`
4. **BGP label** — `values.yaml` → `bgp.advertiseLabel` (must match your
   `CiliumBGPPeerConfig`'s `advertisements.matchLabels`)
5. **Storage class** — `values.yaml` → `db.storageClass`
6. **API token** — create the `dora-api` secret:

   ```sh
   kubectl -n dora create secret generic dora-api \
     --from-literal=token="$(openssl rand -hex 32)"
   ```

## Architecture

| Workload | k8s name | Image | Exposure |
| --- | --- | --- | --- |
| DHCPv4 server | `usg-dora-v4-server` | `usg-dora-v4` | anycast VIP, UDP/67 |
| DHCPv6 server | `usg-dora-v6-server` | `usg-dora-v6` | anycast VIP, UDP/547 |
| Management API | `usg-dora-api` | `usg-dora-api` | site-local IP, TCP/3333 |
| DB migrator | `usg-dora-migrate` | `usg-dora-migrate` | run-once Job |
| PostgreSQL | `usg-dora-db` | `postgres:16` | in-cluster only |

## Prerequisites

- **Cilium** as the CNI with `kubeProxyReplacement=true`, LB-IPAM enabled, and
  the BGP control plane enabled (`bgpControlPlane.enabled=true`)
- An existing BGP peering to your upstream router (dora's
  `CiliumBGPAdvertisement` plugs into it)
- Recommended: `loadBalancer.mode=dsr` for the DHCP Services

## Securing the API

The API **fails closed** by default — it will not serve requests without
authentication configured.

Configure a **bearer token** by creating the `dora-api` secret (step 6 above).
For production prefer **mTLS**, which then also is required for every change: mount a server cert/key and a client-CA bundle
and set `--external-api-tls-cert` / `--external-api-tls-key` /
`--external-api-tls-client-ca` (see [`docs/management-api.md`](../docs/management-api.md)).

> With a client-CA configured and no bearer token, mTLS is mandatory — the API
> will reject any request that does not present a valid client certificate.

## Upgrading

```sh
helm upgrade dora deploy/chart/ -f <site values> --set-file db.password=db-password.txt
```

Back up the database and read the [changelog](../CHANGELOG.md) first. Every pod
applies pending database migrations before it starts, while the pods of the previous
version keep serving.

### DHCPv6 server identifier

All DHCPv6 pods must have the same server identifier. Without `v6.server_id` in the
DHCP config, dora generates one and keeps it in the database, which is the simplest
choice here. If you do set `server_id`, give every field of it: what you leave out is
generated and kept in a file, and each pod has its own, which is lost with the pod.

### Rolling back

A pod of an earlier version doesn't start on a database with a newer migration: its
`migrate` init container fails with `was previously applied but is missing`. Pods that
are already running go on working. To go back, undo the migrations that the earlier
version doesn't know, then roll back at once:

| Back to | Undo |
| --- | --- |
| 0.10.0 to 0.14.0 | `20261227120000` (expiry index) |
| 0.9.0 | `20261227120000`, if it was applied, and then `20261223120000` (server identifier), see [below](#rolling-back-to-090) |

This lists the migrations that were applied:

```sh
kubectl -n <namespace> exec usg-dora-db-0 -c postgres -- \
  psql -U dora -d dora -c "SELECT version, description FROM _sqlx_migrations ORDER BY version;"
```

Use your `db.user` and `db.name` in all commands if you changed them. If a pod of the
newer version starts before the rollback, it applies its migrations again, and you have
to undo them again.

To go back to 0.10.0 to 0.14.0:

```sh
kubectl -n <namespace> delete job usg-dora-migrate --ignore-not-found
kubectl -n <namespace> exec usg-dora-db-0 -c postgres -- \
  psql -U dora -d dora -v ON_ERROR_STOP=1 -c "BEGIN;
    DROP INDEX idx_expires_ip, idx_v6_expires_addr;
    CREATE INDEX idx_ip_expires ON leases (ip, expires_at);
    CREATE INDEX idx_v6_addr_expires ON leases_v6 (addr, expires_at);
    DELETE FROM _sqlx_migrations WHERE version = 20261227120000;
    COMMIT;"
helm rollback dora
```

Leases and reservations are not affected. dora can't read or write leases while the
indexes are built, which is short. `helm rollback dora` goes back to the previous
revision; for another one, add its number from `helm history dora`.

#### Rolling back to 0.9.0

If `20261227120000` was applied, first run the `kubectl exec` command above, without the
`helm rollback`. Then:

```sh
kubectl -n <namespace> delete job usg-dora-migrate --ignore-not-found
kubectl -n <namespace> exec usg-dora-db-0 -c postgres -- \
  psql -U dora -d dora -v ON_ERROR_STOP=1 -c "BEGIN;
    ALTER TABLE server_state DROP COLUMN server_duid;
    DELETE FROM _sqlx_migrations WHERE version = 20261223120000;
    COMMIT;"
helm rollback dora <revision of 0.9.0>
```

Leases and reservations are not affected. DHCPv6 servers of 0.9.0 generate a new
identifier at every start unless `server_id` is set, and 0.9.0 can't update or remove
DNS names that a newer version has converted.

## Uninstalling

```sh
helm uninstall dora
```

> The Postgres PVC is not deleted on uninstall. Remove it manually if needed.
