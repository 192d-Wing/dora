# Deploying dora on Kubernetes with Helm

A step-by-step guide to running dora on Kubernetes (or K3s) with Cilium, using
the Helm chart in [`deploy/chart/`](../deploy/chart). For a reference of what
each template contains, see [`deploy/chart/values.yaml`](../deploy/chart/values.yaml).

## Architecture

dora runs as several workloads that share one PostgreSQL database:

| Workload (k8s name) | image | Exposed as |
| --- | --- | --- |
| `usg-dora-v4-server` | `usg-dora-v4` | anycast VIP, UDP/67 |
| `usg-dora-v6-server` | `usg-dora-v6` | anycast VIP, UDP/547 |
| `usg-dora-api` | `usg-dora-api` | site-local IP, TCP/3333 |
| `usg-dora-migrate` | `usg-dora-migrate` | run-once `Job`, no network |
| `usg-dora-db` | PostgreSQL | in-cluster only |

Each service is its **own single-binary image**. They share lease state,
reservations, and config through Postgres (`DATABASE_URL`). The services do not
migrate on startup — the `usg-dora-migrate` `Job` applies the schema once before
the servers roll out. The DHCP servers sit behind a **Cilium anycast VIP**
(advertised via BGP); the management API gets a separate **site-local** IP.

> Kubernetes object names can't contain `_`, so the workloads use hyphens; the
> `usg-dora-v4_server` underscore form is kept as the `dora.io/workload` label.

## Prerequisites

- A Kubernetes or K3s cluster with **Cilium** as the CNI, configured with:
  - `kubeProxyReplacement=true`
  - LB-IPAM enabled (ships with Cilium)
  - the **BGP control plane** enabled (`bgpControlPlane.enabled=true`), ideally
    with an existing peering to your router (dora ships only a
    `CiliumBGPAdvertisement` and plugs into that peering — see Step 5)
  - recommended: `loadBalancer.mode=dsr` for the DHCP Services (so replies keep
    the VIP as their source and relays accept them)
  - for DHCPv6 replies larger than the MTU: Cilium 1.18 or later, with IPv6 fragment
    tracking on (`enable-ipv6-fragment-tracking`, the default). By their source code,
    Cilium 1.16 and 1.17 drop every IPv6 fragment that a pod sends, and so does 1.18
    with the tracking off. dora was not tested with fragments on Cilium. Better keep
    [replies small](./rfc_compliance.md#dhcpv6-replies-larger-than-the-mtu)
- `net.core.wmem_max` of at least 1048576 on each node that runs the DHCP servers. dora also
  runs with less, but then replies are more likely to be lost while relay agents are down. A
  pod can't change this setting, and the chart doesn't either. See
  [If the host allows less](./architecture.md#if-the-host-allows-less)
- An upstream router that will peer BGP with the cluster and accept the VIPs.
- `helm` v3.10+.
- The container image `ghcr.io/192d-wing/usg-dora` must be pullable by the nodes
  (it is published by the release workflow). If the GHCR package is private,
  either make it public or add an `imagePullSecret` (see Troubleshooting).

> **K3s:** install k3s with `--disable=servicelb --flannel-backend=none
> --disable-network-policy` and then install Cilium, otherwise k3s's bundled
> Klipper load-balancer fights Cilium for the LoadBalancer IPs. Set
> `db.storageClass` to `local-path` in your site values.

## Step 1 — Get the manifests

```sh
git clone https://github.com/192d-Wing/dora
cd dora
```

Everything below edits files under `deploy/chart/`.

## Step 2 — Set the database password

In your site values file (`deploy/chart/sites/<site>/values.yaml`), set
`db.password`:

```yaml
db:
  password: "<a strong password>"
```

The chart refuses to render without one. It builds `DATABASE_URL` automatically
from `db.user`, `db.password`, and `db.name`. A `NetworkPolicy` lets only the dora
pods connect to the database.

> PostgreSQL sets the password when it creates its data directory. To change it
> later, also run `ALTER USER dora PASSWORD '…'` in the database.

Create a Secret with a certificate for PostgreSQL, valid for the DNS name
`usg-dora-db`, together with its CA (cert-manager produces this layout):

```sh
kubectl -n dora create secret generic dora-db-tls \
  --from-file=tls.crt --from-file=tls.key --from-file=ca.crt
```

```yaml
db:
  tls:
    secretName: dora-db-tls
```

dora then connects with `sslmode=verify-full`. The chart refuses to render
without it unless you set `db.allowPlaintext: true`, which sends the password and
all lease data over the cluster network unencrypted. Restart the
`usg-dora-db` pod after renewing the certificate.

For production, manage the password out of band (SealedSecrets / External Secrets
/ SOPS / Vault) rather than committing plaintext.

## Step 3 — Set your DHCP config

Edit the site config file at `deploy/chart/sites/<site>/config.yaml` to describe
your networks, ranges, and options. Keep `interfaces:` naming an interface that
exists in the pod (default `eth0`); DHCP arrives relayed, and dora selects the
network from the relay, not the receiving NIC. Leave `interfaces` out of the
individual networks under `v6.networks`: there it is for clients directly on that
interface.

Leave `v6.server_id` out too, or give all of its fields. Without it, all DHCPv6 pods
share an identifier from the database. If only some fields are set, the rest is
generated and kept in a file, which a new pod doesn't have.

## Step 4 — Set the VIPs

Set the VIPs in your site values file (`deploy/chart/sites/<site>/values.yaml`):

```yaml
vips:
  ipv4: "203.0.113.10"      # DHCPv4 anycast VIP
  ipv6: "2001:db8:a11::10"  # DHCPv6 anycast VIP
  api:  "10.201.0.10"       # management API site-local IP
```

The Helm chart templates wire each VIP into both the Service's requested address
and its Cilium LB-IPAM pool, so you set each VIP in exactly one place.

## Step 5 — Wire BGP advertisement

dora does **not** set up its own BGP peering — it plugs into the peering your
cluster already has. Cilium's `CiliumBGPPeerConfig` selects which advertisements
to send by label, so all you do is make dora's `CiliumBGPAdvertisement` carry
that label.

Find the label your peer config expects:

```sh
kubectl get ciliumbgppeerconfig -o yaml | grep -A2 advertisements
# e.g.  advertisements:
#         matchLabels:
#           advertise: k3s-pod-cidrs
```

Then set `bgp.advertiseLabel` in your site values file
(`deploy/chart/sites/<site>/values.yaml`):

```yaml
bgp:
  advertiseLabel: "k3s-pod-cidrs"
```

The advertisement selects dora's Services by their `dora.io/lb-pool` labels, so
no ASNs or peer addresses are needed here.

> **No BGP peering yet?** If `kubectl get ciliumbgpclusterconfig` is empty, apply
> [`deploy/examples/cilium-bgp-peer.example.yaml`](../deploy/examples/cilium-bgp-peer.example.yaml)
> first (edit its ASNs and peer address), then continue.
>
> The Cilium CRDs here are `cilium.io/v2` (current Cilium). On older Cilium that
> still serves `cilium.io/v2alpha1`, adjust the `apiVersion` accordingly.

## Step 6 — (optional) Set the image tag and storage class

- **Image tag** defaults to the version of dora the chart was
  released with. To use another one:

  ```yaml
  # in deploy/chart/sites/<site>/values.yaml
  image:
    tag: 0.16.1
  ```

  Or pass it on the command line: `--set image.tag=0.16.1`

- **Storage class** for the Postgres volume defaults to the cluster default. For
  K3s set `db.storageClass: local-path` in your site values.

## Step 7 — Preview, then install

Render the manifests to review them first:

```sh
helm template dora deploy/chart/ -n dora -f deploy/chart/sites/<site>/values.yaml
```

Then install:

```sh
helm install dora deploy/chart/ -n dora --create-namespace \
  -f deploy/chart/sites/<site>/values.yaml
```

## Step 8 — Verify

```sh
# workloads and services in the dora namespace
kubectl -n dora get pods,svc

# the LoadBalancer Services should show EXTERNAL-IP = your VIPs
kubectl -n dora get svc usg-dora-v4-server usg-dora-v6-server usg-dora-api

# Cilium assigned the VIPs from the pools
kubectl get ciliumloadbalancerippool

# BGP session is established and advertising the VIPs
cilium bgp peers
cilium bgp routes advertised ipv4 unicast
```

Expected: the four pods are `Running`, the three LoadBalancer Services have your
VIPs as `EXTERNAL-IP`, and the BGP session to your router is `established`.

## Step 9 — Point relays and clients at the VIPs

- Configure your DHCP relays (`ip helper-address` / DHCPv6 relay destination) to
  forward to the v4 and v6 anycast VIPs.
- In your routers or firewall, let only the relay agents reach UDP port 547 of the v6 VIP,
  and also the clients if you configure Server Unicast (option 12). Drop packets with false
  source addresses at the edge of your network.
- Reach the management API at the site-local VIP on port 3333, e.g.
  `curl --cacert ca.crt https://<api_name>:3333/health`. The OpenAPI docs are at
  `https://<api_name>:3333/docs`.

## Using the management API

The API fails closed by default. Configure a **bearer token** by creating the
`dora-api` secret before (or after) installing — the deployment reads it if present:

```sh
kubectl -n dora create secret generic dora-api \
  --from-literal=token="$(openssl rand -hex 32)"
kubectl -n dora rollout restart deploy/usg-dora-api
```

The API needs a server certificate, valid for the name clients use for the API
VIP, in a Secret with `tls.crt` and `tls.key`:

```yaml
api:
  tls:
    secretName: dora-api-tls
    clientCa: true   # optional: accept client certificates issued by ca.crt,
                     # and require one for every change
```

For production prefer **mTLS** by adding the client CA as `ca.crt` to the Secret
and setting `clientCa` (see [management-api.md](./management-api.md)). The chart
refuses to render without a certificate unless you set `api.allowPlaintext: true`,
which exposes the bearer token on the network.

## Pod privileges

The API and migration pods run as an unprivileged user without capabilities. The
DHCP servers run as root for ports 67 and 547, with only `NET_BIND_SERVICE` and
`NET_RAW`. In a namespace that enforces Pod Security Standards they need the
`privileged` level because of `NET_RAW`. The DHCP config is stored in a `Secret`
(`dora-config`), since it contains the TSIG keys.

## Upgrading

Check out the new version, whose chart uses its images, and upgrade the release:

```sh
helm upgrade dora deploy/chart/ -n dora \
  -f deploy/chart/sites/<site>/values.yaml
```

Read [Upgrading from 0.9.0](./rfc_compliance.md#upgrading-from-090) first and back up
the database. Then make sure that all pods have been replaced
(`kubectl -n dora rollout status deploy/usg-dora-v4-server`, the same for
`usg-dora-v6-server` and `usg-dora-api`): once the schema is migrated, new pods of the
old version can't start. [deploy/README.md](../deploy/README.md#rolling-back)
describes how to go back.

New pods run the embedded migrations on startup, so schema changes apply
automatically. The migration of 0.15.0 replaces an index on each lease table.
Servers can't read or write leases while it runs, which takes longer the more leases
are stored. Config changes: edit `deploy/chart/sites/<site>/config.yaml`,
then run the `helm upgrade` command above. The upgrade rolls out new pods that
pick up the updated config.

## Uninstalling

```sh
helm uninstall dora -n dora
```

This removes the workloads, Services, and Cilium pool/BGP resources. The Postgres
`PersistentVolumeClaim` may be retained depending on your storage class's reclaim
policy; delete it explicitly to wipe lease data:

```sh
kubectl -n dora delete pvc -l app.kubernetes.io/name=usg-dora-db
```

## Troubleshooting

- **Pods stuck `ImagePullBackOff`** — the GHCR package is private. Make it public
  in the repo/org package settings, or create a pull secret and reference it:

  ```sh
  kubectl -n dora create secret docker-registry ghcr \
    --docker-server=ghcr.io --docker-username=<user> --docker-password=<token>
  ```

  then add `imagePullSecrets: [{name: ghcr}]` to the pod specs (via a values
  override or post-renderer).

- **LoadBalancer Service stuck `<pending>`** — Cilium LB-IPAM isn't assigning an
  IP. Check the VIP falls inside its pool's CIDR
  (`kubectl get ciliumloadbalancerippool -o yaml`) and that LB-IPAM is enabled.

- **VIP assigned but not reachable** — BGP isn't advertising it. Check
  `cilium bgp peers` (session `established`?) and that your router accepts the
  route. Confirm `externalTrafficPolicy: Local` nodes actually run a ready pod.

- **dora `CrashLoopBackOff`, logs show a database error** — check `DATABASE_URL`
  in the `dora-db` secret matches the Postgres credentials and that
  `usg-dora-db` is `Running` and `Ready`.

- **dora logs "unable to find interface ..."** — the config's `interfaces:` names
  an interface not present in the pod. Use `eth0` (the default pod interface).

- **DHCP replies not reaching relays** — enable Cilium DSR
  (`loadBalancer.mode=dsr`) so replies keep the VIP as their source address.

- **dora logs "send buffer is smaller than wanted"** — `net.core.wmem_max` of the node is
  too low. [Set it on the node](./architecture.md#if-the-host-allows-less), then restart the
  servers: `kubectl -n dora rollout restart deploy/usg-dora-v4-server deploy/usg-dora-v6-server`.

- **dora logs "no room in the send buffer"** — replies were given up, also to relay agents
  and clients that are up. Look for relay agents that are down or can't be reached, and for
  the warning above at the start of the log. See
  [Replies that wait to be sent](./architecture.md#replies-that-wait-to-be-sent).

- **Only large DHCPv6 replies don't arrive** — if dora logs "sent in fragments", check the
  version of Cilium ([Prerequisites](#prerequisites)) and the firewalls on the way. Replies
  can also be lost
  [without a line in the log](./rfc_compliance.md#dhcpv6-replies-larger-than-the-mtu).
