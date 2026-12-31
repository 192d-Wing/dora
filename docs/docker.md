# Creating dora container images

dora is split into one image per service — `dora-v4`, `dora-v6`, `dora-api`, the
run-once `dora-migrate`, the single-process `dora-embedded`, and the relay agent
`dora-relay` — each built from the same
[`infra-build/Containerfile`](../infra-build/Containerfile) (multi-arch:
`linux/amd64` and `linux/arm64`) by passing the `SERVICE` build-arg. The runtime
base is the Iron Bank hardened UBI 10 image, so you must first authenticate to
`registry1.dso.mil`:

```sh
podman login registry1.dso.mil   # or: docker login registry1.dso.mil
```

After checking out the source, build an image **from the repo root** (the build
context needs the whole workspace), selecting the service with `--build-arg SERVICE=...`:

```sh
podman build -f infra-build/Containerfile --build-arg SERVICE=v4      -t usg-dora-v4 .
podman build -f infra-build/Containerfile --build-arg SERVICE=v6      -t usg-dora-v6 .
podman build -f infra-build/Containerfile --build-arg SERVICE=api     -t usg-dora-api .
podman build -f infra-build/Containerfile --build-arg SERVICE=migrate -t usg-dora-migrate .
# everything in one process on an embedded redb file (no Postgres)
podman build -f infra-build/Containerfile --build-arg SERVICE=embedded -t usg-dora-embedded .
# the DHCP relay agent: no server, no database
podman build -f infra-build/Containerfile --build-arg SERVICE=relay   -t usg-dora-relay .
```

With Docker (use buildx for multi-arch):

```sh
docker build -f infra-build/Containerfile --build-arg SERVICE=v4 -t usg-dora-v4 .
docker buildx build --platform linux/amd64,linux/arm64 -f infra-build/Containerfile --build-arg SERVICE=v4 -t usg-dora-v4 .
```

The rest of this page is about the servers, except for
[the relay agent image](#the-relay-agent-image).

Next, create a `data` directory if it does not exist, and put `config.yaml` in it. This directory is used to read the config. Lease state lives in **PostgreSQL** (not a file), so you also need a reachable Postgres and a `DATABASE_URL`.

```sh
mkdir data
touch data/config.yaml
```

(edit config.yaml)

The services no longer migrate on startup, so first apply the schema once with
the migrate image, then run the servers with `--net=host`, the data dir volume
mounted, and `DATABASE_URL` pointing at your Postgres:

```sh
# once: create/upgrade the schema
docker run -it --rm --init \
  -e DATABASE_URL=postgres://user:pass@localhost:5432/dora \
  usg-dora-migrate --dora-log info

# then a server (v4 shown; usg-dora-v6 / usg-dora-api run the same way)
docker run -it --rm --init --net=host \
  -v "$(pwd)/data":/var/lib/dora \
  -e DATABASE_URL=postgres://user:pass@localhost:5432/dora \
  usg-dora-v4 -c /var/lib/dora/config.yaml
```

For a quick local Postgres you can run one in a container first, e.g.
`docker run --rm -e POSTGRES_USER=dora -e POSTGRES_PASSWORD=dora -e POSTGRES_DB=dora -p 5432:5432 postgres:16`.

If a server logs `send buffer is smaller than wanted` at the start, set `net.core.wmem_max` to
1048576 on the host and restart the container. The commands above don't give the container
the right to change it, `--net=host` included. If it stays low, replies are more likely to be
lost while relay agents are down. See
[If the host allows less](./architecture.md#if-the-host-allows-less).

## Verifying published images

The images on `ghcr.io/192d-wing` have a signed statement of the commit and
workflow they were built from. To check it:

```sh
gh attestation verify oci://ghcr.io/192d-wing/usg-dora-v4:<version> --repo 192d-Wing/dora
```

This works for 0.9.0 and later, and for `usg-dora-relay` from 0.15.0 on.

## The embedded image

`usg-dora-embedded` needs no Postgres and no migrate step: it keeps its lease
store in the mounted data dir (`/var/lib/dora/dora.redb` by default) and
upgrades it on start. With only the data dir mounted and no flags, the
entrypoint runs the server on all interfaces:

```sh
docker run -it --rm --init --net=host \
  -v "$(pwd)/data":/var/lib/dora \
  usg-dora-embedded
```

Flags are forwarded as for the other images, e.g. to change the store path or
trade durability for fewer flash writes:

```sh
docker run -it --rm --init --net=host \
  -v "$(pwd)/data":/var/lib/dora \
  usg-dora-embedded -c /var/lib/dora/config.yaml -d redb:///var/lib/dora/dora.redb --redb-sync lazy
```

The data dir must be on persistent storage: it *is* the lease database. See
[embedded.md](./embedded.md).

## The relay agent image

`usg-dora-relay` has nothing to do with the servers: no database, no data dir, and a config
of its own. It is published from 0.15.0 on.

First [write the config](./relay.md#write-the-config) to `/etc/dora-relay/relay.yaml` on the
host. Check it:

```sh
docker run --rm --net=host --user 65534:65534 --cap-drop=ALL --read-only \
  -v /etc/dora-relay:/etc/dora-relay:ro \
  ghcr.io/192d-wing/usg-dora-relay:<version> --check
```

Then start it, and look at the log:

```sh
docker run -d --name dora-relay --restart=unless-stopped --net=host --read-only \
  --cap-drop=ALL --cap-add=NET_BIND_SERVICE --cap-add=NET_RAW \
  --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP \
  -v /etc/dora-relay:/etc/dora-relay:ro \
  ghcr.io/192d-wing/usg-dora-relay:<version>
docker logs dora-relay
```

After a change of the config, check it again, then `docker restart dora-relay`. The options
are the same for `podman`, as root.

- **`--net=host`** is needed, because it relays on the interfaces of the host. Rootless
  containers can't do that: they have no rights on the host's network.
- **Started like this, it doesn't run as root.** The entrypoint switches to the user `dhcpd`
  of the image and keeps only `NET_BIND_SERVICE` and, if the container has them, `NET_RAW` and
  `NET_ADMIN`. It needs `SETUID`, `SETGID` and `SETPCAP` for that. If it can't switch, it stops
  with an error, and no setting changes that. This is a guard against mistakes, not against
  whoever starts the container: `--entrypoint`, another `DORA_SERVICE`, or a command such as `sh`
  get around it.
- **`NET_RAW`** is needed with the defaults, for DHCPv4 and for DHCPv6. With
  `client_reply: broadcast` and `client_link_layer_address: false`, and `next_hop_change: follow`
  if you use `prefix_delegation`, you can leave it out, see
  [Privileges](./relay.md#privileges) of the relay agent.
- **`NET_ADMIN`** is needed only for the [routes](./relay.md#routes-for-delegated-prefixes) and
  [filters](./relay.md#filters-for-delegated-prefixes) for delegated prefixes: add
  `--cap-add=NET_ADMIN` then. The command above for `--check` has no capabilities, so it fails with
  them: use the options of the start command and `--cap-add=NET_ADMIN` for that too, with `--rm` in
  place of `-d`, `--name` and `--restart`. Otherwise leave it out, and don't use `--privileged`:
  the relay agent keeps this right even without routes and filters. The image has `nft` for the
  filters. These and the routes were tried in it on aarch64 only, with nft 1.1.5.
- **The user id of `dhcpd`** is set when the image is built, and can also belong to a service
  of the host. With `--net=host` such a service, if it has `CAP_NET_BIND_SERVICE`, could join
  [port 547](./relay.md#port-547) at the start. If that matters, choose another user with
  Podman, see the next point. With Docker that isn't possible: use the
  [systemd service](./relay.md#as-a-systemd-service) instead, which has a user of its own.
- **Another user**, with `--user uid:gid`: the entrypoint keeps that one. Give the group too,
  or it is 0, that of root. Podman passes on the capabilities of `--cap-add`, and the three
  for switching aren't needed then. Docker gives such a process no capabilities, so there it
  can only `--check`.
- **Mount the directory** of the config, not the file, or an editor that replaces the file
  leaves the container with the old one.
- **Open files:** if the start fails because of their limit, set `--ulimit nofile=4096`. See
  [many client links](./relay.md#dhcpv6-with-many-client-links), also for the memory that it
  needs then.
- **[Flags](./relay.md#options)** go to `dora-relay`, also after `dora-service`, its name in
  the image. Anything else is run as a command instead, as the user of the container, for
  example `sh`: as root by default.
- It stops on SIGTERM and needs no `--init`.

### Delegated prefixes

If the config has [`prefix_delegation`](./relay.md#delegated-prefixes), the relay agent needs a
directory that it can write to. The image has `/var/lib/dora-relay` for that, with mode 0700
and `dhcpd` as its owner. Put a volume there, and the control socket too, since `/run` belongs
to root and is read-only:

```yaml
prefix_delegation:
  control_socket: /var/lib/dora-relay/control.sock
```

```sh
docker run -d --name dora-relay --restart=unless-stopped --net=host --read-only \
  --cap-drop=ALL --cap-add=NET_BIND_SERVICE --cap-add=NET_RAW \
  --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP \
  -v /etc/dora-relay:/etc/dora-relay:ro \
  -v dora-relay-state:/var/lib/dora-relay \
  ghcr.io/192d-wing/usg-dora-relay:<version>
docker exec --user dhcpd dora-relay dora-service bindings list
```

- **`--user dhcpd` is needed.** Root in this container has too few rights to enter the
  directory of another user.
- **A new named volume takes over owner and mode** from the image. A directory of the host
  doesn't: give it to the user id of `dhcpd` and set mode 0700. That id can be different after
  an update of the image; then change the owner in the volume too, also of the files in it, or
  the start fails with `belongs to another user`.
- **Without the volume** the start fails with a read-only root, and otherwise the bindings are
  lost with the container. With [routes](./relay.md#routes-for-delegated-prefixes), the next start
  then removes all of them until the clients renew.
- **With Podman on a Mac**, `podman restart` without `-t` killed the relay agent at once in a test,
  which can lose changes of about the last second. `podman restart -t 10` didn't.
- **For routes or filters**, add `--cap-add=NET_ADMIN`. With `--net=host` they are those of the
  host, and stay when the container stops.

What was tried of this, and what wasn't, is in
[relay.md](./relay.md#what-was-tested).

## Privileges

This is about the servers. For the relay agent see [above](#the-relay-agent-image).

Started without flags, a server runs as the owner of the data dir instead of
root, and keeps only these capabilities, if the container has them:

| Capability | For | Granted by default |
| --- | --- | --- |
| `NET_BIND_SERVICE` | UDP ports 67 and 547 | Docker, Podman |
| `NET_RAW` | probing addresses before offering them (some hosts) | Docker |
| `NET_ADMIN` | replying to clients on the local network that have no address yet | no |

It keeps running as root, with a warning, if that user can't read `config.yaml`
or the runtime doesn't let it switch. `-e DORA_RUN_AS_ROOT=1` turns this off, for
example for a TLS key that only root can read. Started with flags, the server
runs as the container's user, so restrict it there (`--cap-drop=ALL --cap-add=…`),
as the Helm chart does.
