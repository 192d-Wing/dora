# Creating dora container images

dora is split into one image per service — `dora-v4`, `dora-v6`, `dora-api`, the
run-once `dora-migrate`, and the single-process `dora-embedded` — each built from the same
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
```

With Docker (use buildx for multi-arch):

```sh
docker build -f infra-build/Containerfile --build-arg SERVICE=v4 -t usg-dora-v4 .
docker buildx build --platform linux/amd64,linux/arm64 -f infra-build/Containerfile --build-arg SERVICE=v4 -t usg-dora-v4 .
```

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

## Verifying published images

The images on `ghcr.io/192d-wing` have a signed statement of the commit and
workflow they were built from. To check it:

```sh
gh attestation verify oci://ghcr.io/192d-wing/usg-dora-v4:<version> --repo 192d-Wing/dora
```

This works for images published after 0.8.2.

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

## Privileges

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
