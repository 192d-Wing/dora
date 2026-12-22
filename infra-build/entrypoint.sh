#!/bin/bash

set -e

# The image bakes DORA_BIN to the single service binary it ships (dora-v4 /
# dora-v6 / dora-api / dora-migrate / dora-embedded); fall back to a sane
# default if unset.
: "${DORA_BIN:=/usr/local/bin/dora-service}"

# Prefer `docker run --init` / `podman --init`, which obsoletes dumb-init. Only
# fall back to dumb-init if it is actually installed -- the hardened UBI base
# image does not ship it.
if [ $$ -eq 1 ] && command -v dumb-init >/dev/null 2>&1; then
    run="exec dumb-init --"
else
    run="exec"
fi

# Only the DHCP servers use the data-dir / interface-wait dance below. The API
# and the migrator take their config/DB from flags or env and need no config
# file or interface. A v4/v6/embedded image (or an unset DORA_SERVICE, for
# backward compatibility) falls through to that dance.
case "${DORA_SERVICE:-}" in
    v4 | v6 | embedded | "")
        : # fall through
        ;;
    *)
        # api / migrate: run the service for no args or flag args (`-c ...`,
        # `--dora-log ...`), but keep the passthrough escape hatch so an explicit
        # command still runs — e.g. `docker run usg-dora-api sh` for debugging.
        if [ "$#" -eq 0 ] || [ "${1#-}" != "$1" ]; then
            $run "$DORA_BIN" "$@"
        else
            $run "$@"
        fi
        ;;
esac

# Flag-style args (a leading '-', e.g. `-c /etc/dora/config.yaml --v4-addr ...`)
# are options for the service binary — the way the Kubernetes manifests invoke
# each service. Forward them straight to $DORA_BIN and skip the docker-run
# interface-wait dance below (which only applies to a bare interface-name arg).
if [ "$#" -gt 0 ] && [ "${1#-}" != "$1" ]; then
    $run "$DORA_BIN" "$@"
fi

# Single argument to command line is interface name
if [ $# -eq 1 -a -n "$1" ]; then
    # skip wait-for-interface behavior if found in path
    # (`command -v` is portable; the minimal UBI base has no `which`)
    if ! command -v "$1" >/dev/null 2>&1; then
        # loop until interface is found, or we give up
        NEXT_WAIT_TIME=1
        until [ -e "/sys/class/net/$1" ] || [ $NEXT_WAIT_TIME -eq 4 ]; do
            sleep $(( NEXT_WAIT_TIME++ ))
            echo "Waiting for interface '$1' to become available... ${NEXT_WAIT_TIME}"
        done
        if [ -e "/sys/class/net/$1" ]; then
            IFACE="$1"
        fi
    fi
fi

# No arguments mean all interfaces
if [ -z "$1" ]; then
    IFACE=" "
fi

if [ -n "$IFACE" ]; then
    # Run dora for specified interface or all interfaces

    data_dir="/var/lib/dora"
    if [ ! -d "$data_dir" ]; then
        echo "Please ensure '$data_dir' folder is available."
        echo 'If you just want to keep your configuration in "data/", add -v "$(pwd)/data:/var/lib/dora" to the docker run command line.'
        exit 1
    fi

    dora_conf="$data_dir/config.yaml"
    if [ ! -r "$dora_conf" ]; then
        echo "Please ensure '$dora_conf' exists and is readable."
        exit 1
    fi

    uid=$(stat -c%u "$data_dir")
    gid=$(stat -c%g "$data_dir")
    groupmod -og $gid dhcpd
    usermod -ou $uid dhcpd

    # The embedded image keeps its lease store in the data dir
    # (dora-embedded's default DATABASE_URL is redb:///var/lib/dora/dora.redb);
    # make sure it is owned like the rest of the bind mount. The Postgres
    # services keep no local state.
    if [ "${DORA_SERVICE:-}" = "embedded" ]; then
        # private: it holds client identities
        [[ -e "$data_dir/dora.redb" ]] || (umask 077 && touch "$data_dir/dora.redb")
        chown dhcpd:dhcpd "$data_dir/dora.redb"
    fi
    # written by earlier versions as root
    [[ ! -e "$data_dir/server_id" ]] || chown dhcpd:dhcpd "$data_dir/server_id"

    # Warn when we are not on the host network: outside --net=host the
    # container's $HOSTNAME defaults to a prefix of its container id. Done in
    # pure shell so the hardened base needs no perl. cgroup lookup is best-effort
    # (empty under cgroup v2) and must not abort the script under `set -e`.
    container_id=$(grep -m1 docker /proc/self/cgroup 2>/dev/null | sed -n 's#.*/##p') || true
    if [ -n "$container_id" ] && [ -n "$HOSTNAME" ]; then
        case "$container_id" in
            "$HOSTNAME"*)
                echo "You must add the 'docker run' option '--net=host' if you want to provide DHCP service to the host network."
                ;;
        esac
    fi

    # Run as the owner of the data dir, keeping only what DHCP needs, if the
    # container has it: ports below 1024, raw sockets (address probing) and ARP
    # entries for clients without an address. DORA_RUN_AS_ROOT=1 opts out, e.g.
    # for a TLS key that only root can read.
    bounding=$((16#$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)))
    caps="-all"
    for cap in 10:net_bind_service 12:net_admin 13:net_raw; do
        if [[ $(( bounding >> ${cap%%:*} & 1 )) -eq 1 ]]; then
            caps="$caps,+${cap#*:}"
        fi
    done
    drop=(setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs
        --bounding-set="$caps" --inh-caps="$caps" --ambient-caps="$caps")
    if [[ "${DORA_RUN_AS_ROOT:-}" = 1 ]]; then
        exec "$DORA_BIN"
    elif "${drop[@]}" test -r "$dora_conf" 2>/dev/null; then
        exec "${drop[@]}" "$DORA_BIN"
    else
        echo "Warning: can't drop root privileges (no setpriv or capabilities, or user $uid can't read '$dora_conf'); running as root." >&2
        exec "$DORA_BIN"
    fi
else
    # Run another binary
    if [ $$ -eq 1 ] && command -v dumb-init >/dev/null 2>&1; then
        exec dumb-init "$@"
    else
        exec "$@"
    fi
fi
