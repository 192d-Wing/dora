#!/bin/bash

set -e

# The image bakes DORA_BIN to the single service binary it ships (dora-v4 /
# dora-v6 / dora-api / dora-migrate / dora-embedded / dora-relay); fall back to a
# sane default if unset.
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
    relay)
        # The same arguments as for api / migrate below, but the relay agent never
        # runs as root: it becomes `dhcpd`, or stays the user the container was
        # started as. It keeps three capabilities, if the container has them: ports
        # below 1024; raw sockets, for DHCPv4 replies by unicast, for option 79 of
        # DHCPv6, and to ask the old next hop of a delegated prefix; and those of an
        # administrator of the network, for the filters of delegated prefixes. If one is
        # missing that the config needs, the relay agent says so.
        #
        # Anything unknown means stop. An error in an expansion makes bash leave the
        # whole `case`; the check after it stops then.
        relay_refuse() {
            echo "Can't give up root privileges, so dora-relay is not started: $1" >&2
            exit 1
        }
        case "${1--}" in
            # its own name, with or without flags
            "$DORA_BIN" | /usr/local/bin/dora-service | dora-service) shift ;;
            -*) ;;
            *) exec "$@" ;;
        esac
        permitted=$(sed -n 's/^CapPrm:[[:space:]]*//p' /proc/self/status) || permitted=
        [[ "$permitted" =~ ^[0-9a-f]{16}$ ]] ||
            relay_refuse "can't read the capabilities in /proc/self/status."
        permitted=$((16#$permitted))
        caps="-all"
        kept=0
        for cap in 10:net_bind_service 12:net_admin 13:net_raw; do
            if [[ $(( permitted >> ${cap%%:*} & 1 )) -eq 1 ]]; then
                caps="$caps,+${cap#*:}"
                kept=$(( kept | 1 << ${cap%%:*} ))
            fi
        done
        kept=$(printf '%016x' "$kept")
        drop=(setpriv --no-new-privs --inh-caps="$caps" --ambient-caps="$caps")
        if [[ "$EUID" -eq 0 ]]; then
            drop+=(--reuid=dhcpd --regid=dhcpd --clear-groups --bounding-set="$caps")
        fi
        # Look at the result: without SETPCAP, setpriv may leave the bounding set as it
        # is, and say nothing.
        result=$("${drop[@]}" cat /proc/self/status) || result=
        if [[ "$result" != *$'\nCapPrm:\t'"$kept"* || "$result" = *$'\nUid:\t0\t'* ]] ||
            [[ "$EUID" -eq 0 && "$result" != *$'\nCapBnd:\t'"$kept"* ]]; then
            relay_refuse "it needs the user dhcpd and the capabilities SETUID, SETGID and SETPCAP."
        fi
        # `exec` also as PID 1 and without an init: the relay agent handles the
        # signals itself, and waits for the end of each `nft`, its only child process
        exec "${drop[@]}" "$DORA_BIN" "$@"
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

# All of the rest is for the servers, and can run them as root. The relay agent gets here
# only if something failed above.
if [[ "${DORA_SERVICE:-}" = relay ]]; then
    echo "The entrypoint failed, so dora-relay is not started." >&2
    exit 1
fi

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
