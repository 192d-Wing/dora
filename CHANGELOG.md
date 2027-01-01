# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.1] - 2027-01-01

This release has no new settings and no change to the database. Before you upgrade, check
`net.core.wmem_max` of the host. If several servers share a database, update all of them
before you lower `lease_time`. Both are described below.

### Changed

- Requests that fail are logged as "request not answered", with the reason, the message ID
  and the source address. For each protocol and each of the four reasons (timeout,
  handling, encoding and sending) there are at most about 10 such lines per 10 seconds.
  The tenth says that further ones are left out for now, and the next line after that has
  their number in `left_out`. With the log level `debug`, those left out are logged too.
- A DHCPv4 DECLINE of an address that the client doesn't hold is no longer logged as a
  warning, only at the log level `debug`. As before, it changes nothing and gets no answer.
- DHCPv4 replies no longer have the Don't Fragment bit in the IP header, whatever their size.
- `dhcpv4_relay_info_omitted_count` counts only replies that were sent. The warning for
  them now reads "relay agent information does not fit; replied without it" and has the
  message ID and the source address. There are at most about 10 such lines per 10 seconds,
  the others are logged at `debug`.
- If a client's lease is renewed for a shorter time, for example after `lease_time` was
  lowered, the client is told the shorter time, but its address or prefix stays taken until
  the later of the two ends. The API and the web UI show that end.
  - After you lower `lease_time`, addresses can return to the pool up to one old lease time
    later.
  - Ends more than 365 days away, such as those of BOOTP and infinite leases, are replaced
    as before.
  - To free an address early, use `release-lease` of the management API, but **only if the
    device is gone**. Delegated prefixes can't be released this way. See
    [Operational risk](docs/management-api.md#operational-risk).
  - **If several servers share a database, update all of them before you lower
    `lease_time`.** Earlier versions still store the earlier end.

### Fixed

- DHCPv4 replies larger than the MTU of the interface are now sent. They used to be dropped
  on every attempt, so the client got no answer.
  - Without a relay agent, options go into the fields `sname` and `file` (option 52) if that
    makes the reply fit into one packet, also for renewals and if the client sent no
    option 57. If a switch added option 82 without setting `giaddr`, and the reply fits only
    without that option, it is left out.
  - Otherwise, and for relay agents always, a reply above the MTU is sent in fragments. dora
    logs a warning with its length, at most about 10 per 10 seconds. Another one, with the
    same limit, says if dora can't read the MTU.
  - If dora serves two or more interfaces, loopback not counted, replies above the MTU to
    clients and relay agents behind a router are sent in fragments without an attempt to
    make them fit and without a warning.
  - **Some clients and relay agents can't receive fragments.** Keep replies below the MTU,
    above all for clients behind relay agents. See
    [DHCPv4 replies larger than the MTU](docs/rfc_compliance.md#dhcpv4-replies-larger-than-the-mtu).
- DHCPv6 replies larger than the MTU are now sent, in fragments of at most 1280 bytes. They
  used to be dropped on every attempt, so the client got no answer.
  - dora logs a warning with the length, with the same limit as for DHCPv4. Another one says
    if dora can't read the MTU of the path.
  - Replies that fit the server's interface but not a smaller link further on now arrive once
    the server has learned the MTU of the path. They used to be lost every time. The first one
    still is, without a line in the log.
  - If a route or the interface has a smaller MTU for IPv6 than the device, replies above it
    are now sent in fragments. They used to be sent in one packet.
  - **Some networks and clients drop fragments**, among them, by its source code, Cilium
    1.16 and 1.17. Keep replies within 1452 bytes at an MTU of 1500, or better within 1232. See
    [DHCPv6 replies larger than the MTU](docs/rfc_compliance.md#dhcpv6-replies-larger-than-the-mtu).
- Relay agents and clients that are down hold up the replies to others much less.
  - dora asks for a larger send buffer, 1 MiB each for DHCPv4 and DHCPv6.
  - A reply waits at most 100 ms for room in it. After that, dora gives it up and logs
    "request not answered" with "no room in the send buffer". This can also happen to replies
    to others while the buffer is full. The client asks again, but a DHCPv4 client that renews
    does so only after a minute or more.
  - **Check `net.core.wmem_max` of the host.** If it is below 1048576, dora logs a warning at
    the start, and replies are more likely to be lost while relay agents are down. See
    [Replies that wait to be sent](docs/architecture.md#replies-that-wait-to-be-sent).
- A request that takes longer than `--timeout` to handle now leaves a line in the log. It
  used to be dropped silently.
- A DHCPv4 reply that the system refuses to send is now logged with the reason, for example
  because it is larger than the 65,507 bytes that UDP can carry. Most of these errors used
  to be lost.
- DHCPv4 and DHCPv6 replies that were prepared but not sent, because handling failed or
  timed out or the reply could not be encoded or sent, are no longer counted in
  `sent_type_counts`, `v6_sent_type_counts`, `dhcpv4_bytes_sent`, `dhcpv6_bytes_sent`,
  `dhpcv4_duration` and `dhcpv6_duration`. If requests fail, these counters are lower than
  before. The forensic log shows such a request with `resp_type` "none" and without the
  address, lease and destination of the reply.

## [0.16.0] - 2026-12-28

This release changes how the DHCPv4 server chooses the network of a request. Read the
entry marked **Breaking**, then "Upgrading from 0.15.0" below, before you upgrade.

### Security

- DHCPv4 clients could choose the network they are served from, in 0.15.0 and earlier. If
  one server serves two or more DHCPv4 networks, upgrade soon. See the advisory
  [GHSA-qhf3-78xr-ffrm](https://github.com/192d-Wing/dora/security/advisories/GHSA-qhf3-78xr-ffrm).

### Changed

- **Breaking: the subnet selection option (option 118) is off by default**, as RFC 3011 §6
  requires. It counts only in requests whose `giaddr` is in the new list
  `v4.subnet_selection_from`. From anyone else it is ignored and not returned. This affects
  devices and tools that request addresses for others and name the network with this option,
  such as some remote access servers, and `perfdhcp` if you call it with option 118.
  Ordinary clients and relay agents, `dora-relay` included, need no change.
- The network of a DHCPv4 request is chosen once, for all parts of the server. With
  `giaddr`, it is that of the relay agent's link selection, else of an allowed option 118,
  else of `giaddr`. Without `giaddr`, it is that of the client's address (`ciaddr`) if the
  client renews its lease, releases it or sends a DHCPINFORM, and otherwise that of the
  interface.
- A renewal that comes directly from a client in a network where the receiving interface
  has no address, as through a router, only extends a lease. If there is none, it gets no
  answer. dora used to add the lease again or refuse the request (DHCPNAK).

### Added

- `v4.subnet_selection_from`: the requesters that may choose the network with option 118, as
  subnets that `giaddr` must be in. Never list a relay agent that ordinary clients are
  behind, because their option 118 would count too. See `example.yaml`.
- Two metrics: `dhcpv4_subnet_selection_ignored_count` counts messages whose option 118 was
  ignored, and `dhcpv4_direct_renewal_unanswered_count` renewals from another link that got
  no answer. For the first, dora also logs a warning with the `giaddr` of a relayed message,
  at most every 10 minutes. As with all DHCP counters, only `dora-embedded` can show them:
  `dora-v4` has no metrics endpoint.
- The forensic log has two new fields for DHCPv4: `subnet_source`, what the network was
  chosen by, and `ignored_subnet_selection`, the network in an ignored option 118.

### Fixed

- A DHCPv4 client that names the server (option 54) when it renews keeps its lease. It used
  to be refused if its address came from a range. Such a renewal is now treated like any
  other, so it is also answered in drain mode, and refused on the wrong network.
- dora no longer logs the warning `error counting sent metrics` for each message that it
  doesn't answer, in DHCPv4 and DHCPv6.

### Upgrading from 0.15.0

- **Find out who uses option 118** before you upgrade. Add a class to
  `v4.client_classes.v4`, with a name such as `uses_option_118`, the condition
  `assert: "option[118].exists"` and no options. With `forensic_log` on, 0.15.0 then shows
  the class in `matched_classes`, and in `giaddr` the address to list, unless that is a
  relay agent of ordinary clients. A packet capture works too.
- **Add the key before you upgrade**, for example `subnet_selection_from: [192.0.2.1/32]`.
  0.15.0 ignores it. Write it into the config file or your deployment: the web UI and
  `GET /v1/config` of 0.15.0 leave it out, so activating a config made from them removes it.
  If `allowed_relays` is set, the requester has to be in both lists.
- A requester that isn't listed gets no answer when it renews leases in the network it
  named, and **these leases run out**. It is offered addresses of the network of its
  `giaddr` instead, if that is configured. Once it is listed and dora runs with the new
  config, it can renew the leases that are still running.
- Option 118 can't be allowed for a sender without `giaddr`. It has to put its own address
  there, as RFC 3011 requires.
- **If leases are lost**, for example with the database or because they were deleted through
  the management API, clients behind a router get them back at the rebinding time, by
  default after 7/8 of the lease time, when their request comes through the relay agent. It
  used to be at the renewal time, after half of it. With the Helm chart that is usually
  every client.
- If a switch adds link selection (option 82) without setting `giaddr`, it no longer counts:
  new clients get addresses of the interface's network.
- A DHCPINFORM through a relay agent, from an address outside the network chosen for it,
  gets the options of the chosen network, the router included. It used to get those of the
  network its address is in.
- With `bootp_enable`, a BOOTP client whose request doesn't come through a relay agent and
  has an address (`ciaddr`) of another network than that of the interface gets no answer.
  That includes the network of a second address of the interface. Without an address, or
  through a relay agent, it is served.
- During a rolling upgrade, replicas that still run 0.15.0 keep the old rules. The changes
  hold once all are replaced.
- Nothing changes in the database. After a rollback, 0.15.0 ignores the new key and follows
  the old rules again.

## [0.15.0] - 2026-12-28

### Added

- `dora-relay` also relays DHCPv6, for clients and for prefix delegation, alone or beside
  DHCPv4. It puts each message from a client link into a Relay-forward, sends it to up to
  8 servers, dora's or others, and takes the replies back. Without `v6.servers` it sends
  to the multicast address ff05::1:3. Each protocol has its own sockets, limits and
  counters. Add a `v6` section, and `v6: {}` to each client interface: see
  [docs/relay.md](docs/relay.md) and `relay-example.yaml`.

  It tells the servers the hardware address of the client (option 79), and if you configure
  them, a Remote-ID (option 37) and a Subscriber-ID (option 38) for each client interface.
  They are only added to messages that come directly from a client, and not to Leasequery
  and Reconfigure-request.

  **It installs routes for delegated prefixes only if you configure that**, see below.
  Otherwise something else has to route them to the clients.

  Before you use it for DHCPv6:
  - It can't run on the same host as a DHCPv6 server, such as `dora-v6` or
    `dora-embedded`, because both need UDP port 547.
  - It needs `CAP_NET_BIND_SERVICE`, and for option 79 `CAP_NET_RAW`. Without that it
    doesn't start, unless you set `client_link_layer_address: false` in the `v6` section
    of every client interface. `prefix_delegation`, see below, can need it too. Before
    Linux 5.7 it always needs both. It doesn't need root.
  - Run it as a user of its own, and allow it more than twice as many open files as there
    are client interfaces.
  - The hardware address in option 79 is what the client's Ethernet frame says. Every host
    can choose it, and can cause the option to be missing, for itself and for others on its
    link. So servers must take neither the address nor its absence as proof of who a client
    is. It is also personal data: switch it off if the servers shouldn't get it.
  - Option 79 is always missing if a message arrives in fragments or with IPv6 extension
    headers, or if the interface isn't Ethernet. It is missing from most messages of a link
    that has more than about 2000 a second. `option_79_omitted` counts that.
  - Each client interface needs a global or unique local address, by which the server
    selects the network. If it has several, choose one with `link_address`.
  - Without `v6.servers`, `v6.reply_from` is required: it lists the addresses that servers
    answer from. Servers beyond the upstream link can answer only if each upstream
    interface has a global or unique local address, or if `v6.source_address` is set.
  - Replies are accepted from any port, as RFC 9915 allows, so `reply_from` should
    contain only the servers.
  - By default it drops messages that another relay agent or a switch forwarded, and
    Leasequery messages (`downstream_relays`), and what exceeds 1000 messages per second
    on a link (`rate_limit`). Both settings apply to DHCPv4 and DHCPv6. It always drops
    messages such as Solicit or Renew that weren't sent by multicast, and messages that
    only servers send.
  - Replies leave only on the client's link. If clients or relay agents there send from a
    global or unique local address outside the networks of that interface, this host needs
    a route to it through the interface. Clients with a link-local address, as is usual,
    need none.
  - Relay agents on a client link have to send from port 547.
- `dora-relay` can remember which prefixes the servers delegate to which clients, for
  DHCPv6. It is off by default: add `prefix_delegation` to the config and to the client
  interfaces, see [docs/relay.md](docs/relay.md#delegated-prefixes).
  `dora-relay bindings list` and `dora-relay bindings clear` show and remove what it knows,
  and a state file keeps it over a restart. By itself this changes nothing in the network.
  Routes and filters are separate, see the next two entries.
  - Its state file and control socket need directories that belong to the user of the
    relay agent or to root, and that the relay agent can write to. Nobody else may write
    to that of the state file, and that of the socket needs mode 0700. The example unit
    for systemd creates both. For the container, mount a volume at `/var/lib/dora-relay`
    and put the socket there too, see [docs/docker.md](docs/docker.md#delegated-prefixes).
  - Each link needs a pool of its own on the servers: the `allowed` prefixes of two
    interfaces can't overlap. A client that takes its prefix to another link isn't
    remembered there.
  - If a server confirms a prefix for another address on the link, the relay agent first
    asks the old one whether it is still there, and changes the entry only if it isn't.
    That needs `CAP_NET_RAW`. `next_hop_change: follow` doesn't, but then a copied client
    identifier is enough to take over the entry.
  - A crash can lose the renewals of the last minute and other changes of the last second.
    An entry can then end too early, until the client renews again.
  - The state file and the list contain client identifiers and hardware addresses, which
    are personal data.
- `dora-relay` can install a route in the kernel for each delegated prefix that it
  remembers, through the client that has it, and removes it when the lifetime ends or the
  client releases the prefix. It is off by default: add `routes: {}` to the general
  `prefix_delegation` section. **That also switches on both filters of the next entry**,
  unless you set them to `false`. `dora-relay bindings list` shows the state of each route.
  See [docs/relay.md](docs/relay.md#routes-for-delegated-prefixes).

  Before you use it:
  - It needs `CAP_NET_ADMIN`, and the filters need `/usr/sbin/nft`. Without these the relay
    agent doesn't start. This host has to forward IPv6, and other routers have to send the
    pools to it.
  - **Add an `unreachable` route for each pool to this host**, also for after a boot, such as
    `ip -6 route add unreachable 2001:db8:4000::/36 table 254`. Without it, packets to the
    part of a pool that nobody has can go to and fro between this host and its router, and
    fill the uplink. The relay agent doesn't warn about that. See
    [docs/relay.md](docs/relay.md#a-route-for-each-pool).
  - **If clients have prefixes already**, first run it with `prefix_delegation` alone, until
    `bindings list` shows all of them. Until a client is in the list, it gets no route, and
    `ingress_filter` blocks it. Then add `routes`. Remove other routes for the same prefixes:
    they stay in force, the state is `conflict`, and the relay agent's route comes up to a
    minute after they are gone.
  - All routes in `table` (254, `main`) with the number `protocol` (87) and a link-local next
    hop belong to the relay agent. It removes those that it has no binding for. No other
    program may use that number there.
  - Set `accept_ra` to 0 on every interface where you don't trust the hosts. Otherwise one of
    them can have the route of another customer removed by a router advertisement.
  - If the server gives a prefix to another client while the old one still answers, the old
    one keeps the traffic, at most until its lifetime ends. `next_hop_change: follow` or
    `bindings clear` moves it.
  - **A stop or a crash leaves the routes**, each until its lifetime ends. If the state file
    is lost, the next start removes them all, until the clients renew.
  - To switch it off, remove `routes` and restart. That start removes the routes, and needs
    `CAP_NET_ADMIN` once more. The filters go off with it, unless they are set to `true`. If
    you remove all of `prefix_delegation` or stop using the relay agent, remove the routes
    yourself: `ip -6 route flush table 254 proto 87`.
  - It was tested only with Linux 7, by hand and in the container image only on aarch64, and
    not with VRFs.
- `dora-relay` can filter the IPv6 packets that its host forwards from links with
  `prefix_delegation`, by the prefixes it remembers. Both filters are off by default,
  but on with `routes`, and are set in the general `prefix_delegation` section. See
  [docs/relay.md](docs/relay.md#filters-for-delegated-prefixes).
  - `ingress_filter` drops packets whose source isn't permitted on the link. Permitted are
    the prefixes delegated there, the networks of the relay agent's own addresses on the
    interface, and `allowed_sources`.
  - `loop_filter` drops packets to a delegated prefix that its own client sends back.
    `loop_filter_exclude` lists exceptions.

  `dora-relay bindings list` shows whether the kernel has the entries for each prefix.

  Before you use them:
  - They need `/usr/sbin/nft`, `CAP_NET_ADMIN` and Linux 5.6 or later. **Without these, the
    relay agent doesn't start**, and relays no DHCP at all. Add the capability to both lines
    of the systemd unit, or start the container with `--cap-add=NET_ADMIN` as well. The image
    is built with `nft`. Without a filter, `nft` isn't needed. They were tested only with
    Linux 7 and nft 1.1.6, and with nft 1.1.5 in the image; by hand and in the image only on
    aarch64.
  - **`ingress_filter` can block clients that did nothing wrong:** all that are using a
    prefix when you first switch it on, until they renew; prefixes outside `allowed` or
    above a limit; and networks behind another router on the link. Let the relay agent
    collect the prefixes first, and check the list in docs/relay.md.
  - Set `accept_ra` to 0 on these client interfaces. Otherwise a host on the link can permit
    itself other sources by a router advertisement.
  - **After a boot nothing is filtered until the relay agent has started**, or for as long as
    its start fails. To close this gap, add the table from
    [docs/relay.md](docs/relay.md#before-the-relay-agent-has-started) to your firewall. It
    blocks these clients until then.
  - They use an nftables table of their own, `inet dora_relay`, which stays after a stop. If
    your firewall reloads with `flush ruleset`, the table is gone for up to about 5 seconds,
    and packets with any source pass.
  - To switch both off, set them to `false` and restart. That start deletes the table, and
    needs `nft` and `CAP_NET_ADMIN` once more. If you remove all of `prefix_delegation` or
    stop using the relay agent, delete it yourself, or it goes on dropping packets:
    `nft delete table inet dora_relay`. If your firewall has the table for the time after a
    boot, remove it there first.
  - A container that is started with `NET_ADMIN` or `--privileged` keeps that capability,
    also without a filter or `routes`. Give it only if you use one of them.
- `dora-relay` can add option 82 to DHCPv4 requests, and has two features that build on it.
  All are off by default and set for each client interface; the other two need
  `option_82`. Try them with your servers first. dora's support all three. See
  [docs/relay.md](docs/relay.md#option-82).
  - `option_82` tells the servers where a request comes from: a circuit ID, by default the
    name of the interface, and if you like a remote ID. The relay agent removes the option
    from the replies.
  - `link_selection` is for servers that can't reach the relay agent's address on the
    client's link. They answer to `v4.upstream_address` instead. Every server has to
    support RFC 3527 and return option 82 as it got it, or clients get no address or one
    of the wrong network.
  - `server_id_override` has clients renew and release through the relay agent, so that
    these messages get option 82 too. Every server has to support RFC 5107.

  Before you use them:
  - A request that would be too large with option 82 is relayed without it, and counted in
    `option_82_omitted`. A client can cause that, so don't give a request more rights
    because the option is missing.
  - With `server_id_override`, set `v4.accept_short_messages: true`. Some clients send
    renewals and releases of less than 300 bytes, which are dropped otherwise.
  - With `server_id_override`, several servers have to share their leases, as dora's do with
    one database. Clients can't renew while the relay agent is down.
- A container image for `dora-relay`, `ghcr.io/192d-wing/usg-dora-relay`, for amd64 and
  arm64, and an example of a systemd service, `deploy/examples/dora-relay.service`.
  Started as documented, the relay agent runs without root and with no other capabilities
  than `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`, and `CAP_NET_ADMIN` for the routes and
  filters of delegated prefixes.

  What you have to do:
  - Write the config to `/etc/dora-relay/relay.yaml`, writable only by root but readable by
    everybody (`chmod 644`), since the relay agent has another user. It holds no secrets.
  - `CAP_NET_RAW` is needed with the defaults of both protocols. You can remove it if
    DHCPv4, where you relay it, has `client_reply: broadcast`, and DHCPv6 has
    `client_link_layer_address: false` on every client interface and Linux 5.7 or later. If
    you use `prefix_delegation`, it needs `next_hop_change: follow` as well.
  - Container: start it with `--net=host`, not rootless, and with the capabilities listed in
    [docs/docker.md](docs/docker.md#the-relay-agent-image). Three of them are only for
    giving up root. If that fails, the container stops with an error.
  - systemd: build the binary and install it with the service file, as the comments in it
    say. There is no ready-made binary, deb or rpm. With several hundred client interfaces
    or more, its memory limit has to be raised; its comments say when and to what.
  - If an interface or address in the config is missing, the relay agent exits. The service
    tries again every 5 seconds; a container needs a restart policy. A mistake in the
    config looks the same, so try it with `--check` first.

### Changed

- **Clients whose lease has expired usually get the same address again**, in DHCPv4 and
  DHCPv6. If dora has no running lease for a client, and the client doesn't ask for an
  address that it can have, dora now looks in a range for:

  1. the address the client had, if no other client has taken it since
  2. a released address, the lowest one first
  3. the address whose lease or offer expired first
  4. an address that was never used

  It used to take the lowest address that was expired, released or the client's own. The
  client has to send the same client identifier as before, and it loses its claim to an
  address when it releases it. Delegated prefixes are chosen as before.
- **The file of `dora-embedded` is upgraded to schema version 3** at the first start.
  Earlier versions can't open it afterwards. See "Upgrading from 0.14.0" below.

### Fixed

- Finding an address for a new client no longer slows down with the number of running
  leases in the range. dora used to read all of them if none had expired, which limited
  how many new clients a large range could serve. This affected DHCPv4 and DHCPv6, on
  PostgreSQL and in `dora-embedded`.
- `dora-relay` accepts interfaces without a hardware address, such as `tun`. It used to exit
  with the error that the interface doesn't exist.

### Upgrading from 0.14.0

- **`dora-embedded`:** stop it and copy its database file before you start the new
  version. Going back to 0.14.0 or earlier is possible only with that copy, and leases
  given out since then are lost. See [docs/embedded.md](docs/embedded.md).
- **PostgreSQL:** back up the database. The migration `20261227120000` replaces two
  indexes and changes no leases. While it runs, dora can't read or write leases. That
  took less than a second in a test with 200,000 addresses for each protocol, and takes
  longer the more there are; clients that get no answer in that time ask again.
- **Order:** the migration comes before the new servers. With the Helm chart,
  `helm upgrade` is enough: every new pod applies it before it starts. Otherwise run
  `dora-migrate` of 0.15.0 first, then replace the servers.
- Servers of 0.14.0 that are already running go on working after the migration. Until
  they are replaced, they choose addresses as before.
- **Rollback:** new pods of an earlier version don't start on the upgraded database. Undo
  the migration first, as described in
  [deploy/README.md](deploy/README.md#rolling-back).
- If you ever restore a PostgreSQL backup, run `ANALYZE` afterwards. Without statistics,
  finding an address is slower.
- Nothing changes in the management API or the servers' config.
- `dora-relay` accepts the same DHCPv4 configs as before, and relays DHCPv4 as before.
  Without `v6` in the config it needs neither port 547 nor IPv6.
- If you evaluate the log of `dora-relay`: the lines with the counters now begin with
  `DHCPv4 counters` instead of `counters`. Lines about upstream interfaces, and warnings
  and errors about receiving, reading the interfaces and the send buffer, have a new field
  `protocol`.
- Some errors for an invalid config have another text, such as for a client interface
  without `v4`: it is now "has neither `v4` nor `v6`".

## [0.14.0] - 2026-12-26

### Added

- `dora-relay`, a DHCPv4 relay agent. It takes requests from the links where clients are
  to up to 8 DHCP servers elsewhere, dora's or others, and the replies back. It is a
  separate program with its own config, without a database or a management API, and
  changes nothing in dora's servers. `dora-relay --check` validates a config. See
  [docs/relay.md](docs/relay.md) and `relay-example.yaml`.

  It doesn't relay DHCPv6 and doesn't add option 82 yet. There is no container image and
  no package: build it with `cargo build --release -p relay`.

  Before you use it:
  - It can't run on the same host as a DHCPv4 server, because both need UDP port 67. The
    second one to start fails.
  - It needs `CAP_NET_BIND_SERVICE`, and `CAP_NET_RAW` unless `client_reply` is
    `broadcast`. It doesn't need root.
  - Clients renew directly with the server, so there must be a route between them.
  - By default it drops client messages of less than 300 bytes (`accept_short_messages`),
    requests that another relay agent forwarded or that contain option 82
    (`downstream_relays`), requests that passed through more than 4 relay agents
    (`max_hops`), and what exceeds 1000 messages per second on a link (`rate_limit`).
  - It accepts replies only on an upstream interface, from port 67 and the configured
    address of a server. List other addresses that a server answers from in `reply_from`,
    up to 16 for each server.
  - With three or more servers, `net.core.wmem_max` may have to be raised. Otherwise
    servers that are down can cost the others messages. It warns at the start.

### Fixed

- `dora-cfg` shows the warnings that dora logs for a config, such as for a reservation
  outside its network. They go to stderr. Use `dora-cfg -p <config> -f internal`.

### Upgrading from 0.13.2

- Nothing changes in the servers, the management API, their config or the database.

## [0.13.2] - 2026-12-26

### Fixed

- A DHCPv4 offer no longer shortens a lease that the same client gets or renews at the
  same moment. If several replicas serve DHCPv4, this holds once all of them are
  upgraded. With `ping_check`, an address that is leased while it is being probed can
  still go on probation.
- With `ping_check`, a DHCPv4 address is offered without a probe if the client already
  has a lease of it when the probe would start. The client could answer the probe
  itself, which put its address on probation.

## [0.13.1] - 2026-12-26

### Fixed

- A DHCPv6 offer no longer shortens a lease that the same client gets at the same
  moment. If several replicas serve DHCPv6, this holds once all of them are upgraded.
- A large prefix in `except` of a DHCPv6 prefix pool no longer slows down the search for
  a free prefix.

## [0.13.0] - 2026-12-25

### Changed

- **Breaking: a DHCPv4 reservation in the config must be in its network.** One whose
  address is outside is left out, with a warning at the start. dora used to give the
  address to the client, which can use it only if the link has that subnet too. Now
  the client is served from the pool, or not at all without one.
- A client that renews an address of another subnet through a relay agent gets a
  refusal (DHCPNAK) if the network is `authoritative`, which is the default. It used
  to get no answer and kept the address until the lease ended. See "Upgrading from
  0.12.0" if several subnets share a link.
- DNS names use the domain name (option 15) the client is told, also if it comes from a
  client class. It used to be that of the range, network or reservation, so names can
  change.
- Prefixes in `except` of a DHCPv6 prefix pool also count if they are longer than
  `delegated_len`, and for prefixes that are already delegated: those are not renewed,
  unless they are reserved for the client.
- These DHCPv6 messages are dropped: a Solicit with a Server Identifier, an
  Information-request with an IA option, and any message with a client identifier of more
  than 130 bytes.
- DHCPv4 messages with neither a client identifier nor a hardware address are dropped,
  except DHCPINFORM. An empty client identifier (option 61) counts as none, so clients
  that send one may get a new address once.

### Fixed

- A DHCPv6 Solicit no longer shortens or ends a lease of a client with a reservation.
- A DHCPv6 client that has leases on several links gets the one of its current link
  again.
- If the database fails while a DHCPv4 lease is added, the client gets no answer instead
  of a refusal.
- With `cache_threshold`, the lease time that confirms an offer is the offered one.
- DHCPv6 User Class (option 15) is sent as configured. Its length was wrong.
- A `server_id` of type `UUID` with the wrong length is a config error. dora used to
  crash.
- dora warns at the start if a `server_id` with `persist: false` changes at every
  start, which leaves clients' Renew and Release messages without an answer.
  `example.yaml` no longer suggests it.
- The example configs use `htype` in `server_id`. They had `hardware_type`, which has no
  effect.

### Upgrading from 0.12.0

- Check the config for reservations outside their network, and move them to the network
  their address belongs to. On a link with several subnets they worked before. dora logs
  a warning for each at the start; `dora-cfg` doesn't show it.
- If a relay agent serves several DHCPv4 subnets on one link, and another DHCP
  server is in charge of one of them, set `authoritative: false` on dora's networks
  of that link. Otherwise dora refuses some renewals of the other server's clients.
  If dora serves all of them, a client that rebinds through the relay agent can get
  a refusal too, and then starts over.
- Check for client classes that set option 15 and match on option 82. They don't match
  when a client renews directly, so its DNS name would change or be removed at the first
  renewal.
- If the `server_id` of a running server has `hardware_type`, leave it. Changing it
  to `htype` can make dora generate a new identifier, and clients' Renew and Release
  messages then get no answer until they have rebound.

## [0.12.0] - 2026-12-23

### Changed

- If DHCPv4 networks are nested, such as 10.0.0.0/16 and 10.0.5.0/24, an address
  always belongs to the most specific one, as it does for DHCPv6. It used to be a
  random one, which could change at every start. Clients that hold an address of the
  wrong network keep it as long as they renew it directly with dora, and get one of
  the right network when they start over, for example after a reboot. dora warns at the
  start if the outer network has ranges or reservations in the nested one: exclude
  those addresses from the range with `except`, and move the reservations to the
  nested network.
- A DHCPv6 option with an invalid value is left out, or sent as far as it could be
  read, with a warning. It used to take other options with it, without a warning, so
  options that were missing can now appear in replies.
- Update to `jsonschema` 0.67, and build the images with Rust 1.100.1. The web UI uses
  React 19, TypeScript 7 and Vite 8.

### Fixed

- Activating a config that was edited in the web UI, or made from `GET /v1/config`,
  no longer damages the DHCPv6 options 16, 17 and 61, DHCPv4 options of more than 255
  bytes, the DHCPv4 options 81, 120 and 151, and text that isn't UTF-8.
- The same DHCPv4 options reach the client undamaged if they are in a reservation made
  through the management API.
- DHCPv6 Vendor Class (option 16) is sent with the right length. Clients could not
  read the options after it.
- DHCPv6 Vendor-specific Information (option 17) is sent as configured. Some vendor
  settings in it were changed or missing.

### Upgrading from 0.11.0

- dora can't repair option values that were already damaged. If you activated a config
  from the web UI or from `GET /v1/config`, check the options listed above and enter
  them again. Do the same for reservations made through the management API that have one
  of these DHCPv4 options.

## [0.11.0] - 2026-12-23

### Changed

- **Breaking: an address range must be in its network.** dora refuses a config with
  a DHCPv4 or DHCPv6 range that starts or ends outside, and doesn't start with it.
  Check yours with `dora-cfg -p <config> -f internal` before upgrading. `pd_pools`
  may still be outside.
- `GET /v1/leases/v6` shows delegated prefixes as such: `lease_type` is `ia_pd`, and
  `prefix` has the prefix with its length instead of `ip`. They used to look like
  addresses. To filter for one, use `ip` with the length, as in
  `ip=2001:db8:100::/64`.

### Added

- A web UI for the management API, in `web-ui/`. It shows leases, reservations
  and pools, edits the config through the staged config API, and runs the server
  actions. It isn't part of the container image yet: `web-ui/README.md` says how
  to run it.
- Pools can have a `name`: v4 and v6 `ranges`, and `pd_pools`. It is only a label.

### Fixed

- A config from `GET /v1/config` can be changed and sent back. Where a TSIG key is
  redacted, the current key of the same name is kept. Without one, the candidate is
  invalid.
- The uptime in `/v1/metrics/summary`, `/v1/metrics` and `/v1/metrics/prometheus` is
  the current one, not that of the previous request, and counts from the start of
  the API, not from the first request for metrics.

## [0.10.0] - 2026-12-23

dora now follows the DHCP, DHCPv6 and DNS update RFCs in many places where it did
not. Some networks relied on the old behavior: read the entries marked
**Breaking**, then "Upgrading from 0.9.0" below, before you upgrade.

### Changed

- **Breaking: dora no longer announces itself as the default router.** Without a
  configured router (option 3), clients on its own network used to get dora's own
  address as their gateway. Now they get none. If clients need a gateway, set
  option 3 before upgrading, or they lose their default route at the next renewal.
  The subnet mask is still derived from the interface.
- **Breaking: clients that don't ask for specific options get a standard set.** If
  a client sends no parameter request list (option 55), the reply has those of these
  options that you configured: subnet mask, router, DNS servers, host name, domain
  name, broadcast address and NTP servers. BOOTP clients also get the configured
  options 1 to 18. Before, such clients got only the mask and the router.
- **Breaking: a reserved DHCPv4 address is now stored as a lease**, and never given
  to its client while another client still has a lease of it. Until that lease ends,
  the reserved client gets an address from the pool, or no answer in a network
  without ranges. The other client is refused at its next renewal, which frees the
  address.
- **Breaking: one address reserved for two hardware addresses**, such as the wired
  and the wireless interface of a laptop, goes to one of them at a time. The other
  gets a pool address until that lease ends or is released. 0.9.0 answered both.
- **Breaking: boot firmware and operating system share a reserved address only if
  the reservation is by hardware address and has no class.** This concerns machines
  whose firmware and operating system send different client identifiers. With any
  other reservation (option 82, another option, or a class) the second one gets a
  pool address, or no answer in a network without ranges, until the first one's
  lease ends or is released. Reserve such machines by hardware address without a
  class, or use a short lease time.
- **Breaking: DHCPv6 requests from a relay agent on an unknown link stay
  unanswered.** If no configured network contains the relay agent's link-address,
  dora no longer falls back to the network of its own interface. Configure a network
  for every relayed link. An Information-request still gets the global options, if
  there are any.
- **Breaking: networks behind a DHCPv6 relay agent are no longer joined by
  `interfaces`.** That setting is for networks directly on the interface. Relay
  agents on the same link must use link-addresses from the same prefix.
- **Breaking: DHCPv6 clients must use multicast**, except for Request, Renew, Release
  and Decline if the Server Unicast option (12) is configured for their network.
  Relay agents may still use unicast.
- DHCPv6 addresses that don't belong to the client's link are withdrawn: a Renew or
  Rebind returns them with a lifetime of 0, so that the client asks for a new one at
  once. This happens after renumbering or when a client moves.
- Without `v6.server_id` in the config, the DHCPv6 server identifier is generated
  once, kept in the database and shared by all servers. It used to change at every
  start. An existing `/var/lib/dora/server_id` file is still used.
- Clients with a reservation are registered in DNS, if `ddns` is configured.
- DNS names belong to the DUID in a client identifier of the RFC 4361 kind, which
  many Linux systems send, and no longer also to the network interface. Names that
  0.9.0 registered are converted when the client next renews. Give machines cloned
  from one image their own DUID, or they count as the same client.
- A partial host name in option 81 is completed with the network's domain name
  (option 15). Without a domain name it is not registered.
- A reservation made through the management API applies only in the network its
  address belongs to, and inherits that network's options and the global ones.
- DHCPRELEASE and DHCPDECLINE of a reserved address are honored. A declined address
  is out of use for the `probation_period` (a day by default), and dora logs a
  warning. Consider a shorter period for networks with reserved servers.
- With `bootp_enable`, a BOOTP client keeps a reserved address for good only if the
  reservation is by hardware address or client identifier, otherwise for the lease
  time after each boot. Reserve BOOTP clients by hardware address without a class.
- In the management API, the `client_id` of some leases of reserved addresses is a
  longer key than the client identifier. See `docs/openapi.yaml`.
- If the database can't be reached, clients get no answer instead of a refusal, and
  try again.
- Update to `sqlx` 0.9, `redb` 5, `syn` 3, `jsonschema` 0.66, `parking_lot` 0.13,
  `phf` 0.14 and `base64` 0.23. These need no database migration.

### Added

- The metric `dhcpv4_relay_info_omitted_count` counts DHCPv4 replies sent without the
  relay agent information (option 82) because it did not fit.

### Fixed

DHCPv4:

- Several reservations can match on different values of the same option, such as
  option 82. Before, only the last one worked.
- A client whose reservation matches on option 82 can renew its lease directly,
  without the relay agent adding the option.
- A refusal (DHCPNAK) reaches clients that can't use their address: it is broadcast,
  also by relay agents. It returns the client identifier and option 82.
- Option 82 is always the last option and is never moved to other fields of the
  message, where relay agents don't look for it. The subnet selection option (118)
  is returned.
- The server address set by a relay agent (option 82, suboption 11) is used in every
  reply to a relayed message that has it.
- Requests that name any of dora's own addresses as the server are accepted.
- Rapid commit replies have the Rapid Commit option, which clients require.
- DHCPINFORM from an address outside every range gets the options of its network.
- A maximum message size below the legal minimum of 576 counts as 576.

DHCPv6:

- Clients behind a relay agent that sends no link-address of its own, such as a
  switch, get addresses from the right network.
- If a link has several networks, all of them are used, in the same order by every
  server. Of nested networks, the most specific one counts.
- dora also listens on the multicast address for all DHCP servers (ff05::1:3), which
  some relay agents use.
- All addresses and prefixes in a reply have the same renewal times.
- Domain search lists are no longer compressed, which some clients could not read.
- A reply to an Information-request always has the client identifier.

### Upgrading from 0.9.0

- Back up the database. The upgrade adds one column to the PostgreSQL schema. The
  file of `dora-embedded` can still be opened by 0.9.0.
- Set option 3 wherever clients need a gateway, and check that every relayed DHCPv6
  link has a network.
- Replace every 0.9.0 DHCPv4 server. Running 0.9.0 servers go on working during a
  rolling update, but they answer clients with a reservation without checking for
  other leases. A reserved address is only guaranteed to go to one client at a time
  once the last of them is gone.
- Until then, don't add a second reservation on the same option, and don't remove
  reservations: 0.9.0 can refuse a client whose reservation is gone.
- The DHCPv6 server identifier may change one last time. Clients keep their
  addresses and learn the new identifier when they next rebind. A `server_id` that
  gives every field stays the same. What you leave out of it is kept in a file, which
  Kubernetes pods lose: there, omit `server_id` or give every field.
- A 0.9.0 server can't change or remove a DNS name that has been converted.
- **Rollback:** a new 0.9.0 pod can't start on the upgraded database, because its
  `dora-migrate` step refuses a schema it doesn't know. Undo the migration first, as
  described in `deploy/README.md`. After a rollback, converted DNS names have to be
  removed by hand when they are no longer in use. `dora-embedded` needs no such step.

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

[Unreleased]: https://github.com/192d-Wing/dora/compare/v0.16.1...HEAD
[0.16.1]: https://github.com/192d-Wing/dora/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/192d-Wing/dora/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/192d-Wing/dora/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/192d-Wing/dora/compare/v0.13.2...v0.14.0
[0.13.2]: https://github.com/192d-Wing/dora/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/192d-Wing/dora/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/192d-Wing/dora/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/192d-Wing/dora/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/192d-Wing/dora/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/192d-Wing/dora/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/192d-Wing/dora/compare/v0.8.2...v0.9.0
[0.5.0]: https://github.com/192d-Wing/dora/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/192d-Wing/dora/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/192d-Wing/dora/compare/v0.2.0...v0.3.0
