# DHCP relay agent (`dora-relay`)

`dora-relay` takes DHCP requests from the links where clients are to servers that are
elsewhere, and the replies back. It runs on a router, or on any Linux host with an
interface on each client link. It is a process of its own with its own config: no
database, no management API, and no part of dora's servers. The servers can be dora's or
others.

What it does:

- **It relays [DHCPv4](#dhcpv4-in-detail), [DHCPv6](#dhcpv6-in-detail) or both**, to up to 8
  servers for each protocol.
- **DHCPv4:** it can tell the servers where a request comes from, with [option 82](#option-82).
  That is off by default.
- **DHCPv6:** it [tells the servers](#what-dhcpv6-servers-are-told-about-the-client) the hardware
  address of the client, and if you configure them, a Remote-ID and a Subscriber-ID.
- **[Delegated prefixes](#delegated-prefixes)**, for DHCPv6: IA_PD is always relayed. If you switch
  them on, the relay agent also keeps a list of which client has which prefix, installs
  [routes](#routes-for-delegated-prefixes) to the clients, and
  [filters](#filters-for-delegated-prefixes) against forged sources and loops. Without its routes,
  something else has to route the prefixes to the clients.

What it doesn't do:

- It meets the requirements of RFC 8987, for prefix delegation, only in part, also with routes and
  filters. See [where it differs](#where-it-differs-from-rfc-8987).
- It has no authentication of its own: neither for option 82 (RFC 4030) nor between relay agent and
  servers, see [What is trusted](#what-is-trusted).
- It has no Helm chart, and no ready-made binary, deb or rpm. There is a
  [container image](#as-a-container), and an example of a
  [systemd service](#as-a-systemd-service) for a binary that you build.

Contents:

- [Quick start](#quick-start)
- [What has to be routed](#what-has-to-be-routed)
- [What is dropped by default](#what-is-dropped-by-default)
- [Privileges](#privileges)
- [Config](#config)
- [DHCPv4 in detail](#dhcpv4-in-detail)
- [Option 82](#option-82)
- [DHCPv6 in detail](#dhcpv6-in-detail)
- [What DHCPv6 servers are told about the client](#what-dhcpv6-servers-are-told-about-the-client)
- [Delegated prefixes](#delegated-prefixes)
  - [What is remembered, and until when](#what-is-remembered-and-until-when)
  - [If another client gets the prefix](#if-another-client-gets-the-prefix)
  - [The state file](#the-state-file)
  - [View and clear them](#view-and-clear-them)
  - [Routes for delegated prefixes](#routes-for-delegated-prefixes)
  - [Filters for delegated prefixes](#filters-for-delegated-prefixes)
- [What is trusted](#what-is-trusted)
- [Setting up the servers](#setting-up-the-servers)
- [Logs and counters](#logs-and-counters)
- [When something changes](#when-something-changes)
- [Limits](#limits)
- [What was tested](#what-was-tested)

## Quick start

1. [Write the config](#write-the-config).
2. Check and start it, either [as a container](#as-a-container) or
   [as a systemd service](#as-a-systemd-service).
3. Set up the [routes and the firewall](#what-has-to-be-routed) and
   [the servers](#setting-up-the-servers).

**No DHCP server on the same host.** The relay agent needs UDP port 67 for DHCPv4 and 547
for DHCPv6 for itself, on all addresses. If a server on the same host has the port, even
for one address only, the start fails; while the relay agent runs, a server can't open it.
So it can't run beside a server for a protocol that it relays, except in a network
namespace of its own. A protocol that isn't in the config needs nothing, neither its port
nor addresses.

### Write the config

Write `/etc/dora-relay/relay.yaml`. In these examples `eth0` leads to the servers, and the
clients are on `eth1`. For DHCPv4 alone:

```yaml
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
client_interfaces:
  - name: eth1
    v4: {}
```

For DHCPv6 alone:

```yaml
upstream_interfaces: [eth0]
v6:
  servers:
    - address: 2001:db8:f::10
client_interfaces:
  - name: eth1
    v6: {}
```

For both:

```yaml
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
v6:
  servers:
    - address: 2001:db8:f::10
client_interfaces:
  - name: eth1
    v4: {}
    v6: {}
```

The file should be writable only by root, since it decides where DHCP goes, but readable by
everybody, since the relay agent runs as another user. It holds no secrets:

```sh
chown root:root /etc/dora-relay/relay.yaml
chmod 644 /etc/dora-relay/relay.yaml
```

If an interface or an address in the config is missing, the relay agent exits. Both ways
below start it again then, until everything is there. They do the same if there is a
mistake in the config, so check it first, on the host it is for.

### As a container

The commands to check and to start it are in
[The relay agent image](./docker.md#the-relay-agent-image).

### As a systemd service

Build the binary on Linux, and install it:

```sh
cargo build --release -p relay
install -m 0755 target/release/dora-relay /usr/local/bin/dora-relay
dora-relay --check -c /etc/dora-relay/relay.yaml
```

Then install [`dora-relay.service`](../deploy/examples/dora-relay.service), and start it.
Like the installation above, this needs root:

```sh
install -m 0644 deploy/examples/dora-relay.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now dora-relay
journalctl -u dora-relay
```

The service has a user of its own, only the [capabilities](#privileges) for DHCPv4 and DHCPv6, and
no access to most of the system. The comments in the file say what to take out if you relay only
DHCPv6 or reply by broadcast, and what to add for routes and filters. It is tried again every 5
seconds if it fails.

### Options

| Flag | Environment | Default |
| --- | --- | --- |
| `-c`, `--config-path` | `DORA_RELAY_CONFIG` | `/etc/dora-relay/relay.yaml` |
| `--dora-log` | `DORA_LOG` | `info` |
| `--check` | — | validate the config against the interfaces of this host, then exit with 0 or 1. It prints warnings too; they don't change the exit code. It opens no DHCP socket, so it works while the relay agent runs. It needs no capability, except `CAP_NET_ADMIN` with [routes or filters for delegated prefixes](#privileges), and `nft` with filters |

A `.env` file is not read.

`dora-relay bindings` asks a relay agent that is running, see
[View and clear them](#view-and-clear-them).

## What has to be routed

| From | To | Why |
| --- | --- | --- |
| this host | each server, through an upstream interface | requests, and the replies are accepted only there |
| DHCPv4 server | `giaddr`, this host's address on the client link | replies are sent there. Requests come from this address too. With [link selection](#link-selection) both are `v4.upstream_address`; requests that are too large for option 82 still need the other one |
| DHCPv4 clients | the servers, and back | clients renew with the server directly, not through the relay agent. This host has to forward IP for that, or another router has to. With [`server_id_override`](#server-identifier-override) it is needed only for answers to DHCPINFORM, with servers that send them directly |
| DHCPv6 server | the address this host sends from: `v6.source_address`, or else the one the kernel chooses | replies are sent there |
| this host | each prefix from which DHCPv6 clients or relay agents send, **through the client interface** | a reply leaves on the client's link or not at all, see below |
| this host | delegated prefixes, to the client they were delegated to | the relay agent does it with [`prefix_delegation.routes`](#routes-for-delegated-prefixes), and otherwise nothing here |
| other routers | the pools of delegated prefixes, to this host | nothing here does it |
| this host | the same pools, as `unreachable` | nothing here does it. Without them, packets to the part of a pool that nobody has [go to and fro](#a-route-for-each-pool) |

DHCPv6 clients that use a link-local address, as is usual, need no route, and this host
has one for the networks of its own addresses. A route is missing if a client sends from
an address of a prefix that only another router on the link advertises, or if a downstream
relay agent is behind another router. Such a message is relayed, but its reply can't be
sent and is counted in `send_errors`; a default route that leads elsewhere doesn't help.
This also concerns clients that register an address with the server (RFC 9686).

**A firewall on this host** has to accept:

| Interface | DHCPv4 | DHCPv6 |
| --- | --- | --- |
| client | UDP port 67, broadcast | UDP port 547 to ff02::1:2 |
| client, for `server_id_override`, and for downstream relay agents that use unicast | UDP port 67 to an address of this host | UDP port 547 to `link_address` or the link-local address |
| upstream | UDP port 67 to `giaddr`, or to `v4.upstream_address` | UDP port 547 to the address this host sends from |

## What is dropped by default

Each drop is [counted with its reason](#logs-and-counters). The details are in the sections
about [DHCPv4](#dhcpv4-in-detail) and [DHCPv6](#dhcpv6-in-detail).

| Dropped | Protocol | Setting |
| --- | --- | --- |
| what arrives on an interface that isn't in the config | both | `upstream_interfaces`, `client_interfaces` |
| what clients of one link send above 1000 messages per second, for each protocol | both | `rate_limit` |
| requests that another relay agent forwarded | both | `downstream_relays` |
| requests with option 82 | DHCPv4 | `downstream_relays` |
| Leasequery | DHCPv6 | `downstream_relays` |
| client messages of less than 300 bytes | DHCPv4 | `v4.accept_short_messages` |
| requests that passed through more than 4 relay agents | DHCPv4 | `v4.max_hops`. For DHCPv6 the limit is always 8 |
| replies from other addresses than those of the servers | both | `reply_from` |
| replies that weren't sent from port 67 | DHCPv4 | none |
| client messages sent by unicast, of the types in RFC 9915 | DHCPv6 | none |
| messages that only servers send, from a client link | both | none |

## Privileges

It doesn't need to run as root. If a capability is missing, the start fails and the error
names it.

| Config | Capabilities |
| --- | --- |
| the defaults, for each protocol | `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW` |
| DHCPv4 with `v4.client_reply: broadcast` | `CAP_NET_BIND_SERVICE` |
| DHCPv6 with `client_link_layer_address: false` on every client interface | `CAP_NET_BIND_SERVICE` |
| the same with `prefix_delegation`, and `next_hop_change: probe`, its default | `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW` |
| the same with `prefix_delegation`, and `next_hop_change: follow` | `CAP_NET_BIND_SERVICE` |
| `prefix_delegation.routes` | `CAP_NET_ADMIN` besides the others |
| `ingress_filter` or `loop_filter`, which `routes` switches on | the same. The program `nft` inherits it |

With both protocols, `CAP_NET_RAW` can be left out only if neither needs it.

**A container keeps `NET_ADMIN` if it is started with it**, also without routes and filters: the
entrypoint doesn't know the config. `CAP_NET_ADMIN` allows much more than these need. So don't use
`--privileged`, and give the container only the capabilities in this table.

**Before Linux 5.7, DHCPv6 needs `CAP_NET_RAW` too**, because older kernels ask for it to
bind a socket to an interface. That is from the kernel's rules; no such kernel was tried.

Run it as a user of its own: a process of the same user can get in the way of DHCPv6, see
[Port 547](#port-547). The systemd service does that. The container gives up root if it is
started as documented; [docker.md](./docker.md#the-relay-agent-image) has the limits of that,
and what to know about its user.

## Config

[relay-example.yaml](../relay-example.yaml) shows and explains every key;
[relay_config_schema.json](../relay_config_schema.json) is the schema. A change takes
effect at a restart.

Whatever can't work as written stops the start, with the path of the key in the error: an
unknown key, an interface that doesn't exist or has two roles, an address that isn't on
the interface, a server address that is this host's, a protocol that no interface uses, and
so on. So all interfaces and their addresses have to be there before the start.

| What | Allowed |
| --- | --- |
| upstream interfaces | 1 to 8 |
| client interfaces | 1 to 1024 |
| servers | 1 to 8 for each protocol. For DHCPv6 with a global or unique local address |
| `reply_from` | 1 to 16 networks for each server: DHCPv4 /24 or longer, DHCPv6 /48 or longer |
| `rate_limit` | 1 to 100000 |
| `v4.max_hops` | 1 to 16 |
| `interface_id`, `circuit_id`, `remote_id`, `subscriber_id` | 1 to 128 bytes each |
| `remote_id.enterprise` | 1 to 4294967294 |
| option 82 in all | 1 to 255 bytes, with 2 for the head of each part |
| `max_packet_size` | 328 to 65535 bytes |
| `prefix_delegation.max_bindings`, and `max_bindings` of an interface | 1 to 16384 each |
| `max_bindings_per_client` | 1 to 256 |
| `allowed` | 1 to 16 prefixes for each interface, global or unique local. None may overlap another one, on whatever interface, or contain a server or an address of this host. Lengths up to 64 |
| `control_socket` | 107 bytes |
| `routes.table` | 1 to 4294967295, not 255 |
| `routes.protocol` | 5 to 255, except the numbers that `linux/rtnetlink.h` gives to other programs: 8 to 18, 42, 84, 99, 186 to 189, 192 |
| `routes.metric` | 1 to 4294967295 |
| `allowed_sources` of an interface, and `loop_filter_exclude` | up to 16 prefixes each, global or unique local |
| names of the interfaces with `prefix_delegation`, if there is a filter | printable ASCII without `"`, `*` and `\` |

**The address of a client interface** tells the server which network the client is in. It
is found if there is only one that can be used, and has to be chosen if there are more. No
two client interfaces can have the same.

- DHCPv4: `giaddr`. Link-local addresses don't count.
- DHCPv6: `link_address`, a global or unique local address. Temporary addresses are never
  used, and deprecated ones only if they are configured. While the kernel still checks
  whether another host has the address, the interface isn't served.

**`interface_id`** identifies the interface in the replies of DHCPv6 servers. By default it
is the name of the interface. It has to be different for each one, and the servers can see
it.

**DHCPv6 servers by multicast.** Without `v6.servers`, messages go to ff05::1:3 on every
upstream interface, with a hop limit of 8. Then `v6.reply_from` is needed, with up to 16
networks from which the servers answer:

```yaml
v6:
  reply_from: ["2001:db8:f::/64"]
```

It can also be a link-local network such as `fe80::/64`. Whether multicast gets beyond the
upstream link depends on the routers there. Servers beyond it can answer only if each
upstream interface has a global or unique local address, or if `v6.source_address` is set:
the kernel takes the source address from the interface the message leaves by. If an
upstream interface has no such address and `v6.source_address` isn't set, there is a
warning, at the start and with `--check`.

**A server on the wrong side.** A server, or a `reply_from`, on the link of an interface
that isn't an upstream one gives a warning too. Replies that arrive there are dropped, so it
works only if a more specific route leads to the server through an upstream interface.

## DHCPv4 in detail

A request is sent to **every** server, from the relay agent's address on the client's
link. `hops` goes up by one, and a `giaddr` of 0 is replaced by that address; all other
bytes stay as the client sent them, unless [option 82](#option-82) is configured. Dropped
are:

- messages of less than 300 bytes, the minimum in RFC 1542. If small clients send
  shorter ones, set `accept_short_messages: true`. The 236 bytes of the fixed fields are
  always needed;
- requests that already passed through another relay agent, or that contain option 82,
  unless the interface has `downstream_relays: true`;
- requests with an address of this host in `giaddr`, or one that no relay agent can have,
  such as a multicast address, also with `downstream_relays: true`;
- requests that passed through more than `max_hops` relay agents;
- malformed messages: options that go past the end of the message or of their field,
  or a hardware address length above 16;
- what exceeds [`rate_limit`](#rate_limit).

With `downstream_relays: true`, a `giaddr` that another relay agent has set is kept. The
server then answers that relay agent directly, not through this one, and needs a route to
it.

A reply goes to the interface whose address is in `giaddr`, unchanged except for
[option 82](#option-82) if that is configured. It may be shorter
than 300 bytes, whatever `accept_short_messages` is, because servers such as Kea don't
pad their messages. A client that insists on 300 bytes ignores such a reply. Dropped are
replies that can't be for a client: with a client address that is one of this host, a
broadcast, multicast, loopback or reserved address, or with an Ethernet address of zeros
or of a group.

A reply is broadcast if it has the broadcast flag, if it has no client address (as in a
DHCPNAK), if the interface or the client's hardware address isn't Ethernet, or if it is
larger than the MTU of the link. Otherwise it is unicast to the client, without ARP and
without an entry in the neighbour table. `client_reply: broadcast` broadcasts all of
them.

The kernel drops some messages before the relay agent sees them, and no counter shows it.
With strict reverse-path filtering (`rp_filter` 1), these include broadcasts from a client
that moved here and still uses its address from another network; it then gets no DHCPNAK.
Set `net.ipv4.conf.<interface>.rp_filter` to 0 or 2 on client interfaces if that matters.
The higher of this value and that of `conf.all` counts. Without strict filtering, the
host needs another protection against forged source addresses, such as a firewall rule.

## Option 82

With option 82, the relay agent information option of RFC 3046, the relay agent adds
information of its own to DHCPv4 requests. It removes the option from the replies. There are
three features. All are off by default, and set for each client interface:

| You want | Use | The servers have to |
| --- | --- | --- |
| the servers to choose addresses by the interface a request came from, or to log it | [`option_82`](#tell-the-servers-the-interface) | evaluate the option |
| servers that can't reach the relay agent's address on the client's link to answer to another one | [`link_selection`](#link-selection) | support RFC 3527, and return option 82 |
| clients to renew and release through the relay agent, because they can't reach the servers, or so that the servers always see option 82 | [`server_id_override`](#server-identifier-override) | support RFC 5107, and share their leases if there are several |

The second and third need the first. If the servers have no route to the client networks at
all, you usually need all three. dora's servers support them; for others see
[Which servers support it](#which-servers-support-it).

To introduce one of them:

1. Look up whether every server in `v4.servers` supports it. The relay agent can't find out,
   so it warns about link selection and the override at the start and with `--check`, also
   if all is well.
2. Change the config for one client interface, check it with `--check`, and restart the
   relay agent.
3. Have a client on that link get an address, renew and release it.
4. Look at `unknown_circuit_id`, `option_82_omitted` and `too_short` in the
   [counters](#option-82-in-the-counters).

### Tell the servers the interface

```yaml
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
client_interfaces:
  - name: eth1
    v4:
      option_82:
        circuit_id: eth1
        remote_id: relay-7.example.com
```

`option_82: {}` is enough for the defaults:

| Key in `option_82` | Sub-option | Default |
| --- | --- | --- |
| `circuit_id` | 1, identifies the interface; different for each one. `false` leaves it out | the interface's name |
| `remote_id` | 2, must be globally unique. The relay agent only checks that no two of its interfaces have the same | none |
| `relay_flags` | 10 (RFC 5010), whether the client sent the message by unicast or broadcast | `true` |
| `max_packet_size` | none; the largest packet that may go to the servers with the option, IP and UDP headers included | the smallest MTU of the upstream interfaces |

In dora, a client class can compare them: `relay4[1].text == 'eth1'` is true for the circuit
ID `eth1`, and `relay4[2]` is the remote ID. See `client_classes` in
[example.yaml](../example.yaml).

**A missing option 82 means nothing, so give no rights to requests without it.** Some
requests go to the servers without the option, as RFC 3046 says:

- those that would be larger than `max_packet_size` with it. **A client can cause that with a
  large message**;
- plain BOOTP messages, which have no options;
- renewals and releases that clients send directly to the server, without
  `server_id_override`.

If the option has to be there, use a server that can refuse requests without it.

**With `downstream_relays: true`** a message that has an option 82 already, or that another
relay agent has forwarded, gets no second one, so neither link selection nor the override
applies to it. In a reply, the relay agent takes the option for its own by the circuit ID. So
a `circuit_id` is needed then, and no other device on that link may use the same.

**What changes in the messages:** the option is the last one before the End option. It takes
the place of the padding there, so most messages don't get longer. All other options stay as
they are. In the reply it is removed wherever in the options it is, but as RFC 3046 says, it
isn't looked for in `sname` and `file`. A reply gets shorter by it, but not below 300 bytes
if it had as many. A reply whose options are cut off is dropped on such an interface, since
the option could be in it.

**Clients that authenticate their messages** (RFC 3118, option 90) can fail with option 82:
the server can't restore the padding that the option replaced, and then has to reject the
message. Such clients are very rare. Don't use option 82 on links that have some.

### Link selection

Normally the servers answer to the relay agent's address on the client's link, and take the
client's network from it. If they can't reach that address, use link selection (RFC 3527):

```yaml
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
  upstream_address: 192.0.2.2
client_interfaces:
  - name: eth1
    v4:
      option_82: {}
      link_selection: true
```

`giaddr` is `upstream_address` then, and messages are sent from it. It can be any address of
this host that isn't the `giaddr` of a client interface. The client's network is in
sub-option 5 of option 82.

- **Every server has to support this, and return option 82 as it got it.** One that doesn't
  know it takes the clients for ones on the network of `upstream_address`, and gives them
  addresses of the wrong network, or none.
- **The circuit ID in the reply decides which link it goes to.** Without one of ours the
  reply is dropped, and counted as `unknown_circuit_id`.
- **A request without option 82**, or with one of another device, has the address on the
  client's link as `giaddr`, as without link selection. If the servers can't reach that, the
  client gets no answer.
- **Renewals still go to the server directly.** If clients can't reach it, they only get
  through later, when they ask any server by broadcast. Add `server_id_override` to avoid
  that.
- If `upstream_address` is gone, nothing is relayed for these interfaces until it is back.

### Server identifier override

Normally clients renew and release their addresses with the server directly, so the relay
agent doesn't see these messages and can't add option 82. With `server_id_override` (RFC
5107) the servers name the relay agent's address on the client's link as theirs, and clients
send these messages to the relay agent:

```yaml
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
  accept_short_messages: true
client_interfaces:
  - name: eth1
    v4:
      option_82: {}
      server_id_override: true
```

For all three features, add `upstream_address` and `link_selection: true` as above.

- **Set `v4.accept_short_messages: true` too.** Some clients don't fill their messages up to
  300 bytes, and renewals and releases are shorter than the messages for a new lease. So a
  client can get an address and then fail to renew it, with `too_short` in the counters.
  Without this setting there is a warning at the start and with `--check`.
- **Every server has to support the override.** With one that doesn't, clients go on
  renewing with the server directly, and need a route to it.
- **Several servers have to share their leases**, as several `dora-v4` with one database do.
  Each of them takes every request for its own, because the client no longer says which one
  it chose. With separate leases, use only one server.
- **Answers to DHCPINFORM can still need a route** from the servers to the clients. RFC 2131
  has the server send them to the client directly, and Kea and ISC dhcpd do that by their
  source. dora answers through the relay agent. No counter of the relay agent shows an answer
  that got lost this way.
- **If the relay agent is down, clients can't renew.** They ask any server by broadcast
  later, but that goes through the relay agent too.
- **After you switch it off**, clients have the relay agent's address as their server until
  they get a new answer. Renewals still work. A release before that is ignored by the
  servers, and the lease ends by its lifetime.
- A request to take an offer that is relayed without option 82, because it is too large, is
  ignored by the servers: they don't know the address in it.

### Which servers support it

Only dora was tried. The others were **read in their source, not tried**; try them before you
rely on them. dnsmasq was read in a copy whose version wasn't checked.

| Server | Returns option 82 | Link selection | Override |
| --- | --- | --- | --- |
| dora | yes. Without it if the reply has no room | yes | yes |
| Kea | yes, but not in direct answers to DHCPINFORM | yes, unless `ignore-rai-link-selection` is on | in part: it accepts requests that name the relay agent, but no code was found that puts this address into its replies. Clients then renew directly. Option 54 may have to be configured for each subnet |
| ISC dhcpd | yes. Without it if the reply has no room | yes | no, clients renew directly |
| dnsmasq | yes. The request needs an End option | yes | yes |

Windows Server and Cisco devices weren't looked at.

### Option 82 in the counters

**`option_82_omitted`** counts requests that were relayed without the configured option. The
line has it only if it isn't 0. At log level `debug` each one is logged with the interface.

- A few are no reason to worry: BOOTP clients, or clients with large messages.
- If there are many, compare the MTU of the upstream interfaces, and shorten `circuit_id` and
  `remote_id`.
- With a `max_packet_size` above the MTU, larger requests get the option too, but are sent in
  fragments. Do this only if the network lets fragments through to the servers.

**`unknown_circuit_id`**, a reason in `dropped`, counts replies to `v4.upstream_address` that
were dropped because they don't have the circuit ID of exactly one of our interfaces with
link selection. The client gets no answer. It is counted for the upstream interface.

- If it is counted for every reply, the server doesn't return option 82, or changes it. It
  can't be used with link selection.
- If only some clients are affected, the reply probably had no room for option 82, because
  the client accepts only small messages. dora counts these in
  `dhcpv4_relay_info_omitted_count`. Shorten `circuit_id` and `remote_id`, or configure fewer
  or shorter options for these clients on the server.

## DHCPv6 in detail

A message from a client is put into a Relay-forward message as it came, byte for byte, and
sent to **every** server. The Relay-forward has `link_address`, the source address of the
client, the Interface-Id, and [what else is configured](#what-dhcpv6-servers-are-told-about-the-client).
The client's message isn't read beyond its type, so malformed
messages reach the server too, and so do new and unknown types. Dropped are:

- Relay-forward messages, unless the interface has `downstream_relays: true`. With it,
  messages of other relay agents and of switches that work as lightweight relay agents
  (LDRA) are accepted, if they passed through at most 8 relay agents;
- messages that only servers send: Advertise, Reply, Reconfigure, Relay-reply and
  Leasequery-reply. Reconfigure-reply too, because it can only answer a request that this
  relay agent never sends;
- messages of clients that weren't sent by multicast: Solicit, Request, Confirm, Renew,
  Rebind, Release, Decline and Information-request. RFC 9915 no longer allows clients to
  use unicast, and such a message can come from a host that isn't on the link. Relay
  agents may use unicast, and there is no such rule for other types;
- Leasequery messages, unless the interface has `downstream_relays: true`. RFC 5007
  recommends that, because they ask the server about other clients;
- messages of less than 4 bytes, those from an address that can't be answered or that is
  one of this host, and those that would be larger than 65527 bytes with what is added;
- what exceeds [`rate_limit`](#rate_limit).

The message in a Relay-reply is sent, unchanged, to the address in `peer-address`: to port
547 if it is a Relay-reply itself, for the next relay agent, else to port 546. The
Interface-Id decides on which interface; if it isn't ours, the reply is dropped. Without
one, `link-address` decides. A reply is also dropped if its options go past the end, if
it has no message, two messages or two Interface-Ids, or if `peer-address` isn't a unicast
address or is one of this host. A link-local address counts as this host's only on the
interface that has it.

Clients see the link-local address of the interface as the sender. Relay agents with a
global address see `link_address`; that is the address to configure there as the server.

**A downstream relay agent has to send from port 547**, as dora-relay does. Replies always
go to that port. One that uses another port and asks for replies there with the Relay
Source Port option (135, RFC 8357) gets none, and neither do its clients.

The source address of a client isn't compared with the networks of the interface. Clients
may use other addresses than link-local ones (RFC 9915 §5), and one that registers its
address (RFC 9686) has to send from it, though it can be from a prefix that only another
router on the link knows.

DHCPv6 clients renew through the relay agent too. Only clients and servers older than RFC
9915 can agree to use unicast (option 12); such messages go to the server directly.

## What DHCPv6 servers are told about the client

Besides `link_address` and Interface-Id, these options can be in the Relay-forward, set for
each client interface:

```yaml
client_interfaces:
  - name: eth1
    v6:
      remote_id: {enterprise: 32473, id: relay-7.example.com/eth1}
      subscriber_id: customer-1024
      client_link_layer_address: true
```

| Key | Option | Default |
| --- | --- | --- |
| `remote_id` | 37 (RFC 4649), who is at the other end of the link. `enterprise` is the number that IANA assigned to your organization; with `id` it must be globally unique. The relay agent can only check that its own are different | not sent |
| `subscriber_id` | 38 (RFC 4580), a value that means something to your servers. Several interfaces can have the same | not sent |
| `client_link_layer_address` | 79 (RFC 6939), the Ethernet address that the message came from | `true` |

They are added to all messages from clients, also to those of unknown types. Relay-forward,
Leasequery and Reconfigure-Request get none of them, because they come from other relay agents
or from hosts that ask about clients. Servers needn't return the options. `dora-v6` accepts
them, but doesn't use them.

**Kea with `remote_id`:** set `mac-sources` to `client-link-addr-option` alone. By default,
Kea can take the beginning of the Remote-ID for the client's hardware address if it finds no
other. All such clients of a link would then have the same one, which matters if you reserve
addresses by it. This was read in Kea's source, not tried.

### The link-layer address of the client (option 79)

It allows a server to recognize a client that it knows from DHCPv4. RFC 9915 recommends it,
so it is on by default. It **needs `CAP_NET_RAW`**, and without that the start fails, with
the name of the key in the error.

- **It is a claim, not proof.** Every host can send from any address, as with `chaddr` in
  DHCPv4.
- **A missing option means nothing.** A client can cause that itself, and another host on the
  link can cause it for others. So servers must not give a client more rights because the
  option isn't there. If you reserve addresses by it, expect that a client sometimes isn't
  recognized.
- **It is personal data**, and crosses the network in clear. RFC 6939 §9 strongly recommends
  IPsec for that, on this host and the servers. If that isn't possible, or the servers belong
  to somebody else, consider switching the option off.
- **How it is found:** for each client interface, a packet socket gets copies of the frames
  with DHCPv6 for this relay agent, and of those only the first 52 bytes after the Ethernet
  header. The messages themselves still come from the UDP port. A firewall on this host
  doesn't filter these copies.

#### When it is missing

A message never waits for the address. If the relay agent isn't sure of it, it relays the
message without the option, and counts that in `option_79_omitted`:

| Case | How long |
| --- | --- |
| The interface isn't Ethernet, such as a tunnel. There is a warning at the start and with `--check` | always |
| The message has IPv6 extension headers, or came in fragments | that message |
| The client sent it by unicast to an address of this host other than `link_address` and the link-local address of the interface. If there are several link-local ones, the lowest counts | that message |
| Frames from different Ethernet addresses seem to be the same message | 1 second after the last one |
| The packet socket was opened again, for example because the interface was replaced or its address changed | 1 second |
| Frames on the link were lost, or there were too many, see below | as long as that goes on, and a few seconds more |
| The packet socket can't be opened, for which there is a warning. It is tried again every 5 seconds | until it works |

Unicast messages from an address that isn't link-local don't get it either, since they can
have come through a router. That isn't counted. Usual clients send no such messages.

**Any host on the link can keep the option off all messages there**, for as long as it keeps
sending, and modest traffic is enough. Don't take any rate as safe. Even without such a host,
the option is missing from most messages of a link with more than about
2000 a second. Those above `rate_limit` count too, and a higher `rate_limit` doesn't help.

The messages themselves are still relayed, within `rate_limit`. Clients on other links keep the
option, since each link has a packet socket of its own. But valid messages in large numbers can
fill the [receive buffer](#receive-buffer) that all links share. If `option_79_omitted` rises
on a link with usual clients, look for a host that sends too much, and limit multicast for
each port on the switch.

**For usual clients it isn't missing:** in a test, 10,000 messages from as many addresses, 1000
per second on one link and with all processors busy, all had it.

**On older kernels**, probably before Linux 5.13, the relay agent may not recognize one kind of
fragmented message, and could then give a wrong address for it. The same goes for client
messages that this host receives through IPsec. Neither was tried.

## Delegated prefixes

With `prefix_delegation`, the relay agent remembers which prefix the servers delegated to
which client. It installs [routes](#routes-for-delegated-prefixes) and
[filters](#filters-for-delegated-prefixes) only if you switch them on: otherwise this is a list
for the operator, and nothing in the network changes by it. It is off by default.

```yaml
upstream_interfaces: [eth0]
v6:
  servers:
    - address: 2001:db8:f::10
prefix_delegation: {}
client_interfaces:
  - name: eth1
    v6:
      prefix_delegation:
        allowed:
          - {prefix: "2001:db8:4000::/36", min_length: 48, max_length: 64}
```

`allowed` has the prefixes that the servers delegate from for this link, and how long a
delegated prefix can be.

**Each link needs a pool of its own on the servers.** The `allowed` prefixes of two interfaces
can't overlap, so one pool for several links can't be configured here, also not for a VLAN for
each customer. If a client moves to another link and the server confirms its prefix there, the
relay agent refuses it on the new link, and the old binding stays until its lifetime ends or
you clear it. The client gets its prefix anyway, but with `routes` no route on the new link, so
the prefix doesn't work there. RFC 8987 doesn't know this limit; without it, a client on one link
could take over the prefix of a client on another one.

The general section is needed as soon as one interface has its own; `{}` has these defaults:

| Key | Default | Meaning |
| --- | --- | --- |
| `state_file` | `/var/lib/dora-relay/bindings.json` | [keeps the list for the next start](#the-state-file) |
| `control_socket` | `/run/dora-relay/control.sock` | for [`dora-relay bindings`](#view-and-clear-them). The directory needs mode 0700 |
| `max_bindings` | 4096 | prefixes on all interfaces together |
| `next_hop_change` | `probe` | [what to do if another client gets the prefix](#if-another-client-gets-the-prefix) |
| `routes` | none | [install a route for each prefix](#routes-for-delegated-prefixes) |
| `ingress_filter` | `null` | [drop packets from sources that aren't permitted on a link](#filters-for-delegated-prefixes). `null` is `true` with `routes`, otherwise `false` |
| `loop_filter` | `null` | [drop packets that a client sends back](#filters-for-delegated-prefixes). `null` as above |
| `loop_filter_exclude` | none | destinations that `loop_filter` ignores |

Each interface has two limits more: `max_bindings`, 64 by default, and
`max_bindings_per_client`, 8 by default, for one client identifier. Nothing that is in the
list makes room for others. So a host that invents client identifiers can use up the limit of
its own link, if the servers give it prefixes, but not that of others: for that, the general
`max_bindings` has to be at least the sum of those of the interfaces. A warning at the start
says if it isn't.

The directories of both files have to exist. They and the state file have to belong to the user
of the relay agent or to root, or the start fails, and the relay agent has to be able to write
there. The [systemd service](#as-a-systemd-service) creates the directories. The container needs
[a volume and another path for the socket](./docker.md#delegated-prefixes). `probe` needs Linux
4.12 or later; such an old one wasn't tried.

**Messages are relayed as without it**: unchanged, and before anything is remembered. That
goes for a prefix that isn't remembered too, whatever the reason is, and if the disk is full.

### What is remembered, and until when

A **binding** has a prefix, the interface, the link-local address of the client as next hop,
the client identifier (DUID) and the number of the IA_PD in it (IAID), the lifetime, and the
Ethernet address that the client's request came from, if option 79 is on and has it. If more
than 512 clients of a link ask within 5 seconds, it can be missing.

- **It begins with a Reply** that was sent to a client on the link, also through a
  lightweight relay agent. Not with an Advertise, which only offers a prefix. Not for clients
  behind another router that relays, since that one is the next hop there. Not if the kernel
  couldn't send the Reply.
- **Every Reply updates it**, also to a shorter lifetime. `infinite` never ends.
- **It ends** with the valid lifetime, with a Reply that has the lifetime 0, or with a Release
  of the client: at once, without waiting for the server. A Release counts only from the same
  interface and address and with the same identifiers, so if the client has a new link-local
  address since its last Reply, the binding stays until its lifetime ends. A Release that names
  prefixes ends only those. One that names none in an IA_PD ends all of that IA_PD here, but
  the server may keep the lease. What a Release names after its 256th prefix stays.
- **It doesn't end because the client can't be reached**, or its link is down.
- **What the client has to ignore isn't remembered**, such as an IA_PD with an error status,
  or a preferred lifetime above the valid one.

`prefixes_refused` in the [counters](#logs-and-counters) of an interface counts delegated
prefixes that got no binding, or not for the client in the Reply. It counts a prefix once for
each Reply. The reason is in the log:

- it is not in `allowed`;
- a limit is reached. What is there already is still updated for the same client;
- another client has it and [still answers](#if-another-client-gets-the-prefix), or that
  isn't known;
- it overlaps prefixes of several other clients, with `next_hop_change: probe`;
- the relay agent is already checking too many prefixes for a new next hop;
- the Reply is malformed, or has more than 256 IA_PDs or 256 prefixes in all.

### If another client gets the prefix

Normally a prefix comes back to the same address on the link. If a router is replaced, or a
host uses a copied DUID, the server confirms it for another one.

- **Same interface and address, other identifiers:** the binding is changed at once, unless the
  other client already has `max_bindings_per_client`. Then the old one stays.
- **Another address, with `next_hop_change: probe`:** the relay agent asks the old one with
  Neighbor Solicitations, three times in three seconds. Only if there is no answer does the
  binding move. If the old one answers, or renews meanwhile, the binding stays, and the reason
  is logged. It also stays if the link is down or the interface is missing, since nobody can be
  asked then. The next Reply for the new client starts the question again.
- **With `follow`** it moves at once. That needs no `CAP_NET_RAW`, but a copied DUID is enough
  to take over a binding.

So with `probe`, the old client keeps a prefix while it answers, but not beyond the lifetime
that the server gave it, even if the server has given the prefix to another client. The new
client keeps what the server gave it, but isn't in the list, and with `routes` the traffic goes
on to the old one. That deviates from RFC 8987, which expects the route to follow the lease. It
is on purpose: otherwise a host with a copied DUID could take the prefix of another one.
`follow` lets the server's word win.

**If the log says `the server gave it to another client, but the one before still answers`**, the
two also have different client identifiers. Either the server gave the prefix to somebody else
while the first client goes on using it, or the server got a Release that didn't come from that client.
The relay agent can't tell which, and the state can last until the lifetime of the binding
ends. To resolve it:

1. Look up the lease on the server, and find both clients: `dora-relay bindings list` shows the
   first one, and the log has the prefix and the interface.
2. Decide which one may use the prefix, and stop the other one from using it.
3. If the binding is for the wrong one, run `dora-relay bindings clear --prefix` with the
   prefix. The next Reply that has it makes a new binding.

If answers could have been lost, as in a flood of Neighbor Advertisements, the binding stays
too. At most 64 prefixes are checked at the same time. One interface can have 16 of them, or
one if 32 or more are being checked.

**This is no authentication.** Whoever is on the same link can copy the address and the
identifiers of a client, and end its binding by a Release. The server would end the lease too.
Only a link or an isolated VLAN for each customer prevents that.

### The state file

New, moved and ended bindings are written within about a second. If only lifetimes were
renewed, that is written at most once a minute. A normal stop writes everything, unless the
disk doesn't answer within 5 seconds.

**A crash or SIGKILL loses what isn't written**, and more if the disk is slow:

- **Changes of about the last second.** A binding can be missing until the client renews, or be
  there although it was released, until its lifetime ends.
- **Renewals of about the last minute.** The binding then has its lifetime from before, so it
  can end too early, or be dropped at the start as expired. The next Reply for the client
  brings it back. If the server had shortened the lifetime, the binding lasts longer.

**Flash storage:** each time, the whole file is written. With 16384 bindings, the most that are
possible, it had 2.7 MB in a test, and 6.6 MB with the longest client identifiers. On a busy
relay agent that can be every second, and a single client that keeps releasing its prefix and
asking again is enough for that, if the server answers. A smaller `max_bindings` makes the file
smaller, but not the writes fewer, and `rate_limit` doesn't prevent them either. If that
matters, put `state_file` on storage that bears it. In a file system in memory it is lost when
the host restarts.

- **Only the user of the relay agent, or root, may be able to write to it and to its
  directory.** It has client identifiers in it, so it is readable only for that user (mode 0600).
- **At the start** all bindings are read again, except those whose lifetime ended meanwhile.
  What doesn't fit the config any more is dropped with a warning, for example after a change
  of `allowed`.
- **If it is damaged, or of another version, the start fails**, and the error names it. To
  start without the old bindings, move the file away; they come back when the clients renew.
  `--check` doesn't read it.
- **A disk that is full, or fails,** doesn't stop anything. It is logged once, and tried again
  every 5 seconds. If the file can't be written for another reason at the start, such as
  missing rights, the start fails.
- **A disk that hangs** at the start holds up relaying, for both protocols, until it answers,
  and nothing is logged about it. One that hangs later doesn't. That is logged once if it
  takes more than 30 seconds, and again when it works.
- **The clock:** the file has the time of day at which lifetimes end. If the clock is set while
  the relay agent runs, bindings are not affected, and the file is written again. If the clock
  is behind the file at the start, as on a host without a battery for it, the bindings get the
  lifetime that they had when the file was written.
- **Suspend:** time in which the host sleeps may not count, so bindings can last longer then.

### View and clear them

```sh
dora-relay bindings list
dora-relay bindings list --json
dora-relay bindings clear --prefix 2001:db8:4000::/56
dora-relay bindings clear --client 00030001020000000001
dora-relay bindings clear --interface eth1
dora-relay bindings clear --all
```

Run them as root or as the user of the relay agent, on its host, and with the same `-c` if the
config isn't in the usual place. The path of the socket is read from it. No one else is
answered. With the systemd service, use `sudo`; for the container see
[docker.md](./docker.md#delegated-prefixes).

`--client` is the DUID, in hexadecimal, on all interfaces. `clear` only makes the relay agent
forget: neither the client nor the server learns of it, the lease goes on, and the next Reply
makes a new binding. It is logged with the user id of the caller.

If the relay agent is stopped or busy, the command says so within 5 seconds. It and the relay
agent have to be of the same version.

With [routes](#routes-for-delegated-prefixes), `list` has the column `ROUTE` (in JSON `route`):

| State | Meaning |
| --- | --- |
| `active` | the kernel has the route, with the lifetime of the binding |
| `pending` | not yet, or not with the last change. It waits for the filters. If that lasts longer than a few seconds, the log says why |
| `conflict` | there is another route for the prefix in this table, or this host has an address in it |
| `no-interface` (in JSON `no_interface`) | the interface is down or missing |
| `refused` | the kernel says no; the reason is in the log |

With a [filter](#filters-for-delegated-prefixes), it has a column for that (in JSON
`ingress_filter` and `loop_filter`):

| State | Meaning |
| --- | --- |
| `active` | the kernel has the entry for this binding |
| `pending` | not yet, or not with the last change. If that lasts longer than a few seconds, the log says why |
| `no-link-layer` (in JSON `no_link_layer`) | only for `loop_filter`: the Ethernet address of the client isn't known |

### Routes for delegated prefixes

```yaml
prefix_delegation:
  routes: {}
```

The relay agent then installs a route for each binding, with exactly its prefix, through the
link-local address of the client (RFC 8987 §4.2, R-1 and R-2):

```text
2001:db8:4000::/56 via fe80::c1 dev eth1 proto 87 metric 1024 expires 3599sec
```

It is removed when the binding [ends](#what-is-remembered-and-until-when): with a Release, with
a Reply that ends it, with its lifetime, or with `bindings clear`. `{}` has these defaults:

| Key | Default | Meaning |
| --- | --- | --- |
| `table` | 254 | the routing table; 254 is `main` |
| `protocol` | 87 | marks the routes as those of the relay agent |
| `metric` | 1024 | their metric |

**Both filters are on with it**, unless you set them to `false`. A route is installed only when the
filters that are on have their entries for the binding, and removed before them.

**What it needs:**

- `CAP_NET_ADMIN`, or the start fails, and so does `--check`. See [Privileges](#privileges);
- `/usr/sbin/nft` and Linux 5.6 or later, for the filters. With both set to `false`,
  `nft` isn't needed;
- this host has to forward IPv6 (`net.ipv6.conf.all.forwarding`). If it doesn't, there is a warning
  at the start and with `--check`;
- other routers have to send the pools here, and this host needs
  [a route for each pool](#a-route-for-each-pool).

**If clients already have prefixes when you switch it on**, the relay agent doesn't know them yet.
Without a binding there is no route, and `ingress_filter` drops their traffic. So:

1. Start with `prefix_delegation: {}` and `allowed` for each link. Nothing changes in the network.
   The [directories of the state file and the socket](#the-state-file) have to exist. The example
   service creates them; `--check` doesn't notice if they are missing.
2. Wait until `dora-relay bindings list` has all prefixes, at most for the longest lifetime.
   Clients with an infinite lifetime may never renew: restart them, or have them ask again.
3. Read [when `ingress_filter` drops the traffic of clients that did nothing wrong](#filters-for-delegated-prefixes).
4. Add `routes: {}`, and try the config with `--check`.
5. Remove the routes for these prefixes that something else has set on this host, or they are a
   `conflict`. Then restart the relay agent at once: until it has started, these prefixes have no
   route. If you remove them only after the start, that takes up to about a minute; another restart
   is quicker.
6. Look at the column `ROUTE` of `bindings list`. It should be `active` everywhere.

**All routes in `table` with the number `protocol` and a link-local next hop belong to the relay
agent.** It removes those that have no binding. So don't use that number for anything else, and
not for two relay agents in one network namespace. The numbers that Linux gives to other programs
are refused, but programs can use others: look into `/etc/iproute2/rt_protos` or
`/usr/share/iproute2/rt_protos`, and into the documentation of your routing daemon.

**Routes of others are never changed**, with one exception below. If there is another one with the
same prefix in the table, whatever its metric is, that one stays, the relay agent installs none or
removes its own, and the state is `conflict`. When the other route is gone, ours comes within about
a minute. If others have more than 65536 routes in `allowed` in this table, none of ours is
installed, renewed or removed, and the log says so. Routes for a part of a delegated prefix are no conflict: as everywhere, the longer prefix
wins. The exception: Linux has no way to replace a route only if it is still a certain one. The
relay agent looks about a tenth of a second before, or longer before if the table is very large. So
if another program puts its route in the place of ours in that time, just before ours is renewed,
that route is lost.

**A neighbour on the link can do harm.** With `routes`, a Release in the name of a client also
removes its route, also if both filters are off. See
[what else such a neighbour can do](#filters-for-delegated-prefixes). The next hop is the address
that the request came from, and the sender chooses that. If it is the address of another router on
the link that sends the packets back here, they go to and fro there, and `loop_filter` doesn't find
them. Only a link or an isolated VLAN for each customer prevents that.

**Set `accept_ra` to 0** on every interface where somebody can send whom you don't trust, also on
those without `prefix_delegation`, and don't let a network manager take addresses from router
advertisements there. Otherwise a host can advertise a part of the prefix of another customer. This
host then takes an address in it. Traffic for that part goes to the link of the host that
advertised it, and **can be read there**. The state is `conflict`, and the customer's route is
removed, so the rest of the prefix doesn't work either. If `net.ipv6.conf.<interface>.accept_ra` is
2 on a client interface with DHCPv6, there is a warning at the start and with `--check`.

**The route ends with the lifetime even if the relay agent doesn't run**: the kernel has the time,
one second less than the binding, so that the route goes before the filter. A stop, or a crash,
leaves the routes, so clients go on. `infinite` never ends.

- **At the start** the relay agent removes routes that have no binding, and renews the others. If
  the state file is gone, it has no bindings, so **all routes are removed until the clients renew**.
- **After a boot** there are no routes until the relay agent has started. If its start fails, there
  are none for as long as that lasts.
- **If the link goes down** or the interface disappears, Linux removes its routes. The binding
  stays, and the route is back within about 10 seconds after the link is.
- **If somebody deletes a route**, it is back within about 5 seconds, and `restored` counts it.
- **If the kernel can't be asked**, that is logged once and tried again every 5 seconds. DHCP is
  relayed all the time.
- **If the kernel refuses to remove a route**, that is logged once and tried again. The filter entry
  of the prefix stays as long as the route.
- **If a client releases a prefix with an `infinite` lifetime and gets it again** while `nft` is still
  removing its filter entries, its route can be there before the new entries. Until `nft` has
  written those too, `ingress_filter` drops its traffic, and `loop_filter` doesn't see its loops.
- **If there is no time left at a stop**, the log says how many routes are missing or too many. The
  next start does the rest.

**With other values for `table`, `protocol` or `metric`**, the next start removes the routes that
the last one made: the state file has them. The same goes if you remove `routes`; that start still
needs `CAP_NET_ADMIN`. If that fails, it logs an error with the command that does it. If you remove
all of `prefix_delegation`, or don't start the relay agent again, the routes end with their
lifetimes. To remove them at once, also those that are `infinite`:

```sh
ip -6 route flush table 254 proto 87
```

**VRF:** if a client interface belongs to one, `table` has to be the table of the VRF. All client
interfaces have the same `table`. There is a warning for each interface that belongs to another
one. That wasn't tried.

#### Where it differs from RFC 8987

In these cases a client has a lease, but its prefix isn't routed, or not to it:

- the old client keeps the traffic as long as it answers, at most until its lifetime ends, see
  [If another client gets the prefix](#if-another-client-gets-the-prefix). That is on purpose;
- a client that moves to another link with its prefix gets no route there, see
  [the beginning of this section](#delegated-prefixes). That is on purpose too;
- a prefix that gets no binding gets no route: it isn't in `allowed`, a limit is reached, or there
  is [another reason](#what-is-remembered-and-until-when);
- there is another route for the prefix, or this host has an address in it: the state is
  `conflict`. So **the Prefix Exclude option (RFC 6603) can't be used**. With it, this host would
  have an address in the delegated prefix, and `allowed` can't contain one;
- a client behind another relay agent or router on the link gets no route here. Somebody has to
  set it;
- while a filter that is on can't be changed, because `nft` fails, new prefixes get no route, and
  the routes of renewed ones keep their old end;
- the kernel refuses the route, or can't be asked. That is logged;
- after a crash, a binding can end [up to a minute too early](#the-state-file), and its route with
  it. If the state file is lost, all routes go until the clients renew;
- if the interface is set down, Linux removes the routes, while RFC 8987 wants them kept (§4.3,
  S-2). The binding is kept, so they return with the link.

The other way round, a route can stay although the client has given the prefix back: if its
Release comes from another address than its last request, until the lifetime ends.

A binding that stays because the new client was refused also keeps its old lifetime. When that
ends, **the route ends, although the new client has a lease**. The log has `no binding for a
delegated prefix` with the reason, when a Reply is refused. The next Reply for the new client
after that makes a binding and a route. To have it sooner, use `bindings clear --prefix`; the route then also
comes with the next Reply.

The filters differ too: they [send no ICMPv6 errors, and don't find all
loops](#filters-for-delegated-prefixes). [rfc_compliance.md](./rfc_compliance.md#relay-agent-dora-relay)
has all requirements, one by one.

#### A route for each pool

**Add an `unreachable` route for each prefix in `allowed`.** Other routers send the whole pool
here, but there are routes only for the prefixes that a client has. A packet to the rest of the
pool, or to a prefix that has just ended, follows the default route. That usually leads back to the
router that sent it, so the packet goes to and fro until its hop limit ends, up to about 250
times. Anybody who can send to the pool can fill the uplink that way. `loop_filter` doesn't see it,
since these packets don't come from a client. The relay agent neither sets this route nor warns if
it is missing.

```sh
ip -6 route add unreachable 2001:db8:4000::/36 table 254
```

- Take the `table` of `routes`; 254 is the default. The route has to be there after a boot too, so
  put it into the network configuration of the host.
- The routes for the clients are longer, so they win.
- It is a `conflict` if a client can get exactly the whole pool, that is if `min_length` is the
  length of the prefix in `allowed`. Then use a prefix that is one bit shorter, if all of that
  belongs to you.
- Don't give it the number `protocol` of the relay agent.

This is what RFC 4632 §5.1 asks of a router for which others have one route for many networks.

**If you use a routing protocol, announce the pools**, not the routes for the single prefixes. A
routing daemon could select those by `protocol`, but that wasn't tried, and it has two effects:

- a client that releases its prefix and asks for it again, over and over, makes all routers of the
  network work, and they may stop accepting the prefix for a while;
- if two relay agents on a link learn each other's routes, one has the other's route in its table.
  That is a `conflict`, so it installs none. If the other one fails, it takes up to about a minute
  after that route is gone until this one takes over.

#### Counters of the routes

`routes of delegated prefixes` in the log has the counters every 5 minutes, if they changed:
`active` and `conflicts` are the present numbers, `failures` counts how often the kernel couldn't be
asked, `restored` how often a route of ours was gone, and `refused` how often the kernel said no.

### Filters for delegated prefixes

```yaml
prefix_delegation:
  ingress_filter: true
  loop_filter: true
```

Both work on IPv6 packets that this host forwards from the interfaces with
`prefix_delegation`, and on nothing else. They are off by default, and on by default with
[`routes`](#routes-for-delegated-prefixes).

**`ingress_filter`** drops packets whose source isn't permitted on that interface, so that
clients can't use the addresses of others (RFC 8987 §4.2, R-3). Permitted are

- each delegated prefix, with exactly its length and only on the interface of its binding,
  until the binding ends;
- the networks of the addresses that this host has on the interface, read every 5 seconds.
  That covers what clients get by SLAAC, and by IA_NA if it is of such a network. **Set
  `accept_ra` to 0 on these interfaces**, and don't let a network manager take addresses from
  router advertisements there. Otherwise any host on the link can advertise a prefix of another
  customer, this host takes an address of it, and the prefix is permitted. If
  `net.ipv6.conf.<interface>.accept_ra` is 2, there is a warning at the start and with `--check`;
  what a network manager does isn't seen;
- the prefixes in `allowed_sources` of the interface: for customers with static routes, for
  example, or for another network on the link.

**`loop_filter`** drops packets to a delegated prefix that its own client sends back (R-5). That
happens if the client has no route for a part of its prefix and sends the packet to its default
router, this host. Such a packet has the Ethernet address that the binding has; on a
point-to-point interface it is enough that it comes back. Traffic between two customers on
one link isn't dropped. `loop_filter_exclude` has destinations for which nothing is dropped as
a loop.

- **Some loops aren't found**, and end only with the hop limit: on Ethernet those of bindings
  [without an Ethernet address](#when-it-is-missing) (`no-link-layer` in the list), those of
  clients that forward from another address than they ask from, and all on links that are neither
  Ethernet nor point-to-point.
- **WireGuard, OpenVPN and the like** count as point-to-point, but can have many clients on one
  interface. There, traffic from one client to the prefix of another one is dropped too. Put
  the prefixes in `loop_filter_exclude`, or leave `loop_filter` off.

**Neither filter sends ICMPv6 errors**, and that can't be set. RFC 8987 (R-5) and RFC 4443 §3.1
recommend a setting or the error itself. But a packet with a source that isn't permitted often
has a forged one, and the error would go to whoever has that address. So a client that uses a
prefix after its lifetime gets no answer, only timeouts.

**What they need:** the program `/usr/sbin/nft`, `CAP_NET_ADMIN`, and Linux 5.6 or later. The
start fails without them, and so does `--check`, which asks the kernel whether it would accept
the rules. So with a filter `--check` needs that capability too.

**They are one table in nftables, `inet dora_relay`.** The relay agent never touches another
one, and yours still count: a packet has to pass all of them. Don't change this table. If
somebody deletes it, as `nft flush ruleset` does, or changes its rules, the relay agent creates
it again within about 5 seconds and logs an error. **Until then packets with any source can
pass.** It doesn't notice if only entries of a set are changed. If your firewall reloads its
rules with `flush ruleset`, restrict that to its own tables, or add the table of the
[next section](#before-the-relay-agent-has-started). See the table with

```sh
nft list table inet dora_relay
```

The `counter` in its chains has the dropped packets, since the table was last written as a
whole.

**A change takes about a second** to get into the table, more with
[many bindings](#many-delegated-prefixes). A client that sends from a new prefix at once loses
its first packets.

**When the table is written as a whole, packets of permitted sources can get lost too**, for a
moment: in a test about 1 ms with 16384 bindings, and single packets with one. That happens at a
start, after a failure of `nft`, if the networks of an interface change, and if more than 64
entries change at once and these are more than 1/16 of all. Packets that aren't permitted don't
pass meanwhile. Smaller changes lose nothing.

**When `ingress_filter` drops the traffic of clients that did nothing wrong.** Whatever isn't
known to be permitted is dropped, so check these before you switch it on, by itself or with
`routes`:

- **The first start with prefixes that are in use.** The relay agent learns of them only when
  clients renew. Let it run without the filter, and without `routes`, until `bindings list` has all
  of them, at most for the longest lifetime. Clients with an infinite lifetime may never renew:
  restart them, or have them ask again.
- **A prefix that gets no binding**, because it isn't in `allowed`, a limit is reached, or for
  [another reason](#what-is-remembered-and-until-when). The client gets it from the server all the
  same. The log says `no binding for a delegated prefix` with the reason, and `prefixes_refused`
  counts it.
- **Clients behind another router or relay agent on the link.** Their networks and delegated
  prefixes get no binding here, and **nothing is logged or counted for them**. The same goes for
  a client that asks from an address that isn't link-local. Put these prefixes in
  `allowed_sources`. If an interface has `downstream_relays` and no `allowed_sources`, there is a
  warning at the start and with `--check`.
- **A neighbour on the same link that does it on purpose.** DHCPv6 has no authentication, so it can
  - send a Release in the name of a client. The client's traffic is dropped until it renews, also
    if the server ignored the Release. The log has `a delegated prefix was released` with
    interface and prefix, although the server still has the lease, perhaps again and again;
  - use up `max_bindings` of the interface with invented clients, if the server gives them
    prefixes. The log has ``no binding for a delegated prefix: the interface has `max_bindings` ``,
    and `bindings list` shows many clients on that interface;
  - with `loop_filter`, send a Renew in the name of a client. Its own Ethernet address is then in
    the binding, and what it sends to that client's prefix is dropped until the client renews. The
    log doesn't show that; `bindings list` has the wrong address in `LINK LAYER`.

  Only a link or an isolated VLAN for each customer prevents that.
- **A client that took over a prefix, if the old binding stays**, see
  [If another client gets the prefix](#if-another-client-gets-the-prefix). On the same link its
  traffic passes until the lifetime of the old binding ends. On another link it doesn't.
- **A crash.** Renewals of the last minute may not be in the state file, so a binding can end up
  to a minute too early, if the client doesn't renew before. The table itself stays, with the
  lifetimes it had.
- **A state file that is gone.** The relay agent then starts without bindings, and writes the
  table anew: all delegated prefixes are blocked until their clients renew.
- **A failure of `nft` while the relay agent runs.** What is in the table stays, until its
  lifetimes end; new and renewed prefixes aren't added. The log has
  `can't change the filters of delegated prefixes` with the reason, and it is tried again every
  5 seconds. DHCP is relayed all the time.
- **Networks that this host has no address of** on the link, and customers with static
  routes: put them in `allowed_sources`.
- **An interface that was down.** When it is up again, delegated prefixes pass at once, but the
  networks of its addresses only when they are read again, up to about 5 seconds later.

**A stop leaves the table**, also a crash: clients go on with what they have, each prefix until
its lifetime ends, and nothing opens. A lifetime that is `infinite` doesn't end. A network that
is new on a link isn't permitted then. A boot removes it, see below.

**To switch both off**, set them to `false`, or remove them if there is no `routes`, and restart.
The start then deletes the table, for which it needs `nft` and `CAP_NET_ADMIN` once more. Take the
capability away after that, unless there is `routes`. If it can't delete it, it logs an error and
goes on relaying, but the old table goes on dropping. If you remove all of `prefix_delegation`,
lose the state file, or don't start the relay agent again, delete the table yourself: `nft delete
table inet dora_relay`. If your firewall has the table of the next section, remove it there first.

**What they don't see:**

- packets to this host itself, whatever their source is. Your firewall has to protect it;
- IPv4;
- packets of interfaces without `prefix_delegation`;
- packets on a client interface that is a port of a bridge. They aren't filtered at all: in a
  test, packets with any source passed. Make the bridge itself the client interface;
- packets on a client interface while it has another name than in the config;
- perhaps packets on an interface that belongs to a VRF or a bond: the kernel can show them under
  another name. That wasn't tried, nor flow tables and network cards that forward packets
  themselves.

A warning at the start and with `--check` names interfaces that belong to a bridge, a VRF or a
bond.

**If the client interface is itself a bridge**, they can see too much. With the kernel module
`br_netfilter`, which container software loads, and `net.bridge.bridge-nf-call-ip6tables` at its
default of 1, packets from one port of the bridge to another count as forwarded. The filters then
drop them as well, also link-local ones. That disturbs neighbour discovery between these hosts,
and DHCPv6 between them and another server or relay agent there. Set it to 0 if nothing else needs
it, and `nf_call_ip6tables` of the bridge too: one of them is enough to have this effect. There is a
warning at the start and with `--check`, but not if the module is loaded later.

Two customers on one link can still use each other's source addresses. Only a link of its own
for each customer prevents that.

#### Before the relay agent has started

**A boot removes the table, and until the relay agent has started, nothing is filtered.** That
takes some seconds. If the start fails, because the state file is damaged or an interface is
missing, for example, it lasts until somebody repairs that. Meanwhile this host forwards packets
with any source.

To close this gap, add a table with the same name to the firewall that is loaded before the
network, in the network namespace of the relay agent. It blocks all IPv6 that is forwarded from
the client interfaces:

```text
table inet dora_relay {
    chain boot {
        type filter hook forward priority filter; policy accept;
        meta nfproto ipv6 iifname { "eth1", "eth2" } counter drop
    }
}
```

List all client interfaces that have `prefix_delegation`. They needn't exist yet. Leave the name of
the chain as it is.

- **The start replaces this table** with the real one, in one step, so there is no moment without
  a filter.
- **If the start fails, the table stays**, and these clients have no IPv6 beyond their link until
  the relay agent starts. That is the price: it fails closed. `--check` doesn't change the table.
- **DHCP:** the table doesn't touch messages to and from the relay agent. But while that doesn't
  run, nothing is relayed, neither DHCPv4 nor DHCPv6. DHCPv6 that others on the link send past the
  relay agent straight to a server, such as another relay agent there, is forwarded, so it is
  blocked too.
- **If the firewall is reloaded** with these rules, whether it uses `flush ruleset` or not, the
  clients are blocked until the relay agent notices, up to about 5 seconds, and it logs an error.
  If the relay agent doesn't run, they stay blocked.
- **If the firewall is only stopped**, and that deletes all tables, everything can pass until the
  relay agent notices.
- **Remove it from the firewall before you switch both filters off**, or stop using the relay
  agent. Nothing else replaces it then, and these clients stay blocked.

Check that your firewall really is loaded before the network. With systemd,
`systemctl show -p Before nftables.service` has to name `network-pre.target`; use the name of your
service.

## What is trusted

The role of an interface decides which side a message comes from. A reply is accepted
only on an upstream interface, and only from an address in `reply_from`. By default that
is the address of each server.

**`reply_from` is a filter, not authentication.** It compares the source address, which
the sender writes itself. It doesn't prove that a reply comes from the server, that it
wasn't changed on the way, or that it answers a request: the relay agent doesn't compare
them.

**DHCPv6 replies are accepted from any source port**, because RFC 9915 §7.2 allows servers
to use others than 547. So every process on a host with an address in `reply_from` can send
replies, also one without privileges. DHCPv4 replies have to come from port 67. Keep
`reply_from` to the addresses of the servers, and run nothing there that you don't trust
with the configuration of your clients. A network such as `fe80::/64` lets every host on
the upstream link send replies.

The filter doesn't keep out a host that can send from a server's address to the upstream
interface. Hosts on the client links can't do that if this host is their only way there,
since their packets arrive on another interface. If there is another router on a client
link, they can, unless that router checks source addresses. So filter source addresses on
every router of the client links (`rp_filter` or the like) and at the edge of the network
between relay agent and servers, or protect that traffic with IPsec (RFC 8213) on the
hosts. The relay agent does neither itself. Without IPsec, requests and replies cross the
network in clear, with hardware addresses, client identifiers and host names.

**Option 82 isn't authenticated** (RFC 4030 isn't implemented). A server can't tell whether
it comes from the relay agent. Whoever can send to the servers directly can claim any circuit
ID, and whoever can send with the address of a server can choose the link of a reply by it,
as by `giaddr`. RFC 3046 §5 expects a network between relay agent and servers that is trusted.
Clients can't send option 82 through the relay agent, unless `downstream_relays` is on. But
they can [keep it off their requests](#tell-the-servers-the-interface), so a request without
it deserves no trust.

**Option 118 (subnet selection) of a client passes through the relay agent.** Whether it
counts is up to the server. dora ignores it, unless the relay agent's `giaddr` is in
`v4.subnet_selection_from`. See [Setting up the servers](#setting-up-the-servers).

**`downstream_relays: true` trusts everybody on the link.** They can choose `giaddr`, the
address the server answers to, and option 82, also with the circuit ID of another of our
interfaces. A server that goes by the circuit ID alone then takes them for clients of that
interface. For DHCPv6 they can choose the inner
`link-address`, by which the server selects the network, and every option of a relay agent,
and they can ask the servers about other clients with Leasequery. Set it only on links
where no client can send such messages.

A rogue DHCP server on a client link answers clients there directly. Only the switch
can prevent that (DHCP snooping, DHCPv6-Shield).

## Setting up the servers

The routes are in [What has to be routed](#what-has-to-be-routed). Beyond them, a server
needs a network that contains the relay agent's address on each client link: `giaddr` for
DHCPv4, `link_address` for DHCPv6.

- **dora:** if `v4.interfaces` or `v6.interfaces` is set, the interface on which the relayed
  requests arrive has to be in it. `v4.allowed_relays` can restrict which `giaddr` are
  answered. That is a filter too: whoever can send to the server can write any `giaddr`.
  There is no such setting for DHCPv6. dora supports option 82 with link selection and
  server identifier override. With link selection, `v4.allowed_relays` has to
  contain `v4.upstream_address`, and also the addresses on the client links for requests that
  come without option 82.
- **dora, `v4.subnet_selection_from`:** which `giaddr` may choose a network with option 118. It
  is for devices that request addresses for others, such as remote access servers. **Never
  list a relay agent that ordinary clients are behind**: every client could then choose its
  network. Its `v4.upstream_address` doesn't belong in the list either: with that address in
  `giaddr` it sends link selection, which comes before option 118. This list
  is no access control either, for the same reason as `v4.allowed_relays`.
- **Relay agents other than `dora-relay`** must drop option 82 that comes from clients (RFC 3046
  §2.1). The server takes link selection in a relayed message for a statement of the relay
  agent, and can't tell who wrote it.
- **Firewall:** let only relay agents, clients on the server's own links, and clients that
  renew directly send to UDP port 67 of the server. A client that may renew directly can
  send any other message too, with any `giaddr`. To let only relay agents through, make
  clients renew through them with [`server_id_override`](#server-identifier-override). dora takes a DHCPv4 message without
  `giaddr` for one from the link of the receiving interface, also if it came through a
  router.
- **Source address:** if this host has several addresses towards the DHCPv6 servers, set
  `v6.source_address`, so that they always see the same one.
- **Servers with several addresses:** if a server answers from another address than the one
  in `address`, as it can behind an anycast address, list that one in `reply_from`. Refused
  replies are counted as `unknown_server`; at log level `debug` the source address is
  shown.
- **NAT:** a DHCPv4 server has to answer from port 67, as DHCP servers do. Replies through a
  NAT that changes the source port are dropped and counted as `bad_source_port`.

## Logs and counters

Counters are logged every 5 minutes, for each interface on which something happened, and
when the process ends. They count from the start:

```text
INFO relay_agent::relay: DHCPv4 counters interface=eth1 requests=212 replies=210 send_errors=0 dropped=untrusted_relay_info=1
INFO relay_agent::relay: DHCPv6 counters interface=eth1 requests=96 replies=96 send_errors=0 dropped=
```

**In 0.14.0 the message was `counters`.** It is `DHCPv4 counters` or `DHCPv6 counters` now,
also if only DHCPv4 is relayed. Adapt what looks for the old text at the beginning of the
message.

`requests` counts each client message once, however many servers it goes to, and only if
the kernel took it for at least one. It doesn't show that a server got it.
`send_errors` counts what the kernel refused to send. The first failure of each server,
and of each client interface, is logged as a warning with the error, then again at most
once in 5 minutes.
`option_82_omitted` is only there if it isn't 0, see
[Option 82 in the counters](#option-82-in-the-counters). `option_79_omitted` is the same for
DHCPv6 and [option 79](#the-link-layer-address-of-the-client-option-79), and
`prefixes_refused` for [delegated prefixes](#what-is-remembered-and-until-when).
`dropped` lists the reasons:

| Reason | Protocol | Meaning |
| --- | --- | --- |
| `rate_limited` | both | above the `rate_limit` of the interface |
| `too_short` | both | DHCPv4, from a client: see `accept_short_messages`; from a server: less than the 236 bytes of the fixed fields. DHCPv6: less than the header of the message |
| `already_relayed` | both | see `downstream_relays` |
| `untrusted_relay_info` | DHCPv4 | option 82, see `downstream_relays` |
| `untrusted_leasequery` | DHCPv6 | see `downstream_relays` |
| `unicast_from_client` | DHCPv6 | see [DHCPv6 in detail](#dhcpv6-in-detail) |
| `too_many_hops` | both | DHCPv4: see `max_hops`; DHCPv6: a `hop-count` of 8 or more. Perhaps a loop |
| `giaddr_is_ours`, `bad_giaddr` | DHCPv4 | a request with an address in `giaddr` that no downstream relay agent can have |
| `bad_source`, `too_large` | DHCPv6 | a request from an address that can't be answered; one that is too large with what is added |
| `reply_from_client_link` | both | a message that only servers send came from a client link; perhaps a rogue server. Seen only if it is sent to port 67 or 547 of this host, by broadcast or, with DHCPv6, to ff02::1:2. Its answers to clients aren't, so 0 doesn't mean that there is none |
| `unknown_server` | both | the source address is in no `reply_from` |
| `bad_source_port` | DHCPv4 | a reply that wasn't sent from port 67 |
| `unknown_giaddr`, `unknown_link` | DHCPv4, DHCPv6 | a reply for none of our interfaces: by its `giaddr`; by its Interface-Id, or without one its `link-address` |
| `unknown_circuit_id` | DHCPv4 | a reply to `v4.upstream_address` without the circuit ID of one of our interfaces, see [Option 82 in the counters](#option-82-in-the-counters) |
| `bad_client_address`, `bad_peer_address` | DHCPv4, DHCPv6 | a reply for an address that no client can have |
| `bad_message_type`, `no_relay_message`, `repeated_option` | DHCPv6 | from an upstream interface, but not a Relay-reply; one without a message in it; one with two messages or two Interface-Ids |
| `interface_unavailable` | both | the interface or its address is gone, or the address isn't usable yet |
| `bad_options`, `truncated` | both | malformed |
| `bad_opcode`, `bad_hlen`, `bad_destination` | DHCPv4 | malformed, or not meant for this host |
| `unknown_interface` | both | arrived on an interface that isn't in the config. Counted under `(others)` |

Single messages are logged only at level `debug`, with the interface, the source address
and the reason. Client identifiers and the hardware addresses in messages are never logged,
but the IPv6 source address of a client can contain its hardware address.

With a [filter](#filters-for-delegated-prefixes), `filters of delegated prefixes` has two counters
more: `failures`, how often `nft` failed, and `restored`, how often the table had been deleted or
changed by somebody else. They are logged when they change. Routes have
[counters of their own](#counters-of-the-routes).

With `prefix_delegation`, changes of bindings are logged at `info`, with the interface and the
prefix, and refused ones as warnings. Clients can cause them, so there are at most 20 lines of
each kind in a minute for each interface. `left_out` says how many more there were. Renewals
are logged only at `debug`.

## When something changes

- **Config:** restart the process. Clients repeat a message that got no answer. It keeps no
  state but the [bindings of delegated prefixes](#the-state-file), which are read again. Their
  routes and filters stay in the kernel meanwhile.
- **Interfaces** are read again every 5 seconds. If one disappears, or loses the address
  the relay agent uses, it isn't served until that is back. This is logged. Another
  address is never used instead. An interface may come back with another index; DHCPv6 then
  needs a new socket for it, see [Port 547](#port-547). If none can be opened, a warning is
  logged, its replies are counted in `send_errors`, and it is tried again every 5 seconds.
  The same goes for the socket for [option 79](#the-link-layer-address-of-the-client-option-79);
  without it, only the option is missing. If that socket fails while it is in use, the warning
  is `can't read link-layer addresses; trying again`.
- **A socket that becomes unusable** ends the process if only one protocol is relayed. With
  both, the other one goes on, and a new socket is tried every 5 seconds.
- **A server that is down** isn't noticed. The others still get every message, if the
  [send buffer](#send-buffer) is large enough.
- **Two relay agents on one link** both forward each request. Clients and servers can
  handle the duplicates. With `prefix_delegation`, each has its own list, from the messages that
  pass through it, and nothing keeps the two in step. If a Reply passes through only one, the other
  one has no route for the prefix, or lets it end while the lease goes on, until a later Reply
  passes through it. Until then, its `ingress_filter` drops the traffic of that client.

## Limits

### `rate_limit`

It is for all clients of a link together, in messages per second. DHCPv4 and DHCPv6 have
it each. A message counts once for each started 1500 bytes, but never more than the whole
limit, so a large one can pass at a low limit too. Every message on the link counts, also a
malformed one: one client that sends enough of them keeps the others from being served.
There is no limit for replies.

### Send buffer

For each protocol, all servers share one; for DHCPv4 the broadcast replies use it too.
While a server, or the router to it, doesn't answer ARP or neighbour discovery, the kernel
keeps up to 212992 bytes of messages for it there. If that fills the buffer, messages to the
other servers are lost, and with DHCPv4 broadcast replies. The relay agent asks for enough
for 8 servers, but the kernel grants no more than `net.core.wmem_max`. If that is too
little for the configured number of servers, the start logs a warning with the value that is
needed:

| Servers of one protocol | `net.core.wmem_max` at least |
| --- | --- |
| 1 or 2 | 212992, a common default |
| 3 | 319488 |
| each further one | 106496 more |

The kernel uses twice the value, and that is what the warning shows as `send_buffer`. If
`net.ipv4.neigh.<interface>.unres_qlen_bytes`, or for DHCPv6 the same under `net.ipv6`, was
raised above 212992, more is needed.

### Receive buffer

Each protocol has one for all links, and messages are counted against `rate_limit` only
after they were taken from it. A flood on one link, also on one that isn't in the config,
can therefore cost the others some messages, whatever their `rate_limit` is. The relay
agent asks for 1 MiB; `net.core.rmem_max` limits it, without a warning. A larger buffer
helps against a burst, not against a flood that goes on. Against that, limit broadcasts
and multicasts on the switch.

### DHCPv6 clients that don't exist

A host can send messages from made-up addresses. The replies then wait in the kernel, which
looks for the hardware address for some seconds.

- **On the same link, most replies can be lost that way, also below the default
  `rate_limit`.** In a test, 300 such messages per second cost about 3 of 4 replies on that
  link. Prevent it on the switch, by checking source addresses there, or set a lower
  `rate_limit`.
- Replies to each client link go through a socket of their own, so those that wait on one
  link don't fill the send buffer of the other links or of the servers.
- But all interfaces, and all network namespaces of the host, share the kernel's table of
  neighbours: `net.ipv6.neigh.default.gc_thresh3` entries, 1024 by default. If it is full,
  the host can't send to any new neighbour, on any interface. Raise it on a host with many
  clients or links.

### DHCPv6 with many client links

The process needs a limit of open files (`ulimit -n`) above twice the number of client
interfaces, or above that number without option 79. With 1024 interfaces it had 2060 open
files. The memberships in ff02::1:2 count against `net.core.optmem_max`. If either is too low,
the start fails, and the error names it.

Option 79 needs memory for each client link on which many frames arrive, and the process keeps
its part until it ends:

| Flooded links | In the process | In the kernel, at most |
| --- | --- | --- |
| 1 | 260 KB | 256 KiB |
| 1024 | about 270 MB, calculated from a test with 200 | 256 MiB |

With about 230 MB for the other sockets of 1024 links, that is close to the `MemoryMax=512M` in
the example of the service. With several hundred links or more, set it to `1G`, which is enough
for the kernel's part too. In the one test with 1023 flooded links, that part wasn't counted
against the limit; other kernels may count it.

[Delegated prefixes](#delegated-prefixes) need more. With the largest number of bindings and the
longest client identifiers, the whole process had 60 MB at most in a test, against 4 MB with one
binding. Notes on requests can take about 50 MB more if 1024 links are flooded; that is
calculated, not measured. By this, `1G` is enough for all of it.

### Many delegated prefixes

With a [filter](#filters-for-delegated-prefixes), `nft` writes the changes, one run at a time and
beside the relaying of messages. Measured on one aarch64 machine, with 16384 bindings and both
filters:

| What | Time |
| --- | --- |
| up to 10 changed bindings | below 0.03 s |
| 100 | about 0.1 s |
| 1000 | about 1 s |
| the whole table, at the start, after a failure, or if the networks of an interface change | 0.7 s, or 2.4 s if all bindings are on one interface |
| from the start of the process until it relays | 3.5 s, all bindings on one interface |

On slower machines it takes longer: on virtual x86_64 machines, 9 to 13 seconds from the start
until it relays. If the relay agent is stopped while the whole table is written, `nft` is ended after
5 seconds and an error is logged. The table stays as it was, and the next start writes it.

After each run the relay agent waits as long as it took, up to a second. While a full table was
renewed all the time, 99.9 % of the replies took less than 3 ms, also with one CPU for
everything.

`nft` needs about 50 MB for the whole table, and the kernel 14 MB to keep it. An `nft` that hangs
is killed after 10 seconds, or about a minute for the largest table. That counts as a failure.
With the systemd service, its memory counts against `MemoryMax`; that wasn't tried with a full
table.

If the relay agent gets SIGKILL, or is stopped while it still starts, nobody ends an `nft` that
hangs at that moment. The systemd service ends it with the others. Without systemd, look for it and
end it yourself.

### Port 547

The relay agent opens a DHCPv6 socket for each client link at the start, and again when a
client interface returns with another index. For that moment, processes of the same user
with `CAP_NET_BIND_SERVICE` can open the port too: `dora-v6` for example, if both run as
root. Processes of other users can't. So the relay agent then compares the sockets on the
port with its own (`/proc/net/udp6`). If there is another one, or if it can't tell, the
start fails; later this counts as a socket that becomes unusable.

- **The kernel's list can be incomplete** while other sockets of the host are opened and
  closed very fast. The relay agent therefore reads it 10 times, and a socket counts if it
  is in one of them. A wrong result is unlikely this way, not impossible: the check can fail
  although all is well, or miss a process of the same user.
- **It takes longer on a host with many open IPv6 UDP sockets**, in the network namespace of
  the relay agent. Measured from reading the config to the end of the start:

  | Open IPv6 UDP sockets | Time |
  | --- | --- |
  | none | 1 ms |
  | 2,000 | 26 to 36 ms |
  | 5,000 | 0.1 s |
  | 10,000 | 0.5 s |
  | 20,000 | 2.7 s |

  When a client interface returns with another index, the same check runs, and **nothing is
  relayed meanwhile, for either protocol and on any link**. That pause wasn't measured, but
  should be about as long. Messages wait in the receive buffer, and are lost if it is full.
  While the socket for a link can't be opened, this repeats every 5 seconds. DHCPv4 alone
  has no such check.

## What was tested

The tests ran on Linux on aarch64 and x86_64, with virtual Ethernet links in network
namespaces, and with dora's own servers and test programs as servers. A test program also
stood in for a lightweight relay agent. The automatic tests of every part run on both. Where it
says "aarch64 only" below, further tests by hand ran only there.

Option 82 was tested on aarch64 only. With all three features on, clients on two links got,
renewed and released addresses from dora, with both kinds of storage, although the server had
no route to the client links. A test program played servers that return the option changed,
twice, or not at all. Not tried with option 82: other DHCP servers, switches that add the
option themselves, clients that use RFC 3118, and x86_64.

Options 37, 38 and 79 for DHCPv6 were tested on aarch64 only, too, and on one kernel, Linux
7.2, with virtual Ethernet links and a bridge. dora's servers gave out, renewed and released
leases with all three. What other servers do with them wasn't tried. A tunnel interface (`tun`)
was only started, without clients.

Delegated prefixes were tested on aarch64 only, with test programs as server and as clients:
restarts, SIGKILL, a full disk, a tunnel, and clients that move, copy a DUID or flood the link.
With dora as server and both kinds of storage, a client got, renewed and released a prefix, also
over a restart of the relay agent. A disk that hangs was only simulated, by delaying `fsync` in
the process. If a real one hangs, the process may not end when it is stopped, until the disk
answers. Not tried: other DHCP servers, real routers as clients, a host that suspends, and x86_64.

The filters for delegated prefixes were tested on aarch64 only, with Linux 7.2 and nft 1.1.6, and in
the container image with nft 1.1.5. The kernel forwarded packets between virtual Ethernet links, a
`tun` tunnel and a bridge. Test programs were server and clients.

- Prefixes were delegated, renewed, released, moved and expired, and interfaces went away and came
  back, with up to 16384 bindings and 1024 interfaces.
- `nft` was missing, failed, hung and wrote without end. The relay agent was killed and started
  again, and somebody else deleted or changed the table.
- The table for the time [before the start](#before-the-relay-agent-has-started) was replaced by a
  start, stayed after starts that failed, and was loaded again while the relay agent ran.

Packets that aren't permitted passed only in the cases that
[are named there](#filters-for-delegated-prefixes). Not tried: the boot of a host, with the order of
its services; older kernels and versions of nft; whether the kernel loads its modules for nftables
by itself, since they were loaded; VRFs, bonds, VLAN interfaces and flow tables; how much the
filters slow down forwarding; dora's or other DHCP servers together with the filters; and x86_64.

The routes for delegated prefixes were tested on aarch64 only, with Linux 7.2. Test programs were
server and clients. Routes were installed, renewed, moved and removed, by Release, by their lifetime
and by `clear`; the relay agent was stopped and killed; links went down and came back; other
programs added, replaced and deleted routes; and there were up to 16384 of ours and 60000 of others.
The route for each pool and the steps for clients that already have prefixes were tried too. The
rules of the example service were tried without systemd, and the routes also in the container image.
Not tried: VRFs, a clock that is set while there are routes, routing daemons, a kernel that doesn't
answer, older kernels, dora's or other DHCP servers together with the routes, and x86_64.

Not tried yet: physical network cards, VLAN interfaces, multicast routing, real
LDRAs, other DHCP servers, and Linux before 5.7. Check these on your network before you
rely on them.

The two ways to run it were tried less, and only on aarch64:

- **The service file** was started by systemd 257, in a container cut off from the host's
  network. It relayed both protocols, also with 1024 client interfaces, and started again after
  an interface was missing and after it was killed. With delegated prefixes, it created both
  directories with mode 0700, and the bindings were there again after a restart and after
  SIGKILL. With `CAP_NET_ADMIN` in both lines, the filters worked too, and the table outlasted a
  stop and SIGKILL. `nft` came from the test host, not from a package. Not
  tried: the boot of a host, and x86_64.
- **The container:** the published image ran with rootless Podman, in the network of another
  container. It relayed both protocols, and kept
  [delegated prefixes](./docker.md#delegated-prefixes) on a volume. Filters and routes worked with
  `CAP_NET_ADMIN`, and nothing else needed it. Not tried: Docker, Podman as root, `--net=host`,
  `--restart`, also at the boot of a host, and SELinux.

The requirements of the RFCs, one by one, and all deviations are in
[rfc_compliance.md](./rfc_compliance.md#relay-agent-dora-relay).
