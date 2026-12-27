# DHCP relay agent (`dora-relay`)

`dora-relay` takes DHCP requests from the links where clients are to servers that are
elsewhere, and the replies back. It runs on a router, or on any Linux host with an
interface on each client link. It is a process of its own with its own config: no
database, no management API, and no part of dora's servers. The servers can be dora's or
others. It relays DHCPv4, DHCPv6 or both.

What this version doesn't do:

- **It installs no routes or filters for delegated prefixes.** IA_PD works between client
  and server, but something else has to route the prefix to the client. The requirements
  of RFC 8987 are not met.
- **It doesn't tell a DHCPv6 server the hardware address of the client** (option 79).
  RFC 9915 §19.1.1 says that a relay agent SHOULD, so this is a deviation. It doesn't add
  Remote-ID and Subscriber-ID (options 37 and 38) either: Interface-Id is the only
  information it adds about the client's port.
- It adds no option 82 to DHCPv4.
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
- [DHCPv6 in detail](#dhcpv6-in-detail)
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

The service has a user of its own, only the [capabilities](#privileges) for DHCPv4 and
DHCPv6, and no access to most of the system. The comments in the file say what to take out
if you relay only DHCPv6 or reply by broadcast. It is tried again every 5 seconds if it
fails.

### Options

| Flag | Environment | Default |
| --- | --- | --- |
| `-c`, `--config-path` | `DORA_RELAY_CONFIG` | `/etc/dora-relay/relay.yaml` |
| `--dora-log` | `DORA_LOG` | `info` |
| `--check` | — | validate the config against the interfaces of this host, then exit with 0 or 1. It prints warnings too; they don't change the exit code. It needs no capability and opens no DHCP socket, so it works while the relay agent runs |

A `.env` file is not read.

## What has to be routed

| From | To | Why |
| --- | --- | --- |
| this host | each server, through an upstream interface | requests, and the replies are accepted only there |
| DHCPv4 server | `giaddr`, this host's address on the client link | replies are sent there. Requests come from this address too |
| DHCPv4 clients | the servers, and back | clients renew with the server directly, not through the relay agent. This host has to forward IP for that, or another router has to |
| DHCPv6 server | the address this host sends from: `v6.source_address`, or else the one the kernel chooses | replies are sent there |
| this host | each prefix from which DHCPv6 clients or relay agents send, **through the client interface** | a reply leaves on the client's link or not at all, see below |
| other routers | delegated prefixes, to the client they were delegated to | nothing here does it |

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
| client, for downstream relay agents that use unicast | UDP port 67 to an address of this host | UDP port 547 to `link_address` or the link-local address |
| upstream | UDP port 67 to `giaddr` | UDP port 547 to the address this host sends from |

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
| DHCPv4, with or without DHCPv6 | `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW` |
| the same with `v4.client_reply: broadcast` | `CAP_NET_BIND_SERVICE` |
| DHCPv6 alone | `CAP_NET_BIND_SERVICE` |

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
| `interface_id` | 1 to 128 bytes |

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
bytes stay as the client sent them. Dropped are:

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

A reply goes to the interface whose address is in `giaddr`, unchanged. It may be shorter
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

## DHCPv6 in detail

A message from a client is put into a Relay-forward message as it came, byte for byte, and
sent to **every** server. The Relay-forward has `link_address`, the source address of the
client, and the Interface-Id. The client's message isn't read beyond its type, so malformed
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

## What is trusted

The role of an interface decides which side a message comes from. A reply is accepted
only on an upstream interface, and only from an address in `reply_from`. By default that
is the address of each server.

**`reply_from` is a filter, not authentication.** It compares the source address, which
the sender writes itself. It doesn't prove that a reply comes from the server, that it
wasn't changed on the way, or that it answers a request: the relay agent keeps no record
of requests.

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

**`downstream_relays: true` trusts everybody on the link.** They can choose `giaddr`, the
address the server answers to, and option 82. For DHCPv6 they can choose the inner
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
  There is no such setting for DHCPv6.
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
| `bad_client_address`, `bad_peer_address` | DHCPv4, DHCPv6 | a reply for an address that no client can have |
| `bad_message_type`, `no_relay_message`, `repeated_option` | DHCPv6 | from an upstream interface, but not a Relay-reply; one without a message in it; one with two messages or two Interface-Ids |
| `interface_unavailable` | both | the interface or its address is gone, or the address isn't usable yet |
| `bad_options`, `truncated` | both | malformed |
| `bad_opcode`, `bad_hlen`, `bad_destination` | DHCPv4 | malformed, or not meant for this host |
| `unknown_interface` | both | arrived on an interface that isn't in the config. Counted under `(others)` |

Single messages are logged only at level `debug`, with the interface, the source address
and the reason. Client identifiers and the hardware addresses in messages are never logged,
but the IPv6 source address of a client can contain its hardware address.

## When something changes

- **Config:** restart the process. It keeps no state, so nothing is lost; clients repeat
  a message that got no answer.
- **Interfaces** are read again every 5 seconds. If one disappears, or loses the address
  the relay agent uses, it isn't served until that is back. This is logged. Another
  address is never used instead. An interface may come back with another index; DHCPv6 then
  needs a new socket for it, see [Port 547](#port-547). If none can be opened, a warning is
  logged, its replies are counted in `send_errors`, and it is tried again every 5 seconds.
- **A socket that becomes unusable** ends the process if only one protocol is relayed. With
  both, the other one goes on, and a new socket is tried every 5 seconds.
- **A server that is down** isn't noticed. The others still get every message, if the
  [send buffer](#send-buffer) is large enough.
- **Two relay agents on one link** both forward each request. Clients and servers can
  handle the duplicates.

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

The process needs a limit of open files (`ulimit -n`) above the number of client
interfaces. The memberships in ff02::1:2 count against `net.core.optmem_max`. If either is
too low, the start fails, and the error names it.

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
stood in for a lightweight relay agent.

Not tried yet: physical network cards, VLAN interfaces, multicast routing, real
LDRAs, other DHCP servers, and Linux before 5.7. Check these on your network before you
rely on them.

The two ways to run it were tried less, and only on aarch64:

- **The service file** was started by systemd 257, in a container cut off from the host's
  network. It relayed both protocols, also with 1024 client interfaces, and started again after
  an interface was missing and after it was killed. Not tried: the boot of a host, and
  x86_64.
- **The container:** the entrypoint ran with Podman, in other base images than that of the
  published image. The relay agent relayed both protocols under this entrypoint in network
  namespaces, not in a container. Not tried: the published image itself, Docker,
  `--net=host`, `--restart`, also at the boot of a host, and SELinux.

The requirements of the RFCs, one by one, and all deviations are in
[rfc_compliance.md](./rfc_compliance.md#relay-agent-dora-relay).
