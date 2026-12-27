# DHCP relay agent (`dora-relay`)

`dora-relay` takes DHCP requests from the links where clients are to servers that
are elsewhere, and the replies back. It runs on a router, or on any Linux host with
an interface on each client link. It is a process of its own with its own config: no
database, no management API, and no part of dora's servers. The servers can be
dora's or others.

This version relays **DHCPv4 only**, and it adds no option 82. It isn't packaged yet:
there is no container image, no Helm chart, no service file and no ready-made binary,
so it has to be built from source. It can't run on a host with a DHCPv4 server.

- [Running it](#running-it)
- [Config](#config)
- [Which messages are relayed](#which-messages-are-relayed)
- [What is trusted](#what-is-trusted)
- [Setting up the servers](#setting-up-the-servers)
- [Privileges](#privileges)
- [Logs and counters](#logs-and-counters)
- [When something changes](#when-something-changes)
- [Limits of the kernel](#limits-of-the-kernel)
- [What was tested](#what-was-tested)

## Running it

```sh
cargo build --release -p relay
dora-relay --check -c /etc/dora-relay/relay.yaml
dora-relay -c /etc/dora-relay/relay.yaml
```

| Flag | Environment | Default |
| --- | --- | --- |
| `-c`, `--config-path` | `DORA_RELAY_CONFIG` | `/etc/dora-relay/relay.yaml` |
| `--dora-log` | `DORA_LOG` | `info` |
| `--check` | — | validate the config against the interfaces of this host, then exit with 0 or 1. Opens no DHCP socket, so it works while the relay agent runs |

It needs UDP port 67 for itself, on all addresses. If a DHCP server on the same host has
the port, even for one address only, the start fails; while the relay agent runs, a
server can't open it. So `dora-relay` can't run beside `dora-v4`, `dora-embedded` or
another DHCP server, except in a network namespace of its own. A `.env` file is not read.

## Config

[relay-example.yaml](../relay-example.yaml) shows and explains every key;
[relay_config_schema.json](../relay_config_schema.json) is the schema. The minimum:

```yaml
upstream_interfaces: [eth0]
v4:
  servers:
    - address: 192.0.2.10
client_interfaces:
  - name: eth1
    v4: {}
```

Nothing is relayed from an interface that isn't listed. Whatever can't work as written
stops the start, with the path of the key in the error: an unknown key, an interface
that doesn't exist or has two roles, an address that isn't on the interface, a server
address that is this host's, and so on. So all interfaces and their addresses have to be
there before the start. An interface with more than one IPv4 address, not counting
link-local ones, needs `giaddr`, because the relay agent has to use the same one each
time. No two client interfaces can have the same.

A server, or a `reply_from`, on the link of an interface that isn't an upstream one
gives a warning, at the start and with `--check`. Replies that arrive there are dropped,
so it works only if a more specific route leads to the server through an upstream
interface.

## Which messages are relayed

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
- what exceeds `rate_limit`.

`rate_limit` is for all clients of a link together, in messages per second. A message
counts once for each started 1500 bytes, but never more than the whole limit, so a large
one can pass at a low limit too. Every message on the link counts, also a malformed one:
one client that sends enough of them keeps the others from being served. There is no
limit for replies.

With `downstream_relays: true`, a `giaddr` that another relay agent has set is kept. The
server then answers that relay agent directly, not through this one.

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

A client renews its lease with the server directly, not through the relay agent. The
host therefore has to forward IP between the client links and the servers, or another
router has to.

The kernel drops some messages before the relay agent sees them, and no counter shows it.
With strict reverse-path filtering (`rp_filter` 1), these include broadcasts from a client
that moved here and still uses its address from another network; it then gets no DHCPNAK.
Set `net.ipv4.conf.<interface>.rp_filter` to 0 or 2 on client interfaces if that matters.
The higher of this value and that of `conf.all` counts. Without strict filtering, the
host needs another protection against forged source addresses, such as a firewall rule.

## What is trusted

The role of an interface decides which side a message comes from. A reply is accepted
only on an upstream interface, and only from port 67 of an address in the `reply_from`
of a server, which can have up to 16 entries.

**`reply_from` is a filter, not authentication.** It compares the source address, which
the sender writes itself. It doesn't prove that a reply comes from the server, that it
wasn't changed on the way, or that it answers a request: the relay agent keeps no record
of requests.

It doesn't keep out a host that can send from a server's address to the upstream
interface. Hosts on the client links can't do that if this host is their only way there,
since their packets arrive on another interface. If there is another router on a client
link, they can, unless that router checks source addresses. So filter source addresses on
every router of the client links (`rp_filter` or the like) and at the edge of the network
between relay agent and servers, or protect that traffic with IPsec (RFC 8213) on the
hosts. The relay agent does neither itself. Without IPsec, requests and replies cross the
network in clear, with hardware addresses, client identifiers and host names.

`downstream_relays: true` lets whoever is on the link choose `giaddr`, the address the
server answers to, and option 82. Set it only on links where no client can send such
messages.

A rogue DHCP server on a client link answers clients there directly. Only the switch
can prevent that (DHCP snooping).

## Setting up the servers

The server needs a network that contains `giaddr` for each client link, and a route to
`giaddr`, to which it sends its replies. With dora, if `v4.interfaces` is set, the
interface on which the relayed requests arrive has to be in it, and `v4.allowed_relays`
can restrict which `giaddr` are answered. That is a filter too: whoever can send to the
server can write any `giaddr`.

If a server answers from another address than the one in `address`, as it can behind an
anycast address, list that one in `reply_from`. Refused replies are counted as
`unknown_server`; at log level `debug` the source address is shown.

A server has to answer from port 67, as DHCP servers do. Replies through a NAT that
changes the source port are dropped and counted as `bad_source_port`.

## Privileges

| For | Capability |
| --- | --- |
| UDP port 67 | `CAP_NET_BIND_SERVICE` |
| `client_reply: unicast`, the default | `CAP_NET_RAW` |

It doesn't need to run as root. If a capability is missing, the start fails and the error
names the setting. The config decides where DHCP goes, so only root should be able to
write it.

## Logs and counters

Counters are logged every 5 minutes for each interface on which something happened, and
when the process ends. They count from the start:

```text
INFO relay_agent::relay: counters interface=eth1 requests=212 replies=210 send_errors=0 dropped=untrusted_relay_info=1
```

`requests` counts each client message once, however many servers it goes to, and only if
the kernel took it for at least one. It doesn't show that a server got it.
`send_errors` counts what the kernel refused to send. The first failure of each server,
and of each client interface, is logged as a warning with the error, then again at most
once in 5 minutes.
`dropped` lists the reasons:

| Reason | Meaning |
| --- | --- |
| `rate_limited` | above the `rate_limit` of the interface |
| `too_short` | from a client: see `accept_short_messages`; from a server: less than the 236 bytes of the fixed fields |
| `already_relayed`, `untrusted_relay_info` | see `downstream_relays` |
| `giaddr_is_ours`, `bad_giaddr` | a request with an address in `giaddr` that no downstream relay agent can have |
| `too_many_hops` | see `max_hops`; perhaps a loop |
| `reply_from_client_link` | a DHCP server sends from a client link. Seen only if it sends to port 67 of this host, so 0 doesn't mean that there is none |
| `unknown_server` | the source address is in no `reply_from` |
| `bad_source_port` | a reply that wasn't sent from port 67 |
| `unknown_giaddr` | a reply for none of our interfaces |
| `bad_client_address` | a reply with a client address that no client can have |
| `interface_unavailable` | the interface or its address is gone |
| `bad_opcode`, `bad_hlen`, `bad_options`, `bad_destination`, `truncated` | malformed, or not meant for this host |
| `unknown_interface` | arrived on an interface that isn't in the config. Counted under `(others)` |

Single messages are logged only at level `debug`, with the interface, the source
address and the reason. Hardware addresses and client identifiers are never logged.

## When something changes

- **Config:** restart the process. It keeps no state, so nothing is lost; clients repeat
  a message that got no answer.
- **Interfaces** are read again every 5 seconds. If one disappears, or loses the address
  the relay agent uses, it isn't served until that is back. This is logged. Another
  address is never used instead.
- **A server that is down** isn't noticed. The others still get every message, if the
  send buffer is large enough, see below.
- **Two relay agents on one link** both forward each request. Clients and servers can
  handle the duplicates.

## Limits of the kernel

**Send buffer.** All servers and links share one. While a server, or the router to it,
doesn't answer ARP, the kernel keeps up to 212992 bytes of messages for it there. If that
fills the buffer, messages to the other servers and broadcast replies are lost. The relay
agent asks for enough for 8 servers, the most there can be, but the kernel grants no more
than `net.core.wmem_max`. If that is too little for the configured number of servers, the
start logs a warning with the value that is needed:

| Servers | `net.core.wmem_max` at least |
| --- | --- |
| 1 or 2 | 212992, a common default |
| 3 | 319488 |
| each further one | 106496 more |

The kernel uses twice the value, and that is what the warning shows as `send_buffer`. If
`net.ipv4.neigh.<interface>.unres_qlen_bytes` was raised above 212992, more is needed.

**Receive buffer.** It is shared too, and messages are counted against `rate_limit` only
after they were taken from it. A flood on one link, also on one that isn't in the config,
can therefore cost the others some messages, whatever their `rate_limit` is. The relay
agent asks for 1 MiB; `net.core.rmem_max` limits it, without a warning. A larger buffer
helps against a burst, not against a flood that goes on. Against that, limit broadcasts
on the switch.

## What was tested

The tests ran on Linux on aarch64, with virtual Ethernet links in network namespaces, and
with dora's own server and test programs as servers. Not tried yet: physical network
cards, VLAN interfaces, x86_64, and other DHCP servers. Check these on your network
before you rely on them.

The requirements of the RFCs, one by one, and all deviations are in
[rfc_compliance.md](./rfc_compliance.md#relay-agent-dora-relay).
