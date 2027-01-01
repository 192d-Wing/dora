# RFC Compliance

This document tracks `dora`'s conformance to the DHCP RFCs: what is implemented,
what is partial, and what is missing. It is a living document — please open an
issue or PR if you find a discrepancy between this document and the code, or
between the code and an RFC.

Legend:

- ✅ **Implemented** — behavior is present and believed conformant.
- 🟡 **Partial** — implemented with known deviations or simplifications.
- ❌ **Missing** — not implemented.

---

## Summary

`dora` is a mature, largely conformant **DHCPv4** server (RFC 2131 / 2132) with
good coverage of the relay, subnet-selection, and DDNS extension RFCs, plus
**stateful DHCPv6** (RFC 8415: IA_NA + IA_PD, see `plugins/leases-v6`). The main
remaining gaps, in order of impact, are:

1. **DHCPv6 IA_TA and Reconfigure** are not implemented (both niche — SLAAC
   privacy addresses dominate over IA_TA, and Reconfigure needs the §20 key
   auth). (Relay and Neighbor-Solicitation DAD are now supported.)
2. **Some edge behaviors are simplified.** They are listed as known deviations for
   [DHCPv4](#known-deviations), [DDNS](#known-deviations-ddns) and
   [DHCPv6](#known-deviations-dhcpv6).

Upgrading from 0.9.0 changes what some clients see:
[Upgrading from 0.9.0](#upgrading-from-090).

---

## DHCPv4 core — RFC 2131

| Feature | Status | Notes |
| --- | --- | --- |
| DHCPDISCOVER → DHCPOFFER | ✅ | `plugins/message-type`, `plugins/leases`. A client with a lease is offered the same address again (§4.3.1), if a range it can use still has it, it is not reserved for another client, and no other address is reserved for this one. An offer never replaces or shortens a lease the client has, also when its REQUEST is handled at the same time; in that case the client can be offered another address, and the lease stays until it requests that one. If the lease of the offered address would end within 60 seconds, it is extended to 60 seconds from the offer. Exception with `ping_check`: if an address is leased while the probe for an offer of it runs, and the probe is answered, it goes on probation. A client without a lease that asks for no address, or for one it can't have, is offered an address from the first range that has one to give: the expired one it had there, if it is still free, else a released one, else the one that expired first, and only then one that was never used. A client holds one address per network: taking another releases the previous one. A reserved address is claimed in storage before it is offered, see [Reservations](#reservations) |
| DHCPREQUEST → DHCPACK/DHCPNAK | ✅ | Classified by §4.3.2 client state (SELECTING / INIT-REBOOT / RENEWING / REBINDING) in `plugins/leases`. If storage fails, there is no reply. Exceptions: [Known deviations](#known-deviations) |
| DHCPDECLINE (address probation) | ✅ | `Leases::decline`, IP put on probation for `probation_period`, reserved addresses included; for those a warning is logged. A DECLINE counts only from the client that holds the address; any other is ignored and changes nothing |
| DHCPRELEASE (no reply) | ✅ | `Leases::release` returns `NoResponse`. Works for reserved addresses too |
| DHCPINFORM | ✅ | Authoritative networks answer with the options of the range, the config-file reservation or the network, regardless of pool coverage; yiaddr 0, no lease time (§4.3.5). See [DHCPINFORM](#dhcpinform-435) |
| Rapid Commit (option 80, RFC 4039) | ✅ | `rapid_commit` config flag; DISCOVER answered with an ACK that carries option 80. It has the full lease time, or what is left of it if the client has a lease in the renew cache (`cache_threshold`) |
| BOOTP (RFC 951 / 1542) | 🟡 | Supported when `bootp_enable` is set (off by default), for requests with the RFC 1497 magic cookie. Replies carry the configured ones of options 1 to 18, 28 and 42, and are padded to the 300-byte minimum (`encode_v4_response`). See [Known deviations](#known-deviations) |
| Address probing before OFFER (§3.1) | ✅ | ICMP ping / DAD via `libs/icmp-ping`, per-network `ping_check` (off by default). A reserved address is probed only on DISCOVER, and only if another client had it last. An address the client already has a lease of is offered without a probe, since the client itself may answer |
| Lease time, T1/T2 (§4.4.5) | ✅ | T1 ≈ 0.5·lease, T2 ≈ 0.875·lease; honors a requested lease time (opt 51) within the configured `min` and `max`. If only `default` is set, both are equal to it, and every client gets that time. If a running lease is given a shorter time, the client is told that time, but the address stays taken until the later of the two ends (§3.3). Exception: [ends more than 365 days away](#client-states) |
| Server identifier (opt 54) in OFFER/ACK/NAK | ✅ | Set in `message-type`; re-added on NAK. A client may name any address of the configured interfaces or any network's `server_id`, and gets it back; a message that names another server is ignored |
| Response addressing (§4.1) | ✅ | All giaddr/ciaddr/broadcast/yiaddr cases + ARP injection in `MsgContext::resp_addr`. A NAK without a relay is broadcast; one to a relay has the broadcast flag set (§4.3.2) |
| Replies larger than the MTU | 🟡 | Without a relay agent, options go into `sname` and `file` if that makes the reply fit. Otherwise it is sent in fragments (`fit_reply` in `dora-core`), which not every client or relay agent can receive. See [DHCPv4 replies larger than the MTU](#dhcpv4-replies-larger-than-the-mtu) |
| Renew/rebind lease-extension | ✅ | Renew threshold cache in `plugins/leases`. It isn't used for the ACK that confirms an OFFER, which has the full lease time (§3.1) |

### Which network a DHCPv4 client is on

`message-type` chooses the network of a message once (`MsgContext::select_subnet`), and
all plugins use it. The first line that applies decides:

| Message | Network |
| --- | --- |
| Relayed (`giaddr` set) | 1. The one in the relay agent's link selection (option 82, sub-option 5) |
| | 2. The one in option 118 (subnet selection), if `giaddr` is in `v4.subnet_selection_from` |
| | 3. That of `giaddr` |
| Without `giaddr`: renewal, DHCPINFORM or DHCPRELEASE with `ciaddr` | That of `ciaddr` |
| Without `giaddr`: any other | That of the first IPv4 address of the receiving interface |

- If link selection, or option 118 of a listed requester, names a network that isn't
  configured, there is no answer. dora doesn't fall back to another network.
- Without `giaddr`, link selection and option 118 don't count. The rest of option 82 does:
  client classes and reservations can match on it, and it is returned.
- `v4.subnet_selection_from` is empty by default, so option 118 is off (RFC 3011 §6). A
  requester that isn't listed doesn't get the option back, and is treated as if it hadn't
  sent it, except that it can get [no reply instead of a NAK](#client-states). If
  `v4.allowed_relays` is set, a requester has to be in both lists.
- **Never list a relay agent that ordinary clients are behind.** It passes their option 118
  on, so each of them could choose its network.
- **The list is no access control.** `giaddr` and option 82 are not authenticated: whoever can
  send to the server can write any value. See
  [Setting up the servers](./relay.md#setting-up-the-servers).

A network is *on the server's link* if one of the receiving interface's IPv4 addresses,
not only the first, belongs to it. dora goes by the interface, not by the sender: a message
without `giaddr` that comes through a router counts as received on that link.

### DHCPREQUEST client states (§4.3.2)

`MsgContext::request_state()` classifies each DHCPREQUEST from the server-id
(opt 54) and requested-ip (opt 50) options and `ciaddr`, and `Leases::request`
applies the per-state rules:

- **SELECTING** (server-id and opt 50, `ciaddr` 0 or another address, which is ignored) —
  commit the offered address, creating the lease if there is none and the network is
  `authoritative`. If it can't be honored: NAK on an `authoritative` network, otherwise
  no reply. If no range has the address, there is no reply either way.
- **INIT-REBOOT** (no server-id, opt 50, `ciaddr` 0) — verify a cached address:
  NAK only when the address is positively on the wrong network; **stay silent**
  when the client is unknown (RFC 2131 §4.3.2, for coexistence of
  non-communicating servers); never create a new lease. An address that is
  reserved for another client gets a NAK as well, if the network is
  `authoritative`.
- **RENEWING / REBINDING** (`ciaddr` set) — extend the lease. A client must send neither
  server-id nor opt 50 here. If it does, the message is still a renewal, unless it has a
  server-id and an opt 50 that differs from `ciaddr`. If the address is not in the subnet
  of the client's link, as the relay agent shows it, or can't be leased to this client: NAK
  on an `authoritative` network, otherwise no reply. If the address is in the subnet but in
  no range, there is no reply. The two states are split best-effort on the datagram's
  destination and handled the same.

**Renewals from another link are only extended.** This is about renewals without `giaddr`
for a network that is not on the server's link, as clients behind a router send them. Only
a lease in storage shows that the client belongs there:

- If the client has a running lease of the address, it is extended.
- Otherwise there is no reply, neither ACK nor NAK, and nothing is stored, whether the
  network is `authoritative` or not. That is so if the lease has ended, was released or
  lost, or if another client has the address. At its rebinding time (about 7/8 of the
  lease time) the client broadcasts, the relay agent adds `giaddr`, and the client is
  served or refused like any relayed one.

`dhcpv4_direct_renewal_unanswered_count` counts the renewals without a reply. Like all
DHCPv4 counters it belongs to the server process: the metrics routes show it with
`dora-embedded`, but not those of a separate `dora-api`.

A client with a reservation gets a NAK if it asks for another address while the
reserved one is free for it, also on a network that is not `authoritative`: it is
a client the server knows. A renewal from another link gets no reply instead, and
the client gets its reserved address after it has rebound through the relay agent.

### Reservations

A reservation applies on one network and inherits that network's options: one from
the config file on the network it is listed under, one made through the management
API on the network its address belongs to. A reservation in the config whose address
is outside its network is left out, with a warning at the start; the rest of the
config is used. The reserved address is a lease like any other: it is claimed in
storage before an OFFER or ACK, so two clients never hold it at once.

- While another client holds a lease of the address, the client it is reserved for
  is served from the pool, or not at all if the network has no range it can use. The
  other client's renewals are no longer accepted, and the reserved client gets the address
  once that lease has ended in storage, which can be later than the end the other client
  was told last.
- If one address is reserved for two hardware addresses, for example the wired and
  the wireless interface of a laptop, only one of them has it at a time. The other
  is served from the pool, or not at all without one.
- After a reservation is removed, the client keeps the address as long as it
  renews it, if a range contains it. If it sends a DISCOVER instead, it can be
  offered another address; the old one then stays taken until its lease ends.
- If a class is added to a reservation on `chaddr` while the address is leased, the
  lease stays shared by all clients on that hardware address until one that is in
  the class renews it.

#### Reservations on option 82

A client that got its address through a reservation on option 82 can renew it
without the option, as renewals often bypass the relay agent (RFC 3046 §2.1). It
must still hold the lease, and still be in the class if the reservation has one.

Such a reservation chooses an address for a port, but does not lock the address to
the port: the client keeps it for as long as it renews. If a device is replaced,
the new one gets a pool address, or none without a pool, until the lease of the old
one ends. `POST /v1/actions/release-lease` ends it at once. If the reservation is
changed to another option 82 value, the client gets a NAK at its next renewal and
starts over. A [renewal from another link](#dhcprequest-client-states-432) gets no reply;
such a client gets the NAK when it rebinds through the relay agent.

#### Declined reserved addresses

A client that declines its reserved address (DHCPDECLINE) takes it out of service
for the network's `probation_period`, a day by default. Until then the client is
served from the pool, or not at all without one. The log has the warning `client
declined a reserved address`. Set a shorter `probation_period` where reserved
clients must not be without their address for that long.

#### Firmware and operating system on one machine

Boot firmware and the operating system often send different client identifiers
(option 61), which makes them two clients (RFC 2131 §4.2). They share a reserved
address, and its lease, only if the reservation is on `chaddr` without a class.

With a reservation on option 82, on another option, or with a class, the first of
them holds the address. The other gets one from the pool, or no answer if the
network has none, until that lease ends or is released. For machines that boot from
the network, reserve on `chaddr` without a class, or give the reservation a short
`lease_time`. In 0.9.0 both got the reserved address.

### Nested networks

If networks are nested, such as 10.0.0.0/16 and 10.0.5.0/24, an address belongs to
the one with the longest prefix, on every server and after every start. A reservation
made through the management API applies only there. If one network is configured
twice, as 10.0.5.0/24 and 10.0.5.1/24, the higher address is used and dora logs a
warning.

### Known deviations

#### Broadcast flag forced on DHCPREQUEST replies (§4.3.1)

The `message-type` plugin sets the broadcast flag on every non-relayed
DHCPREQUEST reply, where it should return the client's own flag (Table 3).
Delivery isn't affected: `resp_addr` goes by the flag in the request.

#### Client states

- INIT-REBOOT with a wrong address on the right network: no reply, also if the
  server has another lease of this client. The client starts over after a timeout.
- INIT-REBOOT from an unknown client for an address that is reserved for another:
  NAK, where another server on the link might know the client.
- SELECTING for an address that is in no range any more: no reply instead of a NAK.
- RENEWING and REBINDING for an address of the right subnet that is in no range any
  more: no reply. The client keeps the address until its lease ends.
- A client that has moved to the server's own link and broadcasts a renewal
  (REBINDING) of an address of another network is not told that it is wrong. Its lease is
  extended if it still has one; otherwise there is no reply. Behind a relay agent it gets a
  NAK, if the network is `authoritative`.
- A renewal from another link that can't be extended gets no reply instead of a NAK, see
  [above](#dhcprequest-client-states-432).
- Option 118 that doesn't count is ignored (RFC 3011 §2), except that it can prevent a NAK. A
  DHCPREQUEST whose option 118 names a network other than the chosen one gets no reply where
  it would get a NAK, because the client can have a lease there, also from another server. It
  doesn't matter whether that network is configured. If link selection decided, the NAK is
  sent.
- Link selection without `giaddr` is ignored, though RFC 3527 §3 doesn't mention this case. A
  switch that adds it must set `giaddr` as well, or its clients get addresses of the
  receiving interface's network. If it names another network than the chosen one, there is
  no NAK either.
- A returning client whose lease has expired gets its previous address again only in
  some cases (§4.3.1). It has to use the same client identifier, and the address must
  not have gone to another client. Ranges are tried in order, so an earlier range that
  has any address to give comes first. An address the client asks for (option 50) comes
  before its previous one, if it is available. A released address is not remembered as
  the client's.
- A client that has a lease and sends a DISCOVER without a lease time (option 51) is
  offered the configured lease time, not what is left of its lease (§4.3.1). The client
  is given that time when it requests the address.
- A lease with more than 365 days left, such as an infinite one, is not kept when the
  client is given a shorter one: the new end replaces the old one. If the client doesn't
  get that reply, it goes on using the address, which can go to another client once the new
  lease has ended (§2.2). An earlier DHCP lease is not kept either if a BOOTP entry or a
  lease of more than 365 days was stored for the client in between. If a client must not
  lose its address this way, reserve the address for it.
- The config can't say that several DHCPv4 subnets are on one link. If a relay agent
  there uses an address of one subnet as `giaddr` for a client with an address of
  another, the client gets a NAK when it rebinds or reboots, and starts over. This
  is so also if the renewal names the server (option 54). If
  another DHCP server serves the other subnet, set `authoritative: false` on this
  one.

#### Nested networks

- A range or a reservation in the config of the outer network can have addresses that
  belong to a nested one. dora warns about it at the start. A renewal that reaches
  dora without a relay agent then goes to the nested network. That renews the address with
  its own options or ignores the message; it refuses it only if the receiving interface has
  an address in the nested network. Exclude those addresses from the
  range with `except`, and move the reservations to the nested network.
- INIT-REBOOT, or a renewal through a relay agent, on the outer network for an
  address of the nested one: no reply instead of a NAK. If a range of the outer
  network has the address, the message is handled like any other there.

#### Fields and options of replies

- `siaddr` is always the address of dora itself. There is no setting for another
  boot server; use option 66 for clients that honor it.
- `hops` is copied from the request instead of being 0.
- A NAK has no `message` option (56); the reason is in the debug log.
- Options are sent in the order of their codes, not in the order the client asked
  for.
- If options go into `file` or `sname` (option 52) and fill the field to the last byte,
  there is no End option in it, which §4.1 requires.
- Options go into the main field in the order of their codes. Each one that has no room
  there must fit whole into `file` (128 bytes) or `sname` (64 bytes). If one doesn't,
  neither field is used, even if moving other options would make enough room.
- Router and Static Routes, if configured, are sent also to clients that get
  Classless Static Routes (RFC 3442).
- A configured option whose value doesn't fit its type is left out without an
  error. Check the config with `dora-cfg`.

#### BOOTP

- A request without the RFC 1497 magic cookie is dropped.
- `ciaddr` is 0 in replies, and a server name in the request is ignored.
- `ciaddr` doesn't choose the network. Without `giaddr`, a request with a `ciaddr` outside the
  network of the receiving interface's first IPv4 address gets no answer, and nothing is
  stored, also if the interface has a second address in the network of `ciaddr`. Such a
  client has to leave `ciaddr` 0 or be behind a relay agent.
- A BOOTP lease is stored for 3360 days, about 9 years, and then ends. With a
  reservation on an option other than 61 it is stored for the reservation's
  `lease_time`.
- A DHCP lease under the same identifier replaces the end of a BOOTP entry that has more
  than 365 days left. With less left, the address stays taken until the later of the two
  ends.
- A reservation on `chaddr` with a class belongs to one client identifier. If boot
  firmware gets it with BOOTP, an operating system that sends option 61 doesn't
  get it until it is released through the management API. Match BOOTP devices on
  `chaddr` without a class.

### DHCPINFORM (§4.3.5)

An `authoritative` network answers INFORM with the client's local configuration
regardless of pool coverage. Only the [chosen network](#which-network-a-dhcpv4-client-is-on)
counts: options come from its range containing the client's address if there is one,
otherwise from its config-file reservation of that address or from the network itself, plus
those of matching classes. So a relayed client with an address of another network gets the
options of the network that was chosen for the relayed message, by default that of
`giaddr`. Options of a reservation made
through the management API are not used. The reply sets `yiaddr = 0` and never
includes a lease time (opt 51). A non-authoritative network still ignores INFORM (intentional, for coexistence).

### DHCPv4 replies larger than the MTU

**Keep replies below the MTU**, above all for clients behind relay agents. Some clients and
relay agents can't receive fragments. They drop them, and the client gets no answer,
although dora counts the reply as sent. With an MTU of 1500, a DHCP message of up to 1472
bytes fits into one packet: the IP and UDP headers take 28 bytes. If a reply is larger,
configure fewer or shorter options.

| Reply above the MTU of the outgoing interface | What dora does |
| --- | --- |
| Without a relay agent (`giaddr` 0), renewals included | Puts options into `file` and `sname` (option 52) if that makes the reply fit, also if the client sent no option 57. Otherwise it sends the reply in fragments and logs a warning |
| The same, but to a BOOTP client, or with `server_name` or `file_name` set | Sends it in fragments and logs a warning |
| To a relay agent | Sends it in fragments and logs a warning. Options go into `file` and `sname` only because of the client's option 57 |
| Larger than 65,507 bytes, the most that UDP can carry | Doesn't send it, and logs an error |

The warning says "larger than the MTU and was sent in fragments", with the length of the
reply. There are at most about 10 such lines per 10 seconds; with the log level `debug`, the
others are logged too.

There are fragments **without the warning, and without an attempt to make the reply fit**,
mainly in these cases:

- **Two or more interfaces, and a client or relay agent behind a router.** dora then can't
  tell which interface the reply leaves by. With only one, it assumes that one. Without the
  `interfaces` setting, every interface counts that is up and has an IPv4 address when dora
  starts, except loopback. If dora only has to serve one, name it under `interfaces`.
- **An MTU below 576.** Replies of up to 548 bytes are not checked.
- **The MTU can't be read.** A warning says so.

Only the MTU of the server's own interface counts. dora doesn't notice a smaller one further
on. Replies don't have the Don't Fragment bit, so routers may fragment them.

---

## DHCPv4 options — RFC 2132 and extensions

| RFC | Feature | Status | Notes |
| --- | --- | --- | --- |
| 2132 | Standard options, Parameter Request List (opt 55) | ✅ | `populate_opts` sends what the client asks for, if it is configured, and always subnet mask and router. A client without a request list gets the configured ones of: subnet mask (1), router (3), DNS servers (6), host name (12), domain name (15), broadcast address (28), NTP servers (42). No router is sent unless one is configured. The mask comes from the network, and a requested broadcast address from the interface, if not configured |
| 2132 | Option Overload (opt 52) | ✅ | Incoming `sname`/`file` overload decoded (dhcproto); outgoing options spill into `sname`/`file` if the reply is larger than the client's option 57 allows, or without a relay agent larger than [the MTU](#dhcpv4-replies-larger-than-the-mtu) (`encode_v4_response`, `fit_link`). Not if `server_name` or `file_name` is set, and not for BOOTP clients to fit the MTU. See [Known deviations](#fields-and-options-of-replies) |
| 2132 | Maximum DHCP Message Size (opt 57) | 🟡 | Response bounded by the client's opt 57, using option overload to fit (`encode_v4_response`). Values below 576 count as 576. The limit is applied without the 28 bytes of IP and UDP headers. Without option 57 the client sets no limit. In replies without a relay agent, dora also tries to stay within [the MTU](#dhcpv4-replies-larger-than-the-mtu), for which the 28 bytes do count. The limit of option 57 can be exceeded if `server_name` or `file_name` is set or overload isn't enough; the client may then drop the reply |
| 3396 | Long options in several parts | 🟡 | Parts are joined if they follow each other. If they don't, only the last part is used, except for a partial name in option 81, which is joined |
| 1497 | BOOTP vendor extensions | ✅ | |
| 3046 | Relay Agent Information (opt 82) echo | ✅ | Echoed in every reply, NAKs included, as the last option of the main field (`echo_opts`, `encode_v4_response`). If the client's message size (option 57) leaves no room for it, the reply is sent without it (§2.2). The same goes for a reply without `giaddr`, as when a switch adds the option, that fits [the MTU](#dhcpv4-replies-larger-than-the-mtu) only without it. `dhcpv4_relay_info_omitted_count` counts such replies once they are sent. An empty option 82 is not returned, and not counted. The option is encoded again: sub-options come back in the order of their codes, and of a repeated one only one is kept. If a sub-option is malformed, it and those after it are lost or misread, so the reply can have sub-options that the relay agent didn't send |
| 3011 | Subnet Selection option (118) | 🟡 | Off by default (§6). Honoured only from requesters whose `giaddr` is in `v4.subnet_selection_from`, and returned only to them, in every reply, NAKs included (`choose_subnet`, `echo_opts`). Ignored from all others and counted in `dhcpv4_subnet_selection_ignored_count`; for relayed messages there is also a warning with the `giaddr`, at most every 10 minutes. The network must be configured. See [Which network a DHCPv4 client is on](#which-network-a-dhcpv4-client-is-on) and [Known deviations](#client-states) |
| 3527 | Link Selection sub-option (precedence over 3011) | 🟡 | `choose_subnet`. Counts only in relayed messages (`giaddr` set), see [Known deviations](#client-states) |
| 4578 | Client System Architecture / PXE options | 🟡 | Usable in client classes and reservations. Options 93, 94 and 97 of the request are not returned |
| 6842 | Client Identifier echo | ✅ | `echo_opts` copies opt 61 into every reply, NAKs included. Without option 61 the hardware address identifies the client; an option 61 of 6 bytes that isn't the sender's own hardware address is kept apart from those. An empty option 61 counts as none, and is not returned. A message with neither a usable option 61 nor a hardware address is dropped, BOOTP included, except for a DHCPINFORM, which needs no lease. An identifier longer than 255 bytes: dropped |
| 5107 | Server Identifier Override sub-option | 🟡 | `resp_server_id`: used in the reply to every relayed message (`giaddr` set) that carries it. It is not remembered for later messages without it (§4): a client that then reaches dora directly gets dora's own address |

---

## DDNS — RFC 4701 / 4702 / 4703

| RFC | Feature | Status | Notes |
| --- | --- | --- | --- |
| 4701 | DHCID RR rdata | ✅ | `libs/ddns/src/dhcid.rs`. A client identifier that contains a DUID (RFC 4361) counts as that DUID (§3.5). Without option 61, or with an empty one, the hardware address is used, and its type is always taken to be Ethernet. With `chaddr_only` the hardware address is used even if the client sends option 61, against §3.5 |
| 4702 | Client FQDN option (opt 81), server behavior from flags | ✅ | `libs/ddns`; names a client may not have are answered with N=1 (and O=1 if the client sent S=1) and not registered. Partial names are completed with the domain name the client is told (option 15), which can come from a client class; without one they are refused. Names in the old ASCII encoding (E=0) are ignored. Clients with a reservation are included. Updates are sent after the reply, so the flags state intent (§4) |
| 4703 | DHCID conflict resolution in DNS updates | ✅ | `libs/ddns/src/update.rs`; if the DNS server refuses the forward update, no PTR record is sent (§5.4); see below for the exceptions. Records are removed when the lease ends in storage (§5.5), which can be later than the end the client was told: the address first, the DHCID once no address is left |

See [ddns.md](./ddns.md) for configuration and details.

### Known deviations (DDNS)

- DDNS is for DHCPv4 only. The DHCPv6 Client FQDN option (39, RFC 4704) is not
  implemented.
- Client classes are evaluated for each message. If option 15 comes from a class
  that matches on option 82, the class doesn't match when the client renews
  directly, and the DNS name changes with it. See [ddns.md](./ddns.md).
- The reply has S=1 also if no `forward` server matches the name. Then no A record
  is sent, only the PTR record.
- The PTR record is also sent if the DNS server doesn't answer the forward update.
- OFFERs, and ACKs from the renew cache (`cache_threshold`), have no option 81.
- A fully qualified name is returned in lower case.
- If a client's old name is removed at the same moment as its new address is
  registered under it, the registration can fail. The next renewal repeats it.
- TSIG with `hmac-md5` or `hmac-sha1` is accepted in the config but can't sign, so
  every such update fails.

---

## DHCPv6 — RFC 8415 / 3736

| Feature | Status | Notes |
| --- | --- | --- |
| Information-Request → Reply (stateless, RFC 3736) | ✅ | `message-type` v6 handler; options of the client's link. For a relayed message from a link without a network: the global options, or no answer if there are none. One that carries an IA option is dropped (§16.12) |
| Server DUID | ✅ | `libs/config/src/v6.rs`, `init_server_id`. In this order: `server_id` in the config, the file `/var/lib/dora/server_id`, the database. If there is none, the first server to start generates one and stores it in the database, where all servers find it: a DUID-LLT (§11.2), or a DUID-UUID (§11.5) if no interface has a hardware address. If the database can't be read, the server doesn't start. With `persist: false` nothing is saved: without a `time` (type LLT) or `identifier` (type EN) the identifier changes at every start, against §11, and Renew and Release messages with the old one get no answer. Clients keep their leases through Rebind. dora warns about it |
| Client DUID length (§11.1) | ✅ | Longer than 130 bytes: dropped, for every type of message |
| ORO (option request) handling, client-id echo | ✅ | `MsgContext::<v6>::populate_opts` |
| Solicit → Advertise → Request → Reply | ✅ | `plugins/leases-v6`. A Solicit with a Server Identifier is dropped (§16.2). An offer never replaces or shortens a lease the client has, also when its Request is handled at the same time. Exception with `ping_check`: if an address is leased while the probe for an offer of it runs, and the probe is answered, it goes on probation. The Request, or Rapid Commit, releases an address on the same link that a reserved one replaces, and leases that have been reserved for another client since. If storage fails, there is no reply to this or any other stateful message |
| IA_NA address assignment | ✅ | `plugins/leases-v6`; pools in v6 `ranges`. A client with leases on several links gets the one on its current link again. A client without a lease gets an address from the first range that has one to give, chosen as in [DHCPv4](#dhcpv4-core--rfc-2131): its own expired one, a released one, the one that expired first, then one that was never used |
| IA_PD prefix delegation | ✅ | `plugins/leases-v6`; pools in v6 `pd_pools`. A prefix that overlaps one in `except`, whichever is longer, is neither delegated nor extended, unless it is reserved for the client. A client with several delegations gets the one of its current link again. A client with neither a reservation nor a current delegation on the link gets one of the first 65,536 prefixes of a pool that are not excluded. If all of those are taken or reserved, the pool counts as full, even if it is larger; if no other pool of the link has a free prefix, the client gets NoPrefixAvail |
| Renew / Rebind | ✅ | Extend only. A lease that doesn't belong on the client's link by the config is returned with lifetimes of 0: an address outside every subnet of the link, or a prefix outside every `pd_pool` of it (in a Rebind only if dora delegated it). An unknown lease on the link gets NoBinding in Renew. All IAs of a Reply have the same T1 and T2. If a running lease is given a shorter valid lifetime, here or in the Reply to a Request or with Rapid Commit, the client is told that lifetime, but the address or prefix stays taken until the later of the two ends. Exception: [ends more than 365 days away](#messages) |
| Confirm | ✅ | on-link check against all networks of the link → Success / NotOnLink. No answer for a link that isn't served |
| Release / Decline (IA) | ✅ | Release frees; Decline → probation |
| Rapid Commit (option 14) | ✅ | v6 `rapid_commit` flag (default off) |
| Status Codes (option 13) | ✅ | NoAddrsAvail / NoPrefixAvail / NoBinding / UseMulticast / NotOnLink (Confirm only) |
| Unicast (§16, §18.4) | ✅ | Solicit, Confirm, Rebind and Information-request sent to a unicast address are dropped. Request, Renew, Release and Decline get UseMulticast, unless option 12 is configured for the link. Relayed messages are exempt |
| Duplicate Address Detection | ✅ | Neighbor Solicitation (RFC 4861) when a raw socket + interface are available, else ICMPv6 echo; per-network `ping_check`. An address the client already has a lease of is offered without a probe. An address that answers a probe goes on probation for `probation_period` |
| RelayForw / RelayRepl (§19) | ✅ | `dora-core/server/relay.rs`; nested relays, Interface-ID echo. The innermost link-address that isn't zero selects the network (RFC 6221); stateful messages from a link without one get no answer. The server joins ff02::1:2 and ff05::1:3 |
| Replies larger than the MTU | 🟡 | Sent in fragments (`create_socket` in `dora-core`), which not every network lets through and not every client can receive. See [DHCPv6 replies larger than the MTU](#dhcpv6-replies-larger-than-the-mtu) |
| IA_TA (temporary addresses) | ❌ | rarely used; out of scope |
| Reconfigure | ❌ | requires Reconfigure Key auth; out of scope |

DHCPv6 is now **stateful**: IA_NA address assignment and IA_PD prefix delegation
with the full Solicit/Request/Renew/Rebind/Confirm/Release/Decline lifecycle
(RFC 8415), implemented in `plugins/leases-v6`, plus relay-agent support
(RelayForw/RelayRepl). IA_TA and Reconfigure remain unimplemented.

### Which network a client is on

| Message | Networks |
| --- | --- |
| Relayed, with a link-address | The network that contains the link-address. If one of the server's own interfaces has an address in it, also the others that interface has an address in |
| Direct, or relayed with only zero link-addresses | Those the receiving interface has an address in, and those that list it under `interfaces` |
| Direct, sent to a unicast address from an address that isn't link-local | As for a link-address, going by the source address |

If networks are nested, an address belongs to the one with the longest prefix.
`interfaces` on a network is for clients directly on that interface. Leave it out
for networks behind relay agents: it doesn't join relayed links, and direct clients
could get addresses of that network.

### DHCPv6 replies larger than the MTU

**Keep replies small**, above all for clients behind relay agents. dora leaves no option out
because of the size, and DHCPv6 can't move options to other fields as DHCPv4 can. So a reply
that is larger than the MTU goes out in fragments, and those don't arrive everywhere.

| Length of the reply | How it travels |
| --- | --- |
| Up to 1232 bytes | In one packet on every link. Needs neither fragments nor ICMPv6 |
| Up to 1452 bytes | In one packet on links with an MTU of 1500. Can be lost behind a smaller link, see below |

This is the length of the DHCPv6 message that dora sends; the IPv6 and UDP headers take
another 48 bytes. The Relay-reply around the answer to a relayed client counts too: 38 bytes
for each relay agent, and 4 bytes more plus its length for an Interface-Id. If a reply is
larger, configure fewer or shorter options.

| Reply | What dora does |
| --- | --- |
| Fits the path MTU, as far as the system knows it | Sends it in one packet |
| Larger than that | Sends it in fragments of at most 1280 bytes, headers included, and logs a warning |
| Larger than 65,527 bytes, the most that UDP can carry | Doesn't send it, and logs an error |

The path MTU is that of the interface, or a smaller one that comes from a route, a router
advertisement or an ICMPv6 message "Packet Too Big". Fragments of 1280 bytes fit every IPv6
link. The warning and its limit are the same as for
[DHCPv4](#dhcpv4-replies-larger-than-the-mtu). If the path MTU can't be read, the reply is
sent all the same, and a warning says so.

**A reply can be lost without a line in the log** if it fits the server's interface but not a
smaller link further on. With an MTU of 1500 at the server, that concerns 1233 to 1452 bytes.
IPv6 routers don't fragment. They drop the packet and answer with Packet Too Big, and dora
sends the next replies of this size to the same address in fragments, with the warning. So
the client gets its answer when it asks again. Linux forgets the path MTU after 10 minutes by
default, and then one reply is lost again. If Packet Too Big doesn't arrive, every such reply
is lost. With an anycast address, it can go to another server. There are two ways to avoid
this:

- Keep replies within 1232 bytes.
- On the server, set a route to the relay agent with an MTU of 1280 (`mtu 1280` in
  `ip -6 route`). Replies above 1232 bytes then go out in fragments from the first one on.

**Firewalls** between dora and its relay agents or clients have to let IPv6 fragments through,
and Packet Too Big (ICMPv6 type 2) back to dora. For Kubernetes, see the
[prerequisites](./kubernetes_deploy.md#prerequisites).

**That a reply was sent doesn't mean that it was received**, neither in the log nor in the
metrics. dora only knows the way to the relay agent, not the one from there to the client.
Some clients ignore fragments, or have a receive buffer that is too small for a long reply.
That was read in the source of clients, not tested. The tests of dora use Linux sockets and
`dora-relay` as receivers, no other DHCP clients or relay agents, and no firewall that drops
fragments.

### Known deviations (DHCPv6)

#### Links and networks

- **Several prefixes on one relayed link.** The config can't say that two networks
  are on the same link if dora sees that link only through relay agents. The network
  with the link-address counts as the link, and addresses of the other prefix are
  withdrawn (lifetimes of 0) at Renew and Rebind. All relay agents on a link must use
  link-addresses from the same prefix.
- **Nested networks on different links.** On a link of the outer network, an address
  of the inner one counts as on-link. A client that moves there keeps it, with
  Confirm answered by Success, until its next Renew, which gets NoBinding.
- **Networks that are only bound by `interfaces`.** For direct clients they can come
  before the network the interface has an address in, since all are sorted by prefix.

#### Messages

- A Request for addresses that are not on the link gets other addresses, not
  NotOnLink.
- A Rebind for an address on the link that dora has no record of gets no answer, or
  a Reply without that IA, instead of NoBinding.
- IA_TA options are ignored without a status code.
- Only the first 8 IA_NA and 8 IA_PD options of a message are handled, and 8 leases
  in each. The rest are ignored without a status code.
- Preference (7) and Server Unicast (12) can be configured, but are sent only if the
  client asks for them, which clients must not do. So they have no effect on
  conforming clients, except that option 12 makes dora accept unicast messages.
- The limits of the timer options 32, 82 and 83 are not checked, and option 32 is
  sent to any client that asks for it, not only in answer to an Information-request.
- With an infinite preferred lifetime, T1 and T2 are finite.
- A lease with more than 365 days left, such as an infinite one, is not kept when the
  client is given a shorter one: the new end replaces the old one. If the client doesn't
  get that Reply, it goes on using the address or prefix, which can go to another client
  once the new lease has ended. An earlier lease is not kept either if one of more than 365
  days was stored for the client in between. If a client must not lose its address or prefix
  this way, reserve it for the client.

#### Options from the config

- A value that doesn't fit the format of its option is left out with a warning, or
  sent as far as it could be read, and the config still loads. Options whose format
  dora doesn't know are sent unchecked.
- User Class (15), Vendor Class (16) and Vendor-specific Information (17) are sent
  exactly as configured. dora leaves out options 16 and 17 if they are too short for
  an enterprise number, and warns if the items of a User Class or Vendor Class don't
  add up, but sends them.

#### Addresses and transport

- Addresses that were never used are assigned in ascending order, and reserved interface
  identifiers are not skipped. Released and expired addresses are used again first.
  Don't start a range at the first address of a subnet, which is the subnet-router
  anycast address.
- A Relay-reply goes to the port the relay agent sent from, not always to 547.
- The source address and interface of replies are left to the routing table.
- Replies can be larger than the path MTU, which RFC 8085 §3.2 advises against (SHOULD NOT),
  and larger than the 1500 bytes that every IPv6 node has to be able to put together from
  fragments (RFC 8200 §5). The configured options that a client asks for belong in the reply
  (§18.3; for an Advertise that is a MUST, §18.3.9), and DHCPv6 has no way to split a reply or
  to learn which size a client accepts. See
  [DHCPv6 replies larger than the MTU](#dhcpv6-replies-larger-than-the-mtu).
- Neighbor Solicitations have no source link-layer address option, so a slow host
  may not answer in time to be detected. Neighbor Advertisements are accepted
  without checking their hop limit and code (RFC 4861 §7.1.2).
- A DUID generated from a `server_id` section of type LLT or LL contains an IPv6
  address instead of the hardware address, and a generated time counts from 1970
  instead of 2000. Clients treat it as opaque.
- When a client is given its reserved prefix, a delegation it had before is not
  released, but ends with its lifetime.

---

## Relay agent (`dora-relay`)

The sections above are about dora's servers. This one is about the relay agent, a
separate program: see [relay.md](./relay.md).

### DHCPv4 relay

Option 82 is added only where it is configured.

| RFC, section | Level | Requirement | Status | Notes |
| --- | --- | --- | --- | --- |
| 1542 §4.1.1 | MUST | Relaying can be switched on and off, and is off by default | ✅ | Only the interfaces in the config are served |
| 1542 §4.1 | MUST | Accept requests from 0.0.0.0 and from legal source addresses | ✅ | As far as the kernel passes them on: strict `rp_filter` drops sources that are routed elsewhere, and Linux accepts source 0.0.0.0 only to 255.255.255.255 |
| 1542 §4.1 | MUST | Discard messages to port 68 | ✅ | |
| 1542 §2.1, §4.1 | SHOULD | Check for 300 bytes and a valid `op` | 🟡 | Requests: ✅; `accept_short_messages: true` lowers the minimum to the 236 bytes of the fixed fields. Replies: always 236 bytes, see below |
| 1542 §4.1.1 | MAY | Consider `secs` | ❌ | |
| 1542 §4.1.1 | MUST; SHOULD | Discard requests with `hops` above 16; configurable, 4 by default | ✅ | `max_hops` |
| 1542 §4.1.1 | MUST | Fill in a `giaddr` of 0 with the address of the receiving interface, never with a broadcast address | ✅ | With link selection another address of this host, as RFC 3527 allows |
| 1542 §4.1.1 | SHOULD | Use one address consistently if there are several | ✅ | It has to be configured then |
| 1542 §4.1.1 | MUST | Increment `hops`; keep a `giaddr` that isn't 0, and all other fields | ✅ | The message is patched in place |
| 1542 §4.1.1 | MUST | Configurable destination, the same for all requests of a client | ✅ | Every request goes to all servers |
| 1542 §4.1.2 | MUST | Discard replies whose `giaddr` isn't ours | ✅ | |
| 1542 §4.1.2, 2131 §4.1 | SHOULD | Broadcast flag set: broadcast; clear: unicast to `yiaddr` and `chaddr` | ✅ | Broadcast if unicast is impossible. `client_reply: broadcast` always broadcasts |
| 1542 §4.1.2 | MUST | Send replies to port 68 with no field changed | ✅ | Option 82 isn't a field of BOOTP; it is removed, see below |
| 1542 §4.1.1, §4.1.2 | must | Recalculate the UDP checksum | ✅ | |
| 1542 §4.1.1 | may | TTL: the default, or that of the request minus 1 | ✅ | The default; `hops` limits loops |
| 3046 §2.1 | SHALL | Discard and count option 82 from an untrusted circuit if `giaddr` is 0 | ✅ | Also if it is hidden in `sname` or `file`: in those that option 52 names, or in both if its value isn't 1, 2 or 3 or servers could read it differently. `downstream_relays: true` marks a circuit as trusted |
| 3046 §2.1.1 | SHALL | Discard a request whose `giaddr` is one of ours | ✅ | |
| 3046 §2.1.1 | SHALL | Forward a request with another valid `giaddr` | 🟡 | Only with `downstream_relays: true`, see below |
| 3046 §2.1 | SHOULD | Option 82 is off by default, with a setting for each sub-option | ✅ | `option_82` |
| 3046 §2.1 | SHALL | Add it as the last option, before End | ✅ | In the main options field. If a message has no End, the option comes after its last option, and no End is added. Plain BOOTP messages without the magic cookie have no options field and are relayed without it. It replaces padding, so a server can't verify a padded message that the client authenticated (RFC 3118) |
| 3046 §2.1 | — | Trusted circuit: no second option 82 | ✅ | |
| 3046 §2.1 | MAY; SHALL | Maximum size: forward without the option what would be larger, and count it | ✅ | `max_packet_size`, with IP and UDP headers; `option_82_omitted` |
| 3046 §2.1 | SHALL NOT | Without that setting: exceed the MTU of the outgoing interface | ✅ | The smallest MTU of the upstream interfaces, whichever the route takes. Routes through others aren't considered |
| 3046 §2.1 | MUST | Remove the option from the reply | ✅ | With `downstream_relays: true` only if it has our circuit ID; otherwise it is another device's and stays |
| 3046 §2.1 | SHALL NOT | Add option 52, use `sname` or `file`, or look for option 82 there in replies | ✅ | |
| 3046 §2.1 | MUST NOT | Modify packets that use IPsec AH or ESP | ✅ | By construction, not tested: the relay agent only gets UDP messages that the kernel has unpacked, so it can't change a packet protected between client and server. IPsec between relay agent and servers is applied after the option is added, and doesn't conflict |
| 3046 §2.1.1 | SHALL | Add no option 82 to a request with a `giaddr` | ✅ | |
| 3046 §3.2 | MUST | The remote ID is globally unique | 🟡 | The operator's responsibility; two interfaces can't have the same |
| 3527 §3 | — | Link selection: the address of the client's subnet, host bits 0, in every message for which `giaddr` is another address | ✅ | `link_selection`. A message without room for option 82 has the `giaddr` of the client's link |
| 3527 §3 | MUST; MUST NOT | Assume that the server supports it; act differently if it is missing in the reply | ✅ | The circuit ID decides where the reply goes; it is needed |
| 5010 §3, §4 | MUST | Relay agent flags in every option 82 that is added, other bits 0 | ✅ | Unless `relay_flags: false` |
| 5107 §4 | — | Server identifier override with an address of the relay agent | ✅ | `server_id_override`: the address on the client's link |
| 5107 §4 | SHOULD | Forward all messages to all servers, renewals too; send the relay agent flags | ✅ | Unless `relay_flags: false`. Renewals and releases below 300 bytes are dropped without `accept_short_messages: true`; there is a warning |
| 5107 §5, 5010 §6 | SHOULD | Authenticate option 82 (RFC 4030) | ❌ | |

Deviations:

- **Requests that were relayed before** are dropped by default. The server answers to
  `giaddr`, so any client could direct replies to an address of its choice.
  `downstream_relays: true` on an interface conforms, apart from the checks below.
- **Option 82 isn't authenticated:** RFC 4030 isn't implemented. The network between relay
  agent and servers has to be trusted, or protected by IPsec, see
  [What is trusted](./relay.md#what-is-trusted).
- **Replies that can't be assigned** with link selection are dropped: without option 82, or
  with a circuit ID that isn't one of ours or that is there twice.
- **Malformed replies** are dropped on interfaces with option 82: if their options go past
  the end, it isn't known whether ours is among them.
- **Malformed messages** are dropped, also with `downstream_relays: true`: requests
  whose options go past the end of the message or of their field, and all messages with
  `hlen` above 16.
- **Replies for impossible clients** are dropped: `yiaddr` is an address of the relay
  agent, a broadcast, multicast, loopback or reserved address, or an Ethernet `chaddr`
  is zero or a group address.
- **Replies of less than 300 bytes** are forwarded, unchanged. RFC 1542 §2.1 says that
  the length SHOULD be checked, but RFC 2131 has no minimum, and some servers, Kea among
  them, don't pad. Their clients would get no DHCPNAK, and in some cases no address.
- **Requests above `rate_limit`** (by default 1000 per second on each interface; large
  ones count more than once) are dropped.
- **Replies** are accepted only on an upstream interface, from an address in
  `reply_from`, and from port 67. RFC 1542 has no such conditions. Without the first
  two, any host could configure clients through the relay agent; without the last one, so
  could a process without privileges on a server's host. None of them authenticates the
  server, see [What is trusted](./relay.md#what-is-trusted).

### DHCPv6 relay

RFC 9915 replaces RFC 8415, which the sections about the servers still name.

| RFC, section | Level | Requirement | Status | Notes |
| --- | --- | --- | --- | --- |
| 9915 §7.1, §7.2 | MUST | Be in ff02::1:2 on the client links, listen on port 547 | ✅ | Joined again if an interface was gone |
| 9915 §7.2 | MUST | Send to port 547 of servers and relay agents, and to port 546 of clients | ✅ | 547 if the message in a Relay-reply is itself a Relay-reply |
| 9915 §7.2 | RECOMMENDED | Send from port 547 | ✅ | In both directions |
| 9915 §7.2 | MAY | Servers send from any port | ✅ | The source port of a reply isn't checked |
| 9915 §19 | SHOULD | Configurable list of destinations, with unicast addresses | ✅ | `v6.servers`. Other multicast addresses than ff05::1:3 can't be configured |
| 9915 §19 | MUST | Use ff05::1:3 if nothing is configured | 🟡 | On every upstream interface; but `v6.reply_from` has to be configured, see below |
| 9915 §19 | — | Hop limit 8 to multicast destinations | ✅ | |
| 9915 §16 | SHOULD NOT | Accept unicast messages from clients | ✅ | Types 1, 3 to 6, 8, 9 and 11, which RFC 9915 defines. Not for Relay-forward, and not for types of other RFCs, such as DHCPV4-QUERY (7341 §9) |
| 9915 §16.3, §16.10, §16.11 | MUST | Discard Advertise, Reply and Reconfigure from clients | ✅ | In a Relay-reply every type is relayed |
| 5007 §4.2.2 | MUST | Discard LEASEQUERY-REPLY on port 547 | ✅ | |
| 5007 §5 | SHOULD | Don't relay LEASEQUERY from untrusted requestors | ✅ | Dropped, unless `downstream_relays: true` |
| 6977 §6.2.2 | MUST | Discard Reconfigure-Reply that answers no Reconfigure-Request of the relay agent | ✅ | It sends none, so all are dropped. RFC 6977 isn't implemented otherwise |
| 9915 §19, 7283 §4 | MUST | Relay messages of unknown types | ✅ | Also the known types that aren't named above |
| 9915 §19.1, §19.4 | MUST NOT | Change the message that is relayed | ✅ | It is copied as it came, also if it is malformed |
| 9915 §19.1.1 | — | `hop-count` 0, `peer-address` the source, `link-address` a global or unique local address of the link | ✅ | |
| 9915 §19.1.1 | MUST | Interface-Id if `link-address` doesn't identify the interface | ✅ | Always sent |
| 9915 §19.1.1 | SHOULD | Client Link-Layer Address option (79, RFC 6939) | 🟡 | By default, unless `client_link_layer_address: false`. Not in every case, see below. The IPsec that RFC 6939 §9 strongly recommends is left to the host |
| 6939 §4 | MUST | A hardware type assigned by IANA | ✅ | Always 1, Ethernet, with the 6 bytes of the source address. No option on other links |
| 6939 §5 | MAY | Only for messages from clients | ✅ | None of the options 37, 38 and 79 for Relay-forward, Leasequery and Reconfigure-Request. Unknown types get them |
| 9686 §4.2.1 | MUST | Option 79 for ADDR-REG-INFORM as for other messages of clients | ✅ | The same conditions, although it comes from the address to be registered |
| 9915 §21.18 | SHOULD | Interface-Id is the same after a restart | ✅ | As configured, or the name of the interface |
| 9915 §19.1.2 | — | Relay-forward: discard at a `hop-count` of 8 or more, else add 1; `link-address` 0 if the source is a global or unique local address | 🟡 | Only with `downstream_relays: true`, see below |
| 9915 §19.2 | MUST | Process each Relay-reply, whatever message is in it | 🟡 | Only valid ones from the servers, see below |
| 9915 §19.2 | —; MUST NOT | Send the message in it to `peer-address`, on the link that the Interface-Id names, or without one the link of `link-address`; don't change it | 🟡 | On no other link, whatever the routes are. Fails if this host has no route to `peer-address` on that link, see below |
| 8357 §5.2 | MUST, if implemented | Relay Source Port option (135) | ❌ | Not implemented: downstream relay agents have to send from port 547 |
| 6221 | — | Relay agents behind an LDRA follow §19.1.2 | ✅ | `link-address` is ours, as the LDRA keeps the link-local source of the client |
| 4649 §3, §4 | may | Remote-ID (option 37) | ✅ | `remote_id`, off by default. That it is globally unique is the operator's responsibility; two interfaces can't have the same |
| 4580 §2, §3 | may | Subscriber-ID (option 38), at least 1 byte | ✅ | `subscriber_id`, off by default |
| 8987 | MUST | Requirements for relay agents where prefixes are delegated, as a whole | 🟡 | Only with `prefix_delegation` and `routes`, both off by default, and with the deviations below. Without `routes`, the central requirement R-1 isn't met |
| 8987 §4.1 | MUST | Forward messages in both directions without changing their contents | 🟡 | Every message that is relayed, whether a prefix is remembered or not. Some are dropped: above `rate_limit`, and Relay-forward by default, see below |
| 8987 §4.1 | MUST | Several prefixes for each IA_PD and each client | ✅ | Each with its own lifetime |
| 8987 §4.1 | SHOULD | The same DUID on several interfaces | ✅ | These are different clients |
| 8987 §4.1 | MUST; RECOMMENDED | Configurable limit for each client, 8 by default | ✅ | `max_bindings_per_client` |
| 8987 §4.1 | MUST | Configurable limit for each interface | ✅ | `max_bindings` |
| 8987 §4.1 | MUST | Lifetimes from the messages; expire only at their end | 🟡 | See below for a new next hop, a crash, a suspended host and a clock that is behind |
| 8987 §4.1 | MUST | A Release of the client ends its leases | 🟡 | At once, but only if interface, address, DUID and IAID match, see below. If the IA_PD names prefixes, only those: the client keeps the others (RFC 9915 §18.2.7) |
| 8987 §4.2 R-1 | MUST | Routes that follow the leases and next hops, removed at Release and expiry | 🟡 | `routes`, off by default. Without it something else has to route the prefixes. See below |
| 8987 §4.2 R-2 | MUST | Routes with the length of the IA_PD | ✅ | With `routes` |
| 8987 §4.2 R-3 | MUST | Ingress filter that follows the leases, with the length of the IA_PD (BCP 38) | 🟡 | `ingress_filter`, on by default with `routes`, otherwise off. Only for prefixes with a binding, and about a second behind, see below |
| 8987 §4.2 R-4 | MAY | Advertise delegated prefixes into a routing protocol | ❌ | Not implemented. A routing daemon could select the routes by `routes.protocol`; that wasn't tried |
| 8987 §4.2 R-5 | SHOULD | Policy to drop looping packets, configurable per client or destination | 🟡 | `loop_filter`, on by default with `routes`, otherwise off, with `loop_filter_exclude` per destination. On Ethernet only if the client's link-layer address is known, see below |
| 8987 §4.2 R-5; 4443 §3.1 | MAY; SHOULD | ICMPv6 error for dropped packets, configurable | ❌ | Never sent, see below |
| 8987 §4.3 | SHOULD | Keep the leases over a restart | ✅ | State file. No Bulk Leasequery. A crash can lose renewals of the last minute, see below |
| 8987 §4.3 S-2 | MUST | Keep routes while the client can't be reached | 🟡 | The binding stays. If the interface is set down, Linux removes the route, and the relay agent installs it again within about 10 seconds after the interface is back |
| 8987 §4.3 | SHOULD | Active Leasequery (RFC 7653) | ❌ | Not implemented. Two relay agents on one link aren't kept in step, see below |
| 8987 §4.4 | SHOULD | View the delegated prefixes, and clear them by lease, client or interface | 🟡 | `dora-relay bindings`. It shows only the valid lifetime, not the preferred one |
| 6603 | — | Prefix Exclude option | ❌ | Relayed unchanged, but not supported with `routes`, see below |

Deviations:

- **Option 79 is missing** if the relay agent can't be sure of the address: on links that
  aren't Ethernet, for messages in fragments or with IPv6 extension headers, for unicast
  messages to some addresses of this host, if different addresses claim the same message, for
  a second after a packet socket was opened again, and if frames were lost on the link or there
  were too many, which any host there can cause. Also for unicast messages from an address
  that isn't link-local, which can have come through a router. The message is relayed without the option. See
  [When it is missing](./relay.md#when-it-is-missing).
- **Delegated prefixes:** IA_PD messages are relayed like all others. With
  `prefix_delegation` the relay agent remembers the prefixes, and can install routes and filters
  for them. All of that is off by default. Without `routes`, something else has to route the
  prefixes to the clients.
- **Routes:** in these cases a client has a lease, but its prefix isn't routed, or not to it. See
  [relay.md](./relay.md#where-it-differs-from-rfc-8987).
  - With `next_hop_change: probe`, the default, the old client keeps the route while it answers, at
    most until its lifetime ends. That is on purpose. `follow` conforms. If the new client was
    refused, the route ends with the old lifetime.
  - There is no route on another link, since each link has a pool of its own.
  - There is none if the prefix is outside `allowed` or above a limit, if there is another route for
    it, or if this host has an address in it. So the Prefix Exclude option (RFC 6603) can't be used.
  - There is none for clients behind another relay agent.
  - New prefixes get none while a filter that is on can't be changed.
- **The ingress filter** is on by default with `routes`, otherwise off, and only for packets that this host forwards.
  - It blocks a client that has a lease if its prefix has no binding: outside `allowed`, above a
    limit, or behind another relay agent.
  - A released prefix still passes for about a second. If `nft` fails, or the relay agent doesn't
    run, it passes until its lifetime ends.
  - If somebody else deletes the table, nothing is filtered for up to about 5 seconds.
  - After a boot nothing is filtered until the relay agent has started, unless the firewall has the
    table that [relay.md](./relay.md#before-the-relay-agent-has-started) proposes. Clients are
    blocked then.
- **The loop filter** is on by default with `routes`, otherwise off. It compares the source with the link-layer address from
  the client's DHCPv6 request, not with that of the next hop. Without one, loops on Ethernet
  aren't found. On a point-to-point interface with many clients, traffic between them is dropped too.
- **No ICMPv6 errors** are sent for packets that the filters drop, and that can't be set. The source
  of a packet that isn't permitted is often forged, and the error would go to whoever has that
  address.
- **A delegated prefix isn't remembered** if it is outside `allowed`, above a limit, or in a
  Reply that is malformed or goes to a client behind another relay agent with a
  `link-address`. If the prefix has a binding already, that one stays, even if it is
  another client's. If the server confirms it for a client with another address, the old client
  keeps the binding on purpose while it answers, or while it can't be asked, at most until its
  lifetime ends (`next_hop_change: probe`). See [Delegated prefixes](./relay.md#delegated-prefixes).
- **Each link has a pool of its own**, on purpose: `allowed` may not overlap between interfaces,
  so one pool for several links can't be configured. A prefix that the server confirms on another
  link is refused there, and the old binding stays until its lifetime ends.
- **A Release from another address than that of the binding** ends nothing here, although RFC
  8987 §4.1 has a Release end the leases. Every host on the link can send one with a copied
  DUID. If a client has a new link-local address since its last Reply, its binding stays until
  the lifetime ends, and its route too.
- **The lifetime of a binding can differ from that of the lease.** After a crash, a renewal of
  about the last minute is missing, so the binding can end too early. It can last too long if
  the host was suspended, if its clock is behind at the start, or if the server shortened the
  lifetime just before a crash. The next Reply corrects it. The route ends with the binding.
- **Two relay agents on one link** each have only the bindings from the messages that pass through
  them, and nothing keeps them in step (RFC 8987 §4.3 recommends Active Leasequery). One of them can
  lack a route, or let it end, until a later Reply passes through it.
- **Relay-forward messages** from a client link are dropped by default. Their sender
  chooses the `link-address`, by which the server selects the network. RFC 6221 §6.1.2
  has the same rule for untrusted ports. `downstream_relays: true` conforms.
- **Relay-reply messages** are accepted only on an upstream interface and from an address
  in `reply_from`. Otherwise any host could configure clients through the relay agent.
  That is also why there is no start without `servers` and without `reply_from`. Any
  source port is accepted, as §7.2 allows servers to use others than 547. This is
  no authentication, see [What is trusted](./relay.md#what-is-trusted).
- **Replies to addresses of a prefix this host doesn't know** can't be sent. The kernel
  needs a route on the client interface, and there is none for a prefix that only another
  router on the link advertises, or for a relay agent behind another router. This concerns
  clients that send from such an address, as with ADDR-REG-INFORM (RFC 9686), and not
  those with a link-local source. Add a route.
- **Relay-reply messages that aren't clear** are dropped: with options that go past the
  end, with no or an empty Relay Message option, with two of them or two Interface-Ids,
  with an Interface-Id that isn't ours, or with a `peer-address` that isn't unicast or is
  one of this host.
- **Client messages that can't be answered** are dropped: of less than 4 bytes, from the
  unspecified address, or from an address of this host; and those that would be too large
  for UDP with what is added.
- **Messages above `rate_limit`** are dropped, as for DHCPv4. RFC 6221 §9 recommends a
  limit for LDRAs.

---

## Upgrading from 0.9.0

Back up the database first. For `dora-embedded` see also
[embedded.md](./embedded.md#upgrades-and-the-schema-version), for Kubernetes
[kubernetes_deploy.md](./kubernetes_deploy.md#upgrading).

### Before the upgrade

- **Default router.** dora no longer announces itself as default router. In 0.9.0,
  clients on a network the server has an address in got that address as router if
  none was configured. Set option 3 wherever clients need a default route, or they
  lose it at the next renewal.
- **Options for clients without a parameter request list.** These clients, and BOOTP
  clients, now get the configured ones of: subnet mask (1), router (3), DNS servers
  (6), host name (12), domain name (15), broadcast address (28) and NTP servers
  (42). BOOTP clients also get the other configured options from 1 to 18. Check that
  the values suit them.
- **Reservations.** Check for [one address reserved for two hardware
  addresses](#reservations), where 0.9.0 answered both. For machines that boot from
  the network, see
  [Firmware and operating system on one machine](#firmware-and-operating-system-on-one-machine).
- **DHCPv6 relay agents.** Check that every link-address is in a configured network.
  Clients on other links get no answer; 0.9.0 used the network of the server's own
  interface. Only an Information-request is still answered, with the global options
  if there are any.
- **Several DHCPv6 prefixes on one link.** Networks behind relay agents are not
  joined by `interfaces`. See [Links and networks](#links-and-networks).
- **DHCPv6 unicast.** Messages that clients send directly to a unicast address are
  no longer served, unless option 12 is configured. Relay agents may use unicast.

### What changes for clients

- **Reserved addresses are leases now.** They appear in the lease list, survive a
  restart and are given to one client at a time. A client that already uses its
  reserved address gets a stored lease at its next renewal. If another client holds a
  lease of the address then, the reserved client is served from the pool until that
  lease has ended.
- **DNS.** With DDNS configured, clients with a reservation are now registered too
  (not BOOTP clients).
- **DHCPv6 server identifier.** Without `server_id` in the config and without a
  `server_id` file, 0.9.0 generated a new one at each start. It changes one last
  time with the upgrade, then stays the same and is shared by all servers of the
  database. As after a restart of 0.9.0, a Renew with the old identifier gets no
  answer, and the client goes on to Rebind. A saved identifier doesn't change, and
  neither does a configured one, unless it has `persist: false` and leaves out
  fields that dora then generates.
- **Withdrawn DHCPv6 leases.** Addresses outside every configured subnet of the
  client's link, and prefixes outside its `pd_pools`, are returned with lifetimes of
  0 at the next Renew or Rebind, so clients stop using them at once. This includes a
  second prefix on a relayed link. Bring the config up to date with the addresses in
  use before you upgrade.
- **DHCID records.** Names of clients whose client identifier contains a DUID are
  converted at the next renewal. Machines cloned from one image can have the same
  DUID; if they also use the same host name, they now take the DNS name from each
  other. See [ddns.md](./ddns.md#names-and-clients).
- **Choice of address.** 0.9.0 gave a client the lowest address of a range that had
  expired or was its own. Now a client whose lease has expired gets its own address
  again, if it is still free, and others get released addresses first, then the one that
  expired first. This applies to DHCPv4 and to DHCPv6 addresses. It came with 0.15.0.

### While 0.9.0 and the new version run side by side

`dora-migrate` adds one column and replaces two indexes, and running 0.9.0 servers go on
working. Keep this time short:

- **Replace every 0.9.0 DHCPv4 server.** 0.9.0 answers clients with a reservation
  without looking at the leases, so that only one client has a reserved address is
  certain once the last one is gone.
- A 0.9.0 pod that is created after the migration doesn't start: its `dora-migrate`
  refuses a database with a migration it doesn't know. 0.9.0 servers that already
  have their pod can restart. How to go back to 0.9.0 is in
  [deploy/README.md](../deploy/README.md#rolling-back-to-090).
- `dora-v6` doesn't start before the migration has run.
- A RELEASE that reaches a 0.9.0 server doesn't free an address that is reserved on
  `chaddr` without a class, on option 61 or on option 82. With option 82, a device
  that replaces the client on that port gets a pool address until the lease ends.
- A client that got its option 82 reservation from 0.9.0 can renew without the option
  only after it has got a lease through the relay agent from a new server. Until then
  it gets a NAK, as in 0.9.0.
- If you remove a reservation on `chaddr` without a class or on option 82, 0.9.0
  servers refuse its client until a new server has renewed the lease.
- Create a second reservation on another value of the same option only when all
  servers are replaced: 0.9.0 uses just one of them.
- A 0.9.0 server can't update or remove a DNS name whose DHCID record a new server
  has written for a client identifier with a DUID. It logs an error, and the name
  keeps its address.

---

## Prioritized roadmap

1. ~~**DHCPv6 stateful** — IA_NA/IA_PD allocation and the full lifecycle~~ —
   **done** (RFC 8415, `plugins/leases-v6`). See [rfc8415_plan.md](./rfc8415_plan.md).
2. ~~**Split the DHCPREQUEST handler by client state**~~ — **done** (RFC 2131
   §4.3.2, `plugins/leases`): INIT-REBOOT stays silent on unknown bindings and
   NAKs on the wrong network; RENEWING/REBINDING are classified.
3. ~~**Relax DHCPINFORM gating**~~ — **done** (RFC 2131 §4.3.5,
   `plugins/message-type`): authoritative servers answer INFORM regardless of
   pool coverage.
4. ~~**BOOTP 300-byte packet padding**~~ and ~~**Option Overload (52) /
   Maximum Message Size (57)**~~ — **done** (RFC 951 / 1542 / 2132,
   `encode_v4_response` in `dora-core`): responses are padded to 300 bytes, and
   options spill into `sname`/`file` to meet the client's opt 57, or without a
   relay agent the MTU.
5. **DHCPv6 follow-ups** — IA_TA and Reconfigure (both niche; likely won't-do
   unless a deployment needs them). ~~Neighbor-Solicitation DAD~~ — **done**
   (RFC 4861, `libs/icmp-ping` + `ip-manager`): prefers NS, falls back to echo.

---

## References

- [RFC 1542 — Clarifications and Extensions for BOOTP](https://datatracker.ietf.org/doc/html/rfc1542)
- [RFC 2131 — DHCP](https://datatracker.ietf.org/doc/html/rfc2131)
- [RFC 2132 — DHCP Options and BOOTP Vendor Extensions](https://datatracker.ietf.org/doc/html/rfc2132)
- [RFC 8415 — DHCPv6](https://datatracker.ietf.org/doc/html/rfc8415)
- [RFC 3736 — Stateless DHCPv6](https://www.rfc-editor.org/rfc/rfc3736.html)
- See the [README](../README.md#rfcs-implemented-in-dora) for the full list of referenced RFCs.
