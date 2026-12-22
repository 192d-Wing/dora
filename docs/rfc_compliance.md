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
2. **A few §4.1 / §4.3 edge behaviors are simplified** — notably the broadcast
   flag on replies to DHCPREQUEST.

---

## DHCPv4 core — RFC 2131

| Feature | Status | Notes |
| --- | --- | --- |
| DHCPDISCOVER → DHCPOFFER | ✅ | `plugins/message-type`, `plugins/leases`. A client with a lease is offered the same address again and keeps the lease meanwhile (§4.3.1). A client holds one address per network: taking another releases the previous one |
| DHCPREQUEST → DHCPACK/DHCPNAK | ✅ | Classified by §4.3.2 client state (SELECTING / INIT-REBOOT / RENEWING / REBINDING) in `plugins/leases` |
| DHCPDECLINE (address probation) | ✅ | `Leases::decline`, IP put on probation for `probation_period` |
| DHCPRELEASE (no reply) | ✅ | `Leases::release` returns `NoResponse` |
| DHCPINFORM | ✅ | Authoritative networks answer with local config regardless of pool coverage; yiaddr 0, no lease time (§4.3.5) |
| Rapid Commit (option 80, RFC 4039) | ✅ | `rapid_commit` config flag; DISCOVER answered with ACK, for the full lease time |
| BOOTP (RFC 951 / 1542) | ✅ | Supported when `bootp_enable` is set (off by default); responses padded to the 300-byte minimum (`encode_v4_response`) |
| Address probing before OFFER (§3.1) | ✅ | ICMP ping / DAD via `libs/icmp-ping`, per-network `ping_check` |
| Lease time, T1/T2 (§4.4.5) | ✅ | T1 ≈ 0.5·lease, T2 ≈ 0.875·lease; honors requested lease time (opt 51) |
| Server identifier (opt 54) in OFFER/ACK/NAK | ✅ | Set in `message-type`; re-added on NAK |
| Response addressing (§4.1) | ✅ | All giaddr/ciaddr/broadcast/yiaddr cases + ARP injection in `MsgContext::resp_addr` |
| Renew/rebind lease-extension | ✅ | Renew threshold cache in `plugins/leases` |

### DHCPREQUEST client states (§4.3.2)

`MsgContext::request_state()` classifies each DHCPREQUEST from the server-id
(opt 54) and requested-ip (opt 50) options and `ciaddr`, and `Leases::request`
applies the per-state rules:

- **SELECTING** (server-id present) — commit the offered address, creating the
  lease when authoritative; NAK if it can't be honored.
- **INIT-REBOOT** (no server-id, opt 50, `ciaddr` 0) — verify a cached address:
  NAK only when the address is positively on the wrong network; **stay silent**
  when the client is unknown (RFC 2131 §4.3.2, for coexistence of
  non-communicating servers); never create a new lease.
- **RENEWING / REBINDING** (no server-id, `ciaddr` set) — extend the lease, or
  NAK/stay-silent per `authoritative`. The two are split best-effort on the
  datagram's destination and handled the same.

### Known deviations

#### Broadcast flag forced on DHCPREQUEST replies (§4.1)

The `message-type` plugin sets the broadcast flag on every non-relayed
DHCPREQUEST reply. The server is meant to *honor* the client's broadcast flag,
not set it. In practice `resp_addr` still unicasts to `ciaddr` when present, so
renewing clients are reached, but the reply carries a flag the client did not
request. Should be narrowed to the SELECTING/INIT-REBOOT case where the client
cannot yet receive unicast.

### DHCPINFORM (§4.3.5)

An `authoritative` network answers INFORM with the client's local configuration
regardless of pool coverage: options come from the range containing the client's
address if there is one, otherwise from class / interface-derived config. The
reply sets `yiaddr = 0` and never includes a lease time (opt 51). A
non-authoritative network still ignores INFORM (intentional, for coexistence).

---

## DHCPv4 options — RFC 2132 and extensions

| RFC | Feature | Status | Notes |
| --- | --- | --- | --- |
| 2132 | Standard options, Parameter Request List (opt 55) | ✅ | `populate_opts` honors the PRL |
| 2132 | Option Overload (opt 52) | ✅ | Incoming `sname`/`file` overload decoded (dhcproto); outgoing options spill into `sname`/`file` when needed (`encode_v4_response`) |
| 2132 | Maximum DHCP Message Size (opt 57) | ✅ | Response bounded by the client's opt 57, using option overload to fit (`encode_v4_response`) |
| 1497 | BOOTP vendor extensions | ✅ | |
| 3046 | Relay Agent Information (opt 82) echo | ✅ | Echoed into response in `populate_opts` |
| 3011 | Subnet Selection option | ✅ | `relay_subnet` |
| 3527 | Link Selection sub-option (precedence over 3011) | ✅ | `relay_subnet` |
| 4578 | Client System Architecture / PXE options | ✅ | Via option passthrough |
| 4093 / 6842 | Client Identifier echo | ✅ | `populate_opts` copies opt 61. Without option 61 the hardware address identifies the client; an option 61 of 6 bytes that isn't the sender's own hardware address is kept apart from those. Longer than 255 bytes: dropped |
| 5107 | Server Identifier Override sub-option | ✅ | `RespServerId` |

---

## DDNS — RFC 4701 / 4702 / 4703

| RFC | Feature | Status | Notes |
| --- | --- | --- | --- |
| 4701 | DHCID RR rdata | ✅ | `libs/ddns/src/dhcid.rs` |
| 4702 | Client FQDN option (opt 81), server behavior from flags | ✅ | `libs/ddns`; names a client may not have are answered with the N flag and not registered. Updates are sent after the reply, so the flags state intent (§4) |
| 4703 | DHCID conflict resolution in DNS updates | ✅ | `libs/ddns/src/update.rs`; the PTR record follows only a successful forward update (§5.4). Records are removed when the lease ends (§5.5): the address first, the DHCID once no address is left |

See [ddns.md](./ddns.md) for configuration and details.

---

## DHCPv6 — RFC 8415 / 3736

| Feature | Status | Notes |
| --- | --- | --- |
| Information-Request → Reply (stateless, RFC 3736) | ✅ | `message-type` v6 handler |
| Server DUID | ✅ | `libs/config/src/v6.rs`; a generated one is saved when the server starts |
| Client DUID length (§11.1) | ✅ | Longer than 130 bytes: dropped |
| ORO (option request) handling, client-id echo | ✅ | `MsgContext::<v6>::populate_opts` |
| Solicit → Advertise → Request → Reply | ✅ | `plugins/leases-v6` |
| IA_NA address assignment | ✅ | `plugins/leases-v6`; pools in v6 `ranges` |
| IA_PD prefix delegation | ✅ | `plugins/leases-v6`; pools in v6 `pd_pools` |
| Renew / Rebind | ✅ | extend-only; NoBinding when unknown |
| Confirm | ✅ | on-link check → Success / NotOnLink |
| Release / Decline (IA) | ✅ | Release frees; Decline → probation |
| Rapid Commit (option 14) | ✅ | v6 `rapid_commit` flag (default off) |
| Status Codes (option 13) | ✅ | NoAddrsAvail / NoPrefixAvail / NoBinding / NotOnLink |
| Duplicate Address Detection | ✅ | Neighbor Solicitation (RFC 4861) when a raw socket + interface are available, else ICMPv6 echo; per-network `ping_check` |
| RelayForw / RelayRepl (§19) | ✅ | `dora-core/server/relay.rs`; nested relays, link-address subnet select, Interface-ID echo |
| IA_TA (temporary addresses) | ❌ | rarely used; out of scope |
| Reconfigure | ❌ | requires Reconfigure Key auth; out of scope |

DHCPv6 is now **stateful**: IA_NA address assignment and IA_PD prefix delegation
with the full Solicit/Request/Renew/Rebind/Confirm/Release/Decline lifecycle
(RFC 8415), implemented in `plugins/leases-v6`, plus relay-agent support
(RelayForw/RelayRepl). IA_TA and Reconfigure remain unimplemented.

> Relay support depends on additions to the `usg-dhcproto` fork (a `RelayMessage`
> constructor and a raw-bytes Relay-Message option), wired via `[patch.crates-io]`
> to a local checkout until those land in a published release.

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
   `encode_v4_response` in `dora-core`): responses are padded to 300 bytes and,
   when the client advertises opt 57, options spill into `sname`/`file`.
5. **DHCPv6 follow-ups** — IA_TA and Reconfigure (both niche; likely won't-do
   unless a deployment needs them). ~~Neighbor-Solicitation DAD~~ — **done**
   (RFC 4861, `libs/icmp-ping` + `ip-manager`): prefers NS, falls back to echo.

---

## References

- [RFC 2131 — DHCP](https://datatracker.ietf.org/doc/html/rfc2131)
- [RFC 2132 — DHCP Options and BOOTP Vendor Extensions](https://datatracker.ietf.org/doc/html/rfc2132)
- [RFC 8415 — DHCPv6](https://datatracker.ietf.org/doc/html/rfc8415)
- [RFC 3736 — Stateless DHCPv6](https://www.rfc-editor.org/rfc/rfc3736.html)
- See the [README](../README.md#rfcs-implemented-in-dora) for the full list of referenced RFCs.
