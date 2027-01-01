# DDNS

We have added some early support for DDNS. Please report any issues you find.

[4701](https://www.rfc-editor.org/rfc/rfc4701) <- DHCID rdata
[4702](https://www.rfc-editor.org/rfc/rfc4702) <- Client FQDN option section 4 specifies "server behavior" based on fqdn flags
[4703](https://www.rfc-editor.org/rfc/rfc4703) <- specifies the DHCID RR record that must be included in the DNS update

It's worth looking at Kea's DDNS docs [here](https://kea.readthedocs.io/en/kea-2.0.0/arm/ddns.html#overview)

DDNS is configured in the `v4` section of the config. Upon receiving a client FQDN or hostname, dora searches the `forward` and `reverse` lists for the longest matching server. See [server selection](https://kea.readthedocs.io/en/kea-2.0.0/arm/ddns.html#dns-server-selection).

```yaml
v4:
    ddns:
        # send updates. If the ddns section header is defined, enable_updates defaults to true
        enable_updates: true
        # default false. whether to override the client update FQDN flags
        override_client_updates: false
        # default false. whether to override the no update FQDN flags
        override_no_updates: false
        # list of forward DNS servers
        forward:
           - name: "example.com."
             key: "key_foo" # optional, must match key name in tsig_keys
             ip: 192.168.3.111:53 # the port is required
        # reverse servers list
        reverse:
           - name: "168.192.in-addr.arpa."
             key: "key_foo" # optional
             ip: 192.168.3.111:53
        # map of tsig keys. DNS servers reference these by name
        tsig_keys:
            key_foo:
              algorithm: "hmac-sha512"
              data: "<keydata>" # base64
```

Use `hmac-sha512` or `hmac-sha384` for the TSIG key. `hmac-sha256` works too, for DNS servers that need it. The config also accepts `hmac-md5` and `hmac-sha1`, but dora can't sign with them: it logs a warning when it loads the config, every update fails with an error in the log, and the lease is granted without a DNS name. Without a `key`, updates are sent unsigned.

If a hostname option is received, it is concatenated with the domain name the client is told (option 15) to produce a fqdn, this fqdn is used for the DNS update. As in the reply, option 15 of a matching client class counts before that of the reservation, range or network. Without option 15, no name is registered for it. If the client also sends a client FQDN option, only that one counts, even if its name is empty; an empty name is not registered.

Clients choose these names, so dora only registers a name if:

- the host part consists of letters, digits and hyphens. Wildcards, underscores and escapes are refused;
- the host part is not one that other machines look up to find infrastructure: `wpad`, `isatap`, `autodiscover`, `autoconfig` or `localhost`;
- it is directly below that domain name (option 15), when one is configured. A client FQDN that is a bare host name is completed with that domain. Without option 15, a name must be fully qualified, and any domain with a matching `forward` server is accepted.

Client classes are evaluated for each message, so set option 15 only in classes that match on something the client itself sends every time. A class that matches on option 82 applies when a message comes through the relay agent, but not when the client renews directly: its name in DNS would change, or be removed, at the first renewal. A client that can claim a class gets a name in the domain of that class.

A refused client FQDN is answered with the "no update" flag (N=1, and O=1 if the client asked the server to update), and a warning is logged. The lease is granted either way.

Updates are sent in the background after the lease is committed, so a slow DNS server does not delay DHCP. Updates for one address are sent in order. If the DNS server falls too far behind, further updates are dropped with an error in the log until it catches up; the next lease or renewal sends them again.

dora remembers what it registered for each lease and removes those records when the client releases or declines the address, when the address goes to another client or the client's name changes, and after the lease ended in storage, which can be later than the end the client was told (checked at most once a minute, while the server handles DHCP requests). Records registered by a version of dora that did not remember them yet are left alone until the lease is renewed.

The forward record is sent first. If the DNS server refuses it, because the name belongs to another client (see [4703](https://www.rfc-editor.org/rfc/rfc4703#section-5.3)), neither is registered. The reverse record is sent without a forward one if:

- the client registers its forward record itself (S=0 in its option);
- no `forward` server matches the name. The client is still told that dora takes care of the forward record;
- the DNS server doesn't answer the forward update in time, or its answer isn't signed correctly.

## Names and clients

Clients with a reservation are registered like any other. BOOTP clients are not.

A name belongs to one client, which is recorded in a DHCID record next to it. The client counts as the same if its DUID is the same, or else its client identifier, or without one its hardware address. With `chaddr_only` only the hardware address counts:

- Many clients send a client identifier that contains a DUID ([4361](https://www.rfc-editor.org/rfc/rfc4361#section-6.1)). All interfaces of such a host share one DHCID. If they use the same name, its address is that of the interface that got or renewed its lease last.
- Machines cloned from one image can have the same DUID. If they also have the same host name, dora can't tell them apart, and each takes the name from the other when it renews. Give every machine its own DUID, or at least its own host name.
- dora 0.9.0 computed the DHCID of these clients from the whole client identifier. Such a record is replaced when the client next renews its lease on the same interface, or removed when the lease ends. Until then, another interface of the host is refused the name, as before.

This follows RFC 4701 and 4703, and is tested against a simulated DNS server, also with TSIG keys (HMAC-SHA-384 and HMAC-SHA-512). It has not been tested with a particular DNS server product.

There are a few config values that can change the behavior of the update. These options are similar to what is available in kea:

`enable_updates`: should we process the client FQDN option? true/false
`override_client_updates`: the client FQDN flag can have a flag telling the server that it wants to do the DNS update, setting this to true will _override_ that behavior and send back the relevant 'o' flag set to true. (see here: https://www.rfc-editor.org/rfc/rfc4702.html#section-4)
`override_no_updates`: client FQDN flags can have a 'no update' flag set, if `override_no_updates` is true, then we will do the update anyway and set the override flag on response.

The logic for client FQDN flag handling is largely in the `handle_flags` function, and was translated from [Keas flag handling](https://github.com/isc-projects/kea/blob/9c76b9a9e55b49ea407531b64783f6ec12546f42/src/lib/dhcpsrv/d2_client_mgr.cc#L115)

As for the content of the DNS updates themselves, here is an example of a forward update created by hickory-dns-client

![fwd_update](https://user-images.githubusercontent.com/1128302/210460131-97bcf7f1-09aa-4c82-807f-7d5eb19542d3.png)

The DHCID RR, with SHA-256 as that RFC requires, is created in accordance with [4701](https://www.rfc-editor.org/rfc/rfc4701#section-3.5).

Here's a reverse update:

![rev_ip](https://user-images.githubusercontent.com/1128302/210626264-c7a1ddbb-1ecd-43a7-ac54-0278a37de3cd.png)
