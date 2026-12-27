//! `dora-relay` with DHCPv6 between real links: to dora's own servers, and to servers
//! that the test plays itself where every byte matters.
//!
//! See `common/relay_v6.rs` for the links. The tests need root and run themselves again
//! with sudo.
#[allow(dead_code)]
mod common;

use std::{
    net::Ipv6Addr,
    process::Command,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    thread,
    time::Duration,
};

use common::{
    env::DhcpServerEnv,
    relay::{
        NETNS, RelayProcess, Unprivileged, as_root, eventually, in_netns, largest_buffers, mac_in,
        output, run_relay, within_netns,
    },
    relay_v6::{
        CLIENTS, Datagram, ENDS, LINK_1, LINK_2, LinksV6, NESTED, UPSTREAM, Udp, add_link,
        configure, ip, other_server, port_rival, run_in,
    },
};
use dora_core::dhcproto::{
    Decodable, Decoder, Encodable,
    v6::{
        self, DhcpOption, DhcpOptions, IAAddr, IANA, IAPD, IAPrefix, MessageType as T, OptionCode,
        Status,
    },
};

/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
/// For what must not arrive. A slow machine can make such a check pass without reason,
/// but not fail.
const SHORT: Duration = Duration::from_millis(300);
/// the servers of `relay_v6_two_servers.yaml`
const SERVER_A: &str = "2001:db8::10";
const SERVER_B: &str = "2001:db8::11";
/// where the second one answers from
const SERVER_B_REPLIES: &str = "2001:db8::12";
const CLIENT_1: &str = "fe80::c1";
const CLIENT_2: &str = "fe80::c2";

/// What a client on a link sends, and gets back
struct Client {
    udp: Udp,
    addr: &'static str,
    duid: Vec<u8>,
}

impl Client {
    fn new(interface: &str, addr: &'static str, id: u8) -> Self {
        Self {
            udp: Udp::open(ENDS, interface, 546),
            addr,
            duid: vec![0, 3, 0, 1, 2, 0, 0, 0, 0, id],
        }
    }

    fn message(&self, kind: T, options: impl IntoIterator<Item = DhcpOption>) -> v6::Message {
        let mut msg = v6::Message::new(kind);
        msg.opts_mut()
            .insert(DhcpOption::ClientId(self.duid.clone()));
        for option in options {
            msg.opts_mut().insert(option);
        }
        msg
    }

    /// Send a message and wait for the answer. A client never knows that there is a
    /// relay agent.
    fn exchange(&self, msg: &v6::Message) -> v6::Message {
        self.udp
            .send(self.addr, CLIENTS, 547, &msg.to_vec().unwrap());
        let datagram = self
            .udp
            .receive(WAIT, |d| d.payload.get(1..4) == Some(&msg.xid()))
            .expect("an answer");
        assert_eq!(datagram.source_port, 547);
        assert!(datagram.source.is_unicast_link_local(), "{datagram:?}");
        assert_eq!(datagram.destination, ip(self.addr));
        v6::Message::decode(&mut Decoder::new(&datagram.payload)).unwrap()
    }
}

fn ia_na(addr: Option<Ipv6Addr>) -> DhcpOption {
    let mut opts = DhcpOptions::new();
    if let Some(addr) = addr {
        opts.insert(DhcpOption::IAAddr(IAAddr {
            addr,
            preferred_life: 0,
            valid_life: 0,
            opts: DhcpOptions::new(),
        }));
    }
    DhcpOption::IANA(IANA {
        id: 1,
        t1: 0,
        t2: 0,
        opts,
    })
}

fn ia_pd(prefix: Option<(Ipv6Addr, u8)>) -> DhcpOption {
    let mut opts = DhcpOptions::new();
    if let Some((prefix_ip, prefix_len)) = prefix {
        opts.insert(DhcpOption::IAPrefix(IAPrefix {
            preferred_lifetime: 0,
            valid_lifetime: 0,
            prefix_len,
            prefix_ip,
            opts: DhcpOptions::new(),
        }));
    }
    DhcpOption::IAPD(IAPD {
        id: 1,
        t1: 0,
        t2: 0,
        opts,
    })
}

fn address_in(msg: &v6::Message) -> Option<Ipv6Addr> {
    match msg.opts().get(OptionCode::IANA)? {
        DhcpOption::IANA(ia) => match ia.opts.get(OptionCode::IAAddr)? {
            DhcpOption::IAAddr(addr) => Some(addr.addr),
            _ => None,
        },
        _ => None,
    }
}

fn prefix_in(msg: &v6::Message) -> Option<(Ipv6Addr, u8)> {
    match msg.opts().get(OptionCode::IAPD)? {
        DhcpOption::IAPD(ia) => match ia.opts.get(OptionCode::IAPrefix)? {
            DhcpOption::IAPrefix(prefix) => Some((prefix.prefix_ip, prefix.prefix_len)),
            _ => None,
        },
        _ => None,
    }
}

fn status(msg: &v6::Message) -> Option<Status> {
    match msg.opts().get(OptionCode::StatusCode)? {
        DhcpOption::StatusCode(code) => Some(code.status),
        _ => None,
    }
}

/// Everything a client can ask for, in the network 2001:db8:`net`::/64: 8 messages.
fn client_lifecycle(srv: &DhcpServerEnv, client: &Client, net: u16) {
    // only options, without a lease
    let request = client.message(
        T::InformationRequest,
        [DhcpOption::ORO(v6::ORO {
            opts: vec![OptionCode::DomainNameServers],
        })],
    );
    let reply = client.exchange(&request);
    assert_eq!(reply.msg_type(), T::Reply);
    let dns = Ipv6Addr::new(0x2001, 0xdb8, net, 0, 0, 0, 0, 0x53);
    assert_eq!(
        reply.opts().get(OptionCode::DomainNameServers),
        Some(&DhcpOption::DomainNameServers(vec![dns])),
        "{reply}"
    );

    let solicit = client.message(T::Solicit, [ia_na(None), ia_pd(None)]);
    let advertise = client.exchange(&solicit);
    assert_eq!(advertise.msg_type(), T::Advertise);
    let addr = address_in(&advertise).expect("an address");
    let prefix = prefix_in(&advertise).expect("a prefix");
    // from the networks of this link
    assert_eq!(addr.segments()[..4], [0x2001, 0xdb8, net, 0]);
    assert_eq!(prefix.0.segments()[..3], [0x2001, 0xdb8, net << 8]);
    assert_eq!(prefix.1, 64);

    let server_id = advertise.opts().get(OptionCode::ServerId).unwrap().clone();
    let bindings = [ia_na(Some(addr)), ia_pd(Some(prefix))];
    let to_server = |kind| {
        let options = bindings.iter().cloned().chain([server_id.clone()]);
        client.exchange(&client.message(kind, options))
    };
    let leased = |ip: &str| {
        let list = srv.api_get(&format!("/v1/leases/v6?ip={ip}"));
        list.contains("\"state\":\"leased\"")
    };
    for kind in [T::Request, T::Renew] {
        let reply = to_server(kind);
        assert_eq!(reply.msg_type(), T::Reply);
        assert_eq!(address_in(&reply), Some(addr));
        assert_eq!(prefix_in(&reply), Some(prefix));
    }
    let (address, delegated) = (addr.to_string(), format!("{}/64", prefix.0));
    assert!(leased(&address) && leased(&delegated));

    // to all servers, so without a Server Identifier
    let rebind = client.exchange(&client.message(T::Rebind, bindings.clone()));
    assert_eq!(rebind.msg_type(), T::Reply);
    assert_eq!(address_in(&rebind), Some(addr));
    // whether the address fits the link: the server knows that from link-address only
    let confirm = |addr| status(&client.exchange(&client.message(T::Confirm, [ia_na(Some(addr))])));
    assert_eq!(confirm(addr), Some(Status::Success));
    assert_eq!(confirm(ip("2001:db8:ffff::1")), Some(Status::NotOnLink));

    let reply = to_server(T::Release);
    assert_eq!(status(&reply), Some(Status::Success));
    assert!(eventually(|| !leased(&address) && !leased(&delegated)));
}

/// T-e2e: every exchange of a client, on two links, with all that a server can be told
/// about it
fn all_exchanges(embedded: bool) {
    let links = LinksV6::new();
    let name = format!("relay_v6_e2e_{embedded}");
    let srv = DhcpServerEnv::start_v6_with_links(embedded, "relay_v6_server.yaml", &name, || {
        links.connect_servers()
    });
    let relay = RelayProcess::start("relay_v6_identity.yaml", &name);
    for (interface, addr, net) in [("relaycli1", CLIENT_1, 1), ("relaycli2", CLIENT_2, 2)] {
        let client = Client::new(interface, addr, net as u8);
        client_lifecycle(&srv, &client, net);
    }
    let log = relay.stop();
    for name in ["relayc1", "relayc2"] {
        let counters = format!("interface={name} requests=8 replies=8 send_errors=0 dropped=");
        assert!(log.contains(&counters), "{counters:?} not in\n{log}");
    }
}

#[test]
fn all_exchanges_postgres() {
    if as_root("all_exchanges_postgres") {
        all_exchanges(false);
    }
}

#[test]
fn all_exchanges_redb() {
    if as_root("all_exchanges_redb") {
        all_exchanges(true);
    }
}

/// The same through two relay agents: the server is told both links, and the network is
/// that of the client's one.
fn nested(embedded: bool) {
    let links = LinksV6::new();
    links.nested();
    let name = format!("relay_v6_nested_{embedded}");
    let srv = DhcpServerEnv::start_v6_with_links(embedded, "relay_v6_server.yaml", &name, || {
        links.connect_servers()
    });
    let outer = RelayProcess::start("relay_v6_outer.yaml", &name);
    let inner = RelayProcess::start_in(NESTED, "relay_v6_inner.yaml", &format!("{name}_inner"));
    client_lifecycle(&srv, &Client::new("nestcli", "fe80::c3", 9), 9);
    for (relay, interface) in [(outer, "relayc1"), (inner, "nestc")] {
        let log = relay.stop();
        let counters = format!("interface={interface} requests=8 replies=8 send_errors=0");
        assert!(log.contains(&counters), "{counters:?} not in\n{log}");
        assert!(!log.contains("dropped a message"), "{log}");
    }
}

#[test]
fn nested_postgres() {
    if as_root("nested_postgres") {
        nested(false);
    }
}

#[test]
fn nested_redb() {
    if as_root("nested_redb") {
        nested(true);
    }
}

fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

/// A Relay-forward (12) or Relay-reply (13) with an Interface-Id and a message.
fn relay_message(kind: u8, hops: u8, link: &str, peer: &str, id: &[u8], msg: &[u8]) -> Vec<u8> {
    let (link, peer) = (ip(link).octets(), ip(peer).octets());
    [
        &[kind, hops][..],
        &link,
        &peer,
        &option(18, id),
        &option(9, msg),
    ]
    .concat()
}

/// A message no codec would write: an unknown type, and options that go past the end
const ODD: &[u8] = &[200, 1, 2, 3, 0, 1, 0xff, 0xff, 7];

/// T-v6-1 to T-v6-4: what is on the wire, on both sides
#[test]
fn bytes_and_addresses_v6() {
    if !as_root("bytes_and_addresses_v6") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[SERVER_A, SERVER_B, SERVER_B_REPLIES, "2001:db8::13"]);
    let mut relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_bytes");
    let client = Udp::open(ENDS, "relaycli1", 546);
    let downstream = Udp::open(ENDS, "relaycli1", 547);
    let other_link = Udp::open(ENDS, "relaycli2", 546);
    run_in(ENDS, "ip -6 addr add 2001:db8:1::77/64 dev relaycli1 nodad");

    let relayed = |expected: &[u8]| {
        for server in [SERVER_A, SERVER_B] {
            let datagram = servers.receive(WAIT, |_| true).expect("the request");
            assert_eq!(datagram.source, ip(UPSTREAM));
            assert_eq!(datagram.source_port, 547);
            assert_eq!(datagram.destination, ip(server));
            assert_eq!(datagram.payload, expected);
        }
    };
    let answered = |udp: &Udp, source: &str, to: &str, payload: &[u8]| {
        let datagram = udp.receive(WAIT, |_| true).expect("the reply");
        assert_eq!((datagram.source, datagram.source_port), (ip(source), 547));
        assert_eq!(datagram.destination, ip(to));
        assert_eq!(datagram.payload, payload);
    };
    let reply = |peer, msg: &[u8]| relay_message(13, 0, LINK_1, peer, b"relayc1", msg);

    // a client, to the multicast address and to our own one
    for to in [CLIENTS, "fe80::1"] {
        client.send(CLIENT_1, to, 547, ODD);
        relayed(&relay_message(12, 0, LINK_1, CLIENT_1, b"relayc1", ODD));
    }
    other_link.send(CLIENT_2, CLIENTS, 547, ODD);
    relayed(&relay_message(12, 0, LINK_2, CLIENT_2, &[0xff, 0], ODD));
    // a relay agent with a global address, and one without (RFC 6221)
    let forward = relay_message(12, 3, "2001:db8:9::1", "fe80::9", b"x", ODD);
    downstream.send("2001:db8:1::77", LINK_1, 547, &forward);
    relayed(&relay_message(
        12,
        4,
        "::",
        "2001:db8:1::77",
        b"relayc1",
        &forward,
    ));
    downstream.send(CLIENT_1, CLIENTS, 547, &forward);
    relayed(&relay_message(
        12, 4, LINK_1, CLIENT_1, b"relayc1", &forward,
    ));

    // and back, from any port
    for (source, port) in [(SERVER_A, 547), (SERVER_B_REPLIES, 547), (SERVER_A, 50_000)] {
        let server = (port != 547).then(|| Udp::open(ENDS, "relaysrv", port));
        let server = server.as_ref().unwrap_or(&servers);
        server.send(source, UPSTREAM, 547, &reply(CLIENT_1, ODD));
        answered(&client, "fe80::1", CLIENT_1, ODD);
    }
    let inner = relay_message(13, 3, "2001:db8:9::1", "fe80::9", b"x", ODD);
    servers.send(SERVER_A, UPSTREAM, 547, &reply("2001:db8:1::77", &inner));
    answered(&downstream, LINK_1, "2001:db8:1::77", &inner);
    servers.send(SERVER_A, UPSTREAM, 547, &reply(CLIENT_1, &inner));
    answered(&downstream, "fe80::1", CLIENT_1, &inner);
    // Interface-Id decides
    let to_other = relay_message(13, 0, LINK_1, CLIENT_2, &[0xff, 0], ODD);
    servers.send(SERVER_A, UPSTREAM, 547, &to_other);
    answered(&other_link, "fe80::1", CLIENT_2, ODD);

    // from an address that is no server's, also that of the second server, which isn't
    // in its `reply_from`
    for source in ["2001:db8::13", SERVER_B, "fe80::f"] {
        let to = if source == "fe80::f" {
            "fe80::2"
        } else {
            UPSTREAM
        };
        servers.send(source, to, 547, &reply(CLIENT_1, ODD));
    }
    // for an interface that isn't ours, and not a reply at all
    let foreign = relay_message(13, 0, LINK_1, CLIENT_1, b"relayc9", ODD);
    servers.send(SERVER_A, UPSTREAM, 547, &foreign);
    servers.send(SERVER_A, UPSTREAM, 547, ODD);
    // from a client link, with the address of a server too
    run_in(
        ENDS,
        &format!("ip -6 addr add {SERVER_A}/128 dev relaycli2 nodad"),
    );
    run_in(ENDS, "ip -6 route add 2001:db8:2::/64 dev relaycli2");
    other_link.send(CLIENT_2, "fe80::1", 547, &reply(CLIENT_1, ODD));
    other_link.send(SERVER_A, LINK_2, 547, &reply(CLIENT_1, ODD));
    // relayed before, on a link without relay agents
    other_link.send(CLIENT_2, CLIENTS, 547, &forward);
    assert_eq!(client.receive(SHORT, |_| true), None);
    assert_eq!(servers.receive(SHORT, |_| true), None);
    assert_eq!(downstream.receive(SHORT, |_| true), None);

    relay.wait_for_drops(8);
    let log = relay.stop();
    for counters in [
        "interface=relayc1 requests=4 replies=5 send_errors=0 dropped=",
        "interface=relayc2 requests=1 replies=1 send_errors=0 \
         dropped=reply_from_client_link=2 already_relayed=1",
        "interface=relayup requests=0 replies=0 send_errors=0 \
         dropped=unknown_server=3 bad_message_type=1 unknown_link=1",
    ] {
        assert!(log.contains(counters), "{counters:?} not in\n{log}");
    }
}

/// RFC 9915 §19: without a configured server, messages go to ff05::1:3 with a hop limit
/// of 8. The server answers from its link-local address here.
#[test]
fn multicast_to_the_servers() {
    if !as_root("multicast_to_the_servers") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[]);
    servers.join("ff05::1:3");
    let relay = RelayProcess::start("relay_v6_multicast.yaml", "relay_v6_multicast");
    let client = Udp::open(ENDS, "relaycli1", 546);
    client.send(CLIENT_1, CLIENTS, 547, ODD);
    let datagram = servers.receive(WAIT, |_| true).expect("the request");
    let expected = Datagram {
        source: ip(UPSTREAM),
        source_port: 547,
        destination: ip("ff05::1:3"),
        hop_limit: 8,
        payload: relay_message(12, 0, LINK_1, CLIENT_1, b"relayc1", ODD),
    };
    assert_eq!(datagram, expected);
    let reply = relay_message(13, 0, "::", CLIENT_1, b"relayc1", ODD);
    servers.send("fe80::f", "fe80::2", 547, &reply);
    assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, ODD);
    let log = relay.stop();
    assert!(log.contains("servers=[ff05::1:3]"), "{log}");
}

/// An address that is gone isn't replaced by another one. Interfaces that come back are
/// served again, whatever happened to them, and whatever index they have. That needs no
/// more rights than the start.
#[test]
fn interfaces_come_back() {
    if !as_root("interfaces_come_back") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[SERVER_A, SERVER_B]);
    let user = Unprivileged::new("relay_v6_two_servers.yaml");
    let mut relay = RelayProcess::spawn(user.command("net_bind_service"), "relay_v6_changes");
    let relayed = |addr: &str| {
        let client = Udp::open(ENDS, "relaycli1", 546);
        client.send(addr, CLIENTS, 547, ODD);
        for _ in [SERVER_A, SERVER_B] {
            let datagram = servers.receive(WAIT, |_| true).expect("the request");
            let expected = relay_message(12, 0, LINK_1, addr, b"relayc1", ODD);
            assert_eq!(datagram.payload, expected);
        }
        let reply = relay_message(13, 0, "::", addr, b"relayc1", ODD);
        servers.send(SERVER_A, UPSTREAM, 547, &reply);
        let reply = client.receive(WAIT, |_| true).expect("the reply");
        assert_eq!(reply.source, ip("fe80::1"));
    };
    relayed(CLIENT_1);
    let (gone, back) = ("not relaying: the interface", "relaying DHCPv6");

    // only the address
    in_netns("ip -6 addr add 2001:db8:1::2/64 dev relayc1 nodad");
    in_netns("ip -6 addr del 2001:db8:1::1/64 dev relayc1");
    relay.wait_for_count(gone, 1);
    Udp::open(ENDS, "relaycli1", 546).send(CLIENT_1, CLIENTS, 547, ODD);
    assert_eq!(servers.receive(SHORT, |_| true), None);
    in_netns("ip -6 addr add 2001:db8:1::1/64 dev relayc1 nodad");
    // both links at the start, and this one again
    relay.wait_for_count(back, 3);
    relayed(CLIENT_1);

    // Without IPv6 for a moment: below an MTU of 1280 there is none, and the kernel ends
    // the membership in ff02::1:2, but doesn't tell the socket.
    in_netns("ip link set relayc1 mtu 1000");
    relay.wait_for_count(gone, 2);
    in_netns("ip link set relayc1 mtu 1500");
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    relay.wait_for_count(back, 4);
    relayed(CLIENT_1);

    // a new interface with another index, then one with the index of the last
    let index = || -> u32 {
        in_netns("cat /sys/class/net/relayc1/ifindex")
            .trim()
            .parse()
            .unwrap()
    };
    let first = index();
    for (round, new) in [first + 1000, first + 1000].into_iter().enumerate() {
        run_in(ENDS, "ip link del relaycli1");
        if round == 0 {
            relay.wait_for_count(gone, 3);
        }
        // in the second round perhaps before the relay agent looked
        in_netns(&format!(
            "ip link add relayc1 index {new} type veth peer name relaycli1 netns {ENDS}"
        ));
        assert_eq!(index(), new);
        configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
        configure(ENDS, "relaycli1", &["fe80::c1/64"]);
        relay.wait_for_count(back, 5);
        let joined = || {
            let groups = in_netns("ip -6 maddr show dev relayc1");
            groups.contains("ff02::1:2")
        };
        assert!(eventually(joined));
        relayed(CLIENT_1);
    }
    let log = relay.stop();
    // only while the interface had no IPv6
    assert_eq!(log.matches("can't join").count(), 1, "{log}");

    // and the upstream interface
    let mut relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_upstream");
    drop(servers);
    run_in(ENDS, "ip link del relaysrv");
    relay.wait_for_log("upstream interface is gone");
    add_link((ENDS, "relaysrv"), (NETNS, "relayup"));
    configure(ENDS, "relaysrv", &["fe80::f/64"]);
    configure(NETNS, "relayup", &["2001:db8::2/64", "fe80::2/64"]);
    // at the start, and again
    relay.wait_for_count("accepting replies of servers", 2);
    let servers = links.fake_servers(&[SERVER_A, SERVER_B]);
    Udp::open(ENDS, "relaycli1", 546).send(CLIENT_1, CLIENTS, 547, ODD);
    assert!(servers.receive(WAIT, |_| true).is_some());
    relay.stop();
}

/// A DHCPv6 server on this host has the port, even if it shares it or has it for one
/// address only: the relay agent must not start and get some of the messages. The
/// sockets of the relay agent share the port among themselves, and with nobody else.
#[test]
fn server_on_the_same_host_v6() {
    if !as_root("server_on_the_same_host_v6") {
        return;
    }
    let _links = LinksV6::new();
    let addresses = ["::", LINK_1, "::1"];
    for addr in addresses {
        for (shared, v6_only) in [(false, false), (true, false), (true, true)] {
            let socket = other_server(addr, shared, v6_only).unwrap();
            let (status, out) = run_relay("relay_v6.yaml", &[]);
            assert_eq!(status.code(), Some(1), "{addr}: {out}");
            assert!(out.contains("UDP port 547"), "{addr}: {out}");
            // `--check` opens no socket
            let (status, out) = run_relay("relay_v6.yaml", &["--check"]);
            assert!(status.success(), "{out}");
            drop(socket);
        }
    }
    let relay = RelayProcess::start("relay_v6.yaml", "relay_v6_same_host");
    for addr in addresses {
        for (shared, v6_only) in [(false, true), (true, false), (true, true)] {
            let result = other_server(addr, shared, v6_only);
            assert_eq!(result.err(), Some(nix::errno::Errno::EADDRINUSE), "{addr}");
        }
    }
    // IPv4 is none of its business
    within_netns(|| std::net::UdpSocket::bind("0.0.0.0:547").map(drop)).unwrap();
    let (status, out) = run_relay("relay_v6.yaml", &[]);
    assert_eq!(status.code(), Some(1), "{out}");
    relay.stop();
}

/// Replies leave on the link of the client or not at all, wherever a route leads: a server,
/// or who can pass for one, chooses the peer address.
#[test]
fn replies_stay_on_the_link() {
    if !as_root("replies_stay_on_the_link") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[SERVER_A]);
    // on another client link, on the link of the servers, and behind the default route
    let elsewhere = [
        ("relaycli2", "2001:db8:2::99", "relayc2", LINK_2),
        ("relaysrv", "2001:db8::99", "relayup", UPSTREAM),
        ("relaysrv", "2001:db8:ffff::7", "relayup", UPSTREAM),
    ];
    for (end, addr, ..) in elsewhere {
        run_in(ENDS, &format!("ip -6 addr add {addr}/128 dev {end} nodad"));
    }
    for (net, end) in [
        ("2001:db8:2::/64", "relaycli2"),
        ("2001:db8:1::/64", "relaycli1"),
    ] {
        run_in(ENDS, &format!("ip -6 route add {net} dev {end}"));
    }
    in_netns("ip -6 route add default via fe80::f dev relayup");
    // a relay agent behind another router on the client link
    run_in(
        ENDS,
        "ip -6 addr add 2001:db8:7::77/128 dev relaycli1 nodad",
    );
    in_netns("ip -6 route add 2001:db8:7::/64 via fe80::c1 dev relayc1");

    let ends = [("relaycli2", 546), ("relaysrv", 546), ("relaycli2", 547)]
        .map(|(name, port)| Udp::open(ENDS, name, port));
    // They are reachable, only not from the client link.
    for (end, addr, interface, source) in elsewhere {
        Udp::open(NETNS, interface, 5000).send(source, addr, 546, ODD);
        let udp = &ends[usize::from(end == "relaysrv")];
        let datagram = udp.receive(WAIT, |_| true).expect("the route works");
        assert_eq!(datagram.destination, ip(addr));
    }

    let relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_off_link");
    let client = Udp::open(ENDS, "relaycli1", 546);
    let downstream = Udp::open(ENDS, "relaycli1", 547);
    let inner = relay_message(13, 0, "::", "fe80::9", b"x", ODD);
    for forwarding in [0, 1] {
        in_netns(&format!(
            "sysctl -qw net.ipv6.conf.all.forwarding={forwarding}"
        ));
        for (_, addr, ..) in elsewhere {
            for msg in [ODD, &inner] {
                let reply = relay_message(13, 0, "::", addr, b"relayc1", msg);
                servers.send(SERVER_A, UPSTREAM, 547, &reply);
            }
        }
        // these are sent after them, so nothing of them is still on its way
        let reply = relay_message(13, 0, "::", CLIENT_1, b"relayc1", ODD);
        servers.send(SERVER_A, UPSTREAM, 547, &reply);
        assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, ODD);
        let reply = relay_message(13, 0, "::", "2001:db8:7::77", b"relayc1", &inner);
        servers.send(SERVER_A, UPSTREAM, 547, &reply);
        let datagram = downstream.receive(WAIT, |_| true).expect("the reply");
        assert_eq!(datagram.destination, ip("2001:db8:7::77"));
        assert_eq!(
            (datagram.source, datagram.payload),
            (ip(LINK_1), inner.clone())
        );
        for udp in ends.iter().chain([&servers]) {
            assert_eq!(udp.receive(SHORT, |_| true), None, "{forwarding}");
        }
    }
    let log = relay.stop();
    let counters = "interface=relayc1 requests=0 replies=4 send_errors=12 dropped=";
    assert!(log.contains(counters), "{log}");
}

/// What must not come from a client link, and what must not come by unicast (RFC 9915
/// §16). A client may have the link-local address that this host has on another link.
#[test]
fn messages_that_clients_do_not_send() {
    if !as_root("messages_that_clients_do_not_send") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[SERVER_A]);
    run_in(ENDS, "ip -6 addr add 2001:db8:1::77/64 dev relaycli1 nodad");
    run_in(ENDS, "ip -6 addr add fe80::2/64 dev relaycli1 nodad");
    let mut relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_not_sent");
    let client = Udp::open(ENDS, "relaycli1", 546);
    let other_link = Udp::open(ENDS, "relaycli2", 546);
    for kind in [2, 7, 10, 15, 19] {
        client.send(CLIENT_1, CLIENTS, 547, &[kind, 1, 2, 3]);
    }
    for (source, to) in [(CLIENT_1, "fe80::1"), ("2001:db8:1::77", LINK_1)] {
        client.send(source, to, 547, &[3, 1, 2, 3]);
    }
    // Leasequery, on a link without relay agents
    other_link.send(CLIENT_2, CLIENTS, 547, &[14, 1, 2, 3]);
    relay.wait_for_drops(8);

    // relayup has fe80::2 too
    let solicit = [1, 1, 2, 3];
    client.send("fe80::2", CLIENTS, 547, &solicit);
    let to_a = |d: &Datagram| d.destination == ip(SERVER_A);
    // the first one, so none of the others was relayed
    let request = servers.receive(WAIT, to_a).expect("the request");
    let expected = relay_message(12, 0, LINK_1, "fe80::2", b"relayc1", &solicit);
    assert_eq!(request.payload, expected);
    let reply = relay_message(13, 0, LINK_1, "fe80::2", b"relayc1", &[2, 1, 2, 3]);
    servers.send(SERVER_A, UPSTREAM, 547, &reply);
    let datagram = client.receive(WAIT, |_| true).expect("the reply");
    assert_eq!(datagram.payload, [2, 1, 2, 3]);
    assert_eq!(datagram.destination, ip("fe80::2"));
    let log = relay.stop();
    for counters in [
        "reply_from_client_link=5 unicast_from_client=2",
        "untrusted_leasequery=1",
    ] {
        assert!(log.contains(counters), "{counters:?} not in\n{log}");
    }
}

/// To open a socket for a link that returned, the relay agent shares port 547 for a
/// moment. Processes that try all the time to open it get in then only if they are of the
/// same user, and in that case the relay agent doesn't go on beside them.
#[test]
fn nobody_joins_the_port() {
    if !as_root("nobody_joins_the_port") {
        return;
    }
    // The port is shared for some microseconds. On one CPU nobody else runs then, so the
    // first half would prove nothing, and the second one wait in vain.
    if thread::available_parallelism().unwrap().get() < 2 {
        eprintln!("skipped: needs two CPUs");
        return;
    }
    const NOBODY: u32 = Unprivileged::UID;
    let links = LinksV6::new();
    in_netns("ip addr add 198.51.100.1/24 dev relayc1");
    in_netns("ip addr add 192.0.2.2/24 dev relayup");
    in_netns("ip -6 addr add 2001:db8::3/64 dev relayup nodad");
    let new_link = || {
        run_in(ENDS, "ip link del relaycli1");
        add_link((ENDS, "relaycli1"), (NETNS, "relayc1"));
        configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
        configure(ENDS, "relaycli1", &["fe80::c1/64"]);
        in_netns("ip addr add 198.51.100.1/24 dev relayc1");
    };
    let servers = links.fake_servers(&[SERVER_A]);
    let to_a = |d: &Datagram| d.destination == ip(SERVER_A);
    let relayed = || {
        let client = Udp::open(ENDS, "relaycli1", 546);
        client.send(CLIENT_1, CLIENTS, 547, ODD);
        assert!(servers.receive(WAIT, to_a).is_some());
        let reply = relay_message(13, 0, "::", CLIENT_1, b"relayc1", ODD);
        servers.send(SERVER_A, "2001:db8::3", 547, &reply);
        assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, ODD);
    };
    // The sockets for the links, as the kernel lists them: a new link, a new number.
    let sockets = || in_netns("ss -Huanle sport = :547");

    // Others: with SO_REUSEADDR, or with everything as another user.
    let relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_rivals");
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let done = &done;
        let rivals = [
            scope.spawn(|| port_rival(true, false, 0, done)),
            scope.spawn(|| port_rival(true, true, NOBODY, done)),
        ];
        for _ in 0..2 {
            let before = sockets();
            new_link();
            let changed = eventually(|| {
                let now = sockets();
                now.lines().count() == 3 && now != before
            });
            if !changed {
                done.store(true, Relaxed);
            }
            assert!(changed, "{before}\n{}", relay.log());
        }
        done.store(true, Relaxed);
        for rival in rivals {
            assert!(rival.join().unwrap().is_none());
        }
    });
    assert!(eventually(
        || in_netns("ip -6 maddr show dev relayc1").contains("ff02::1:2")
    ));
    relayed();
    relay.stop();

    // The same user. Whether it hits the moment is chance, so there are some rounds.
    // Alone, the relay agent ends. Beside DHCPv4 it closes its sockets, and opens new ones
    // when the other process is gone.
    for config in ["relay_v6.yaml", "relay_both.yaml"] {
        let name = format!("relay_v6_rival_{config}");
        let mut relay = RelayProcess::start(config, &name);
        let done = AtomicBool::new(false);
        let rival = thread::scope(|scope| {
            let rival = scope.spawn(|| port_rival(false, true, 0, &done));
            for _ in 0..10 {
                new_link();
                if eventually(|| rival.is_finished()) {
                    break;
                }
            }
            done.store(true, Relaxed);
            rival.join().unwrap()
        });
        let rival = rival.expect("the port, in one of the rounds");
        let refused = "another process opened the port";
        if config == "relay_v6.yaml" {
            let log = relay.wait_for_failure();
            assert!(log.contains(refused), "{log}");
            continue;
        }
        relay.wait_for_log(refused);
        assert_eq!(sockets().lines().count(), 1, "{}", relay.log());
        drop(rival);
        assert!(
            eventually(|| sockets().lines().count() == 2),
            "{}",
            relay.log()
        );
        assert!(eventually(
            || in_netns("ip -6 maddr show dev relayc1").contains("ff02::1:2")
        ));
        relayed();
        relay.stop();
    }
}

/// Each protocol has its own sockets, limits and counters, and only DHCPv4 with
/// `unicast` needs CAP_NET_RAW.
#[test]
fn both_protocols() {
    if !as_root("both_protocols") {
        return;
    }
    let links = LinksV6::new();
    in_netns("ip addr add 198.51.100.1/24 dev relayc1");
    in_netns("ip addr add 192.0.2.2/24 dev relayup");
    // `source_address` is ::3. By itself the kernel takes the first or the last one.
    for addr in ["2001:db8::3", "2001:db8::4"] {
        in_netns(&format!("ip -6 addr add {addr}/64 dev relayup nodad"));
    }
    let ports = || {
        let sockets = in_netns("ss -Huanl");
        [":67 ", ":547 "].map(|port| sockets.matches(port).count())
    };

    // one of the two alone; with IPv6 a socket for each client link too
    let user = Unprivileged::new("relay_v6.yaml");
    let relay = RelayProcess::spawn(user.command("net_bind_service"), "relay_v6_alone");
    assert_eq!(ports(), [0, 3]);
    relay.stop();
    let (status, out) = output(user.command(""));
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(out.contains("CAP_NET_BIND_SERVICE"), "{out}");
    drop(user);

    let servers = links.fake_servers(&[SERVER_A]);
    let relay = RelayProcess::start("relay_both.yaml", "relay_both");
    assert_eq!(ports(), [1, 2]);
    // more DHCPv4 than the limit, which leaves the one of DHCPv6 as it is
    run_in(ENDS, "ip addr add 198.51.100.77/24 dev relaycli1");
    let discover = [&[1, 1, 6, 0][..], &[0; 296]].concat();
    within_ends(|| {
        let v4 = std::net::UdpSocket::bind("198.51.100.77:68").unwrap();
        for _ in 0..50 {
            v4.send_to(&discover, "198.51.100.1:67").unwrap();
        }
    });
    assert!(eventually(
        || relay.log().matches("rate_limited").count() >= 40
    ));
    let client = Udp::open(ENDS, "relaycli1", 546);
    for _ in 0..5 {
        client.send(CLIENT_1, CLIENTS, 547, ODD);
        let datagram = servers.receive(WAIT, |_| true).expect("the request");
        assert_eq!(datagram.source, ip("2001:db8::3"));
    }
    let log = relay.stop();
    let counters = "DHCPv6 counters interface=relayc1 requests=5 replies=0 send_errors=0 dropped=";
    assert!(log.contains(counters), "{log}");
    assert!(
        log.contains("DHCPv4 counters interface=relayc1 requests="),
        "{log}"
    );

    // if one port is taken, neither is served
    let socket = other_server("::", false, true).unwrap();
    let (status, out) = run_relay("relay_both.yaml", &[]);
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(out.contains("UDP port 547"), "{out}");
    drop(socket);
    let socket = within_netns(|| std::net::UdpSocket::bind("0.0.0.0:67").unwrap());
    let (status, out) = run_relay("relay_both.yaml", &[]);
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(out.contains("UDP port 67"), "{out}");
    drop(socket);
}

fn within_ends<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    common::relay::within(ENDS, f)
}

/// DHCPv4 alone doesn't notice whether the host has IPv6 at all.
#[test]
fn only_v4_without_ipv6() {
    if !as_root("only_v4_without_ipv6") {
        return;
    }
    let _links = LinksV6::new();
    for (addr, name) in [
        ("198.51.100.1/24", "relayc1"),
        ("203.0.113.1/24", "relayc2"),
        ("192.0.2.2/24", "relayup"),
    ] {
        in_netns(&format!("ip addr add {addr} dev {name}"));
    }
    in_netns("sysctl -qw net.ipv6.conf.all.disable_ipv6=1");
    let relay = RelayProcess::start("relay_v4.yaml", "relay_v4_without_ipv6");
    let sockets = in_netns("ss -Huanl");
    assert!(
        sockets.contains(":67 ") && !sockets.contains(":547 "),
        "{sockets}"
    );
    relay.stop();
    let (status, out) = run_relay("relay_v6.yaml", &[]);
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(
        out.contains("client_interfaces[0].v6.link_address: "),
        "{out}"
    );
}

/// Clients that don't exist, and servers whose next hop is dead, take nothing from the
/// others, however many messages for them wait in the kernel.
#[test]
fn unreachable_peers_under_load() {
    const MESSAGES: u32 = 100;
    if !as_root("unreachable_peers_under_load") {
        return;
    }
    if largest_buffers().0 < 3 * 212_992 {
        eprintln!("skipped: net.core.wmem_max is too low for three servers");
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&[SERVER_A]);
    let relay = RelayProcess::start("relay_v6_dead_servers.yaml", "relay_v6_dead");
    let client = Udp::open(ENDS, "relaycli2", 546);

    let done = AtomicBool::new(false);
    let (mut requests, mut replies) = (0, 0);
    thread::scope(|scope| {
        scope.spawn(|| {
            let load = Udp::open(ENDS, "relaycli1", 546);
            let mut peer = 0;
            // at most 900 per second in both directions, each reply for another client
            while !done.load(Relaxed) {
                for _ in 0..9 {
                    load.send(CLIENT_1, CLIENTS, 547, &[1; 1000]);
                    // The kernel has 1024 entries for neighbours by default, and all namespaces
                    // share them (net.ipv6.neigh.default.gc_thresh3): stay far below that.
                    // These alone fill a send buffer already.
                    peer = (peer + 1) % 400;
                    let nobody = format!("fe80::dead:{peer:x}");
                    let reply = relay_message(13, 0, "::", &nobody, b"relayc1", &[7; 1000]);
                    server.send(SERVER_A, UPSTREAM, 547, &reply);
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        // The kernel gives up on a next hop after 3 seconds and starts again; this takes
        // longer.
        thread::sleep(Duration::from_secs(1));
        for xid in 0..MESSAGES {
            let msg = [&[1], &xid.to_be_bytes()[1..]].concat();
            let ours = |d: &Datagram| d.payload.ends_with(&msg);
            let wait = |arrived| if xid - arrived < 3 { WAIT } else { SHORT };
            client.send(CLIENT_2, CLIENTS, 547, &msg);
            requests += u32::from(server.receive(wait(requests), ours).is_some());
            let reply = relay_message(13, 0, "::", CLIENT_2, b"relayc2", &msg);
            server.send(SERVER_A, UPSTREAM, 547, &reply);
            replies += u32::from(client.receive(wait(replies), ours).is_some());
            thread::sleep(Duration::from_millis(40));
        }
        done.store(true, Relaxed);
    });
    let log = relay.stop();
    let counters: Vec<_> = log
        .lines()
        .filter(|line| line.contains("counters"))
        .collect();
    assert_eq!((requests, replies), (MESSAGES, MESSAGES), "{counters:#?}");
    // Not a word about servers. That some of the made-up clients can't be sent to is
    // right, and is logged once.
    assert!(!log.contains("can't send to the server"), "{counters:#?}");
    assert!(
        log.matches("can't send to a client").count() <= 1,
        "{counters:#?}"
    );
}

/// Messages above the MTU are fragmented in both directions, up to what UDP can carry.
#[test]
fn large_messages() {
    if !as_root("large_messages") {
        return;
    }
    let links = LinksV6::new();
    let server = links.fake_servers(&["2001:db8::1"]);
    let mut relay = RelayProcess::start("relay_v6.yaml", "relay_v6_large");
    let client = Udp::open(ENDS, "relaycli1", 546);
    // without the 34 bytes of the header and those of the two options
    let max = 65_527 - 34 - 4 - "relayc1".len() - 4;
    for len in [1400, 1500, 9000, max] {
        let msg: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
        client.send(CLIENT_1, CLIENTS, 547, &msg);
        let datagram = server.receive(WAIT, |_| true).expect("the request");
        let expected = relay_message(12, 0, LINK_1, CLIENT_1, b"relayc1", &msg);
        assert!(datagram.payload == expected, "{len}");
        let reply = relay_message(13, 0, LINK_1, CLIENT_1, b"relayc1", &msg);
        server.send("2001:db8::1", UPSTREAM, 547, &reply);
        let datagram = client.receive(WAIT, |_| true).expect("the reply");
        assert!(datagram.payload == msg, "{len}");
    }
    client.send(CLIENT_1, CLIENTS, 547, &vec![1; max + 1]);
    client.send(CLIENT_1, CLIENTS, 547, &[1, 2, 3]);
    relay.wait_for_drops(2);
    let log = relay.stop();
    let counters = "requests=4 replies=4 send_errors=0 dropped=too_short=1 too_large=1";
    assert!(log.contains(counters), "{log}");
}

/// T-v6-6: without a configured server, `dora-v6` is found by ff05::1:3.
///
/// T-v6-3: behind an LDRA as in RFC 6221 §7.2. It has no address of its own, so its
/// Relay-forward has the client's source address and link-address 0. The server finds
/// the network by the link-address of the relay agent.
#[test]
fn multicast_and_ldra_with_dora() {
    if !as_root("multicast_and_ldra_with_dora") {
        return;
    }
    let links = LinksV6::new();
    let name = "relay_v6_multicast_dora";
    let srv = DhcpServerEnv::start_v6_with_links(false, "relay_v6_server.yaml", name, || {
        links.connect_servers()
    });
    let relay = RelayProcess::start("relay_v6_multicast.yaml", name);
    client_lifecycle(&srv, &Client::new("relaycli1", CLIENT_1, 1), 1);
    let log = relay.stop();
    let counters = "interface=relayc1 requests=8 replies=8 send_errors=0";
    assert!(log.contains(counters), "{log}");

    let relay = RelayProcess::start("relay_v6_outer.yaml", "relay_v6_ldra");
    // the LDRA sends for the client, and gets what is for port 547
    let ldra = Udp::open(ENDS, "relaycli1", 547);
    let client = Client {
        udp: Udp::open(ENDS, "relaycli1", 546),
        addr: CLIENT_1,
        duid: vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 0x1d],
    };
    let solicit = client.message(T::Solicit, [ia_na(None)]);
    let forward = relay_message(12, 0, "::", CLIENT_1, b"port 7", &solicit.to_vec().unwrap());
    ldra.send(CLIENT_1, CLIENTS, 547, &forward);
    let reply = ldra.receive(WAIT, |_| true).expect("the reply").payload;
    // The options of the server's reply may come in any order. The header is that of
    // the LDRA's message.
    assert_eq!(reply[..2], [13, 0]);
    assert_eq!(reply[2..34], forward[2..34]);
    let reply = v6::RelayMessage::decode(&mut Decoder::new(&reply)).unwrap();
    let id = reply.opts().iter().find_map(|option| match option {
        DhcpOption::InterfaceId(id) => Some(&id[..]),
        _ => None,
    });
    assert_eq!(id, Some(&b"port 7"[..]));
    let advertise = reply.opts().iter().find_map(|option| match option {
        DhcpOption::RelayMsg(msg) => Some(&msg[..]),
        _ => None,
    });
    let advertise = advertise.expect("a message for the client");
    let advertise = v6::Message::decode(&mut Decoder::new(advertise)).unwrap();
    assert_eq!(advertise.msg_type(), T::Advertise);
    assert_eq!(advertise.xid(), solicit.xid());
    let addr = address_in(&advertise).expect("an address");
    assert_eq!(addr.segments()[..4], [0x2001, 0xdb8, 1, 0]);
    assert_eq!(client.udp.receive(SHORT, |_| true), None);
    relay.stop();
}

/// T-loop: hop counts at the limit. And a reply finds its link although the relay agent
/// was restarted, and the interfaces changed their indexes, since the request: nothing
/// in the Relay-forward depends on either (RFC 9915 §21.18).
#[test]
fn hop_counts_and_a_restart() {
    if !as_root("hop_counts_and_a_restart") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[SERVER_A]);
    let mut relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_hops");
    let downstream = Udp::open(ENDS, "relaycli1", 547);
    let forward = |hops| relay_message(12, hops, "::", "fe80::9", b"x", ODD);
    let to_a = |d: &Datagram| d.destination == ip(SERVER_A);
    for hops in [8, 9, 255] {
        downstream.send(CLIENT_1, CLIENTS, 547, &forward(hops));
    }
    relay.wait_for_drops(3);
    // these come first, so none of the others was relayed
    for hops in [7, 0] {
        downstream.send(CLIENT_1, CLIENTS, 547, &forward(hops));
        let request = servers.receive(WAIT, to_a).expect("the request");
        let msg = forward(hops);
        let expected = relay_message(12, hops + 1, LINK_1, CLIENT_1, b"relayc1", &msg);
        assert_eq!(request.payload, expected);
    }
    let client = Udp::open(ENDS, "relaycli1", 546);
    client.send(CLIENT_1, CLIENTS, 547, ODD);
    let request = servers.receive(WAIT, to_a).expect("the request").payload;
    let log = relay.stop();
    assert!(log.contains("dropped=too_many_hops=3"), "{log}");

    drop(client);
    run_in(ENDS, "ip link del relaycli1");
    in_netns(&format!(
        "ip link add relayc1 index 4000 type veth peer name relaycli1 netns {ENDS}"
    ));
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    configure(ENDS, "relaycli1", &["fe80::c1/64"]);
    let relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_restarted");
    let client = Udp::open(ENDS, "relaycli1", 546);
    // as a server answers: the same header and Interface-Id, with another type
    let mut reply = request;
    reply[0] = 13;
    servers.send(SERVER_A, UPSTREAM, 547, &reply);
    assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, ODD);
    relay.stop();
}

/// While the kernel still checks whether another host has the address in link-address,
/// the link isn't served, also not with another address. It is as soon as that is done.
#[test]
fn a_tentative_address() {
    if !as_root("a_tentative_address") {
        return;
    }
    let links = LinksV6::new();
    let servers = links.fake_servers(&[SERVER_A]);
    let address = "2001:db8:2::1/64 dev relayc2";
    // the check takes a second for each probe: longer than this test
    in_netns("sysctl -qw net.ipv6.conf.relayc2.accept_dad=1");
    in_netns("sysctl -qw net.ipv6.conf.relayc2.dad_transmits=600");
    in_netns(&format!("ip -6 addr del {address}"));
    in_netns(&format!("ip -6 addr add {address}"));
    let tentative = || in_netns("ip -6 addr show dev relayc2 tentative").contains(LINK_2);
    assert!(tentative());

    // it starts, and serves the other link
    let mut relay = RelayProcess::start("relay_v6_two_servers.yaml", "relay_v6_tentative");
    let client = Udp::open(ENDS, "relaycli2", 546);
    client.send(CLIENT_2, CLIENTS, 547, ODD);
    let reply = relay_message(13, 0, LINK_2, CLIENT_2, &[0xff, 0], ODD);
    servers.send(SERVER_A, UPSTREAM, 547, &reply);
    relay.wait_for_drops(2);
    assert!(tentative());
    let to_a = |d: &Datagram| d.destination == ip(SERVER_A);
    Udp::open(ENDS, "relaycli1", 546).send(CLIENT_1, CLIENTS, 547, ODD);
    let request = servers.receive(WAIT, to_a).expect("the request").payload;
    assert_eq!(
        request,
        relay_message(12, 0, LINK_1, CLIENT_1, b"relayc1", ODD)
    );

    in_netns(&format!("ip -6 addr del {address}"));
    in_netns(&format!("ip -6 addr add {address} nodad"));
    relay.wait_for_count("relaying DHCPv6 interface=relayc2", 1);
    client.send(CLIENT_2, CLIENTS, 547, ODD);
    let request = servers.receive(WAIT, to_a).expect("the request").payload;
    assert_eq!(
        request,
        relay_message(12, 0, LINK_2, CLIENT_2, &[0xff, 0], ODD)
    );
    servers.send(SERVER_A, UPSTREAM, 547, &reply);
    assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, ODD);
    let log = relay.stop();
    assert_eq!(log.matches("interface_unavailable=1").count(), 2, "{log}");
}

/// What each combination of protocols needs, as a user without other rights: DHCPv6 only
/// CAP_NET_BIND_SERVICE, also beside DHCPv4, but for option 79, the default, CAP_NET_RAW
/// too. Then DHCPv6 is really relayed.
#[test]
fn capabilities_v6() {
    if !as_root("capabilities_v6") {
        return;
    }
    let links = LinksV6::new();
    for (addr, name) in [
        ("198.51.100.1/24", "relayc1"),
        ("203.0.113.1/24", "relayc2"),
        ("192.0.2.2/24", "relayup"),
    ] {
        in_netns(&format!("ip addr add {addr} dev {name}"));
    }
    let servers = links.fake_servers(&["2001:db8::1"]);
    let client = Udp::open(ENDS, "relaycli1", 546);
    let bind = "net_bind_service";
    let both = "net_bind_service,net_raw";
    for (config, needed, refused) in [
        ("relay_v6.yaml", bind, &["", "net_raw", "net_admin"][..]),
        ("relay_both_broadcast.yaml", bind, &["", "net_raw"]),
        ("relay_v6_defaults.yaml", both, &["net_raw", bind]),
        ("relay_both_unicast.yaml", both, &["", "net_raw", bind]),
    ] {
        let user = Unprivileged::new(config);
        for capabilities in refused {
            let (status, out) = output(user.command(capabilities));
            assert_eq!(status.code(), Some(1), "{config} {capabilities}: {out}");
            let missing = if *capabilities == bind {
                "CAP_NET_RAW"
            } else {
                "CAP_NET_BIND_SERVICE"
            };
            assert!(out.contains(missing), "{config} {capabilities}: {out}");
            assert!(!out.contains("dora-relay started"), "{out}");
            if config == "relay_v6_defaults.yaml" && *capabilities == bind {
                let key = "client_interfaces[].v6.client_link_layer_address: ";
                assert!(out.contains(key), "{out}");
            }
        }
        let mut check = user.command("");
        check.arg("--check");
        assert!(output(check).0.success(), "{config}");

        let relay = RelayProcess::spawn(user.command(needed), "relay_v6_caps");
        let uid = Unprivileged::UID.to_string();
        assert_eq!(relay.proc_status("Uid").split('\t').next(), Some(&uid[..]));
        // bits 10 and 13
        let bits = if needed == bind { 0x400 } else { 0x2400 };
        assert_eq!(relay.proc_status("CapEff"), format!("{bits:016x}"));
        client.send(CLIENT_1, CLIENTS, 547, ODD);
        let request = servers.receive(WAIT, |_| true).expect("the request");
        let mut expected = relay_message(12, 0, LINK_1, CLIENT_1, b"relayc1", ODD);
        if needed == both {
            let address = [&[0, 1][..], &mac_in(ENDS, "relaycli1")].concat();
            let before = expected.len() - 4 - ODD.len();
            expected.splice(before..before, option(79, &address));
        }
        assert_eq!(request.payload, expected);
        let reply = relay_message(13, 0, LINK_1, CLIENT_1, b"relayc1", ODD);
        servers.send("2001:db8::1", UPSTREAM, 547, &reply);
        assert_eq!(client.receive(WAIT, |_| true).unwrap().payload, ODD);
        relay.stop();
    }
}

/// If a link can't be in the group ff02::1:2, its clients would not be heard: no start.
#[test]
fn a_group_that_cannot_be_joined() {
    if !as_root("a_group_that_cannot_be_joined") {
        return;
    }
    let _links = LinksV6::new();
    // Memberships count against this limit. It is that of the namespace; on kernels that
    // have only one for the whole machine, the file isn't there.
    if !in_netns("ls /proc/sys/net/core").contains("optmem_max") {
        eprintln!("skipped: needs a kernel with net.core.optmem_max for each namespace");
        return;
    }
    let user = Unprivileged::new("relay_v6.yaml");
    in_netns("sysctl -qw net.core.optmem_max=1");
    let (status, out) = output(user.command("net_bind_service"));
    assert_eq!(status.code(), Some(1), "{out}");
    // once for each link, and none has too few open files
    assert_eq!(out.matches("can't join ff02::1:2").count(), 2, "{out}");
    assert!(!out.contains("can't open the socket"), "{out}");
    assert!(out.contains("net.core.optmem_max"), "{out}");
    assert!(!out.contains("dora-relay started"), "{out}");

    in_netns("sysctl -qw net.core.optmem_max=131072");
    let relay = RelayProcess::spawn(user.command("net_bind_service"), "relay_v6_groups");
    relay.stop();
}

/// The same while it runs: a link that returned and can't be in the group is tried again
/// every time, with one warning, and is served as soon as that works.
#[test]
fn a_group_that_can_be_joined_later() {
    if !as_root("a_group_that_can_be_joined_later") {
        return;
    }
    let links = LinksV6::new();
    if !in_netns("ls /proc/sys/net/core").contains("optmem_max") {
        eprintln!("skipped: needs a kernel with net.core.optmem_max for each namespace");
        return;
    }
    let servers = links.fake_servers(&["2001:db8::1"]);
    let mut relay = RelayProcess::start("relay_v6.yaml", "relay_v6_groups_later");
    in_netns("sysctl -qw net.core.optmem_max=1");
    run_in(ENDS, "ip link del relaycli1");
    add_link((ENDS, "relaycli1"), (NETNS, "relayc1"));
    configure(NETNS, "relayc1", &["2001:db8:1::1/64", "fe80::1/64"]);
    configure(ENDS, "relaycli1", &["fe80::c1/64"]);
    relay.wait_for_log("can't join ff02::1:2");
    // The other link shows that the relay agent looked again, twice.
    in_netns("ip -6 addr del 2001:db8:2::1/64 dev relayc2");
    relay.wait_for_log("not relaying: the interface or its address is gone interface=relayc2");
    in_netns("ip -6 addr add 2001:db8:2::1/64 dev relayc2 nodad");
    relay.wait_for_count("relaying DHCPv6 interface=relayc2", 2);
    let joined = || in_netns("ip -6 maddr show dev relayc1").contains("ff02::1:2");
    assert!(!joined());

    in_netns("sysctl -qw net.core.optmem_max=131072");
    assert!(eventually(joined));
    let client = Udp::open(ENDS, "relaycli1", 546);
    client.send(CLIENT_1, CLIENTS, 547, ODD);
    let request = servers.receive(WAIT, |_| true).expect("the request");
    let expected = relay_message(12, 0, LINK_1, CLIENT_1, b"relayc1", ODD);
    assert_eq!(request.payload, expected);
    let log = relay.stop();
    assert_eq!(log.matches("can't join").count(), 1, "{log}");
}

/// With too few open files for a socket on each client link it doesn't start, and says
/// so, instead of leaving a link without replies.
#[test]
fn too_few_open_files() {
    if !as_root("too_few_open_files") {
        return;
    }
    let _links = LinksV6::new();
    let user = Unprivileged::new("relay_v6.yaml");
    let (mut refused, mut started) = (0, false);
    // 3 are open from the start, and it needs less than 32
    for limit in 6..64 {
        // stopped if it starts
        let mut command = Command::new("timeout");
        let relay = user.command("net_bind_service");
        command
            .args(["2", "prlimit", &format!("--nofile={limit}:{limit}")])
            .arg(relay.get_program())
            .args(relay.get_args())
            .env("NO_COLOR", "1");
        let (status, out) = output(command);
        started = out.contains("dora-relay started");
        if started {
            assert!(!out.contains("can't open the socket"), "{limit}: {out}");
            break;
        }
        assert_ne!(status.code(), Some(0), "{limit}: {out}");
        refused += u32::from(out.contains("open files"));
    }
    assert!(started && refused > 0, "{started} {refused}");
}

/// The size of the buffers that the kernel granted, and a warning at the start exactly if
/// the one for the servers is too small. The other sockets only send.
#[test]
fn kernel_buffers_v6() {
    const STALLED_QUEUE: usize = 212_992;
    if !as_root("kernel_buffers_v6") {
        return;
    }
    let _links = LinksV6::new();
    let (send_max, receive_max) = largest_buffers();
    for (config, servers) in [("relay_v6.yaml", 1), ("relay_v6_dead_servers.yaml", 3)] {
        let relay = RelayProcess::start(config, "relay_v6_buffers");
        let sockets = in_netns("ss -OuanmH sport = :547");
        let socket = sockets.lines().find(|line| line.contains("[::]:547"));
        let socket = socket.expect(&sockets);
        // "skmem:(r0,rb2097152,t0,tb1916928,…"
        let size = |name: &str| -> usize {
            let (_, rest) = socket.split_once(name).expect(socket);
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap();
            rest[..end].parse().unwrap()
        };
        let (send, receive) = (size(",tb"), size(",rb"));
        assert!(send >= send_max.min(8 * STALLED_QUEUE), "{sockets}");
        assert!(receive >= receive_max.min(2 << 20), "{sockets}");
        let log = relay.stop();
        assert_eq!(
            log.contains("raise net.core.wmem_max"),
            send_max < servers * STALLED_QUEUE,
            "{servers} servers, {send_max}: {log}"
        );
    }
}
