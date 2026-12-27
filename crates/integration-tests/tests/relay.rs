//! `dora-relay` between real links: to dora's own servers, and to servers that
//! the test plays itself where every byte matters.
//!
//! Both sides use packet sockets, see `common/relay.rs`. The tests need root and
//! run themselves again with sudo.
#[allow(dead_code)]
mod common;

use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    thread,
    time::{Duration, Instant},
};

use common::{
    env::DhcpServerEnv,
    relay::{
        BROADCAST_MAC, GIADDR_1, GIADDR_2, Links, Packet, Port, RelayProcess, SERVER, Unprivileged,
        eventually, in_netns, largest_buffers, mac_in_netns, output, run_relay, within_netns,
    },
};
use dora_core::dhcproto::{
    Decodable, Decoder, Encodable,
    v4::{self, DhcpOption, Message, MessageType as T},
};

const SECOND: Duration = Duration::from_secs(1);
/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
/// For what must not arrive. A slow machine can make such a check pass without
/// reason, but not fail.
const SHORT: Duration = Duration::from_millis(300);
/// the servers of `relay_v4_two_servers.yaml`
const SERVER_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SERVER_B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
/// where the second one answers from
const SERVER_B_REPLIES: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 12);
const YIADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 120);

/// Whether this test is running as root. If not, it is run again with sudo, and
/// the caller has nothing to do.
fn as_root(test: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        return true;
    }
    let mut command = std::process::Command::new("sudo");
    command.arg("env");
    // sudo resets the environment
    for name in ["DATABASE_URL", "DORA_TEST_DB_HOST"] {
        if let Ok(value) = std::env::var(name) {
            command.arg(format!("{name}={value}"));
        }
    }
    let status = command
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .status()
        .expect("failed to run sudo");
    assert!(status.success(), "{test} failed as root: {status:?}");
    false
}

/// A message of the client with the hardware address 02:00:00:00:00:`mac`, padded
/// to 300 bytes.
fn message(mac: u8, msg_type: T, edit: impl FnOnce(&mut Message)) -> Vec<u8> {
    let mut msg = Message::default();
    msg.set_chaddr(&[2, 0, 0, 0, 0, mac]);
    msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
    edit(&mut msg);
    let mut bytes = msg.to_vec().unwrap();
    bytes.resize(bytes.len().max(300), 0);
    bytes
}

fn from_client(payload: &[u8]) -> Packet {
    Packet {
        to_mac: BROADCAST_MAC,
        source: Ipv4Addr::UNSPECIFIED,
        destination: Ipv4Addr::BROADCAST,
        source_port: 68,
        destination_port: 67,
        fragmented: false,
        checksum_valid: true,
        payload: payload.to_vec(),
    }
}

/// Send a client message and wait for the answer to the client.
fn exchange(port: &Port, payload: &[u8]) -> (Packet, Message) {
    port.send(&from_client(payload));
    let packet = port
        .receive(WAIT, |p| {
            p.destination_port == 68 && p.payload[4..8] == payload[4..8]
        })
        .expect("an answer");
    let msg = Message::decode(&mut Decoder::new(&packet.payload)).unwrap();
    (packet, msg)
}

/// T-e2e: a lease for a client on each link, a DHCPNAK, and a release
fn lease_nak_release(embedded: bool) {
    let links = Links::new();
    let name = format!("relay_e2e_{embedded}");
    let srv = DhcpServerEnv::start_with_links(embedded, "relay_v4_server.yaml", &name, || {
        links.connect_servers()
    });
    let relay = RelayProcess::start("relay_v4.yaml", &name);

    for (end, inside, giaddr, mac, broadcast) in [
        ("relaycli1", "relayc1", GIADDR_1, 1, false),
        ("relaycli2", "relayc2", GIADDR_2, 2, true),
    ] {
        let port = Port::open(end);
        let flags = |msg: &mut Message| {
            if broadcast {
                msg.set_flags(v4::Flags::default().set_broadcast());
            }
        };
        let check = |packet: &Packet, yiaddr: Ipv4Addr| {
            assert_eq!((packet.source, packet.source_port), (giaddr, 67));
            if broadcast {
                assert_eq!(packet.to_mac, BROADCAST_MAC);
                assert_eq!(packet.destination, Ipv4Addr::BROADCAST);
            } else {
                assert_eq!(packet.to_mac, [2, 0, 0, 0, 0, mac]);
                assert_eq!(packet.destination, yiaddr);
                assert!(packet.checksum_valid);
            }
        };

        let (packet, offer) = exchange(&port, &message(mac, T::Discover, flags));
        assert!(offer.opts().has_msg_type(T::Offer));
        let ip = offer.yiaddr();
        // from the network of this link
        assert_eq!(ip.octets()[..3], giaddr.octets()[..3]);
        assert_eq!(offer.giaddr(), giaddr);
        check(&packet, ip);

        let request = |ip| {
            message(mac, T::Request, |msg| {
                flags(msg);
                msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
                msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
            })
        };
        let (packet, ack) = exchange(&port, &request(ip));
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        assert_eq!(ack.yiaddr(), ip);
        check(&packet, ip);

        // An address of the other link (INIT-REBOOT). The client has no valid
        // address, so the DHCPNAK is a broadcast.
        let wrong = Ipv4Addr::new(192, 0, 2, 200);
        let reboot = message(mac, T::Request, |msg| {
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(wrong));
        });
        let (packet, nak) = exchange(&port, &reboot);
        assert!(nak.opts().has_msg_type(T::Nak), "{nak}");
        assert_eq!(packet.to_mac, BROADCAST_MAC);
        assert_eq!(packet.destination, Ipv4Addr::BROADCAST);

        // the unicast went without ARP, and left nothing behind
        let neighbours = in_netns("ip neigh show");
        assert!(!neighbours.contains(&ip.to_string()), "{neighbours}");

        // A release goes to the server directly, through the router that the relay
        // agent runs on.
        let leased = || {
            let list = srv.api_get(&format!("/v1/leases/v4?ip={ip}"));
            list.contains("\"state\":\"leased\"")
        };
        assert!(leased());
        port.send(&Packet {
            to_mac: mac_in_netns(inside),
            source: ip,
            destination: SERVER,
            ..from_client(&message(mac, T::Release, |msg| {
                msg.set_ciaddr(ip);
                msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
            }))
        });
        assert!(eventually(|| !leased()));
    }

    let log = relay.stop();
    for name in ["relayc1", "relayc2"] {
        let counters = format!("interface={name} requests=3 replies=3");
        assert!(log.contains(&counters), "{counters:?} not in\n{log}");
    }
}

#[test]
fn lease_nak_release_postgres() {
    if as_root("lease_nak_release_postgres") {
        lease_nak_release(false);
    }
}

#[test]
fn lease_nak_release_redb() {
    if as_root("lease_nak_release_redb") {
        lease_nak_release(true);
    }
}

/// The messages for which a client has an address already or gives one up. The
/// answer to an INFORM has no `yiaddr`, so it is broadcast; a DECLINE has none.
fn decline_and_inform(embedded: bool) {
    let links = Links::new();
    let name = format!("relay_decline_{embedded}");
    let srv = DhcpServerEnv::start_with_links(embedded, "relay_v4_server.yaml", &name, || {
        links.connect_servers()
    });
    let relay = RelayProcess::start("relay_v4.yaml", &name);
    let port = Port::open("relaycli1");
    let state = |ip: Ipv4Addr, state: &str| {
        srv.api_get(&format!("/v1/leases/v4?ip={ip}"))
            .contains(&format!("\"state\":\"{state}\""))
    };

    let (_, offer) = exchange(&port, &message(5, T::Discover, |_| {}));
    let ip = offer.yiaddr();
    let request = message(5, T::Request, |msg| {
        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
    });
    let (_, ack) = exchange(&port, &request);
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
    assert!(state(ip, "leased"));

    let inform = message(5, T::Inform, |msg| {
        msg.set_ciaddr(ip);
        msg.opts_mut().insert(DhcpOption::ParameterRequestList(vec![
            v4::OptionCode::Router,
        ]));
    });
    port.send(&Packet {
        source: ip,
        ..from_client(&inform)
    });
    let packet = port
        .receive(WAIT, |p| p.payload[4..8] == inform[4..8])
        .expect("the answer to the INFORM");
    assert_eq!((packet.source, packet.to_mac), (GIADDR_1, BROADCAST_MAC));
    let ack = Message::decode(&mut Decoder::new(&packet.payload)).unwrap();
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
    assert_eq!(ack.yiaddr(), Ipv4Addr::UNSPECIFIED);
    assert_eq!(
        ack.opts().get(v4::OptionCode::Router),
        Some(&DhcpOption::Router(vec![GIADDR_1]))
    );
    assert!(state(ip, "leased"));

    let decline = message(5, T::Decline, |msg| {
        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
    });
    port.send(&from_client(&decline));
    assert_eq!(port.receive(SECOND, |_| true), None);
    assert!(eventually(|| state(ip, "probated")));
    // the client gets another address
    let (_, offer) = exchange(&port, &message(5, T::Discover, |_| {}));
    assert_ne!(offer.yiaddr(), ip);

    let log = relay.stop();
    let counters = "interface=relayc1 requests=5 replies=4 send_errors=0";
    assert!(log.contains(counters), "{counters:?} not in\n{log}");
}

#[test]
fn decline_and_inform_postgres() {
    if as_root("decline_and_inform_postgres") {
        decline_and_inform(false);
    }
}

#[test]
fn decline_and_inform_redb() {
    if as_root("decline_and_inform_redb") {
        decline_and_inform(true);
    }
}

/// The answer of a server the test plays to the client that sent `request`.
fn answer(request: &[u8], yiaddr: Ipv4Addr) -> Vec<u8> {
    let mut msg = request.to_vec();
    msg[0] = 2;
    msg[16..20].copy_from_slice(&yiaddr.octets());
    // options no codec would write like this
    msg[240..252].copy_from_slice(&[53, 1, 2, 250, 1, 9, 12, 0, 12, 1, b'a', 255]);
    msg
}

fn from_server(source: Ipv4Addr, payload: &[u8]) -> Packet {
    Packet {
        to_mac: mac_in_netns("relayup"),
        source,
        destination: GIADDR_1,
        source_port: 67,
        destination_port: 67,
        fragmented: false,
        checksum_valid: true,
        payload: payload.to_vec(),
    }
}

/// The two servers of the config, played by the test
fn fake_servers() -> Port {
    fake_servers_at(&[SERVER_A, SERVER_B])
}

fn fake_servers_at(servers: &[Ipv4Addr]) -> Port {
    let port = Port::open("relaysrv");
    let mac = port.mac.map(|byte| format!("{byte:02x}")).join(":");
    for server in servers {
        in_netns(&format!(
            "ip neigh add {server} lladdr {mac} dev relayup nud permanent"
        ));
    }
    port
}

/// T-v4-1, T-v4-4, T-src: what is on the wire, on both sides
#[test]
fn bytes_and_addresses() {
    if !as_root("bytes_and_addresses") {
        return;
    }
    let _links = Links::new();
    let servers = fake_servers();
    let mut relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_bytes");
    let client = Port::open("relaycli1");
    let other_link = Port::open("relaycli2");

    let discover = message(1, T::Discover, |_| {});
    client.send(&from_client(&discover));
    let mut expected = discover.clone();
    expected[3] = 1;
    expected[24..28].copy_from_slice(&GIADDR_1.octets());
    for server in [SERVER_A, SERVER_B] {
        let packet = servers.receive(WAIT, |_| true).expect("the request");
        assert_eq!((packet.source, packet.source_port), (GIADDR_1, 67));
        assert_eq!((packet.destination, packet.destination_port), (server, 67));
        assert_eq!(packet.payload, expected);
    }

    // unicast from both servers, unchanged
    let offer = answer(&expected, YIADDR);
    for source in [SERVER_A, SERVER_B_REPLIES] {
        servers.send(&from_server(source, &offer));
        let packet = client.receive(WAIT, |_| true).expect("the offer");
        assert_eq!(packet.to_mac, [2, 0, 0, 0, 0, 1]);
        assert_eq!((packet.source, packet.source_port), (GIADDR_1, 67));
        assert_eq!((packet.destination, packet.destination_port), (YIADDR, 68));
        assert!(packet.checksum_valid);
        assert_eq!(packet.payload, offer);
    }
    // broadcast, unchanged too
    let mut broadcast = offer.clone();
    broadcast[10] = 0x80;
    servers.send(&from_server(SERVER_A, &broadcast));
    let packet = client.receive(WAIT, |_| true).expect("the offer");
    assert_eq!(packet.to_mac, BROADCAST_MAC);
    assert_eq!((packet.source, packet.source_port), (GIADDR_1, 67));
    assert_eq!(packet.destination, Ipv4Addr::BROADCAST);
    assert_eq!(packet.payload, broadcast);

    // from an address that is no server's, also that of the second server, which
    // isn't in its `reply_from`
    for source in [SERVER_B, Ipv4Addr::new(192, 0, 2, 13)] {
        servers.send(&from_server(source, &offer));
    }
    // from a client link, with the address of a server
    in_netns("sysctl -qw net.ipv4.conf.all.rp_filter=0");
    in_netns("sysctl -qw net.ipv4.conf.relayc2.rp_filter=0");
    other_link.send(&Packet {
        to_mac: mac_in_netns("relayc2"),
        ..from_server(SERVER_A, &offer)
    });
    // for an interface that isn't ours
    let mut foreign = offer.clone();
    foreign[24..28].copy_from_slice(&[198, 51, 100, 9]);
    servers.send(&from_server(SERVER_A, &foreign));
    assert_eq!(client.receive(SHORT, |_| true), None);

    // to the client port (RFC 1542 §4.1), with an option 82, and relayed before
    client.send(&Packet {
        destination_port: 68,
        ..from_client(&discover)
    });
    let mut with_info = discover.clone();
    with_info[240..246].copy_from_slice(&[82, 3, 1, 1, 7, 255]);
    client.send(&from_client(&with_info));
    let mut relayed = discover.clone();
    relayed[24..28].copy_from_slice(&[198, 51, 100, 9]);
    client.send(&from_client(&relayed));
    assert_eq!(servers.receive(SHORT, |_| true), None);
    // nothing of all this went to the other clients
    assert_eq!(other_link.receive(SHORT, |_| true), None);

    relay.wait_for_drops(6);
    let log = relay.stop();
    for counters in [
        "interface=relayc1 requests=1 replies=3 send_errors=0 \
         dropped=already_relayed=1 untrusted_relay_info=1",
        "interface=relayc2 requests=0 replies=0 send_errors=0 dropped=reply_from_client_link=1",
        "interface=relayup requests=0 replies=0 send_errors=0 \
         dropped=unknown_server=2 unknown_giaddr=1",
    ] {
        assert!(log.contains(counters), "{counters:?} not in\n{log}");
    }
}

/// Two servers whose next hop is dead take nothing from the third one, however many
/// messages for them wait in the kernel. The load is on another link than the client,
/// and within the limits. This needs a send buffer that not every host grants: where
/// `net.core.wmem_max` has its common default, `kernel_buffers` checks the warning.
#[test]
fn dead_servers_under_load() {
    const MESSAGES: u32 = 100;
    if !as_root("dead_servers_under_load") {
        return;
    }
    if largest_buffers().0 < 3 * STALLED_QUEUE {
        eprintln!("skipped: net.core.wmem_max is too low for three servers");
        return;
    }
    let _links = Links::new();
    let server = fake_servers_at(&[SERVER_A]);
    let relay = RelayProcess::start("relay_v4_dead_servers.yaml", "relay_dead_servers");
    let client = Port::open("relaycli2");

    let done = AtomicBool::new(false);
    let (mut requests, mut replies) = (0, 0);
    thread::scope(|scope| {
        scope.spawn(|| {
            let load = Port::open("relaycli1");
            let discover = from_client(&message(1, T::Discover, |_| {}));
            // at most 900 per second
            while !done.load(Relaxed) {
                (0..9).for_each(|_| load.send(&discover));
                thread::sleep(Duration::from_millis(10));
            }
        });
        // The kernel gives up on a next hop after 3 seconds and starts again; this
        // takes longer.
        thread::sleep(SECOND);
        for xid in 0..MESSAGES {
            let mut discover = message(2, T::Discover, |_| {});
            discover[4..8].copy_from_slice(&xid.to_be_bytes());
            client.send(&from_client(&discover));
            let ours = |p: &Packet| {
                p.payload[24..28] == GIADDR_2.octets() && p.payload[4..8] == xid.to_be_bytes()
            };
            // a machine that is slow for a moment is no reason to fail, but a test that
            // fails has to end
            let wait = |arrived| if xid - arrived < 3 { WAIT } else { SHORT };
            requests += u32::from(server.receive(wait(requests), ours).is_some());

            let mut offer = answer(&discover, Ipv4Addr::new(203, 0, 113, 120));
            offer[10] = 0x80;
            offer[24..28].copy_from_slice(&GIADDR_2.octets());
            server.send(&from_server(SERVER_A, &offer));
            replies += u32::from(client.receive(wait(replies), ours).is_some());
            thread::sleep(Duration::from_millis(40));
        }
        done.store(true, Relaxed);
    });
    let log = relay.stop();
    assert_eq!((requests, replies), (MESSAGES, MESSAGES), "{log}");
    assert!(!log.contains("can't send"), "{log}");
}

/// What the kernel keeps for one next hop that doesn't answer
/// (`net.ipv4.neigh.*.unres_qlen_bytes`)
const STALLED_QUEUE: usize = 212_992;

/// The buffers of the socket on port 67 are as large as this host allows, up to what
/// the relay agent wants. If that isn't enough for the servers, the start says so with
/// the value needed; otherwise it says nothing. Which of the two is tested depends on
/// `net.core.wmem_max`, which the test must not change: it belongs to the whole host.
#[test]
fn kernel_buffers() {
    if !as_root("kernel_buffers") {
        return;
    }
    let _links = Links::new();
    let (send_max, receive_max) = largest_buffers();
    for (config, servers) in [
        ("relay_v4.yaml", 1),
        ("relay_v4_dead_servers.yaml", 3),
        ("relay_v4_eight_servers.yaml", 8),
    ] {
        let relay = RelayProcess::start(config, "relay_buffers");
        // "skmem:(r0,rb2097152,t0,tb1916928,…"
        let sockets = in_netns("ss -uanmH sport = :67");
        let size = |name: &str| -> usize {
            let (_, rest) = sockets.split_once(name).expect(&sockets);
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap();
            rest[..end].parse().unwrap()
        };
        let (send, receive) = (size(",tb"), size(",rb"));
        assert!(send >= send_max.min(8 * STALLED_QUEUE), "{sockets}");
        assert!(receive >= receive_max.min(2 << 20), "{sockets}");

        let log = relay.stop();
        let needed = servers * STALLED_QUEUE;
        assert_eq!(
            log.contains("raise net.core.wmem_max"),
            send_max < needed,
            "{servers} servers, {send_max}: {log}"
        );
        if send_max < needed {
            let value = format!("needed_wmem_max={}", needed / 2);
            assert!(log.contains(&value), "{value} not in\n{log}");
        }
    }
}

/// What the config has no setting for: replies may be shorter than 300 bytes, and
/// have to come from port 67.
#[test]
fn length_and_source_port_of_replies() {
    if !as_root("length_and_source_port_of_replies") {
        return;
    }
    let _links = Links::new();
    let servers = fake_servers();
    let mut relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_short_replies");
    let client = Port::open("relaycli1");
    let mut offer = answer(&message(1, T::Discover, |_| {}), YIADDR);
    offer[24..28].copy_from_slice(&GIADDR_1.octets());
    for flags in [0, 0x80] {
        offer[10] = flags;
        for len in [236, 259] {
            servers.send(&from_server(SERVER_A, &offer[..len]));
            let packet = client.receive(WAIT, |_| true).expect("the offer");
            assert_eq!(packet.payload, offer[..len]);
        }
    }
    servers.send(&from_server(SERVER_A, &offer[..235]));
    servers.send(&Packet {
        source_port: 6700,
        ..from_server(SERVER_A, &offer)
    });
    // the minimum still applies to clients
    client.send(&from_client(&message(1, T::Discover, |_| {})[..299]));
    assert_eq!(client.receive(SHORT, |_| true), None);
    assert_eq!(servers.receive(SHORT, |_| true), None);
    relay.wait_for_drops(3);
    let log = relay.stop();
    assert!(
        log.contains("dropped=too_short=1 bad_source_port=1"),
        "{log}"
    );
    assert!(
        log.contains("requests=0 replies=4 send_errors=0 dropped=too_short=1"),
        "{log}"
    );
}

/// A frame can't be larger than the MTU: the reply is broadcast in fragments.
#[test]
fn reply_above_the_mtu() {
    if !as_root("reply_above_the_mtu") {
        return;
    }
    let _links = Links::new();
    in_netns("ip link set relayc1 mtu 576");
    let servers = fake_servers();
    let _relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_mtu");
    let client = Port::open("relaycli1");
    let mut request = message(1, T::Discover, |_| {});
    request[24..28].copy_from_slice(&GIADDR_1.octets());
    let mut offer = answer(&request, YIADDR);
    for (len, whole) in [(576 - 28, true), (576 - 27, false), (1200, false)] {
        offer.resize(len, 0);
        servers.send(&from_server(SERVER_A, &offer));
        let packet = client.receive(WAIT, |_| true).expect("the offer");
        assert_eq!(packet.fragmented, !whole, "{len}");
        let to_mac = if whole {
            [2, 0, 0, 0, 0, 1]
        } else {
            BROADCAST_MAC
        };
        assert_eq!(packet.to_mac, to_mac, "{len}");
        assert!(offer.starts_with(&packet.payload));
    }
}

/// While its address is missing the relay sends nothing, and never uses another
/// one. It goes on when the address, or the interface, is back.
#[test]
fn address_and_interface_come_back() {
    if !as_root("address_and_interface_come_back") {
        return;
    }
    let _links = Links::new();
    let servers = fake_servers();
    let mut relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_changes");
    let discover = message(1, T::Discover, |_| {});
    let relayed = |client: &Port| {
        client.send(&from_client(&discover));
        for server in [SERVER_A, SERVER_B] {
            let packet = servers.receive(WAIT, |_| true).expect("the request");
            assert_eq!((packet.source, packet.destination), (GIADDR_1, server));
        }
    };
    let client = Port::open("relaycli1");
    relayed(&client);

    in_netns("ip addr add 198.51.100.2/24 dev relayc1");
    in_netns("ip addr del 198.51.100.1/24 dev relayc1");
    // at once: the kernel refuses the address before the relay has noticed
    client.send(&from_client(&discover));
    assert_eq!(servers.receive(SHORT, |_| true), None);
    relay.wait_for_count("not relaying: the interface or its address is gone", 1);
    in_netns("ip addr add 198.51.100.1/24 dev relayc1");
    // both links at the start, and this one again
    relay.wait_for_count("relaying DHCPv4", 3);
    relayed(&client);

    // with a new index
    common::env::run_cmd("ip link del relaycli1");
    relay.wait_for_count("not relaying", 2);
    common::env::run_cmd(&format!(
        "ip link add relaycli1 type veth peer name relayc1 netns {}",
        common::relay::NETNS
    ));
    in_netns("ip addr add 198.51.100.1/24 dev relayc1");
    in_netns("ip link set relayc1 up");
    common::env::run_cmd("ip link set relaycli1 up");
    relay.wait_for_count("relaying DHCPv4", 4);
    relayed(&Port::open("relaycli1"));
    let log = relay.stop();
    assert_eq!(log.matches("not relaying").count(), 2, "{log}");
}

/// T-cfg on a real host
#[test]
fn check_and_start_fail_closed() {
    if !as_root("check_and_start_fail_closed") {
        return;
    }
    let _links = Links::new();
    let (status, out) = run_relay("relay_v4.yaml", &["--check"]);
    assert!(status.success(), "{out}");
    // `--check` opens no socket, so it works beside a running relay agent; a
    // second relay agent does not
    let relay = RelayProcess::start("relay_v4.yaml", "relay_check");
    let (status, out) = run_relay("relay_v4.yaml", &["--check"]);
    assert!(status.success(), "{out}");
    let (status, out) = run_relay("relay_v4.yaml", &[]);
    assert!(!status.success());
    assert!(out.contains("UDP port 67"), "{out}");
    relay.stop();

    // the config names an interface that is gone
    in_netns("ip link del relayc2");
    for args in [&["--check"][..], &[]] {
        let (status, out) = run_relay("relay_v4.yaml", args);
        assert!(!status.success());
        assert!(out.contains("client_interfaces[1].name"), "{out}");
    }
    // a DHCP server's config
    let (status, out) = run_relay("relay_v4_server.yaml", &["--check"]);
    assert!(!status.success(), "{out}");

    // the server is on the link of the clients: suspicious, but it can work
    in_netns("ip addr add 192.0.2.3/25 dev relayc1");
    let warning = "v4.servers: address 192.0.2.10 is on the link of \"relayc1\"";
    let (status, out) = run_relay("relay_v4_options.yaml", &["--check"]);
    assert!(status.success(), "{out}");
    assert!(out.contains(&format!("warning: {warning}")), "{out}");
    let log = RelayProcess::start("relay_v4_options.yaml", "relay_warning").stop();
    assert!(log.contains(warning), "{log}");
}

/// Plan §4.7: a user without rights and exactly these two capabilities is enough,
/// and without one of them the start fails instead of going on with less.
#[test]
fn exact_capabilities() {
    if !as_root("exact_capabilities") {
        return;
    }
    let _links = Links::new();
    let servers = fake_servers();
    let client = Port::open("relaycli1");
    let discover = message(1, T::Discover, |_| {});

    let unicast = Unprivileged::new("relay_v4_two_servers.yaml");
    for (capabilities, error) in [
        ("", "CAP_NET_BIND_SERVICE"),
        ("net_raw", "CAP_NET_BIND_SERVICE"),
        ("net_bind_service", "CAP_NET_RAW"),
        // more rights, but not the right ones
        ("net_bind_service,net_admin", "v4.client_reply"),
    ] {
        let (status, out) = output(unicast.command(capabilities));
        assert_eq!(status.code(), Some(1), "{capabilities:?}: {out}");
        assert!(out.contains(error), "{capabilities:?}: {out}");
        assert!(!out.contains("dora-relay started"), "{out}");
    }
    // validation needs none
    let mut check = unicast.command("");
    check.arg("--check");
    let (status, out) = output(check);
    assert!(status.success(), "{out}");

    let relay = RelayProcess::spawn(unicast.command("net_bind_service,net_raw"), "relay_caps");
    let uid = Unprivileged::UID.to_string();
    assert_eq!(relay.proc_status("Uid").split('\t').next(), Some(&uid[..]));
    // bits 10 and 13
    for set in ["CapPrm", "CapEff", "CapBnd"] {
        assert_eq!(relay.proc_status(set), "0000000000002400", "{set}");
    }
    client.send(&from_client(&discover));
    let request = servers.receive(WAIT, |_| true).expect("the request");
    let mut offer = answer(&request.payload, YIADDR);
    servers.send(&from_server(SERVER_A, &offer));
    let packet = client.receive(WAIT, |_| true).expect("the offer");
    assert_eq!(packet.to_mac, [2, 0, 0, 0, 0, 1]);
    offer[10] = 0x80;
    servers.send(&from_server(SERVER_A, &offer));
    let packet = client.receive(WAIT, |_| true).expect("the offer");
    assert_eq!(packet.to_mac, BROADCAST_MAC);
    relay.stop();
    drop(unicast);
    while servers.receive(SHORT, |_| true).is_some() {}

    // one is enough if all replies are broadcast
    let broadcast = Unprivileged::new("relay_v4_options.yaml");
    let relay = RelayProcess::spawn(
        broadcast.command("net_bind_service"),
        "relay_caps_broadcast",
    );
    assert_eq!(relay.proc_status("CapEff"), "0000000000000400");
    client.send(&from_client(&discover));
    assert!(servers.receive(WAIT, |_| true).is_some());
    relay.stop();
}

/// A DHCP server on this host has the port, even if it shares it or has it for one
/// address only: the relay agent must not start and get some of the messages.
#[test]
fn server_on_the_same_host() {
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, SockaddrIn, bind, setsockopt, socket, sockopt,
    };
    use std::os::fd::AsRawFd;

    if !as_root("server_on_the_same_host") {
        return;
    }
    let _links = Links::new();
    let server = |addr: Ipv4Addr| {
        within_netns(|| {
            let flags = SockFlag::SOCK_CLOEXEC;
            let fd = socket(AddressFamily::Inet, SockType::Datagram, flags, None).unwrap();
            setsockopt(&fd, sockopt::ReuseAddr, &true).unwrap();
            setsockopt(&fd, sockopt::ReusePort, &true).unwrap();
            let addr = SockaddrIn::from(std::net::SocketAddrV4::new(addr, 67));
            bind(fd.as_raw_fd(), &addr).map(|()| fd)
        })
    };
    for addr in [Ipv4Addr::UNSPECIFIED, GIADDR_1] {
        let socket = server(addr).unwrap();
        let (status, out) = run_relay("relay_v4.yaml", &[]);
        assert_eq!(status.code(), Some(1), "{addr}: {out}");
        assert!(out.contains("UDP port 67"), "{addr}: {out}");
        drop(socket);
    }
    // nor can one take messages away later
    let relay = RelayProcess::start("relay_v4.yaml", "relay_same_host");
    for addr in [Ipv4Addr::UNSPECIFIED, GIADDR_1] {
        assert_eq!(server(addr).err(), Some(nix::errno::Errno::EADDRINUSE));
    }
    relay.stop();
}

/// The settings that differ from the defaults, on the wire
#[test]
fn other_settings() {
    if !as_root("other_settings") {
        return;
    }
    let _links = Links::new();
    // Our address has a label, and there is another one. Without a choice there is
    // no start.
    in_netns("ip addr flush dev relayc1");
    in_netns("ip addr add 198.51.100.1/24 dev relayc1 label relayc1:1");
    in_netns("ip addr add 198.51.100.2/24 dev relayc1");
    let (status, out) = run_relay("relay_v4.yaml", &["--check"]);
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(
        out.contains("client_interfaces[0].v4.giaddr") && out.contains("choose one"),
        "{out}"
    );

    let servers = fake_servers();
    let relay = RelayProcess::start("relay_v4_options.yaml", "relay_options");
    let client = Port::open("relaycli1");
    let unlisted = Port::open("relaycli2");

    // an interface that isn't listed, though it has an address
    unlisted.send(&from_client(&message(2, T::Discover, |_| {})));
    assert_eq!(servers.receive(SHORT, |_| true), None);

    // a short message, not padded either
    let discover = &message(1, T::Discover, |_| {})[..244];
    client.send(&from_client(discover));
    let mut expected = discover.to_vec();
    expected[3] = 1;
    expected[24..28].copy_from_slice(&GIADDR_1.octets());
    let packet = servers.receive(WAIT, |_| true).expect("the request");
    assert_eq!((packet.source, packet.destination), (GIADDR_1, SERVER_A));
    assert_eq!(packet.payload, expected);
    assert_eq!(
        servers.receive(SHORT, |_| true),
        None,
        "one server, one copy"
    );

    // from a relay agent on the link, which sends to our address
    let downstream = Ipv4Addr::new(198, 51, 100, 9);
    let mut relayed = message(1, T::Discover, |_| {});
    relayed[3] = 2;
    relayed[24..28].copy_from_slice(&downstream.octets());
    relayed[240..249].copy_from_slice(&[53, 1, 1, 82, 3, 1, 1, 7, 255]);
    let from_relay = |payload: &[u8]| Packet {
        to_mac: mac_in_netns("relayc1"),
        source: downstream,
        destination: Ipv4Addr::new(198, 51, 100, 2),
        source_port: 67,
        ..from_client(payload)
    };
    client.send(&from_relay(&relayed));
    let packet = servers.receive(WAIT, |_| true).expect("the request");
    assert_eq!(packet.source, GIADDR_1);
    relayed[3] = 3;
    assert_eq!(packet.payload, relayed);
    // one hop more than `max_hops`
    client.send(&from_relay(&relayed));
    assert_eq!(servers.receive(SHORT, |_| true), None);

    // no broadcast flag, and a broadcast nevertheless; short too
    let offer = &answer(&expected[..].repeat(2)[..300], YIADDR)[..252];
    assert_eq!(offer[10] & 0x80, 0);
    servers.send(&from_server(SERVER_A, offer));
    let packet = client.receive(WAIT, |_| true).expect("the offer");
    assert_eq!(packet.to_mac, BROADCAST_MAC);
    assert_eq!(packet.source, GIADDR_1);
    assert_eq!(packet.payload, offer);

    // `rate_limit: 5`, with a bucket that is full again
    thread::sleep(SECOND);
    let start = Instant::now();
    for _ in 0..50 {
        client.send(&from_client(discover));
    }
    for _ in 0..5 {
        assert!(servers.receive(WAIT, |_| true).is_some());
    }
    let more = (0..45)
        .take_while(|_| servers.receive(SHORT, |_| true).is_some())
        .count();
    // what was refilled meanwhile
    let refilled = start.elapsed().as_secs() as usize * 5 + 5;
    assert!(more <= refilled.min(40), "{more}, {refilled}");

    let log = relay.stop();
    assert!(
        log.contains(
            "interface=(others) requests=0 replies=0 send_errors=0 dropped=unknown_interface=1"
        ),
        "{log}"
    );
    assert!(log.contains("too_many_hops=1"), "{log}");
    // no hardware address at any level
    assert!(
        !log.contains("02:00:00") && !log.contains("[2, 0, 0"),
        "{log}"
    );
}

/// T-v4-5: each link gets the replies with its address in `giaddr`, and no others.
/// T-v4-1: requests to an address of the relay agent or of the subnet's broadcast
/// address are relayed like those to 255.255.255.255.
#[test]
fn each_link_gets_its_own() {
    if !as_root("each_link_gets_its_own") {
        return;
    }
    let _links = Links::new();
    let servers = fake_servers();
    let _relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_links");
    let clients = [Port::open("relaycli1"), Port::open("relaycli2")];
    let networks = [(GIADDR_1, "relayc1"), (GIADDR_2, "relayc2")];

    for (at, (giaddr, inside)) in networks.into_iter().enumerate() {
        let host = |last| {
            let [a, b, c, _] = giaddr.octets();
            Ipv4Addr::new(a, b, c, last)
        };
        let discover = message(1, T::Discover, |_| {});
        for (to_mac, destination) in [
            (mac_in_netns(inside), giaddr),
            // of the upstream interface
            (mac_in_netns(inside), Ipv4Addr::new(192, 0, 2, 2)),
            (BROADCAST_MAC, host(255)),
        ] {
            clients[at].send(&Packet {
                to_mac,
                source: host(33),
                destination,
                ..from_client(&discover)
            });
            for server in [SERVER_A, SERVER_B] {
                let packet = servers.receive(WAIT, |_| true).expect("the request");
                assert_eq!((packet.source, packet.destination), (giaddr, server));
                assert_eq!(packet.payload[24..28], giaddr.octets());
            }
        }
        for flags in [0, 0x80] {
            let mut offer = answer(&discover, host(120));
            offer[10] = flags;
            offer[24..28].copy_from_slice(&giaddr.octets());
            // whichever of the relay agent's addresses the server sends to
            for destination in [GIADDR_1, GIADDR_2, Ipv4Addr::new(192, 0, 2, 2)] {
                servers.send(&Packet {
                    destination,
                    ..from_server(SERVER_A, &offer)
                });
                let packet = clients[at].receive(WAIT, |_| true).expect("the offer");
                assert_eq!(packet.source, giaddr);
                assert_eq!(packet.to_mac == BROADCAST_MAC, flags != 0);
                assert_eq!(packet.payload, offer);
            }
        }
        assert_eq!(clients[1 - at].receive(SHORT, |_| true), None);
    }
}

/// "Unnumbered" links: the interface has a /32 that it shares with another one, so
/// neither a route nor the source address leads to the clients. An interface without
/// any address can't be used, and says so.
#[test]
fn link_without_a_subnet() {
    if !as_root("link_without_a_subnet") {
        return;
    }
    let _links = Links::new();
    in_netns("ip addr flush dev relayc1");
    in_netns("ip addr add 198.51.100.1/32 dev relayc1");
    // later, so that the kernel finds this one first when it looks for the address
    in_netns("ip addr add 198.51.100.1/32 dev relayup");
    let servers = fake_servers();
    let relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_unnumbered");
    let client = Port::open("relaycli1");
    client.send(&from_client(&message(1, T::Discover, |_| {})));
    let request = servers.receive(WAIT, |_| true).expect("the request");
    assert_eq!(request.source, GIADDR_1);
    for (flags, to_mac) in [(0, [2, 0, 0, 0, 0, 1]), (0x80, BROADCAST_MAC)] {
        let mut offer = answer(&request.payload, YIADDR);
        offer[10] = flags;
        servers.send(&from_server(SERVER_A, &offer));
        let packet = client.receive(WAIT, |_| true).expect("the offer");
        assert_eq!((packet.to_mac, packet.source), (to_mac, GIADDR_1));
        assert_eq!(packet.payload, offer);
    }
    relay.stop();

    in_netns("ip addr flush dev relayc2");
    for args in [&["--check"][..], &[]] {
        let (status, out) = run_relay("relay_v4_two_servers.yaml", args);
        assert_eq!(status.code(), Some(1), "{out}");
        assert!(
            out.contains("client_interfaces[1].v4.giaddr") && out.contains("no usable IPv4"),
            "{out}"
        );
    }
}

/// The relay agent keeps no state: a reply to what it relayed before it was killed
/// still reaches the client.
#[test]
fn restart_between_request_and_reply() {
    if !as_root("restart_between_request_and_reply") {
        return;
    }
    let _links = Links::new();
    let servers = fake_servers();
    let client = Port::open("relaycli1");
    let relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_restart");
    client.send(&from_client(&message(1, T::Discover, |_| {})));
    let request = servers.receive(WAIT, |_| true).expect("the request");
    drop(relay); // SIGKILL

    let offer = answer(&request.payload, YIADDR);
    servers.send(&from_server(SERVER_A, &offer));
    assert_eq!(client.receive(SHORT, |_| true), None);
    let relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_restart_2");
    servers.send(&from_server(SERVER_A, &offer));
    let packet = client.receive(WAIT, |_| true).expect("the offer");
    assert_eq!(packet.payload, offer);

    let log = relay.stop_with("INT");
    assert!(log.contains("dora-relay stopped"), "{log}");
    assert!(log.contains("replies=1"), "{log}");
}

/// A request larger than the MTU towards the servers is fragmented, not lost.
#[test]
fn request_above_the_upstream_mtu() {
    if !as_root("request_above_the_upstream_mtu") {
        return;
    }
    let _links = Links::new();
    in_netns("ip link set relayup mtu 576");
    let servers = fake_servers();
    let relay = RelayProcess::start("relay_v4_two_servers.yaml", "relay_upstream_mtu");
    let client = Port::open("relaycli1");
    let mut discover = message(1, T::Discover, |_| {});
    for (len, whole) in [(576 - 28, true), (576 - 27, false), (1472, false)] {
        discover.resize(len, 0);
        client.send(&from_client(&discover));
        let mut expected = discover.clone();
        expected[3] = 1;
        expected[24..28].copy_from_slice(&GIADDR_1.octets());
        for server in [SERVER_A, SERVER_B] {
            let packet = servers.receive(WAIT, |_| true).expect("the request");
            assert_eq!(packet.destination, server);
            assert_eq!(packet.fragmented, !whole, "{len}");
            assert!(expected.starts_with(&packet.payload), "{len}");
            assert_eq!(packet.payload == expected, whole, "{len}");
        }
    }
    let log = relay.stop();
    assert!(log.contains("requests=3 replies=0 send_errors=0"), "{log}");
}
