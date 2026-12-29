//! Which network the server chooses for a client that it reaches through a router or a
//! relay agent: `dora-relay` between real links and dora's own servers, on PostgreSQL and
//! on redb.
//!
//! See `common/relay.rs` for the links. The tests need root and run themselves again with
//! sudo.
#[allow(dead_code)]
mod common;

use std::{
    net::{Ipv4Addr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use common::{
    env::DhcpServerEnv,
    relay::{
        BROADCAST_MAC, GIADDR_1, Links, Packet, Port, RelayProcess, SERVER, as_root, eventually,
        in_netns, mac_in_netns, within_netns,
    },
};
use dora_core::dhcproto::{
    Decodable, Decoder, Encodable,
    v4::{DhcpOption, Message, MessageType as T, OptionCode},
};

/// For what has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);
/// For what must not arrive.
const SHORT: Duration = Duration::from_millis(500);
/// The networks behind `relaycli1` and `relaycli2`
const NET_1: [u8; 3] = [198, 51, 100];
const NET_2: [u8; 3] = [203, 0, 113];

/// A message of the client with the hardware address 02:00:00:00:00:`mac`, padded to 300
/// bytes.
fn message(mac: u8, msg_type: T, edit: impl FnOnce(&mut Message)) -> Vec<u8> {
    let mut msg = Message::default();
    msg.set_chaddr(&[2, 0, 0, 0, 0, mac]);
    msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
    edit(&mut msg);
    let mut bytes = msg.to_vec().unwrap();
    bytes.resize(bytes.len().max(300), 0);
    bytes
}

fn by_broadcast(payload: Vec<u8>) -> Packet {
    Packet {
        to_mac: BROADCAST_MAC,
        source: Ipv4Addr::UNSPECIFIED,
        destination: Ipv4Addr::BROADCAST,
        source_port: 68,
        destination_port: 67,
        fragmented: false,
        checksum_valid: true,
        payload,
    }
}

/// From the client that has `ip` to the server, past the relay agent and through the
/// router on the same host
fn routed(ip: Ipv4Addr, payload: Vec<u8>) -> Packet {
    Packet {
        to_mac: mac_in_netns("relayc1"),
        source: ip,
        destination: SERVER,
        ..by_broadcast(payload)
    }
}

/// Send a client's message and return the answer to the client, if one comes within
/// `wait`.
fn exchange(port: &Port, request: &Packet, wait: Duration) -> Option<(Packet, Message)> {
    port.send(request);
    let xid = &request.payload[4..8];
    let packet = port.receive(wait, |p| {
        p.destination_port == 68 && p.payload[4..8] == *xid
    })?;
    let msg = Message::decode(&mut Decoder::new(&packet.payload)).unwrap();
    Some((packet, msg))
}

/// The rows of a network in the lease table, as the management API shows them
fn rows(srv: &DhcpServerEnv, net: [u8; 3]) -> Vec<String> {
    let [a, b, c] = net;
    let list = srv.api_get("/v1/leases/v4");
    let items = list.split_once("\"items\":").expect("items").1;
    items
        .split("},{")
        .filter(|item| item.contains(&format!("\"ip\":\"{a}.{b}.{c}.")))
        .map(str::to_owned)
        .collect()
}

/// When the only lease of a network ends, in the form of RFC 3339, which sorts by time
fn end_of_lease(srv: &DhcpServerEnv, net: [u8; 3]) -> String {
    let rows = rows(srv, net);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].contains("\"state\":\"leased\""), "{rows:?}");
    let (_, end) = rows[0].split_once("\"expires_at\":\"").expect("an end");
    end.split('"').next().unwrap().to_owned()
}

/// A renewal goes to the server directly (RFC 2131 §4.4.5), and the relay agent's host
/// only routes it. It extends the lease. Without a lease there is no answer and no new
/// one, until the client broadcasts and the relay agent forwards that.
fn renewal_past_the_relay_agent(embedded: bool) {
    let links = Links::new();
    let name = format!("relay_routed_{embedded}");
    let srv = DhcpServerEnv::start_with_links(embedded, "relay_v4_server.yaml", &name, || {
        links.connect_servers()
    });
    let relay = RelayProcess::start("relay_v4.yaml", &name);
    let port = Port::open("relaycli1");

    let discover = by_broadcast(message(1, T::Discover, |_| {}));
    let (_, offer) = exchange(&port, &discover, WAIT).expect("an offer");
    let ip = offer.yiaddr();
    assert_eq!(ip.octets()[..3], NET_1);
    let request = message(1, T::Request, |msg| {
        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
    });
    let (_, ack) = exchange(&port, &by_broadcast(request), WAIT).expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");

    // the client answers no ARP requests here
    in_netns(&format!(
        "ip neigh replace {ip} lladdr 02:00:00:00:00:01 dev relayc1 nud permanent"
    ));
    let renew = |mac| {
        message(mac, T::Request, |msg| {
            msg.set_ciaddr(ip);
        })
    };
    for _ in 0..2 {
        let before = end_of_lease(&srv, NET_1);
        // the end is stored in whole seconds
        thread::sleep(Duration::from_millis(1100));
        let (packet, ack) = exchange(&port, &routed(ip, renew(1)), WAIT).expect("an ack");
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        assert_eq!((ack.yiaddr(), ack.giaddr()), (ip, Ipv4Addr::UNSPECIFIED));
        // from the server, not from the relay agent
        assert_eq!((packet.source, packet.destination), (SERVER, ip));
        assert!(end_of_lease(&srv, NET_1) > before);
    }

    // also if the client names the server and its address in options as well
    let names_server = message(1, T::Request, |msg| {
        msg.set_ciaddr(ip);
        msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
    });
    let answer = exchange(&port, &routed(ip, names_server.clone()), WAIT);
    let (_, ack) = answer.expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
    assert_eq!(ack.yiaddr(), ip);

    // another client doesn't get the address, or take it away
    let before = rows(&srv, NET_1);
    let answer = exchange(&port, &routed(ip, renew(2)), SHORT);
    assert!(answer.is_none(), "{answer:?}");
    assert_eq!(rows(&srv, NET_1), before);

    let release = message(1, T::Release, |msg| {
        msg.set_ciaddr(ip);
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
    });
    port.send(&routed(ip, release));
    let leased = || {
        let rows = rows(&srv, NET_1);
        rows.iter().any(|row| row.contains("\"state\":\"leased\""))
    };
    assert!(eventually(|| !leased()));
    let released = rows(&srv, NET_1);
    for payload in [renew(1), names_server] {
        let answer = exchange(&port, &routed(ip, payload), SHORT);
        assert!(answer.is_none(), "{answer:?}");
        assert_eq!(rows(&srv, NET_1), released);
    }

    // REBINDING
    let rebind = Packet {
        source: ip,
        ..by_broadcast(renew(1))
    };
    let (_, ack) = exchange(&port, &rebind, WAIT).expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
    assert_eq!(ack.yiaddr(), ip);
    assert!(leased());

    let log = relay.stop();
    let counters = "interface=relayc1 requests=3 replies=3";
    assert!(log.contains(counters), "{counters:?} not in\n{log}");
}

#[test]
fn renewal_past_the_relay_agent_postgres() {
    if as_root("renewal_past_the_relay_agent_postgres") {
        renewal_past_the_relay_agent(false);
    }
}

#[test]
fn renewal_past_the_relay_agent_redb() {
    if as_root("renewal_past_the_relay_agent_redb") {
        renewal_past_the_relay_agent(true);
    }
}

/// A client that sends option 118 gets an address of its own link, and not the option:
/// without option 82, with it, and if there is no room for it.
fn option_118_of_a_client(embedded: bool) {
    let links = Links::new();
    let name = format!("relay_118_{embedded}");
    let srv = DhcpServerEnv::start_with_links(embedded, "relay_v4_server.yaml", &name, || {
        links.connect_servers()
    });
    let port = Port::open("relaycli1");
    let selection = || DhcpOption::SubnetSelection([203, 0, 113, 0].into());
    for (mac, config, server_id, large) in [
        (1, "relay_v4.yaml", SERVER, false),
        (2, "relay_v4_option82.yaml", GIADDR_1, false),
        // the relay agent takes at most 700 bytes with the option
        (3, "relay_v4_option82_long.yaml", SERVER, true),
    ] {
        let relay = RelayProcess::start(config, &format!("{name}_{mac}"));
        let send = |msg_type, edit: &dyn Fn(&mut Message)| {
            let payload = message(mac, msg_type, |msg| {
                let opts = msg.opts_mut();
                opts.insert(selection());
                if large {
                    for code in [224, 225] {
                        let filler =
                            DhcpOption::Unknown(dora_core::dhcproto::v4::UnknownOption::new(
                                OptionCode::from(code),
                                vec![7; 180],
                            ));
                        opts.insert(filler);
                    }
                }
                edit(msg);
            });
            let answer = exchange(&port, &by_broadcast(payload), WAIT);
            let (_, msg) = answer.unwrap_or_else(|| panic!("no answer, {config}"));
            let opts = msg.opts();
            assert!(!opts.contains(OptionCode::SubnetSelection), "{config}");
            assert_eq!(
                opts.get(OptionCode::ServerIdentifier),
                Some(&DhcpOption::ServerIdentifier(server_id)),
                "{config}"
            );
            msg
        };
        let offer = send(T::Discover, &|_| {});
        let ip = offer.yiaddr();
        assert!(offer.opts().has_msg_type(T::Offer), "{offer}");
        assert_eq!(ip.octets()[..3], NET_1, "{config}");
        let ack = send(T::Request, &|msg| {
            let opts = msg.opts_mut();
            opts.insert(DhcpOption::RequestedIpAddress(ip));
            opts.insert(DhcpOption::ServerIdentifier(server_id));
        });
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        assert_eq!(ack.yiaddr(), ip);
        // REBINDING
        let ack = send(T::Request, &|msg| {
            msg.set_ciaddr(ip);
        });
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        assert_eq!(ack.yiaddr(), ip);

        let leased = rows(&srv, NET_1);
        assert_eq!(leased.len(), usize::from(mac), "{leased:?}");
        assert_eq!(rows(&srv, NET_2), Vec::<String>::new());
        let log = relay.stop();
        assert!(
            log.contains("interface=relayc1 requests=3 replies=3"),
            "{log}"
        );
        assert_eq!(log.contains(" option_82_omitted=3"), large, "{log}");
    }
}

#[test]
fn option_118_of_a_client_postgres() {
    if as_root("option_118_of_a_client_postgres") {
        option_118_of_a_client(false);
    }
}

#[test]
fn option_118_of_a_client_redb() {
    if as_root("option_118_of_a_client_redb") {
        option_118_of_a_client(true);
    }
}

/// A device that asks for addresses for others, with its own in `giaddr`
struct Requester {
    socket: UdpSocket,
    addr: Ipv4Addr,
}

impl Requester {
    /// On the host of the relay agent, which doesn't run
    fn new(addr: Ipv4Addr) -> Self {
        in_netns(&format!("ip addr add {addr}/24 dev relayup"));
        let socket = within_netns(|| UdpSocket::bind((addr, 67)).unwrap());
        Self { socket, addr }
    }

    /// Ask for something in the network `net`, and return the answer, if there is one.
    fn ask(
        &self,
        net: [u8; 3],
        msg_type: T,
        edit: impl FnOnce(&mut Message),
        wait: Duration,
    ) -> Option<Message> {
        let selection = Ipv4Addr::new(net[0], net[1], net[2], 0);
        let request = message(1, msg_type, |msg| {
            msg.set_giaddr(self.addr);
            msg.opts_mut()
                .insert(DhcpOption::SubnetSelection(selection));
            edit(msg);
        });
        self.socket.send_to(&request, (SERVER, 67)).unwrap();
        let end = Instant::now() + wait;
        let mut buf = [0; 2048];
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let left = left.max(Duration::from_millis(1));
            self.socket.set_read_timeout(Some(left)).unwrap();
            let Ok((len, _)) = self.socket.recv_from(&mut buf) else {
                break;
            };
            if buf[4..8] == request[4..8] {
                let msg = Message::decode(&mut Decoder::new(&buf[..len])).unwrap();
                // to a requester that may use it, the option is returned in every answer
                assert_eq!(
                    msg.opts().get(OptionCode::SubnetSelection),
                    Some(&DhcpOption::SubnetSelection(selection))
                );
                return Some(msg);
            }
        }
        None
    }
}

/// A requester in `subnet_selection_from` gets addresses of the networks that it names.
/// One that isn't there gets no answer, and no NAK for a lease it has.
fn requester_with_option_118(embedded: bool) {
    let links = Links::new();
    let name = format!("requester_{embedded}");
    let srv = DhcpServerEnv::start_with_links(embedded, "subnet_selection.yaml", &name, || {
        links.connect_servers()
    });
    let listed = Requester::new(Ipv4Addr::new(192, 0, 2, 10));
    let other = Requester::new(Ipv4Addr::new(192, 0, 2, 11));

    let mut leased = Vec::new();
    for net in [NET_1, NET_2] {
        let offer = listed
            .ask(net, T::Discover, |_| {}, WAIT)
            .expect("an offer");
        assert!(offer.opts().has_msg_type(T::Offer), "{offer}");
        let ip = offer.yiaddr();
        assert_eq!(ip.octets()[..3], net);
        let select = |msg: &mut Message| {
            msg.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
            msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
        };
        let renew = |msg: &mut Message| {
            msg.set_ciaddr(ip);
        };
        let ack = listed.ask(net, T::Request, select, WAIT).expect("an ack");
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        let ack = listed.ask(net, T::Request, renew, WAIT).expect("an ack");
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        assert_eq!(ack.yiaddr(), ip);

        let before = rows(&srv, net);
        assert_eq!(before.len(), 1, "{before:?}");
        assert!(other.ask(net, T::Discover, |_| {}, SHORT).is_none());
        assert!(other.ask(net, T::Request, renew, SHORT).is_none());
        assert_eq!(rows(&srv, net), before);
        leased.push(ip);
    }
    // the network it names counts for a renewal too
    let wrong = |msg: &mut Message| {
        msg.set_ciaddr(leased[1]);
    };
    let nak = listed.ask(NET_1, T::Request, wrong, WAIT).expect("a nak");
    assert!(nak.opts().has_msg_type(T::Nak), "{nak}");
}

#[test]
fn requester_with_option_118_postgres() {
    if as_root("requester_with_option_118_postgres") {
        requester_with_option_118(false);
    }
}

#[test]
fn requester_with_option_118_redb() {
    if as_root("requester_with_option_118_redb") {
        requester_with_option_118(true);
    }
}
