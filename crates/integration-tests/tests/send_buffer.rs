//! Replies to relay agents and clients that can't be reached wait in the kernel, in a send
//! buffer that all replies of the protocol share. The replies to others are sent all the
//! same, and the server goes on if the buffer has no room.
//!
//! Such replies wait for about 3 seconds by default. Here the server's host looks for a
//! neighbour for [`HOLD`] seconds, much longer than anything the tests wait for. So they
//! don't depend on how fast the machine is, and none of them waits until that time is over.
#[allow(dead_code)]
mod common;

use std::{net::Ipv4Addr, time::Duration};

use common::{
    env::DhcpServerEnv,
    relay::{
        BROADCAST_MAC, Links, NETNS, Packet, Port, as_root, eventually, largest_buffers, mac_in,
        within,
    },
    relay_v6::{CLIENTS, LinksV6, UPSTREAM, Udp, ip, run_in},
};
use dora_core::dhcproto::{
    Encodable,
    v4::{self, DhcpOption, Message, MessageType},
};

const SERVER_NETNS: &str = "dora_test";
/// Seconds: the kernel asks for a neighbour once a second.
const HOLD: u32 = 30;
/// For a reply that has to arrive. It takes that long only if something is wrong.
const WAIT: Duration = Duration::from_secs(5);

/// With the options [`ONE`]: more than the default buffer, less than the granted one.
const NEIGHBOURS_V6: u16 = 100;
const NEIGHBOURS_V4: u8 = 120;

/// Options of the DHCPv6 config
const ONE: &[u16] = &[65001];
/// With these the replies to [`NEIGHBOURS_V6`] need more than the 2 MiB that dora can get.
const ALL: &[u16] = &[
    65001, 65002, 65003, 65004, 65005, 65006, 65007, 65008, 65009, 65010, 65011,
];
/// What dora asks for, as the kernel counts it
const WANTED: usize = 2 << 20;

/// Have the server's host look for neighbours on the link `relaysrv` for [`HOLD`] seconds.
fn look_longer(family: &str) {
    run_in(
        SERVER_NETNS,
        &format!("sysctl -qw net.{family}.neigh.relaysrv.mcast_solicit={HOLD}"),
    );
}

/// How many neighbours the server's host is looking for, `family` being `-4` or `-6`. A reply
/// waits for each.
fn looked_for(family: &str) -> usize {
    let show = format!("ip {family} neigh show dev relaysrv nud incomplete");
    run_in(SERVER_NETNS, &show).lines().count()
}

fn metric(srv: &DhcpServerEnv, name: &str) -> usize {
    let text = srv.api_get("/metrics-text");
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    line.map_or(0, |value| value.trim().parse().unwrap())
}

fn received_v6(srv: &DhcpServerEnv) -> usize {
    metric(srv, "v6_recv_type_counts{v6_message_type=\"inforeq\"}")
}

fn sent_v6(srv: &DhcpServerEnv) -> usize {
    metric(srv, "v6_sent_type_counts{v6_message_type=\"reply\"}")
}

/// An Information-request (RFC 8415 §18.2.6) of the client with this number.
fn information_request(client: u16, wants: &[u16]) -> Vec<u8> {
    let [high, low] = client.to_be_bytes();
    let wants: Vec<u8> = wants.iter().flat_map(|code| code.to_be_bytes()).collect();
    [
        // type and transaction ID, then Client Identifier, Elapsed Time and Option Request
        &[11, 0, high, low][..],
        &[0, 1, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, high, low],
        &[0, 8, 0, 2, 0, 0],
        &[0, 6, 0, wants.len() as u8],
        &wants,
    ]
    .concat()
}

/// The DHCPv6 server, and a socket on its link.
struct SetupV6 {
    srv: DhcpServerEnv,
    clients: Udp,
    _links: LinksV6,
}

impl SetupV6 {
    fn new(name: &str) -> Self {
        let links = LinksV6::new();
        let srv = DhcpServerEnv::start_v6_logged("send_buffer_v6.yaml", name, || {
            links.connect_servers();
            look_longer("ipv6");
        });
        // the source of a message may be an address that nobody has
        run_in(NETNS, "sysctl -qw net.ipv6.ip_nonlocal_bind=1");
        Self {
            srv,
            clients: Udp::open(NETNS, "relayup", 546),
            _links: links,
        }
    }

    /// Have the server reply to [`NEIGHBOURS_V6`] addresses that nobody has.
    fn reply_to_nobody(&self, wants: &[u16]) {
        for client in 1..=NEIGHBOURS_V6 {
            let source = format!("2001:db8::a:{client:x}");
            let msg = information_request(client, wants);
            self.clients.send(&source, CLIENTS, 547, &msg);
        }
        let all = usize::from(NEIGHBOURS_V6);
        assert!(eventually(|| received_v6(&self.srv) == all));
    }

    /// Check that a client which can be reached gets a reply to its only message.
    fn assert_answered(&self, client: u16) {
        let msg = information_request(client, ONE);
        self.clients.send(UPSTREAM, CLIENTS, 547, &msg);
        let reply = self.clients.receive(WAIT, |_| true).expect("a reply");
        assert_eq!(reply.destination, ip(UPSTREAM));
        // a Reply with the same transaction ID and the option
        assert_eq!(reply.payload[..4], [&[7], &msg[1..4]].concat());
        assert!(reply.payload.len() > 1400, "{}", reply.payload.len());
    }
}

/// Check that the log says how large the send buffer of the socket at `addr` is, and what to
/// do if the host didn't grant all of it.
fn assert_buffer_logged(log: &str, addr: &str) {
    let addr = format!("addr=Some({addr})");
    let line = log
        .lines()
        .find(|line| line.contains("send buffer") && line.contains(&addr));
    let line = line.unwrap_or_else(|| panic!("nothing about {addr}:\n{log}"));
    let granted = line.split("granted=").nth(1).unwrap();
    let granted: usize = granted.split(' ').next().unwrap().parse().unwrap();
    assert!(granted >= largest_buffers().0.min(WANTED), "{line}");
    let hint = line.contains("net.core.wmem_max") && line.contains("wanted=2097152");
    assert_eq!(hint, granted < WANTED, "{line}");
}

/// A client gets its reply while those to other addresses on the link wait.
#[test]
fn v6_client_is_answered_while_other_replies_wait() {
    if !as_root("v6_client_is_answered_while_other_replies_wait") {
        return;
    }
    let setup = SetupV6::new("send_buffer_v6");
    setup.reply_to_nobody(ONE);
    setup.assert_answered(1000);
    // none was given up, and all but one still wait
    let all = usize::from(NEIGHBOURS_V6);
    assert!(eventually(|| sent_v6(&setup.srv) == all + 1));
    assert!(eventually(|| looked_for("-6") == all));
    let log = setup.srv.log();
    assert!(!log.contains("request not answered"), "{log}");
    assert_buffer_logged(&log, "0.0.0.0:67");
    assert_buffer_logged(&log, "[::]:547");
}

/// A client on one link gets its reply while those to relay agents on another link wait.
#[test]
fn v4_client_is_answered_while_other_replies_wait() {
    if !as_root("v4_client_is_answered_while_other_replies_wait") {
        return;
    }
    let links = Links::new();
    let srv = DhcpServerEnv::start_logged("send_buffer_v4.yaml", "send_buffer_v4", || {
        links.connect_servers();
        look_longer("ipv4");
    });
    let message = |client: u8, msg_type, giaddr: Ipv4Addr| {
        let mut msg = Message::default();
        msg.set_xid(u32::from(client));
        msg.set_chaddr(&[2, 0, 0, 0, 0, client]);
        msg.set_giaddr(giaddr);
        msg.set_flags(v4::Flags::default().set_broadcast());
        msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
        let wants = (224..=228).map(v4::OptionCode::from).collect();
        msg.opts_mut()
            .insert(DhcpOption::ParameterRequestList(wants));
        msg.to_vec().unwrap()
    };

    let server_mac = mac_in(SERVER_NETNS, "relaysrv");
    let agents = within(NETNS, || Port::open("relayup"));
    for agent in 1..=NEIGHBOURS_V4 {
        // no lease comes of it, so there is nothing to write
        let giaddr = Ipv4Addr::new(192, 0, 2, 100 + agent);
        agents.send(&Packet {
            to_mac: server_mac,
            source: giaddr,
            destination: Ipv4Addr::new(192, 0, 2, 1),
            source_port: 67,
            destination_port: 67,
            fragmented: false,
            checksum_valid: true,
            payload: message(agent, MessageType::Inform, giaddr),
        });
    }
    let all = usize::from(NEIGHBOURS_V4);
    let received = || metric(&srv, "recv_type_counts{message_type=\"inform\"}");
    assert!(eventually(|| received() == all));

    let client = Port::open("dhcpcli");
    client.send(&Packet {
        to_mac: BROADCAST_MAC,
        source: Ipv4Addr::UNSPECIFIED,
        destination: Ipv4Addr::BROADCAST,
        source_port: 68,
        destination_port: 67,
        fragmented: false,
        checksum_valid: true,
        payload: message(200, MessageType::Discover, Ipv4Addr::UNSPECIFIED),
    });
    let offer = client.receive(WAIT, |packet| packet.source_port == 67);
    let offer = offer.expect("an offer").payload;
    assert_eq!(offer[4..8], [0, 0, 0, 200]);

    // none was given up, and those to the relay agents still wait
    let sent = |kind| {
        metric(
            &srv,
            &format!("sent_type_counts{{message_type=\"{kind}\"}}"),
        )
    };
    assert!(eventually(|| (sent("ack"), sent("offer")) == (all, 1)));
    assert!(eventually(|| looked_for("-4") == all));
    let log = srv.log();
    assert!(!log.contains("request not answered"), "{log}");
}

/// A reply that finds no room is given up and logged, and only what was sent is counted. No
/// message stays in work, and clients are answered as soon as there is room.
#[test]
fn reply_without_room_is_given_up() {
    if !as_root("reply_without_room_is_given_up") {
        return;
    }
    let setup = SetupV6::new("send_buffer_full");
    let srv = &setup.srv;
    setup.reply_to_nobody(ALL);
    let given_up = || {
        let log = srv.log();
        let mut lines = log.lines().filter(|line| line.contains(" ERROR "));
        lines.any(|line| {
            line.contains("request not answered: failed to send the reply")
                && line.contains("no room in the send buffer within 100ms")
        })
    };
    assert!(eventually(given_up), "{}", srv.log());
    assert!(eventually(|| metric(srv, "in_flight") == 0));

    let sent = sent_v6(srv);
    let all = usize::from(NEIGHBOURS_V6);
    assert!((1..all).contains(&sent), "{sent}");
    assert_eq!(looked_for("-6"), sent);

    // stop looking, which also ends the waiting
    run_in(
        SERVER_NETNS,
        "ip -6 neigh flush dev relaysrv nud incomplete",
    );
    assert_eq!(looked_for("-6"), 0);
    setup.assert_answered(1000);
    assert!(eventually(|| sent_v6(srv) == sent + 1));
}
