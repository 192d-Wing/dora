//! What the servers send on their real ports, where `basic.rs` can't look: on a
//! port other than 67 every reply goes back to where the request came from.
//!
//! The test side owns only 192.168.2.99, so a socket on port 68 receives nothing
//! but broadcasts, unless the client's address is added to the interface.
#[allow(dead_code)]
mod common;

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use common::{
    env::{DhcpServerEnv, run_cmd},
    relay::{BROADCAST_MAC, Packet, Port},
};
use dora_core::{
    dhcproto::{
        Decodable, Decoder, Encodable,
        v4::{
            self, DhcpOption, Message, MessageType as T, OptionCode,
            relay::{RelayAgentInformation, RelayInfo},
        },
        v6,
    },
    hickory_proto::{
        op::{self, UpdateMessage},
        rr::{DNSClass, RData, RecordType},
    },
};

const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 1);
const TEST_SIDE: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 99);
const RESERVED: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 170);
const SHARED: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 180);
/// reserved for a port of the relay agent
const PORT_8: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 190);
/// All_DHCP_Relay_Agents_and_Servers and All_DHCP_Servers (RFC 8415 §7.1)
const LINK_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const SITE_GROUP: Ipv6Addr = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3);

fn start(embedded: bool, name: &str, v4_addrs: &[&str]) -> DhcpServerEnv {
    start_with("wire.yaml", embedded, name, v4_addrs)
}

fn start_with(config: &str, embedded: bool, name: &str, v4_addrs: &[&str]) -> DhcpServerEnv {
    let (ns, cli, srv, ip) = ("dora_test", "dhcpcli", "dhcpsrv", "192.168.2.1");
    if embedded {
        DhcpServerEnv::start_embedded_on(v4_addrs[0], config, name, ns, cli, srv, ip)
    } else {
        DhcpServerEnv::start_on(v4_addrs, config, name, ns, cli, srv, ip)
    }
}

/// Whether this test is running as root, which it needs for the ports. If not, it
/// is run again with sudo, like the servers, and the caller has nothing to do.
fn as_root(test: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        return true;
    }
    let mut command = Command::new("sudo");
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

/// A socket on the test side's interface.
fn socket(addr: &str) -> UdpSocket {
    let addr: SocketAddr = addr.parse().unwrap();
    let domain = socket2::Domain::for_address(addr);
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None).unwrap();
    socket.bind_device(Some(b"dhcpcli")).unwrap();
    socket.set_reuse_address(true).unwrap();
    if addr.is_ipv4() {
        socket.set_broadcast(true).unwrap();
    } else {
        socket.set_only_v6(true).unwrap();
    }
    socket.bind(&addr.into()).unwrap();
    socket.into()
}

/// The next answer to `xid`, if one comes within a second.
fn receive(socket: &UdpSocket, xid: u32) -> Option<(Message, Vec<u8>)> {
    let end = Instant::now() + Duration::from_secs(1);
    let mut buf = vec![0; 65_536];
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        socket
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .unwrap();
        let Ok((len, _)) = socket.recv_from(&mut buf) else {
            break;
        };
        let msg = Message::decode(&mut Decoder::new(&buf[..len])).unwrap();
        if msg.xid() == xid && msg.opcode() == v4::Opcode::BootReply {
            return Some((msg, buf[..len].to_vec()));
        }
    }
    None
}

/// A message of the client with the hardware address 02:00:00:00:00:`mac`.
fn message(mac: u8, msg_type: Option<T>, edit: impl FnOnce(&mut Message)) -> Message {
    let mut msg = Message::default();
    msg.set_chaddr(&[2, 0, 0, 0, 0, mac]);
    if let Some(msg_type) = msg_type {
        msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
        // as systemd-networkd and others send it (RFC 4361)
        let id = [&[255, 0, 0, 0, 1, 0, 3, 0, 1, 2, 0, 0, 0, 0][..], &[mac]].concat();
        msg.opts_mut().insert(DhcpOption::ClientIdentifier(id));
    }
    edit(&mut msg);
    msg
}

fn requested(ip: Ipv4Addr) -> DhcpOption {
    DhcpOption::RequestedIpAddress(ip)
}

/// A client on the server's link.
struct Client(UdpSocket);

impl Client {
    fn new() -> Self {
        Self(socket("0.0.0.0:68"))
    }

    fn send(&self, msg: &Message, to: Ipv4Addr) -> Option<Message> {
        self.0.send_to(&msg.to_vec().unwrap(), (to, 67)).unwrap();
        receive(&self.0, msg.xid()).map(|(msg, _)| msg)
    }

    /// Broadcast a message and ask for a broadcast answer.
    fn broadcast(&self, mut msg: Message) -> Option<Message> {
        msg.set_flags(v4::Flags::default().set_broadcast());
        self.send(&msg, Ipv4Addr::BROADCAST)
    }
}

/// The lease of `ip` as the management API shows it, without the `reserved` row
/// that comes from the config.
fn leases(srv: &DhcpServerEnv, ip: Ipv4Addr) -> Vec<String> {
    let list = srv.api_get(&format!("/v1/leases/v4?ip={ip}"));
    let items = list.split_once("\"items\":").expect("items").1;
    items
        .split("},{")
        .filter(|item| item.contains(&format!("\"{ip}\"")) && item.contains("client_id"))
        .map(str::to_owned)
        .collect()
}

/// The type of a DHCID record
const DHCID: RecordType = RecordType::Unknown(49);

/// Answers every DNS update with NOERROR and reports (name, type, class) of what
/// it changes. Of a DHCID it also checks the identifier type: 2, a DUID, which is
/// what [`message`] puts in the client identifier (RFC 4701 §3.3).
fn dns_server() -> mpsc::Receiver<(String, RecordType, DNSClass)> {
    // A server of an earlier test in this process may still have the port, but
    // the last socket that was bound gets the datagrams.
    let socket = socket(&format!("{TEST_SIDE}:9953"));
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0; 2048];
        while let Ok((len, src)) = socket.recv_from(&mut buf) {
            let request = op::Message::from_vec(&buf[..len]).unwrap();
            let mut response =
                op::Message::new(request.id, op::MessageType::Response, op::OpCode::Update);
            response.metadata.response_code = op::ResponseCode::NoError;
            response.queries = request.queries.clone();
            socket.send_to(&response.to_vec().unwrap(), src).unwrap();
            for update in request.updates() {
                if let RData::Unknown { code: DHCID, rdata } = &update.data {
                    assert!(rdata.anything.starts_with(&[0, 2, 1]), "{rdata:?}");
                }
                let change = (
                    update.name.to_string(),
                    update.record_type(),
                    update.dns_class,
                );
                if tx.send(change).is_err() {
                    return;
                }
            }
        }
    });
    rx
}

/// A client with a reservation from the first DISCOVER to its release: addresses,
/// options, storage and DNS.
fn reserved_client_lifecycle(embedded: bool) {
    let mut srv = start(embedded, "wire_lifecycle", &["0.0.0.0:67"]);
    let dns = dns_server();
    let client = Client::new();
    // option 81 with a partial name: flags S and E, and no terminating label. The
    // domain comes from the network, not from the reservation.
    let name = DhcpOption::Unknown(v4::UnknownOption::new(
        OptionCode::ClientFQDN,
        b"\x05\0\0\x05host1".to_vec(),
    ));

    // no option 55: the standard set of what is configured, and no router
    let offer = client
        .broadcast(message(1, Some(T::Discover), |_| {}))
        .expect("an offer");
    assert!(offer.opts().has_msg_type(T::Offer));
    assert_eq!(offer.yiaddr(), RESERVED);
    let opts = offer.opts();
    assert_eq!(
        opts.get(OptionCode::SubnetMask),
        Some(&DhcpOption::SubnetMask([255, 255, 255, 0].into()))
    );
    assert!(opts.get(OptionCode::DomainNameServer).is_some());
    assert!(opts.get(OptionCode::DomainName).is_some());
    assert!(opts.get(OptionCode::Router).is_none());
    assert_eq!(leases(&srv, RESERVED).len(), 1);

    let ack = client
        .broadcast(message(1, Some(T::Request), |msg| {
            let opts = msg.opts_mut();
            opts.insert(requested(RESERVED));
            opts.insert(DhcpOption::ServerIdentifier(SERVER));
            opts.insert(name.clone());
        }))
        .expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack));
    assert_eq!(ack.yiaddr(), RESERVED);
    assert_eq!(
        ack.opts().get(OptionCode::AddressLeaseTime),
        Some(&DhcpOption::AddressLeaseTime(7200))
    );
    let row = leases(&srv, RESERVED);
    assert_eq!(row.len(), 1);
    assert!(row[0].contains("\"state\":\"leased\""), "{row:?}");
    assert!(row[0].contains("020000000001"), "{row:?}");

    let wait = |wanted: (&str, RecordType, DNSClass)| {
        let end = Instant::now() + Duration::from_secs(5);
        while let Ok(change) = dns.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if (&change.0[..], change.1, change.2) == wanted {
                return;
            }
        }
        panic!("no DNS update {wanted:?}");
    };
    wait(("host1.example.com.", RecordType::A, DNSClass::IN));
    wait(("host1.example.com.", DHCID, DNSClass::IN));
    wait(("170.2.168.192.in-addr.arpa.", RecordType::PTR, DNSClass::IN));

    // the lease is still there after a restart, and so is the server identifier
    srv.restart("KILL");
    assert_eq!(leases(&srv, RESERVED), row);

    // renewal, from and to the client's address
    run_cmd(&format!("sudo ip addr add {RESERVED}/32 dev dhcpcli"));
    let renew = message(1, Some(T::Request), |msg| {
        msg.set_ciaddr(RESERVED);
        msg.opts_mut().insert(name);
    });
    let ack = client.send(&renew, SERVER).expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack));
    assert_eq!(ack.yiaddr(), RESERVED);
    assert_eq!(leases(&srv, RESERVED).len(), 1);

    // another client can't release it
    let release = |mac| {
        message(mac, Some(T::Release), |msg| {
            msg.set_ciaddr(RESERVED);
        })
    };
    assert!(client.send(&release(9), SERVER).is_none());
    assert!(leases(&srv, RESERVED)[0].contains("\"state\":\"leased\""));
    assert!(client.send(&release(1), SERVER).is_none());
    let rows = leases(&srv, RESERVED);
    assert!(
        !rows.iter().any(|row| row.contains("\"state\":\"leased\"")),
        "{rows:?}"
    );
    wait(("host1.example.com.", RecordType::A, DNSClass::NONE));

    // a renewal without a stored lease, as after an upgrade: it keeps the address
    let ack = client.send(&renew, SERVER).expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack));
    assert!(leases(&srv, RESERVED)[0].contains("\"state\":\"leased\""));

    // BOOTP gets the same address, without DHCP options
    let reply = client.broadcast(message(1, None, |_| {})).expect("a reply");
    assert_eq!(reply.yiaddr(), RESERVED);
    assert_eq!(reply.opts().msg_type(), None);
    assert!(reply.opts().get(OptionCode::AddressLeaseTime).is_none());
    assert!(reply.opts().get(OptionCode::DomainNameServer).is_some());
}

#[test]
fn reserved_client_lifecycle_postgres() {
    if !as_root("reserved_client_lifecycle_postgres") {
        return;
    }
    reserved_client_lifecycle(false);
}

#[test]
fn reserved_client_lifecycle_redb() {
    if !as_root("reserved_client_lifecycle_redb") {
        return;
    }
    reserved_client_lifecycle(true);
}

/// An address is reserved through the API while another client has it: the lease
/// table, the reservation and the NAK have to work together to move both clients.
fn reserve_a_leased_address(embedded: bool) {
    let srv = start(embedded, "wire_reserve", &["0.0.0.0:67"]);
    let client = Client::new();
    let lease = |mac| {
        let offer = client
            .broadcast(message(mac, Some(T::Discover), |_| {}))
            .expect("an offer");
        let ack = client
            .broadcast(message(mac, Some(T::Request), |msg| {
                msg.opts_mut().insert(requested(offer.yiaddr()));
                msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
            }))
            .expect("an ack");
        assert!(ack.opts().has_msg_type(T::Ack));
        assert_eq!(ack.yiaddr(), offer.yiaddr());
        ack
    };
    // a NAK is broadcast; an ACK goes to `ciaddr`, which nobody has here
    let naked = |mac, ip: Ipv4Addr| {
        let renew = message(mac, Some(T::Request), |msg| {
            msg.set_ciaddr(ip);
        });
        client
            .send(&renew, SERVER)
            .is_some_and(|nak| nak.opts().has_msg_type(T::Nak))
    };

    let ip = lease(20).yiaddr();
    assert!(!naked(20, ip));
    srv.api_post(
        "/v1/actions/create-reservation",
        &format!(
            r#"{{"family":"v4","reservation":{{"ip":"{ip}","match":{{"chaddr":"02:00:00:00:00:15"}}}}}}"#
        ),
    );
    // the DHCP server of another process reads it from the database
    thread::sleep(Duration::from_secs(6));

    // the client it is for has to wait, on an address from the pool
    let pool = lease(0x15).yiaddr();
    assert_ne!(pool, ip);
    assert!(leases(&srv, ip)[0].contains("\"state\":\"leased\""));
    // the one that has it is sent away and gives it up
    assert!(naked(20, ip));
    assert_ne!(lease(20).yiaddr(), ip);
    assert!(naked(0x15, pool));
    let ack = lease(0x15);
    assert_eq!(ack.yiaddr(), ip);
    // with the options of the network
    assert!(ack.opts().get(OptionCode::SubnetMask).is_some());
    assert!(ack.opts().get(OptionCode::DomainNameServer).is_some());
    assert!(!naked(0x15, ip));
    let rows = leases(&srv, ip);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains("020000000015"), "{rows:?}");
}

#[test]
fn reserve_a_leased_address_postgres() {
    if !as_root("reserve_a_leased_address_postgres") {
        return;
    }
    reserve_a_leased_address(false);
}

#[test]
fn reserve_a_leased_address_redb() {
    if !as_root("reserve_a_leased_address_redb") {
        return;
    }
    reserve_a_leased_address(true);
}

/// Without a relay agent a DHCPNAK is broadcast to 255.255.255.255, also if the
/// client gave an address in `ciaddr` (RFC 2131 §4.1). A socket that doesn't own
/// `ciaddr` receives it only then.
#[test]
fn nak_is_broadcast() {
    if !as_root("nak_is_broadcast") {
        return;
    }
    let _srv = start(false, "wire_nak", &["0.0.0.0:67"]);
    let client = Client::new();
    // the client is reserved .170 and claims another address
    let renew = message(1, Some(T::Request), |msg| {
        msg.set_ciaddr([192, 168, 2, 130]);
    });
    let nak = client.send(&renew, SERVER).expect("a broadcast");
    assert!(nak.opts().has_msg_type(T::Nak));
    assert!(nak.yiaddr().is_unspecified() && nak.ciaddr().is_unspecified());
    assert_eq!(
        nak.opts().get(OptionCode::ClientIdentifier),
        renew.opts().get(OptionCode::ClientIdentifier)
    );
    assert_eq!(
        nak.opts().get(OptionCode::ServerIdentifier),
        Some(&DhcpOption::ServerIdentifier(SERVER))
    );
}

/// The value of a counter; `name` has the labels as well. 0 if it isn't there yet.
fn metric(srv: &DhcpServerEnv, name: &str) -> f64 {
    let text = srv.api_get("/metrics-text");
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    line.map_or(0.0, |value| value.trim().parse().unwrap())
}

/// The offers and the bytes that were sent.
fn sent_offers(srv: &DhcpServerEnv) -> (f64, f64) {
    (
        metric(srv, "sent_type_counts{message_type=\"offer\"}"),
        metric(srv, "dhcpv4_bytes_sent"),
    )
}

/// The options of `wire_large.yaml` and their lengths
const LARGE_OPTIONS: [(u8, usize); 10] = [
    (224, 240),
    (225, 240),
    (226, 240),
    (227, 240),
    (228, 240),
    (229, 240),
    (230, 240),
    (231, 240),
    (232, 100),
    (233, 40),
];

/// A message of the client that asks for all options of `wire_large.yaml`.
fn large(mac: u8, msg_type: T, edit: impl FnOnce(&mut Message)) -> Message {
    message(mac, Some(msg_type), |msg| {
        let codes = LARGE_OPTIONS.map(|(code, _)| OptionCode::from(code));
        msg.opts_mut()
            .insert(DhcpOption::ParameterRequestList(codes.to_vec()));
        edit(msg);
    })
}

fn assert_large_options(msg: &Message) {
    for (code, len) in LARGE_OPTIONS {
        let option = v4::UnknownOption::new(code.into(), vec![code; len]);
        assert_eq!(
            msg.opts().get(code.into()),
            Some(&DhcpOption::Unknown(option)),
            "{code}"
        );
    }
}

/// The first frame of the reply to `xid`, as it arrives at the client's interface.
fn first_frame(port: &Port, xid: u32) -> Packet {
    port.receive(Duration::from_secs(5), |packet| {
        packet.source_port == 67 && packet.payload[4..8] == xid.to_be_bytes()
    })
    .expect("a reply")
}

/// A reply that is larger than the MTU is broadcast in fragments, and counted once, with
/// its whole length.
#[test]
fn broadcast_reply_above_the_mtu() {
    if !as_root("broadcast_reply_above_the_mtu") {
        return;
    }
    let srv = start_with("wire_large.yaml", true, "wire_large", &["0.0.0.0:67"]);
    let client = Client::new();
    let port = Port::open("dhcpcli");
    assert_eq!(sent_offers(&srv), (0.0, 0.0));

    let discover = large(1, T::Discover, |msg| {
        msg.set_flags(v4::Flags::default().set_broadcast());
    });
    let bytes = discover.to_vec().unwrap();
    client.0.send_to(&bytes, (Ipv4Addr::BROADCAST, 67)).unwrap();
    let (offer, bytes) = receive(&client.0, discover.xid()).expect("an offer");
    assert!(bytes.len() > 2200, "{}", bytes.len());
    assert_eq!(offer.yiaddr(), RESERVED);
    assert_large_options(&offer);

    let frame = first_frame(&port, discover.xid());
    assert!(frame.fragmented);
    assert_eq!(frame.to_mac, BROADCAST_MAC);
    assert_eq!(frame.destination, Ipv4Addr::BROADCAST);
    assert!(bytes.starts_with(&frame.payload));
    assert_eq!(sent_offers(&srv), (1.0, bytes.len() as f64));
}

/// The same to the address that the client gets, at its hardware address, and to the one
/// that it has.
#[test]
fn unicast_reply_above_the_mtu() {
    if !as_root("unicast_reply_above_the_mtu") {
        return;
    }
    let _srv = start_with("wire_large.yaml", true, "wire_large", &["0.0.0.0:67"]);
    let client = Client::new();
    let port = Port::open("dhcpcli");
    let from_us = |msg_type, edit: &dyn Fn(&mut Message)| {
        large(40, msg_type, |msg| {
            msg.set_chaddr(&port.mac);
            edit(msg);
        })
    };
    let check = |xid, ip| {
        let frame = first_frame(&port, xid);
        assert!(frame.fragmented);
        assert_eq!((frame.to_mac, frame.destination), (port.mac, ip));
    };

    // the socket doesn't get this one: the address isn't on the interface yet
    let discover = from_us(T::Discover, &|_| {});
    let answer = client.send(&discover, Ipv4Addr::BROADCAST);
    assert!(answer.is_none(), "{answer:?}");
    let offer = first_frame(&port, discover.xid());
    let ip = offer.destination;
    assert_eq!(offer.payload[16..20], ip.octets());
    assert!(offer.fragmented);
    assert_eq!(offer.to_mac, port.mac);

    run_cmd(&format!("ip addr add {ip}/32 dev dhcpcli"));
    let request = from_us(T::Request, &|msg| {
        msg.opts_mut().insert(requested(ip));
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
    });
    let renew = from_us(T::Request, &|msg| {
        msg.set_ciaddr(ip);
    });
    for (request, to) in [(request, Ipv4Addr::BROADCAST), (renew, SERVER)] {
        let ack = client.send(&request, to).expect("an ack");
        assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
        assert_eq!(ack.yiaddr(), ip);
        assert_large_options(&ack);
        check(request.xid(), ip);
    }
}

/// The same to a relay agent, with option 82 at the end.
#[test]
fn relayed_reply_above_the_mtu() {
    if !as_root("relayed_reply_above_the_mtu") {
        return;
    }
    let _srv = start_with("wire_large.yaml", true, "wire_large", &["0.0.0.0:67"]);
    let relay = socket(&format!("{TEST_SIDE}:67"));
    let port = Port::open("dhcpcli");
    let mut info = RelayAgentInformation::default();
    info.insert(RelayInfo::AgentCircuitId(b"port 7".to_vec()));
    let discover = large(1, T::Discover, |msg| {
        msg.set_giaddr(TEST_SIDE);
        msg.opts_mut()
            .insert(DhcpOption::RelayAgentInformation(info));
    });
    let bytes = discover.to_vec().unwrap();
    relay.send_to(&bytes, (SERVER, 67)).unwrap();
    let (offer, bytes) = receive(&relay, discover.xid()).expect("an offer");
    assert_eq!(offer.yiaddr(), RESERVED);
    assert_large_options(&offer);
    assert!(bytes.ends_with(b"\x52\x08\x01\x06port 7\xff"));
    let frame = first_frame(&port, discover.xid());
    assert!(frame.fragmented);
    assert_eq!((frame.to_mac, frame.destination), (port.mac, TEST_SIDE));
}

/// A reply that fits the MTU is one packet, also if it fits to the byte.
#[test]
fn reply_that_fits_is_one_packet() {
    if !as_root("reply_that_fits_is_one_packet") {
        return;
    }
    let _srv = start_with("wire_large.yaml", true, "wire_large", &["0.0.0.0:67"]);
    let client = Client::new();
    let port = Port::open("dhcpcli");
    let exchange = |codes: std::ops::Range<u8>| {
        let discover = message(1, Some(T::Discover), |msg| {
            msg.set_flags(v4::Flags::default().set_broadcast());
            let codes = codes.map(OptionCode::from).collect();
            msg.opts_mut()
                .insert(DhcpOption::ParameterRequestList(codes));
        });
        let bytes = discover.to_vec().unwrap();
        client.0.send_to(&bytes, (Ipv4Addr::BROADCAST, 67)).unwrap();
        let (_, bytes) = receive(&client.0, discover.xid()).expect("an offer");
        (first_frame(&port, discover.xid()), bytes)
    };
    let (frame, small) = exchange(224..225);
    assert!(!frame.fragmented);
    assert_eq!(frame.payload, small);

    let (frame, bytes) = exchange(224..227);
    assert!(!frame.fragmented);
    let mtu = |mtu| {
        run_cmd(&format!(
            "ip netns exec dora_test ip link set dhcpsrv mtu {mtu}"
        ))
    };
    mtu(bytes.len() + 28);
    let (at_limit, same) = exchange(224..227);
    // but for the transaction ID
    assert_eq!(at_limit.payload[8..], frame.payload[8..]);
    assert_eq!(same.len(), bytes.len());
    assert!(!at_limit.fragmented);
}

/// A reply that is a little larger than the MTU has options in `sname` and `file` if the
/// client asks for an address: it may not be able to receive fragments yet. A client that
/// has an address gets the reply as it is.
#[test]
fn reply_is_overloaded_to_fit_the_link() {
    if !as_root("reply_is_overloaded_to_fit_the_link") {
        return;
    }
    let _srv = start_with("wire_large.yaml", true, "wire_large", &["0.0.0.0:67"]);
    let client = Client::new();
    let port = Port::open("dhcpcli");
    let mtu = |mtu| {
        run_cmd(&format!(
            "ip netns exec dora_test ip link set dhcpsrv mtu {mtu}"
        ))
    };
    // this end only has to take what the server sends
    run_cmd("ip link set dhcpcli mtu 9000");
    mtu(9000);
    let discover = || {
        let discover = large(1, T::Discover, |msg| {
            msg.set_flags(v4::Flags::default().set_broadcast());
        });
        let bytes = discover.to_vec().unwrap();
        client.0.send_to(&bytes, (Ipv4Addr::BROADCAST, 67)).unwrap();
        let (offer, bytes) = receive(&client.0, discover.xid()).expect("an offer");
        assert_eq!(offer.yiaddr(), RESERVED);
        assert_large_options(&offer);
        (first_frame(&port, discover.xid()), bytes)
    };
    let (frame, whole) = discover();
    assert!(!frame.fragmented);
    assert_ne!(whole[240], 52);

    // one byte too little, and as much as the two fields can make up for
    for less in [1, 120] {
        mtu(whole.len() + 28 - less);
        let (frame, bytes) = discover();
        assert!(!frame.fragmented);
        assert_eq!(frame.payload, bytes);
        assert!(bytes.len() <= whole.len() - less, "{}", bytes.len());
        assert_eq!(bytes[240..242], [52, 1]);
    }
    // too much for them
    mtu(whole.len() + 28 - 200);
    let (frame, bytes) = discover();
    assert!(frame.fragmented);
    assert_eq!((bytes.len(), bytes[240]), (whole.len(), whole[240]));

    mtu(whole.len() + 28 - 100);
    assert!(!discover().0.fragmented);
    run_cmd(&format!("ip addr add {RESERVED}/32 dev dhcpcli"));
    let renew = large(1, T::Request, |msg| {
        msg.set_ciaddr(RESERVED);
    });
    let ack = client.send(&renew, SERVER).expect("an ack");
    assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
    assert_large_options(&ack);
    assert_eq!(ack.opts().get(OptionCode::OptionOverload), None);
    assert!(first_frame(&port, renew.xid()).fragmented);
}

/// The DHCPNAK to a client with a reservation behind a relay agent that uses the
/// Server Identifier Override (RFC 5107): sent to the relay agent with the
/// broadcast flag, the overriding server identifier and option 82 as received,
/// at the end.
#[test]
fn relayed_nak_of_a_reserved_client() {
    if !as_root("relayed_nak_of_a_reserved_client") {
        return;
    }
    let _srv = start(false, "wire_relayed_nak", &["0.0.0.0:67"]);
    let relay = socket("0.0.0.0:67");
    let sub_options = [
        RelayInfo::AgentCircuitId(b"port 7".to_vec()),
        RelayInfo::ServerIdentifierOverride(TEST_SIDE),
    ];
    let mut info = RelayAgentInformation::default();
    for sub_option in sub_options {
        info.insert(sub_option);
    }
    // code, length, sub-options 1 and 11
    let info_bytes = b"\x52\x0e\x01\x06port 7\x0b\x04\xc0\xa8\x02\x63";

    let exchange = |msg_type, ip: Option<Ipv4Addr>| {
        let msg = message(1, Some(msg_type), |msg| {
            msg.set_giaddr(TEST_SIDE);
            let opts = msg.opts_mut();
            opts.insert(DhcpOption::RelayAgentInformation(info.clone()));
            if let Some(ip) = ip {
                opts.insert(requested(ip));
                opts.insert(DhcpOption::ServerIdentifier(TEST_SIDE));
            }
        });
        relay.send_to(&msg.to_vec().unwrap(), (SERVER, 67)).unwrap();
        let (answer, bytes) = receive(&relay, msg.xid()).expect("an answer to the relay agent");
        assert_eq!(answer.giaddr(), TEST_SIDE);
        assert_eq!(
            answer.opts().get(OptionCode::ServerIdentifier),
            Some(&DhcpOption::ServerIdentifier(TEST_SIDE))
        );
        assert_eq!(
            answer.opts().get(OptionCode::ClientIdentifier),
            msg.opts().get(OptionCode::ClientIdentifier)
        );
        // nothing but End and padding after option 82
        let unpadded = bytes.iter().rposition(|byte| *byte != 0).unwrap();
        assert_eq!(bytes[unpadded], 255);
        assert!(bytes[..unpadded].ends_with(info_bytes));
        answer
    };

    let offer = exchange(T::Discover, None);
    assert_eq!(offer.yiaddr(), RESERVED);
    let nak = exchange(T::Request, Some([192, 168, 2, 130].into()));
    assert!(nak.opts().has_msg_type(T::Nak));
    assert!(nak.flags().broadcast());
    let ack = exchange(T::Request, Some(RESERVED));
    assert!(ack.opts().has_msg_type(T::Ack));
    assert_eq!(ack.yiaddr(), RESERVED);
}

/// A client whose reservation is for a port of the relay agent: the lease comes
/// through the relay agent with option 82, the renewal goes to the server directly
/// and lacks it (RFC 3046 §2.2). Only the holder can renew and release like that.
fn renewal_without_option_82(embedded: bool) {
    let mut srv = start(embedded, "wire_option_82", &["0.0.0.0:67"]);
    let relay = socket(&format!("{TEST_SIDE}:67"));
    let mut info = RelayAgentInformation::default();
    info.insert(RelayInfo::AgentCircuitId(b"port 8".to_vec()));
    let relayed = |mac, msg_type, ip: Option<Ipv4Addr>| {
        let msg = message(mac, Some(msg_type), |msg| {
            msg.set_giaddr(TEST_SIDE);
            let opts = msg.opts_mut();
            opts.insert(DhcpOption::RelayAgentInformation(info.clone()));
            if let Some(ip) = ip {
                opts.insert(requested(ip));
                opts.insert(DhcpOption::ServerIdentifier(SERVER));
            }
        });
        relay.send_to(&msg.to_vec().unwrap(), (SERVER, 67)).unwrap();
        let (answer, _) = receive(&relay, msg.xid()).expect("an answer to the relay agent");
        answer
    };
    let direct = |mac, msg_type| {
        message(mac, Some(msg_type), |msg| {
            msg.set_ciaddr(PORT_8);
        })
    };
    let is_leased = |srv: &DhcpServerEnv| {
        let rows = leases(srv, PORT_8);
        assert!(rows.len() <= 1, "{rows:?}");
        rows.iter().any(|row| row.contains("\"state\":\"leased\""))
    };
    // an ACK goes to `ciaddr`, a NAK is broadcast
    run_cmd(&format!("sudo ip addr add {PORT_8}/32 dev dhcpcli"));
    let client = Client::new();
    let renew = |mac| {
        let answer = client
            .send(&direct(mac, T::Request), SERVER)
            .expect("an answer");
        let acked = answer.opts().has_msg_type(T::Ack);
        assert!(acked || answer.opts().has_msg_type(T::Nak));
        assert!(!acked || answer.yiaddr() == PORT_8);
        acked
    };

    // nobody has the address
    assert!(!renew(5));
    assert!(!is_leased(&srv));

    assert_eq!(relayed(5, T::Discover, None).yiaddr(), PORT_8);
    // an offer is no lease
    assert!(!renew(5));
    let ack = relayed(5, T::Request, Some(PORT_8));
    assert!(ack.opts().has_msg_type(T::Ack));
    assert_eq!(ack.yiaddr(), PORT_8);
    assert!(is_leased(&srv));

    assert!(renew(5));
    assert!(!renew(6));
    // the storage knows whose it is, not the memory of the process
    srv.restart("KILL");
    assert!(renew(5));
    assert!(!renew(6));
    // a message through the relay agent doesn't change that
    assert!(
        relayed(5, T::Request, Some(PORT_8))
            .opts()
            .has_msg_type(T::Ack)
    );
    assert!(renew(5));

    assert!(client.send(&direct(6, T::Release), SERVER).is_none());
    assert!(is_leased(&srv));
    assert!(client.send(&direct(5, T::Release), SERVER).is_none());
    assert!(!is_leased(&srv));
    assert!(!renew(5));

    // the next device on the port gets the address
    assert_eq!(relayed(6, T::Discover, None).yiaddr(), PORT_8);
    let ack = relayed(6, T::Request, Some(PORT_8));
    assert!(ack.opts().has_msg_type(T::Ack));
    assert!(renew(6));
    assert!(!renew(5));
}

#[test]
fn renewal_without_option_82_postgres() {
    if !as_root("renewal_without_option_82_postgres") {
        return;
    }
    renewal_without_option_82(false);
}

#[test]
fn renewal_without_option_82_redb() {
    if !as_root("renewal_without_option_82_redb") {
        return;
    }
    renewal_without_option_82(true);
}

/// A server identifier and the same address in option 50 change nothing in a renewal,
/// also if the client has a reservation in the network, or only in the first one.
fn renewal_that_names_the_server(
    srv: &DhcpServerEnv,
    client: &Client,
    [first, second, elsewhere]: [Ipv4Addr; 3],
) {
    let reserved = Ipv4Addr::new(198, 51, 100, 200);
    let pool = Ipv4Addr::new(198, 51, 100, 121);
    for ip in [reserved, pool] {
        run_cmd(&format!("ip addr add {ip}/24 dev dhcpcli"));
    }
    for with_requested in [false, true] {
        let renew = |mac, ip| {
            let renew = message(mac, Some(T::Request), |msg| {
                msg.set_ciaddr(ip);
                msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
                if with_requested {
                    msg.opts_mut().insert(requested(ip));
                }
            });
            client.send(&renew, SERVER)
        };
        for (mac, ip) in [(30, second), (30, first), (32, reserved), (33, pool)] {
            let ack = renew(mac, ip).expect("an ack");
            assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
            assert_eq!(ack.yiaddr(), ip);
            assert_eq!(leases(srv, ip).len(), 1);
        }
        let answer = renew(30, elsewhere);
        assert!(answer.is_none(), "{answer:?}");
        assert!(leases(srv, elsewhere).is_empty());
    }
}

/// An interface with two addresses. A client without one is served from the network of
/// the first, but the network of the second is on the link as well: a renewal there gets
/// a lease that isn't in storage back. In a network that the interface has no address
/// in, there is no answer and no new lease.
fn renewal_in_the_network_of_a_second_address(embedded: bool) {
    let name = "wire_second_address";
    let config = "wire_second_address.yaml";
    let srv = DhcpServerEnv::start_with_links(embedded, config, name, || {
        run_cmd("ip netns exec dora_test ip addr add 198.51.100.1/24 dev dhcpsrv");
        // for the answer that must not come
        run_cmd("ip netns exec dora_test ip route add 203.0.113.0/24 dev dhcpsrv");
    });
    let first = Ipv4Addr::new(192, 168, 2, 120);
    let second = Ipv4Addr::new(198, 51, 100, 120);
    let elsewhere = Ipv4Addr::new(203, 0, 113, 120);
    for ip in [first, second, elsewhere] {
        run_cmd(&format!("ip addr add {ip}/24 dev dhcpcli"));
    }
    let client = Client::new();
    let renew = |ip| {
        let renew = message(30, Some(T::Request), |msg| {
            msg.set_ciaddr(ip);
        });
        client.send(&renew, SERVER)
    };
    for ip in [second, first] {
        assert!(leases(&srv, ip).is_empty());
        // without an entry, and with one
        for _ in 0..2 {
            let ack = renew(ip).expect("an ack");
            assert!(ack.opts().has_msg_type(T::Ack), "{ack}");
            assert_eq!(ack.yiaddr(), ip);
            let rows = leases(&srv, ip);
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert!(rows[0].contains("\"state\":\"leased\""), "{rows:?}");
        }
    }
    let answer = renew(elsewhere);
    assert!(answer.is_none(), "{answer:?}");
    assert!(leases(&srv, elsewhere).is_empty());

    renewal_that_names_the_server(&srv, &client, [first, second, elsewhere]);

    let offer = client.broadcast(message(31, Some(T::Discover), |_| {}));
    let offer = offer.expect("an offer");
    assert_eq!(offer.yiaddr().octets()[..3], SERVER.octets()[..3]);
}

#[test]
fn renewal_in_the_network_of_a_second_address_postgres() {
    if !as_root("renewal_in_the_network_of_a_second_address_postgres") {
        return;
    }
    renewal_in_the_network_of_a_second_address(false);
}

#[test]
fn renewal_in_the_network_of_a_second_address_redb() {
    if !as_root("renewal_in_the_network_of_a_second_address_redb") {
        return;
    }
    renewal_in_the_network_of_a_second_address(true);
}

/// Two servers of one database and two clients with the same reserved address,
/// all at once: exactly one client gets it. One client that reaches both servers
/// gets it from both.
#[test]
fn two_servers_and_one_reserved_address() {
    if !as_root("two_servers_and_one_reserved_address") {
        return;
    }
    let srv = start(false, "wire_race", &["0.0.0.0:9900", "0.0.0.0:9901"]);
    let request = |mac: u8, port: u16| {
        let socket = socket("0.0.0.0:0");
        let msg = message(mac, Some(T::Request), |msg| {
            msg.set_giaddr(TEST_SIDE);
            msg.opts_mut().insert(requested(SHARED));
            msg.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER));
        });
        socket
            .send_to(&msg.to_vec().unwrap(), (SERVER, port))
            .unwrap();
        let (answer, _) = receive(&socket, msg.xid()).expect("an answer");
        let acked = answer.opts().has_msg_type(T::Ack);
        assert!(acked || answer.opts().has_msg_type(T::Nak));
        assert!(!acked || answer.yiaddr() == SHARED);
        acked
    };
    let mut wins = [0, 0];
    for round in 0..40 {
        // the clients change servers
        let (a, b) = if round % 2 == 0 {
            (9900, 9901)
        } else {
            (9901, 9900)
        };
        let won = thread::scope(|s| {
            let other = s.spawn(|| request(3, b));
            [request(2, a), other.join().unwrap()]
        });
        assert_eq!(won.iter().filter(|won| **won).count(), 1, "round {round}");
        let winner = if won[0] { 2 } else { 3 };
        wins[usize::from(won[1])] += 1;
        let rows = leases(&srv, SHARED);
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].contains(&format!("02000000000{winner}")),
            "{rows:?}"
        );

        let both = thread::scope(|s| {
            let other = s.spawn(|| request(winner, b));
            [request(winner, a), other.join().unwrap()]
        });
        assert_eq!(both, [true, true], "round {round}");

        let release = message(winner, Some(T::Release), |msg| {
            msg.set_ciaddr(SHARED);
        });
        let socket = socket("0.0.0.0:0");
        socket
            .send_to(&release.to_vec().unwrap(), (SERVER, a))
            .unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while leases(&srv, SHARED)
            .iter()
            .any(|row| row.contains("\"state\":\"leased\""))
        {
            assert!(Instant::now() < end, "not released");
            thread::sleep(Duration::from_millis(20));
        }
    }
    println!("wins {wins:?}");
}

/// Send a DHCPv6 message to `to`, at most `tries` times, and return the answer.
/// The link-local addresses may still be tentative at first.
fn exchange_v6(from: &UdpSocket, msg: &[u8], to: Ipv6Addr, tries: usize) -> Option<Vec<u8>> {
    let index = std::fs::read_to_string("/sys/class/net/dhcpcli/ifindex").unwrap();
    let to = SocketAddrV6::new(to, 547, 0, index.trim().parse().unwrap());
    let mut buf = [0; 2048];
    from.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    for _ in 0..tries {
        // late answers to what was sent before
        from.set_nonblocking(true).unwrap();
        while from.recv_from(&mut buf).is_ok() {}
        from.set_nonblocking(false).unwrap();
        match from.send_to(msg, to) {
            Ok(_) => {
                if let Ok((len, _)) = from.recv_from(&mut buf) {
                    return Some(buf[..len].to_vec());
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(500)),
        }
    }
    None
}

/// A DHCPv6 message with one IA_NA that contains `addrs`.
fn message_v6(msg_type: v6::MessageType, server_id: Option<&[u8]>, addrs: &[Ipv6Addr]) -> Vec<u8> {
    let mut msg = v6::Message::new(msg_type);
    let duid = vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    msg.opts_mut().insert(v6::DhcpOption::ClientId(duid));
    if let Some(id) = server_id {
        msg.opts_mut().insert(v6::DhcpOption::ServerId(id.to_vec()));
    }
    let mut opts = v6::DhcpOptions::new();
    for addr in addrs {
        opts.insert(v6::DhcpOption::IAAddr(v6::IAAddr {
            addr: *addr,
            preferred_life: 0,
            valid_life: 0,
            opts: v6::DhcpOptions::new(),
        }));
    }
    msg.opts_mut().insert(v6::DhcpOption::IANA(v6::IANA {
        id: 1,
        t1: 0,
        t2: 0,
        opts,
    }));
    msg.to_vec().unwrap()
}

/// `msg` in a Relay-forward with this link-address, hop count 0.
fn relay_forward(link: Ipv6Addr, msg: &[u8]) -> Vec<u8> {
    let mut forward = vec![12, 0];
    forward.extend(link.octets());
    forward.extend("fe80::2".parse::<Ipv6Addr>().unwrap().octets());
    forward.extend([0, 9]);
    forward.extend((msg.len() as u16).to_be_bytes());
    forward.extend(msg);
    forward
}

fn status_v6(opts: &v6::DhcpOptions) -> Option<v6::Status> {
    match opts.get(v6::OptionCode::StatusCode) {
        Some(v6::DhcpOption::StatusCode(code)) => Some(code.status),
        _ => None,
    }
}

/// Address, preferred and valid lifetime of what is in the IA_NA.
fn addrs_v6(msg: &v6::Message) -> Vec<(Ipv6Addr, u32, u32)> {
    let Some(v6::DhcpOption::IANA(ia)) = msg.opts().get(v6::OptionCode::IANA) else {
        panic!("no IA_NA: {msg:?}");
    };
    ia.opts
        .iter()
        .filter_map(|opt| match opt {
            v6::DhcpOption::IAAddr(ia) => Some((ia.addr, ia.preferred_life, ia.valid_life)),
            _ => None,
        })
        .collect()
}

/// DHCPv6 on the real port: both multicast groups are joined (RFC 8415 §7.1), and
/// what a client sends to a unicast address is not processed (§16, §18.4).
#[test]
fn v6_multicast_and_unicast() {
    if !as_root("v6_multicast_and_unicast") {
        return;
    }
    let _srv = start(true, "wire_v6", &["0.0.0.0:67"]);
    let addrs = run_cmd("sudo ip netns exec dora_test ip -6 addr show dev dhcpsrv scope link");
    let server: Ipv6Addr = addrs
        .split_whitespace()
        .find_map(|word| word.strip_suffix("/64")?.parse().ok())
        .expect("link-local address of the server");
    let (client, relay) = (socket("[::]:546"), socket("[::]:547"));
    let solicit = message_v6(v6::MessageType::Solicit, None, &[]);
    let advertise = exchange_v6(&client, &solicit, LINK_GROUP, 12).expect("an answer");
    let advertise = v6::Message::decode(&mut Decoder::new(&advertise)).unwrap();
    assert_eq!(advertise.msg_type(), v6::MessageType::Advertise);
    let Some(v6::DhcpOption::ServerId(id)) = advertise.opts().get(v6::OptionCode::ServerId) else {
        panic!("no server identifier");
    };

    let forward = relay_forward("2001:db8:1::1".parse().unwrap(), &solicit);
    let reply = exchange_v6(&relay, &forward, SITE_GROUP, 3).expect("an answer to the relay agent");
    assert_eq!(reply[0], 13, "Relay-reply");

    // unicast
    assert!(exchange_v6(&client, &solicit, server, 2).is_none());
    let request = message_v6(v6::MessageType::Request, Some(id), &[]);
    let reply = exchange_v6(&client, &request, server, 2).expect("UseMulticast");
    let reply = v6::Message::decode(&mut Decoder::new(&reply)).unwrap();
    assert_eq!(status_v6(reply.opts()), Some(v6::Status::UseMulticast));
    assert!(reply.opts().get(v6::OptionCode::IANA).is_none());
}

/// Two links behind relay agents whose networks list the same interface stay two
/// links (RFC 8415 §13.1): to a client that moved from one to the other, its
/// address is not on-link (§18.3.3) and ends (§18.3.4, §18.3.5).
#[test]
fn v6_client_moves_between_relayed_links() {
    if !as_root("v6_client_moves_between_relayed_links") {
        return;
    }
    let _srv = start_with("wire_links.yaml", true, "wire_links", &["0.0.0.0:67"]);
    let relay = socket("[::]:547");
    let [first, second] = [2, 3].map(|id| Ipv6Addr::new(0x2001, 0xdb8, id, 0, 0, 0, 0, 1));
    let exchange = |link, msg_type, server_id: Option<&[u8]>, addrs: &[Ipv6Addr]| {
        let forward = relay_forward(link, &message_v6(msg_type, server_id, addrs));
        let reply = exchange_v6(&relay, &forward, SITE_GROUP, 12).expect("an answer");
        // hop count, link-address and peer-address as sent, then only option 9
        assert_eq!((reply[0], &reply[1..34]), (13, &forward[1..34]));
        assert_eq!(reply[34..36], [0, 9]);
        v6::Message::decode(&mut Decoder::new(&reply[38..])).unwrap()
    };
    let on = |link: Ipv6Addr, addr: Ipv6Addr| link.segments()[..4] == addr.segments()[..4];

    let advertise = exchange(first, v6::MessageType::Solicit, None, &[]);
    let Some(v6::DhcpOption::ServerId(id)) = advertise.opts().get(v6::OptionCode::ServerId) else {
        panic!("no server identifier");
    };
    let id = Some(&id[..]);
    let offered = addrs_v6(&advertise)[0].0;
    let reply = exchange(first, v6::MessageType::Request, id, &[offered]);
    let [(ours, preferred, valid)] = addrs_v6(&reply)[..] else {
        panic!("one address: {reply:?}");
    };
    assert!(on(first, ours) && preferred > 0 && valid > 0, "{reply:?}");

    // still there
    let confirm = exchange(first, v6::MessageType::Confirm, None, &[ours]);
    assert_eq!(status_v6(confirm.opts()), Some(v6::Status::Success));
    let renewed = addrs_v6(&exchange(first, v6::MessageType::Renew, id, &[ours]));
    assert!(
        matches!(renewed[..], [(addr, 1.., 1..)] if addr == ours),
        "{renewed:?}"
    );

    // moved
    let confirm = exchange(second, v6::MessageType::Confirm, None, &[ours]);
    assert_eq!(status_v6(confirm.opts()), Some(v6::Status::NotOnLink));
    for (msg_type, id) in [
        (v6::MessageType::Renew, id),
        (v6::MessageType::Rebind, None),
    ] {
        let got = addrs_v6(&exchange(second, msg_type, id, &[ours]));
        assert!(got.contains(&(ours, 0, 0)), "{msg_type:?} {got:?}");
        assert!(
            got.iter()
                .all(|(addr, _, valid)| *addr == ours || (on(second, *addr) && *valid > 0)),
            "{msg_type:?} {got:?}"
        );
    }
    let got = addrs_v6(&exchange(second, v6::MessageType::Solicit, None, &[]));
    assert!(
        !got.is_empty() && got.iter().all(|got| on(second, got.0)),
        "{got:?}"
    );
}

/// Of two nested networks, a client on the server's link is on the one that is the
/// more specific for the interface's address (RFC 8415 §13.1). What it has from the
/// other is not on-link. A relay agent can still be in the outer one.
#[test]
fn v6_direct_client_with_nested_networks() {
    if !as_root("v6_direct_client_with_nested_networks") {
        return;
    }
    let mut srv = start_with("wire_nested.yaml", true, "wire_nested", &["0.0.0.0:67"]);
    // read at the start of the server
    run_cmd("sudo ip netns exec dora_test ip -6 addr add 2001:db8:4:1::1/64 dev dhcpsrv nodad");
    srv.restart("TERM");
    let (client, relay) = (socket("[::]:546"), socket("[::]:547"));
    let exchange = |msg_type, server_id: Option<&[u8]>, addrs: &[Ipv6Addr]| {
        let msg = message_v6(msg_type, server_id, addrs);
        let reply = exchange_v6(&client, &msg, LINK_GROUP, 12).expect("an answer");
        v6::Message::decode(&mut Decoder::new(&reply)).unwrap()
    };
    let inner = |addr: Ipv6Addr| addr.segments()[..4] == [0x2001, 0xdb8, 4, 1];
    let outer: Ipv6Addr = "2001:db8:4::100".parse().unwrap();

    let advertise = exchange(v6::MessageType::Solicit, None, &[]);
    let Some(v6::DhcpOption::ServerId(id)) = advertise.opts().get(v6::OptionCode::ServerId) else {
        panic!("no server identifier");
    };
    let id = Some(&id[..]);
    let [(offered, 1.., 1..)] = addrs_v6(&advertise)[..] else {
        panic!("one address: {advertise:?}");
    };
    assert!(inner(offered), "{offered}");
    let reply = exchange(v6::MessageType::Request, id, &[offered]);
    let [(ours, 1.., 1..)] = addrs_v6(&reply)[..] else {
        panic!("one address: {reply:?}");
    };
    assert!(inner(ours), "{ours}");

    let confirm = |addr| status_v6(exchange(v6::MessageType::Confirm, None, &[addr]).opts());
    assert_eq!(confirm(ours), Some(v6::Status::Success));
    assert_eq!(confirm(outer), Some(v6::Status::NotOnLink));

    // behind a relay agent elsewhere in the outer network
    let solicit = message_v6(v6::MessageType::Solicit, None, &[]);
    let forward = relay_forward("2001:db8:4:2::1".parse().unwrap(), &solicit);
    let reply = exchange_v6(&relay, &forward, SITE_GROUP, 12).expect("an answer");
    let advertise = v6::Message::decode(&mut Decoder::new(&reply[38..])).unwrap();
    let got = addrs_v6(&advertise);
    assert!(
        !got.is_empty() && got.iter().all(|got| !inner(got.0)),
        "{got:?}"
    );
}
