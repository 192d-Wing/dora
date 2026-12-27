//! `dora-relay` under the entrypoint of its container image, `infra-build/entrypoint.sh`:
//! as which user it runs, with which rights, and that it relays both protocols then.
//!
//! The image itself isn't built. The tests need root and run themselves again with sudo.
#[allow(dead_code)]
mod common;

use std::{
    fs::{self, Permissions},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
    process::{Command, Stdio},
    time::Duration,
};

use common::{
    relay::{
        BROADCAST_MAC, GIADDR_1, Packet, Port, RelayProcess, Unprivileged, as_root, in_netns,
        mac_in, output,
    },
    relay_v6::{CLIENTS, ENDS, LINK_1, LinksV6, UPSTREAM, Udp, ip, run_in},
};

const WAIT: Duration = Duration::from_secs(5);
/// what the entrypoint needs to change the user, besides what the relay agent needs
const DROP: &str = "setuid,setgid,setpcap";
const NEEDED: &str = "net_bind_service,net_raw";
/// both protocols, DHCPv4 replies by unicast
const CONFIG: &str = "relay_both_unicast.yaml";

fn links() -> LinksV6 {
    let links = LinksV6::new();
    in_netns("ip addr add 198.51.100.1/24 dev relayc1");
    in_netns("ip addr add 192.0.2.2/24 dev relayup");
    links
}

/// The least that is a DHCPv4 message for the relay agent: the fixed fields with an
/// Ethernet address, the magic cookie, and padding.
fn message_v4(op: u8, yiaddr: Ipv4Addr, giaddr: Ipv4Addr) -> Vec<u8> {
    let mut msg = vec![0; 300];
    msg[..8].copy_from_slice(&[op, 1, 6, 0, 1, 2, 3, 4]);
    msg[16..20].copy_from_slice(&yiaddr.octets());
    msg[24..28].copy_from_slice(&giaddr.octets());
    msg[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    msg[236..241].copy_from_slice(&[99, 130, 83, 99, 255]);
    msg
}

fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    [&code.to_be_bytes(), &len.to_be_bytes(), data].concat()
}

/// A request and a reply for each protocol. Clients are on `relaycli1`.
fn relays_both(servers: &Udp) {
    let client = Udp::open(ENDS, "relaycli1", 546);
    let solicit = [1, 1, 2, 3];
    client.send("fe80::c1", CLIENTS, 547, &solicit);
    let (link, peer) = (ip(LINK_1).octets(), ip("fe80::c1").octets());
    let address = [&[0, 1][..], &mac_in(ENDS, "relaycli1")].concat();
    let options = [
        option(18, b"relayc1"),
        option(79, &address),
        option(9, &solicit),
    ]
    .concat();
    let mut relayed = [&[12, 0][..], &link, &peer, &options].concat();
    let request = servers.receive(WAIT, |_| true).expect("the request");
    assert_eq!(request.payload, relayed);
    relayed[0] = 13;
    servers.send("2001:db8::1", UPSTREAM, 547, &relayed);
    let reply = client.receive(WAIT, |_| true).expect("the reply");
    assert_eq!(reply.payload, solicit);

    let none = Ipv4Addr::UNSPECIFIED;
    let yiaddr = Ipv4Addr::new(198, 51, 100, 120);
    run_in(ENDS, "ip addr replace 192.0.2.10/24 dev relaysrv");
    // requests come from there, and replies go there
    run_in(ENDS, "ip route replace 198.51.100.1 via 192.0.2.2");
    let (client, server) = common::relay::within(ENDS, || {
        let server = std::net::UdpSocket::bind("192.0.2.10:67").unwrap();
        server.set_read_timeout(Some(WAIT)).unwrap();
        (Port::open("relaycli1"), server)
    });
    client.send(&Packet {
        to_mac: BROADCAST_MAC,
        source: none,
        destination: Ipv4Addr::BROADCAST,
        source_port: 68,
        destination_port: 67,
        fragmented: false,
        checksum_valid: true,
        payload: message_v4(1, none, none),
    });
    let mut buf = [0; 1500];
    let (len, from) = server.recv_from(&mut buf).expect("the request");
    assert_eq!(from, (GIADDR_1, 67).into());
    let mut expected = message_v4(1, none, GIADDR_1);
    expected[3] = 1;
    assert_eq!(buf[..len], expected);
    let reply = message_v4(2, yiaddr, GIADDR_1);
    server.send_to(&reply, (GIADDR_1, 67)).unwrap();
    let packet = client
        .receive(WAIT, |packet| packet.destination_port == 68)
        .expect("the reply");
    // by unicast, to an address that nobody has yet: that needs the packet socket
    assert_eq!(
        (packet.to_mac, packet.destination),
        ([2, 0, 0, 0, 0, 1], yiaddr)
    );
    assert_eq!(packet.source, GIADDR_1);
    assert_eq!(packet.payload, reply);
}

/// As root, with any capabilities, it becomes `dhcpd` and keeps two, and `CAP_NET_ADMIN` if it
/// was given. As another user it stays that one, and keeps no more either.
#[test]
fn runs_without_root() {
    if !as_root("runs_without_root") {
        return;
    }
    let links = links();
    let servers = links.fake_servers(&["2001:db8::1"]);
    let user = Unprivileged::new(CONFIG);
    let with_drop = format!("{DROP},{NEEDED}");
    let more = format!("{with_drop},net_admin");
    let admin = format!("{NEEDED},net_admin");
    for (i, (capabilities, uid, kept)) in [
        (&with_drop[..], None, NEEDED),
        (&more, None, &admin),
        (&more, Some(4711), &admin),
    ]
    .into_iter()
    .enumerate()
    {
        let command = user.entrypoint(capabilities, uid, &["--dora-log", "debug"]);
        let relay = RelayProcess::spawn(command, &format!("relay_entrypoint_{i}"));
        let expected = uid.unwrap_or(Unprivileged::UID).to_string();
        for ids in ["Uid", "Gid"] {
            assert_eq!(relay.proc_status(ids), [&expected[..]; 4].join("\t"));
        }
        assert_eq!(relay.proc_status("Groups"), "");
        assert_eq!(relay.proc_status("NoNewPrivs"), "1");
        let (_, bits) = Unprivileged::sets(kept);
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(relay.proc_status(set), bits, "{set}");
        }
        if uid.is_none() {
            assert_eq!(relay.proc_status("CapBnd"), bits);
        }
        relays_both(&servers);
        // SIGTERM, as from the container engine
        let log = relay.stop();
        for text in [
            "DHCPv4 counters interface=relayc1 requests=1 replies=1 send_errors=0",
            "DHCPv6 counters interface=relayc1 requests=1 replies=1 send_errors=0",
            "dora-relay stopped",
        ] {
            assert!(log.contains(text), "{text:?} not in\n{log}");
        }
    }
}

/// The bindings of delegated prefixes, in a directory of the user `dhcpd`, as the image has
/// one: `dora-relay bindings` in the container works for that user.
#[test]
fn keeps_delegated_prefixes() {
    if !as_root("keeps_delegated_prefixes") {
        return;
    }
    let _links = links();
    let user = Unprivileged::new("relay_v6_defaults.yaml");
    let state = user.dir().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
    chown(&state, Some(Unprivileged::UID), Some(Unprivileged::UID)).unwrap();
    let config = user.dir().join("relay.yaml");
    let yaml = fs::read_to_string(&config).unwrap();
    let first = "    - name: relayc1\n      v6: {}";
    assert!(yaml.contains(first), "{yaml}");
    let with = "    - name: relayc1\n      v6: {prefix_delegation: {allowed: [{prefix: \
                '2001:db8:4000::/36', min_length: 56, max_length: 56}]}}";
    let dir = state.display();
    let general = format!(
        "\nprefix_delegation: {{state_file: {dir}/bindings.json, control_socket: \
         {dir}/control.sock}}\n"
    );
    fs::write(&config, yaml.replace(first, with) + &general).unwrap();
    let capabilities = format!("{DROP},{NEEDED}");
    let command = user.entrypoint(&capabilities, None, &["--dora-log", "debug"]);
    let relay = RelayProcess::spawn(command, "relay_entrypoint_pd");
    for name in ["bindings.json", "control.sock"] {
        let metadata = fs::metadata(state.join(name)).unwrap();
        assert_eq!(
            (metadata.uid(), metadata.mode() & 0o777),
            (Unprivileged::UID, 0o600)
        );
    }
    // what `podman exec --user dhcpd` starts
    let mut list = Command::new("setpriv");
    list.arg(format!("--reuid={}", Unprivileged::UID))
        .arg(format!("--regid={}", Unprivileged::UID))
        .args(["--clear-groups", "--bounding-set=-all"])
        .arg(user.dir().join("dora-relay"))
        .args(["bindings", "list", "-c"])
        .arg(&config);
    let (status, out) = output(list);
    assert!(status.success() && out.starts_with("PREFIX"), "{out}");
    relay.stop();
    assert!(!state.join("control.sock").exists());

    // the directory of somebody else
    chown(&state, Some(0), Some(0)).unwrap();
    let (status, out) = output(user.entrypoint(&capabilities, None, &[]));
    assert!(
        !status.success() && out.contains("prefix_delegation."),
        "{out}"
    );
}

/// The same command with an empty `/proc`, in a mount namespace of its own.
fn without_proc(command: &Command) -> Command {
    let mut without = Command::new("unshare");
    without
        .args(["--mount", "sh", "-c"])
        .args(["mount -t tmpfs tmpfs /proc && exec \"$@\"", "sh"])
        .arg(command.get_program())
        .args(command.get_args())
        .envs(command.get_envs().filter_map(|(k, v)| Some((k, v?))))
        .stdin(Stdio::null());
    without
}

/// It doesn't start with less than it needs, and never as root instead.
#[test]
fn what_is_missing() {
    if !as_root("what_is_missing") {
        return;
    }
    let _links = links();
    let user = Unprivileged::new(CONFIG);
    let refused = |capabilities: &str, uid, args: &[&str], text: &str| {
        let (status, out) = output(user.entrypoint(capabilities, uid, args));
        assert!(!status.success(), "{capabilities}: {out}");
        assert!(out.contains(text), "{capabilities}: {text:?} not in\n{out}");
        assert!(!out.contains("dora-relay started"), "{out}");
    };
    let root = "Can't give up root privileges";
    for capabilities in [
        "",
        "net_bind_service,net_raw",
        "setgid,setpcap,net_bind_service,net_raw",
        "setuid,setpcap,net_bind_service,net_raw",
        "setuid,setgid,net_bind_service,net_raw",
    ] {
        refused(capabilities, None, &[], root);
        refused(capabilities, None, &["--check"], root);
    }
    // a user `dhcpd` that is root by another name
    let command = user.entrypoint(&format!("{DROP},{NEEDED}"), None, &["--check"]);
    fs::write(user.dir().join("passwd"), "dhcpd:x:0:0::/:/bin/false\n").unwrap();
    let (status, out) = output(command);
    assert!(!status.success() && out.contains(root), "{out}");

    // the relay agent names what the config needs
    let without_raw = format!("{DROP},net_bind_service");
    refused(&without_raw, None, &[], "CAP_NET_RAW");
    refused(DROP, None, &[], "CAP_NET_BIND_SERVICE");
    refused("", Some(4711), &[], "CAP_NET_BIND_SERVICE");

    // DHCPv6 alone needs it too, unless option 79 is off
    for (config, starts) in [("relay_v6_defaults.yaml", false), ("relay_v6.yaml", true)] {
        let from = format!("{}/tests/test_configs/{config}", env!("CARGO_MANIFEST_DIR"));
        fs::copy(from, user.dir().join("relay.yaml")).unwrap();
        if starts {
            let command = user.entrypoint(&without_raw, None, &["--dora-log", "debug"]);
            RelayProcess::spawn(command, "relay_entrypoint_v6").stop();
        } else {
            refused(&without_raw, None, &[], "v6.client_link_layer_address");
        }
    }

    // the config: only for root, and missing
    let config = user.dir().join("relay.yaml");
    fs::set_permissions(&config, Permissions::from_mode(0o600)).unwrap();
    for uid in [None, Some(4711)] {
        refused(DROP, uid, &[], "Permission denied");
    }
    fs::remove_file(&config).unwrap();
    refused(DROP, None, &[], "No such file");
}

/// If it can't find out which rights it has, or whether it gave any up, it doesn't start.
#[test]
fn unknown_rights() {
    if !as_root("unknown_rights") {
        return;
    }
    let _links = links();
    let user = Unprivileged::new(CONFIG);
    let capabilities = format!("{DROP},{NEEDED}");
    for args in [&[][..], &["--dora-log", "info"], &["--check"]] {
        let (status, out) = output(without_proc(&user.entrypoint(&capabilities, None, args)));
        assert!(!status.success(), "{args:?}: {out}");
        let text = "Can't give up root privileges";
        assert!(out.contains(text), "{args:?}: {text:?} not in\n{out}");
        assert!(
            !out.contains("relay.yaml"),
            "{args:?}: it was started:\n{out}"
        );
    }
}

/// Whatever fails in the entrypoint, the relay agent isn't started, and nothing of the code
/// for the servers runs, which could start it as root.
#[test]
fn failures_in_the_entrypoint() {
    if !as_root("failures_in_the_entrypoint") {
        return;
    }
    let _links = links();
    let user = Unprivileged::new(CONFIG);
    let capabilities = format!("{DROP},{NEEDED}");
    let begin = "    relay)\n";
    for failure in [
        // bash leaves the `case` and goes on after it
        ": $((16#))",
        "sed() { return 1; }",
        "sed() { echo; }",
        "sed() { echo 'x[$(id)]'; }",
        "sed() { echo 00000000000025c0; echo 00000000000025c0; }",
        "setpriv() { return 1; }",
        "setpriv() { :; }",
        // claims to have done it
        "setpriv() { /bin/cat /proc/self/status; }",
        "setpriv() { shift 7; \"$@\"; }",
        "printf() { return 1; }",
    ] {
        for args in [&[][..], &["--dora-log", "info"], &["--check"]] {
            let command = user.entrypoint(&capabilities, None, args);
            let path = user.dir().join("entrypoint.sh");
            let script = fs::read_to_string(&path).unwrap();
            assert_eq!(script.matches(begin).count(), 1);
            fs::write(&path, script.replace(begin, &format!("{begin}{failure}\n"))).unwrap();
            let (status, out) = output(command);
            assert_eq!(status.code(), Some(1), "{failure} {args:?}: {out}");
            // from the relay agent, and from the code for the servers
            for text in ["relay.yaml", "/var/lib/dora"] {
                assert!(!out.contains(text), "{failure} {args:?}: {out}");
            }
        }
    }
}

/// Flags go to the relay agent, anything else is a command of its own.
#[test]
fn arguments() {
    if !as_root("arguments") {
        return;
    }
    let _links = links();
    let user = Unprivileged::new(CONFIG);
    let config = user.dir().join("relay.yaml").display().to_string();
    let spaces = user.dir().join("two  words.yaml").display().to_string();
    fs::copy(&config, &spaces).unwrap();
    // `--check` needs no rights but those to give up root
    for args in [
        &["--check"][..],
        &["-c", &spaces, "--check"],
        &["--dora-log", "warn", "--check"],
    ] {
        for (capabilities, uid) in [(DROP, None), ("", Some(4711))] {
            let (status, out) = output(user.entrypoint(capabilities, uid, args));
            assert!(status.success(), "{args:?}: {out}");
            assert!(out.contains(".yaml is valid"), "{args:?}: {out}");
        }
    }
    // The relay agent as a command is the same as only its flags. Without a config it ends
    // at once; run by root, it could read this one.
    fs::set_permissions(&config, Permissions::from_mode(0o600)).unwrap();
    let binary = user.dir().join("dora-relay").display().to_string();
    for args in [
        &[&binary[..]][..],
        &[&binary, "--check"],
        // as it is called in the image, whatever `DORA_BIN` is
        &["dora-service", "--check"],
        &["/usr/local/bin/dora-service"],
    ] {
        let (status, out) = output(user.entrypoint(DROP, None, args));
        assert_eq!(status.code(), Some(1), "{args:?}: {out}");
        assert!(out.contains("Permission denied"), "{args:?}: {out}");
    }
    let args = ["sh", "-c", "echo $(id -u) $1; exit 3", "sh", "two  words"];
    let (status, out) = output(user.entrypoint(DROP, None, &args));
    assert_eq!((status.code(), &out[..]), (Some(3), "0 two words\n"));
}
