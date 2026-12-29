//! Keeps `relay_config_schema.json`, `relay-example.yaml` and the types of the
//! config in step.

use std::path::Path;

use relay_agent::{
    Config,
    config::wire,
    iface::{AddressV6, Interface},
};
use serde_json::Value;

/// A file in the root of the repository.
fn read(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn schema() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(&read("relay_config_schema.json")).unwrap();
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .should_validate_formats(true)
        .build(&schema)
        .expect("a Draft7 schema")
}

fn interface(name: &str, index: u32, net: &str, v6: &str) -> Interface {
    Interface {
        name: name.into(),
        index,
        loopback: false,
        ethernet: true,
        point_to_point: false,
        v4: vec![net.parse().unwrap()],
        v6: vec![AddressV6 {
            net: v6.parse().unwrap(),
            flags: 0x80,
        }],
        mtu: Some(1500),
    }
}

#[test]
fn example_is_valid() {
    let yaml = read("relay-example.yaml");
    let doc: Value = yaml_serde::from_str(&yaml).unwrap();
    let errors: Vec<_> = schema()
        .iter_errors(&doc)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:?}");

    let interfaces = [
        interface("eth0", 2, "192.0.2.2/24", "2001:db8::2/64"),
        interface("eth1", 3, "198.51.100.1/24", "2001:db8:1::1/64"),
        interface("eth2", 4, "203.0.113.1/24", "2001:db8:2::1/64"),
        interface("eth3", 5, "10.0.3.1/24", "2001:db8:3::1/64"),
    ];
    Config::new(&yaml, &interfaces).unwrap();
}

/// The example shows the defaults: without them it means the same.
#[test]
fn example_shows_the_defaults() {
    let full: wire::Config = yaml_serde::from_str(&read("relay-example.yaml")).unwrap();
    let client = &full.client_interfaces[0];
    assert_eq!(
        (client.downstream_relays, client.rate_limit),
        (
            full.client_interfaces[1].downstream_relays,
            full.client_interfaces[1].rate_limit
        )
    );
    // neither with `servers` in the example, nor without a default
    let v6 = full.v6.unwrap();
    assert!(v6.reply_from.is_empty() && v6.source_address.is_some());
    let minimal: wire::V4 = yaml_serde::from_str("servers: []").unwrap();
    assert_eq!(
        minimal,
        wire::V4 {
            servers: vec![],
            // has no default
            upstream_address: None,
            ..full.v4.unwrap()
        }
    );
    let shown = full.client_interfaces[0].v6.as_ref().unwrap();
    let default = full.client_interfaces[1].v6.as_ref().unwrap();
    assert_eq!(
        shown.client_link_layer_address,
        default.client_link_layer_address
    );
    assert!(default.prefix_delegation.is_none());
    let shown = shown.prefix_delegation.clone().unwrap();
    let minimal: wire::ClientPrefixDelegation = yaml_serde::from_str("allowed: []").unwrap();
    assert_eq!(
        wire::ClientPrefixDelegation {
            allowed: vec![],
            ..shown
        },
        minimal
    );
    let minimal: wire::PrefixDelegation = yaml_serde::from_str("{}").unwrap();
    assert_eq!(full.prefix_delegation, Some(minimal));
    // off by default, so an interface of its own shows it
    let off = full.client_interfaces[1].v4.as_ref().unwrap();
    assert!(off.option_82.is_none() && !off.link_selection && !off.server_id_override);
    let example = full.client_interfaces[2].v4.as_ref().unwrap();
    let relay_flags = example.option_82.as_ref().unwrap().relay_flags;
    let defaults: wire::Option82 = yaml_serde::from_str("{}").unwrap();
    assert_eq!(relay_flags, defaults.relay_flags);
}

const REMOTE_ID: &str = "/client_interfaces/0/v6/remote_id";
const GENERAL_PD: &str = "/prefix_delegation";
const CLIENT_PD: &str = "/client_interfaces/0/v6/prefix_delegation";
const ALLOWED: &str = "/client_interfaces/0/v6/prefix_delegation/allowed/0";
const OPTION_82: &str = "/client_interfaces/2/v4/option_82";

/// Whether schema and types agree about documents that differ from a valid one in
/// one place.
#[test]
fn schema_and_types_agree() {
    let schema = schema();
    let valid: Value = yaml_serde::from_str(&read("relay-example.yaml")).unwrap();
    for (pointer, key, value, ok) in [
        ("", "v4", "null", false),
        ("", "v6", "null", false),
        (
            "",
            "v6",
            "{\"servers\": [{\"address\": \"fd00::1\"}]}",
            true,
        ),
        ("/v6", "upstream_address", "null", false),
        ("/v6", "source_address", "null", true),
        ("/v6", "source_address", "\"192.0.2.2\"", false),
        ("/v6", "reply_from", "[]", true),
        ("/v6", "reply_from", "null", false),
        ("/v6/servers/0", "address", "\"192.0.2.10\"", false),
        ("/v6/servers/0", "address", "\"fe80::1%eth0\"", false),
        ("/v6/servers/0", "reply_from", "[\"2001:db8::/48\"]", true),
        ("/v6/servers/0", "reply_from", "[\"2001:db8::1/128\"]", true),
        (
            "/v6/servers/0",
            "reply_from",
            "[\"2001:db8::1/129\"]",
            false,
        ),
        ("/v6/servers/0", "reply_from", "[\"2001:db8::1\"]", false),
        ("/v6/servers/0", "reply_from", "[\"192.0.2.10/32\"]", false),
        ("/v6/servers/0", "reply_from", "null", true),
        ("", "prefix_delegation", "null", false),
        ("", "prefix_delegation", "{}", true),
        // of features that don't exist yet
        ("", "routes", "{}", false),
        ("", "loop_filter", "true", false),
        ("", "loop_filter_exclude", "[]", false),
        ("/client_interfaces/0/v6", "ingress_filter", "true", false),
        ("/client_interfaces/0/v6", "allowed_sources", "[]", false),
        (GENERAL_PD, "routes", "{}", true),
        (GENERAL_PD, "routes", "null", false),
        (
            GENERAL_PD,
            "routes",
            "{\"table\": 100, \"metric\": 7}",
            true,
        ),
        (GENERAL_PD, "routes", "{\"protocol\": 256}", false),
        (GENERAL_PD, "routes", "{\"table\": 4294967296}", false),
        (GENERAL_PD, "routes", "{\"table\": null}", false),
        (GENERAL_PD, "routes", "{\"other\": 1}", false),
        (GENERAL_PD, "ingress_filter", "true", true),
        (GENERAL_PD, "ingress_filter", "null", true),
        (GENERAL_PD, "loop_filter", "true", true),
        (GENERAL_PD, "loop_filter", "\"on\"", false),
        (
            GENERAL_PD,
            "loop_filter_exclude",
            "[\"2001:db8::1/128\", \"fd00::/8\"]",
            true,
        ),
        (
            GENERAL_PD,
            "loop_filter_exclude",
            "[\"192.0.2.0/24\"]",
            false,
        ),
        (GENERAL_PD, "loop_filter_exclude", "null", false),
        (GENERAL_PD, "allowed_sources", "[]", false),
        (CLIENT_PD, "allowed_sources", "[\"2001:db8:7::/48\"]", true),
        (CLIENT_PD, "allowed_sources", "[\"2001:db8:7::\"]", false),
        (CLIENT_PD, "allowed_sources", "[\"2001:db8::/129\"]", false),
        (CLIENT_PD, "allowed_sources", "null", false),
        (GENERAL_PD, "max_bindings", "-1", false),
        (GENERAL_PD, "next_hop_change", "\"follow\"", true),
        (GENERAL_PD, "next_hop_change", "\"other\"", false),
        (GENERAL_PD, "next_hop_change", "null", false),
        (
            "/client_interfaces/0/v6",
            "prefix_delegation",
            "null",
            false,
        ),
        ("/client_interfaces/0/v6", "prefix_delegation", "{}", false),
        (CLIENT_PD, "allowed", "null", false),
        (CLIENT_PD, "max_bindings", "null", false),
        (CLIENT_PD, "ingress_filter", "true", false),
        (ALLOWED, "prefix", "\"192.0.2.0/24\"", false),
        (ALLOWED, "prefix", "\"2001:db8::\"", false),
        (ALLOWED, "min_length", "256", false),
        (ALLOWED, "other", "1", false),
        ("/v4", "upstream_address", "null", true),
        ("/v4", "upstream_address", "\"2001:db8::1\"", false),
        ("/v4", "max_hops", "16", true),
        ("/v4", "max_hops", "300", false),
        ("/v4", "client_reply", "\"broadcast\"", true),
        ("/v4", "client_reply", "\"none\"", false),
        ("/v4/servers/0", "address", "\"2001:db8::1\"", false),
        ("/v4/servers/0", "reply_from", "[\"192.0.2.0/24\"]", true),
        ("/v4/servers/0", "reply_from", "null", true),
        ("/v4/servers/0", "reply_from", "[\"255.0.99.10/32\"]", true),
        ("/v4/servers/0", "reply_from", "[\"999.0.2.0/24\"]", false),
        ("/v4/servers/0", "reply_from", "[\"192.0.2.256/32\"]", false),
        ("/v4/servers/0", "reply_from", "[\"192.0.2.010/32\"]", false),
        ("/v4/servers/0", "reply_from", "[\"192.0.2.10\"]", false),
        ("/v4/servers/0", "port", "67", false),
        ("/client_interfaces/0", "v4", "null", false),
        ("/client_interfaces/0", "v6", "null", false),
        // not that of the first one, which has the only `prefix_delegation`
        ("/client_interfaces/1", "v6", "{}", true),
        ("/client_interfaces/0/v6", "link_address", "null", true),
        ("/client_interfaces/0/v6", "remote_id", "null", true),
        ("/client_interfaces/0/v6", "remote_id", "\"a\"", false),
        (REMOTE_ID, "id", "{\"hex\": \"00\"}", true),
        (REMOTE_ID, "id", "null", false),
        (REMOTE_ID, "enterprise", "4294967296", false),
        (REMOTE_ID, "enterprise", "null", false),
        (REMOTE_ID, "other", "null", false),
        ("/client_interfaces/0/v6", "subscriber_id", "null", true),
        ("/client_interfaces/0/v6", "subscriber_id", "7", false),
        (
            "/client_interfaces/0/v6",
            "client_link_layer_address",
            "false",
            true,
        ),
        (
            "/client_interfaces/0/v6",
            "client_link_layer_address",
            "null",
            false,
        ),
        ("/client_interfaces/0/v6", "interface_id", "null", true),
        (
            "/client_interfaces/0/v6",
            "interface_id",
            "\"port 1\"",
            true,
        ),
        (
            "/client_interfaces/0/v6",
            "interface_id",
            "{\"hex\": \"00fF\"}",
            true,
        ),
        (
            "/client_interfaces/0/v6",
            "interface_id",
            "{\"hex\": 12}",
            false,
        ),
        ("/client_interfaces/0/v6", "interface_id", "{}", false),
        ("/client_interfaces/0/v6", "interface_id", "1", false),
        ("/client_interfaces/0", "rate_limit", "-1", false),
        ("/client_interfaces/0/v4", "giaddr", "null", true),
        ("/client_interfaces/0/v4", "option_82", "null", false),
        ("/client_interfaces/0/v4", "option_82", "{}", true),
        ("/client_interfaces/0/v4", "link_selection", "false", true),
        ("/client_interfaces/0/v4", "link_selection", "null", false),
        ("/client_interfaces/0/v4", "server_id_override", "1", false),
        (OPTION_82, "circuit_id", "null", true),
        (OPTION_82, "circuit_id", "true", true),
        (OPTION_82, "circuit_id", "false", true),
        (OPTION_82, "circuit_id", "{\"hex\": \"00fF\"}", true),
        (OPTION_82, "circuit_id", "7", false),
        (OPTION_82, "circuit_id", "{}", false),
        (OPTION_82, "remote_id", "null", true),
        (OPTION_82, "remote_id", "false", false),
        (OPTION_82, "relay_flags", "null", false),
        (OPTION_82, "max_packet_size", "null", true),
        (OPTION_82, "max_packet_size", "65535", true),
        (OPTION_82, "max_packet_size", "65536", false),
        (OPTION_82, "vss", "null", false),
    ] {
        let mut doc = valid.clone();
        let parent = doc.pointer_mut(pointer).unwrap().as_object_mut().unwrap();
        parent.insert(key.into(), serde_json::from_str(value).unwrap());
        assert_eq!(
            schema.is_valid(&doc),
            ok,
            "schema: {pointer}/{key}: {value}"
        );
        let types = yaml_serde::from_str::<wire::Config>(&doc.to_string());
        assert_eq!(types.is_ok(), ok, "types: {pointer}/{key}: {types:?}");
    }
}

/// What the types can't express is left to the validation, and the schema says the
/// same: which sections there have to be, and `servers` or `reply_from`.
#[test]
fn schema_and_validation_agree() {
    let schema = schema();
    let interfaces = [
        interface("eth0", 2, "192.0.2.2/24", "2001:db8::2/64"),
        interface("eth1", 3, "198.51.100.1/24", "2001:db8:1::1/64"),
    ];
    let v4 = "v4: {servers: [{address: 192.0.2.10}]}";
    let v6 = "v6: {servers: [{address: 'fd00::1'}]}";
    let nets = |count| format!("reply_from: [{}]", vec!["'fd00::/48'"; count].join(", "));
    let of_server = |count| format!("v6: {{servers: [{{address: 'fd00::1', {}}}]}}", nets(count));
    let pd = |general| format!("{v6}\n{general}");
    let general = |keys| pd(format!("prefix_delegation: {{{keys}}}"));
    let allowed = |count: usize, rest| {
        let entry = |i| format!("{{prefix: 'fd01:{i}::/32', min_length: 32, max_length: 64}}");
        let entries: Vec<_> = (1..=count).map(entry).collect();
        format!(
            "v6: {{prefix_delegation: {{allowed: [{}]{rest}}}}}",
            entries.join(", ")
        )
    };
    let lengths = |prefix, min, max| {
        let entry = format!("{{prefix: '{prefix}', min_length: {min}, max_length: {max}}}");
        format!("v6: {{prefix_delegation: {{allowed: [{entry}]}}}}")
    };
    let many = |count| vec!["'fd02::/48'"; count].join(", ");
    let socket = |len| general(format!("control_socket: /{}", "a".repeat(len)));
    for (sections, client, ok) in [
        (general(String::new()), &allowed(1, "")[..], true),
        (general(String::new()), "v6: {}", false),
        (v6.into(), &allowed(1, ""), false),
        (general(String::new()), &allowed(0, ""), false),
        (general(String::new()), &allowed(16, ""), true),
        (general(String::new()), &allowed(17, ""), false),
        (
            general(String::new()),
            &allowed(1, ", max_bindings: 0"),
            false,
        ),
        (
            general(String::new()),
            &allowed(1, ", max_bindings: 16384"),
            true,
        ),
        (
            general(String::new()),
            &allowed(1, ", max_bindings: 16385"),
            false,
        ),
        (
            general(String::new()),
            &allowed(1, ", max_bindings_per_client: 256"),
            true,
        ),
        (
            general(String::new()),
            &allowed(1, ", max_bindings_per_client: 257"),
            false,
        ),
        (general(String::new()), &lengths("fd01::/64", 64, 64), true),
        (general(String::new()), &lengths("fd01::/64", 64, 65), false),
        (general(String::new()), &lengths("fd01::/65", 65, 65), false),
        (general(String::new()), &lengths("::/0", 1, 64), false),
        (general("max_bindings: 0".into()), &allowed(1, ""), false),
        (
            general("max_bindings: 16385".into()),
            &allowed(1, ""),
            false,
        ),
        (
            general(format!("loop_filter_exclude: [{}]", many(16))),
            &allowed(1, &format!(", allowed_sources: [{}]", many(16))),
            true,
        ),
        (
            general("routes: {table: 100, protocol: 88, metric: 1}".into()),
            &allowed(1, ""),
            true,
        ),
        (
            general("routes: {table: 255}".into()),
            &allowed(1, ""),
            false,
        ),
        (
            general("routes: {protocol: 16}".into()),
            &allowed(1, ""),
            false,
        ),
        (
            general("routes: {protocol: 84}".into()),
            &allowed(1, ""),
            false,
        ),
        (
            general("routes: {protocol: 3}".into()),
            &allowed(1, ""),
            false,
        ),
        (
            general("routes: {metric: 0}".into()),
            &allowed(1, ""),
            false,
        ),
        (
            general(format!("loop_filter_exclude: [{}]", many(17))),
            &allowed(1, ""),
            false,
        ),
        (
            general(String::new()),
            &allowed(1, &format!(", allowed_sources: [{}]", many(17))),
            false,
        ),
        (
            general(String::new()),
            &allowed(1, ", allowed_sources: ['::/0']"),
            false,
        ),
        (general("state_file: a".into()), &allowed(1, ""), false),
        (general("state_file: /".into()), &allowed(1, ""), false),
        // for the types, these are relative paths
        (general("state_file: null".into()), &allowed(1, ""), false),
        (general("control_socket: 7".into()), &allowed(1, ""), false),
        (socket(106), &allowed(1, ""), true),
        (socket(107), &allowed(1, ""), false),
        (format!("{v4}\n{v6}"), "v4: {}, v6: {}", true),
        (v4.into(), "v4: {}", true),
        (v6.into(), "v6: {}", true),
        (v4.into(), "rate_limit: 5", false),
        ("".into(), "v4: {}", false),
        ("v6: {}".into(), "v6: {}", false),
        ("v6: {servers: null}".into(), "v6: {}", false),
        ("v6: {servers: []}".into(), "v6: {}", false),
        ("v6: {reply_from: []}".into(), "v6: {}", false),
        ("v6: {reply_from: ['fd00::/48']}".into(), "v6: {}", true),
        (
            "v6: {servers: null, reply_from: ['fd00::/48']}".into(),
            "v6: {}",
            true,
        ),
        (
            "v6: {servers: [{address: 'fd00::1'}], reply_from: ['fd00::/48']}".into(),
            "v6: {}",
            false,
        ),
        (of_server(16), "v6: {}", true),
        (of_server(17), "v6: {}", false),
        (format!("v6: {{{}}}", nets(16)), "v6: {}", true),
        (format!("v6: {{{}}}", nets(17)), "v6: {}", false),
        (v6.into(), "v6: {interface_id: ''}", false),
        (v6.into(), "v6: {interface_id: {hex: ''}}", false),
        (v6.into(), "v6: {interface_id: {hex: abc}}", false),
        (v6.into(), "v6: {remote_id: {enterprise: 0, id: a}}", false),
        (v6.into(), "v6: {remote_id: {enterprise: 1, id: ''}}", false),
        (v6.into(), "v6: {remote_id: {enterprise: 1, id: a}}", true),
        (v6.into(), "v6: {remote_id: {enterprise: 1}}", false),
        (
            v6.into(),
            "v6: {remote_id: {enterprise: 4294967295, id: a}}",
            false,
        ),
        (v6.into(), "v6: {subscriber_id: ''}", false),
        (v6.into(), "v6: {subscriber_id: s}", true),
        (v4.into(), "v4: {option_82: {}}", true),
        (v4.into(), "v4: {server_id_override: true}", false),
        (v4.into(), "v4: {link_selection: true}", false),
        (
            v4.into(),
            "v4: {option_82: {}, server_id_override: true}",
            true,
        ),
        (v4.into(), "v4: {option_82: {circuit_id: ''}}", false),
        (v4.into(), "v4: {option_82: {remote_id: {hex: abc}}}", false),
        (v4.into(), "v4: {option_82: {max_packet_size: 327}}", false),
        (v4.into(), "v4: {option_82: {max_packet_size: 328}}", true),
    ] {
        let yaml = format!(
            "upstream_interfaces: [eth0]\n{sections}\nclient_interfaces: [{{name: eth1, {client}}}]"
        );
        let doc: Value = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(schema.is_valid(&doc), ok, "schema: {yaml}");
        let config = Config::new(&yaml, &interfaces);
        assert_eq!(config.is_ok(), ok, "validation: {config:?}\n{yaml}");
    }
}
