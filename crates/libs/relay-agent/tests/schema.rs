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
        v4: vec![net.parse().unwrap()],
        v6: vec![AddressV6 {
            net: v6.parse().unwrap(),
            flags: 0x80,
        }],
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
            ..full.v4.unwrap()
        }
    );
}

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
        ("/v4", "upstream_address", "null", false),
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
        ("/client_interfaces/0", "v6", "{}", true),
        ("/client_interfaces/0/v6", "link_address", "null", true),
        ("/client_interfaces/0/v6", "remote_id", "null", false),
        ("/client_interfaces/0/v6", "subscriber_id", "null", false),
        (
            "/client_interfaces/0/v6",
            "client_link_layer_address",
            "true",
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
        ("/client_interfaces/0/v4", "link_selection", "false", false),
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
    for (sections, client, ok) in [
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
