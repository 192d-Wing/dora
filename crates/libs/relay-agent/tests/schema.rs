//! Keeps `relay_config_schema.json`, `relay-example.yaml` and the types of the
//! config in step.

use std::path::Path;

use relay_agent::{Config, config::wire, iface::Interface};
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

fn interface(name: &str, index: u32, net: &str) -> Interface {
    Interface {
        name: name.into(),
        index,
        loopback: false,
        ethernet: true,
        v4: vec![net.parse().unwrap()],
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
        interface("eth0", 2, "192.0.2.2/24"),
        interface("eth1", 3, "198.51.100.1/24"),
        interface("eth2", 4, "203.0.113.1/24"),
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
    let minimal: wire::V4 = yaml_serde::from_str("servers: []").unwrap();
    assert_eq!(
        minimal,
        wire::V4 {
            servers: vec![],
            ..full.v4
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
        ("", "v6", "{}", false),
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
        ("/client_interfaces/0", "v6", "{}", false),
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
