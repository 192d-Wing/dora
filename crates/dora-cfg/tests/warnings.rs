//! Runs `dora-cfg` and checks that it shows the warnings the server logs for a config.

use std::{
    path::Path,
    process::{Command, Output},
};

/// A reservation outside its network, which is left out with a warning
const OUTSIDE: &str = r#"
v4:
    networks:
        192.168.5.0/24:
            server_id: 192.168.5.1
            reservations:
                -
                    ip: 192.168.6.100
                    config:
                        lease_time:
                            default: 3600
                    match:
                        chaddr: aa:bb:cc:dd:ee:ff
                    options:
                        values:
                            3:
                                type: ip
                                value: 192.168.5.1
"#;

/// A DHCPv6 option 16 without an enterprise number, which is left out with a warning
const BAD_OPTION: &str = r#"
v6:
    options:
        values:
            16:
                type: hex
                value: "00"
    networks: {}
"#;

fn run(name: &str, config: &str, args: &[&str]) -> Output {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, config).expect("write config");
    Command::new(env!("CARGO_BIN_EXE_dora-cfg"))
        .arg("--path")
        .arg(&path)
        .args(args)
        // nothing in the environment may hide a warning
        .env("RUST_LOG", "off")
        .output()
        .expect("run dora-cfg")
}

/// stdout and stderr of a run that succeeded
fn text(out: Output) -> (String, String) {
    let stdout = String::from_utf8(out.stdout).expect("stdout is UTF-8");
    let stderr = String::from_utf8(out.stderr).expect("stderr is UTF-8");
    assert!(out.status.success(), "{stdout}{stderr}");
    (stdout, stderr)
}

#[test]
fn internal_format_shows_warnings_on_stderr() {
    let (stdout, stderr) = text(run("outside.yaml", OUTSIDE, &["--format", "internal"]));
    let warning = "reserved address is not within its network";
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    assert!(stderr.contains("192.168.6.100"), "{stderr}");
    assert!(!stderr.contains('\u{1b}'), "no colors in a pipe: {stderr}");
    assert!(!stdout.contains(warning), "{stdout}");
}

#[test]
fn wire_format_shows_option_warnings() {
    let (stdout, stderr) = text(run("option.yaml", BAD_OPTION, &["--format", "wire"]));
    let warning = "DHCPv6 option has no enterprise number";
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    assert!(!stdout.contains(warning), "{stdout}");
}

#[test]
fn good_config_has_no_warnings() {
    let good = OUTSIDE.replace("192.168.6.100", "192.168.5.100");
    let (_, stderr) = text(run("good.yaml", &good, &["--format", "internal"]));
    assert_eq!(stderr, "");
}
