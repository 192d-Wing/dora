//! `dora-relay` — the DHCP relay agent.
//!
//! Runs where the clients are, on a router or a host with an interface on each of
//! their links, and forwards DHCP to servers elsewhere. It has a config file of
//! its own, no database and no API. The logic is in [`relay_agent`].

#[cfg(target_os = "linux")]
mod bindings;
#[cfg(target_os = "linux")]
mod filter;
#[cfg(target_os = "linux")]
mod routes;
#[cfg(target_os = "linux")]
mod run;

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    run::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("dora-relay needs Linux");
    std::process::exit(1);
}
