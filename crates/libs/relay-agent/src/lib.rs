//! DHCP relay agent: takes requests from client links to the configured servers
//! and their replies back (RFC 1542 §4, RFC 2131).
//!
//! Messages are forwarded as they came, byte for byte, except for the header
//! fields that a relay agent has to change. They are never decoded and encoded
//! again, which would lose what the codec doesn't model.
//!
//! What is trusted follows from the config: the role of the interface a message
//! arrives on, and the servers' source addresses. Nothing in a packet decides it.
//!
//! [`v4`] holds the packet logic and [`relay`] applies it to the state of the
//! host, both without sockets or a clock. The sockets themselves are Linux only.

pub mod config;
pub mod counters;
pub mod iface;
pub mod l2;
pub mod limit;
pub mod relay;
#[cfg(target_os = "linux")]
pub mod socket;
pub mod v4;

pub use config::Config;
pub use relay::Relay;
