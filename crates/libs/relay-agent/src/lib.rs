//! DHCP relay agent: takes requests from client links to the configured servers
//! and their replies back, for DHCPv4 (RFC 1542 §4, RFC 2131) and DHCPv6 (RFC 9915
//! §19).
//!
//! Messages are forwarded as they came, byte for byte, except for the header fields
//! that a DHCPv4 relay agent has to change, for option 82 if it is configured, and for the
//! envelope around DHCPv6. They are never decoded and encoded again, which would lose what
//! the codec doesn't model.
//!
//! What is trusted follows from the config: the role of the interface a message
//! arrives on, and the servers' source addresses. Nothing in a packet decides it.
//!
//! [`v4`] and [`v6`] hold the packet logic. [`relay`] and [`relay_v6`] apply it to the
//! state of the host. All that is without sockets or a clock; the sockets themselves
//! are Linux only. The two protocols share code, but no state. [`pd`] keeps which prefixes
//! were delegated through DHCPv6.

pub mod config;
pub mod counters;
pub mod iface;
pub mod l2;
pub mod limit;
pub mod link_layer;
pub(crate) mod option82;
pub mod pd;
pub mod relay;
pub mod relay_v6;
#[cfg(target_os = "linux")]
pub mod socket;
#[cfg(target_os = "linux")]
pub mod socket_v6;
#[cfg(target_os = "linux")]
pub mod tap;
pub mod v4;
pub mod v6;

pub use config::Config;
pub use relay::Relay;
pub use relay_v6::RelayV6;
