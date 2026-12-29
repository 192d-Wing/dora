//! DHCPv4 replies and the MTU of the link they are sent on.
use nix::{getsockopt_impl, setsockopt_impl, sockopt_impl};

sockopt_impl!(
    /// What the kernel does with an IPv4 datagram that is larger than the MTU.
    MtuDiscover,
    Both,
    libc::IPPROTO_IP,
    libc::IP_MTU_DISCOVER,
    libc::c_int
);
