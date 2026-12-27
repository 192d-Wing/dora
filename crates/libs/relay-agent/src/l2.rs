//! Unicast to a client that has no address yet.
//!
//! Such a client doesn't answer ARP, so the reply is sent as a finished IPv4
//! packet to the hardware address in `chaddr` (RFC 2131 §4.1). An entry in the
//! neighbour table would need `CAP_NET_ADMIN` and would store a claimed address.

use std::net::Ipv4Addr;

use crate::v4::{CLIENT_PORT, SERVER_PORT};

const IP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const TTL: u8 = 64;
const PROTOCOL_UDP: u8 = 17;

/// An IPv4 packet with the DHCP message `payload` from `source`, port 67, to port
/// 68. `None` if it is larger than IPv4 allows.
pub fn reply_packet(source: Ipv4Addr, to: Ipv4Addr, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(payload.len().checked_add(UDP_HEADER)?).ok()?;
    let total_len = udp_len.checked_add(IP_HEADER as u16)?;

    let mut ip = [0; IP_HEADER];
    ip[0] = 0x45; // version 4, a header of 5 words
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    // Don't Fragment: with it the identification field needs no value (RFC 6864 §4.1)
    ip[6] = 0x40;
    ip[8] = TTL;
    ip[9] = PROTOCOL_UDP;
    ip[12..16].copy_from_slice(&source.octets());
    ip[16..20].copy_from_slice(&to.octets());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());

    let mut udp = [0; UDP_HEADER];
    udp[0..2].copy_from_slice(&SERVER_PORT.to_be_bytes());
    udp[2..4].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    let mut pseudo = [0; 12];
    pseudo[0..4].copy_from_slice(&source.octets());
    pseudo[4..8].copy_from_slice(&to.octets());
    pseudo[9] = PROTOCOL_UDP;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    // zero would mean that there is no checksum (RFC 768)
    let sum = match checksum(&[&pseudo, &udp, payload]) {
        0 => u16::MAX,
        sum => sum,
    };
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    Some([&ip[..], &udp[..], payload].concat())
}

/// The Internet checksum (RFC 1071). Every part but the last has an even length.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u64 = 0;
    let mut parts = parts.iter();
    while let Some(part) = parts.next() {
        let (words, rest) = part.as_chunks::<2>();
        debug_assert!(rest.is_empty() || parts.as_slice().is_empty());
        for word in words {
            sum += u64::from(u16::from_be_bytes(*word));
        }
        if let [last] = rest {
            sum += u64::from(u16::from_be_bytes([*last, 0]));
        }
    }
    // ends, because each turn makes `sum` smaller
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

    #[test]
    fn checksum_example() {
        // the numbers of RFC 1071 §3, whose sum is ddf2
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&[&data]), !0xddf2);
        assert_eq!(checksum(&[&data[..2], &data[2..]]), !0xddf2);
        // an odd byte counts as if a zero followed
        assert_eq!(checksum(&[&[0xab]]), !0xab00);
    }

    #[test]
    fn packet_is_valid() {
        for payload in [vec![7; 300], vec![0xff; 301]] {
            let packet = reply_packet(SOURCE, CLIENT, &payload).unwrap();
            let (ip, udp) = packet.split_at(IP_HEADER);
            assert_eq!(
                usize::from(u16::from_be_bytes([ip[2], ip[3]])),
                packet.len()
            );
            assert_eq!(ip[12..16], SOURCE.octets());
            assert_eq!(ip[16..20], CLIENT.octets());
            // over a header with its checksum the result is zero
            assert_eq!(checksum(&[ip]), 0);

            assert_eq!(udp[..4], [0, 67, 0, 68]);
            assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
            assert_eq!(udp[8..], payload);
            let pseudo = [&ip[12..20], &[0, PROTOCOL_UDP], &udp[4..6]].concat();
            assert_eq!(checksum(&[&pseudo, udp]), 0);
        }
    }

    #[test]
    fn a_checksum_of_zero_is_sent_as_ones() {
        // find the payload for which the plain result is zero
        let found = (0..=u16::MAX).any(|word| {
            let packet = reply_packet(SOURCE, CLIENT, &word.to_be_bytes()).unwrap();
            assert_ne!(packet[26..28], [0, 0]);
            packet[26..28] == [0xff, 0xff]
        });
        assert!(found);
    }

    #[test]
    fn too_large_for_ip() {
        assert!(reply_packet(SOURCE, CLIENT, &vec![0; 65_507]).is_some());
        assert!(reply_packet(SOURCE, CLIENT, &vec![0; 65_508]).is_none());
        assert!(reply_packet(SOURCE, CLIENT, &vec![0; 70_000]).is_none());
    }
}
