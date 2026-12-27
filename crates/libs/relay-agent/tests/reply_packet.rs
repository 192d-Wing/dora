//! T-v4-4: every byte of the packet for a client without an address, against one
//! that another program computed (a few lines of Python after RFC 791, 768 and 1071).

use relay_agent::l2::reply_packet;

#[test]
fn known_packet() {
    let packet = reply_packet(
        "198.51.100.1".parse().unwrap(),
        "198.51.100.20".parse().unwrap(),
        b"dora!",
    )
    .unwrap();
    let expected = [
        // version and length, TOS, total length, identification, Don't Fragment
        &[0x45, 0x00, 0x00, 0x21, 0x00, 0x00, 0x40, 0x00][..],
        // TTL 64, UDP, checksum
        &[0x40, 0x11, 0xe6, 0x4f],
        &[0xc6, 0x33, 0x64, 0x01, 0xc6, 0x33, 0x64, 0x14],
        // ports 67 and 68, length, checksum
        &[0x00, 0x43, 0x00, 0x44, 0x00, 0x0d, 0xb2, 0xff],
        b"dora!",
    ]
    .concat();
    assert_eq!(packet, expected);
}
