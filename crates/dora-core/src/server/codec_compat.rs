//! Workarounds for what `usg-dhcproto` 0.19.1 can't read or write the way the
//! RFCs ask for. Each function names the behaviour that makes it necessary, and
//! can go once a release of the crate changes that.
use std::{iter, ops::Range};

use dhcproto::{
    Encodable, Name,
    error::EncodeResult,
    v4::{self, fqdn::ClientFQDN},
    v6,
};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};

/// Where the fields of a DHCPv4 message that can hold options are: `sname`,
/// `file`, and `options` after the magic cookie (RFC 2131 §2).
const SNAME: Range<usize> = 44..108;
const FILE: Range<usize> = 108..236;
pub(crate) const OPTIONS: usize = 240;

const PAD: u8 = 0;
const END: u8 = 255;

/// The options in a field as code and data, up to End or the first one that is
/// cut off.
fn options(mut field: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    iter::from_fn(move || {
        while let [PAD, rest @ ..] = field {
            field = rest;
        }
        match field {
            [END, ..] => None,
            [code, len, rest @ ..] => {
                let (data, rest) = rest.split_at_checked(usize::from(*len))?;
                field = rest;
                Some((*code, data))
            }
            _ => None,
        }
    })
}

/// The data of option `code` in a DHCPv4 message, its parts joined (RFC 3396 §7),
/// also from the fields that option overload assigns to options.
fn option_data(msg: &[u8], code: v4::OptionCode) -> Option<Vec<u8>> {
    let main = msg.get(OPTIONS..)?;
    let overload = options(main)
        .filter(|(code, _)| *code == u8::from(v4::OptionCode::OptionOverload))
        .filter_map(|(_, data)| data.first().copied())
        .last()
        .unwrap_or(0);
    let file = msg.get(FILE).filter(|_| overload & 1 != 0);
    let sname = msg.get(SNAME).filter(|_| overload & 2 != 0);
    [Some(main), file, sname]
        .into_iter()
        .flatten()
        .flat_map(options)
        .filter(|(c, _)| *c == u8::from(code))
        .map(|(_, data)| data.to_vec())
        .reduce(|mut all, part| {
            all.extend(part);
            all
        })
}

/// A Client FQDN option whose name is partial, i.e. has no terminating zero-length
/// label, or is empty (RFC 4702 §2.3). `None` if it isn't one, or is malformed.
fn partial_fqdn(data: &[u8]) -> Option<ClientFQDN> {
    let [flags, r1, r2, name @ ..] = data else {
        return None;
    };
    let flags = v4::fqdn::FqdnFlags::from(*flags);
    if !flags.e() {
        // ASCII encoding, which we don't return and so MUST ignore (§2.3.1)
        return None;
    }
    let mut domain = Name::new();
    let mut rest = name;
    while let [len, tail @ ..] = rest {
        // 0 ends a complete name, and more is a compression pointer
        if !(1..=63).contains(len) {
            return None;
        }
        let (label, tail) = tail.split_at_checked(usize::from(*len))?;
        // fails once the name is longer than 255 bytes
        domain = domain.append_label(label).ok()?;
        rest = tail;
    }
    let mut fqdn = ClientFQDN::new(flags, domain);
    fqdn.set_r1(*r1).set_r2(*r2);
    Some(fqdn)
}

/// Add the Client FQDN option to the decoded message if its name is partial.
///
/// `usg-dhcproto` skips the option then: it reads the name as a DNS message has
/// it, where every name is terminated.
pub(crate) fn read_partial_fqdn(msg: &mut v4::Message, bytes: &[u8]) {
    let code = v4::OptionCode::ClientFQDN;
    if msg.opts().get(code).is_none()
        && let Some(fqdn) = option_data(bytes, code).as_deref().and_then(partial_fqdn)
    {
        msg.opts_mut().insert(v4::DhcpOption::ClientFQDN(fqdn));
    }
}

/// Have a partial name in the Client FQDN option sent as it is: a server must not
/// alter a name that hasn't changed (RFC 4702 §2.3).
///
/// `usg-dhcproto` terminates every name, which makes it a fully qualified one.
pub(crate) fn write_partial_fqdn(msg: &mut v4::Message) {
    let code = v4::OptionCode::ClientFQDN;
    if let Some(v4::DhcpOption::ClientFQDN(fqdn)) = msg.opts().get(code)
        && fqdn.flags().e()
        && !fqdn.domain().is_fqdn()
    {
        let mut data = vec![fqdn.flags().into(), fqdn.r1(), fqdn.r2()];
        for label in fqdn.domain() {
            // a label is at most 63 bytes long
            data.push(label.len() as u8);
            data.extend_from_slice(label);
        }
        msg.opts_mut()
            .insert(v4::DhcpOption::Unknown(v4::UnknownOption::new(code, data)));
    }
}

/// Take the Relay Agent Information option out of a response. Returns it encoded,
/// empty if there is none, for [`append_relay_info`].
///
/// `usg-dhcproto` places it like any other option when it overloads `sname` and
/// `file`, where it must not be (RFC 3046 §2.2).
pub(crate) fn take_relay_info(msg: &mut v4::Message) -> EncodeResult<Vec<u8>> {
    msg.opts_mut()
        .remove(v4::OptionCode::RelayAgentInformation)
        .map_or(Ok(Vec::new()), |info| info.to_vec())
}

/// Add an encoded option as the last one of the main options field. `msg` is an
/// encoded message without padding. It grows by the length of the option, except
/// that a message without any options also gets its End.
pub(crate) fn append_relay_info(msg: &mut Vec<u8>, info: &[u8]) {
    // the encoder writes End unless there are no options
    if msg.len() > OPTIONS && msg.last() == Some(&END) {
        msg.pop();
    }
    msg.extend_from_slice(info);
    msg.push(END);
}

/// Whether the encoded message `bytes` was made from `msg` without its Relay Agent
/// Information option. An option without sub-options isn't missing: it is encoded as
/// nothing.
pub(crate) fn lacks_relay_info(msg: &v4::Message, bytes: &[u8]) -> bool {
    let code = v4::OptionCode::RelayAgentInformation;
    // `bytes` exists, so this option has been encoded before without an error
    let info = msg.opts().get(code).and_then(|info| info.to_vec().ok());
    info.is_some_and(|info| !info.is_empty()) && option_data(bytes, code).is_none()
}

/// Replace the Domain Search List with its encoded form.
///
/// `usg-dhcproto` compresses the names, which DHCPv6 forbids (RFC 8415 §10).
pub(crate) fn uncompress_domain_list(msg: &mut v6::Message) -> EncodeResult<()> {
    for opt in msg.opts_mut().iter_mut() {
        if let v6::DhcpOption::DomainSearchList(names) = opt {
            let mut data = Vec::new();
            let mut encoder = BinEncoder::new(&mut data);
            encoder.set_name_encoding(NameEncoding::Uncompressed);
            for name in names.iter() {
                name.emit(&mut encoder)?;
            }
            let code = v6::OptionCode::DomainSearchList;
            *opt = v6::DhcpOption::Unknown(v6::UnknownOption::new(code, data));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::context::ServerDecode;
    use dhcproto::{Decodable, v4::DhcpOption};

    /// a DHCPv4 message with these bytes in its fields
    fn message(main: &[u8], file: &[u8], sname: &[u8]) -> Vec<u8> {
        let mut msg = v4::Message::default().to_vec().unwrap();
        msg.truncate(OPTIONS);
        msg[FILE][..file.len()].copy_from_slice(file);
        msg[SNAME][..sname.len()].copy_from_slice(sname);
        msg.extend(main);
        msg
    }

    fn decode_fqdn(bytes: &[u8]) -> Option<ClientFQDN> {
        let (msg, _) = v4::Message::server_decode(bytes).unwrap();
        // the options around it are there too
        assert_eq!(msg.opts().msg_type(), Some(v4::MessageType::Request));
        match msg.opts().get(v4::OptionCode::ClientFQDN) {
            Some(DhcpOption::ClientFQDN(fqdn)) => Some(fqdn.clone()),
            _ => None,
        }
    }

    /// option 81 as it is written for `fqdn`
    fn encode_fqdn(fqdn: ClientFQDN) -> Vec<u8> {
        let mut msg = v4::Message::default();
        msg.opts_mut().insert(DhcpOption::ClientFQDN(fqdn));
        write_partial_fqdn(&mut msg);
        msg.to_vec().unwrap().split_off(OPTIONS)
    }

    /// Exact bytes: a name is read and written with a terminating label if and
    /// only if it has one.
    #[test]
    fn partial_fqdn_round_trip() {
        for (option, name, fqdn) in [
            (&b"\x51\x08\x05\0\0\x04Host"[..], "Host", false),
            (b"\x51\x0c\x05\0\0\x04host\x03sub", "host.sub", false),
            (b"\x51\x03\x04\0\0", "", false),
            (b"\x51\x09\x05\0\0\x04host\0", "host.", true),
        ] {
            let main = [&[53, 1, 3][..], option, &[255]].concat();
            let decoded = decode_fqdn(&message(&main, &[], &[])).unwrap();
            assert_eq!(decoded.domain().to_string(), name);
            assert_eq!(decoded.domain().is_fqdn(), fqdn, "{name}");
            assert_eq!(u8::from(decoded.flags()), option[2]);
            assert_eq!(encode_fqdn(decoded), [option, &[255]].concat());
        }
    }

    /// The parts of a split option are joined, wherever they are.
    #[test]
    fn split_partial_fqdn() {
        let expected = Some("host.sub".to_owned());
        let name = |bytes: &[u8]| decode_fqdn(bytes).map(|fqdn| fqdn.domain().to_string());

        let adjacent = b"\x51\x05\x05\0\0\x04h\x51\x07ost\x03sub\x35\x01\x03\xff";
        assert_eq!(name(&message(adjacent, &[], &[])), expected);
        let apart = b"\x51\x05\x05\0\0\x04h\x35\x01\x03\0\x51\x07ost\x03sub\xff";
        assert_eq!(name(&message(apart, &[], &[])), expected);

        let main = b"\x34\x01\x03\x35\x01\x03\x51\x05\x05\0\0\x04h\xff";
        let (file, sname) = (b"\x51\x03ost\xff", b"\x51\x04\x03sub\xff");
        assert_eq!(name(&message(main, file, sname)), expected);
        // `file` and `sname` only count with option overload
        let main = b"\x35\x01\x03\x51\x08\x05\0\0\x04host\xff";
        assert_eq!(name(&message(main, file, sname)), Some("host".to_owned()));
    }

    #[test]
    fn malformed_partial_fqdn_is_ignored() {
        let long_label = [&[4, 0, 0, 63][..], &[b'a'; 63]].concat();
        assert!(partial_fqdn(&long_label).is_some());
        // 3 labels of 63 bytes and one of 61 make 255 with the terminating label
        let mut longest = long_label.clone();
        longest.extend([&long_label[3..], &long_label[3..]].concat());
        longest.push(61);
        longest.extend([b'a'; 61]);
        assert!(partial_fqdn(&longest).is_some());
        let too_long = [&longest[..], &[1, b'a']].concat();
        let endless = [&[4, 0, 0][..], &[1, b'a'].repeat(30_000)].concat();

        for data in [
            &b""[..],
            b"\x04",
            b"\x04\0",
            // the label is cut off, or missing
            b"\x04\0\0\x05host",
            b"\x04\0\0\x04host\x01",
            // more than 63 bytes
            &[&[4, 0, 0, 64][..], &[b'a'; 64]].concat(),
            // compression pointers, to itself and out of the option
            b"\x04\0\0\xc0\x00",
            b"\x04\0\0\x04host\xc0\xff",
            // ends, and goes on
            b"\x04\0\0\x04host\0\x01a",
            // ASCII encoding
            b"\0\0\0\x04host",
            b"\0\0\0host",
            &too_long,
            &endless,
        ] {
            assert_eq!(
                partial_fqdn(data),
                None,
                "{:?}",
                &data[..data.len().min(16)]
            );
        }
    }

    /// Every way to cut a message short: nothing is read past the end.
    #[test]
    fn truncated_messages() {
        let main = b"\x34\x01\x03\x35\x01\x03\x51\x08\x05\0\0\x04host\xff";
        let bytes = message(main, b"\x51\xff", &[]);
        let code = v4::OptionCode::ClientFQDN;
        for len in 0..bytes.len() {
            let data = option_data(&bytes[..len], code);
            assert_eq!(data.is_some(), len >= bytes.len() - 1, "{len}");
        }
        assert_eq!(option_data(&bytes, code).unwrap(), b"\x05\0\0\x04host");
        // only padding
        assert_eq!(option_data(&message(&[0; 300], &[], &[]), code), None);
        assert!(v4::Message::from_bytes(&bytes).is_ok());
    }
}
