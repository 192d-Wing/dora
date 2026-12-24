use base64::Engine;
use dora_core::{
    dhcproto::{
        Decodable, Decoder, Encodable, Encoder,
        v6::{DhcpOption, DhcpOptions, EncodeResult, NtpSuboption, OptionCode, UnknownOption},
    },
    hickory_proto::{
        rr::Name,
        serialize::binary::{BinEncodable, BinEncoder, NameEncoding},
    },
};
use ipnet::Ipv6Net;
use serde::{Deserialize, Deserializer, Serialize, de};
use tracing::warn;

use std::{collections::HashMap, net::Ipv6Addr, ops::RangeInclusive};

use crate::{
    v6::DEFAULT_SERVER_ID_FILE_PATH,
    wire::{Interface, MaybeList, MinMax},
};

/// top-level config type
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct Config {
    pub interfaces: Option<Vec<Interface>>,
    pub server_id: Option<ServerDuid>,
    pub networks: HashMap<Ipv6Net, Net>,
    // TODO: better defaults than blank? pull information from the system
    /// global DHCPv6 options: applied to every network unless the network (or
    /// its referenced `policy`) sets the same option code.
    #[serde(default)]
    pub options: Option<Options>,
    /// named, reusable option-sets ("policies"). Reference one by name via the
    /// `policy` key on a network to apply its options.
    #[serde(default)]
    pub policies: HashMap<String, Options>,
    /// DHCPv6 client classes. The options of a matched class take priority over
    /// all those configured elsewhere.
    #[serde(default)]
    pub client_classes: Vec<crate::wire::client_classes::ClientClassV6>,
    /// honor the Rapid Commit option (opt 14): answer a Solicit that carries it
    /// with a committing Reply instead of Advertise. RFC 8415 §18.3.1.
    #[serde(default = "super::default_rapid_commit")]
    pub rapid_commit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Net {
    pub config: NetworkConfig,
    #[serde(default)]
    pub options: Options,
    /// name of a policy (see [`Config::policies`]) whose options apply to this
    /// network. Overridden by `options` set at any level within the network.
    #[serde(default)]
    pub policy: Option<String>,
    pub interfaces: Option<Vec<String>>,
    /// address pools used for IA_NA (non-temporary address) assignment.
    /// RFC 8415 stateful DHCPv6.
    #[serde(default)]
    pub ranges: Vec<IpRange>,
    /// prefix pools used for IA_PD (prefix delegation). RFC 8415 §6.3.
    #[serde(default)]
    pub pd_pools: Vec<PdPool>,
    /// ping check is an optional value, when turned on an ICMP echo request will be sent
    /// before OFFER for this network
    #[serde(default)]
    pub ping_check: bool,
    /// default ping timeout in ms
    #[serde(default = "super::default_ping_to")]
    pub ping_timeout_ms: u64,
    /// probation period in seconds
    #[serde(default = "super::default_probation")]
    pub probation_period: u64,
    /// Whether we are authoritative for this network (default: true)
    #[serde(default = "super::default_authoritative")]
    pub authoritative: bool,
}

/// A prefix delegation pool: a parent prefix carved into equal-length
/// delegated prefixes handed out via IA_PD. e.g. delegate /64s out of a /48.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PdPool {
    pub name: Option<String>,
    /// the parent prefix to delegate from, e.g. `2001:db8:1::/48`
    pub prefix: Ipv6Net,
    /// length of the prefixes delegated to clients, e.g. `64`.
    /// must be greater than the parent `prefix` length and less than 128.
    pub delegated_len: u8,
    #[serde(default)]
    pub options: Options,
    #[serde(default)]
    pub config: Option<NetworkConfig>,
    /// prefixes to keep out of delegation: a delegated prefix that contains one,
    /// or is part of one, is never handed out
    #[serde(default)]
    pub except: Vec<Ipv6Net>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub enum DuidType {
    #[default]
    LLT,
    LL,
    EN,
    UUID,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
#[serde(tag = "type")]
pub enum ServerDuidInfo {
    LLT {
        #[serde(default)]
        htype: u16,
        #[serde(default)]
        time: u32,
        #[serde(default)]
        identifier: String,
    },
    LL {
        #[serde(default)]
        htype: u16,
        #[serde(default)]
        identifier: String,
    },
    EN {
        #[serde(default)]
        enterprise_id: u32,
        #[serde(default)]
        identifier: String,
    },
    UUID {
        // identifier must be supplied for UUID
        identifier: String,
    },
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
#[serde(tag = "type")]
pub struct ServerDuid {
    #[serde(flatten)]
    pub info: ServerDuidInfo,
    #[serde(default = "default_persist")]
    pub persist: bool,
    #[serde(default = "default_path")]
    pub path: String,
}

fn default_persist() -> bool {
    true
}

fn default_path() -> String {
    DEFAULT_SERVER_ID_FILE_PATH.to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NetworkConfig {
    pub lease_time: MinMax,
    pub preferred_time: MinMax,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct IpRange {
    pub name: Option<String>,
    // RangeInclusive includes `start`/`end` so flatten will parse those fields
    #[serde(flatten)]
    pub range: RangeInclusive<Ipv6Addr>,
    #[serde(default)]
    pub options: Options,
    #[serde(default)]
    pub config: Option<NetworkConfig>,
    #[serde(default)]
    pub except: Vec<Ipv6Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct Options {
    pub values: Opts,
}

impl Options {
    pub fn get(self) -> DhcpOptions {
        self.values.0
    }
}

impl AsRef<DhcpOptions> for Options {
    fn as_ref(&self) -> &DhcpOptions {
        &self.values.0
    }
}

impl From<Options> for DhcpOptions {
    fn from(o: Options) -> Self {
        o.values.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Opts(pub DhcpOptions);

/// this type is only used as an intermediate representation
/// Opts are received as essentially a HashMap<u8, Opt>
/// and transformed into DhcpOptions
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
enum Opt {
    Ip(MaybeList<Ipv6Addr>),
    IpList(Vec<Ipv6Addr>),
    U8(MaybeList<u8>),
    U32(MaybeList<u32>),
    U16(MaybeList<u16>),
    Str(MaybeList<String>),
    /// DNS wire-format domain names (e.g. option 24 Domain Search List).
    /// Accepts a single name or list: `"example.com"` or `["a.com", "b.com"]`
    Domain(MaybeList<String>),
    /// NTP server as an IPv6 address (option 56, suboption 1).
    NtpAddr(MaybeList<Ipv6Addr>),
    /// NTP server as an FQDN (option 56, suboption 3).
    NtpFqdn(MaybeList<String>),
    B64(String),
    Hex(String),
}

impl<'de> serde::Deserialize<'de> for Opts {
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // decode what was on the wire to a map
        let map: HashMap<u16, Opt> = Deserialize::deserialize(de)?;
        // encode and decode each option on its own: DhcpOptions::decode stops at
        // the first one it can't decode, and drops those after it
        let mut opts = DhcpOptions::new();
        for (code, opt) in map {
            let mut buf = vec![];
            write_opt(&mut Encoder::new(&mut buf), code, opt).map_err(de::Error::custom)?;
            if let Some(opt) = read_opt(code.into(), &buf) {
                opts.insert(opt);
            }
        }
        Ok(Self(opts))
    }
}

/// Decode an option written by [`write_opt`]. One that can't be sent is left out
/// with a warning, so that the rest of the config still loads.
fn read_opt(code: OptionCode, buf: &[u8]) -> Option<DhcpOption> {
    let data = buf.get(4..).unwrap_or_default();
    if u16::try_from(data.len()).is_err() {
        warn!(code = code.0, "DHCPv6 option is too long, leaving it out");
        return None;
    }
    // Only the user or vendor knows what is in these (RFC 8415 §21.15 to §21.17),
    // so keep the bytes. usg-dhcproto writes a wrong length for the two classes,
    // and takes the vendor's sub-options in the third for DHCPv6 options.
    if matches!(
        code,
        OptionCode::UserClass | OptionCode::VendorClass | OptionCode::VendorOpts
    ) {
        let rest = if code == OptionCode::UserClass {
            data
        } else if let Some((_enterprise_number, rest)) = data.split_at_checked(4) {
            rest
        } else {
            warn!(
                code = code.0,
                "DHCPv6 option has no enterprise number, leaving it out"
            );
            return None;
        };
        if code != OptionCode::VendorOpts && !is_class_data(rest) {
            warn!(
                code = code.0,
                "DHCPv6 option is not a list of items that each start with a 2-byte length, sending it as it is"
            );
        }
        return Some(DhcpOption::Unknown(UnknownOption::new(code, data.to_vec())));
    }
    match DhcpOption::decode(&mut Decoder::new(buf)) {
        Ok(opt) => {
            if !option_data(&opt).is_ok_and(|read| read == data) {
                warn!(
                    code = code.0,
                    "DHCPv6 option has an invalid value, only a part of it is used"
                );
            }
            Some(opt)
        }
        Err(err) => {
            warn!(
                code = code.0,
                ?err,
                "DHCPv6 option has an invalid value, leaving it out"
            );
            None
        }
    }
}

/// Whether `data` is a sequence of items, each a 2-byte length and that many bytes
/// (RFC 8415 §21.15, §21.16).
fn is_class_data(mut data: &[u8]) -> bool {
    while let [hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        let Some((_, rest)) = rest.split_at_checked(len) else {
            return false;
        };
        data = rest;
    }
    data.is_empty()
}

fn encode_opt<'a, T, F>(data: &[T], f: F, e: &mut Encoder<'a>) -> EncodeResult<()>
where
    F: Fn(&T, &mut Encoder<'a>) -> EncodeResult<()>,
{
    // size_of_val removes data.len() * mem::size_of::<T>()
    e.write_u16((std::mem::size_of_val(data)) as u16)?;
    for thing in data {
        f(thing, e)?;
    }
    Ok(())
}

fn write_opt(enc: &mut Encoder<'_>, code: u16, opt: Opt) -> anyhow::Result<()> {
    enc.write_u16(code)?;
    match opt {
        Opt::Ip(MaybeList::Val(ip)) => {
            enc.write_u16(16)?;
            enc.write_u128(ip.into())?;
        }
        Opt::IpList(list) | Opt::Ip(MaybeList::List(list)) => {
            enc.write_u16(list.len() as u16 * 16)?;
            for ip in list {
                enc.write_u128(ip.into())?;
            }
        }
        Opt::U8(MaybeList::Val(n)) => {
            enc.write_u16(1)?;
            enc.write_u8(n)?;
        }
        Opt::U8(MaybeList::List(list)) => {
            enc.write_u16(list.len() as u16)?;
            enc.write_slice(&list)?;
        }
        Opt::U32(MaybeList::Val(n)) => {
            enc.write_u16(4)?;
            enc.write_u32(n)?;
        }
        Opt::U32(MaybeList::List(list)) => {
            encode_opt(&list, |n, e| e.write_u32(*n), enc)?;
        }
        Opt::U16(MaybeList::Val(n)) => {
            enc.write_u16(2)?;
            enc.write_u16(n)?;
        }
        Opt::U16(MaybeList::List(list)) => {
            encode_opt(&list, |n, e| e.write_u16(*n), enc)?;
        }
        Opt::Str(MaybeList::Val(s)) => {
            enc.write_u16(s.len() as u16)?;
            enc.write_slice(s.as_bytes())?;
        }
        Opt::Str(MaybeList::List(list)) => {
            let s = list.concat();
            enc.write_u16(s.len() as u16)?;
            enc.write_slice(s.as_bytes())?;
        }
        Opt::Domain(MaybeList::Val(domain)) => {
            let mut buf = Vec::new();
            let mut name_encoder = BinEncoder::new(&mut buf);
            name_encoder.set_name_encoding(NameEncoding::Uncompressed);
            let name = domain.parse::<Name>()?;
            name.emit(&mut name_encoder)?;
            enc.write_u16(buf.len() as u16)?;
            enc.write_slice(&buf)?;
        }
        Opt::Domain(MaybeList::List(list)) => {
            let mut buf = Vec::new();
            let mut name_encoder = BinEncoder::new(&mut buf);
            name_encoder.set_name_encoding(NameEncoding::Uncompressed);
            for name in list {
                let name = name.parse::<Name>()?;
                name.emit(&mut name_encoder)?;
            }
            enc.write_u16(buf.len() as u16)?;
            enc.write_slice(&buf)?;
        }
        Opt::NtpAddr(MaybeList::Val(ip)) => {
            let mut buf = Vec::new();
            NtpSuboption::ServerAddress(ip).encode(&mut Encoder::new(&mut buf))?;
            enc.write_u16(buf.len() as u16)?;
            enc.write_slice(&buf)?;
        }
        Opt::NtpAddr(MaybeList::List(list)) => {
            let mut buf = Vec::new();
            let mut subopt_enc = Encoder::new(&mut buf);
            for ip in list {
                NtpSuboption::ServerAddress(ip).encode(&mut subopt_enc)?;
            }
            enc.write_u16(buf.len() as u16)?;
            enc.write_slice(&buf)?;
        }
        Opt::NtpFqdn(MaybeList::Val(fqdn)) => {
            let name = fqdn.parse::<Name>()?;
            let mut buf = Vec::new();
            NtpSuboption::FQDN(name).encode(&mut Encoder::new(&mut buf))?;
            enc.write_u16(buf.len() as u16)?;
            enc.write_slice(&buf)?;
        }
        Opt::NtpFqdn(MaybeList::List(list)) => {
            let mut buf = Vec::new();
            let mut subopt_enc = Encoder::new(&mut buf);
            for fqdn in list {
                let name = fqdn.parse::<Name>()?;
                NtpSuboption::FQDN(name).encode(&mut subopt_enc)?;
            }
            enc.write_u16(buf.len() as u16)?;
            enc.write_slice(&buf)?;
        }
        Opt::B64(s) => {
            let bytes = base64::engine::general_purpose::STANDARD_NO_PAD.decode(s)?;
            enc.write_u16(bytes.len() as u16)?;
            enc.write_slice(&bytes)?;
        }
        Opt::Hex(s) => {
            let bytes = hex::decode(s)?;
            enc.write_u16(bytes.len() as u16)?;
            enc.write_slice(&bytes)?;
        }
    }
    Ok(())
}

// NOTE: GET /v1/config returns this, and it is loaded again when it is staged, so
// every option must read back as the same one. Those without a readable form are
// written as hex.
impl Serialize for Opts {
    fn serialize<S>(&self, ser: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let map = self
            .0
            .iter()
            .filter_map(decode_opt)
            .collect::<HashMap<u16, Opt>>();
        ser.collect_map(&map)
    }
}

/// The data of an option as it is sent. Domain names are not compressed (RFC 8415
/// §10), which usg-dhcproto does.
fn option_data(opt: &DhcpOption) -> anyhow::Result<Vec<u8>> {
    if let DhcpOption::DomainSearchList(names) = opt {
        let mut data = Vec::new();
        let mut name_encoder = BinEncoder::new(&mut data);
        name_encoder.set_name_encoding(NameEncoding::Uncompressed);
        for name in names {
            name.emit(&mut name_encoder)?;
        }
        return Ok(data);
    }
    // [code: u16][len: u16][data...] (RFC 8415 §21.1)
    Ok(opt.to_vec()?.into_iter().skip(4).collect())
}

fn decode_opt(opt: &DhcpOption) -> Option<(u16, Opt)> {
    let code = OptionCode::from(opt).into();
    let data = match option_data(opt) {
        Ok(data) => data,
        Err(err) => {
            warn!(?err);
            return None;
        }
    };
    // not every name reads back as the same bytes, for example
    let reads_back = |opt: &Opt| {
        let mut buf = Vec::new();
        write_opt(&mut Encoder::new(&mut buf), code, opt.clone()).is_ok()
            && buf.get(4..) == Some(&data[..])
    };
    let opt = readable_opt(opt)
        .filter(reads_back)
        .unwrap_or_else(|| Opt::Hex(hex::encode(&data)));
    Some((code, opt))
}

/// The readable form of an option, if it has one
fn readable_opt(opt: &DhcpOption) -> Option<Opt> {
    use dora_core::dhcproto::v6::DhcpOption::*;
    match opt {
        // inspiration: https://kea.readthedocs.io/en/kea-2.2.0/arm/dhcp6-srv.html?highlight=router%20advertisement#dhcp6-std-options-list
        Preference(n) => Some(Opt::U8(MaybeList::Val(*n))),
        ServerUnicast(ip) => Some(Opt::Ip(MaybeList::Val(*ip))),
        DomainNameServers(addrs) => Some(Opt::Ip(MaybeList::List(addrs.clone()))),
        DomainSearchList(names) => Some(Opt::Domain(MaybeList::List(
            names.iter().map(|n| n.to_string()).collect(),
        ))),
        NtpServer(subopts) => {
            let mut fqdns = Vec::new();
            let mut addrs = Vec::new();
            for s in subopts {
                match s {
                    NtpSuboption::FQDN(name) => fqdns.push(name.to_string()),
                    NtpSuboption::ServerAddress(ip) | NtpSuboption::MulticastAddress(ip) => {
                        addrs.push(*ip)
                    }
                }
            }
            match (fqdns.is_empty(), addrs.is_empty()) {
                (false, true) => Some(Opt::NtpFqdn(MaybeList::List(fqdns))),
                (true, false) => Some(Opt::NtpAddr(MaybeList::List(addrs))),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode() {
        let mut buf = Vec::new();
        let mut e = Encoder::new(&mut buf);
        let opt = Opt::Ip(MaybeList::List(vec![
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
        ]));
        write_opt(&mut e, 23, opt).unwrap();
        dbg!(std::mem::size_of::<Ipv6Addr>());
        assert_eq!(
            // [<2 byte code><2 byte len><data>]
            &[
                0, 23, // code
                0, 32, // len in bytes
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // first addr
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 // second addr
            ],
            &buf[..]
        );
    }

    fn load(options: serde_json::Value) -> Opts {
        serde_json::from_value(options).unwrap()
    }

    fn hex_opt(data: &[u8]) -> serde_json::Value {
        serde_json::json!({ "type": "hex", "value": hex::encode(data) })
    }

    /// Every type of option reads back as the same one.
    #[test]
    fn options_read_back_the_same() {
        let addr = Ipv6Addr::LOCALHOST.octets();
        let name = b"\x04host\x07example\0";
        let values = [
            vec![],
            vec![1],
            vec![1, 2],
            vec![0, 0, 1, 87],
            // 16 or 17: an enterprise number and items or sub-options
            b"\0\0\x01\x57\0\x0aHTTPClient".to_vec(),
            b"\0\0\x7e\xd9\0\x03\0\x03abc\0\x64\0\x02de".to_vec(),
            [&addr[..], &addr].concat(),
            vec![7; 300],
            // domain names, the second in a form that is not written as text
            [&name[..], name].concat(),
            b"\x04HOST\x03a.b\0".to_vec(),
            // NTP servers: addresses, names, and both
            [&[0, 1, 0, 16][..], &addr, &[0, 1, 0, 16], &addr].concat(),
            [&[0, 3, 0, 14][..], name].concat(),
            [&[0, 1, 0, 16][..], &addr, &[0, 3, 0, 14], name].concat(),
        ];
        for code in 0..=150u16 {
            let mut held = 0;
            for data in &values {
                let opts = load(serde_json::json!({ code.to_string(): hex_opt(data) }));
                held += opts.0.iter().count();
                let json = serde_json::to_string(&opts).unwrap();
                assert_eq!(serde_json::from_str::<Opts>(&json).unwrap(), opts, "{json}");
                let yaml = yaml_serde::to_string(&opts).unwrap();
                assert_eq!(yaml_serde::from_str::<Opts>(&yaml).unwrap(), opts, "{yaml}");
            }
            assert!(held > 0, "no value for option {code}");
        }
    }

    /// What is configured for options 15 to 17 is sent byte for byte, and so are
    /// the options after it (RFC 8415 §21.15 to §21.17).
    #[test]
    fn class_and_vendor_options_are_sent_as_configured() {
        for (code, data) in [
            // no enterprise number in this one
            (15, &b"\0\x01a\0\x02bc"[..]),
            (15, b"abc"),
            (16, b"\0\0\x01\x57\0\x0aHTTPClient"),
            (16, b"\0\0\x01\x57\0\x01a\0\0\0\x02bc"),
            (16, b"\0\0\x01\x57"),
            // the length of the item is missing: sent, with a warning
            (16, b"\0\0\x01\x57HTTPClient"),
            // vendor codes that DHCPv6 has as well, with other content
            (17, b"\0\0\x7e\xd9\0\x03\0\x03abc\0\x64\0\x02de"),
            (17, b"\0\0\x7e\xd9\0\x0e\0\x03abc\0\x64\0\x02de"),
            (17, b"\0\0\x7e\xd9\0\x07\0\x04\0\0\0\x01"),
        ] {
            let opts = load(serde_json::json!({
                code.to_string(): hex_opt(data),
                "23": { "type": "ip", "value": "::1" },
            }));
            assert!(opts.0.get(OptionCode::from(code)).is_some());
            let mut expected = vec![0, code as u8, 0, data.len() as u8];
            expected.extend(data);
            expected.extend([0, 23, 0, 16]);
            expected.extend(Ipv6Addr::LOCALHOST.octets());
            assert_eq!(opts.0.to_vec().unwrap(), expected);
            // and this is what GET /v1/config returns
            let value = serde_json::to_value(&opts).unwrap();
            assert_eq!(value[code.to_string()], hex_opt(data));
        }
    }

    /// An option that can't be decoded doesn't take the others with it.
    #[test]
    fn invalid_option_is_left_out_alone() {
        let too_long = vec![0; 65_536];
        for (code, data) in [
            (16, &b"\0\0\x01"[..]),
            (17, b""),
            (23, b"\0\0\0\x01"),
            (13, b"\0"),
            (200, &too_long),
        ] {
            let opts = load(serde_json::json!({
                code.to_string(): hex_opt(data),
                "7": { "type": "u8", "value": 9 },
                "24": { "type": "domain", "value": "example.com" },
                "59": { "type": "str", "value": ["http://", "host"] },
            }));
            let codes: Vec<u16> = opts.0.iter().map(|opt| OptionCode::from(opt).0).collect();
            assert_eq!(codes, [7, 24, 59], "{code}");
            assert_eq!(
                opts.0.get(OptionCode::OptBootfileUrl),
                Some(&DhcpOption::Unknown(UnknownOption::new(
                    OptionCode::OptBootfileUrl,
                    b"http://host".to_vec()
                )))
            );
        }
    }

    #[test]
    fn class_items_must_add_up() {
        for data in [&b""[..], b"\0\0", b"\0\x01a", b"\0\x01a\0\x02bc"] {
            assert!(is_class_data(data), "{data:?}");
        }
        for data in [&b"\0"[..], b"\0\x01", b"\0\x01ab", b"HTTPClient"] {
            assert!(!is_class_data(data), "{data:?}");
        }
    }
}
