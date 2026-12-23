use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    ops::{Range, RangeFrom, RangeTo},
    str,
};

use dhcproto::{Decoder, v4, v6};
use thiserror::Error;

pub mod ast;
pub use ast::{Expr, ParseErr, ParseResult};

pub const DROP_CLASS: &str = "DROP";
// the following classes can be used in `member()`
pub const VENDOR_PREFIX_CLASS: &str = "VENDOR_CLASS_";
pub const ALL_CLASS: &str = "ALL";
pub const KNOWN_CLASS: &str = "KNOWN";
pub const UNKNOWN_CLASS: &str = "UNKNOWN";
pub const BOOTP_CLASS: &str = "BOOTP";

pub fn parse_builtin_vendor(s: &str) -> Option<&str> {
    s.strip_prefix(VENDOR_PREFIX_CLASS)
}

pub fn create_builtin_vendor(req: &v4::Message) -> Result<Option<String>, std::str::Utf8Error> {
    Ok(req
        .opts()
        .get(v4::OptionCode::ClassIdentifier)
        .and_then(|class| {
            if let v4::DhcpOption::ClassIdentifier(class) = class {
                Some(std::str::from_utf8(class))
            } else {
                None
            }
        })
        .transpose()?
        .map(|class| format!("{VENDOR_PREFIX_CLASS}{class}")))
}

pub type EvalResult<T> = Result<T, EvalErr>;

#[derive(Error, Debug)]
pub enum EvalErr {
    #[error("expected bool: got {0}")]
    ExpectedBool(Val),
    #[error("expected string: got {0}")]
    ExpectedString(Val),
    #[error("expected int: got {0}")]
    ExpectedInt(Val),
    #[error("expected ip: got {0}")]
    ExpectedEmpty(Val),
    #[error("expected ip: got {0}")]
    ExpectedBytes(Val),
    #[error("utf8 error {0}")]
    Utf8Error(#[from] str::Utf8Error),
    #[error("failed to get sub-opt")]
    SubOptionParseFail(#[from] dhcproto::error::DecodeError),
    #[error("expression atom `{0}` is not supported for v6 client classes")]
    UnsupportedV6(&'static str),
}

impl EvalErr {
    /// Whether the content of the packet made the evaluation fail (text that is
    /// not UTF-8, malformed sub-options), as opposed to a mistake in the
    /// expression, which fails for every packet.
    pub fn is_malformed_input(&self) -> bool {
        matches!(self, Self::Utf8Error(_) | Self::SubOptionParseFail(_))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Val {
    Empty,
    Bool(bool),
    String(String),
    Bytes(Vec<u8>),
    Int(u32),
}

impl std::fmt::Display for Val {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

fn is_bool(val: Val) -> EvalResult<bool> {
    match val {
        Val::Bool(b) => Ok(b),
        err => Err(EvalErr::ExpectedBool(err)),
    }
}
fn is_bytes(val: Val) -> EvalResult<Vec<u8>> {
    match val {
        Val::Bytes(s) => Ok(s),
        err => Err(EvalErr::ExpectedBytes(err)),
    }
}
fn is_int(val: Val) -> EvalResult<u32> {
    match val {
        Val::Int(i) => Ok(i),
        err => Err(EvalErr::ExpectedInt(err)),
    }
}
fn is_empty(val: Val) -> EvalResult<()> {
    match val {
        Val::Empty => Ok(()),
        err => Err(EvalErr::ExpectedEmpty(err)),
    }
}

fn parse_sub_opts(buf: &[u8], sub_code: u8) -> Result<Option<Vec<u8>>, EvalErr> {
    let mut d = Decoder::new(buf);
    while let Ok(code) = d.read_u8() {
        // A truncated tail -- a dangling code byte with no length, or a declared
        // length that runs past the buffer -- is treated as end-of-options
        // rather than a hard error. A client can craft a relay-agent (opt 82)
        // payload whose sub-option TLVs don't cleanly tile the buffer; that must
        // not turn every `relay4`/sub-option lookup in a class expression into an
        // evaluation error (which would mis-classify the packet). Return "not
        // present" instead.
        let Ok(len) = d.read_u8() else { break };
        if len != 0 {
            let Ok(slice) = d.read_slice(len as usize) else {
                break;
            };
            if sub_code == code {
                return Ok(Some(slice.to_owned()));
            }
        }
    }
    Ok(None)
}

/// get all the `member` classes used in the expression
pub fn get_class_dependencies(expr: &Expr) -> Vec<String> {
    use Expr::*;
    match expr {
        Member(s) => vec![s.to_owned()],
        Substring(lhs, _, _) => get_class_dependencies(lhs),
        Not(rhs) => get_class_dependencies(rhs),
        ToHex(rhs) | ToText(rhs) | Hexstring(rhs, _) => get_class_dependencies(rhs),
        Exists(rhs) => get_class_dependencies(rhs),
        SubOpt(lhs, _) => get_class_dependencies(lhs),
        And(lhs, rhs) => {
            let mut r = get_class_dependencies(lhs);
            r.append(&mut get_class_dependencies(rhs));
            r
        }
        Concat(lhs, rhs) | Split(lhs, rhs, _) => {
            let mut r = get_class_dependencies(lhs);
            r.append(&mut get_class_dependencies(rhs));
            r
        }
        IfElse(cond, a, b) => {
            let mut r = get_class_dependencies(cond);
            r.append(&mut get_class_dependencies(a));
            r.append(&mut get_class_dependencies(b));
            r
        }
        Or(lhs, rhs) => {
            let mut r = get_class_dependencies(lhs);
            r.append(&mut get_class_dependencies(rhs));
            r
        }
        Equal(lhs, rhs) => {
            let mut r = get_class_dependencies(lhs);
            r.append(&mut get_class_dependencies(rhs));
            r
        }
        NEqual(lhs, rhs) => {
            let mut r = get_class_dependencies(lhs);
            r.append(&mut get_class_dependencies(rhs));
            r
        }
        _ => vec![],
    }
}

pub struct Args<'a> {
    /// packet mac addr
    pub chaddr: &'a [u8],
    /// packet options as UnknownOption
    pub opts: HashMap<v4::OptionCode, v4::UnknownOption>,
    /// decoded packet Message
    pub msg: &'a v4::Message,
    /// all classes that eval'd to true for this packet
    pub member: HashSet<String>,
    // details about pkt
    pub pkt: PacketDetails<'a>,
}

pub struct PacketDetails<'a> {
    pub iface: &'a str,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub len: usize,
}

// useful for testing
impl Default for PacketDetails<'_> {
    fn default() -> Self {
        Self {
            iface: "eth0",
            src: Ipv4Addr::new(192, 168, 0, 1),
            dst: Ipv4Addr::new(192, 168, 0, 1),
            len: 513,
        }
    }
}

/// evaluate the AST, using values from this DHCP message
/// Evaluate a chain `a and b and c`, which nests to the left, term by term
/// instead of recursing: a class may list hundreds of alternatives.
fn all_of(expr: &Expr, eval: impl Fn(&Expr) -> EvalResult<bool>) -> EvalResult<bool> {
    let mut terms = Vec::new();
    let mut rest = expr;
    while let Expr::And(lhs, rhs) = rest {
        terms.push(rhs.as_ref());
        rest = lhs;
    }
    terms.push(rest);
    for term in terms.into_iter().rev() {
        if !eval(term)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// [`all_of`] for a chain of `or`.
fn any_of(expr: &Expr, eval: impl Fn(&Expr) -> EvalResult<bool>) -> EvalResult<bool> {
    let mut terms = Vec::new();
    let mut rest = expr;
    while let Expr::Or(lhs, rhs) = rest {
        terms.push(rhs.as_ref());
        rest = lhs;
    }
    terms.push(rest);
    for term in terms.into_iter().rev() {
        if eval(term)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn eval(expr: &Expr, args: &Args) -> Result<Val, EvalErr> {
    // TODO: should this fn impl Expr and take &self?
    use Expr as E;
    Ok(match expr {
        E::Bool(b) => Val::Bool(*b),
        E::String(s) => Val::String(s.clone()),
        E::Int(i) => Val::Int(*i),
        E::Hex(h) => Val::Bytes(h.to_vec()),
        E::Relay(o) => match args
            .opts
            .get(&v4::OptionCode::RelayAgentInformation)
            .and_then(|info| parse_sub_opts(info.data(), *o).transpose())
        {
            Some(v) => Val::Bytes(v?),
            None => Val::Empty,
        },
        E::Option(o) => match args.opts.get(&(*o).into()) {
            Some(v) => Val::Bytes(v.data().to_owned()),
            None => Val::Empty,
        },
        // pkt_base
        E::Iface => Val::String(args.pkt.iface.to_owned()),
        E::Dst => Val::Int(u32::from(args.pkt.dst)),
        E::Src => Val::Int(u32::from(args.pkt.src)),
        E::Len => Val::Int(args.pkt.len as u32),
        // TODO: can probably use msg.chaddr() instead of an explicit param here
        E::Mac => Val::Bytes(args.chaddr.to_vec()),
        E::Hlen => Val::Int(args.msg.hlen() as u32),
        E::HType => Val::Int(u8::from(args.msg.htype()) as u32),
        E::CiAddr => Val::Int(u32::from(args.msg.ciaddr())),
        E::GiAddr => Val::Int(u32::from(args.msg.giaddr())),
        E::YiAddr => Val::Int(u32::from(args.msg.yiaddr())),
        E::SiAddr => Val::Int(u32::from(args.msg.siaddr())),
        E::MsgType => match args.msg.opts().msg_type() {
            Some(ty) => Val::Int(u8::from(ty) as u32),
            None => Val::Empty,
        },
        E::TransId => Val::Int(args.msg.xid()),
        E::Ip(ip) => Val::Int(u32::from_be_bytes(ip.octets())),
        // prefix
        E::Not(rhs) => Val::Bool(!is_bool(eval(rhs, args)?)?),
        // postfix
        E::Exists(lhs) => Val::Bool(is_empty(eval(lhs, args)?).is_err()),
        E::ToHex(lhs) => match eval(lhs, args)? {
            Val::String(s) => Val::Bytes(s.as_bytes().to_vec()),
            Val::Bytes(b) => Val::Bytes(b),
            Val::Int(i) => Val::Bytes(i.to_be_bytes().to_vec()),
            Val::Empty => Val::Empty,
            err => return Err(EvalErr::ExpectedBytes(err)),
        },
        E::ToText(lhs) => match eval(lhs, args)? {
            Val::String(s) => Val::String(s),
            Val::Bytes(b) => Val::String(std::str::from_utf8(&b)?.to_owned()),
            Val::Int(i) => Val::String(i.to_string()),
            Val::Empty => Val::Empty,
            err => return Err(EvalErr::ExpectedString(err)),
        },
        E::SubOpt(lhs, o) => {
            let bytes = match eval(lhs, args)? {
                Val::String(s) => s.as_bytes().to_vec(),
                Val::Bytes(b) => b,
                Val::Empty => return Ok(Val::Empty),
                err => return Err(EvalErr::ExpectedBytes(err)),
            };
            match parse_sub_opts(&bytes, *o)? {
                Some(v) => Val::Bytes(v),
                None => Val::Empty,
            }
        }
        // infix
        E::And(..) => Val::Bool(all_of(expr, |term| is_bool(eval(term, args)?))?),
        E::Or(..) => Val::Bool(any_of(expr, |term| is_bool(eval(term, args)?))?),
        E::Equal(lhs, rhs) => Val::Bool(eval_bool(lhs, rhs, args)?),
        E::NEqual(lhs, rhs) => Val::Bool(!eval_bool(lhs, rhs, args)?),
        E::Substring(lhs, start, len) => match eval(lhs, args)? {
            Val::Bytes(b) => Val::Bytes(slice(b, *start, *len)),
            Val::String(s) => Val::String(substring(&s, *start, *len)),
            Val::Empty => Val::Empty,
            err => return Err(EvalErr::ExpectedString(err)),
        },
        E::Concat(lhs, rhs) => match (eval(lhs, args)?, eval(rhs, args)?) {
            (Val::String(mut a), Val::String(b)) => {
                a.push_str(&b);
                Val::String(a)
            }
            (Val::Bytes(mut a), Val::Bytes(mut b)) => {
                a.append(&mut b);
                Val::Bytes(a)
            }
            (Val::String(mut a), Val::Bytes(b)) => {
                a.push_str(str::from_utf8(&b)?);
                Val::String(a)
            }
            (Val::Bytes(mut a), Val::String(b)) => {
                a.extend_from_slice(b.as_bytes());
                Val::Bytes(a)
            }
            (Val::Empty, other) | (other, Val::Empty) => other,
            (a, _b) => return Err(EvalErr::ExpectedString(a)),
        },
        E::Split(lhs, del, n) => match (eval(lhs, args)?, eval(del, args)?) {
            (Val::String(a), Val::String(del)) => split(a, &del, *n),
            (Val::Empty, _) => Val::Empty,
            (Val::String(a), Val::Bytes(b)) => split(a, str::from_utf8(&b)?, *n),
            // TODO: split() handling bytes?
            (a, _b) => return Err(EvalErr::ExpectedString(a)),
        },
        E::IfElse(expr, a, b) => {
            if is_bool(eval(expr, args)?)? {
                eval(a, args)?
            } else {
                eval(b, args)?
            }
        }
        E::Hexstring(expr, sep) => match eval(expr, args)? {
            Val::Empty => Val::Empty,
            val => Val::String(
                hex::encode(is_bytes(val)?)
                    .as_bytes()
                    .chunks_exact(2)
                    .map(std::str::from_utf8)
                    .collect::<Result<Vec<_>, _>>()?
                    .join(sep),
            ),
        },
        E::Member(s) => Val::Bool(args.member.contains(s)),
    })
}

// expects `n` to start at 1
fn split(a: String, del: &str, n: usize) -> Val {
    // n is 1-based; `checked_sub` guards n == 0 (a grammar-valid literal) so the
    // index can't underflow -- which would panic in debug and wrap to usize::MAX
    // in release. A 0 (or out-of-range) index yields the empty string.
    Val::String(
        n.checked_sub(1)
            .and_then(|i| a.split(del).nth(i))
            .map(ToString::to_string)
            .unwrap_or_default(),
    )
}

fn substring(s: &str, start: isize, j: Option<isize>) -> String {
    // `get_pos` works in byte offsets, which may not fall on UTF-8 char
    // boundaries for client-supplied option values. Indexing a `str` directly
    // (`s[r]`) would panic in that case, so slice the underlying bytes (always
    // in bounds per `get_pos`) and lossily rebuild the string instead.
    let bytes = s.as_bytes();
    match get_pos(s.len(), start, j) {
        None => String::default(),
        Some(SliceSubstr::To(r)) => String::from_utf8_lossy(&bytes[r]).into_owned(),
        Some(SliceSubstr::From(r)) => String::from_utf8_lossy(&bytes[r]).into_owned(),
        Some(SliceSubstr::Slice(r)) => String::from_utf8_lossy(&bytes[r]).into_owned(),
    }
}

fn slice<T>(s: T, start: isize, j: Option<isize>) -> Vec<u8>
where
    T: AsRef<[u8]>,
{
    let s = s.as_ref();
    match get_pos(s.len(), start, j) {
        None => Vec::default(),
        Some(SliceSubstr::To(r)) => s[r].to_owned(),
        Some(SliceSubstr::From(r)) => s[r].to_owned(),
        Some(SliceSubstr::Slice(r)) => s[r].to_owned(),
    }
}

enum SliceSubstr {
    To(RangeTo<usize>),
    From(RangeFrom<usize>),
    Slice(Range<usize>),
}

fn get_pos(s_len: usize, mut start: isize, j: Option<isize>) -> Option<SliceSubstr> {
    if start.unsigned_abs() >= s_len {
        return None;
    }
    let mut neg = false;
    if start.is_negative() {
        // start is neg
        neg = true;
        start += s_len as isize;
    }

    match j {
        None => {
            if neg {
                Some(SliceSubstr::To(..start.unsigned_abs()))
            } else {
                Some(SliceSubstr::From(start.unsigned_abs()..))
            }
        }
        Some(mut len) => {
            if len.is_negative() {
                // saturating so len == isize::MIN can't panic on abs()
                len = len.saturating_abs();
                if len <= start {
                    start -= len;
                } else {
                    len = start;
                    start = 0;
                }
            }
            if start + len > s_len as isize {
                len = len.clamp(0, s_len as isize - start);
            }
            Some(SliceSubstr::Slice(
                start.unsigned_abs()..(start.unsigned_abs() + len.unsigned_abs()),
            ))
        }
    }
}

fn eval_bool(lhs: &Expr, rhs: &Expr, args: &Args) -> Result<bool, EvalErr> {
    is_equal(eval(lhs, args)?, eval(rhs, args)?)
}

/// `==`. An absent option is only equal to another absent one.
fn is_equal(lhs: Val, rhs: Val) -> Result<bool, EvalErr> {
    Ok(match (lhs, rhs) {
        (Val::Empty, Val::Empty) => true,
        (Val::Empty, _) | (_, Val::Empty) => false,
        (Val::String(a), Val::String(b)) => a == b,
        (Val::String(a), Val::Bytes(b)) | (Val::Bytes(b), Val::String(a)) => a.as_bytes() == b,
        (Val::Bytes(a), Val::Bytes(b)) => a == b,
        (Val::Bool(a), b) => a == is_bool(b)?,
        (Val::Int(a), b) => a == is_int(b)?,
        (Val::String(_), b) => return Err(EvalErr::ExpectedString(b)),
        (Val::Bytes(_), b) => return Err(EvalErr::ExpectedBytes(b)),
    })
}

/// Arguments for evaluating a client-class expression against a DHCPv6 message.
///
/// Only the protocol-agnostic subset of the expression language is supported for
/// v6: option access (`option[code]`, with `code` a u16 option code), `member`,
/// substring / concat / split / hexstring / hex, equality and boolean logic. The
/// v4-only packet-header atoms (`pkt4.*`, `relay4[...]`, ...) evaluate to
/// [`EvalErr::UnsupportedV6`].
pub struct ArgsV6<'a> {
    /// option code -> raw option data (the value section, without code/len)
    pub opts: HashMap<v6::OptionCode, Vec<u8>>,
    /// decoded packet Message
    pub msg: &'a v6::Message,
    /// all classes that eval'd to true for this packet
    pub member: HashSet<String>,
}

/// evaluate the AST against a DHCPv6 message. See [`ArgsV6`] for the supported
/// subset; v4-only atoms return [`EvalErr::UnsupportedV6`].
pub fn eval_v6(expr: &Expr, args: &ArgsV6) -> Result<Val, EvalErr> {
    use Expr as E;
    Ok(match expr {
        // literals
        E::Bool(b) => Val::Bool(*b),
        E::String(s) => Val::String(s.clone()),
        E::Int(i) => Val::Int(*i),
        E::Hex(h) => Val::Bytes(h.to_vec()),
        E::Ip(ip) => Val::Int(u32::from_be_bytes(ip.octets())),
        // v6 option access: option codes are u16, the grammar only allows u8, so
        // v6 classes can address option codes 0-255 (covers the common ones).
        E::Option(o) => match args.opts.get(&u16::from(*o).into()) {
            Some(v) => Val::Bytes(v.clone()),
            None => Val::Empty,
        },
        E::Member(s) => Val::Bool(args.member.contains(s)),
        // prefix / postfix
        E::Not(rhs) => Val::Bool(!is_bool(eval_v6(rhs, args)?)?),
        E::Exists(lhs) => Val::Bool(is_empty(eval_v6(lhs, args)?).is_err()),
        E::ToHex(lhs) => match eval_v6(lhs, args)? {
            Val::String(s) => Val::Bytes(s.as_bytes().to_vec()),
            Val::Bytes(b) => Val::Bytes(b),
            Val::Int(i) => Val::Bytes(i.to_be_bytes().to_vec()),
            Val::Empty => Val::Empty,
            err => return Err(EvalErr::ExpectedBytes(err)),
        },
        E::ToText(lhs) => match eval_v6(lhs, args)? {
            Val::String(s) => Val::String(s),
            Val::Bytes(b) => Val::String(std::str::from_utf8(&b)?.to_owned()),
            Val::Int(i) => Val::String(i.to_string()),
            Val::Empty => Val::Empty,
            err => return Err(EvalErr::ExpectedString(err)),
        },
        E::SubOpt(lhs, o) => {
            let bytes = match eval_v6(lhs, args)? {
                Val::String(s) => s.as_bytes().to_vec(),
                Val::Bytes(b) => b,
                Val::Empty => return Ok(Val::Empty),
                err => return Err(EvalErr::ExpectedBytes(err)),
            };
            match parse_sub_opts(&bytes, *o)? {
                Some(v) => Val::Bytes(v),
                None => Val::Empty,
            }
        }
        // infix
        E::And(..) => Val::Bool(all_of(expr, |term| is_bool(eval_v6(term, args)?))?),
        E::Or(..) => Val::Bool(any_of(expr, |term| is_bool(eval_v6(term, args)?))?),
        E::Equal(lhs, rhs) => Val::Bool(eval_bool_v6(lhs, rhs, args)?),
        E::NEqual(lhs, rhs) => Val::Bool(!eval_bool_v6(lhs, rhs, args)?),
        E::Substring(lhs, start, len) => match eval_v6(lhs, args)? {
            Val::Bytes(b) => Val::Bytes(slice(b, *start, *len)),
            Val::String(s) => Val::String(substring(&s, *start, *len)),
            Val::Empty => Val::Empty,
            err => return Err(EvalErr::ExpectedString(err)),
        },
        E::Concat(lhs, rhs) => match (eval_v6(lhs, args)?, eval_v6(rhs, args)?) {
            (Val::String(mut a), Val::String(b)) => {
                a.push_str(&b);
                Val::String(a)
            }
            (Val::Bytes(mut a), Val::Bytes(mut b)) => {
                a.append(&mut b);
                Val::Bytes(a)
            }
            (Val::String(mut a), Val::Bytes(b)) => {
                a.push_str(str::from_utf8(&b)?);
                Val::String(a)
            }
            (Val::Bytes(mut a), Val::String(b)) => {
                a.extend_from_slice(b.as_bytes());
                Val::Bytes(a)
            }
            (Val::Empty, other) | (other, Val::Empty) => other,
            (a, _b) => return Err(EvalErr::ExpectedString(a)),
        },
        E::Split(lhs, del, n) => match (eval_v6(lhs, args)?, eval_v6(del, args)?) {
            (Val::String(a), Val::String(del)) => split(a, &del, *n),
            (Val::Empty, _) => Val::Empty,
            (Val::String(a), Val::Bytes(b)) => split(a, str::from_utf8(&b)?, *n),
            (a, _b) => return Err(EvalErr::ExpectedString(a)),
        },
        E::IfElse(expr, a, b) => {
            if is_bool(eval_v6(expr, args)?)? {
                eval_v6(a, args)?
            } else {
                eval_v6(b, args)?
            }
        }
        E::Hexstring(expr, sep) => match eval_v6(expr, args)? {
            Val::Empty => Val::Empty,
            val => Val::String(
                hex::encode(is_bytes(val)?)
                    .as_bytes()
                    .chunks_exact(2)
                    .map(std::str::from_utf8)
                    .collect::<Result<Vec<_>, _>>()?
                    .join(sep),
            ),
        },
        // v4-only packet header / relay atoms are not available in v6
        E::Iface => return Err(EvalErr::UnsupportedV6("pkt4.iface")),
        E::Src => return Err(EvalErr::UnsupportedV6("pkt4.src")),
        E::Dst => return Err(EvalErr::UnsupportedV6("pkt4.dst")),
        E::Len => return Err(EvalErr::UnsupportedV6("pkt4.len")),
        E::Mac => return Err(EvalErr::UnsupportedV6("pkt4.mac")),
        E::Hlen => return Err(EvalErr::UnsupportedV6("pkt4.hlen")),
        E::HType => return Err(EvalErr::UnsupportedV6("pkt4.htype")),
        E::CiAddr => return Err(EvalErr::UnsupportedV6("pkt4.ciaddr")),
        E::GiAddr => return Err(EvalErr::UnsupportedV6("pkt4.giaddr")),
        E::YiAddr => return Err(EvalErr::UnsupportedV6("pkt4.yiaddr")),
        E::SiAddr => return Err(EvalErr::UnsupportedV6("pkt4.siaddr")),
        E::MsgType => return Err(EvalErr::UnsupportedV6("pkt4.msgtype")),
        E::TransId => return Err(EvalErr::UnsupportedV6("pkt4.transid")),
        E::Relay(_) => return Err(EvalErr::UnsupportedV6("relay4")),
    })
}

fn eval_bool_v6(lhs: &Expr, rhs: &Expr, args: &ArgsV6) -> Result<bool, EvalErr> {
    is_equal(eval_v6(lhs, args)?, eval_v6(rhs, args)?)
}

#[cfg(test)]
mod tests {
    /// The deepest expressions the parser lets through must fit the 2 MiB stack
    /// of a runtime worker, where they are parsed, evaluated, printed and freed.
    #[test]
    fn expression_size_is_limited() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let nested = |n: usize| format!("{}true{}", "(".repeat(n), ")".repeat(n));
                let concat =
                    |n: usize| format!("{}'a'{} == 'a'", "concat(".repeat(n), ",'a')".repeat(n));
                let not = |n: usize| format!("{}true", "not ".repeat(n));
                let equal = |n: usize| format!("true{}", " == true".repeat(n));
                let or = |n: usize| format!("false{}", " or false".repeat(n));
                let hex = |n: usize| format!("'a'{} == 'a'", ".hex".repeat(n));

                let msg = v4::Message::default();
                let args = Args {
                    chaddr: &[],
                    opts: HashMap::new(),
                    msg: &msg,
                    member: HashSet::new(),
                    pkt: PacketDetails {
                        iface: "eth0",
                        src: Ipv4Addr::UNSPECIFIED,
                        dst: Ipv4Addr::UNSPECIFIED,
                        len: 0,
                    },
                };
                // 8 levels of 7 `not` and a parenthesis
                let mixed = |n: usize| {
                    format!(
                        "{}true{}",
                        "not not not not not not not (".repeat(n),
                        ")".repeat(n)
                    )
                };
                for expr in [
                    mixed(ast::MAX_DEPTH / 8),
                    nested(ast::MAX_DEPTH),
                    concat(ast::MAX_DEPTH - 1),
                    not(ast::MAX_DEPTH),
                    equal(ast::MAX_DEPTH),
                    or(ast::MAX_OPERATORS),
                    // the deepest term at the bottom of the longest chain
                    format!(
                        "{}{}",
                        concat(ast::MAX_DEPTH - 1),
                        " or false".repeat(ast::MAX_OPERATORS - ast::MAX_DEPTH)
                    ),
                    hex(ast::MAX_DEPTH - 1),
                ] {
                    let expr = ast::parse(&expr).unwrap();
                    assert!(matches!(eval(&expr, &args), Ok(Val::Bool(_))));
                    assert!(get_class_dependencies(&expr).is_empty());
                    assert!(!format!("{:?}", expr.clone()).is_empty());
                }
                for expr in [
                    nested(ast::MAX_DEPTH + 1),
                    nested(100_000),
                    "(".repeat(100_000),
                    mixed(ast::MAX_DEPTH / 8 + 1),
                    concat(100_000),
                    not(ast::MAX_DEPTH + 1),
                    not(100_000),
                    equal(100_000),
                    hex(100_000),
                    or(ast::MAX_OPERATORS + 1),
                    or(100_000),
                ] {
                    assert!(matches!(ast::parse(&expr), Err(ParseErr::TooComplex(_))));
                }
                // text in quotes doesn't count
                let quoted = format!("'{}' == 'a'", "(not ==".repeat(5000));
                assert!(ast::parse(&quoted).is_ok());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    use dhcproto::v4::UnknownOption;
    use pest::Parser;

    use super::*;
    use crate::ast::*;
    use std::{collections::HashMap, net::Ipv4Addr};

    #[test]
    fn trailing_text_is_an_error() {
        for ok in ["1 == 1", " 1 == 1 ", "pkt4.mac == 0x010203040506"] {
            assert!(ast::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "1 == 1 &&& 2 == 3",
            "1 == 1 2 == 3",
            "1 == 1 && 2 == 3",
            "member('a') andd member('b')",
        ] {
            assert!(ast::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn test_text_foo() {
        let args = Args {
            chaddr: "001122334455".as_bytes(),
            opts: HashMap::new(),
            msg: &{
                let mut msg = v4::Message::default();
                msg.opts_mut()
                    .insert(v4::DhcpOption::MessageType(v4::MessageType::Discover));
                msg
            },
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let val = eval(&ast::parse("option[60].text == 'foobar'").unwrap(), &args).unwrap();
        assert_eq!(val, Val::Bool(false));
    }

    #[test]
    fn test_opt_exists() {
        let tokens = PredicateParser::parse(Rule::expr, "not option[123].exists").unwrap();
        let args = Args {
            chaddr: "001122334455".as_bytes(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let val = eval(&dbg!(build_ast(tokens).unwrap()), &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }
    #[test]
    fn test_ip_parser() {
        let tokens = PredicateParser::parse(Rule::expr, "100.10.10.10 == 100.10.10.10").unwrap();
        let args = Args {
            chaddr: "001122334455".as_bytes(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&build_ast(tokens).unwrap(), &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }
    #[test]
    fn test_mac() {
        let args = Args {
            chaddr: &hex::decode("010203040506").unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let expr = ast::parse("pkt4.mac == 0x010203040506").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }

    #[test]
    fn test_pkt_base() {
        let args = Args {
            chaddr: &hex::decode("010203040506").unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        assert_eq!(
            eval(&ast::parse("pkt.iface == 'eth0'").unwrap(), &args).unwrap(),
            Val::Bool(true)
        );

        assert_eq!(
            eval(&ast::parse("pkt.src == 192.168.0.1").unwrap(), &args).unwrap(),
            Val::Bool(true)
        );

        assert_eq!(
            eval(&ast::parse("pkt.src != 192.168.1.2").unwrap(), &args).unwrap(),
            Val::Bool(true)
        );

        assert_eq!(
            eval(&ast::parse("pkt.src == 192.168.1.2").unwrap(), &args).unwrap(),
            Val::Bool(false)
        );

        assert_eq!(
            eval(&ast::parse("pkt.dst == 192.168.0.1").unwrap(), &args).unwrap(),
            Val::Bool(true)
        );

        assert_eq!(
            eval(&ast::parse("pkt.len == 513").unwrap(), &args).unwrap(),
            Val::Bool(true)
        );
    }

    #[test]
    fn test_substring_all() {
        let args = Args {
            chaddr: &hex::decode("010203040506").unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let expr = ast::parse("substring('foobar', 0, all) == 'foobar'").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("substring('foobar', -1, -3) == 'oba'").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("substring('foobar', 1, 3) == 'oob'").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("substring(0x123456, 1, 2) == 0x3456").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("substring(0x4D53465420352E30, 0, 3) == 0x4D5346").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }

    #[test]
    fn test_substring_hex() {
        let mut opts = HashMap::new();
        opts.insert(
            61.into(),
            UnknownOption::new(61.into(), b"some_client_id".to_vec()),
        );

        let tokens =
            ast::parse("substring('foobar', 0, 3) == 'foo' and option[61].hex == 'some_client_id'")
                .unwrap();
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: opts.clone(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&tokens, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let tokens = ast::parse(format!(
            "option[61].hex == 0x{}",
            hex::encode("some_client_id")
        ))
        .unwrap();
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts,
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&tokens, &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }

    #[test]
    fn test_to_text() {
        let mut opts = HashMap::new();
        opts.insert(
            61.into(),
            UnknownOption::new(61.into(), b"some_client_id".to_vec()),
        );

        let tokens = ast::parse("option[61].text == 'some_client_id'").unwrap();
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts,
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        assert_eq!(eval(&tokens, &args).unwrap(), Val::Bool(true));
    }

    #[test]
    fn test_substring_opts() {
        let mut opts = HashMap::new();
        opts.insert(
            61.into(),
            UnknownOption::new(61.into(), b"some_client_id".to_vec()),
        );

        let tokens = ast::parse(
            "substring('foobar', 0, 3) == 'foo' and option[61].text == 'some_client_id'",
        )
        .unwrap();
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts,
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&tokens, &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }

    #[test]
    fn test_relay_opts() {
        let mut opts = HashMap::new();
        let mut data: Vec<u8> = vec![12];

        let sub_opt = "foo".as_bytes();
        data.push(sub_opt.len() as u8);
        data.extend(sub_opt);
        data.extend([
            23, 3, 1, 2, 3, // two
            45, 0, // three
            123, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        ]);

        opts.insert(
            v4::OptionCode::RelayAgentInformation,
            UnknownOption::new(v4::OptionCode::RelayAgentInformation, data),
        );
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts,
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let expr = ast::parse("relay4[12].exists").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("relay4[12].text == 'foo'").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }

    #[test]
    fn test_sub_opts_postfix() {
        let mut opts = HashMap::new();
        let mut data: Vec<u8> = vec![12];

        let sub_opt = "foo".as_bytes();
        data.push(sub_opt.len() as u8);
        data.extend(sub_opt);
        data.extend([
            23, 3, 1, 2, 3, // one
            45, 0, // two
            123, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, // three
            25, 3, b'f', b'o', b'o', // four
        ]);

        opts.insert(
            v4::OptionCode::RelayAgentInformation,
            UnknownOption::new(v4::OptionCode::RelayAgentInformation, data),
        );
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts,
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        // test that we can address sub options through the sub-opt postfix
        let expr = ast::parse("option[82].option[12] == 'foo'").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("option[82].option[23].hex").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bytes(vec![1, 2, 3]));

        let expr = ast::parse("option[82].option[25].text").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("foo".to_owned()));

        let r = hex::encode([1, 2, 3]);
        let expr = ast::parse(format!("option[82].option[23].hex == 0x{r}")).unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr =
            ast::parse("option[82].option[23].exists and option[82].option[25].exists").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("option[82].option[26].exists").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(false));

        // the parent opt 81 does not exist: neither do its sub-opts, nor
        // anything made from them
        for (expr, expected) in [
            ("option[81].option[25].exists", false),
            ("substring(option[81], 0, 2) == 'ab'", false),
            ("not (substring(option[81], 0, 2) == 'ab')", true),
            ("hexstring(option[81], ':') == '61'", false),
            ("split(option[81].text, '.', 1) == 'a'", false),
            ("concat(option[81], 'a') == 'a'", true),
            ("option[81] == 'a'", false),
            ("'a' == option[81]", false),
            ("option[81] != 'a'", true),
        ] {
            let val = eval(&ast::parse(expr).unwrap(), &args).unwrap();
            assert_eq!(val, Val::Bool(expected), "{expr}");
        }
    }

    #[test]
    fn test_sub_opts() {
        let buf = vec![
            12, 2, 1, 2, // one
            23, 3, 1, 2, 3, // two
            45, 0, // three
            123, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        ];
        assert_eq!(&parse_sub_opts(&buf, 12).unwrap().unwrap(), &[1, 2]);
        assert_eq!(&parse_sub_opts(&buf, 23).unwrap().unwrap(), &[1, 2, 3]);
        assert_eq!(&parse_sub_opts(&buf, 45).unwrap(), &None);
        assert_eq!(
            &parse_sub_opts(&buf, 123).unwrap().unwrap(),
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
    }

    #[test]
    fn test_msg_hdr() {
        let options = HashMap::new();
        let mut msg = v4::Message::new_with_id(
            123,
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(2, 2, 2, 2),
            Ipv4Addr::new(3, 3, 3, 3),
            Ipv4Addr::new(4, 4, 4, 4),
            "123456".as_bytes(),
        );
        msg.set_xid(1234).set_htype(v4::HType::Eth).set_opts({
            let mut opts = v4::DhcpOptions::new();
            opts.insert(v4::DhcpOption::MessageType(v4::MessageType::Offer));
            opts
        });

        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: options,
            msg: &msg,
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let expr = ast::parse("pkt4.hlen == 6").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("pkt4.ciaddr == 1.2.3.4").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse(
            "pkt4.yiaddr == 2.2.2.2 and pkt4.siaddr == 3.3.3.3 and pkt4.giaddr == 4.4.4.4",
        )
        .unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("pkt4.msgtype == 2").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        let expr = ast::parse("pkt4.transid == 1234").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));
    }

    #[test]
    fn test_class_dependencies() {
        let opts = HashMap::new();
        let msg = v4::Message::new_with_id(
            123,
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(2, 2, 2, 2),
            Ipv4Addr::new(3, 3, 3, 3),
            Ipv4Addr::new(4, 4, 4, 4),
            "123456".as_bytes(),
        );

        let expr = ast::parse(
            "member('foobar') and member('bazz') and (member('bingo') or (member('bongo')))",
        )
        .unwrap();

        let deps = crate::get_class_dependencies(&expr);
        assert_eq!(
            deps.into_iter().collect::<std::collections::HashSet<_>>(),
            [
                "foobar".to_owned(),
                "bazz".to_owned(),
                "bingo".to_owned(),
                "bongo".to_owned()
            ]
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
        );

        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: opts.clone(),
            msg: &msg,
            member: ["foobar", "bazz", "bingo", "bongo"]
                .into_iter()
                .map(|s| s.to_owned())
                .collect(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        // remove one member from `or`, should eval to true still
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: opts.clone(),
            msg: &msg,
            member: ["foobar", "bazz", "bingo"]
                .into_iter()
                .map(|s| s.to_owned())
                .collect(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(true));

        // remove one of members so eval == false
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts,
            msg: &msg,
            member: ["foobar", "bingo"]
                .into_iter()
                .map(|s| s.to_owned())
                .collect(),
            pkt: PacketDetails::default(),
        };
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(false));
    }

    #[test]
    fn test_substring() {
        assert_eq!(substring("foobar", 0, Some(6)), "foobar");
        assert_eq!(substring("foobar", 3, Some(3)), "bar");
        assert_eq!(substring("foobar", 3, None), "bar"); // "all"
        assert_eq!(substring("foobar", 0, None), "foobar"); // "all"
        assert_eq!(substring("foobar", 1, Some(4)), "ooba");
        assert_eq!(substring("foobar", -5, Some(4)), "ooba");
        assert_eq!(substring("foobar", -1, Some(-3)), "oba");
        assert_eq!(substring("foobar", 4, Some(-2)), "ob");
        assert_eq!(substring("foobar", 10, Some(2)), "");
        assert_eq!(substring("foobar", -1, None), "fooba");
        assert_eq!(substring("foobar", 0, Some(10)), "foobar");
    }

    #[test]
    fn test_split() {
        // from kea docs:
        // split ('one.two..four', '.', 1) == 'one'
        // split ('one.two..four', '.', 2) == 'two'
        // split ('one.two..four', '.', 3) == ''
        // split ('one.two..four', '.', 4) == 'four'
        // split ('one.two..four', '.', 5) == ''
        //
        assert_eq!(
            split("one.two..four".to_string(), ".", 1),
            Val::String("one".to_string())
        );
        assert_eq!(
            split("one.two..four".to_string(), ".", 2),
            Val::String("two".to_string())
        );
        assert_eq!(
            split("one.two..four".to_string(), ".", 3),
            Val::String("".to_string())
        );
        assert_eq!(
            split("one.two..four".to_string(), ".", 4),
            Val::String("four".to_string())
        );
        assert_eq!(
            split("one.two..four".to_string(), ".", 5),
            Val::String("".to_string())
        );
    }

    #[test]
    fn test_split_expr() {
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        assert_eq!(
            eval(
                &ast::parse("split('one.two..four', '.', 1) == 'one'").unwrap(),
                &args,
            )
            .unwrap(),
            Val::Bool(true)
        );

        assert_eq!(
            eval(
                &ast::parse("split('one.two..four', '.', 2) == 'two'").unwrap(),
                &args,
            )
            .unwrap(),
            Val::Bool(true)
        );

        assert_eq!(
            eval(
                &ast::parse("split('one.two..four', '.', 3) == ''").unwrap(),
                &args,
            )
            .unwrap(),
            Val::Bool(true)
        );
    }

    #[test]
    fn test_concat() {
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let expr = ast::parse("concat('foo', 'bar')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("foobar".to_owned()));
    }

    #[test]
    fn test_ifelse() {
        let args = Args {
            chaddr: &hex::decode("DEADBEEF").unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let expr = ast::parse("ifelse(true, 'foo', 'bar')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("foo".to_owned()));

        let expr = ast::parse("ifelse(false, 'foo', 'bar')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("bar".to_owned()));

        let expr = ast::parse("ifelse((not option[123].exists), 'foo', 'bar')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("foo".to_owned()));

        let expr = ast::parse("ifelse((not option[123].exists), option[1].exists, 'bar')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::Bool(false));
    }

    #[test]
    fn test_hexstring() {
        let args = Args {
            chaddr: &hex::decode(hex::encode("foo")).unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };

        let expr = ast::parse("hexstring(0x1234,':')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("12:34".to_owned()));

        let expr = ast::parse("hexstring(0x56789a,'-')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("56-78-9a".to_owned()));

        let expr = ast::parse("hexstring(0xbcde,'')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("bcde".to_owned()));

        let expr = ast::parse("hexstring(0xf01234,'..')").unwrap();
        let val = eval(&expr, &args).unwrap();
        assert_eq!(val, Val::String("f0..12..34".to_owned()));

        let expr = ast::parse("hexstring(pkt4.mac,':')").unwrap();
        let val = eval(&expr, &args).unwrap();
        // foo -> 666f6f
        assert_eq!(val, Val::String("66:6f:6f".to_owned()));
    }

    #[test]
    fn test_builtin_vendor() {
        let uns = Ipv4Addr::UNSPECIFIED;
        let mut req = v4::Message::new(
            uns,
            uns,
            uns,
            uns,
            &hex::decode(hex::encode("foo")).unwrap(),
        );
        req.opts_mut()
            .insert(v4::DhcpOption::ClassIdentifier(b"docsis3.0".to_vec()));
        let vendor = super::create_builtin_vendor(&req).unwrap();
        assert_eq!(vendor, Some("VENDOR_CLASS_docsis3.0".to_owned()));

        assert_eq!(
            super::parse_builtin_vendor(&vendor.unwrap()).unwrap(),
            "docsis3.0"
        );
    }

    #[test]
    fn test_parse_fail() {
        let args = Args {
            chaddr: &hex::decode(hex::encode("foo")).unwrap(),
            opts: HashMap::new(),
            msg: &v4::Message::default(),
            member: HashSet::new(),
            pkt: PacketDetails::default(),
        };
        let expr = ast::parse("hexsting(0x1234,':')"); // should fail
        assert!(expr.is_err());
        assert!(ast::parse("foobar").is_err()); // should fail)
        assert!(ast::parse("option(60) ==").is_err());
        // should fail to eval bool == string
        match eval(&ast::parse("true == 'foo'").unwrap(), &args) {
            Err(EvalErr::ExpectedBool(Val::String(s))) => assert_eq!(&s, &"foo"),
            _ => panic!(),
        }
    }
}
