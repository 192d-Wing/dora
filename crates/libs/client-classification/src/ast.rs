use std::net::Ipv4Addr;

use pest::iterators::Pair;
pub use pest::{
    pratt_parser::{Assoc, Op, PrattParser},
    {Parser, iterators::Pairs},
};
use pest_derive::Parser;
use thiserror::Error;

#[derive(Parser)]
#[grammar = "grammar.pest"]
pub struct PredicateParser;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    String(String),
    Ip(Ipv4Addr),
    Int(u32),
    Hex(Vec<u8>),
    Bool(bool),
    Option(u8),
    Member(String),
    Relay(u8),
    // pkt_base
    Iface,
    Src,
    Dst,
    Len,
    // pkt
    Mac,
    Hlen,
    HType,
    CiAddr,
    GiAddr,
    YiAddr,
    SiAddr,
    MsgType,
    TransId,
    // operation (expr, start, len) where len of None means 'all'
    Substring(Box<Expr>, isize, Option<isize>),
    Concat(Box<Expr>, Box<Expr>),
    IfElse(Box<Expr>, Box<Expr>, Box<Expr>),
    Hexstring(Box<Expr>, String),
    Split(Box<Expr>, Box<Expr>, usize),
    // prefix
    Not(Box<Expr>),
    // postfix
    ToHex(Box<Expr>),
    ToText(Box<Expr>),
    Exists(Box<Expr>),
    SubOpt(Box<Expr>, u8),
    // infix
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Equal(Box<Expr>, Box<Expr>),
    NEqual(Box<Expr>, Box<Expr>),
}

impl std::fmt::Display for Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

pub type ParseResult<T> = Result<T, ParseErr>;

#[derive(Error, Debug, PartialEq)]
pub enum ParseErr {
    #[error("float parse error")]
    Float(#[from] std::num::ParseFloatError),
    #[error("int parse error")]
    Int(#[from] std::num::ParseIntError),
    #[error("addr parse error")]
    Ip(#[from] std::net::AddrParseError),
    #[error("hex conversion error")]
    HexErr(#[from] hex::FromHexError),
    #[error("substring parse error with: {0}")]
    Substring(String),
    #[error("string parse error with: {0}")]
    String(String),
    #[error("ifelse parse error with: {0}")]
    IfElse(String),
    #[error("'concat parse error with: {0}")]
    Concat(String),
    #[error("'split parse error with: {0}")]
    Split(String),
    #[error("expected option but found: {0}")]
    Option(Expr),
    #[error("bool parse error with: {0}")]
    Bool(String),
    #[error("undefined with: {0:?}")]
    Undefined(Rule),
    #[error("expression too complex: {0}")]
    TooComplex(&'static str),
    #[error("pest error: {0:?}")]
    PestErr(#[from] Box<pest::error::Error<Rule>>),
}

impl From<pest::error::Error<Rule>> for ParseErr {
    fn from(value: pest::error::Error<Rule>) -> Self {
        ParseErr::PestErr(Box::new(value))
    }
}

/// How deep an expression may nest: parentheses, function calls and brackets,
/// plus the operators that nest when they follow each other (`not`, `==`, `!=`,
/// `.hex`).
pub const MAX_DEPTH: usize = 32;
/// Terms joined by `and` and `or`. They nest to the left in the syntax tree, and
/// copying or printing it recurses, if with far smaller frames than parsing.
pub const MAX_OPERATORS: usize = 1024;

/// Parse an expression. Expressions come from the config, which the management
/// API validates on behalf of its callers, and parsing recurses: without limits
/// a few kilobytes of `(` overflow the stack, which ends the process.
pub fn parse<S: AsRef<str>>(expr: S) -> ParseResult<Expr> {
    check_complexity(expr.as_ref())?;
    // `predicate` matches the whole input: a typo must not silently cut off the
    // rest of a condition
    let mut pairs = PredicateParser::parse(Rule::predicate, expr.as_ref())?;
    build_ast(pairs.next().map(Pairs::single).unwrap_or(pairs))
}

fn check_complexity(expr: &str) -> ParseResult<()> {
    let bytes = expr.as_bytes();
    // operators in the current term, inside each open parenthesis
    let mut terms = vec![0usize];
    let mut depth = 0;
    let mut operators = 0;
    let mut in_string = false;
    for (i, byte) in bytes.iter().enumerate() {
        if *byte == b'\'' {
            in_string = !in_string;
        }
        if in_string {
            continue;
        }
        let rest = &bytes[i..];
        let (nests, ends_term) = match byte {
            b'(' | b'[' => {
                depth += 1;
                terms.push(0);
                (false, false)
            }
            b')' | b']' if terms.len() > 1 => {
                depth -= 1 + terms.pop().unwrap_or_default();
                (false, false)
            }
            b'.' => (true, false),
            b'=' | b'!' => (rest.get(1) == Some(&b'='), false),
            b'n' => (rest.starts_with(b"not"), false),
            b'a' if rest.starts_with(b"and") => (false, true),
            b'o' if rest.starts_with(b"or") => (false, true),
            b',' => (false, true),
            _ => (false, false),
        };
        if let Some(term) = terms.last_mut() {
            if nests {
                *term += 1;
                depth += 1;
            } else if ends_term {
                depth -= std::mem::take(term);
                operators += 1;
            }
        }
        if depth > MAX_DEPTH {
            return Err(ParseErr::TooComplex("nested too deeply"));
        }
        if operators > MAX_OPERATORS {
            return Err(ParseErr::TooComplex("too many `and` and `or`"));
        }
    }
    Ok(())
}

pub fn build_ast(pair: Pairs<Rule>) -> ParseResult<Expr> {
    let climber = PrattParser::new()
        .op(Op::infix(Rule::or, Assoc::Left))
        .op(Op::infix(Rule::and, Assoc::Left))
        .op(Op::infix(Rule::equal, Assoc::Right) | Op::infix(Rule::neq, Assoc::Right))
        .op(Op::prefix(Rule::not))
        .op(Op::postfix(Rule::to_hex)
            | Op::postfix(Rule::exists)
            | Op::postfix(Rule::sub_opt)
            | Op::postfix(Rule::to_text));

    parse_expr(pair, &climber)
}

fn parse_expr(pairs: Pairs<Rule>, pratt: &PrattParser<Rule>) -> ParseResult<Expr> {
    pratt
        .map_primary(|primary| {
            Ok(match primary.as_rule() {
                Rule::integer => Expr::Int(primary.as_str().parse()?),
                Rule::boolean => Expr::Bool(match primary.as_str() {
                    "true" => true,
                    "false" => false,
                    err => return Err(ParseErr::Bool(err.to_string())),
                }),
                // pkt_base
                Rule::pkt_base_iface => Expr::Iface,
                Rule::pkt_base_src => Expr::Src,
                Rule::pkt_base_dst => Expr::Dst,
                Rule::pkt_base_len => Expr::Len,
                // pkt
                Rule::pkt_mac => Expr::Mac,
                Rule::pkt_hlen => Expr::Hlen,
                Rule::pkt_htype => Expr::HType,
                Rule::pkt_ciaddr => Expr::CiAddr,
                Rule::pkt_giaddr => Expr::GiAddr,
                Rule::pkt_yiaddr => Expr::YiAddr,
                Rule::pkt_siaddr => Expr::SiAddr,
                Rule::pkt_msgtype => Expr::MsgType,
                Rule::pkt_transid => Expr::TransId,
                Rule::ip => Expr::Ip(primary.as_str().parse()?),
                Rule::string => Expr::String(parse_string(primary)),
                Rule::option => Expr::Option(parse_num(primary)?),
                Rule::relay => Expr::Relay(parse_num(primary)?),
                Rule::member => Expr::Member(parse_string_inner(primary)),
                // trim off '0x'. hex decode?
                Rule::hex => Expr::Hex(hex::decode(&primary.as_str()[2..])?),
                Rule::substring => {
                    let mut inner = primary.into_inner();
                    let len = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Substring(inner.to_string()))?;
                    let start = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Substring(inner.to_string()))?;

                    Expr::Substring(
                        Box::new(parse_expr(inner, pratt)?),
                        start.as_str().parse()?,
                        if len.as_str() == "all" {
                            None
                        } else {
                            Some(len.as_str().parse()?)
                        },
                    )
                }
                Rule::concat => {
                    let mut inner = primary.into_inner();
                    let b = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Concat(inner.to_string()))?;
                    let a = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Concat(inner.to_string()))?;
                    Expr::Concat(
                        Box::new(parse_expr(a.into_inner(), pratt)?),
                        Box::new(parse_expr(b.into_inner(), pratt)?),
                    )
                }
                Rule::split => {
                    let mut inner = primary.into_inner();
                    let n = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Split(inner.to_string()))?;
                    let del = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Split(inner.to_string()))?;
                    let s = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::Split(inner.to_string()))?;
                    Expr::Split(
                        Box::new(parse_expr(s.into_inner(), pratt)?),
                        Box::new(parse_expr(del.into_inner(), pratt)?),
                        n.as_str().parse()?,
                    )
                }
                Rule::hexstring => {
                    let mut inner = primary.into_inner();
                    let separator = parse_string(
                        inner
                            .next_back()
                            .ok_or_else(|| ParseErr::String(inner.to_string()))?,
                    );
                    let expr = parse_expr(
                        inner
                            .next_back()
                            .ok_or_else(|| ParseErr::String(inner.to_string()))?
                            .into_inner(),
                        pratt,
                    )?;
                    Expr::Hexstring(Box::new(expr), separator)
                }
                Rule::ifelse => {
                    let mut inner = primary.into_inner();
                    let c = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::IfElse(inner.to_string()))?;
                    let b = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::IfElse(inner.to_string()))?;
                    let a = inner
                        .next_back()
                        .ok_or_else(|| ParseErr::IfElse(inner.to_string()))?;
                    Expr::IfElse(
                        Box::new(parse_expr(a.into_inner(), pratt)?),
                        Box::new(parse_expr(b.into_inner(), pratt)?),
                        Box::new(parse_expr(c.into_inner(), pratt)?),
                    )
                }
                Rule::expr => parse_expr(primary.into_inner(), pratt)?, // from "(" ~ expr ~ ")"
                rule => return Err(ParseErr::Undefined(rule)),
            })
        })
        .map_prefix(|op, rhs| {
            Ok(match op.as_rule() {
                Rule::not => Expr::Not(Box::new(rhs?)),
                rule => return Err(ParseErr::Undefined(rule)),
            })
        })
        .map_postfix(|lhs, op| {
            Ok(match op.as_rule() {
                Rule::to_hex => Expr::ToHex(Box::new(lhs?)),
                Rule::to_text => Expr::ToText(Box::new(lhs?)),
                Rule::exists => Expr::Exists(Box::new(lhs?)),
                Rule::sub_opt => {
                    // parse inner op (".option[_]"), should return Expr::Option(_)
                    let sub_opt = match parse_expr(op.into_inner(), pratt)? {
                        Expr::Option(n) => n,
                        other => return Err(ParseErr::Option(other)),
                    };
                    Expr::SubOpt(Box::new(lhs?), sub_opt)
                }
                rule => return Err(ParseErr::Undefined(rule)),
            })
        })
        .map_infix(|lhs, op, rhs| {
            Ok(match op.as_rule() {
                Rule::and => Expr::And(Box::new(lhs?), Box::new(rhs?)),
                Rule::or => Expr::Or(Box::new(lhs?), Box::new(rhs?)),
                Rule::equal => Expr::Equal(Box::new(lhs?), Box::new(rhs?)),
                Rule::neq => Expr::NEqual(Box::new(lhs?), Box::new(rhs?)),
                rule => return Err(ParseErr::Undefined(rule)),
            })
        })
        .parse(pairs)
}

fn parse_str(str: &str) -> String {
    str.trim_start_matches('\'')
        .trim_end_matches('\'')
        .to_string()
}

fn parse_string(primary: Pair<Rule>) -> String {
    parse_str(primary.as_str())
}

fn parse_string_inner(primary: Pair<Rule>) -> String {
    parse_str(primary.into_inner().as_str())
}

fn parse_num<F: std::str::FromStr>(primary: Pair<Rule>) -> Result<F, F::Err> {
    primary.into_inner().as_str().parse()
}
