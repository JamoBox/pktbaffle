//! Parser for libpcap-style filter expressions: recursive descent for
//! primitives, an explicit stack for `and` / `or` / `not` and parentheses.
//!
//! Grammar (lowest to highest precedence). As in libpcap, `and`, `or` and
//! juxtaposition (implicit AND) have *equal* precedence and associate left to
//! right: `a or b and c` is `(a or b) and c`.
//!
//! ```text
//! expr      ::= not_expr (('and' | 'or')? not_expr)*   // juxtaposition = AND
//! not_expr  ::= ('not' | '!')* atom
//! atom      ::= '(' expr ')' | qualifier id | id | relation | primitive
//! qualifier ::= proto? dir? ('host' | 'net' | 'port' | 'portrange') | ...
//! id        ::= ('not' | '!')* (address | number | name | '(' id (('and' | 'or') id)* ')')
//! relation  ::= arith ('=' | '!=' | '<' | '<=' | '>' | '>=') arith
//! arith     ::= number | proto '[' arith (':' size)? ']' | '(' arith ')' | '-' arith
//!             | arith ('*' | '/' | '%' | '+' | '-' | '<<' | '>>' | '&' | '^' | '|') arith
//! ```
//!
//! An `id` with no qualifier takes the one of the operand before it, so
//! `src host A or B` is `src host A or src host B`. It is an error if there is
//! no operand before it, or if that is not a qualified one (`tcp or 80`).
//!
//! A `name` is a word that is no keyword, or any word after a `\`. `port` and
//! `portrange` take service names, `proto` and `protochain` protocol names.
//! `ether proto`, `ip proto`, `ip6 proto` and the `protochain`s also take a
//! keyword without the `\`, which libpcap does not.
//!
//! Only part of `arith` is supported: it has to fold to a constant or to one
//! packet field with constants applied to it. A relation starts with a field,
//! nothing is applied to a field on its right, and an offset is a constant.

use std::net::IpAddr;

use crate::ast::*;
use crate::error::{Error, Result};
use crate::lexer::{Spanned, Token};
use crate::services;

/// Parse a slice of [`Spanned`] tokens into a filter expression tree.
///
/// This is the low-level entry point. Most callers should use
/// [`pktbaffle::parse`][crate::parse], which handles lexing automatically.
///
/// # Errors
///
/// Returns [`Error::ParseError`] if the token
/// stream does not match the filter grammar.
///
/// # Example
///
/// ```ignore
/// // Internal modules (private since 0.2.0); illustrative only.
/// let tokens = lexer::lex("tcp port 80").unwrap();
/// let expr = parser::parse(&tokens).unwrap();
/// println!("{expr:#?}");
/// ```
pub fn parse(tokens: &[Spanned]) -> Result<Expr> {
    let mut p = Parser {
        tokens,
        pos: 0,
        qual: None,
    };
    let expr = p.parse_expr()?;
    if p.pos < p.tokens.len() {
        return Err(p.err(format!(
            "unexpected token {:?} — trailing input",
            p.cur_tok()
        )));
    }
    Ok(expr)
}

/// Most parentheses a filter may nest. libpcap 1.10.3 accepts 9995 around a
/// primitive (its bison stack holds 10000 entries) and fails at 9996 with
/// "memory exhausted". Parentheses are parsed with an explicit stack, so the
/// limit only exists to reject absurd input the way libpcap does (#199).
const MAX_PAREN_DEPTH: usize = 9995;

/// An arithmetic expression, folded as far as it has been parsed.
enum Value {
    /// A constant, and the first literal it was written with. libpcap also
    /// checks a divisor or shift count by that literal alone, so it rejects
    /// `ip[0] / (0 + 2)` and `ip[0] >> (32 - 4)`.
    Const(u32, u32),
    /// A packet field and what is applied to it, in order.
    Field(ByteLoad, Vec<(ArithOp, u32)>),
}

/// What waits for its right operand in `Parser::parse_arith`.
#[derive(Clone, Copy)]
enum Pending {
    Paren,
    Neg,
    Binary(ArithOp),
}

/// Whether `left` takes the operand between it and `right`.
///
/// libpcap's grammar gives `^` and `%` no precedence, so bison lets whatever is
/// on their right take the operand: `7 % 4 + 1` is `7 % (4 + 1)` and
/// `1 | 2 ^ 3 | 4` is `1 | (2 ^ (3 | 4))`.
fn binds_first(left: Pending, right: ArithOp) -> bool {
    let precedence = |op| match op {
        ArithOp::Or => Some(1),
        ArithOp::And => Some(2),
        ArithOp::Shl | ArithOp::Shr => Some(3),
        ArithOp::Add | ArithOp::Sub => Some(4),
        ArithOp::Mul | ArithOp::Div => Some(5),
        ArithOp::Xor | ArithOp::Mod => None,
    };
    let left = match left {
        Pending::Paren => None,
        Pending::Neg => Some(6),
        Pending::Binary(op) => precedence(op),
    };
    matches!((left, precedence(right)), (Some(l), Some(r)) if l >= r)
}

/// `left op right`, in libpcap's unsigned 32-bit arithmetic.
fn apply(op: ArithOp, left: Value, right: Value) -> std::result::Result<Value, &'static str> {
    let Value::Const(n, first) = right else {
        return Err("a packet field cannot be the right operand of an arithmetic operator");
    };
    let is_const = matches!(left, Value::Const(..));
    match op {
        ArithOp::Div | ArithOp::Mod if n == 0 || first == 0 => return Err("division by zero"),
        // Only constants may be shifted by a count that folds to more than 31.
        ArithOp::Shl | ArithOp::Shr if first > 31 || (n > 31 && !is_const) => {
            return Err("shift by more than 31 bits")
        }
        _ => {}
    }
    Ok(match left {
        Value::Field(load, mut ops) => {
            ops.push((op, n));
            Value::Field(load, ops)
        }
        Value::Const(l, first) => {
            let folded = match op {
                ArithOp::Add => l.wrapping_add(n),
                ArithOp::Sub => l.wrapping_sub(n),
                ArithOp::Mul => l.wrapping_mul(n),
                ArithOp::Div => l / n,
                ArithOp::Mod => l % n,
                ArithOp::And => l & n,
                ArithOp::Or => l | n,
                ArithOp::Xor => l ^ n,
                ArithOp::Shl => l.checked_shl(n).unwrap_or(0),
                ArithOp::Shr => l.checked_shr(n).unwrap_or(0),
            };
            Value::Const(folded, first)
        }
    })
}

/// `checks` and then `last`, joined with `and`.
fn all_of(checks: Vec<Primitive>, last: Primitive) -> Expr {
    let mut all = checks.into_iter().chain([last]).map(Expr::Primitive);
    let first = all.next().expect("at least `last`");
    all.fold(first, |l, r| Expr::And(Box::new(l), Box::new(r)))
}

/// What an address, port or number stands for: the words before it, or those
/// it inherits from the operand before it (#137).
#[derive(Clone)]
struct Qualifier {
    /// The protocol name in front, as in `arp host` or `tcp port`.
    proto: Option<Primitive>,
    dir: Dir,
    kind: IdKind,
}

#[derive(Clone, Copy)]
enum IdKind {
    Host,
    Net,
    Port,
    PortRange,
    EtherHost,
    EtherProto,
    AnyIpProto,
    /// `ip proto`, `ip6 protochain`, ...: what the number builds.
    IpProto(fn(u8) -> Primitive),
}

/// What an operand is to the grammar. libpcap tells lists of ids, which need a
/// qualifier in front, from expressions by what comes first after the `(`.
#[derive(Clone, Copy, PartialEq)]
enum Operand {
    /// Complete by itself: `tcp`, `host A`, `(tcp or udp)`.
    Term,
    /// A number, in any parentheses.
    Num,
    /// Any other id: an address, or `not` and an id.
    Id,
    /// Ids in parentheses. It cannot come first inside others: `host ((A))`.
    Ids,
}

struct Parser<'a> {
    tokens: &'a [Spanned],
    pos: usize,
    /// The qualifier an id at the current position gets.
    qual: Option<Qualifier>,
}

impl Parser<'_> {
    fn cur_tok(&self) -> Option<&Token> {
        self.tokens.get(self.pos).map(|s| &s.token)
    }

    fn peek_tok(&self, lookahead: usize) -> Option<&Token> {
        self.tokens.get(self.pos + lookahead).map(|s| &s.token)
    }

    fn advance(&mut self) -> Option<&Token> {
        let t = self.tokens.get(self.pos).map(|s| &s.token);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, expected: &Token) -> bool {
        if self.cur_tok() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Token) -> Result<()> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(self.err(format!("expected {:?}, got {:?}", expected, self.cur_tok())))
        }
    }

    fn err(&self, msg: impl Into<String>) -> Error {
        Error::ParseError {
            message: msg.into(),
        }
    }

    // ── expression levels ────────────────────────────────────────────────────

    /// Parse `expr` (see the module grammar).
    ///
    /// `and`, `or` and juxtaposition share one precedence level and fold left
    /// to right, matching libpcap (`%left OR AND`); only `not` binds tighter.
    ///
    /// Not recursive: a `(` suspends the enclosing level on `open` and its `)`
    /// resumes it, so nesting costs heap rather than call stack (#199), and a
    /// `!` chain is counted, then applied (#149).
    fn parse_expr(&mut self) -> Result<Expr> {
        /// An enclosing level suspended at a `(`: what it had folded so far
        /// with the operator joining the group to it, what its first operand
        /// was, the `!`s before the `(`, and the qualifier in force there,
        /// with whether it was written right in front.
        struct Open {
            left: Option<(Expr, bool)>,
            first: Option<Operand>,
            nots: usize,
            qual: Option<Qualifier>,
            qualified: bool,
        }
        let mut open: Vec<Open> = Vec::new();
        // The current level so far, and whether the next operand joins it
        // with `or` (else `and`).
        let mut left: Option<(Expr, bool)> = None;
        // What the level's first operand was: `Ids` after a second id.
        let mut first: Option<Operand> = None;
        loop {
            // One operand: `not* ('(' | primitive | id | qualifier not* ('(' | id))`.
            let mut nots = self.eat_nots();
            let qualified = match self.parse_qualifier()? {
                Some(qual) => {
                    self.qual = Some(qual);
                    nots += self.eat_nots();
                    true
                }
                None => false,
            };
            if self.eat(&Token::LParen) {
                if open.len() == MAX_PAREN_DEPTH {
                    return Err(self.err(format!(
                        "expression nested too deeply (max {MAX_PAREN_DEPTH} parentheses)"
                    )));
                }
                open.push(Open {
                    left: left.take(),
                    first: first.take(),
                    nots,
                    qual: self.qual.clone(),
                    qualified,
                });
                continue;
            }
            let (mut operand, mut kind) = if qualified || self.at_id() {
                let start = self.pos;
                let is_num = matches!(self.cur_tok(), Some(Token::Num(_)));
                let expr = self.parse_id()?;
                // One token, so not `80-90`.
                let kind = match is_num && self.pos == start + 1 {
                    _ if qualified => Operand::Term,
                    true => Operand::Num,
                    false => Operand::Id,
                };
                (expr, kind)
            } else if self.peek_tok(1) == Some(&Token::LBracket) {
                self.qual = None;
                // In `(tcp[12] & 0xf0) >> 2 = 20` the `(` suspended the level
                // for an operand, but it encloses a value: resume the level.
                let relation = self.parse_relation(|| {
                    // `host (tcp[0]) = 1` is not a value in parentheses.
                    let is_value = left.is_none() && nots == 0;
                    let resumed = if is_value && open.last().is_some_and(|o| !o.qualified) {
                        open.pop()
                    } else {
                        None
                    };
                    let Some(outer) = resumed else { return false };
                    (left, first, nots) = (outer.left, outer.first, outer.nots);
                    true
                })?;
                (relation, Operand::Term)
            } else {
                self.qual = None;
                (Expr::Primitive(self.parse_primitive()?), Operand::Term)
            };
            // Fold the operand into its level. If no operator follows, the
            // level is complete: close its `(` and fold it, as an operand,
            // into the enclosing level.
            loop {
                for _ in 0..nots {
                    operand = Expr::Not(Box::new(operand));
                }
                if nots > 0 && kind != Operand::Term {
                    kind = Operand::Id;
                }
                let ids_only = open.last().is_some_and(|o| o.qualified);
                first = Some(match (first, kind) {
                    (None, Operand::Term) if !ids_only => kind,
                    (None, Operand::Num | Operand::Id) => kind,
                    (Some(Operand::Term), _) => Operand::Term,
                    (Some(_), Operand::Num | Operand::Id | Operand::Ids) => Operand::Ids,
                    _ => {
                        return Err(self.err(
                            "a qualifier applies to one address, port or number, \
                             or to a list of them in one pair of parentheses",
                        ))
                    }
                });
                let expr = match left.take() {
                    None => operand,
                    Some((l, true)) => Expr::Or(Box::new(l), Box::new(operand)),
                    Some((l, false)) => Expr::And(Box::new(l), Box::new(operand)),
                };
                if let Some(is_or) = self.parse_logical_op() {
                    left = Some((expr, is_or));
                    break;
                }
                let Some(outer) = open.pop() else {
                    return Ok(expr);
                };
                self.expect(&Token::RParen)?;
                operand = expr;
                kind = match first {
                    _ if outer.qualified => Operand::Term,
                    Some(Operand::Id) => Operand::Ids,
                    other => other.expect("the level has an operand"),
                };
                nots = outer.nots;
                left = outer.left;
                first = outer.first;
                self.qual = outer.qual;
            }
        }
    }

    /// Consume any `not`s and `!`s, returning how many there were.
    fn eat_nots(&mut self) -> usize {
        let start = self.pos;
        while self.eat(&Token::Not) || self.eat(&Token::Bang) {}
        self.pos - start
    }

    /// Consume the operator after an operand: `Some(true)` for `or`,
    /// `Some(false)` for `and` or juxtaposition (implicit AND), `None` if the
    /// expression ends here.
    fn parse_logical_op(&mut self) -> Option<bool> {
        if self.eat(&Token::Or) {
            Some(true)
        } else if self.eat(&Token::And) {
            Some(false)
        } else {
            // Implicit AND: only if the current position actually looks like
            // the start of a primitive (so `)` and end of input stop the
            // loop, as does any dangling token). libpcap has no such operator;
            // an id only inherits a qualifier over a written one.
            self.qual = None;
            self.looks_like_primitive_start().then_some(false)
        }
    }

    fn looks_like_primitive_start(&self) -> bool {
        matches!(
            self.cur_tok(),
            Some(
                Token::Not
                    | Token::Bang
                    | Token::LParen
                    | Token::Src
                    | Token::Dst
                    | Token::Host
                    | Token::Net
                    | Token::Port
                    | Token::PortRange
                    | Token::Ether
                    | Token::Broadcast
                    | Token::Multicast
                    | Token::Ip
                    | Token::Ip6
                    | Token::Arp
                    | Token::Rarp
                    | Token::Tcp
                    | Token::Udp
                    | Token::Icmp
                    | Token::Icmp6
                    | Token::Igmp
                    | Token::Sctp
                    | Token::Proto
                    | Token::Ah
                    | Token::Esp
                    | Token::Pim
                    | Token::Igrp
                    | Token::Vrrp
                    | Token::Vlan
                    | Token::Mpls
                    | Token::Pppoed
                    | Token::Pppoes
                    | Token::Inbound
                    | Token::Outbound
                    | Token::Len
                    | Token::Less
                    | Token::Greater
                    | Token::Gateway
            )
        )
    }

    // ── qualifiers and ids ───────────────────────────────────────────────────

    /// True at a token that is an id wherever a qualifier is in force.
    fn at_id(&self) -> bool {
        matches!(
            self.cur_tok(),
            Some(
                Token::Ipv4(..) | Token::Ipv6(_) | Token::Num(_) | Token::Mac(_) | Token::Ident(_)
            )
        )
    }

    /// Consume the qualifier in front of an id, or nothing if there is none.
    ///
    /// As in libpcap, a protocol name is part of it, so `not` applies to the
    /// name as well (#136), and so do the ids that inherit it.
    fn parse_qualifier(&mut self) -> Result<Option<Qualifier>> {
        let start = self.pos;
        let ether = self.eat(&Token::Ether);
        // `proto` and `protochain`, whose names are the numbers after them.
        let number = match (self.cur_tok(), self.peek_tok(1)) {
            _ if ether => None,
            (Some(Token::Proto), _) => Some((1, IdKind::AnyIpProto)),
            (Some(Token::Ip), Some(Token::Proto)) => {
                Some((2, IdKind::IpProto(|n| Primitive::Proto(Proto::Num(n)))))
            }
            (Some(Token::Ip6), Some(Token::Proto)) => {
                Some((2, IdKind::IpProto(|n| Primitive::Proto(Proto::Ip6Proto(n)))))
            }
            (Some(Token::Ip), Some(Token::Protochain)) => {
                Some((2, IdKind::IpProto(Primitive::IpProtoChain)))
            }
            (Some(Token::Ip6), Some(Token::Protochain)) => {
                Some((2, IdKind::IpProto(Primitive::Ip6ProtoChain)))
            }
            _ => None,
        };
        if let Some((words, kind)) = number {
            self.pos += words;
            return Ok(Some(Qualifier {
                proto: None,
                dir: Dir::SrcOrDst,
                kind,
            }));
        }
        let is_qualifier = |t: Option<&Token>| {
            use Token::*;
            matches!(t, Some(Src | Dst | Host | Net | Port | PortRange))
        };
        let mut proto = None;
        if !ether && !is_qualifier(self.cur_tok()) && is_qualifier(self.peek_tok(1)) {
            proto = match self.parse_primitive() {
                // One token, so not `len > 5`, say.
                Ok(p @ (Primitive::Proto(_) | Primitive::AnyIpProto(_)))
                    if self.pos == start + 1 =>
                {
                    Some(p)
                }
                _ => {
                    self.pos = start;
                    return Ok(None);
                }
            };
        }
        let before_dir = self.pos;
        let dir = self.parse_dir();
        let has_dir = self.pos > before_dir;
        let kind = match self.cur_tok() {
            Some(Token::Host) if ether => IdKind::EtherHost,
            Some(Token::Proto) if ether && !has_dir => IdKind::EtherProto,
            Some(Token::Host) => IdKind::Host,
            Some(Token::Net) if !ether => IdKind::Net,
            Some(Token::Port) if !ether => IdKind::Port,
            Some(Token::PortRange) if !ether => IdKind::PortRange,
            // `host` is the default after a direction.
            Some(Token::Not | Token::Bang | Token::LParen) if has_dir => {
                let kind = if ether {
                    IdKind::EtherHost
                } else {
                    IdKind::Host
                };
                return Ok(Some(Qualifier { proto, dir, kind }));
            }
            Some(Token::Mac(_)) if ether && has_dir => {
                let kind = IdKind::EtherHost;
                return Ok(Some(Qualifier { proto, dir, kind }));
            }
            _ if has_dir && !ether && self.at_id() => {
                let kind = IdKind::Host;
                return Ok(Some(Qualifier { proto, dir, kind }));
            }
            tok if has_dir => {
                let expected = match ether {
                    true => "'host' or a MAC address",
                    false => "'host', 'net', 'port', 'portrange', or an IP address",
                };
                return Err(self.err(format!(
                    "expected {expected} after direction qualifier, got {tok:?}"
                )));
            }
            _ => {
                self.pos = start;
                return Ok(None);
            }
        };
        self.advance();
        Ok(Some(Qualifier { proto, dir, kind }))
    }

    /// Parse an address, port or number under the qualifier in force.
    fn parse_id(&mut self) -> Result<Expr> {
        let Some(Qualifier { proto, dir, kind }) = self.qual.clone() else {
            return Err(self.err(format!(
                "{:?} needs a qualifier such as 'host', 'net' or 'port' before it",
                self.cur_tok()
            )));
        };
        let l4 = match proto {
            Some(Primitive::Proto(p @ (Proto::Tcp | Proto::Udp | Proto::Sctp))) => Some(p),
            _ => None,
        };
        let prim = match kind {
            IdKind::Host => self.parse_host(dir)?,
            IdKind::Net => self.parse_net(dir)?,
            IdKind::Port => self.parse_port(dir, l4)?,
            IdKind::PortRange => self.parse_portrange(dir, l4)?,
            IdKind::EtherHost => Primitive::EtherHost {
                addr: self.parse_mac()?,
                dir,
            },
            IdKind::EtherProto => Primitive::EtherProto(self.parse_ethertype()?),
            // No keywords: libpcap rejects `proto tcp`.
            IdKind::AnyIpProto => Primitive::AnyIpProto(self.parse_proto_id()?),
            IdKind::IpProto(primitive) => primitive(self.parse_proto_num()?),
        };
        let v6 = match prim {
            Primitive::Host { addr, .. } => Some(addr.is_ipv6()),
            Primitive::Net { .. } => Some(false),
            Primitive::Net6 { .. } => Some(true),
            _ => None,
        };
        match (proto, v6) {
            (Some(Primitive::Proto(Proto::Ip | Proto::Arp | Proto::Rarp)), Some(true))
            | (Some(Primitive::Proto(Proto::Ip6)), Some(false)) => {
                Err(self.err("the protocol before the address is for the other IP version"))
            }
            (Some(guard), _) if l4.is_none() || v6.is_some() => Ok(Expr::And(
                Box::new(Expr::Primitive(guard)),
                Box::new(Expr::Primitive(prim)),
            )),
            _ => Ok(Expr::Primitive(prim)),
        }
    }

    // ── primitives ───────────────────────────────────────────────────────────

    fn parse_primitive(&mut self) -> Result<Primitive> {
        match self.cur_tok() {
            // ── length comparisons ───────────────────────────────────────────
            Some(Token::Less) => {
                self.advance();
                Ok(Primitive::Len {
                    op: CmpOp::Le,
                    value: self.parse_u32()?,
                })
            }
            Some(Token::Greater) => {
                self.advance();
                Ok(Primitive::Len {
                    op: CmpOp::Ge,
                    value: self.parse_u32()?,
                })
            }
            Some(Token::Len) => {
                self.advance();
                let op = self.parse_cmpop()?;
                let value = self.parse_u32()?;
                Ok(Primitive::Len { op, value })
            }

            // ── bare link-layer keywords ─────────────────────────────────────
            Some(Token::Broadcast) => {
                self.advance();
                // bare `broadcast` = ether broadcast = dst MAC ff:ff:ff:ff:ff:ff
                Ok(Primitive::EtherHost {
                    addr: MacAddr([0xff; 6]),
                    dir: Dir::Dst,
                })
            }
            Some(Token::Multicast) => {
                self.advance();
                // bare `multicast` = ether multicast
                Ok(Primitive::EtherMulticast)
            }

            // ── bare protocol keywords ───────────────────────────────────────
            Some(Token::Ip) => {
                self.advance();
                if self.eat(&Token::Broadcast) {
                    return Ok(Primitive::IpBroadcast);
                }
                if self.eat(&Token::Multicast) {
                    return Ok(Primitive::IpMulticast);
                }
                Ok(Primitive::Proto(Proto::Ip))
            }
            Some(Token::Ip6) => {
                self.advance();
                if self.eat(&Token::Multicast) {
                    return Ok(Primitive::Ip6Multicast);
                }
                Ok(Primitive::Proto(Proto::Ip6))
            }
            Some(Token::Arp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Arp))
            }
            Some(Token::Rarp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Rarp))
            }
            Some(Token::Icmp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Icmp))
            }
            Some(Token::Icmp6) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Icmp6))
            }
            Some(Token::Igmp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Igmp))
            }
            Some(Token::Sctp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Sctp))
            }

            Some(Token::Tcp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Tcp))
            }
            Some(Token::Udp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Udp))
            }

            // ── additional IP protocol keywords ──────────────────────────────
            Some(Token::Ah) => {
                self.advance();
                Ok(Primitive::AnyIpProto(51))
            }
            Some(Token::Esp) => {
                self.advance();
                Ok(Primitive::AnyIpProto(50))
            }
            Some(Token::Pim) => {
                self.advance();
                Ok(Primitive::AnyIpProto(103))
            }
            Some(Token::Igrp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Num(9)))
            }
            Some(Token::Vrrp) => {
                self.advance();
                Ok(Primitive::Proto(Proto::Num(112)))
            }

            // ── encapsulation primitives ─────────────────────────────────────
            Some(Token::Vlan) => {
                self.advance();
                let id = self.parse_optional_num("VLAN tag", 4095)?;
                Ok(Primitive::Vlan { id })
            }
            Some(Token::Mpls) => {
                self.advance();
                let label = self.parse_optional_num("MPLS label", 0xf_ffff)?;
                Ok(Primitive::Mpls { label })
            }
            Some(Token::Pppoed) => {
                self.advance();
                Ok(Primitive::PppoeDiscovery)
            }
            Some(Token::Pppoes) => {
                self.advance();
                let session_id = self.parse_optional_num("PPPoE session number", u16::MAX)?;
                Ok(Primitive::PppoeSession { session_id })
            }

            // ── direction primitives ─────────────────────────────────────────
            Some(Token::Inbound) => {
                self.advance();
                Ok(Primitive::Inbound)
            }
            Some(Token::Outbound) => {
                self.advance();
                Ok(Primitive::Outbound)
            }

            // ── gateway ─────────────────────────────────────────────────────
            Some(Token::Gateway) => {
                self.advance();
                // Consume the hostname/address argument even though we can't compile it.
                self.advance();
                Err(self.err("'gateway' requires DNS resolution and is not supported"))
            }

            Some(Token::Ether) => self.parse_ether_prim(),

            tok => Err(self.err(format!(
                "unexpected token {:?} — expected a filter primitive",
                tok
            ))),
        }
    }

    fn parse_ether_prim(&mut self) -> Result<Primitive> {
        self.advance(); // consume `ether`
        match self.cur_tok() {
            Some(Token::Broadcast) => {
                self.advance();
                Ok(Primitive::EtherHost { addr: MacAddr([0xff; 6]), dir: Dir::Dst })
            }
            Some(Token::Multicast) => {
                self.advance();
                Ok(Primitive::EtherMulticast)
            }
            tok => Err(self.err(format!(
                "expected 'host', 'src', 'dst', 'broadcast', 'multicast', or 'proto' after 'ether', got {:?}",
                tok
            ))),
        }
    }

    // ── direction qualifier ──────────────────────────────────────────────────

    fn parse_dir(&mut self) -> Dir {
        match self.cur_tok() {
            Some(Token::Src) => {
                self.advance();
                match (self.cur_tok(), self.peek_tok(1)) {
                    (Some(Token::And), Some(Token::Dst)) => {
                        self.advance();
                        self.advance();
                        Dir::SrcAndDst
                    }
                    (Some(Token::Or), Some(Token::Dst)) => {
                        self.advance();
                        self.advance();
                        Dir::SrcOrDst
                    }
                    _ => Dir::Src,
                }
            }
            Some(Token::Dst) => {
                self.advance();
                match (self.cur_tok(), self.peek_tok(1)) {
                    (Some(Token::And), Some(Token::Src)) => {
                        self.advance();
                        self.advance();
                        Dir::SrcAndDst
                    }
                    (Some(Token::Or), Some(Token::Src)) => {
                        self.advance();
                        self.advance();
                        Dir::SrcOrDst
                    }
                    _ => Dir::Dst,
                }
            }
            _ => Dir::SrcOrDst,
        }
    }

    // ── concrete primitive parsers ────────────────────────────────────────────

    fn parse_host(&mut self, dir: Dir) -> Result<Primitive> {
        // A short dotted address names the network it starts: libpcap shifts it
        // and an all-ones mask left by the octets missing, so `host 10.1`
        // matches 10.1.0.0/16.
        if let Some(&Token::Ipv4(octs, parts @ 2..=3)) = self.cur_tok() {
            self.advance();
            return Ok(Primitive::Net {
                net: IpNet {
                    addr: std::net::Ipv4Addr::from(octs),
                    mask: !0u32 << (32 - 8 * u32::from(parts)),
                },
                dir,
            });
        }
        let addr = self.parse_ip()?;
        // libpcap reads `host <ipv6>/128` as a /128 net and rejects any other
        // length ("Mask syntax for networks only").
        if matches!(addr, IpAddr::V6(_))
            && self.eat(&Token::Slash)
            && self.parse_prefix_len("IPv6", 128)? != 128
        {
            return Err(self.err("mask syntax for networks only"));
        }
        Ok(Primitive::Host { addr, dir })
    }

    /// The length after the `/` of `addr/len`, which the caller just consumed;
    /// `max` is 32 or 128.
    fn parse_prefix_len(&mut self, family: &str, max: u8) -> Result<u8> {
        let slash = self.tokens[self.pos - 1].offset;
        self.parse_optional_num(&format!("{family} prefix length"), max)?
            .ok_or_else(|| {
                self.err(format!(
                    "expected a prefix length after '/' at offset {slash}"
                ))
            })
    }

    fn parse_net(&mut self, dir: Dir) -> Result<Primitive> {
        let tok_desc = format!("{:?}", self.cur_tok());
        let (octs, parts) = match self.advance() {
            Some(&Token::Ipv4(octs, parts)) => (octs, parts),
            // A bare integer is shifted left a byte at a time, with an all-ones
            // mask, until its top byte is non-zero (libpcap's `gen_ncode`):
            // `net 10` is 10.0.0.0/8, `net 256` is 1.0.0.0/16, `net 0` is /32.
            // It takes no `/len` or `mask`, as in libpcap's grammar.
            Some(Token::Num(n)) => {
                let Ok(mut addr) = u32::try_from(*n) else {
                    return Err(self.err(format!(
                        "expected IPv4 network after 'net', got {}",
                        tok_desc
                    )));
                };
                let mut mask = !0u32;
                while addr != 0 && addr & 0xff00_0000 == 0 {
                    addr <<= 8;
                    mask <<= 8;
                }
                return Ok(Primitive::Net {
                    net: IpNet {
                        addr: std::net::Ipv4Addr::from(addr),
                        mask,
                    },
                    dir,
                });
            }
            Some(Token::Ipv6(addr)) => {
                let addr = *addr;
                // No `/len` is a /128, as in libpcap (`net X` matches like `host X`).
                let prefix_len = if self.eat(&Token::Slash) {
                    self.parse_prefix_len("IPv6", 128)?
                } else {
                    128
                };
                // libpcap rejects set bits past the prefix, `/0` included.
                if u128::from(addr) & u128::MAX.checked_shr(prefix_len.into()).unwrap_or(0) != 0 {
                    return Err(
                        self.err(format!("non-network bits set in \"{addr}/{prefix_len}\""))
                    );
                }
                return Ok(Primitive::Net6 {
                    net: Ipv6Net { addr, prefix_len },
                    dir,
                });
            }
            _ => {
                return Err(self.err(format!(
                    "expected IPv4 or IPv6 network after 'net', got {}",
                    tok_desc
                )))
            }
        };
        let addr = std::net::Ipv4Addr::from(octs);
        if self.eat(&Token::Minus) {
            return Err(self.err("net range syntax not supported; use CIDR or mask notation"));
        }
        // libpcap rejects any address bit outside the mask, so a net is never
        // silently widened: `net 192.168.1.5/24` and `net 10.0.0.0/0` are errors.
        let mask = if self.eat(&Token::Slash) {
            let n = self.parse_prefix_len("IPv4", 32)?;
            let mask = IpNet::from_prefix(addr, n).mask;
            if u32::from(addr) & !mask != 0 {
                return Err(self.err(format!("non-network bits set in \"{addr}/{n}\"")));
            }
            mask
        } else if self.eat(&Token::Mask) {
            // `net <addr> mask <netmask>` syntax
            let m = match self.advance() {
                Some(Token::Ipv4(m, _)) => std::net::Ipv4Addr::from(*m),
                _ => return Err(self.err("expected IPv4 netmask after 'mask'")),
            };
            if u32::from(addr) & !u32::from(m) != 0 {
                return Err(self.err(format!("non-network bits set in \"{addr} mask {m}\"")));
            }
            u32::from(m)
        } else {
            // No `/len` or `mask`: 8 bits per octet written, so `10.0` is /16
            // and `10.0.0.0` is /32 (libpcap shifts the address and an
            // all-ones mask left by the octets missing).
            !0u32 << (32 - 8 * u32::from(parts))
        };
        Ok(Primitive::Net {
            net: IpNet { addr, mask },
            dir,
        })
    }

    fn parse_port(&mut self, dir: Dir, proto: Option<Proto>) -> Result<Primitive> {
        let (port, service) = self.parse_port_num()?;
        let proto = self.service_proto(proto, service)?;
        Ok(Primitive::Port { port, dir, proto })
    }

    fn parse_portrange(&mut self, dir: Dir, proto: Option<Proto>) -> Result<Primitive> {
        let ((lo, lo_service), (hi, hi_service)) = match self.cur_tok() {
            // `http-https` is one token. libpcap splits at the first `-`, so
            // `ftp-data` is no service here but a range from `ftp` to `data`.
            Some(Token::Ident(range)) if range.contains('-') => {
                let (lo, hi) = range.split_once('-').expect("a `-`");
                let bounds = (self.service(lo)?, self.service(hi)?);
                self.advance();
                bounds
            }
            tok => {
                let is_name = matches!(tok, Some(Token::Ident(_)));
                let lo = self.parse_port_num()?;
                match self.eat(&Token::Minus) {
                    true => (lo, self.parse_port_num()?),
                    false if is_name => {
                        return Err(self.err("expected '-' after a service name in 'portrange'"))
                    }
                    // A single port is a range of one, as in libpcap.
                    false => (lo, lo),
                }
            }
        };
        // Services on different protocols leave the range on any.
        let service = lo_service.filter(|_| lo_service == hi_service);
        let proto = self.service_proto(proto, service)?;
        // libpcap swaps reversed bounds: `portrange 100-50` is `50-100`.
        let (lo, hi) = if lo > hi { (hi, lo) } else { (lo, hi) };
        Ok(Primitive::PortRange { lo, hi, dir, proto })
    }

    // ── relations: arith op arith ────────────────────────────────────────────

    /// Parse a comparison that starts with a packet field, with the checks in
    /// front that the fields in it are there (#131): `tcp[13] = 2` parses as
    /// `ip proto 6 and ip[6:2] & 0x1fff = 0 and tcp[13] = 2`.
    ///
    /// `close` is asked about a `)` after the left side: see
    /// [`Self::parse_arith`].
    fn parse_relation(&mut self, close: impl FnMut() -> bool) -> Result<Expr> {
        let mut checks = Vec::new();
        let left = self.parse_arith(Some(&mut checks), close)?;
        let op = self.parse_cmpop()?;
        let right = self.parse_arith(Some(&mut checks), || false)?;
        let (load, alu_ops, rhs) =
            match (left, right) {
                (Value::Field(load, ops), Value::Const(n, _)) => (load, ops, CmpRhs::Const(n)),
                (Value::Field(load, ops), Value::Field(rhs, rhs_ops)) if rhs_ops.is_empty() => {
                    (load, ops, CmpRhs::Load(rhs))
                }
                _ => return Err(self.err(
                    "arithmetic on a packet field is only supported on the left of a comparison",
                )),
            };
        let relation = Primitive::ByteAccess(ByteAccess {
            layer: load.layer,
            offset: load.offset,
            size: load.size,
            alu_ops,
            op,
            rhs,
        });
        Ok(all_of(checks, relation))
    }

    /// Parse and fold an arithmetic expression. A packet field adds what it
    /// requires of the packet to `checks`; without `checks` it is an error.
    ///
    /// Operators wait for their right operand on an explicit stack, so nesting
    /// costs heap rather than call stack (#135).
    ///
    /// `close` is asked about a `)` that matches no `(` in here. If it returns
    /// true, everything so far was in parentheses and the expression goes on.
    fn parse_arith(
        &mut self,
        mut checks: Option<&mut Vec<Primitive>>,
        mut close: impl FnMut() -> bool,
    ) -> Result<Value> {
        let mut pending = Vec::new();
        let mut values = Vec::new();
        loop {
            // One operand: `('(' | '-')* (number | field)`.
            loop {
                pending.push(match self.cur_tok() {
                    Some(Token::LParen) => Pending::Paren,
                    Some(Token::Minus) => Pending::Neg,
                    _ => break,
                });
                self.advance();
                if pending.len() > MAX_PAREN_DEPTH {
                    return Err(self.err("arithmetic expression nested too deeply"));
                }
            }
            values.push(match checks.as_deref_mut() {
                Some(checks) if self.peek_tok(1) == Some(&Token::LBracket) => {
                    Value::Field(self.parse_field(checks)?, Vec::new())
                }
                _ => {
                    let n = self.parse_u32()?;
                    Value::Const(n, n)
                }
            });
            // The operator after it, past any `)`.
            let op = loop {
                let op = match self.cur_tok() {
                    Some(Token::Amp) => Some(ArithOp::And),
                    Some(Token::Pipe) => Some(ArithOp::Or),
                    Some(Token::Caret) => Some(ArithOp::Xor),
                    Some(Token::Plus) => Some(ArithOp::Add),
                    Some(Token::Minus) => Some(ArithOp::Sub),
                    Some(Token::Star) => Some(ArithOp::Mul),
                    Some(Token::Slash) => Some(ArithOp::Div),
                    Some(Token::Percent) => Some(ArithOp::Mod),
                    Some(Token::Shl) => Some(ArithOp::Shl),
                    Some(Token::Shr) => Some(ArithOp::Shr),
                    _ => None,
                };
                while let Some(&last) = pending.last() {
                    if op.is_some_and(|op| !binds_first(last, op)) {
                        break;
                    }
                    let folded = match last {
                        Pending::Paren => break,
                        Pending::Neg => match values.pop().expect("an operand") {
                            Value::Const(n, first) => Ok(Value::Const(n.wrapping_neg(), first)),
                            _ => Err("a packet field cannot be negated"),
                        },
                        Pending::Binary(op) => {
                            let right = values.pop().expect("a right operand");
                            apply(op, values.pop().expect("a left operand"), right)
                        }
                    };
                    values.push(folded.map_err(|e| self.err(e))?);
                    pending.pop();
                }
                if let Some(op) = op {
                    break op;
                }
                // At most a `(` is left.
                if pending.pop().is_some() {
                    self.expect(&Token::RParen)?;
                } else if self.cur_tok() == Some(&Token::RParen) && close() {
                    self.advance();
                } else {
                    return Ok(values.pop().expect("the result"));
                }
            };
            self.advance();
            pending.push(Pending::Binary(op));
        }
    }

    /// Parse `proto[offset:size]`, adding to `checks` what libpcap requires of
    /// a packet for it to have that field.
    fn parse_field(&mut self, checks: &mut Vec<Primitive>) -> Result<ByteLoad> {
        let header_eq = |offset, size, alu_ops, value| {
            Primitive::ByteAccess(ByteAccess {
                layer: Layer::Net,
                offset,
                size,
                alu_ops,
                op: CmpOp::Eq,
                rhs: CmpRhs::Const(value),
            })
        };
        let net = |proto| (Layer::Net, 0, vec![Primitive::Proto(proto)]);
        // IPv4 only, and later fragments have no transport header.
        let trans = |proto| {
            let not_fragment = header_eq(6, AccessSize::Half, vec![(ArithOp::And, 0x1fff)], 0);
            let checks = vec![Primitive::Proto(proto), not_fragment];
            (Layer::Trans, 0, checks)
        };
        let (layer, start, required) = match self.advance() {
            Some(Token::Ether) => (Layer::Raw, 0, vec![]),
            Some(Token::Ip) => net(Proto::Ip),
            Some(Token::Ip6) => net(Proto::Ip6),
            Some(Token::Arp) => net(Proto::Arp),
            Some(Token::Rarp) => net(Proto::Rarp),
            Some(Token::Icmp) => trans(Proto::Icmp),
            Some(Token::Igmp) => trans(Proto::Igmp),
            Some(Token::Tcp) => trans(Proto::Num(6)),
            Some(Token::Igrp) => trans(Proto::Num(9)),
            Some(Token::Udp) => trans(Proto::Num(17)),
            Some(Token::Pim) => trans(Proto::Num(103)),
            Some(Token::Vrrp) => trans(Proto::Num(112)),
            Some(Token::Sctp) => trans(Proto::Num(132)),
            // Right after the IPv6 header. Unlike `icmp6` on its own, this does
            // not look through a fragment header.
            Some(Token::Icmp6) => {
                let is_icmp6 = header_eq(6, AccessSize::Byte, vec![], 58);
                (Layer::Net, 40, vec![Primitive::Proto(Proto::Ip6), is_icmp6])
            }
            // `ah[0]`, `esp[0]`, ...
            _ => return Err(self.err("unsupported index operation")),
        };
        for check in required {
            // `tcp[0] = tcp[4]` needs them once.
            if !checks.contains(&check) {
                checks.push(check);
            }
        }

        self.expect(&Token::LBracket)?;
        let Value::Const(offset, _) = self.parse_arith(None, || false)? else {
            unreachable!("no fields without `checks`");
        };
        let size = if self.eat(&Token::Colon) {
            match self.advance() {
                Some(Token::Num(1)) => AccessSize::Byte,
                Some(Token::Num(2)) => AccessSize::Half,
                Some(Token::Num(4)) => AccessSize::Word,
                tok => {
                    let tok = format!("{tok:?}");
                    return Err(self.err(format!(
                        "invalid byte-access size {tok} (must be 1, 2, or 4)"
                    )));
                }
            }
        } else {
            AccessSize::Byte
        };
        self.expect(&Token::RBracket)?;
        Ok(ByteLoad {
            layer,
            offset: offset.wrapping_add(start) as i32,
            size,
        })
    }

    fn parse_cmpop(&mut self) -> Result<CmpOp> {
        let tok_desc = format!("{:?}", self.cur_tok());
        match self.advance() {
            Some(Token::Eq) => Ok(CmpOp::Eq),
            Some(Token::Ne) => Ok(CmpOp::Ne),
            Some(Token::Lt) => Ok(CmpOp::Lt),
            Some(Token::Le) => Ok(CmpOp::Le),
            Some(Token::Gt) => Ok(CmpOp::Gt),
            Some(Token::Ge) => Ok(CmpOp::Ge),
            Some(Token::Amp) => Ok(CmpOp::BitAnd),
            _ => Err(self.err(format!(
                "expected comparison operator (=, !=, <, <=, >, >=, &), got {}",
                tok_desc
            ))),
        }
    }

    // ── token helpers ────────────────────────────────────────────────────────

    fn parse_ip(&mut self) -> Result<IpAddr> {
        let tok_desc = format!("{:?}", self.cur_tok());
        match self.advance() {
            Some(Token::Ipv4(octs, _)) => Ok(IpAddr::V4(std::net::Ipv4Addr::from(*octs))),
            Some(Token::Ipv6(a)) => Ok(IpAddr::V6(*a)),
            // A bare integer is the 32-bit address: `host 10` is 0.0.0.10.
            Some(&Token::Num(n)) if n <= u64::from(u32::MAX) => {
                Ok(IpAddr::V4(std::net::Ipv4Addr::from(n as u32)))
            }
            _ => Err(self.err(format!("expected IP address, got {}", tok_desc))),
        }
    }

    fn parse_mac(&mut self) -> Result<MacAddr> {
        let tok_desc = format!("{:?}", self.cur_tok());
        match self.advance() {
            Some(Token::Mac(m)) => Ok(MacAddr(*m)),
            _ => Err(self.err(format!(
                "expected MAC address (xx:xx:xx:xx:xx:xx), got {}",
                tok_desc
            ))),
        }
    }

    /// The operand of `ether proto`: a number, a name or, unlike in libpcap, a
    /// keyword without a `\`.
    fn parse_ethertype(&mut self) -> Result<u16> {
        let ethertype = match self.cur_tok() {
            Some(Token::Ip) => 0x0800,
            Some(Token::Ip6) => 0x86dd,
            Some(Token::Arp) => 0x0806,
            Some(Token::Rarp) => 0x8035,
            Some(Token::Ident(name)) => ethertype_by_name(name)
                .ok_or_else(|| self.err(format!("unknown or unsupported ether proto '{name}'")))?,
            _ => return self.parse_num("EtherType", u16::MAX),
        };
        self.advance();
        Ok(ethertype)
    }

    /// The operand of `ip proto` and the like: as for `proto` or, unlike in
    /// libpcap, a keyword without a `\`.
    fn parse_proto_num(&mut self) -> Result<u8> {
        let n = match self.cur_tok() {
            Some(Token::Tcp) => 6,
            Some(Token::Udp) => 17,
            Some(Token::Icmp) => 1,
            Some(Token::Icmp6) => 58,
            Some(Token::Igmp) => 2,
            Some(Token::Sctp) => 132,
            Some(Token::Ah) => 51,
            Some(Token::Esp) => 50,
            Some(Token::Pim) => 103,
            Some(Token::Igrp) => 9,
            Some(Token::Vrrp) => 112,
            _ => return self.parse_proto_id(),
        };
        self.advance();
        Ok(n)
    }

    /// The operand of `proto`: a number or a name.
    fn parse_proto_id(&mut self) -> Result<u8> {
        let Some(Token::Ident(name)) = self.cur_tok() else {
            return self.parse_num("IP protocol number", u8::MAX);
        };
        let n =
            ip_proto_by_name(name).ok_or_else(|| self.err(format!("unknown ip proto '{name}'")))?;
        self.advance();
        Ok(n)
    }

    /// Parse a number up to `max`. Numeric fields narrow here and not with
    /// `as`, so none can wrap into a different valid value (#161).
    fn parse_num<T>(&mut self, what: &str, max: T) -> Result<T>
    where
        T: TryFrom<u64> + PartialOrd + std::fmt::Display,
    {
        let n = match self.cur_tok() {
            Some(&Token::Num(n)) => n,
            tok => return Err(self.err(format!("expected integer literal, got {tok:?}"))),
        };
        self.advance();
        match T::try_from(n) {
            Ok(v) if v <= max => Ok(v),
            // libpcap's wording for `vlan`, `mpls` and `pppoes`.
            _ => Err(self.err(format!("{what} {n} greater than maximum {max}"))),
        }
    }

    /// [`Self::parse_num`], or `None` if the next token is not a number.
    fn parse_optional_num<T>(&mut self, what: &str, max: T) -> Result<Option<T>>
    where
        T: TryFrom<u64> + PartialOrd + std::fmt::Display,
    {
        match self.cur_tok() {
            Some(Token::Num(_)) => self.parse_num(what, max).map(Some),
            _ => Ok(None),
        }
    }

    fn parse_u32(&mut self) -> Result<u32> {
        self.parse_num("integer", u32::MAX)
    }

    /// Parse a port number or service name; see [`Self::service`].
    fn parse_port_num(&mut self) -> Result<(u16, Option<Proto>)> {
        if let Some(Token::Ident(name)) = self.cur_tok() {
            let service = self.service(name)?;
            self.advance();
            return Ok(service);
        }
        Ok((self.parse_num("port number", u16::MAX)?, None))
    }

    /// The port of a service, and its protocol if it has only one.
    fn service(&self, name: &str) -> Result<(u16, Option<Proto>)> {
        services::lookup(name).ok_or_else(|| self.err(format!("unknown port '{name}'")))
    }

    /// The protocol of a port primitive: the one written, else the service's.
    /// It is an error if they differ, as in `udp port http`.
    fn service_proto(
        &self,
        written: Option<Proto>,
        service: Option<Proto>,
    ) -> Result<Option<Proto>> {
        match (written, service) {
            (Some(w), Some(s)) if w != s => {
                let msg = format!("the port is a {s:?} service, not {w:?}");
                Err(self.err(msg.to_lowercase()))
            }
            _ => Ok(written.or(service)),
        }
    }
}

/// The EtherTypes libpcap 1.10.3 has names for. It also has `aarp`, `atalk`,
/// `ipx`, `iso`, `netbeui` and `stp`, which are not a single EtherType (#176).
fn ethertype_by_name(name: &str) -> Option<u16> {
    Some(match name {
        "ip" => 0x0800,
        "ip6" => 0x86dd,
        "arp" => 0x0806,
        "rarp" => 0x8035,
        "decnet" => 0x6003,
        "lat" => 0x6004,
        "loopback" => 0x9000,
        "mopdl" => 0x6001,
        "moprc" => 0x6002,
        "sca" => 0x6007,
        _ => return None,
    })
}

/// The IP protocols in Debian's `/etc/protocols`, which libpcap looks names up
/// in, and their aliases. Most aliases are the name in another case, so case is
/// ignored. Built in, so that a filter means the same on every host.
fn ip_proto_by_name(name: &str) -> Option<u8> {
    Some(match name.to_ascii_lowercase().as_str() {
        "ip" => 0,
        "hopopt" => 0,
        "icmp" => 1,
        "igmp" => 2,
        "ggp" => 3,
        "ipencap" | "ip-encap" => 4,
        "st" => 5,
        "tcp" => 6,
        "egp" => 8,
        "igp" => 9,
        "pup" => 12,
        "udp" => 17,
        "hmp" => 20,
        "xns-idp" => 22,
        "rdp" => 27,
        "iso-tp4" => 29,
        "dccp" => 33,
        "xtp" => 36,
        "ddp" => 37,
        "idpr-cmtp" => 38,
        "ipv6" => 41,
        "ipv6-route" => 43,
        "ipv6-frag" => 44,
        "idrp" => 45,
        "rsvp" => 46,
        "gre" => 47,
        "esp" | "ipsec-esp" => 50,
        "ah" | "ipsec-ah" => 51,
        "skip" => 57,
        "ipv6-icmp" => 58,
        "ipv6-nonxt" => 59,
        "ipv6-opts" => 60,
        "rspf" | "cphb" => 73,
        "vmtp" => 81,
        "eigrp" => 88,
        "ospf" | "ospfigp" => 89,
        "ax.25" => 93,
        "ipip" => 94,
        "etherip" => 97,
        "encap" => 98,
        "pim" => 103,
        "ipcomp" => 108,
        "vrrp" => 112,
        "l2tp" => 115,
        "isis" => 124,
        "sctp" => 132,
        "fc" => 133,
        "mobility-header" => 135,
        "udplite" => 136,
        "mpls-in-ip" => 137,
        "manet" => 138,
        "hip" => 139,
        "shim6" => 140,
        "wesp" => 141,
        "rohc" => 142,
        "ethernet" => 143,
        _ => return None,
    })
}
