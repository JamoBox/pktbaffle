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
//! atom      ::= '(' expr ')' | primitive
//! primitive ::= proto? dir? ('host' | 'net' | 'port' | 'portrange') id | ...
//! ```

use std::net::IpAddr;

use crate::ast::*;
use crate::error::{Error, Result};
use crate::lexer::{Spanned, Token};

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
        depth: 0,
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

/// Recursion budget for offset expressions inside `[...]`, which are parsed
/// recursively (#135).
const MAX_OFFSET_DEPTH: usize = 127;

/// Budget charged against `MAX_OFFSET_DEPTH` for each `(` nested inside a
/// `[...]` offset. A level re-enters seven `parse_offset_*` frames, so at 4
/// the limit is 31 levels and fits a 256 KiB stack even unoptimised. A unary
/// `-` is a single frame and costs 1, for 127 levels.
const OFFSET_PAREN_COST: usize = 4;

struct Parser<'a> {
    tokens: &'a [Spanned],
    pos: usize,
    /// Offset-expression recursion depth, charged by `nested_offset`.
    depth: usize,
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
        /// with the operator joining the group to it, and the `!`s before
        /// the `(`.
        struct Open {
            left: Option<(Expr, bool)>,
            nots: usize,
        }
        let mut open: Vec<Open> = Vec::new();
        // The current level so far, and whether the next operand joins it
        // with `or` (else `and`).
        let mut left: Option<(Expr, bool)> = None;
        loop {
            // One operand: `('not' | '!')* ('(' | primitive)`.
            let mut nots = 0;
            while self.eat(&Token::Not) || self.eat(&Token::Bang) {
                nots += 1;
            }
            if self.eat(&Token::LParen) {
                if open.len() == MAX_PAREN_DEPTH {
                    return Err(self.err(format!(
                        "expression nested too deeply (max {MAX_PAREN_DEPTH} parentheses)"
                    )));
                }
                open.push(Open {
                    left: left.take(),
                    nots,
                });
                continue;
            }
            let mut operand = self.parse_operand()?;
            // Fold the operand into its level. If no operator follows, the
            // level is complete: close its `(` and fold it, as an operand,
            // into the enclosing level.
            loop {
                for _ in 0..nots {
                    operand = Expr::Not(Box::new(operand));
                }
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
                nots = outer.nots;
                left = outer.left;
            }
        }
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
            // loop, as does any dangling token).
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
                    | Token::Ipv4(..)
                    | Token::Ipv6(_)
                    | Token::Num(_)
                    | Token::LBracket
            )
        )
    }

    /// Parse a primitive, with the checks it implies in front.
    ///
    /// As in libpcap, a protocol name and the qualified address or port after it
    /// are one primitive, so `not` applies to both (#136): `ip host X` parses as
    /// `(ip and host X)`. A byte access also requires the header it reads
    /// (#131): `tcp[13] = 2` parses as
    /// `ip proto 6 and ip[6:2] & 0x1fff = 0 and tcp[13] = 2`.
    fn parse_operand(&mut self) -> Result<Expr> {
        let start = self.pos;
        let mut prim = self.parse_primitive()?;
        let mut guards = Vec::new();
        // One token, so not `ip proto 6`.
        let is_proto_name =
            self.pos == start + 1 && matches!(prim, Primitive::Proto(_) | Primitive::AnyIpProto(_));
        if is_proto_name
            && matches!(
                self.cur_tok(),
                Some(
                    Token::Src
                        | Token::Dst
                        | Token::Host
                        | Token::Net
                        | Token::Port
                        | Token::PortRange
                )
            )
        {
            let mut qualified = self.parse_primitive()?;
            match (&prim, &mut qualified) {
                (
                    Primitive::Proto(p @ (Proto::Tcp | Proto::Udp | Proto::Sctp)),
                    Primitive::Port { proto, .. } | Primitive::PortRange { proto, .. },
                ) if proto.is_none() => *proto = Some(*p),
                _ => guards.push(prim),
            }
            prim = qualified;
        }
        if matches!(prim, Primitive::ByteAccess(_)) {
            // Each accessor is a keyword followed by `[`; there may be one on
            // either side of the comparison.
            for pair in self.tokens[start..self.pos].windows(2) {
                if pair[1].token != Token::LBracket {
                    continue;
                }
                let (proto, transport) = match pair[0].token {
                    Token::Ip => (Proto::Ip, false),
                    Token::Ip6 => (Proto::Ip6, false),
                    Token::Tcp => (Proto::Num(6), true),
                    Token::Udp => (Proto::Num(17), true),
                    Token::Icmp => (Proto::Icmp, true),
                    // `icmp6[...]` still reads at an IPv4 offset (#146).
                    _ => continue,
                };
                // Later fragments have no transport header.
                let first_fragment = transport.then(|| {
                    Primitive::ByteAccess(ByteAccess {
                        layer: Layer::Net,
                        offset: 6,
                        size: AccessSize::Half,
                        alu_ops: vec![(ArithOp::And, 0x1fff)],
                        op: CmpOp::Eq,
                        rhs: CmpRhs::Const(0),
                    })
                });
                for guard in std::iter::once(Primitive::Proto(proto)).chain(first_fragment) {
                    // `tcp[0] = tcp[4]` needs them once.
                    if !guards.contains(&guard) {
                        guards.push(guard);
                    }
                }
            }
        }
        guards.push(prim);
        Ok(guards
            .into_iter()
            .map(Expr::Primitive)
            .reduce(|l, r| Expr::And(Box::new(l), Box::new(r)))
            .expect("at least the primitive"))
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
                if self.cur_tok() == Some(&Token::LBracket) {
                    return self.parse_byte_access(Layer::Net);
                }
                if self.eat(&Token::Proto) {
                    let n = self.parse_proto_num()?;
                    return Ok(Primitive::Proto(Proto::Num(n)));
                }
                if self.eat(&Token::Protochain) {
                    let n = self.parse_proto_num()?;
                    return Ok(Primitive::IpProtoChain(n));
                }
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
                if self.cur_tok() == Some(&Token::LBracket) {
                    return self.parse_byte_access(Layer::Net);
                }
                if self.eat(&Token::Proto) {
                    let n = self.parse_proto_num()?;
                    return Ok(Primitive::Proto(Proto::Ip6Proto(n)));
                }
                if self.eat(&Token::Protochain) {
                    let n = self.parse_proto_num()?;
                    return Ok(Primitive::Ip6ProtoChain(n));
                }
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
                if self.cur_tok() == Some(&Token::LBracket) {
                    return self.parse_byte_access(Layer::Trans);
                }
                Ok(Primitive::Proto(Proto::Icmp))
            }
            Some(Token::Icmp6) => {
                self.advance();
                if self.cur_tok() == Some(&Token::LBracket) {
                    return self.parse_byte_access(Layer::Trans);
                }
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
                if self.cur_tok() == Some(&Token::LBracket) {
                    return self.parse_byte_access(Layer::Trans);
                }
                Ok(Primitive::Proto(Proto::Tcp))
            }
            Some(Token::Udp) => {
                self.advance();
                if self.cur_tok() == Some(&Token::LBracket) {
                    return self.parse_byte_access(Layer::Trans);
                }
                Ok(Primitive::Proto(Proto::Udp))
            }

            Some(Token::Proto) => {
                self.advance();
                let n = self.parse_u32()?;
                Ok(Primitive::AnyIpProto(n as u8))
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
                let id = if let Some(&Token::Num(n)) = self.cur_tok() {
                    self.advance();
                    Some(n as u16)
                } else {
                    None
                };
                Ok(Primitive::Vlan { id })
            }
            Some(Token::Mpls) => {
                self.advance();
                let label = if let Some(&Token::Num(n)) = self.cur_tok() {
                    self.advance();
                    Some(n as u32)
                } else {
                    None
                };
                Ok(Primitive::Mpls { label })
            }
            Some(Token::Pppoed) => {
                self.advance();
                Ok(Primitive::PppoeDiscovery)
            }
            Some(Token::Pppoes) => {
                self.advance();
                let session_id = if let Some(&Token::Num(n)) = self.cur_tok() {
                    if n > 0xffff {
                        return Err(
                            self.err(format!("pppoes session ID {n} out of range (max 65535)"))
                        );
                    }
                    self.advance();
                    Some(n as u16)
                } else {
                    None
                };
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

            Some(Token::Src) | Some(Token::Dst) => {
                let dir = self.parse_dir();
                self.parse_after_dir(dir)
            }

            Some(Token::Host) => {
                self.advance();
                self.parse_host(Dir::SrcOrDst)
            }
            Some(Token::Net) => {
                self.advance();
                self.parse_net(Dir::SrcOrDst)
            }
            Some(Token::Port) => {
                self.advance();
                self.parse_port(Dir::SrcOrDst, None)
            }
            Some(Token::PortRange) => {
                self.advance();
                self.parse_portrange(Dir::SrcOrDst, None)
            }

            // A bare short address (`10.1`) is a syntax error in libpcap; it
            // must not become an exact host, so require `host` or `net`.
            Some(Token::Ipv4(_, parts)) if *parts < 4 => {
                Err(self
                    .err("a short IPv4 address needs 'host' or 'net' before it (e.g. host 10.1)"))
            }
            Some(Token::Ipv4(..)) | Some(Token::Ipv6(_)) => self.parse_host(Dir::SrcOrDst),

            // ── raw link-layer byte access: [offset:size] op value ───────────
            Some(Token::LBracket) => self.parse_byte_access(Layer::Raw),

            tok => Err(self.err(format!(
                "unexpected token {:?} — expected a filter primitive",
                tok
            ))),
        }
    }

    fn parse_ether_prim(&mut self) -> Result<Primitive> {
        self.advance(); // consume `ether`
        if self.cur_tok() == Some(&Token::LBracket) {
            return self.parse_byte_access(Layer::Raw);
        }
        let dir = self.parse_dir();
        match self.cur_tok() {
            Some(Token::Host) => {
                self.advance();
                let mac = self.parse_mac()?;
                Ok(Primitive::EtherHost { addr: mac, dir })
            }
            // `ether src <mac>` / `ether dst <mac>` — host keyword optional
            Some(Token::Mac(_)) => {
                let mac = self.parse_mac()?;
                Ok(Primitive::EtherHost { addr: mac, dir })
            }
            Some(Token::Broadcast) => {
                self.advance();
                Ok(Primitive::EtherHost { addr: MacAddr([0xff; 6]), dir: Dir::Dst })
            }
            Some(Token::Multicast) => {
                self.advance();
                Ok(Primitive::EtherMulticast)
            }
            Some(Token::Proto) => {
                self.advance();
                let ethertype = match self.cur_tok() {
                    Some(Token::Ip)   => { self.advance(); 0x0800 }
                    Some(Token::Ip6)  => { self.advance(); 0x86dd }
                    Some(Token::Arp)  => { self.advance(); 0x0806 }
                    Some(Token::Rarp) => { self.advance(); 0x8035 }
                    _ => self.parse_u32()? as u16,
                };
                Ok(Primitive::EtherProto(ethertype))
            }
            Some(Token::Ip)   => { self.advance(); Ok(Primitive::EtherProto(0x0800)) }
            Some(Token::Ip6)  => { self.advance(); Ok(Primitive::EtherProto(0x86dd)) }
            Some(Token::Arp)  => { self.advance(); Ok(Primitive::EtherProto(0x0806)) }
            Some(Token::Rarp) => { self.advance(); Ok(Primitive::EtherProto(0x8035)) }
            tok => Err(self.err(format!(
                "expected 'host', 'broadcast', 'multicast', 'proto', 'ip', 'ip6', 'arp', 'rarp', or a MAC address after 'ether', got {:?}",
                tok
            ))),
        }
    }

    // ── direction qualifier ──────────────────────────────────────────────────

    fn parse_dir(&mut self) -> Dir {
        match self.cur_tok() {
            Some(Token::Src) => {
                self.advance();
                if self.eat(&Token::And) && self.cur_tok() == Some(&Token::Dst) {
                    self.advance();
                    Dir::SrcAndDst
                } else if self.eat(&Token::Or) && self.cur_tok() == Some(&Token::Dst) {
                    self.advance();
                    Dir::SrcOrDst
                } else {
                    Dir::Src
                }
            }
            Some(Token::Dst) => {
                self.advance();
                Dir::Dst
            }
            _ => Dir::SrcOrDst,
        }
    }

    fn parse_after_dir(&mut self, dir: Dir) -> Result<Primitive> {
        match self.cur_tok() {
            Some(Token::Host)      => { self.advance(); self.parse_host(dir) }
            Some(Token::Net)       => { self.advance(); self.parse_net(dir) }
            Some(Token::Port)      => { self.advance(); self.parse_port(dir, None) }
            Some(Token::PortRange) => { self.advance(); self.parse_portrange(dir, None) }
            Some(Token::Tcp) => {
                self.advance();
                if self.eat(&Token::Port) {
                    self.parse_port(dir, Some(Proto::Tcp))
                } else if self.eat(&Token::PortRange) {
                    self.parse_portrange(dir, Some(Proto::Tcp))
                } else {
                    Err(self.err(format!(
                        "expected 'port' or 'portrange' after 'tcp', got {:?}",
                        self.cur_tok()
                    )))
                }
            }
            Some(Token::Udp) => {
                self.advance();
                if self.eat(&Token::Port) {
                    self.parse_port(dir, Some(Proto::Udp))
                } else if self.eat(&Token::PortRange) {
                    self.parse_portrange(dir, Some(Proto::Udp))
                } else {
                    Err(self.err(format!(
                        "expected 'port' or 'portrange' after 'udp', got {:?}",
                        self.cur_tok()
                    )))
                }
            }
            Some(Token::Sctp) => {
                self.advance();
                if self.eat(&Token::Port) {
                    self.parse_port(dir, Some(Proto::Sctp))
                } else if self.eat(&Token::PortRange) {
                    self.parse_portrange(dir, Some(Proto::Sctp))
                } else {
                    Err(self.err(format!(
                        "expected 'port' or 'portrange' after 'sctp', got {:?}",
                        self.cur_tok()
                    )))
                }
            }
            Some(Token::Ipv4(..)) | Some(Token::Ipv6(_)) | Some(Token::Num(_)) => {
                self.parse_host(dir)
            }
            tok => Err(self.err(format!(
                "expected 'host', 'net', 'port', 'portrange', or an IP address after direction qualifier, got {:?}",
                tok
            ))),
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
    fn parse_prefix_len(&mut self, family: &str, max: u64) -> Result<u8> {
        let slash = self.tokens[self.pos - 1].offset;
        match self.advance() {
            Some(&Token::Num(n)) if n <= max => Ok(n as u8),
            Some(&Token::Num(n)) => Err(self.err(format!(
                "{family} prefix length {n} out of range (0\u{2013}{max})"
            ))),
            _ => Err(self.err(format!(
                "expected a prefix length after '/' at offset {slash}"
            ))),
        }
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
        Ok(Primitive::Port {
            port: self.parse_u16()?,
            dir,
            proto,
        })
    }

    fn parse_portrange(&mut self, dir: Dir, proto: Option<Proto>) -> Result<Primitive> {
        let lo = self.parse_u16()?;
        self.expect(&Token::Minus)?;
        let hi = self.parse_u16()?;
        Ok(Primitive::PortRange { lo, hi, dir, proto })
    }

    // ── byte-access: layer[offset:size] op value ─────────────────────────────

    fn parse_byte_access(&mut self, layer: Layer) -> Result<Primitive> {
        self.expect(&Token::LBracket)?;
        let offset = self.parse_offset_expr()?;
        if offset < 0 {
            return Err(self.err(format!(
                "byte-access offset must be non-negative, got {}",
                offset
            )));
        }
        let size = if self.eat(&Token::Colon) {
            match self.cur_tok() {
                Some(Token::Num(1)) => {
                    self.advance();
                    AccessSize::Byte
                }
                Some(Token::Num(2)) => {
                    self.advance();
                    AccessSize::Half
                }
                Some(Token::Num(4)) => {
                    self.advance();
                    AccessSize::Word
                }
                tok => {
                    return Err(self.err(format!(
                        "invalid byte-access size {:?} (must be 1, 2, or 4)",
                        tok
                    )))
                }
            }
        } else {
            AccessSize::Byte
        };
        self.expect(&Token::RBracket)?;

        // Zero or more arithmetic/bitwise ops applied to the loaded value.
        let mut alu_ops: Vec<(ArithOp, u32)> = Vec::new();
        loop {
            let aop = match self.cur_tok() {
                Some(Token::Amp) => ArithOp::And,
                Some(Token::Pipe) => ArithOp::Or,
                Some(Token::Caret) => ArithOp::Xor,
                Some(Token::Plus) => ArithOp::Add,
                Some(Token::Minus) => ArithOp::Sub,
                Some(Token::Star) => ArithOp::Mul,
                Some(Token::Slash) => ArithOp::Div,
                Some(Token::Percent) => ArithOp::Mod,
                Some(Token::Shl) => ArithOp::Shl,
                Some(Token::Shr) => ArithOp::Shr,
                _ => break,
            };
            self.advance();
            let operand = self.parse_u32()?;
            alu_ops.push((aop, operand));
        }

        let op = self.parse_cmpop()?;
        let rhs = self.parse_cmp_rhs()?;

        Ok(Primitive::ByteAccess(ByteAccess {
            layer,
            offset,
            size,
            alu_ops,
            op,
            rhs,
        }))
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

    /// Parse the RHS of a byte-access comparison: either a constant integer or
    /// another `layer[offset:size]` load (expr-vs-expr form).
    fn parse_cmp_rhs(&mut self) -> Result<CmpRhs> {
        let rhs_layer = match self.cur_tok() {
            Some(Token::Tcp) | Some(Token::Udp) | Some(Token::Icmp) | Some(Token::Icmp6) => {
                Some(Layer::Trans)
            }
            Some(Token::Ip) | Some(Token::Ip6) => Some(Layer::Net),
            Some(Token::Ether) => Some(Layer::Raw),
            _ => None,
        };

        if let Some(layer) = rhs_layer {
            // Confirm the token after the keyword is `[` before committing.
            if self.peek_tok(1) == Some(&Token::LBracket) {
                self.advance(); // consume the layer keyword
                return Ok(CmpRhs::Load(self.parse_byte_load(layer)?));
            }
        }

        Ok(CmpRhs::Const(self.parse_u32()?))
    }

    /// Parse `[offset:size]` and return a `ByteLoad` for the given layer.
    fn parse_byte_load(&mut self, layer: Layer) -> Result<ByteLoad> {
        self.expect(&Token::LBracket)?;
        let offset = self.parse_offset_expr()?;
        if offset < 0 {
            return Err(self.err(format!(
                "byte-access offset must be non-negative, got {}",
                offset
            )));
        }
        let size = if self.eat(&Token::Colon) {
            match self.cur_tok() {
                Some(Token::Num(1)) => {
                    self.advance();
                    AccessSize::Byte
                }
                Some(Token::Num(2)) => {
                    self.advance();
                    AccessSize::Half
                }
                Some(Token::Num(4)) => {
                    self.advance();
                    AccessSize::Word
                }
                tok => {
                    return Err(self.err(format!(
                        "invalid byte-access size {:?} (must be 1, 2, or 4)",
                        tok
                    )))
                }
            }
        } else {
            AccessSize::Byte
        };
        self.expect(&Token::RBracket)?;
        Ok(ByteLoad {
            layer,
            offset,
            size,
        })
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

    fn parse_proto_num(&mut self) -> Result<u8> {
        let n = match self.cur_tok() {
            Some(Token::Tcp) => {
                self.advance();
                6
            }
            Some(Token::Udp) => {
                self.advance();
                17
            }
            Some(Token::Icmp) => {
                self.advance();
                1
            }
            Some(Token::Icmp6) => {
                self.advance();
                58
            }
            Some(Token::Igmp) => {
                self.advance();
                2
            }
            Some(Token::Sctp) => {
                self.advance();
                132
            }
            Some(Token::Ah) => {
                self.advance();
                51
            }
            Some(Token::Esp) => {
                self.advance();
                50
            }
            Some(Token::Pim) => {
                self.advance();
                103
            }
            Some(Token::Igrp) => {
                self.advance();
                9
            }
            Some(Token::Vrrp) => {
                self.advance();
                112
            }
            _ => {
                let n = self.parse_u32()?;
                if n > 0xff {
                    return Err(self.err("IP protocol number out of range (0–255)"));
                }
                n as u8
            }
        };
        Ok(n)
    }

    fn parse_u32(&mut self) -> Result<u32> {
        let tok_desc = format!("{:?}", self.cur_tok());
        match self.advance() {
            Some(Token::Num(n)) => {
                let n = *n;
                if n > u32::MAX as u64 {
                    Err(self.err("integer literal too large (max u32)"))
                } else {
                    Ok(n as u32)
                }
            }
            _ => Err(self.err(format!("expected integer literal, got {}", tok_desc))),
        }
    }

    fn parse_u16(&mut self) -> Result<u16> {
        let n = self.parse_u32()?;
        if n > 0xffff {
            Err(self.err("value out of range for a port number (0–65535)"))
        } else {
            Ok(n as u16)
        }
    }

    // ── Constant offset expressions inside `[...]` — precedence: | ^ & shr+shl +- */
    fn parse_offset_expr(&mut self) -> Result<i32> {
        let v = self.parse_offset_or()?;
        i32::try_from(v).map_err(|_| self.err(format!("offset expression out of range: {v}")))
    }

    fn parse_offset_or(&mut self) -> Result<i64> {
        let mut lhs = self.parse_offset_xor()?;
        while self.cur_tok() == Some(&Token::Pipe) {
            self.advance();
            lhs |= self.parse_offset_xor()?;
        }
        Ok(lhs)
    }

    fn parse_offset_xor(&mut self) -> Result<i64> {
        let mut lhs = self.parse_offset_and()?;
        while self.cur_tok() == Some(&Token::Caret) {
            self.advance();
            lhs ^= self.parse_offset_and()?;
        }
        Ok(lhs)
    }

    fn parse_offset_and(&mut self) -> Result<i64> {
        let mut lhs = self.parse_offset_shift()?;
        while self.cur_tok() == Some(&Token::Amp) {
            self.advance();
            lhs &= self.parse_offset_shift()?;
        }
        Ok(lhs)
    }

    fn parse_offset_shift(&mut self) -> Result<i64> {
        let mut lhs = self.parse_offset_add()?;
        loop {
            match self.cur_tok() {
                Some(Token::Shl) => {
                    self.advance();
                    let rhs = self.parse_offset_add()?;
                    if !(0..64).contains(&rhs) {
                        return Err(self.err("shift amount out of range in offset expression"));
                    }
                    // Reject shifts that lose bits or reach the sign bit.
                    let shifted = lhs << rhs;
                    if shifted >> rhs != lhs {
                        return Err(self.err("offset expression overflow"));
                    }
                    lhs = shifted;
                }
                Some(Token::Shr) => {
                    self.advance();
                    let rhs = self.parse_offset_add()?;
                    if !(0..64).contains(&rhs) {
                        return Err(self.err("shift amount out of range in offset expression"));
                    }
                    lhs >>= rhs;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_offset_add(&mut self) -> Result<i64> {
        let mut lhs = self.parse_offset_mul()?;
        loop {
            match self.cur_tok() {
                Some(Token::Plus) => {
                    self.advance();
                    lhs = lhs
                        .checked_add(self.parse_offset_mul()?)
                        .ok_or_else(|| self.err("offset expression overflow"))?;
                }
                Some(Token::Minus) => {
                    self.advance();
                    lhs = lhs
                        .checked_sub(self.parse_offset_mul()?)
                        .ok_or_else(|| self.err("offset expression overflow"))?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_offset_mul(&mut self) -> Result<i64> {
        let mut lhs = self.parse_offset_atom()?;
        loop {
            match self.cur_tok() {
                Some(Token::Star) => {
                    self.advance();
                    lhs = lhs
                        .checked_mul(self.parse_offset_atom()?)
                        .ok_or_else(|| self.err("offset expression overflow"))?;
                }
                Some(Token::Slash) => {
                    self.advance();
                    let rhs = self.parse_offset_atom()?;
                    if rhs == 0 {
                        return Err(self.err("division by zero in offset expression"));
                    }
                    // `i64::MIN / -1` overflows.
                    lhs = lhs
                        .checked_div(rhs)
                        .ok_or_else(|| self.err("offset expression overflow"))?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    /// Run `f` one offset-expression level deeper, charging `cost` against the
    /// `MAX_OFFSET_DEPTH` budget so the recursion cannot overflow the stack.
    /// (Enclosing parentheses cost no stack: `parse_expr` is iterative.)
    fn nested_offset<T>(
        &mut self,
        cost: usize,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.depth += cost;
        if self.depth > MAX_OFFSET_DEPTH {
            return Err(self.err("offset expression nested too deeply"));
        }
        let result = f(self);
        self.depth -= cost;
        result
    }

    fn parse_offset_atom(&mut self) -> Result<i64> {
        match self.cur_tok() {
            Some(Token::LParen) => {
                self.advance();
                let val = self.nested_offset(OFFSET_PAREN_COST, Self::parse_offset_or)?;
                self.expect(&Token::RParen)?;
                Ok(val)
            }
            Some(Token::Minus) => {
                self.advance();
                let val = self.nested_offset(1, Self::parse_offset_atom)?;
                val.checked_neg()
                    .ok_or_else(|| self.err("offset expression overflow"))
            }
            _ => Ok(self.parse_u32()? as i64),
        }
    }
}
