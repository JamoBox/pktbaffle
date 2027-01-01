//! Parser for libpcap-style filter expressions: recursive descent for
//! primitives, an explicit stack for `and` / `or` / `not` and parentheses.
//!
//! Grammar (lowest to highest precedence). As in libpcap, `and` and `or` have
//! *equal* precedence and associate left to right: `a or b and c` is
//! `(a or b) and c`.
//!
//! ```text
//! filter    ::= expr?                                  // empty = match all
//! expr      ::= not_expr (('and' | 'or') not_expr)*
//! not_expr  ::= ('not' | '!')* atom
//! atom      ::= '(' expr ')' | qualifier id | id | relation | primitive
//! qualifier ::= proto? dir? ('host' | 'net' | 'port' | 'portrange') | ...
//! id        ::= ('not' | '!')* (address | number | name | '(' id (('and' | 'or') id)* ')')
//! relation  ::= arith ('=' | '!=' | '<' | '<=' | '>' | '>=') arith
//! arith     ::= number | 'len' | proto '[' arith (':' size)? ']' | '(' arith ')' | '-' arith
//!             | arith ('*' | '/' | '%' | '+' | '-' | '<<' | '>>' | '&' | '^' | '|') arith
//! ```
//!
//! An `id` with no qualifier takes the one of the operand before it, so
//! `src host A or B` is `src host A or src host B`. It is an error if there is
//! no operand before it, or if that is not a qualified one (`tcp or 80`).
//!
//! A `name` is a word that is no keyword, or any word after a `\`. `port` and
//! `portrange` take service names, `proto` and `protochain` protocol names.
//! A `primitive` is a keyword, with a number after some. That of `vlan`, `mpls`
//! and `pppoes` may be in parentheses.
//!
//! `ether proto`, `iso proto`, `ip proto`, `ip6 proto`, `ip protochain` and
//! `ip6 protochain` also take a keyword without the `\`, which libpcap does not.

use std::net::IpAddr;

use crate::ast::*;
use crate::codegen::{DECNET, ISIS};
use crate::error::{Error, Result};
use crate::lexer::{parse_int, Spanned, Token};
use crate::services;

/// Parse the [`Spanned`] tokens of `src` into a filter expression tree. No tokens
/// give one that is always true. Errors quote `src`.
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
/// let src = "tcp port 80";
/// let tokens = lexer::lex(src).unwrap();
/// let expr = parser::parse(src, &tokens).unwrap();
/// println!("{expr:#?}");
/// ```
pub fn parse(src: &str, tokens: &[Spanned]) -> Result<Expr> {
    if tokens.is_empty() {
        // libpcap's `prog: null` accepts every packet (#168). So does `0 = 0`,
        // which codegen folds away.
        let zero = Arith(vec![ArithTerm::Const(0)]);
        return Ok(Expr::Primitive(Primitive::Relation(Relation {
            left: zero.clone(),
            op: CmpOp::Eq,
            right: zero,
        })));
    }
    let mut p = Parser {
        src,
        tokens,
        pos: 0,
        qual: None,
    };
    p.parse_expr()
}

/// Most parentheses a filter may nest. libpcap 1.10.3 accepts 9995 around a
/// primitive (its bison stack holds 10000 entries) and fails at 9996 with
/// "memory exhausted". Parentheses are parsed with an explicit stack, so the
/// limit only exists to reject absurd input the way libpcap does (#199).
const MAX_PAREN_DEPTH: usize = 9995;

/// What is known of a value that `Parser::parse_arith` has written the terms of.
struct Value {
    /// What it is, if it is constant. It is then a single term.
    constant: Option<u32>,
    /// The number it was written with, if it starts with one: 16 for `16 + 16`.
    first: Option<u32>,
    /// What the fields in it require of the packet.
    checks: Vec<Primitive>,
}

/// What waits for its right operand in `Parser::parse_arith`, or for the `)` or
/// `]` that ends it.
enum Pending {
    Paren,
    /// `proto[`: where that header is, and what makes a packet have it.
    Index(Layer, u32, Vec<Primitive>),
    Neg,
    /// An operator, and the position of its token.
    Binary(ArithOp, usize),
}

/// The protocol of `primitive` if it has ports.
fn l4_proto(primitive: &Primitive) -> Option<Proto> {
    match primitive {
        Primitive::Proto(p @ (Proto::Tcp | Proto::Udp | Proto::Sctp)) => Some(*p),
        _ => None,
    }
}

fn arith_op(tok: Option<&Token>) -> Option<ArithOp> {
    Some(match tok? {
        Token::Amp => ArithOp::And,
        Token::Pipe => ArithOp::Or,
        Token::Caret => ArithOp::Xor,
        Token::Plus => ArithOp::Add,
        Token::Minus => ArithOp::Sub,
        Token::Star => ArithOp::Mul,
        Token::Slash => ArithOp::Div,
        Token::Percent => ArithOp::Mod,
        Token::Shl => ArithOp::Shl,
        Token::Shr => ArithOp::Shr,
        _ => return None,
    })
}

fn cmp_op(tok: Option<&Token>) -> Option<CmpOp> {
    Some(match tok? {
        Token::Eq => CmpOp::Eq,
        Token::Ne => CmpOp::Ne,
        Token::Lt => CmpOp::Lt,
        Token::Le => CmpOp::Le,
        Token::Gt => CmpOp::Gt,
        Token::Ge => CmpOp::Ge,
        _ => return None,
    })
}

/// Whether `left` takes the operand between it and `right`.
///
/// libpcap's grammar gives `^` and `%` no precedence, so bison lets whatever is
/// on their right take the operand: `7 % 4 + 1` is `7 % (4 + 1)` and
/// `1 | 2 ^ 3 | 4` is `1 | (2 ^ (3 | 4))`.
fn binds_first(left: &Pending, right: ArithOp) -> bool {
    let precedence = |op| match op {
        ArithOp::Or => Some(1),
        ArithOp::And => Some(2),
        ArithOp::Shl | ArithOp::Shr => Some(3),
        ArithOp::Add | ArithOp::Sub => Some(4),
        ArithOp::Mul | ArithOp::Div => Some(5),
        ArithOp::Xor | ArithOp::Mod => None,
    };
    let left = match left {
        Pending::Paren | Pending::Index(..) => None,
        Pending::Neg => Some(6),
        Pending::Binary(op, _) => precedence(*op),
    };
    matches!((left, precedence(right)), (Some(l), Some(r)) if l >= r)
}

/// Append `left op right`, whose operands are the last things in `terms`, in
/// libpcap's unsigned 32-bit arithmetic.
///
/// As in libpcap 1.10.3, what `right` requires of the packet is not checked:
/// `len - tcp[12]` reads any packet as if it were TCP over IPv4.
fn apply(
    terms: &mut Vec<ArithTerm>,
    op: ArithOp,
    left: Value,
    right: Value,
) -> std::result::Result<Value, &'static str> {
    let over_31 = |n: Option<u32>| n.is_some_and(|n| n > 31);
    // libpcap goes by the first number in `right` alone, even if that is the
    // offset of a field, so it also rejects `ip[0] / (0 + 2)`,
    // `ip[0] >> (32 - 4)` and `ip[8] / ip[0]`.
    match op {
        ArithOp::Div | ArithOp::Mod if right.constant == Some(0) => {
            return Err(if op == ArithOp::Mod {
                "modulus by zero"
            } else {
                "division by zero"
            })
        }
        // As in libpcap, `1 << (16 + 16)` is 0 but `1 << 32` is an error.
        ArithOp::Shl | ArithOp::Shr
            if over_31(right.constant) && (left.constant.is_none() || over_31(right.first)) =>
        {
            return Err("shift by more than 31 bits")
        }
        _ => {}
    }
    let constant = left.constant.zip(right.constant).map(|(l, n)| match op {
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
    });
    match constant {
        Some(n) => {
            terms.truncate(terms.len() - 2);
            terms.push(ArithTerm::Const(n));
        }
        None => terms.push(ArithTerm::Binary(op)),
    }
    Ok(Value { constant, ..left })
}

/// Add those of `more` that are not in `checks` yet: `tcp[0] = tcp[4]` needs
/// each once.
fn add_checks(checks: &mut Vec<Primitive>, more: Vec<Primitive>) {
    for check in more {
        if !checks.contains(&check) {
            checks.push(check);
        }
    }
}

/// `checks` and then `last`, joined with `and`.
fn all_of(checks: Vec<Primitive>, last: Primitive) -> Expr {
    let mut all = checks.into_iter().chain([last]).map(Expr::Primitive);
    let first = all.next().expect("at least `last`");
    all.fold(first, |l, r| Expr::And(Box::new(l), Box::new(r)))
}

/// `terms`, joined with `or`.
fn any_of(terms: impl IntoIterator<Item = Expr>) -> Expr {
    let any = terms
        .into_iter()
        .reduce(|l, r| Expr::Or(Box::new(l), Box::new(r)));
    any.expect("at least one term")
}

/// The field at `offset` in the network-layer header, or its bits in `mask`,
/// equals `value`.
fn header_eq(offset: i32, size: AccessSize, mask: Option<u32>, value: u32) -> Primitive {
    let mut left = vec![ArithTerm::Load(ByteLoad {
        layer: Layer::Net,
        offset,
        size,
    })];
    if let Some(mask) = mask {
        left.extend([ArithTerm::Const(mask), ArithTerm::Binary(ArithOp::And)]);
    }
    Primitive::Relation(Relation {
        left: Arith(left),
        op: CmpOp::Eq,
        right: Arith(vec![ArithTerm::Const(value)]),
    })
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
    IsoProto,
    IsisProto,
    AnyIpProto,
    /// `protochain`, for IPv4 and IPv6.
    AnyIpProtoChain,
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

/// One level of parentheses: what is parsed of it so far.
#[derive(Default)]
struct Level {
    /// The operands so far, and whether the next one joins them with `or` (else
    /// `and`).
    left: Option<(Expr, bool)>,
    /// What the first operand was: `Ids` after a second id.
    first: Option<Operand>,
}

struct Parser<'a> {
    /// What `tokens` were read from.
    src: &'a str,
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

    fn expect(&mut self, expected: &Token, what: &str) -> Result<()> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(self.unexpected(what))
        }
    }

    /// An error about the current token.
    fn err(&self, msg: impl std::fmt::Display) -> Error {
        self.err_at(self.pos, msg)
    }

    /// An error about the token at `pos`, whose offset in the filter it gives.
    fn err_at(&self, pos: usize, msg: impl std::fmt::Display) -> Error {
        let message = match self.tokens.get(pos) {
            Some(token) => format!("{msg}, at offset {}", token.offset),
            None => format!("{msg}, at end of filter"),
        };
        Error::ParseError { message }
    }

    /// The error for a current token that is not the `expected` one.
    fn unexpected(&self, expected: &str) -> Error {
        let got = match self.tokens.get(self.pos) {
            Some(token) => format!("'{}' at offset {}", self.cur_text(), token.offset),
            None => "end of filter".to_string(),
        };
        Error::ParseError {
            message: format!("expected {expected}, got {got}"),
        }
    }

    /// The current token as the filter spells it.
    fn cur_text(&self) -> &str {
        self.text(self.pos)
    }

    /// The token at `pos` as the filter spells it.
    fn text(&self, pos: usize) -> &str {
        let offset = |pos| {
            self.tokens
                .get(pos)
                .map_or(self.src.len(), |t: &Spanned| t.offset)
        };
        // Only whitespace separates tokens.
        self.src[offset(pos)..offset(pos + 1)].trim_end()
    }

    // ── expression levels ────────────────────────────────────────────────────

    /// Parse `expr` (see the module grammar).
    ///
    /// `and` and `or` share one precedence level and fold left to right,
    /// matching libpcap (`%left OR AND`); only `not` binds tighter.
    ///
    /// Not recursive: a `(` suspends the enclosing level on `open` and its `)`
    /// resumes it, so nesting costs heap rather than call stack (#199), and a
    /// `!` chain is counted, then applied (#149).
    fn parse_expr(&mut self) -> Result<Expr> {
        /// An enclosing level suspended at a `(`: where the operand with the `(`
        /// starts, the `!`s before the `(`, and the qualifier in force there,
        /// with whether it was written right in front.
        struct Open {
            start: usize,
            level: Level,
            nots: usize,
            qual: Option<Qualifier>,
            qualified: bool,
        }
        let mut open: Vec<Open> = Vec::new();
        let mut level = Level::default();
        loop {
            // One operand: `not* ('(' | primitive | id | qualifier not* ('(' | id))`.
            let mut nots = self.eat_nots();
            let mut start = self.pos;
            let qualified = match self.parse_qualifier()? {
                Some(qual) => {
                    self.check_proto(start, &qual)?;
                    self.qual = Some(qual);
                    nots += self.eat_nots();
                    true
                }
                None => false,
            };
            if self.cur_tok() == Some(&Token::LParen) {
                if open.len() == MAX_PAREN_DEPTH {
                    return Err(self.err(format!(
                        "expression nested too deeply (max {MAX_PAREN_DEPTH} parentheses)"
                    )));
                }
                self.advance();
                open.push(Open {
                    start,
                    level: std::mem::take(&mut level),
                    nots,
                    qual: self.qual.clone(),
                    qualified,
                });
                continue;
            }
            let is_relation = !qualified && self.at_relation();
            let (mut operand, mut kind) = if !is_relation && (qualified || self.at_id()) {
                let is_num = matches!(self.cur_tok(), Some(Token::Num(_)));
                let expr = self.parse_id()?;
                // One token, so not `80-90`.
                let kind = match is_num && self.pos == start + 1 {
                    _ if qualified => Operand::Term,
                    true => Operand::Num,
                    false => Operand::Id,
                };
                (expr, kind)
            } else if is_relation {
                self.qual = None;
                // In `(tcp[12] & 0xf0) >> 2 = 20` the `(` suspended the level
                // for an operand, but it encloses a value: resume the level.
                let relation = self.parse_relation(|| {
                    // `host (tcp[0]) = 1` is not a value in parentheses.
                    let is_value = level.left.is_none() && nots == 0;
                    let resumed = if is_value && open.last().is_some_and(|o| !o.qualified) {
                        open.pop()
                    } else {
                        None
                    };
                    let Some(outer) = resumed else { return false };
                    (level, nots) = (outer.level, outer.nots);
                    true
                })?;
                (relation, Operand::Term)
            } else {
                self.qual = None;
                (self.parse_term()?, Operand::Term)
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
                level.first = Some(match (level.first, kind) {
                    (None, Operand::Term) if !ids_only => kind,
                    (None, Operand::Num | Operand::Id) => kind,
                    (Some(Operand::Term), _) => Operand::Term,
                    (Some(_), Operand::Num | Operand::Id | Operand::Ids) => Operand::Ids,
                    _ => {
                        return Err(self.err_at(
                            start,
                            "a qualifier applies to one address, port or number, \
                             or to a list of them in one pair of parentheses",
                        ))
                    }
                });
                let expr = match level.left.take() {
                    None => operand,
                    Some((l, true)) => Expr::Or(Box::new(l), Box::new(operand)),
                    Some((l, false)) => Expr::And(Box::new(l), Box::new(operand)),
                };
                if let Some(is_or) = self.parse_logical_op() {
                    level.left = Some((expr, is_or));
                    break;
                }
                let Some(outer) = open.pop() else {
                    return match self.cur_tok() {
                        None => Ok(expr),
                        Some(Token::RParen) => Err(self.err("unmatched ')'")),
                        Some(_) => Err(self.unexpected("'and' or 'or'")),
                    };
                };
                self.expect(&Token::RParen, "')', 'and' or 'or'")?;
                start = outer.start;
                operand = expr;
                let inner = std::mem::replace(&mut level, outer.level);
                kind = match inner.first {
                    _ if outer.qualified => Operand::Term,
                    Some(Operand::Id) => Operand::Ids,
                    other => other.expect("the level has an operand"),
                };
                nots = outer.nots;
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
    /// `Some(false)` for `and`, `None` if the expression ends here.
    fn parse_logical_op(&mut self) -> Option<bool> {
        if self.eat(&Token::Or) {
            Some(true)
        } else {
            self.eat(&Token::And).then_some(false)
        }
    }

    // ── qualifiers and ids ───────────────────────────────────────────────────

    /// True at a token that is an id wherever a qualifier is in force.
    fn at_id(&self) -> bool {
        matches!(
            self.cur_tok(),
            Some(
                Token::Ipv4(..)
                    | Token::Dotted(..)
                    | Token::Ipv6(_)
                    | Token::Num(_)
                    | Token::Mac(_)
                    | Token::Ident(_)
            )
        )
    }

    /// True where a relation starts, at a token no other operand starts with or
    /// at a number that an operator follows, past any `)`.
    fn at_relation(&self) -> bool {
        match self.cur_tok() {
            _ if self.peek_tok(1) == Some(&Token::LBracket) => true,
            Some(Token::Len | Token::Minus) => true,
            Some(Token::Num(_)) => {
                // `3-4` in `portrange 1-2 or 3-4` is an id.
                let is_range = self.peek_tok(1) == Some(&Token::Minus)
                    && (self.qual.as_ref()).is_some_and(|q| matches!(q.kind, IdKind::PortRange));
                let mut after = self.tokens[self.pos + 1..].iter().map(|s| &s.token);
                let next = after.find(|&t| *t != Token::RParen);
                !is_range && (arith_op(next).is_some() || cmp_op(next).is_some())
            }
            _ => false,
        }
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
            (Some(Token::Protochain), _) => Some((1, IdKind::AnyIpProtoChain)),
            (Some(Token::LinkProto(name)), Some(Token::Proto)) if name == "iso" => {
                Some((2, IdKind::IsoProto))
            }
            (Some(Token::LinkProto(name)), Some(Token::Proto))
                if iso_proto_by_name(name) == Some(ISIS) =>
            {
                Some((2, IdKind::IsisProto))
            }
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
                // One token, so not `ip broadcast`, say.
                Ok(
                    p @ (Primitive::Proto(_)
                    | Primitive::AnyIpProto(_)
                    | Primitive::EtherProto(_)
                    | Primitive::IsoProto(_)
                    | Primitive::Llc),
                ) if self.pos == start + 1 => Some(p),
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
            _ if has_dir => {
                return Err(self.unexpected(match ether {
                    true => "'host' or a MAC address after 'src' or 'dst'",
                    false => {
                        "'host', 'net', 'port', 'portrange' or an IP address after 'src' or 'dst'"
                    }
                }));
            }
            _ => {
                self.pos = start;
                return Ok(None);
            }
        };
        self.advance();
        Ok(Some(Qualifier { proto, dir, kind }))
    }

    /// Fail if the protocol in `qual`, which starts at `start`, does not go with
    /// its type, as in libpcap ("'tcp' modifier applied to host"): `tcp host A`
    /// is not `tcp and host A` (#179).
    fn check_proto(&self, start: usize, qual: &Qualifier) -> Result<()> {
        let Some(proto) = &qual.proto else {
            return Ok(());
        };
        let (fits, what) = match qual.kind {
            IdKind::Port | IdKind::PortRange => (l4_proto(proto).is_some(), "a port"),
            _ => (
                matches!(
                    proto,
                    Primitive::Proto(Proto::Ip | Proto::Ip6 | Proto::Arp | Proto::Rarp)
                        | Primitive::EtherProto(DECNET)
                ),
                "an address",
            ),
        };
        if fits {
            return Ok(());
        }
        let name = self.text(start);
        // No packet is `icmp and port 80`.
        let hint = match (what, proto) {
            ("an address", _) | (_, Primitive::Proto(Proto::Ip | Proto::Ip6)) => {
                format!("; write '{name} and ...'")
            }
            _ => String::new(),
        };
        Err(self.err_at(start, format_args!("'{name}' cannot qualify {what}{hint}")))
    }

    /// Parse an address, port or number under the qualifier in force.
    fn parse_id(&mut self) -> Result<Expr> {
        let Some(Qualifier { proto, dir, kind }) = self.qual.clone() else {
            return Err(self.err(format_args!(
                "'{}' is not a supported keyword, or needs a qualifier such as 'host', 'net' or \
                 'port' before it",
                self.cur_text()
            )));
        };
        if let Some(guard @ Primitive::EtherProto(DECNET)) = proto {
            let addr = self.parse_decnet_addr(dir)?;
            return Ok(Expr::And(Box::new(Expr::Primitive(guard)), Box::new(addr)));
        }
        if let Some(Token::Dotted(..)) = self.cur_tok() {
            return Err(self.err(format_args!("invalid IPv4 address '{}'", self.cur_text())));
        }
        let start = self.pos;
        let l4 = proto.as_ref().and_then(l4_proto);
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
            IdKind::IsoProto => Primitive::IsoProto(self.parse_iso_proto()?),
            IdKind::IsisProto => Primitive::IsisProto(self.parse_num("IS-IS PDU type", u8::MAX)?),
            // No keywords: libpcap rejects `proto tcp`.
            IdKind::AnyIpProto => Primitive::AnyIpProto(self.parse_proto_id()?),
            IdKind::AnyIpProtoChain => {
                let n = self.parse_proto_id()?;
                let chains = [Primitive::IpProtoChain(n), Primitive::Ip6ProtoChain(n)];
                return Ok(any_of(chains.map(Expr::Primitive)));
            }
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
            | (Some(Primitive::Proto(Proto::Ip6)), Some(false)) => Err(self.err_at(
                start,
                "the protocol before the address is for the other IP version",
            )),
            (Some(guard), _) if l4.is_none() => Ok(Expr::And(
                Box::new(Expr::Primitive(guard)),
                Box::new(Expr::Primitive(prim)),
            )),
            _ => Ok(Expr::Primitive(prim)),
        }
    }

    // ── primitives ───────────────────────────────────────────────────────────

    /// Parse a primitive, or a keyword that is short for more than one.
    fn parse_term(&mut self) -> Result<Expr> {
        if let Some(Token::LinkProto(name)) = self.cur_tok() {
            if let Some(types) = isis_types_by_name(name) {
                self.reject_before_proto(name)?;
                self.advance();
                let pdus = types.iter().map(|&n| Primitive::IsisProto(n));
                return Ok(any_of(pdus.map(Expr::Primitive)));
            }
        }
        let primitive = self.parse_primitive()?;
        if let (Primitive::Llc, Some(Token::Ident(name))) = (&primitive, self.cur_tok()) {
            let (mask, value) = llc_type_by_name(name)
                .ok_or_else(|| self.err(format!("unknown LLC type name '{name}'")))?;
            self.advance();
            // The control byte, after the DSAP and the SSAP.
            let control = header_eq(2, AccessSize::Byte, Some(mask), value);
            return Ok(all_of(vec![primitive], control));
        }
        Ok(Expr::Primitive(primitive))
    }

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
                    return Ok(Primitive::IpBroadcast { netmask: None });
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

            // ── protocols of the link-layer header ───────────────────────────
            Some(Token::LinkProto(name)) => {
                self.reject_before_proto(name)?;
                match iso_proto_by_name(name) {
                    Some(_) => Ok(Primitive::IsoProto(self.parse_iso_proto()?)),
                    None => Ok(Primitive::EtherProto(self.parse_ethertype()?)),
                }
            }
            Some(Token::Llc) => {
                self.reject_before_proto("llc")?;
                self.advance();
                Ok(Primitive::Llc)
            }

            // ── encapsulation primitives ─────────────────────────────────────
            Some(Token::Geneve) => Err(self
                .err("'geneve' is not supported; 'udp dst port 6081' matches the outer packets")),
            Some(Token::Vlan) => {
                self.advance();
                let id = self.parse_optional_pnum("VLAN tag", 4095)?;
                Ok(Primitive::Vlan { id })
            }
            Some(Token::Mpls) => {
                self.advance();
                let label = self.parse_optional_pnum("MPLS label", 0xf_ffff)?;
                Ok(Primitive::Mpls { label })
            }
            Some(Token::Pppoed) => {
                self.advance();
                Ok(Primitive::PppoeDiscovery)
            }
            Some(Token::Pppoes) => {
                self.advance();
                let session_id = self.parse_optional_pnum("PPPoE session number", u16::MAX)?;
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

            // ── other primitives on a number ─────────────────────────────────
            Some(Token::Byte) => self.parse_byte(),
            Some(Token::Ifindex) => {
                self.advance();
                Ok(Primitive::Ifindex(self.parse_u32()?))
            }

            // ── gateway ─────────────────────────────────────────────────────
            Some(Token::Gateway) => {
                Err(self.err("'gateway' requires DNS resolution and is not supported"))
            }

            Some(Token::Ether) => self.parse_ether_prim(),

            _ => Err(self.unexpected("a filter primitive such as 'tcp' or 'host 10.0.0.1'")),
        }
    }

    /// Parse `byte N op M`, which is short for a [`Relation`] on `ether[N]`. As in
    /// libpcap, `&` and `|` test that the result is not 0, and there are no other
    /// operators than these.
    fn parse_byte(&mut self) -> Result<Primitive> {
        self.advance(); // consume `byte`
        let offset = self.parse_u32()? as i32;
        let (arith, op) = match self.cur_tok() {
            Some(Token::Eq) => (None, CmpOp::Eq),
            Some(Token::Lt) => (None, CmpOp::Lt),
            Some(Token::Gt) => (None, CmpOp::Gt),
            Some(Token::Amp) => (Some(ArithOp::And), CmpOp::Ne),
            Some(Token::Pipe) => (Some(ArithOp::Or), CmpOp::Ne),
            _ => return Err(self.unexpected("'=', '<', '>', '&' or '|' after 'byte' and a number")),
        };
        self.advance();
        let value = ArithTerm::Const(self.parse_u32()?);
        let mut left = vec![ArithTerm::Load(ByteLoad {
            layer: Layer::Raw,
            offset,
            size: AccessSize::Byte,
        })];
        let right = match arith {
            Some(arith) => {
                left.extend([value, ArithTerm::Binary(arith)]);
                ArithTerm::Const(0)
            }
            None => value,
        };
        Ok(Primitive::Relation(Relation {
            left: Arith(left),
            op,
            right: Arith(vec![right]),
        }))
    }

    fn parse_ether_prim(&mut self) -> Result<Primitive> {
        self.advance(); // consume `ether`
        match self.cur_tok() {
            Some(Token::Broadcast) => {
                self.advance();
                Ok(Primitive::EtherHost {
                    addr: MacAddr([0xff; 6]),
                    dir: Dir::Dst,
                })
            }
            Some(Token::Multicast) => {
                self.advance();
                Ok(Primitive::EtherMulticast)
            }
            _ => Err(self.unexpected(
                "'host', 'src', 'dst', 'broadcast', 'multicast' or 'proto' after 'ether'",
            )),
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
            return Err(self.err_at(self.pos - 1, "mask syntax for networks only"));
        }
        Ok(Primitive::Host { addr, dir })
    }

    /// The address after `decnet host`: `area.node` or, as in libpcap, the two as
    /// one number. Unlike in libpcap it is an error if either is out of range.
    fn parse_decnet_addr(&mut self, dir: Dir) -> Result<Expr> {
        let (area, node) = match self.cur_tok() {
            Some(&Token::Ipv4([area, node, ..], 2)) => (area.into(), node.into()),
            Some(&Token::Dotted(area, node)) => (area, node),
            Some(Token::Num(_)) => {
                let n = self.parse_num("DECnet address", u16::MAX)?;
                return Ok(decnet_addr(n, dir));
            }
            _ => return Err(self.unexpected("a DECnet address")),
        };
        if area > 63 || node > 1023 {
            return Err(self.err(format!(
                "malformed DECnet address '{area}.{node}': the area goes up to 63 and the node \
                 up to 1023"
            )));
        }
        self.advance();
        Ok(decnet_addr(area << 10 | node, dir))
    }

    /// The length after the `/` of `addr/len`, which the caller just consumed;
    /// `max` is 32 or 128.
    fn parse_prefix_len(&mut self, family: &str, max: u8) -> Result<u8> {
        self.parse_optional_num(&format!("{family} prefix length"), max)?
            .ok_or_else(|| self.err_at(self.pos - 1, "expected a prefix length after '/'"))
    }

    fn parse_net(&mut self, dir: Dir) -> Result<Primitive> {
        let start = self.pos;
        let (octs, parts) = match self.cur_tok() {
            Some(&Token::Ipv4(octs, parts)) => {
                self.advance();
                (octs, parts)
            }
            // A bare integer is shifted left a byte at a time, with an all-ones
            // mask, until its top byte is non-zero (libpcap's `gen_ncode`):
            // `net 10` is 10.0.0.0/8, `net 256` is 1.0.0.0/16, `net 0` is /32.
            // It takes no `/len` or `mask`, as in libpcap's grammar.
            Some(Token::Num(_)) => {
                let mut addr = self.parse_u32()?;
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
            Some(&Token::Ipv6(addr)) => {
                self.advance();
                // No `/len` is a /128, as in libpcap (`net X` matches like `host X`).
                let prefix_len = if self.eat(&Token::Slash) {
                    self.parse_prefix_len("IPv6", 128)?
                } else {
                    128
                };
                // libpcap rejects set bits past the prefix, `/0` included.
                if u128::from(addr) & u128::MAX.checked_shr(prefix_len.into()).unwrap_or(0) != 0 {
                    return Err(self.err_at(
                        start,
                        format!("non-network bits set in \"{addr}/{prefix_len}\""),
                    ));
                }
                return Ok(Primitive::Net6 {
                    net: Ipv6Net { addr, prefix_len },
                    dir,
                });
            }
            _ => return Err(self.unexpected("an IPv4 or IPv6 network after 'net'")),
        };
        let addr = std::net::Ipv4Addr::from(octs);
        if self.eat(&Token::Minus) {
            return Err(self.err_at(
                self.pos - 1,
                "net range syntax not supported; use CIDR or mask notation",
            ));
        }
        // libpcap rejects any address bit outside the mask, so a net is never
        // silently widened: `net 192.168.1.5/24` and `net 10.0.0.0/0` are errors.
        let mask = if self.eat(&Token::Slash) {
            let n = self.parse_prefix_len("IPv4", 32)?;
            let mask = IpNet::from_prefix(addr, n).mask;
            if u32::from(addr) & !mask != 0 {
                return Err(self.err_at(start, format!("non-network bits set in \"{addr}/{n}\"")));
            }
            mask
        } else if self.eat(&Token::Mask) {
            // `net <addr> mask <netmask>` syntax
            let m = match self.cur_tok() {
                Some(Token::Ipv4(m, _)) => std::net::Ipv4Addr::from(*m),
                _ => return Err(self.unexpected("an IPv4 netmask after 'mask'")),
            };
            self.advance();
            if u32::from(addr) & !u32::from(m) != 0 {
                return Err(self.err_at(
                    start,
                    format!("non-network bits set in \"{addr} mask {m}\""),
                ));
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
        let start = self.pos;
        let (port, service) = self.parse_port_num()?;
        let proto = self.service_proto(start, proto, service)?;
        Ok(Primitive::Port { port, dir, proto })
    }

    fn parse_portrange(&mut self, dir: Dir, proto: Option<Proto>) -> Result<Primitive> {
        let start = self.pos;
        let ((lo, lo_service), (hi, hi_service)) = match self.cur_tok() {
            // `http-https` is one word. libpcap splits it at the first `-`, so
            // `ftp-data` is no service here but a range from `ftp` to `data`.
            Some(Token::Ident(range)) if range.contains('-') => {
                let (lo, hi) = range.split_once('-').expect("a `-`");
                let bounds = (self.range_bound(lo)?, self.range_bound(hi)?);
                self.advance();
                bounds
            }
            // `80-90`, `80 - 90` or `http - https`.
            _ if self.peek_tok(1) == Some(&Token::Minus) => {
                let bound = |p: &Self| match p.cur_tok() {
                    Some(Token::Ident(name)) => p.range_bound(name),
                    Some(Token::Num(_)) => p.range_bound(p.cur_text()),
                    _ => Err(p.unexpected("a port number or service name")),
                };
                let lo = bound(self)?;
                self.pos += 2;
                let hi = bound(self)?;
                self.advance();
                (lo, hi)
            }
            Some(Token::Ident(_)) => {
                self.parse_port_num()?;
                return Err(self.unexpected("'-' after a service name in 'portrange'"));
            }
            // A single port is a range of one, as in libpcap.
            _ => {
                let port = self.parse_port_num()?;
                (port, port)
            }
        };
        // Services on different protocols leave the range on any.
        let service = lo_service.filter(|_| lo_service == hi_service);
        let proto = self.service_proto(start, proto, service)?;
        // libpcap swaps reversed bounds: `portrange 100-50` is `50-100`.
        let (lo, hi) = if lo > hi { (hi, lo) } else { (lo, hi) };
        Ok(Primitive::PortRange { lo, hi, dir, proto })
    }

    // ── relations: arith op arith ────────────────────────────────────────────

    /// Parse a comparison, with the checks in front that the fields in it are
    /// there (#131): `tcp[13] = 2` parses as
    /// `ip proto 6 and ip[6:2] & 0x1fff = 0 and tcp[13] = 2`.
    ///
    /// `close` is asked about a `)` after the left side: see
    /// [`Self::parse_arith`].
    fn parse_relation(&mut self, close: impl FnMut() -> bool) -> Result<Expr> {
        let (left, mut checks) = self.parse_arith(close)?;
        let Some(op) = cmp_op(self.cur_tok()) else {
            return Err(self.unexpected("a comparison operator (=, !=, <, <=, >, >=)"));
        };
        self.advance();
        let (right, more) = self.parse_arith(|| false)?;
        add_checks(&mut checks, more);
        let relation = match (left.terms(), right.terms()) {
            (&[ArithTerm::Len], &[ArithTerm::Const(value)]) => Primitive::Len { op, value },
            _ => Primitive::Relation(Relation { left, op, right }),
        };
        Ok(all_of(checks, relation))
    }

    /// Parse an arithmetic expression. Returns it with what has to be checked
    /// of the packet first, for the fields in it.
    ///
    /// Operators wait for their right operand on an explicit stack, so nesting
    /// costs heap rather than call stack (#135). They leave it in the order
    /// that the terms of an [`Arith`] are in.
    ///
    /// `close` is asked about a `)` that matches no `(` in here. If it returns
    /// true, everything so far was in parentheses and the expression goes on.
    fn parse_arith(&mut self, mut close: impl FnMut() -> bool) -> Result<(Arith, Vec<Primitive>)> {
        let mut terms = Vec::new();
        let mut pending = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        loop {
            // One operand: `('(' | '-' | proto '[')* (number | 'len')`.
            loop {
                pending.push(match self.cur_tok() {
                    _ if self.peek_tok(1) == Some(&Token::LBracket) => self.parse_header()?,
                    Some(Token::LParen) => Pending::Paren,
                    Some(Token::Minus) => Pending::Neg,
                    _ => break,
                });
                self.advance();
                if pending.len() > MAX_PAREN_DEPTH {
                    return Err(self.err("arithmetic expression nested too deeply"));
                }
            }
            let number = match self.eat(&Token::Len) {
                true => None,
                false => Some(self.parse_u32()?),
            };
            terms.push(number.map_or(ArithTerm::Len, ArithTerm::Const));
            values.push(Value {
                constant: number,
                first: number,
                checks: Vec::new(),
            });
            // The operator after it, past any `)` and `]`.
            let op = loop {
                let op = arith_op(self.cur_tok());
                while let Some(last) = pending.last() {
                    if op.is_some_and(|op| !binds_first(last, op)) {
                        break;
                    }
                    let right = match last {
                        Pending::Paren | Pending::Index(..) => break,
                        _ => values.pop().expect("a right operand"),
                    };
                    let value = match *last {
                        Pending::Binary(op, pos) => {
                            let left = values.pop().expect("a left operand");
                            apply(&mut terms, op, left, right).map_err(|e| self.err_at(pos, e))?
                        }
                        _ => {
                            let constant = right.constant.map(u32::wrapping_neg);
                            match (constant, terms.last_mut()) {
                                (Some(n), Some(term)) => *term = ArithTerm::Const(n),
                                _ => terms.push(ArithTerm::Neg),
                            }
                            Value { constant, ..right }
                        }
                    };
                    values.push(value);
                    pending.pop();
                }
                if let Some(op) = op {
                    break op;
                }
                // At most a `(` or `proto[` is left on top.
                match pending.pop() {
                    Some(Pending::Index(layer, start, required)) => {
                        let size = self.parse_field_end()?;
                        let mut index = values.pop().expect("an offset");
                        add_checks(&mut index.checks, required);
                        let load = |offset| ByteLoad {
                            layer,
                            offset: start.wrapping_add(offset) as i32,
                            size,
                        };
                        match (index.constant, terms.last_mut()) {
                            (Some(n), Some(term)) => *term = ArithTerm::Load(load(n)),
                            _ => terms.push(ArithTerm::LoadAt(load(0))),
                        }
                        values.push(Value {
                            constant: None,
                            ..index
                        });
                    }
                    Some(_) => self.expect(&Token::RParen, "')'")?,
                    None if self.cur_tok() == Some(&Token::RParen) && close() => {
                        self.advance();
                    }
                    None => {
                        let value = values.pop().expect("the result");
                        return Ok((Arith(terms), value.checks));
                    }
                }
            };
            pending.push(Pending::Binary(op, self.pos));
            self.advance();
        }
    }

    /// Consume the protocol name of `proto[offset:size]`, for the [`Pending`]
    /// that waits for the rest: with what libpcap requires of a packet for it
    /// to have that field.
    fn parse_header(&mut self) -> Result<Pending> {
        let net = |proto| (0, vec![Primitive::Proto(proto)]);
        let (start, required) = match self.advance() {
            Some(Token::Ether) => return Ok(Pending::Index(Layer::Raw, 0, vec![])),
            Some(Token::Ip) => net(Proto::Ip),
            Some(Token::Ip6) => net(Proto::Ip6),
            Some(Token::Arp) => net(Proto::Arp),
            Some(Token::Rarp) => net(Proto::Rarp),
            // Not the others, as in libpcap.
            Some(Token::LinkProto(name))
                if matches!(
                    &**name,
                    "atalk" | "decnet" | "lat" | "mopdl" | "moprc" | "sca"
                ) =>
            {
                let ethertype = ethertype_by_name(name).expect("an EtherType");
                (0, vec![Primitive::EtherProto(ethertype)])
            }
            // Right after the IPv6 header. Unlike `icmp6` on its own, this does
            // not look through a fragment header.
            Some(Token::Icmp6) => {
                let is_icmp6 = header_eq(6, AccessSize::Byte, None, 58);
                (40, vec![Primitive::Proto(Proto::Ip6), is_icmp6])
            }
            transport => {
                let proto = match transport {
                    Some(Token::Icmp) => Proto::Icmp,
                    Some(Token::Igmp) => Proto::Igmp,
                    Some(Token::Tcp) => Proto::Num(6),
                    Some(Token::Igrp) => Proto::Num(9),
                    Some(Token::Udp) => Proto::Num(17),
                    Some(Token::Pim) => Proto::Num(103),
                    Some(Token::Vrrp) => Proto::Num(112),
                    Some(Token::Sctp) => Proto::Num(132),
                    // `ah[0]`, `esp[0]`, ...
                    _ => return Err(self.err_at(self.pos - 1, "unsupported index operation")),
                };
                // IPv4 only, and later fragments have no transport header.
                let not_fragment = header_eq(6, AccessSize::Half, Some(0x1fff), 0);
                let required = vec![Primitive::Proto(proto), not_fragment];
                return Ok(Pending::Index(Layer::Trans, 0, required));
            }
        };
        Ok(Pending::Index(Layer::Net, start, required))
    }

    /// Consume the `]` or `:size]` after an offset.
    fn parse_field_end(&mut self) -> Result<AccessSize> {
        let size = if self.eat(&Token::Colon) {
            let size = match self.cur_tok() {
                Some(Token::Num(1)) => AccessSize::Byte,
                Some(Token::Num(2)) => AccessSize::Half,
                Some(Token::Num(4)) => AccessSize::Word,
                _ => return Err(self.unexpected("a size of 1, 2 or 4 bytes after ':'")),
            };
            self.advance();
            size
        } else {
            AccessSize::Byte
        };
        self.expect(&Token::RBracket, "']'")?;
        Ok(size)
    }

    // ── token helpers ────────────────────────────────────────────────────────

    fn parse_ip(&mut self) -> Result<IpAddr> {
        let addr = match self.cur_tok() {
            Some(Token::Ipv4(octs, _)) => IpAddr::V4(std::net::Ipv4Addr::from(*octs)),
            Some(Token::Ipv6(a)) => IpAddr::V6(*a),
            // A bare integer is the 32-bit address: `host 10` is 0.0.0.10.
            Some(Token::Num(_)) => return Ok(IpAddr::V4(self.parse_u32()?.into())),
            _ => return Err(self.unexpected("an IP address")),
        };
        self.advance();
        Ok(addr)
    }

    fn parse_mac(&mut self) -> Result<MacAddr> {
        let Some(&Token::Mac(mac)) = self.cur_tok() else {
            return Err(self.unexpected("a MAC address (xx:xx:xx:xx:xx:xx)"));
        };
        self.advance();
        Ok(MacAddr(mac))
    }

    /// The operand of `ether proto`: a number, a name or, unlike in libpcap, a
    /// keyword without a `\`.
    fn parse_ethertype(&mut self) -> Result<u16> {
        let ethertype = match self.cur_tok() {
            Some(Token::Ip) => 0x0800,
            Some(Token::Ip6) => 0x86dd,
            Some(Token::Arp) => 0x0806,
            Some(Token::Rarp) => 0x8035,
            Some(Token::Ident(name) | Token::LinkProto(name)) => ethertype_by_name(name)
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
            Some(Token::LinkProto(name)) if name == "isis" => 124,
            _ => return self.parse_proto_id(),
        };
        self.advance();
        Ok(n)
    }

    /// The operand of `iso proto`: as for `ether proto`.
    fn parse_iso_proto(&mut self) -> Result<u8> {
        let Some(Token::Ident(name) | Token::LinkProto(name)) = self.cur_tok() else {
            return self.parse_num("OSI protocol number", u8::MAX);
        };
        let n = iso_proto_by_name(name)
            .ok_or_else(|| self.err(format!("unknown iso proto '{name}'")))?;
        self.advance();
        Ok(n)
    }

    /// Fail if `name`, the current keyword, is followed by `proto`: only `iso`
    /// goes before that. `check_proto` rejects `stp host X`.
    fn reject_before_proto(&self, name: &str) -> Result<()> {
        use Token::*;
        if let Some(Proto | Protochain) = self.peek_tok(1) {
            return Err(self.err(format!("'{name}' cannot qualify a protocol")));
        }
        Ok(())
    }

    /// The operand of `proto`: a number or a name.
    fn parse_proto_id(&mut self) -> Result<u8> {
        let name = match self.cur_tok() {
            Some(Token::Ident(name)) => name,
            Some(Token::LinkProto(name)) if ip_proto_by_name(name).is_some() => {
                return Err(self.err(format!(
                    "'{name}' is a keyword; write '\\{name}' for the IP protocol"
                )));
            }
            _ => return self.parse_num("IP protocol number", u8::MAX),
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
            _ => return Err(self.unexpected(what)),
        };
        self.advance();
        self.bounded(what, n, max)
    }

    /// `n` as a `T`, or an error if it is over `max`.
    fn bounded<T>(&self, what: &str, n: u64, max: T) -> Result<T>
    where
        T: TryFrom<u64> + PartialOrd + std::fmt::Display,
    {
        match T::try_from(n) {
            Ok(v) if v <= max => Ok(v),
            // libpcap's wording for `vlan`, `mpls` and `pppoes`.
            _ => Err(self.err_at(
                self.pos - 1,
                format!("{what} {n} greater than maximum {max}"),
            )),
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

    /// [`Self::parse_optional_num`], where as in libpcap the number may be in
    /// parentheses: `vlan (5)`. Nothing else may, so a `(` has to start one.
    fn parse_optional_pnum<T>(&mut self, what: &str, max: T) -> Result<Option<T>>
    where
        T: TryFrom<u64> + PartialOrd + std::fmt::Display,
    {
        let start = self.pos;
        while self.eat(&Token::LParen) {}
        let parens = self.pos - start;
        if parens == 0 {
            return self.parse_optional_num(what, max);
        }
        let n = self.parse_num(what, max)?;
        for _ in 0..parens {
            self.expect(&Token::RParen, "')'")?;
        }
        Ok(Some(n))
    }

    fn parse_u32(&mut self) -> Result<u32> {
        self.parse_num("number", u32::MAX)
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

    /// One end of a `portrange`. As in libpcap, a leading `0` does not make it
    /// octal. Hex is an extension.
    fn range_bound(&self, word: &str) -> Result<(u16, Option<Proto>)> {
        if !word.starts_with(|c: char| c.is_ascii_digit()) {
            return self.service(word);
        }
        let n = parse_int(word, 10, 0)
            .map_err(|_| self.err(format!("invalid port number '{word}'")))?;
        Ok((self.bounded("port number", n, u16::MAX)?, None))
    }

    /// The port of a service, and its protocol if it has only one.
    fn service(&self, name: &str) -> Result<(u16, Option<Proto>)> {
        services::lookup(name).ok_or_else(|| self.err(format!("unknown port '{name}'")))
    }

    /// The protocol of a port primitive: the one written, else the service's.
    /// It is an error if they differ, as in `udp port http`; `start` is where
    /// the port is.
    fn service_proto(
        &self,
        start: usize,
        written: Option<Proto>,
        service: Option<Proto>,
    ) -> Result<Option<Proto>> {
        match (written, service) {
            (Some(w), Some(s)) if w != s => {
                let msg = format!("the port is a {s:?} service, not {w:?}");
                Err(self.err_at(start, msg.to_lowercase()))
            }
            _ => Ok(written.or(service)),
        }
    }
}

/// What a DECnet packet with address `addr` looks like.
///
/// After a 2-byte length its routing header starts, maybe with a padding byte
/// (0x81) in front. The low 3 bits of the flags in its first byte tell the short
/// format from the long one, which have the addresses at different offsets, in
/// little-endian order. The order of the tests is libpcap's: it decides the
/// verdict on a truncated packet.
fn decnet_addr(addr: u16, dir: Dir) -> Expr {
    let addr = addr.swap_bytes().into();
    // Where the address is, from the flags on.
    let at = |short: i32, long: i32| {
        let formats = [(0x02, short), (0x06, long)];
        any_of(formats.into_iter().flat_map(|(format, offset)| {
            let flags = header_eq(2, AccessSize::Byte, Some(0x07), format);
            let padded = header_eq(2, AccessSize::Half, Some(0xff07), 0x8100 | format);
            [(flags, 2 + offset), (padded, 3 + offset)].map(|(check, offset)| {
                let matches = header_eq(offset, AccessSize::Half, None, addr);
                all_of(vec![check], matches)
            })
        }))
    };
    let (src, dst) = (|| at(3, 15), || at(1, 7));
    match dir {
        Dir::Src => src(),
        Dir::Dst => dst(),
        Dir::SrcOrDst => any_of([src(), dst()]),
        Dir::SrcAndDst => Expr::And(Box::new(src()), Box::new(dst())),
    }
}

/// The `ether proto` numbers libpcap 1.10.3 has names for: EtherTypes and, up to
/// 1500, LLC SAPs.
fn ethertype_by_name(name: &str) -> Option<u16> {
    Some(match name {
        "ip" => 0x0800,
        "ip6" => 0x86dd,
        "arp" => 0x0806,
        "rarp" => 0x8035,
        "aarp" => 0x80f3,
        "atalk" => 0x809b,
        "decnet" => DECNET,
        "ipx" => 0xe0,
        "iso" => 0xfe,
        "lat" => 0x6004,
        "loopback" => 0x9000,
        "mopdl" => 0x6001,
        "moprc" => 0x6002,
        "netbeui" => 0xf0,
        "sca" => 0x6007,
        "stp" => 0x42,
        _ => return None,
    })
}

/// The OSI network-layer protocols (NLPIDs) libpcap has names for.
fn iso_proto_by_name(name: &str) -> Option<u8> {
    Some(match name {
        "clnp" => 0x81,
        "esis" | "es-is" => 0x82,
        "isis" | "is-is" => ISIS,
        _ => return None,
    })
}

/// The IS-IS PDU types that a keyword stands for. 17 is a point-to-point hello,
/// which can be for either level.
fn isis_types_by_name(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "l1" => &[15, 17, 18, 24, 26],
        "l2" => &[16, 17, 20, 25, 27],
        "iih" => &[15, 16, 17],
        "lsp" => &[18, 20],
        "snp" => &[24, 25, 26, 27],
        "csnp" => &[24, 25],
        "psnp" => &[26, 27],
        _ => return None,
    })
}

/// The LLC types libpcap has names for, in any case: a mask for the control byte
/// and its value under that. The mask leaves out the poll/final bit.
fn llc_type_by_name(name: &str) -> Option<(u32, u32)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "i" => (0x01, 0x00),
        "s" => (0x03, 0x01),
        "u" => (0x03, 0x03),
        "rr" => (0x0f, 0x01),
        "rnr" => (0x0f, 0x05),
        "rej" => (0x0f, 0x09),
        "ui" => (0xef, 0x03),
        "ua" => (0xef, 0x63),
        "disc" => (0xef, 0x43),
        "dm" => (0xef, 0x0f),
        "sabme" => (0xef, 0x6f),
        "test" => (0xef, 0xe3),
        "xid" => (0xef, 0xaf),
        "frmr" => (0xef, 0x87),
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
