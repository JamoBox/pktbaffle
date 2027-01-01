//! Tokenizer for libpcap-style filter expressions.

use crate::error::{Error, Result};

/// A single token produced by [`lex`].
///
/// Variants map directly to keywords, operators, punctuation, and literals in
/// the libpcap filter grammar. The grouping comments below match the grammar
/// sections where each token appears.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // ── logical operators ────────────────────────────────────────────────────
    And,
    Or,
    Not,

    // ── direction qualifiers ─────────────────────────────────────────────────
    Src,
    Dst,

    // ── address-type qualifiers ──────────────────────────────────────────────
    Host,
    Net,
    Port,
    PortRange,

    // ── link-layer keywords ──────────────────────────────────────────────────
    Ether,
    Broadcast,
    Multicast,

    // ── protocol primitives ──────────────────────────────────────────────────
    Ip,
    Ip6,
    Arp,
    Rarp,
    Tcp,
    Udp,
    Icmp,
    Icmp6,
    Igmp,
    Sctp,
    Proto,

    // ── additional IP protocol keywords ─────────────────────────────────────
    Ah,   // Authentication Header (proto 51)
    Esp,  // Encapsulating Security Payload (proto 50)
    Pim,  // Protocol Independent Multicast (proto 103)
    Igrp, // IGRP (proto 9)
    Vrrp, // VRRP and CARP, which share proto 112

    // ── protocols of the link-layer header ───────────────────────────────────
    /// `stp`, `ipx`, `isis`, ...: one keyword for each protocol that is neither
    /// IP nor ARP, and `l1`, `csnp`, ... for the kinds of IS-IS packets.
    LinkProto(String),
    Llc,

    // ── protocol chain traversal ─────────────────────────────────────────────
    Protochain,

    // ── encapsulation primitives ─────────────────────────────────────────────
    Vlan,
    Mpls,
    Pppoed,
    Pppoes,
    Geneve,

    // ── direction primitives ─────────────────────────────────────────────────
    Inbound,
    Outbound,

    // ── length keyword ────────────────────────────────────────────────────────
    Len,

    // ── net mask keyword ─────────────────────────────────────────────────────
    Mask,

    // ── gateway ──────────────────────────────────────────────────────────────
    Gateway,

    // ── size comparisons ─────────────────────────────────────────────────────
    Less,
    Greater,

    // ── punctuation ──────────────────────────────────────────────────────────
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Minus,

    // ── arithmetic / bitwise operators ──────────────────────────────────────
    Plus,
    Star,
    Slash,
    Percent,
    Pipe,
    Caret,
    Shl,
    Shr,

    // ── comparison operators ─────────────────────────────────────────────────
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Amp,
    Bang,

    // ── literals ─────────────────────────────────────────────────────────────
    Num(u64),
    /// A dotted address zero-padded to four octets, and how many octets were
    /// written (2-4): libpcap's mask for an un-prefixed `host`/`net` is 8 bits
    /// per octet written.
    Ipv4([u8; 4], u8),
    /// Two numbers with a dot that are no short IPv4 address, because one is
    /// over 255: `10.1023` can be a DECnet address.
    Dotted(u16, u16),
    Ipv6(std::net::Ipv6Addr),
    Mac([u8; 6]),
    /// A word that is no keyword, or any word written with a `\` before it.
    Ident(String),
}

/// A [`Token`] together with its byte offset in the source string.
#[derive(Debug, Clone)]
pub struct Spanned {
    /// The token value.
    pub token: Token,
    /// Byte offset of this token's first character in the original input.
    /// Used by the parser to say where a prefix length is missing (the lexer
    /// is a private module since 0.2.0, so the field is not public API).
    pub offset: usize,
}

/// Tokenise a libpcap filter expression string.
///
/// Returns a vector of [`Spanned`] tokens on success. The tokens can be
/// passed directly to [`crate::parser::parse`] to build an AST.
///
/// # Errors
///
/// Returns [`crate::Error::LexError`] if the input contains a character that
/// is not part of the filter grammar, and [`crate::Error::ParseError`] naming
/// the literal if a number is malformed (`08`, `0x`, or over 32 bits).
///
/// # Example
///
/// ```ignore
/// // Internal module (private since 0.2.0); illustrative only.
/// let tokens = lex("tcp port 80").unwrap();
/// assert_eq!(tokens[0].token, Token::Tcp);
/// assert_eq!(tokens[0].offset, 0);
/// assert_eq!(tokens[1].token, Token::Port);
/// ```
pub fn lex(src: &str) -> Result<Vec<Spanned>> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0;
    let mut tokens: Vec<Spanned> = Vec::new();

    macro_rules! push {
        ($tok:expr) => {
            tokens.push(Spanned {
                token: $tok,
                offset: pos,
            })
        };
    }

    while pos < len {
        if matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
            continue;
        }

        // ── two-character operators first ────────────────────────────────────
        if pos + 1 < len {
            match (bytes[pos], bytes[pos + 1]) {
                // libpcap's scanner returns `=` for `==`.
                (b'=', b'=') => {
                    push!(Token::Eq);
                    pos += 2;
                    continue;
                }
                (b'!', b'=') => {
                    push!(Token::Ne);
                    pos += 2;
                    continue;
                }
                (b'<', b'=') => {
                    push!(Token::Le);
                    pos += 2;
                    continue;
                }
                (b'>', b'=') => {
                    push!(Token::Ge);
                    pos += 2;
                    continue;
                }
                (b'&', b'&') => {
                    push!(Token::And);
                    pos += 2;
                    continue;
                }
                (b'|', b'|') => {
                    push!(Token::Or);
                    pos += 2;
                    continue;
                }
                (b'<', b'<') => {
                    push!(Token::Shl);
                    pos += 2;
                    continue;
                }
                (b'>', b'>') => {
                    push!(Token::Shr);
                    pos += 2;
                    continue;
                }
                _ => {}
            }
        }

        // ── single-character tokens ──────────────────────────────────────────
        match bytes[pos] {
            b'(' => {
                push!(Token::LParen);
                pos += 1;
                continue;
            }
            b')' => {
                push!(Token::RParen);
                pos += 1;
                continue;
            }
            b'[' => {
                push!(Token::LBracket);
                pos += 1;
                continue;
            }
            b']' => {
                push!(Token::RBracket);
                pos += 1;
                continue;
            }
            b':' => {
                // A leading `::` may begin an IPv6 address (e.g. `::1`, `::ffff:192.0.2.1`).
                if pos + 1 < len && bytes[pos + 1] == b':' {
                    let start = pos;
                    let mut tmp = pos;
                    while tmp < len
                        && (bytes[tmp].is_ascii_hexdigit()
                            || bytes[tmp] == b':'
                            || bytes[tmp] == b'.')
                    {
                        tmp += 1;
                    }
                    let candidate = &src[start..tmp];
                    if let Ok(addr) = candidate.parse::<std::net::Ipv6Addr>() {
                        tokens.push(Spanned {
                            token: Token::Ipv6(addr),
                            offset: start,
                        });
                        pos = tmp;
                        continue;
                    }
                }
                push!(Token::Colon);
                pos += 1;
                continue;
            }
            b'-' => {
                push!(Token::Minus);
                pos += 1;
                continue;
            }
            b'+' => {
                push!(Token::Plus);
                pos += 1;
                continue;
            }
            b'*' => {
                push!(Token::Star);
                pos += 1;
                continue;
            }
            b'/' => {
                push!(Token::Slash);
                pos += 1;
                continue;
            }
            b'%' => {
                push!(Token::Percent);
                pos += 1;
                continue;
            }
            b'|' => {
                push!(Token::Pipe);
                pos += 1;
                continue;
            }
            b'^' => {
                push!(Token::Caret);
                pos += 1;
                continue;
            }
            b'&' => {
                push!(Token::Amp);
                pos += 1;
                continue;
            }
            b'!' => {
                push!(Token::Bang);
                pos += 1;
                continue;
            }
            b'=' => {
                push!(Token::Eq);
                pos += 1;
                continue;
            }
            b'<' => {
                push!(Token::Lt);
                pos += 1;
                continue;
            }
            b'>' => {
                push!(Token::Gt);
                pos += 1;
                continue;
            }
            _ => {}
        }

        // ── hex literals 0x… ─────────────────────────────────────────────────
        if bytes[pos] == b'0' && pos + 1 < len && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X')
        {
            let start = pos;
            pos += 2;
            while pos < len && bytes[pos].is_ascii_hexdigit() {
                pos += 1;
            }
            let n = parse_int(&src[start..pos], start)?;
            tokens.push(Spanned {
                token: Token::Num(n),
                offset: start,
            });
            continue;
        }

        // ── numeric / IPv4 / MAC starts with a digit ─────────────────────────
        if bytes[pos].is_ascii_digit() {
            let start = pos;
            // Consume alphanumeric and dots, but NOT colons.  A colon after a
            // number is usually the range separator in byte-access syntax
            // (e.g. tcp[0:2]) and must not be greedily consumed here.
            while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'.') {
                pos += 1;
            }
            // Digit-starting MACs (e.g. 00:11:22:33:44:55) still need colon
            // support.  Speculatively extend when followed by exactly five
            // ":XX" segments and the whole thing parses as a MAC.
            if pos < len && bytes[pos] == b':' {
                let mut tmp = pos;
                let mut ok = true;
                for _ in 0..5 {
                    if tmp >= len || bytes[tmp] != b':' {
                        ok = false;
                        break;
                    }
                    tmp += 1;
                    let seg_start = tmp;
                    while tmp < len && bytes[tmp].is_ascii_hexdigit() {
                        tmp += 1;
                    }
                    if tmp == seg_start || tmp - seg_start > 2 {
                        ok = false;
                        break;
                    }
                }
                // If another ':' follows the 6th group, there are more segments —
                // this is a full-form IPv6 address, not a MAC.
                if ok && tmp < len && bytes[tmp] == b':' {
                    ok = false;
                }
                if ok {
                    if let Some(mac) = parse_mac(&src[start..tmp]) {
                        tokens.push(Spanned {
                            token: Token::Mac(mac),
                            offset: start,
                        });
                        pos = tmp;
                        continue;
                    }
                }
            }
            // Digit-first IPv6 (e.g. 2001:db8::1): MAC detection above didn't
            // match, but a trailing ':' may still begin an IPv6 address.
            // Speculatively extend through hex digits, colons and dots (an
            // embedded IPv4 tail, as in `64:ff9b::192.0.2.1`); commit only when
            // the candidate contains '::' or two or more colons.
            if pos < len && bytes[pos] == b':' {
                let mut tmp = pos;
                while tmp < len
                    && (bytes[tmp].is_ascii_hexdigit() || bytes[tmp] == b':' || bytes[tmp] == b'.')
                {
                    tmp += 1;
                }
                let candidate = &src[start..tmp];
                if looks_like_ipv6(candidate) {
                    if let Ok(addr) = candidate.parse::<std::net::Ipv6Addr>() {
                        tokens.push(Spanned {
                            token: Token::Ipv6(addr),
                            offset: start,
                        });
                        pos = tmp;
                        continue;
                    }
                }
            }
            let raw = &src[start..pos];
            let tok = parse_numlike(raw, start)?;
            tokens.push(Spanned {
                token: tok,
                offset: start,
            });
            continue;
        }

        // ── identifiers / keywords / IPv6 ────────────────────────────────────
        if bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_' {
            let start = pos;
            while pos < len
                && (bytes[pos].is_ascii_alphanumeric()
                    || bytes[pos] == b'_'
                    || bytes[pos] == b':'   // IPv6 and MACs
                    || bytes[pos] == b'.'   // IPv4-mapped
                    // Hyphen followed by alpha: allows tcp-syn, icmp-echo, etc.
                    || (bytes[pos] == b'-'
                        && pos + 1 < len
                        && bytes[pos + 1].is_ascii_alphabetic()))
            {
                pos += 1;
            }
            let word = &src[start..pos];

            // IPv6 contains "::" or 2+ colons.
            if looks_like_ipv6(word) {
                if let Ok(addr) = word.parse::<std::net::Ipv6Addr>() {
                    tokens.push(Spanned {
                        token: Token::Ipv6(addr),
                        offset: start,
                    });
                    continue;
                }
            }
            // MAC: exactly five colons, all hex digits between them.
            if looks_like_mac(word) {
                if let Some(mac) = parse_mac(word) {
                    tokens.push(Spanned {
                        token: Token::Mac(mac),
                        offset: start,
                    });
                    continue;
                }
            }

            // Neither, so a `:` is a separator, as in `tcp[tcpflags:1]` (#166).
            let word = word.split(':').next().unwrap_or(word);
            pos = start + word.len();
            tokens.push(Spanned {
                token: keyword_or_ident(word),
                offset: start,
            });
            continue;
        }

        // ── `\name`: a name, even if it is a keyword ─────────────────────────
        if bytes[pos] == b'\\' {
            // libpcap's scanner ends it only here, so `\tcp&&udp` is one name.
            let rest = &src[pos + 1..];
            let word = rest.split([' ', '!', '(', ')', '\n', '\t']).next();
            if let Some(word) = word.filter(|w| !w.is_empty()) {
                push!(Token::Ident(word.to_string()));
                pos += 1 + word.len();
                continue;
            }
        }

        return Err(Error::LexError {
            offset: pos,
            ch: src[pos..].chars().next().unwrap_or('?'),
        });
    }

    Ok(tokens)
}

fn looks_like_ipv6(s: &str) -> bool {
    s.contains("::") || s.bytes().filter(|&b| b == b':').take(2).count() >= 2
}

fn looks_like_mac(s: &str) -> bool {
    s.bytes().filter(|&b| b == b':').take(6).count() == 5
}

fn parse_numlike(raw: &str, offset: usize) -> Result<Token> {
    // IPv4 (contains a dot): up to four decimal octets, leading zeros allowed
    // (`010` is 10, as in libpcap). Fewer than four are zero-padded; the token
    // keeps how many were written, which sets the mask of a bare `host`/`net`.
    if let Some((area, node)) = raw.split_once('.') {
        if let (Ok(area), Ok(node)) = (area.parse(), node.parse()) {
            if area > 255 || node > 255 {
                return Ok(Token::Dotted(area, node));
            }
        }
        let mut octets = [0u8; 4];
        let mut parts = 0;
        for (i, p) in raw.split('.').enumerate() {
            match (octets.get_mut(i), p.parse::<u8>()) {
                (Some(o), Ok(n)) => {
                    *o = n;
                    parts = i as u8 + 1;
                }
                _ => {
                    return Err(Error::ParseError {
                        message: format!("invalid IPv4 address '{raw}' at offset {offset}"),
                    })
                }
            }
        }
        return Ok(Token::Ipv4(octets, parts));
    }
    // IPv6 (contains "::" or two or more colons)
    if looks_like_ipv6(raw) {
        if let Ok(addr) = raw.parse::<std::net::Ipv6Addr>() {
            return Ok(Token::Ipv6(addr));
        }
    }
    // MAC (five colons)
    if looks_like_mac(raw) {
        if let Some(mac) = parse_mac(raw) {
            return Ok(Token::Mac(mac));
        }
    }
    parse_int(raw, offset).map(Token::Num)
}

/// Parse an integer literal the way libpcap's scanner does: `0x`/`0X` hex, a
/// leading `0` octal (so `08` is an error), otherwise decimal, at most 32 bits.
fn parse_int(raw: &str, offset: usize) -> Result<u64> {
    let (digits, radix) = if let Some(hex) = raw.strip_prefix("0x").or(raw.strip_prefix("0X")) {
        (hex, 16)
    } else if let Some(oct) = raw.strip_prefix('0').filter(|o| !o.is_empty()) {
        (oct, 8)
    } else {
        (raw, 10)
    };
    let invalid = |why: &str| Error::ParseError {
        message: format!("invalid number '{raw}' at offset {offset}: {why}"),
    };
    if digits.is_empty() {
        return Err(invalid("expected digits"));
    }
    let mut n = 0u64;
    for c in digits.chars() {
        let d = c.to_digit(radix).ok_or_else(|| {
            invalid(if radix == 8 && c.is_ascii_digit() {
                "contains non-octal digit"
            } else {
                "contains invalid digit"
            })
        })?;
        n = n * u64::from(radix) + u64::from(d);
        if n > u64::from(u32::MAX) {
            return Err(invalid("overflows 32 bits"));
        }
    }
    Ok(n)
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

fn keyword_or_ident(s: &str) -> Token {
    match s {
        "and" => Token::And,
        "or" => Token::Or,
        "not" => Token::Not,
        "src" => Token::Src,
        "dst" => Token::Dst,
        "host" => Token::Host,
        "net" => Token::Net,
        "port" => Token::Port,
        "portrange" => Token::PortRange,
        "ether" | "link" | "ppp" | "slip" | "fddi" | "tr" | "wlan" => Token::Ether,
        "broadcast" => Token::Broadcast,
        "multicast" => Token::Multicast,
        "ip" => Token::Ip,
        "ip6" => Token::Ip6,
        "arp" => Token::Arp,
        "rarp" => Token::Rarp,
        "tcp" => Token::Tcp,
        "udp" => Token::Udp,
        "icmp" => Token::Icmp,
        "icmp6" => Token::Icmp6,
        "igmp" => Token::Igmp,
        "sctp" => Token::Sctp,
        "proto" => Token::Proto,
        "less" => Token::Less,
        "greater" => Token::Greater,
        // Additional IP protocol keywords
        "ah" => Token::Ah,
        "esp" => Token::Esp,
        "pim" => Token::Pim,
        "igrp" => Token::Igrp,
        "vrrp" | "carp" => Token::Vrrp,
        // Protocols of the link-layer header
        "aarp" | "atalk" | "clnp" | "decnet" | "es-is" | "esis" | "ipx" | "is-is" | "isis"
        | "iso" | "lat" | "mopdl" | "moprc" | "netbeui" | "sca" | "stp" | "l1" | "l2" | "iih"
        | "lsp" | "snp" | "csnp" | "psnp" => Token::LinkProto(s.to_string()),
        "llc" => Token::Llc,
        // Encapsulation
        "vlan" => Token::Vlan,
        "mpls" => Token::Mpls,
        "pppoed" => Token::Pppoed,
        "pppoes" => Token::Pppoes,
        "geneve" => Token::Geneve,
        "protochain" => Token::Protochain,
        // Direction
        "inbound" => Token::Inbound,
        "outbound" => Token::Outbound,
        // Length
        "len" => Token::Len,
        // Net mask
        "mask" => Token::Mask,
        // Gateway
        "gateway" => Token::Gateway,
        // ── Named integer constants (used as offsets or mask values) ─────────
        // TCP header field offsets
        "tcpflags" => Token::Num(13),
        // ICMP/ICMPv6 header field offsets
        "icmptype" => Token::Num(0),
        "icmpcode" => Token::Num(1),
        "icmp6type" => Token::Num(0),
        "icmp6code" => Token::Num(1),
        // TCP flag bit values
        "tcp-fin" => Token::Num(0x01),
        "tcp-syn" => Token::Num(0x02),
        "tcp-rst" => Token::Num(0x04),
        "tcp-push" => Token::Num(0x08),
        "tcp-ack" => Token::Num(0x10),
        "tcp-urg" => Token::Num(0x20),
        "tcp-ece" => Token::Num(0x40),
        "tcp-cwr" => Token::Num(0x80),
        // ICMP type values
        "icmp-echoreply" => Token::Num(0),
        "icmp-unreach" => Token::Num(3),
        "icmp-sourcequench" => Token::Num(4),
        "icmp-redirect" => Token::Num(5),
        "icmp-echo" => Token::Num(8),
        "icmp-routeradvert" => Token::Num(9),
        "icmp-routersolicit" => Token::Num(10),
        "icmp-timxceed" => Token::Num(11),
        "icmp-paramprob" => Token::Num(12),
        "icmp-tstamp" => Token::Num(13),
        "icmp-tstampreply" => Token::Num(14),
        "icmp-ireq" => Token::Num(15),
        "icmp-ireqreply" => Token::Num(16),
        "icmp-maskreq" => Token::Num(17),
        "icmp-maskreply" => Token::Num(18),
        // ICMPv6 type values
        "icmp6-destinationunreach" => Token::Num(1),
        "icmp6-packettoobig" => Token::Num(2),
        "icmp6-timeexceeded" => Token::Num(3),
        "icmp6-parameterproblem" => Token::Num(4),
        "icmp6-echo" => Token::Num(128),
        "icmp6-echoreply" => Token::Num(129),
        "icmp6-multicastlistenerquery" => Token::Num(130),
        "icmp6-multicastlistenerreportv1" => Token::Num(131),
        "icmp6-multicastlistenerdone" => Token::Num(132),
        "icmp6-routersolicit" => Token::Num(133),
        "icmp6-routeradvert" => Token::Num(134),
        "icmp6-neighborsolicit" => Token::Num(135),
        "icmp6-neighboradvert" => Token::Num(136),
        "icmp6-redirect" => Token::Num(137),
        "icmp6-routerrenum" => Token::Num(138),
        "icmp6-nodeinformationquery" => Token::Num(139),
        "icmp6-nodeinformationresponse" => Token::Num(140),
        "icmp6-ineighbordiscoverysolicit" => Token::Num(141),
        "icmp6-ineighbordiscoveryadvert" => Token::Num(142),
        "icmp6-multicastlistenerreportv2" => Token::Num(143),
        "icmp6-homeagentdiscoveryrequest" => Token::Num(144),
        "icmp6-homeagentdiscoveryreply" => Token::Num(145),
        "icmp6-mobileprefixsolicit" => Token::Num(146),
        "icmp6-mobileprefixadvert" => Token::Num(147),
        "icmp6-certpathsolicit" => Token::Num(148),
        "icmp6-certpathadvert" => Token::Num(149),
        "icmp6-multicastrouteradvert" => Token::Num(151),
        "icmp6-multicastroutersolicit" => Token::Num(152),
        "icmp6-multicastrouterterm" => Token::Num(153),
        s => Token::Ident(s.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_feed_is_not_whitespace() {
        // libpcap 1.10.3 skips only space, tab, CR and LF.
        for src in ["tcp\x0cport 80", "\x0ctcp", "tcp\x0c"] {
            assert!(
                matches!(lex(src), Err(Error::LexError { ch: '\x0c', .. })),
                "{src:?}"
            );
        }
        for src in ["tcp\rport 80", "\ttcp\n"] {
            assert!(lex(src).is_ok(), "{src:?}");
        }
        assert!(matches!(
            lex("tcp\x0bport 80"),
            Err(Error::LexError { ch: '\x0b', .. })
        ));
    }

    #[test]
    fn double_equals_is_one_eq() {
        // As in libpcap 1.10.3's scanner.
        let toks = |s| -> Vec<Token> { lex(s).unwrap().into_iter().map(|t| t.token).collect() };
        assert_eq!(toks("=="), [Token::Eq]);
        assert_eq!(toks("= ="), [Token::Eq, Token::Eq]);
        assert_eq!(toks("==="), [Token::Eq, Token::Eq]);
        assert_eq!(toks("!=="), [Token::Ne, Token::Eq]);
        assert_eq!(toks("<=="), [Token::Le, Token::Eq]);
        assert_eq!(toks(">=="), [Token::Ge, Token::Eq]);
    }

    #[test]
    fn backslash_makes_any_word_a_name() {
        // Where the word ends is from libpcap 1.10.3's scanner.
        for (src, name, tokens) in [
            (r"\tcp", "tcp", 1),
            (r"\tcp and", "tcp", 2),
            ("\\tcp\tand", "tcp", 2),
            ("\\tcp\nand", "tcp", 2),
            (r"\tcp)", "tcp", 2),
            (r"\tcp!", "tcp", 2),
            (r"\tcp&&udp", "tcp&&udp", 1),
            (r"\\tcp", r"\tcp", 1),
            ("\\tcp\r", "tcp\r", 1),
            (r"\6", "6", 1),
            (r"\é", "é", 1),
        ] {
            let toks = lex(src).unwrap_or_else(|e| panic!("{src:?}: {e}"));
            assert_eq!(toks[0].token, Token::Ident(name.into()), "{src:?}");
            assert_eq!(toks.len(), tokens, "{src:?}");
        }
        assert_eq!(lex(r"proto \tcp").unwrap()[1].offset, 6);
        for src in ["\\", r"\ tcp", r"\(tcp)"] {
            assert!(
                matches!(
                    lex(src),
                    Err(Error::LexError {
                        offset: 0,
                        ch: '\\'
                    })
                ),
                "{src:?}"
            );
        }
    }

    #[test]
    fn link_layer_protocol_keywords() {
        let one = |src: &str| lex(src).unwrap().remove(0).token;
        assert_eq!(one("link"), Token::Ether);
        assert_eq!(one("carp"), Token::Vrrp);
        assert_eq!(one("llc"), Token::Llc);
        for word in ["stp", "is-is", "netbeui"] {
            assert_eq!(one(word), Token::LinkProto(word.into()));
            // Case matters, and a `\` makes it a name.
            let upper = word.to_uppercase();
            assert_eq!(one(&upper), Token::Ident(upper.clone()));
            assert_eq!(one(&format!("\\{word}")), Token::Ident(word.into()));
        }
        assert_eq!(one("iso-tsap"), Token::Ident("iso-tsap".into()));
    }

    #[test]
    fn single_tokens() {
        let v6 = |s: &str| Token::Ipv6(s.parse().unwrap());
        for (src, want) in [
            // 2001:db8::1 starts with a digit — the bug caused a LexError here.
            ("2001:db8::1", v6("2001:db8::1")),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", v6("2001:db8::1")),
            // fe80::1 starts with a letter; this path already worked before the fix.
            ("fe80::1", v6("fe80::1")),
            // 0:0:0:0:0:0:0:1 — first six groups look like a MAC but there are 8.
            ("0:0:0:0:0:0:0:1", v6("::1")),
            // 0:0:0:0:0:0:0:0 — all eight groups are zero.
            ("0:0:0:0:0:0:0:0", v6("::")),
            // A genuine 6-octet MAC must not be affected by the IPv6 fix.
            (
                "00:11:22:33:44:55",
                Token::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            ),
            ("::1", v6("::1")),
            ("::", v6("::")),
            ("::ffff:192.0.2.1", v6("::ffff:192.0.2.1")),
            // A bare `:` (not `::`) must still produce Token::Colon.
            (":", Token::Colon),
            ("+", Token::Plus),
            ("*", Token::Star),
            ("/", Token::Slash),
            ("%", Token::Percent),
            ("|", Token::Pipe),
            ("^", Token::Caret),
            ("<<", Token::Shl),
            (">>", Token::Shr),
            // `||` must still lex as Token::Or, not two Pipe tokens.
            ("||", Token::Or),
            // bare `<` must still produce Token::Lt
            ("<", Token::Lt),
            // bare `>` must still produce Token::Gt
            (">", Token::Gt),
        ] {
            let tokens: Vec<_> = lex(src)
                .unwrap_or_else(|e| panic!("{src:?}: {e}"))
                .into_iter()
                .map(|t| t.token)
                .collect();
            assert_eq!(tokens, [want], "{src:?}");
        }
    }

    #[test]
    fn colon_after_a_name_is_a_separator() {
        // #166. libpcap 1.10.3 lexes these the same way.
        let toks = |s| -> Vec<Token> { lex(s).unwrap().into_iter().map(|t| t.token).collect() };
        use Token::{Colon, Num};
        assert_eq!(toks("tcpflags:1"), [Num(13), Colon, Num(1)]);
        assert_eq!(toks("tcpflags: 1"), [Num(13), Colon, Num(1)]);
        assert_eq!(toks("tcp-fin:2"), [Num(1), Colon, Num(2)]);
        assert_eq!(toks("len:1"), [Token::Len, Colon, Num(1)]);
        assert_eq!(lex("tcpflags:1").unwrap()[2].offset, 9);
        for literal in ["fe80::1", "abcd:ef01::1", "aa:bb:cc:dd:ee:ff"] {
            assert_eq!(toks(literal).len(), 1, "{literal}");
        }
    }

    #[test]
    fn ipv6_in_host_filter() {
        // Digit-first IPv6 used inside a filter expression.
        let tokens = lex("host 2001:db8::1").unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].token, Token::Host);
        assert_eq!(tokens[1].token, Token::Ipv6("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn ipv6_leading_double_colon_in_host_filter() {
        let tokens = lex("host ::1").unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].token, Token::Host);
        assert_eq!(tokens[1].token, Token::Ipv6("::1".parse().unwrap()));
    }

    // ── Arithmetic / bitwise tokens (#32) ─────────────────────────────────────

    #[test]
    fn byte_access_subtract_lexes() {
        // ip[8]-1 < 64 must tokenise without a LexError
        let tokens = lex("ip[8]-1 < 64").unwrap();
        assert!(tokens.iter().any(|s| s.token == Token::Minus));
        assert!(tokens.iter().any(|s| s.token == Token::Lt));
    }

    #[test]
    fn byte_access_shl_lexes() {
        // tcp[0]<<2 = 8 must produce a Shl token
        let tokens = lex("tcp[0]<<2 = 8").unwrap();
        assert!(tokens.iter().any(|s| s.token == Token::Shl));
    }

    #[test]
    fn byte_access_or_lexes() {
        // tcp[13]|0x02 = 0x02 must produce a Pipe token
        let tokens = lex("tcp[13]|0x02 = 0x02").unwrap();
        assert!(tokens.iter().any(|s| s.token == Token::Pipe));
    }

    // ── looks_like_ipv6 / looks_like_mac helpers (#97) ───────────────────────

    #[test]
    fn looks_like_ipv6_basic() {
        assert!(looks_like_ipv6("2001:db8::1"));
        assert!(looks_like_ipv6("::1"));
        assert!(looks_like_ipv6("::"));
        assert!(looks_like_ipv6("a:b:c"));
        assert!(!looks_like_ipv6("a:b"));
        assert!(!looks_like_ipv6("abc"));
        assert!(!looks_like_ipv6(""));
    }

    #[test]
    fn looks_like_mac_basic() {
        assert!(looks_like_mac("aa:bb:cc:dd:ee:ff"));
        assert!(looks_like_mac("00:00:00:00:00:00"));
        assert!(!looks_like_mac("aa:bb:cc:dd:ee")); // only 4 colons
        assert!(!looks_like_mac("aa:bb:cc:dd:ee:ff:00")); // 6 colons
        assert!(!looks_like_mac(""));
        assert!(!looks_like_mac("no colons here"));
    }

    // ── Integer literals follow C syntax, like libpcap's scanner (#157) ──────
    // libpcap 1.10.3 (scanner.l `stou`): `0x` hex, a leading `0` octal, else
    // decimal; `08` is "number 08 contains non-octal digit"; over 32 bits is an
    // error. Expected values hand-derived from that source and issue #157.

    fn lex_num(src: &str) -> Result<u64> {
        match lex(src)?.as_slice() {
            [Spanned {
                token: Token::Num(n),
                ..
            }] => Ok(*n),
            t => panic!("{src:?} lexed to {t:?}, not a single number"),
        }
    }

    #[test]
    fn leading_zero_is_octal() {
        for (src, want) in [
            ("010", 8),
            ("0100", 64),
            ("017", 15),
            ("0777", 511),
            ("00", 0),
            ("0", 0),
        ] {
            assert_eq!(lex_num(src).unwrap(), want, "{src}");
        }
    }

    #[test]
    fn decimal_and_hex_unchanged() {
        for (src, want) in [
            ("10", 10),
            ("100", 100),
            ("4294967295", 0xffff_ffff),
            ("0x10", 16),
            ("0X1f", 31),
            ("0xffffffff", 0xffff_ffff),
        ] {
            assert_eq!(lex_num(src).unwrap(), want, "{src}");
        }
    }

    #[test]
    fn non_octal_digit_or_overflow_is_rejected_naming_the_literal() {
        for src in [
            "08",
            "09",
            "0800",
            "019",
            "4294967296",
            "99999999999999999999",
            "0x100000000",
            "0x",
            "12abc",
        ] {
            let Err(Error::ParseError { message }) = lex(src) else {
                panic!("{src:?} must be rejected with a ParseError naming it");
            };
            assert!(message.contains(&format!("'{src}'")), "{src}: {message}");
        }
    }

    #[test]
    fn dotted_octets_stay_decimal() {
        // Only a lone integer is octal; `010` in a dotted quad is 10.
        let tokens = lex("10.010.0").unwrap();
        assert_eq!(tokens[0].token, Token::Ipv4([10, 10, 0, 0], 3));
    }

    #[test]
    fn cidr_prefix_length_is_a_c_integer() {
        for (src, want) in [
            ("10.0.0.0/010", 8),
            ("10.0.0.0/0x8", 8),
            ("2001:db8::/0x20", 32),
        ] {
            let tokens = lex(src).unwrap();
            assert_eq!(tokens[2].token, Token::Num(want), "{src}");
        }
        for src in ["10.0.0.0/08", "2001:db8::/09", "fe80::/08"] {
            assert!(lex(src).is_err(), "{src} must be rejected");
        }
    }

    // ── Dotted IPv4 octets are decimal, leading zeros allowed (#191) ─────────
    // libpcap 1.10.3 (nametoaddr.c `pcap_atoin`): each octet is plain decimal,
    // so `010.1.2.3` is 10.1.2.3. Hand-derived from issue #191.

    #[test]
    fn zero_padded_four_octet_addresses_lex() {
        for (src, want) in [
            ("010.1.2.3", [10, 1, 2, 3]),
            ("1.2.3.04", [1, 2, 3, 4]),
            ("192.168.001.001", [192, 168, 1, 1]),
            ("00.0.0.1", [0, 0, 0, 1]),
            ("255.255.255.000", [255, 255, 255, 0]),
        ] {
            let tokens = lex(src).unwrap();
            assert_eq!(tokens.len(), 1, "{src}");
            assert_eq!(tokens[0].token, Token::Ipv4(want, 4), "{src}");
        }
    }

    #[test]
    fn bad_dotted_addresses_are_rejected_naming_the_literal() {
        for src in [
            "10.256.0.1",
            "1.2.3.1000",
            "1.2.3.4.5",
            "1.2.3.",
            "1..2",
            "1.2.3.a",
        ] {
            let Err(Error::ParseError { message }) = lex(src) else {
                panic!("{src:?} must be rejected with a ParseError naming it");
            };
            assert!(message.contains(&format!("'{src}'")), "{src}: {message}");
        }
        // A leading `.` is not part of a number: it is the unexpected character.
        assert_eq!(
            lex(".1.2.3").unwrap_err(),
            Error::LexError { offset: 0, ch: '.' }
        );
        // Hex octets are not accepted: `0x0a` lexes as a number, then `.` is
        // not a token.
        assert!(lex("0x0a.0.0.1").is_err());
    }

    // ── `/` is always its own token (#194, #173) ─────────────────────────────
    // libpcap's grammar is `HID '/' NUM` / `HID6 '/' NUM`: the scanner emits `/`
    // as an ordinary token, so spacing around it is free and every address
    // spelling (including a leading `::`) takes a prefix the same way.

    #[test]
    fn slash_after_an_address_is_a_separate_token() {
        for (src, addr) in [
            ("10.0.0.0/8", Token::Ipv4([10, 0, 0, 0], 4)),
            ("10.0.0.0 / 8", Token::Ipv4([10, 0, 0, 0], 4)),
            ("10.0.0.0 /8", Token::Ipv4([10, 0, 0, 0], 4)),
            ("10.0.0.0/ 8", Token::Ipv4([10, 0, 0, 0], 4)),
            ("2001:db8::/32", Token::Ipv6("2001:db8::".parse().unwrap())),
            (
                "2001:db8:: / 32",
                Token::Ipv6("2001:db8::".parse().unwrap()),
            ),
            ("fe80::/32", Token::Ipv6("fe80::".parse().unwrap())),
            ("::/32", Token::Ipv6("::".parse().unwrap())),
            ("::1/32", Token::Ipv6("::1".parse().unwrap())),
            ("::ffff:0:0/32", Token::Ipv6("::ffff:0:0".parse().unwrap())),
            (
                "::ffff:1.2.3.4 / 32",
                Token::Ipv6("::ffff:1.2.3.4".parse().unwrap()),
            ),
        ] {
            let toks: Vec<_> = lex(src).unwrap().into_iter().map(|s| s.token).collect();
            let prefix = if src.contains("10.") { 8 } else { 32 };
            assert_eq!(toks, [addr, Token::Slash, Token::Num(prefix)], "{src}");
        }
    }

    #[test]
    fn slash_with_nothing_after_it_lexes() {
        // The parser, not the lexer, reports a missing prefix length (#210).
        let toks: Vec<_> = lex("10.0.0.0/")
            .unwrap()
            .into_iter()
            .map(|s| s.token)
            .collect();
        assert_eq!(toks, [Token::Ipv4([10, 0, 0, 0], 4), Token::Slash]);
    }

    // ── Dotted IPv4 tokens remember how many octets were written (#158) ──────
    // libpcap derives the mask of an un-prefixed `host`/`net` from that count
    // (8 bits per octet), so `10.0` and `10.0.0.0` differ even though both
    // zero-pad to a leading `10`.

    #[test]
    fn dotted_ipv4_keeps_the_octet_count() {
        for (src, octs, parts) in [
            ("10.1", [10, 1, 0, 0], 2),
            ("10.0", [10, 0, 0, 0], 2),
            ("10.1.2", [10, 1, 2, 0], 3),
            ("10.0.0", [10, 0, 0, 0], 3),
            ("10.0.0.0", [10, 0, 0, 0], 4),
            ("192.168.1.77", [192, 168, 1, 77], 4),
        ] {
            let tokens = lex(src).unwrap();
            assert_eq!(tokens[0].token, Token::Ipv4(octs, parts), "{src}");
        }
    }

    // ── Digit-first IPv6 with an embedded IPv4 tail (#192) ───────────────────
    // libpcap 1.10.3 accepts `64:ff9b::192.0.2.1` (RFC 6052) like the
    // hex-group spelling; letter-first and `::` forms already lexed.

    #[test]
    fn digit_first_ipv6_with_embedded_ipv4() {
        for (src, hex) in [
            ("64:ff9b::192.0.2.1", "64:ff9b::c000:201"),
            ("2001:db8::1.2.3.4", "2001:db8::102:304"),
            ("1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:102:304"),
            ("1::1.2.3.4", "1::102:304"),
            // Already worked; guards for the other two lexer paths.
            ("fe80::1.2.3.4", "fe80::102:304"),
            ("a:b:c:d:e:f:1.2.3.4", "a:b:c:d:e:f:102:304"),
            ("::ffff:1.2.3.4", "::ffff:102:304"),
        ] {
            let tokens = lex(src).unwrap();
            assert_eq!(tokens.len(), 1, "{src}");
            assert_eq!(tokens[0].token, Token::Ipv6(hex.parse().unwrap()), "{src}");
        }
    }

    #[test]
    fn colon_sensitive_number_lexing_is_unchanged() {
        // The digit-first IPv6 scan now accepts '.', so pin the colon cases.
        let toks =
            |s: &str| -> Vec<Token> { lex(s).unwrap().into_iter().map(|t| t.token).collect() };
        assert_eq!(
            toks("tcp[0:2]"),
            [
                Token::Tcp,
                Token::LBracket,
                Token::Num(0),
                Token::Colon,
                Token::Num(2),
                Token::RBracket
            ]
        );
        assert_eq!(
            toks("ip[12:4] = 10"),
            [
                Token::Ip,
                Token::LBracket,
                Token::Num(12),
                Token::Colon,
                Token::Num(4),
                Token::RBracket,
                Token::Eq,
                Token::Num(10)
            ]
        );
        assert_eq!(
            toks("00:11:22:33:44:55"),
            [Token::Mac([0, 0x11, 0x22, 0x33, 0x44, 0x55])]
        );
    }
}
