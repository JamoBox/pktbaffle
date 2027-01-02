//! Integration tests: parse → codegen → verify instruction shape.

use pktbaffle::{compile, LinkType, Target};

fn eth_prog(filter: &str) -> pktbaffle::Program {
    compile(filter, LinkType::Ethernet, Target::Classic)
        .unwrap_or_else(|e| panic!("compile({filter:?}): {e}"))
}

// ── Sanity: programs are non-empty and terminate with ret ────────────────────

/// Each filter compiles to a program whose last two instructions are
/// `ret ACCEPT` and `ret DROP`.
fn end_in_rets(filters: &[&str]) {
    end_in_rets_on(LinkType::Ethernet, filters);
}

fn end_in_rets_on(link: LinkType, filters: &[&str]) {
    for filter in filters {
        let prog = compile(filter, link, Target::Classic)
            .unwrap_or_else(|e| panic!("compile({filter:?}, {link:?}): {e}"));
        let insns = prog.instructions();
        assert!(insns.len() > 2, "{filter:?}: program only has its rets");
        // ret opcode: BPF_RET (0x06) | BPF_K (0x00) = 0x0006
        let rets = insns[insns.len() - 2..].iter().map(|i| (i.code, i.k));
        assert!(
            rets.eq([(0x0006, 0xffff_ffff), (0x0006, 0)]),
            "{filter:?} must end in ret ACCEPT, ret DROP: {insns:?}"
        );
    }
}

#[test]
fn primitives() {
    end_in_rets(&[
        "host 192.168.1.1",
        "src host 10.0.0.1",
        "dst host 10.0.0.2",
        "net 10.0.0.0/8",
        "tcp port 443",
        "sctp src port 36412",
        "udp port 53",
        "port 80",
        "portrange 1024-65535",
        "tcp",
        "icmp",
        "arp",
        "ether host aa:bb:cc:dd:ee:ff",
        "ether broadcast",
        // `less n` means len <= n (libpcap semantics).
        "less 64",
        // `greater n` means len >= n (libpcap semantics).
        "greater 1500",
    ]);
}

// ── Logical combinators ───────────────────────────────────────────────────────

#[test]
fn logical_combinators() {
    end_in_rets(&[
        "tcp and port 80",
        "tcp port 80",
        "tcp or udp",
        "not arp",
        "(tcp or udp) and port 53",
        "host 1.2.3.4 and tcp port 80",
        "not host 1.2.3.4",
    ]);
}

// ── ip protochain / ip6 protochain ────────────────────────────────────────────

#[test]
fn protochain() {
    end_in_rets(&[
        "ip protochain 6",
        "ip6 protochain 58",
        "ip protochain 6 and port 80",
        "protochain 6",
        "protochain 6 and not tcp",
        "ip proto 6",
        "ip6 proto 58",
    ]);
}

// ── Byte access ───────────────────────────────────────────────────────────────

#[test]
fn byte_access() {
    end_in_rets(&[
        // Match TCP SYN packets: tcp[13] & 0x02 != 0
        "tcp[13] & 0x02 != 0",
        "ip[8] = 64",
    ]);
}

// tcp[0:2] range syntax without spaces (issue #10 — greedy colon lexing)
#[test]
fn byte_range_no_spaces_compiles() {
    // `tcp[0:2]` is identical in meaning to `tcp[0 : 2]`; both must compile.
    let p_compact = eth_prog("tcp[0:2] = 8");
    let p_spaced = eth_prog("tcp[0 : 2] = 8");
    end_in_rets(&["tcp[0:2] = 8"]);
    assert_eq!(
        p_compact.instructions(),
        p_spaced.instructions(),
        "compact and spaced range syntax must produce identical bytecode"
    );
}

#[test]
fn byte_range_various_no_spaces() {
    // A few representative range sizes to make sure the fix is general.
    eth_prog("ip[6:2] & 0x1fff != 0"); // IP fragment offset
    eth_prog("tcp[0:4] = 0"); // first 4 bytes of TCP header
}

// ── Named field constants ─────────────────────────────────────────────────────

#[test]
fn named_field_constants() {
    end_in_rets(&[
        // tcpflags expands to 13 — equivalent to tcp[13] & tcp-syn != 0
        "tcp[tcpflags] & tcp-syn != 0",
        // icmptype = 0 (offset of ICMP type byte within ICMP header)
        "icmp[icmptype] = icmp-echo",
    ]);
}

// ── net mask syntax ───────────────────────────────────────────────────────────

#[test]
fn net_mask() {
    end_in_rets(&["net 192.168.0.0 mask 255.255.0.0"]);
}

#[test]
fn net_mask_and_cidr_equivalent() {
    // Both should produce programs of the same length.
    let p_mask = eth_prog("net 10.0.0.0 mask 255.0.0.0");
    let p_cidr = eth_prog("net 10.0.0.0/8");
    assert_eq!(p_mask.len(), p_cidr.len());
}

// ── Additional IP protocol keywords ──────────────────────────────────────────

#[test]
fn additional_ip_protocols() {
    end_in_rets(&["ah", "esp", "pim", "igrp", "vrrp"]);
}

// ── ip proto / ip6 proto ─────────────────────────────────────────────────────

#[test]
fn ip_proto() {
    end_in_rets(&[
        // `ip proto 6` explicitly restricts to IPv4 with TCP protocol.
        "ip proto 6",
        // `ip6 proto 58` matches IPv6 ICMPv6 (next header 58).
        "ip6 proto 58",
        "ip6 proto 6",
    ]);
}

// ── Broadcast and multicast ───────────────────────────────────────────────────

#[test]
fn broadcast_and_multicast() {
    end_in_rets(&[
        // Proper bit-0 check on destination MAC first byte.
        "ether multicast",
        "broadcast",
        "multicast",
        "ip multicast",
        "ip6 multicast",
    ]);
}

// ── VLAN ─────────────────────────────────────────────────────────────────────

#[test]
fn vlan() {
    end_in_rets(&["vlan", "vlan 100", "vlan and tcp port 22"]);
}

// ── MPLS ─────────────────────────────────────────────────────────────────────

#[test]
fn mpls() {
    end_in_rets(&["mpls", "mpls 12345"]);
}

// ── PPPoE ────────────────────────────────────────────────────────────────────

#[test]
fn pppoe() {
    end_in_rets(&["pppoed", "pppoes", "pppoes 100", "pppoes 0"]);
}

// ── len keyword ───────────────────────────────────────────────────────────────

#[test]
fn len_keyword() {
    end_in_rets(&[
        "len = 60",
        "len != 60",
        "len > 1000",
        "len >= 1000",
        "len < 64",
        "len <= 64",
    ]);
}

// ── ether src/dst without host keyword ───────────────────────────────────────

#[test]
fn ether_src_dst_without_host() {
    end_in_rets(&[
        // `ether src <mac>` — 'host' keyword optional
        "ether src aa:bb:cc:dd:ee:ff",
        "ether dst 11:22:33:44:55:66",
    ]);
}

// ── inbound / outbound (#178) ────────────────────────────────────────────────

#[test]
fn inbound_and_outbound_parse() {
    for (filter, tree) in [
        ("inbound", "Primitive(Inbound)"),
        ("not inbound", "Not(Primitive(Inbound))"),
        (
            "ip and outbound",
            "And(Primitive(Proto(Ip)), Primitive(Outbound))",
        ),
    ] {
        let expr = pktbaffle::parse(filter).unwrap();
        assert_eq!(format!("{expr:?}"), tree);
    }
}

// ── and/or precedence (#128) ──────────────────────────────────────────────────
// libpcap 1.10.3 (`%left OR AND`, pcap-filter(7)): `and` and `or` have EQUAL
// precedence and associate left to right; only `not` binds tighter.

fn ast(filter: &str) -> pktbaffle::ast::Expr {
    pktbaffle::parse(filter).unwrap_or_else(|e| panic!("parse({filter:?}): {e}"))
}

#[test]
fn and_or_equal_precedence_left_assoc() {
    // `X or Y and Z` is `(X or Y) and Z` — the shape the old parser got wrong.
    for (flat, grouped) in [
        (
            "port 22 or port 80 and host 10.0.0.1",
            "(port 22 or port 80) and host 10.0.0.1",
        ),
        (
            "tcp or udp and host 10.0.0.1",
            "(tcp or udp) and host 10.0.0.1",
        ),
        // `X and Y or Z` is unchanged.
        ("tcp and udp or icmp", "(tcp and udp) or icmp"),
        (
            "host 1.1.1.1 and tcp or udp",
            "(host 1.1.1.1 and tcp) or udp",
        ),
        // Same-operator chains are left-associative.
        ("tcp or udp or icmp", "(tcp or udp) or icmp"),
        ("tcp and udp and icmp", "(tcp and udp) and icmp"),
        // Longer mixed chains fold strictly left to right.
        (
            "arp or tcp and udp or icmp",
            "((arp or tcp) and udp) or icmp",
        ),
        // A protocol name belongs to the qualifier after it (#136).
        ("tcp or ip host 10.0.0.1", "tcp or (ip host 10.0.0.1)"),
        // `not` still binds tighter than both.
        ("not tcp or udp and icmp", "((not tcp) or udp) and icmp"),
        ("tcp or not udp and icmp", "(tcp or (not udp)) and icmp"),
        // Inside parentheses the same rules apply.
        (
            "(tcp or udp and icmp) and arp",
            "((tcp or udp) and icmp) and arp",
        ),
    ] {
        assert_eq!(ast(flat), ast(grouped), "{flat:?} vs {grouped:?}");
    }
}

/// `proto dir type id` is one primitive in libpcap 1.10.3, so `not` negates all
/// of it, as with parentheses (#136).
#[test]
fn not_negates_a_whole_qualified_primitive() {
    for f in [
        "ip host 10.0.0.1",
        "ip src 10.0.0.1",
        "ip net 10.0.0.0/8",
        "ip6 host ::1",
        "arp host 10.0.0.1",
        "rarp src host 10.0.0.1",
        "tcp dst port 80",
        "udp src port 53",
        "tcp src or dst port 80",
        "tcp src and dst port 80",
        "sctp dst portrange 1-5",
    ] {
        assert_eq!(
            ast(&format!("not {f}")),
            ast(&format!("not ({f})")),
            "{f:?}"
        );
        assert_eq!(ast(&format!("! {f}")), ast(&format!("not ({f})")), "{f:?}");
        assert_eq!(
            ast(&format!("port 80 and not {f} or icmp")),
            ast(&format!("(port 80 and (not ({f}))) or icmp")),
            "{f:?}"
        );
    }
    assert_eq!(
        ast("tcp src or dst port 80"),
        ast("tcp port 80"),
        "`src or dst` is the default direction"
    );
}

/// Two operands need an operator between them (#179). libpcap 1.10.3 rejects
/// these too, all but `tcp broadcast`, `tcp multicast` and `tcp proto 6` with
/// "syntax error".
#[test]
fn operands_side_by_side_are_rejected() {
    for (f, offset) in [
        ("tcp !udp", 4),
        ("tcp not udp", 4),
        ("!(tcp) udp", 7),
        ("port 80 !port 81", 8),
        ("port 80 (not port 81)", 8),
        ("ip tcp", 3),
        ("tcp (port 80)", 4),
        ("(tcp or udp) host 1.2.3.4", 13),
        ("host 1.2.3.4 port 80", 13),
        ("host (1.1.1.1 or ::1) port 80", 22),
        ("tcp port 80 host 1.2.3.4", 12),
        ("src host 1.1.1.1 dst host 2.2.2.2", 17),
        ("ip[0] = 4 tcp", 10),
        ("net 10.0.0.0 mask 255.0.0.0 tcp", 28),
        ("(tcp (port 80)) or udp", 5),
        ("tcp broadcast", 4),
        ("tcp multicast", 4),
        ("tcp proto 6", 4),
        ("tcp udp", 4),
        ("port 80 port 81", 8),
        ("host 1.1.1.1 host 2.2.2.2", 13),
        ("port 22 or port 80 host 1.2.3.4", 19),
        ("not host 1.2.3.4 port 80", 17),
        // `mask` is missing.
        ("net 10.0.0.0 255.0.0.0", 13),
        ("host 1.2.3.4 5.6.7.8", 13),
        ("port 80 81", 8),
        ("tcp 80", 4),
    ] {
        let err = pktbaffle::parse(f).expect_err(f).to_string();
        assert!(
            err.contains("expected ")
                && err.contains("'and' or 'or', got")
                && err.ends_with(&format!("at offset {offset}")),
            "{f:?}: {err}"
        );
    }
}

/// libpcap 1.10.3: "'ip6' modifier applied to ip host" and the like.
#[test]
fn protocol_of_the_other_ip_version_is_rejected() {
    for f in ["ip6 host 10.1.1.1", "ip host ::1", "arp host ::1"] {
        let err = pktbaffle::parse(f).expect_err(f).to_string();
        assert!(err.contains("other IP version"), "{f:?}: {err}");
    }
}

/// A protocol only goes before an address or port it fits (#179). libpcap 1.10.3
/// rejects the first list ("'tcp' modifier applied to host", "illegal qualifier
/// of 'port'") and accepts the second.
#[test]
fn protocol_has_to_fit_what_it_qualifies() {
    for (f, want) in [
        ("tcp host 10.0.0.1", "'tcp' cannot qualify an address"),
        ("tcp src 10.0.0.1", "'tcp' cannot qualify an address"),
        ("tcp host ::1", "'tcp' cannot qualify an address"),
        ("udp net 10.0.0.0/8", "'udp' cannot qualify an address"),
        ("udp net ::/0", "'udp' cannot qualify an address"),
        (
            "sctp dst (10.0.0.1 or ::1)",
            "'sctp' cannot qualify an address",
        ),
        ("icmp host 10.0.0.1", "'icmp' cannot qualify an address"),
        ("icmp6 host ::1", "'icmp6' cannot qualify an address"),
        ("ah src host 10.0.0.1", "'ah' cannot qualify an address"),
        ("ip port 80", "'ip' cannot qualify a port"),
        ("ip6 src port 80", "'ip6' cannot qualify a port"),
        ("arp port 80", "'arp' cannot qualify a port"),
        ("icmp port 80", "'icmp' cannot qualify a port"),
        ("ip portrange 1-5", "'ip' cannot qualify a port"),
    ] {
        for (before, offset) in [("", 0), ("arp or not ", 11)] {
            let err = pktbaffle::parse(&format!("{before}{f}"))
                .expect_err(f)
                .to_string();
            assert!(
                err.contains(want) && err.ends_with(&format!("at offset {offset}")),
                "{f:?}: {err}"
            );
        }
    }
    for f in [
        "tcp and host 10.0.0.1",
        "ip and port 80",
        "ip net 10.0.0.0/8",
        "ip6 net ::/0",
        "arp host 10.0.0.1",
        "rarp src 10.0.0.1",
        "tcp port 80",
        "udp dst portrange 1-5",
        "sctp src port 80",
    ] {
        ast(f);
    }
}

/// Errors quote the filter and say where in it, without Rust names (#211).
#[test]
fn parse_errors_quote_the_filter_and_give_the_offset() {
    for (f, want) in [
        (
            "tcp and",
            "expected a filter primitive such as 'tcp' or 'host 10.0.0.1', got end of filter",
        ),
        ("(tcp", "expected ')', 'and' or 'or', got end of filter"),
        ("(tcp  ", "expected ')', 'and' or 'or', got end of filter"),
        ("tcp)", "unmatched ')', at offset 3"),
        ("tcp foo", "expected 'and' or 'or', got 'foo' at offset 4"),
        (
            r"tcp \udp",
            r"expected 'and' or 'or', got '\udp' at offset 4",
        ),
        (
            "host foo bar",
            "expected an IP address, got 'foo' at offset 5",
        ),
        (
            "host && tcp",
            "expected an IP address, got '&&' at offset 5",
        ),
        (
            "src dst",
            "expected 'host', 'net', 'port', 'portrange' or an IP address after \
             'src' or 'dst', got 'dst' at offset 4",
        ),
        (
            "tcp[0:",
            "expected a size of 1, 2 or 4 bytes after ':', got end of filter",
        ),
        (
            "ip[1:3] = 0",
            "expected a size of 1, 2 or 4 bytes after ':', got '3' at offset 5",
        ),
        ("tcp[0 = 1", "expected ']', got '=' at offset 6"),
        ("port", "expected port number, got end of filter"),
        ("ip proto", "expected IP protocol number, got end of filter"),
        (
            "foo",
            "'foo' is not a supported keyword, or needs a qualifier such as \
                 'host', 'net' or 'port' before it, at offset 0",
        ),
        (
            "host (10.0.0.1 and port 80)",
            "a qualifier applies to one address, port or number, or to a list of them in one pair \
             of parentheses, at offset 19",
        ),
        (
            "stp host 10.0.0.1",
            "'stp' cannot qualify an address; write 'stp and ...', at offset 0",
        ),
        // What is wrong is not always the last token read.
        (
            "vlan 5000",
            "VLAN tag 5000 greater than maximum 4095, at offset 5",
        ),
        ("ip[2] / 0 = 1", "division by zero, at offset 6"),
        (
            "tcp and udp port http",
            "the port is a tcp service, not udp, at offset 17",
        ),
        (
            "net 10.0.0.1/8 or tcp",
            "non-network bits set in \"10.0.0.1/8\", at offset 4",
        ),
    ] {
        let err = pktbaffle::parse(f).expect_err(f).to_string();
        assert_eq!(err, format!("parse error: {want}"), "{f:?}");
    }
}

/// An id takes the qualifier of the operand before it (#137), and one before a
/// parenthesised list applies to all of it (#167). libpcap 1.10.3 accepts each
/// of these, with the same verdicts for both spellings.
#[test]
fn ids_inherit_the_qualifier_before_them() {
    let m1 = "aa:bb:cc:dd:ee:ff";
    let m2 = "11:22:33:44:55:66";
    for (short, long) in [
        (
            "src host 1.1.1.1 or 2.2.2.2",
            "src host 1.1.1.1 or src host 2.2.2.2",
        ),
        (
            "ip dst 1.1.1.1 or 2.2.2.2",
            "ip dst host 1.1.1.1 or ip dst host 2.2.2.2",
        ),
        (
            "arp host 1.1.1.1 or 2.2.2.2",
            "arp host 1.1.1.1 or arp host 2.2.2.2",
        ),
        (
            "host 1.1.1.1 or ::1 or 10",
            "host 1.1.1.1 or host ::1 or host 0.0.0.10",
        ),
        ("host 1.1.1.1 or 10.1", "host 1.1.1.1 or net 10.1"),
        (
            "src host 1.1.1.1 and not 2.2.2.2",
            "src host 1.1.1.1 and not src host 2.2.2.2",
        ),
        (
            "not src host 1.1.1.1 or 2.2.2.2",
            "(not src host 1.1.1.1) or src host 2.2.2.2",
        ),
        (
            "net 10.0 or 192.168",
            "net 10.0.0.0/16 or net 192.168.0.0/16",
        ),
        (
            "net 10.0.0.0/8 or 11.0.0.0 mask 255.0.0.0",
            "net 10 or net 11",
        ),
        ("port 80 or 443 or 22", "port 80 or port 443 or port 22"),
        (
            "udp dst port 53 or 5353",
            "udp dst port 53 or udp dst port 5353",
        ),
        ("portrange 1-5 or 10-20", "portrange 1-5 or portrange 10-20"),
        ("portrange 1-5 or 80", "portrange 1-5 or portrange 80-80"),
        ("ip proto 6 or 17", "ip proto 6 or ip proto 17"),
        (
            "ether proto 0x800 or 0x806",
            "ether proto 0x800 or ether proto 0x806",
        ),
        (
            &format!("ether src {m1} or {m2}"),
            &format!("ether src {m1} or ether src {m2}"),
        ),
        // Lists.
        ("host (1.1.1.1 or 2.2.2.2)", "host 1.1.1.1 or host 2.2.2.2"),
        (
            "src (1.1.1.1 or 2.2.2.2)",
            "src host 1.1.1.1 or src host 2.2.2.2",
        ),
        ("host (1.1.1.1)", "host 1.1.1.1"),
        ("host (not 1.1.1.1)", "not host 1.1.1.1"),
        ("host not 1.1.1.1", "not host 1.1.1.1"),
        ("not host (not (1.1.1.1))", "not not host 1.1.1.1"),
        (
            "tcp dst port (80 or 443)",
            "tcp dst port 80 or tcp dst port 443",
        ),
        ("port ((80))", "port 80"),
        ("port ((80) or 443)", "port 80 or port 443"),
        (
            "net (10.0.0.0/8 or 192.168.0.0/16)",
            "net 10 or net 192.168",
        ),
        ("ip proto (6 or 17)", "ip proto 6 or ip proto 17"),
        ("ip protochain (6)", "ip protochain 6"),
        ("ether proto (0x800)", "ether proto 0x800"),
        (
            "portrange (80-90 or 100-110)",
            "portrange 80-90 or portrange 100-110",
        ),
        (
            &format!("ether host ({m1} or {m2})"),
            &format!("ether host {m1} or ether host {m2}"),
        ),
        (
            "host (1.1.1.1 or (2.2.2.2 or not 3.3.3.3))",
            "host 1.1.1.1 or (host 2.2.2.2 or not host 3.3.3.3)",
        ),
        // Parentheses pass the qualifier in, and restore it after them.
        ("port 80 or (443 or 22)", "port 80 or (port 443 or port 22)"),
        (
            "port 80 or not (443 or 22)",
            "port 80 or not (port 443 or port 22)",
        ),
        (
            "port 80 or (udp port 53 or 81) or 443",
            "port 80 or (udp port 53 or udp port 81) or port 443",
        ),
        ("port 80 or (tcp) or 443", "port 80 or tcp or port 443"),
        (
            "port 80 or (ip[9] = 6) or 443",
            "port 80 or (ip[9] = 6) or port 443",
        ),
    ] {
        assert_eq!(ast(short), ast(long), "{short:?} vs {long:?}");
    }
}

/// libpcap 1.10.3 rejects all of these.
#[test]
fn ids_without_a_qualifier_are_errors() {
    for f in [
        "10.0.0.1",
        "::1",
        "80",
        "(10.0.0.1)",
        "not 10.0.0.1",
        "tcp or 80",
        "port 80 or tcp or 443",
        "(port 80) or 443",
        "not (port 80) or 443",
        "port 80 or (tcp or 443)",
        "len > 5 or 6",
        // A byte access has none to pass on, and does not take one.
        "port 80 or ip[9] = 6 or 443",
        "port 80 or (ip[9]) = 6 or 443",
        "port ip[9] = 6",
        "port (ip[9]) = 6",
        "vlan 5 or 6",
        "vlan (5 or 6)",
        // No operator between them.
        "host 1.1.1.1 2.2.2.2",
        "port 80 443",
        "port 80 (443)",
        "arp 1.1.1.1",
        // Lists hold ids only, and do not start with another list.
        "host ((1.1.1.1))",
        "host ((1.1.1.1) or 2.2.2.2)",
        "host (host 1.1.1.1)",
        "port (tcp)",
        "port 80 or (443 or tcp)",
        "port 80 or ((443 or 22) or 23)",
        "portrange (80)-(90)",
        "portrange ((80-90))",
        "ip protochain (1+5)",
        "host ()",
        "host (1.1.1.1",
        // The id must suit the inherited qualifier.
        "host 1.1.1.1 or 10.0.0.0/8",
        "host 1.1.1.1 or aa:bb:cc:dd:ee:ff",
        "ether host aa:bb:cc:dd:ee:ff or 1.1.1.1",
        "port 80 or 1.1.1.1",
        "ip host 1.1.1.1 or ::1",
        "arp host ::1",
        "ip6 host 1.1.1.1",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be a parse error");
    }
}

/// A value cannot equal two constants. libpcap 1.10.3 fails with the same
/// message for all of these.
#[test]
fn filters_that_reject_all_packets_are_errors() {
    for f in [
        "src host 1.1.1.1 and 2.2.2.2",
        "src host (1.1.1.1 and 2.2.2.2)",
        "src host 1.1.1.1 and not 1.1.1.1",
        "src and dst host 1.1.1.1 and 2.2.2.2",
        "host 1.1.1.1 and 2.2.2.2 and 3.3.3.3",
        "ether src aa:bb:cc:dd:ee:ff and aa:bb:cc:dd:ee:00",
        "src net 10.0.0.0/8 and 11.0.0.0/8",
        "dst port 80 and 443",
        "port 80 and 443 and 22",
        "ip proto 6 and 17",
        "tcp and udp",
        "ip and tcp and ip6",
        "arp host 1.1.1.1 and tcp",
    ] {
        for target in [Target::Classic, Target::Extended] {
            for link in [LinkType::Ethernet, LinkType::LinuxSll] {
                if f.starts_with("ether") && link == LinkType::LinuxSll {
                    continue;
                }
                let e = compile(f, link, target).expect_err(f).to_string();
                assert!(e.contains("rejects all packets"), "{f:?}: {e}");
            }
        }
    }
    // Satisfiable, if only just.
    for f in [
        "port 80 and 443",
        "host 1.1.1.1 and 2.2.2.2",
        "src net 10.0.0.0/8 and 10.1",
    ] {
        compile(f, LinkType::Ethernet, Target::Classic).unwrap();
    }
}

#[test]
fn or_then_and_is_not_the_old_tree_shape() {
    use pktbaffle::ast::Expr;
    let e = ast("port 22 or port 80 and host 10.0.0.1");
    assert!(
        matches!(&e, Expr::And(l, _) if matches!(**l, Expr::Or(..))),
        "expected And(Or(..), ..), got {e:?}"
    );
    assert_ne!(e, ast("port 22 or (port 80 and host 10.0.0.1)"));
}

#[test]
fn dangling_logical_operators_are_errors() {
    for f in ["tcp or", "tcp and", "or tcp", "and tcp", "tcp and or udp"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be a parse error");
    }
}

// ── Error cases ───────────────────────────────────────────────────────────────

#[test]
fn only_a_wholly_empty_filter_may_lack_a_primitive() {
    // As libpcap 1.10.3: blank filters match everything (#168), but an empty
    // operand or group is a syntax error.
    for f in ["", "   ", "\t\r\n "] {
        assert_eq!(
            pktbaffle::parse(f).unwrap(),
            pktbaffle::parse("0 = 0").unwrap()
        );
    }
    for f in ["()", "( )", "not", "!", "tcp and ()"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be a parse error");
    }
}

#[test]
fn unknown_keyword_is_error() {
    let result = compile(
        "frobnicator host 1.2.3.4",
        LinkType::Ethernet,
        Target::Classic,
    );
    // "frobnicator" is not a recognised keyword; should fail at parse.
    assert!(result.is_err());
}

// ── to_le_bytes encoding ──────────────────────────────────────────────────────

#[test]
fn bytes_length_matches_instruction_count() {
    let p = eth_prog("tcp port 80");
    assert_eq!(p.to_le_bytes().len(), p.len() * 8);
}

// ── RawIp link type ───────────────────────────────────────────────────────────

#[test]
fn rawip_host() {
    end_in_rets_on(LinkType::RawIp, &["host 192.168.1.1"]);
}

#[test]
fn rawip_ether_host_is_error() {
    let r = compile(
        "ether host aa:bb:cc:dd:ee:ff",
        LinkType::RawIp,
        Target::Classic,
    );
    assert!(r.is_err());
}

#[test]
fn rawip_ether_multicast_is_error() {
    let r = compile("ether multicast", LinkType::RawIp, Target::Classic);
    assert!(r.is_err());
}

// ── LinuxSll link type ────────────────────────────────────────────────────────

#[test]
fn linuxsll_host_and_port() {
    end_in_rets_on(LinkType::LinuxSll, &["host 10.0.0.1", "tcp port 443"]);
}

// ── Byte-access offsets are unsigned 32-bit, as in libpcap (#186) ─────────────

#[test]
fn offsets_fold_modulo_2_32() {
    use pktbaffle::bpf::{Insn, BPF_ABS, BPF_IND};

    // The packet loads libpcap 1.10.3 ends each filter with (`tcpdump -d`).
    // 0 and 44 are what an i64 folder or C precedence for `^` got wrong.
    for (filter, mode, k) in [
        ("tcp[-1] = 0", BPF_IND, 13),
        ("tcp[1 - 4] = 0", BPF_IND, 11),
        ("ip[-4:2] != 0", BPF_ABS, 10),
        ("ether[-2:1] = 0", BPF_ABS, 0xffff_fffe),
        ("ip[0 - 1] = 0", BPF_ABS, 13),
        ("ip[---1] = 0", BPF_ABS, 13),
        ("ip[4294967295] = 0", BPF_ABS, 13),
        ("ip[0xffffffff + 10] = 0", BPF_ABS, 23),
        ("ip[0 - 4294967287] = 0", BPF_ABS, 23),
        ("ip[16 + ((0 - 1) >> 28)] = 0x99", BPF_ABS, 45),
        ("ip[(0 - 4) / 2 + 12] = 0", BPF_ABS, 0x8000_0018),
        ("ip[-4/-2+2] = 0", BPF_ABS, 16),
        ("ip[-(1<<30)/-(1<<29)] = 0", BPF_ABS, 14),
        ("ip[1<<31<<31<<1] = 0", BPF_ABS, 14),
        ("ip[1 << (16 + 16)] = 0", BPF_ABS, 14),
        ("ip[1 + 1 ^ 1] = 0", BPF_ABS, 15),
        ("ip[2 * 3 ^ 1] = 0", BPF_ABS, 18),
        ("ip[1 ^ 1 | 1] = 0", BPF_ABS, 14),
        ("ip[1 << 2 ^ 1] = 0", BPF_ABS, 22),
        ("ip[1 + 2 ^ 3] = 0", BPF_ABS, 16),
        ("ip[6 & 3 ^ 1] = 0", BPF_ABS, 16),
        ("ip[1 ^ 2 ^ 4] = 0", BPF_ABS, 21),
        ("ip[7 % 4 + 1] = 0", BPF_ABS, 16),
    ] {
        let prog = eth_prog(filter);
        let last_load = |i: &&Insn| i.code & 0x07 == 0;
        let load = prog.instructions().iter().rfind(last_load).unwrap();
        assert_eq!((load.code & 0xe0, load.k), (mode, k), "{filter}");
    }
    // eBPF cannot address the ones that wrapped to a huge offset.
    for filter in ["ip[(0 - 4) / 2 + 12] = 0", "ether[-2:1] = 0"] {
        let result = compile(filter, LinkType::Ethernet, Target::Extended);
        assert!(
            matches!(result, Err(pktbaffle::Error::CodegenError { .. })),
            "{filter}: {result:?}"
        );
    }
}

#[test]
fn zero_offset_byte_access_is_valid() {
    // Offset 0 is the minimum valid value and must compile successfully.
    let result = compile("tcp[0] = 0", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_ok(),
        "tcp[0] = 0 must compile: {:?}",
        result.err()
    );
}

#[test]
fn positive_offset_byte_access_unaffected() {
    // Existing positive-offset form must continue to work.
    let result = compile("ip[8] < 64", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_ok(),
        "ip[8] < 64 must compile: {:?}",
        result.err()
    );
}

// ── Arithmetic expressions in byte-access offset position (#32b) ──────────────

#[test]
fn offset_arithmetic() {
    end_in_rets(&[
        "tcp[0+2] = 0",
        "tcp[4-2] = 0",
        "tcp[1*4] = 0",
        "tcp[8/2] = 0",
        "tcp[1<<2] = 0",
        "tcp[16>>2] = 0",
        "tcp[0xff&0x0f] = 0",
        "tcp[0x01|0x04] = 0",
        "tcp[0x0f^0x05] = 0",
        "tcp[0+2:2] = 0",
        "tcp[(2+2)] = 0",
        // Offset expressions are also allowed on the RHS of expr-vs-expr comparisons.
        "tcp[0+2] = tcp[1+1]",
    ]);
}

#[test]
fn offset_expr_division_by_zero_is_error() {
    // Division by zero in the offset expression must be an error.
    let result = compile("tcp[4/0] = 0", LinkType::Ethernet, Target::Classic);
    assert!(result.is_err(), "tcp[4/0] = 0 must fail with a parse error");
}

#[test]
fn offset_expr_equivalence_to_plain_offset() {
    // tcp[0+4] and tcp[4] must produce identical bytecode.
    let expr = compile("tcp[0+4] = 0", LinkType::Ethernet, Target::Classic)
        .expect("tcp[0+4] must compile");
    let plain =
        compile("tcp[4] = 0", LinkType::Ethernet, Target::Classic).expect("tcp[4] must compile");
    assert_eq!(
        expr.instructions(),
        plain.instructions(),
        "tcp[0+4] and tcp[4] must produce identical bytecode"
    );
}

#[test]
fn offset_expr_operator_precedence() {
    // tcp[1+2*3] = tcp[7]: multiplication binds tighter than addition.
    let expr = compile("tcp[1+2*3] = 0", LinkType::Ethernet, Target::Classic)
        .expect("tcp[1+2*3] must compile");
    let plain =
        compile("tcp[7] = 0", LinkType::Ethernet, Target::Classic).expect("tcp[7] must compile");
    assert_eq!(
        expr.instructions(),
        plain.instructions(),
        "tcp[1+2*3] must equal tcp[7] (standard math precedence)"
    );
}

// ── Arithmetic and bitwise operators in byte-access expressions (#32) ─────────

#[test]
fn byte_access_arithmetic() {
    end_in_rets(&[
        "ip[8]-1 < 64",
        "ip[8]+1 > 64",
        "tcp[13]|0x02 = 0x02",
        "tcp[0]^0xff = 0",
        "tcp[0]<<2 = 8",
        "tcp[0]>>2 = 2",
        "ip[4:2]*2 < 100",
        "ip[4:2]/2 < 50",
        "ip[4:2]%7 < 5",
        // The original & mask form must still work exactly as before.
        "tcp[13] & 0x02 != 0",
        // Multiple ALU ops chained: tcp[13]&0x17|0x02 = 0x02
        "tcp[13]&0x17|0x02 = 0x02",
    ]);
}

#[test]
fn byte_access_divide_by_zero_is_error() {
    // Division by zero constant must return a codegen error, not panic.
    let result = compile("ip[8]/0 < 64", LinkType::Ethernet, Target::Classic);
    assert!(result.is_err(), "ip[8]/0 should fail with a codegen error");
}

#[test]
fn modulus_by_zero_is_error() {
    // libpcap 1.10.4: "modulus by zero".
    for filter in ["ip[1] % 0 = 1", "ip[8] % (1 - 1) = 1"] {
        for target in [Target::Classic, Target::Extended] {
            let err = compile(filter, LinkType::Ethernet, target).unwrap_err();
            assert!(
                err.to_string().contains("modulus by zero"),
                "{filter}: {err}"
            );
        }
    }
}

// ── Codegen robustness: jumps longer than 255 instructions ────────────────────

#[test]
fn deeply_nested_not_compiles() {
    // From a fuzz crash input: a chain of NOTs whose jumps span more than the 8
    // bits of jt / jf. It panicked, then was an Err; far targets now go through
    // a `ja` (#151), as libpcap 1.10.3 does for long filters. (The input was
    // `::!::!::...`; an address with no qualifier is an error since #137.)
    compile(
        "host 1::1 or not 1::2 or not 1::3 or not 1::4 or not 1::5 or not 1::6 or not 1::7",
        LinkType::Ethernet,
        Target::Classic,
    )
    .unwrap();
}

#[test]
fn deeply_nested_not_extended_does_not_panic() {
    // The eBPF target uses i16 jump offsets so the same input may not trigger
    // an overflow — either Ok or Err is acceptable; a panic is not.
    let result = compile(
        "host 1::1 or not 1::2 or not 1::3 or not 1::4 or not 1::5 or not 1::6 or not 1::7",
        LinkType::Ethernet,
        Target::Extended,
    );
    // Just verify it completes without panicking.
    let _ = result;
}

#[test]
fn very_complex_filter_compiles() {
    // A long OR chain pushes jump offsets past 255, which was an Err until
    // #151. libpcap 1.10.3 compiles it on every link type.
    let long_or = (0u16..200)
        .map(|p| format!("port {p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        compile(&long_or, link, Target::Classic).unwrap();
    }
}

// ── Regression: deeply-nested parentheses must not stack-overflow ────────────
// The fuzzer (fuzz_compile) found that deeply nested `(` triggers unbounded
// recursion in the parser and causes a deadly signal (stack overflow).
// Fixed by enforcing a recursion depth limit in parse_expr.
// Ref: GH issue #81, nightly CI failure 2026-06-15.
#[test]
fn deeply_nested_parens_returns_error_not_stack_overflow() {
    use pktbaffle::{compile, Error, LinkType, Target};

    // 10_000 open parens — past the parser's limit — must return ParseError,
    // not panic / SIGSEGV. (This used 200 while the limit was 127; libpcap
    // 1.10.3 accepts 9995 and rejects 9996, per #199, and so does pktbaffle.)
    let deeply_nested = format!("{}tcp{}", "(".repeat(10_000), ")".repeat(10_000));
    for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        let r = compile(&deeply_nested, link, Target::Classic);
        assert!(
            matches!(r, Err(Error::ParseError { .. })),
            "expected ParseError for deeply nested input on {link:?}, got {r:?}"
        );
    }
}

#[test]
fn fuzz_crash_repro_deeply_nested_with_trailing_garbage() {
    use pktbaffle::{compile, LinkType, Target};

    // Exact bytes from the fuzz artifact that triggered the crash:
    // (((((((((((((((0::00 81.010 80.0 net 1 8010 80.0 net 1 80.0 net 1.01 tcp!(t((cp(
    let crash_input =
        "(((((((((((((((0::00 81.010 80.0 net 1 8010 80.0 net 1 80.0 net 1.01 tcp!(t((cp(";
    for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        // Must not panic — either an Ok or an Err is acceptable.
        let _ = compile(crash_input, link, Target::Classic);
        let _ = compile(crash_input, link, Target::Extended);
    }
}

// ── Regression: byte-access offset arithmetic must not overflow (#134) ────────
// `X[(1<<63)/-1]` made the offset folder compute `i64::MIN / -1`, which panics
// ("attempt to divide with overflow") in debug and release.  `1<<63` itself was
// silently accepted as `ip[0]`.  libpcap 1.10.3 rejects both at compile time
// ("shift by more than 31 bits"); pktbaffle must return `Err(ParseError)`.

/// Run `f` on a thread with a `kib` KiB stack.  A panic inside `f` fails the
/// calling test with the panic reported, rather than unwinding through it.
fn on_small_stack<T: Send + 'static>(kib: usize, f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(kib * 1024)
        .spawn(f)
        .expect("spawn thread")
        .join()
        .unwrap_or_else(|_| panic!("thread panicked (see message above)"))
}

const OFFSET_OVERFLOW_FILTERS: &[&str] = &[
    "ip[(1<<63)/-1] = 0",
    "tcp[(1<<63)/-1:2] = 0",
    "ether[(1<<63)/-1] = 0",
    "ip6[(1<<63)/-1] = 0",
    "ip[(1<<63)/(0-1)] = 0",
    "ip[(1<<62<<1)/-1] = 0",
    // `<<` that loses range without any division.
    "ip[1<<63] = 0",
    "ip[1<<62<<1] = 0",
    // RHS byte-load goes through the same folder.
    "ip[0] = ip[(1<<63)/-1]",
    // `v as i32` used to truncate these to 0.
    "ip[0-(1<<40)] = 0",
    "ip[-(1<<40)] = 0",
];

#[test]
fn offset_expr_overflow_returns_parse_error_not_panic() {
    use pktbaffle::{parse, Error};

    on_small_stack(512, || {
        for filter in OFFSET_OVERFLOW_FILTERS {
            assert!(
                matches!(parse(filter), Err(Error::ParseError { .. })),
                "parse({filter:?}) must be a ParseError"
            );
            for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
                for &target in &[Target::Classic, Target::Extended] {
                    let r = compile(filter, link, target);
                    assert!(
                        matches!(r, Err(Error::ParseError { .. })),
                        "compile({filter:?}, {link:?}, {target:?}) must be a ParseError, got {r:?}"
                    );
                }
            }
        }
    });
}

#[test]
fn offset_expr_valid_forms_unchanged_by_overflow_checks() {
    // Checked arithmetic must not change results that are in range.
    for (expr, plain) in [
        ("ip[1<<3] = 0", "ip[8] = 0"),
        ("ip[8/2] = 0", "ip[4] = 0"),
        ("ip[(1<<30)/(1<<29)] = 0", "ip[2] = 0"),
    ] {
        assert_eq!(
            eth_prog(expr).instructions(),
            eth_prog(plain).instructions(),
            "{expr} must compile like {plain}"
        );
    }
}

// ── Arithmetic precedence, parentheses and accessors (#141, #145) ─────────────

#[test]
fn byte_access_arithmetic_folds_like_libpcap() {
    // Each pair is one program in libpcap 1.10.3 too. `^` and `%` have no
    // precedence there and take everything to their right.
    for (filter, plain) in [
        ("ip[0] + 1 * 2 = 0x47", "ip[0] + 2 = 0x47"),
        ("ip[0] & 0xf << 2 = 4", "ip[0] & 0x3c = 4"),
        ("tcp[12] & 0xf0 >> 2 = 0x10", "tcp[12] & 0x3c = 0x10"),
        ("ip[0] | 1 & 2 = 0x45", "ip[0] | 0 = 0x45"),
        ("ip[8] * 2 ^ 1 + 1 = 0", "ip[8] * (2 ^ 2) = 0"),
        ("ip[8] - 4 - 4 = 56", "((ip[8] - 4) - 4) = 56"),
        ("ip[8] + 3 % 2 + 1 = 0", "ip[8] + 0 = 0"),
        (
            "(tcp[12] & 0xf0) >> 2 = 20",
            "(((tcp[12] & 0xf0)) >> 2) = (20)",
        ),
        ("not (ip[0]) - 1 = 4", "not (ip[0] - 1 = 4)"),
        ("tcp or (ip[0]) - 1 = 4", "tcp or (ip[0] - 1 = 4)"),
        ("tcp[13] & (2|16) = (2|16)", "tcp[13] & 18 = 18"),
        ("ip[8] = 1 - 2", "ip[8] = 0xffffffff"),
        ("tcp[13] & -2 != 0", "tcp[13] & 0xfffffffe != 0"),
        ("arp [7] = 2", "arp[7] = 2"),
        ("ip[ip[0] & 0xf * 4] = 1", "ip[(ip[0] & 60)] = 1"),
        ("(len) > 5", "len > 5"),
        ("(len) - 1 = 5", "len - 1 = 5"),
        ("not (len) = 5", "not (len = 5)"),
        ("(1 + 2) * 3 = len", "9 = len"),
        ("port 80 or (81) = ip[0]", "port 80 or (81 = ip[0])"),
        // An id, because of the qualifier before it.
        ("portrange 1-2 or 3-4", "portrange 1-2 or portrange 3-4"),
    ] {
        assert_eq!(
            pktbaffle::parse(filter).unwrap(),
            pktbaffle::parse(plain).unwrap(),
            "{filter} vs {plain}"
        );
    }
}

/// A divisor or shift count is checked by its value. libpcap rejects the left
/// filters, because of the first number in it.
#[test]
fn divisors_and_shift_counts_go_by_their_value() {
    for (filter, plain) in [
        ("ip[0] / (0 + 2) = 1", "ip[0] / 2 = 1"),
        ("ip[0] % (0 + 2) = 1", "ip[0] % 2 = 1"),
        ("ip[0] >> (32 - 4) = 0", "ip[0] >> 28 = 0"),
        ("ip[1 << (33 - 32)] = 0", "ip[2] = 0"),
    ] {
        let parse = |f| pktbaffle::parse(f).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(parse(filter), parse(plain), "{filter} vs {plain}");
    }
}

#[test]
fn malformed_relations_are_parse_errors() {
    for filter in [
        // libpcap 1.10.3 rejects these: "unsupported index operation" ...
        "ah[0] = 0",
        "esp[0] = 0",
        // ... "syntax error" ...
        "[0] = 1",
        "tcp and [0] = 1",
        "tcp [0]",
        "(not ip[0]) = 5",
        "(tcp and ip[0]) = 5",
        "(ip[0] = 5) = 5",
        "(ip[0]) and tcp",
        "(ip[0] & 1 = 1",
        "ip[0] & (1 = 1",
        "ip[0] = 1)",
        "ip[0] + = 1",
        "ip[(1] = 1",
        "ip[] = 1",
        // ... and a divisor of 0 or a shift count over 31.
        "ip[0] / (1 - 1) = 1",
        "ip[0] >> (16 + 16) = 0",
        // No comparison (#169, #206).
        "len & 1",
        "tcp[13] & 2",
        "len",
        "len = ",
        "ip[len = 1",
        "ip[ip[0] = 1",
        "ip[ip[0]:3] = 1",
        "port 80 or (81 = ip[0]",
    ] {
        let result = pktbaffle::parse(filter);
        assert!(
            matches!(result, Err(pktbaffle::Error::ParseError { .. })),
            "{filter}: {result:?}"
        );
    }
}

#[test]
fn deep_or_long_arithmetic_does_not_overflow_the_stack() {
    on_small_stack(256, || {
        for n in [9_990, 100_000] {
            let (open, close) = ("(".repeat(n), ")".repeat(n));
            for filter in [
                format!("{open}ip[0]{close} = 0x45"),
                format!("ip[0] & {open}1{close} = 1"),
                format!("ip[0] = {}0x45", "- ".repeat(n)),
            ] {
                let result = compile(&filter, LinkType::Ethernet, Target::Classic);
                assert_eq!(result.is_ok(), n < 9_996, "{} levels", n);
            }
            for op in ["^", "+", "-", "*"] {
                pktbaffle::parse(&format!("ip[0] = 1{}", format!(" {op} 1").repeat(n))).unwrap();
            }
            // Fields nest and chain just as far.
            let nested = format!("{}0{} = 1", "ip[".repeat(n), "]".repeat(n));
            let result = compile(&nested, LinkType::Ethernet, Target::Extended);
            assert_eq!(result.is_ok(), n < 9_996, "{n} fields");
            let chain = format!("len{} = 1", " - ip[0]".repeat(n));
            compile(&chain, LinkType::Ethernet, Target::Extended).unwrap();
        }
    });
}

/// Scratch memory limits only expressions that nest evenly: there are 16 slots,
/// as in libpcap ("out of registers"), and 3 in eBPF.
#[test]
fn evenly_nested_arithmetic_can_need_too_much_scratch_memory() {
    let nested = |depth| (0..depth).fold("tcp[1]".to_string(), |e, _| format!("({e} - {e})"));
    for (depth, classic, extended) in [(3, true, true), (4, true, false), (17, false, false)] {
        let filter = format!("{} = 0", nested(depth));
        for (target, ok) in [(Target::Classic, classic), (Target::Extended, extended)] {
            let result = compile(&filter, LinkType::Ethernet, target);
            assert_eq!(result.is_ok(), ok, "depth {depth}, {target:?}");
        }
    }
}

// ── Regression: nested offset expressions must not stack-overflow (#135) ──────
// The parser recursed once per `(` and once per unary `-` with no depth limit, so a few KB of `ip[(((...1...)))]` aborted the process (an uncatchable
// stack overflow).  libpcap 1.10.3 compiles moderate nesting and fails cleanly
// ("memory exhausted") on extreme nesting; pktbaffle must return
// `Err(ParseError)` and never abort.

/// Offset-expression bodies that nest `n` deep and evaluate to `1` for even `n`:
/// parens, bare unary minus, and minus-then-paren.
fn nested_offset_bodies(n: usize) -> [String; 3] {
    [
        format!("{}1{}", "(".repeat(n), ")".repeat(n)),
        format!("{}1", "-".repeat(n)),
        format!("{}1{}", "-(".repeat(n), ")".repeat(n)),
    ]
}

#[test]
fn deeply_nested_offset_expr_returns_error_not_stack_overflow() {
    use pktbaffle::{parse, Error};

    // 100_000 levels on a 256 KiB stack: must be a clean ParseError for the
    // primary offset and for the RHS `op ip[..]` load, on every link type and
    // both targets.
    on_small_stack(256, || {
        for body in nested_offset_bodies(100_000) {
            for filter in [
                format!("ip[{body}] = 0"),
                format!("tcp[{body}:2] = 0"),
                format!("ip[0] = ip[{body}]"),
            ] {
                assert!(
                    matches!(parse(&filter), Err(Error::ParseError { .. })),
                    "parse of a {}-byte nested offset must be a ParseError",
                    filter.len()
                );
                for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
                    for &target in &[Target::Classic, Target::Extended] {
                        let r = compile(&filter, link, target);
                        assert!(
                            matches!(r, Err(Error::ParseError { .. })),
                            "compile of a {}-byte nested offset ({link:?}, {target:?}) \
                             must be a ParseError, got {r:?}",
                            filter.len()
                        );
                    }
                }
            }
        }
    });
}

#[test]
fn moderately_nested_offset_expr_still_compiles() {
    // Far below the depth limit; each evaluates to offset 1.
    let plain = eth_prog("ip[1] = 0");
    for body in nested_offset_bodies(20) {
        let f = format!("ip[{body}] = 0");
        assert_eq!(
            eth_prog(&f).instructions(),
            plain.instructions(),
            "a 20-deep nested offset must compile like ip[1]"
        );
        assert!(pktbaffle::parse(&f).is_ok());
        assert!(compile(&f, LinkType::Ethernet, Target::Extended).is_ok());
    }

    // Sibling groups must give their depth back: 10000 of them in a row is
    // more levels than the limit allows if they leaked.
    let siblings = format!("ip[{}] = 0", vec!["(1)"; 10_000].join("+"));
    assert_eq!(
        eth_prog(&siblings).instructions(),
        eth_prog("ip[10000] = 0").instructions()
    );
}

#[test]
fn nested_parens_around_nested_offset_expr_return_error() {
    use pktbaffle::Error;

    // Deep nesting of both parenthesised expressions and offset expressions
    // cannot add up to a stack overflow. (Until #199 the two shared one depth
    // budget; outer parens now cost no stack, so the offset keeps its own.)
    on_small_stack(256, || {
        for outer in [0, 50, 100, 126, 9995] {
            let filter = format!(
                "{}ip[{}1{}] = 0{}",
                "(".repeat(outer),
                "(".repeat(100_000),
                ")".repeat(100_000),
                ")".repeat(outer)
            );
            let r = compile(&filter, LinkType::Ethernet, Target::Classic);
            assert!(
                matches!(r, Err(Error::ParseError { .. })),
                "{outer} outer parens: expected ParseError, got {r:?}"
            );
        }
    });
}

// ── Regression: long and/or/not chains must not stack-overflow (#149) ────────
// `a or b or ...`, `a and b and ...` and `!!!...x` build an AST as deep as the
// chain is long, and dropping it, emitting cBPF or eBPF, or (for `!`) parsing
// it recursed once per term with no limit: a few hundred terms aborted a debug
// build on a 1 MiB stack (an uncatchable stack overflow). libpcap 1.10.3
// compiles a 15000-term `tcp or ...` and a 1000-term host list (per the issue;
// not re-run here). Every input below must now return `Ok` or `Err`.

/// `term op term op ...` with `n` terms.
fn chain(term: &str, op: &str, n: usize) -> String {
    vec![term; n].join(&format!(" {op} "))
}

/// The long-chain inputs: `or`, `and`, juxtaposition, `!` and `not` chains.
fn long_chains(n: usize) -> Vec<String> {
    vec![
        chain("tcp", "or", n),
        chain("tcp", "and", n),
        vec!["tcp"; n].join(" "),
        format!("{}tcp", "!".repeat(n)),
        format!("{}tcp", "not ".repeat(n)),
    ]
}

#[test]
fn long_chains_compile_on_small_stack() {
    on_small_stack(256, || {
        for filter in long_chains(5000) {
            for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
                for &target in &[Target::Classic, Target::Extended] {
                    // Ok or Err are both fine; returning at all is the test.
                    let _ = compile(&filter, link, target);
                }
            }
        }
    });
}

#[test]
fn million_term_chain_parses_and_drops_on_small_stack() {
    use pktbaffle::ast::Expr;

    on_small_stack(256, || {
        for op in ["or", "and"] {
            let expr = pktbaffle::parse(&chain("tcp", op, 1_000_000)).unwrap();
            // Left-deep: the left spine holds every operator.
            let (mut depth, mut e) = (0, &expr);
            while let Expr::Or(l, _) | Expr::And(l, _) = e {
                depth += 1;
                e = l;
            }
            assert_eq!(depth, 999_999, "{op} chain");
            drop(expr);
        }
        for neg in ["!", "not "] {
            let expr = pktbaffle::parse(&format!("{}tcp", neg.repeat(100_000))).unwrap();
            let (mut depth, mut e) = (0, &expr);
            while let Expr::Not(inner) = e {
                depth += 1;
                e = inner;
            }
            assert_eq!(depth, 100_000, "{neg:?} chain");
        }
    });
}

#[test]
fn deep_hand_built_trees_compile_on_small_stack() {
    use pktbaffle::ast::{Expr, Primitive, Proto};
    use pktbaffle::{codegen, ebpf_codegen};

    // The public codegen entry points take any `Expr`, including right-deep
    // and mixed shapes the parser only produces through parentheses.
    on_small_stack(256, || {
        let tcp = || Expr::Primitive(Primitive::Proto(Proto::Tcp));
        let mut right_or = tcp();
        let mut right_and = tcp();
        let mut mixed = tcp();
        for i in 0..5000 {
            right_or = Expr::Or(Box::new(tcp()), Box::new(right_or));
            right_and = Expr::And(Box::new(tcp()), Box::new(right_and));
            mixed = match i % 3 {
                0 => Expr::Not(Box::new(mixed)),
                1 => Expr::And(Box::new(mixed), Box::new(tcp())),
                _ => Expr::Or(Box::new(tcp()), Box::new(mixed)),
            };
        }
        for expr in [&right_or, &right_and, &mixed] {
            for &link in &[LinkType::Ethernet, LinkType::RawIp] {
                let _ = codegen::compile(expr, link);
                let _ = ebpf_codegen::compile(expr, link);
            }
        }
    });
}

// ── Regression: Expr Clone, PartialEq and Debug must not recurse per node (#229)
// The derived impls recursed once per tree level, so cloning, comparing or
// `{:?}`-printing a parsed 1,000-term chain aborted a 256 KiB stack.

/// Chain shapes: left-deep `or` / `and` (what the parser builds), a `!` chain
/// and a right-deep `or`. Built by hand rather than parsed so the deepest
/// leaf can differ without re-lexing a million terms.
const CHAIN_SHAPES: [&str; 4] = ["or", "and", "not", "right"];

/// An `n`-term chain of `shape` over `leaf`, with `tcp` as every other leaf.
fn deep_tree(shape: &str, n: usize, leaf: pktbaffle::ast::Expr) -> pktbaffle::ast::Expr {
    use pktbaffle::ast::{Expr, Primitive, Proto};

    let tcp = || Box::new(Expr::Primitive(Primitive::Proto(Proto::Tcp)));
    let mut e = leaf;
    for _ in 0..n {
        e = match shape {
            "or" => Expr::Or(Box::new(e), tcp()),
            "and" => Expr::And(Box::new(e), tcp()),
            "not" => Expr::Not(Box::new(e)),
            _ => Expr::Or(tcp(), Box::new(e)),
        };
    }
    e
}

#[test]
fn million_term_chains_clone_and_compare_on_small_stack() {
    use pktbaffle::ast::{Expr, Primitive, Proto};

    on_small_stack(256, || {
        let leaf = |p| Expr::Primitive(Primitive::Proto(p));
        for shape in CHAIN_SHAPES {
            let a = deep_tree(shape, 1_000_000, leaf(Proto::Tcp));
            let b = deep_tree(shape, 1_000_000, leaf(Proto::Udp));
            let copy = a.clone();
            assert!(copy == a, "{shape}: clone differs from original");
            // The chains differ only at the deepest leaf: the comparison
            // must walk all the way down to see it.
            assert!(a != b, "{shape}: chains differing at the bottom are equal");
            assert!(copy != b, "{shape}: clone equals a different chain");
        }
        // Parsed chains: the left spine holds every operator.
        for op in ["or", "and"] {
            let e = pktbaffle::parse(&chain("tcp", op, 1_000_000)).unwrap();
            let other = pktbaffle::parse(&chain("tcp", op, 999_999)).unwrap();
            let copy = e.clone();
            assert!(copy == e, "parsed {op} chain");
            assert!(copy != other, "parsed {op} chains of different length");
        }
    });
}

#[test]
fn expr_eq_distinguishes_variants_and_payloads() {
    use pktbaffle::parse;

    let p = |s: &str| parse(s).unwrap();
    assert!(p("tcp or udp") == p("tcp or udp"));
    assert!(p("tcp or udp") != p("tcp and udp"));
    assert!(p("tcp or udp") != p("udp or tcp"));
    assert!(p("not tcp") != p("tcp"));
    assert!(p("not tcp") == p("!tcp"));
    assert!(p("port 80") != p("port 81"));
    assert!(p("port 80") != p("src port 80"));
    assert!(p("tcp[13] & 2 != 0") != p("tcp[13] & 3 != 0"));
    assert!(p("tcp or udp or icmp") != p("tcp or (udp or icmp)"));
}

#[test]
fn million_term_chains_debug_format_on_small_stack() {
    use pktbaffle::ast::{Expr, Primitive, Proto};

    on_small_stack(256, || {
        let tcp = Expr::Primitive(Primitive::Proto(Proto::Tcp));
        for shape in CHAIN_SHAPES {
            let e = deep_tree(shape, 1_000_000, tcp.clone());
            for s in [format!("{e:?}"), format!("{e:#?}")] {
                // Elided: bounded output, not one entry per node.
                assert!(s.len() < 1 << 20, "{shape}: {} bytes of output", s.len());
                assert!(s.contains(".."), "{shape}: printed without elision");
            }
        }
        let parsed = pktbaffle::parse(&chain("tcp", "or", 1_000_000)).unwrap();
        assert!(format!("{parsed:?}").starts_with("Or(Or(Or("));
        // A `!` chain shows exactly the documented 128 levels, then `..`.
        let nots = deep_tree("not", 1_000_000, tcp);
        assert_eq!(
            format!("{nots:?}"),
            format!("{}..{}", "Not(".repeat(129), ")".repeat(129))
        );
    });
}

/// `ast::Expr` as `#[derive(Debug)]` would write it, to pin that the
/// hand-written `Debug` prints the same bytes. (Fields are only read by the
/// derived `Debug`, which dead-code analysis ignores.)
#[derive(Debug)]
#[allow(dead_code)]
enum DerivedExpr {
    And(Box<DerivedExpr>, Box<DerivedExpr>),
    Or(Box<DerivedExpr>, Box<DerivedExpr>),
    Not(Box<DerivedExpr>),
    Primitive(pktbaffle::ast::Primitive),
}

fn derived_mirror(e: &pktbaffle::ast::Expr) -> DerivedExpr {
    use pktbaffle::ast::Expr;

    match e {
        Expr::And(l, r) => {
            DerivedExpr::And(Box::new(derived_mirror(l)), Box::new(derived_mirror(r)))
        }
        Expr::Or(l, r) => DerivedExpr::Or(Box::new(derived_mirror(l)), Box::new(derived_mirror(r))),
        Expr::Not(x) => DerivedExpr::Not(Box::new(derived_mirror(x))),
        Expr::Primitive(p) => DerivedExpr::Primitive(p.clone()),
        _ => unreachable!("new Expr variant: extend DerivedExpr"),
    }
}

#[test]
fn expr_debug_matches_derived_output() {
    use pktbaffle::ast::{Expr, Primitive, Proto};

    let mut exprs: Vec<Expr> = [
        "tcp",
        "not tcp",
        "tcp and udp",
        "tcp or udp",
        "!(tcp and udp) or port 80",
        "src net 192.168.0.0/16 or ip6 host ::1 and not ether host 00:11:22:33:44:55",
        "src portrange 1000-2000 or vlan 5 or mpls or less 100 or inbound",
        "tcp[13] & 2 != 0 or ip[2:2] = 40 or tcp[0] = tcp[4]",
        "host 10.0.0.1 and (port 22 or port 80) and not (icmp or ip proto 47)",
    ]
    .iter()
    .map(|f| pktbaffle::parse(f).unwrap())
    .collect();
    // Deepest trees printed in full: 128 levels (and a long parsed chain).
    exprs.push(pktbaffle::parse(&chain("tcp", "or", 100)).unwrap());
    let leaf = || Expr::Primitive(Primitive::Proto(Proto::Tcp));
    let (mut nots, mut ands) = (leaf(), leaf());
    for _ in 0..128 {
        nots = Expr::Not(Box::new(nots));
        ands = Expr::And(Box::new(leaf()), Box::new(ands));
    }
    exprs.extend([nots, ands]);

    for e in &exprs {
        let want = derived_mirror(e);
        assert_eq!(format!("{e:?}"), format!("{want:?}"));
        assert_eq!(format!("{e:#?}"), format!("{want:#?}"));
        // Formatter flags reach the leaves exactly as they do when derived.
        assert_eq!(format!("{e:x?}"), format!("{want:x?}"));
        assert_eq!(format!("{e:#X?}"), format!("{want:#X?}"));
    }
}

#[test]
fn long_and_chain_compiles_like_one_term() {
    // Every later `tcp` is elided by the facts the first one proves.
    on_small_stack(1024, || {
        assert_eq!(
            eth_prog(&chain("tcp", "and", 5000)).instructions(),
            eth_prog("tcp").instructions()
        );
    });
}

/// `host 10.0.0.1 or host 10.0.0.2 ... or host 10.0.3.232` (1000 hosts).
fn thousand_host_list() -> String {
    (1u32..=1000)
        .map(|i| format!("host 10.0.{}.{}", i >> 8, i & 0xff))
        .collect::<Vec<_>>()
        .join(" or ")
}

#[test]
fn thousand_host_list_compiles_for_extended_on_1mib_stack() {
    // #149 acceptance: libpcap 1.10.3 compiles this list (1259 insns, per the
    // issue). 1 MiB is the Windows main-thread stack; this runs in debug too.
    on_small_stack(1024, || {
        let r = compile(&thousand_host_list(), LinkType::Ethernet, Target::Extended);
        assert!(
            r.is_ok(),
            "1000-host list must compile for eBPF: {:?}",
            r.err()
        );
    });
}

// ── Nested parentheses up to libpcap's limit (#199) ──────────────────────────
// The parser rejected 128 or more nested parentheses. libpcap 1.10.3 accepts
// 9995 around a primitive and fails with "memory exhausted" at 9996 (verified
// in the issue; not re-run here). pktbaffle now accepts the same 9995.

/// `n` nested parentheses around `body`.
fn parens(n: usize, body: &str) -> String {
    format!("{}{body}{}", "(".repeat(n), ")".repeat(n))
}

#[test]
fn nested_parens_up_to_9995_compile_on_small_stack() {
    on_small_stack(256, || {
        let tcp = pktbaffle::parse("tcp").unwrap();
        let tcp_classic = compile("tcp", LinkType::Ethernet, Target::Classic).unwrap();
        let tcp_ebpf = compile("tcp", LinkType::Ethernet, Target::Extended).unwrap();
        for n in [127, 128, 1000, 9995] {
            let f = parens(n, "tcp");
            // Parentheses add no AST nodes.
            assert_eq!(pktbaffle::parse(&f).unwrap(), tcp, "{n} parens");
            let c = compile(&f, LinkType::Ethernet, Target::Classic).unwrap();
            assert_eq!(c.instructions(), tcp_classic.instructions(), "{n} parens");
            let e = compile(&f, LinkType::Ethernet, Target::Extended).unwrap();
            assert_eq!(
                e.as_extended().unwrap().instructions(),
                tcp_ebpf.as_extended().unwrap().instructions(),
                "{n} parens"
            );
        }
    });
}

#[test]
fn nested_parens_past_9995_return_parse_error() {
    use pktbaffle::Error;

    on_small_stack(256, || {
        for n in [9996, 100_000] {
            let f = parens(n, "tcp");
            let r = pktbaffle::parse(&f);
            match &r {
                Err(Error::ParseError { message }) => {
                    assert!(message.contains("9995"), "{n} parens: {message}")
                }
                _ => panic!("{n} parens: expected ParseError, got {r:?}"),
            }
            for &target in &[Target::Classic, Target::Extended] {
                let r = compile(&f, LinkType::Ethernet, target);
                assert!(
                    matches!(r, Err(Error::ParseError { .. })),
                    "{n} parens, {target:?}: got {r:?}"
                );
            }
        }
    });
}

#[test]
fn deep_parens_mixed_with_operators_compile_on_small_stack() {
    use pktbaffle::ast::Expr;

    on_small_stack(256, || {
        // `!(!(...tcp...))`, `tcp and (tcp and (...))`, and the worst case for
        // the remaining recursion: 9995 parens around the deepest offset
        // expression accepted (31 nested `(` inside `[...]`).
        let not_nest = format!("{}tcp{}", "!(".repeat(9995), ")".repeat(9995));
        let and_nest = format!("{}tcp{}", "tcp and (".repeat(9995), ")".repeat(9995));
        let offset = parens(9995, &format!("ip[{}] = 0", parens(31, "1")));
        let expr = pktbaffle::parse(&and_nest).unwrap();
        // Right-deep: each level is `tcp and (...)`.
        let (mut depth, mut e) = (0, &expr);
        while let Expr::And(_, r) = e {
            depth += 1;
            e = r;
        }
        assert_eq!(depth, 9995);
        for f in [&not_nest, &and_nest, &offset] {
            for &target in &[Target::Classic, Target::Extended] {
                // eBPF runs out of jump range on the 9995-term `and` chain,
                // exactly as on the flat chain; parsing always succeeds.
                let r = compile(f, LinkType::Ethernet, target);
                assert!(
                    !matches!(r, Err(pktbaffle::Error::ParseError { .. })),
                    "{target:?}: {}...: {r:?}",
                    &f[..20]
                );
            }
        }
    });
}

// ── Regression: compile time is linear in chain length (#202) ────────────────
// Long left-deep `and` / `or` / `!` chains compiled in quadratic time: every OR
// recomputed its arms' guard sets, every AND rescanned its left spine for a
// leading `vlan` and copied the accumulated failure list, and jump threading
// chased each `ja` trampoline chain to its end. A 32000-term `tcp or ...`
// took 8.6 s (release). These tests compare sizes n and 4n instead of timing
// against a threshold: linear work grows ~4x, quadratic ~16x.

/// Fastest of three runs of `f`, in seconds.
fn fastest(f: impl Fn()) -> f64 {
    (0..3)
        .map(|_| {
            let t = std::time::Instant::now();
            f();
            t.elapsed().as_secs_f64()
        })
        .fold(f64::INFINITY, f64::min)
}

/// `f(4 * n)` must take less than 10x as long as `f(n)`, with 5 ms of slack
/// for timer noise.
fn assert_linear(name: &str, n: usize, f: impl Fn(usize)) {
    let small = fastest(|| f(n));
    let large = fastest(|| f(4 * n));
    assert!(
        large < 10.0 * small + 0.005,
        "{name}: {n} terms took {small:.4}s but {} took {large:.4}s",
        4 * n
    );
}

#[test]
fn compile_time_is_linear_in_chain_length() {
    let run = |target: Target, filter: String| {
        // Ok or "too complex" Err: only the time matters here.
        let _ = compile(&filter, LinkType::Ethernet, target);
    };
    for target in [Target::Classic, Target::Extended] {
        assert_linear(&format!("{target:?} or"), 8000, |n| {
            run(target, chain("tcp", "or", n))
        });
        // Not collapsed by the optimizer, so far jumps remain (#151).
        assert_linear(&format!("{target:?} or hosts"), 2000, |n| {
            run(target, chain("host 10.0.0.1", "or", n))
        });
        assert_linear(&format!("{target:?} and"), 8000, |n| {
            run(target, chain("tcp", "and", n))
        });
        assert_linear(&format!("{target:?} !"), 64_000, |n| {
            run(target, format!("{}tcp", "!".repeat(n)))
        });
        // Right-deep, through parentheses (within the 9995 limit).
        assert_linear(&format!("{target:?} nested and"), 2000, |n| {
            run(
                target,
                format!("{}tcp{}", "tcp and (".repeat(n), ")".repeat(n)),
            )
        });
        assert_linear(&format!("{target:?} nested or"), 2000, |n| {
            run(
                target,
                format!("{}tcp{}", "tcp or (".repeat(n), ")".repeat(n)),
            )
        });
    }
}

#[test]
fn optimizer_time_is_linear_in_ja_chain_length() {
    use pktbaffle::bpf::Insn;

    // `n` chained `ja 0` trampolines in front of `ret #-1`: every one threads
    // to the `ret`. (#202: 64004 of these took about 1.5 s.)
    assert_linear("optimize ja chain", 16_000, |n| {
        let mut insns = vec![Insn::ja(0); n];
        insns.push(Insn::ret_k(0xffff_ffff));
        pktbaffle::optimizer::optimize(&mut insns);
        // The first `ja` now jumps straight to the `ret`; the rest are dead.
        assert_eq!(insns, [Insn::ja(0), Insn::ret_k(0xffff_ffff)]);
    });

    // `ja 1` over a `ret`, which leaves a long run of dead instructions behind
    // the `ret`s: each `ret` used to scan all of it (#202, again after #265).
    assert_linear("optimize ja/ret chain", 4_000, |n| {
        let mut insns = [Insn::ja(1), Insn::ret_k(0)].repeat(n);
        insns.push(Insn::ret_k(0xffff_ffff));
        pktbaffle::optimizer::optimize(&mut insns);
        assert_eq!(insns, [Insn::ja(0), Insn::ret_k(0xffff_ffff)]);
    });
}

#[test]
fn hundred_thousand_term_chains_compile_on_small_stack() {
    // #149 acceptance, practical only once compile time is linear: on a
    // 256 KiB stack a 100000-term `or` / `and` chain returns for both targets.
    on_small_stack(256, || {
        for op in ["or", "and"] {
            let f = chain("tcp", op, 100_000);
            for &target in &[Target::Classic, Target::Extended] {
                let _ = compile(&f, LinkType::Ethernet, target);
            }
        }
        // The `and` chain is still just `tcp` in cBPF.
        assert_eq!(
            eth_prog(&chain("tcp", "and", 100_000)).instructions(),
            eth_prog("tcp").instructions()
        );
    });
}

// ── Integer literals follow C syntax, as libpcap's scanner (#157) ─────────────
// libpcap 1.10.3 (scanner.l `stou`): `0x` hex, a leading `0` octal, otherwise
// decimal; `08` is an error. Expected trees hand-derived from that and issue #157.

#[test]
fn leading_zero_integers_are_octal_in_every_position() {
    for (octal, decimal) in [
        ("tcp port 010", "tcp port 8"),
        ("portrange 010", "portrange 8"),
        ("ip proto 017", "ip proto 15"),
        ("ether proto 0100", "ether proto 64"),
        ("vlan 010", "vlan 8"),
        ("mpls 010", "mpls 8"),
        ("less 010", "less 8"),
        ("len = 0100", "len = 64"),
        ("ip[010] = 1", "ip[8] = 1"),
        ("ip[8] = 010", "ip[8] = 8"),
        ("net 10.0.0.0/010", "net 10.0.0.0/8"),
        ("net 10.0.0.0/0x8", "net 10.0.0.0/8"),
        ("net 2001:db8::/040", "net 2001:db8::/32"),
        // Unchanged: 0 and 00 are 0, and decimal literals stay decimal.
        ("port 00", "port 0"),
        ("port 0", "port 0"),
        ("tcp port 80", "tcp port 0x50"),
    ] {
        assert_eq!(ast(octal), ast(decimal), "{octal:?} vs {decimal:?}");
    }
}

#[test]
fn octal_literals_differ_from_the_decimal_reading() {
    assert_ne!(ast("tcp port 010"), ast("tcp port 10"));
    assert_ne!(ast("net 10.0.0.0/010"), ast("net 10.0.0.0/10"));
}

#[test]
fn non_octal_digit_after_a_leading_zero_is_an_error() {
    for f in [
        "tcp port 08",
        "tcp port 09",
        "port 0800",
        "vlan 08",
        "less 08",
        "ip[08] = 1",
        "ether proto 0800",
        "net 10.0.0.0/08",
        "net 2001:db8::/09",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

#[test]
fn integer_over_32_bits_is_an_error_in_every_position() {
    // libpcap: "number ... overflows 32 bits".
    for f in [
        "greater 4294967296",
        "port 0x100000000",
        "ip[0] = 4294967296",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
    assert!(pktbaffle::parse("greater 4294967295").is_ok());
}

// ── Zero-padded octets in dotted IPv4 literals (#191) ─────────────────────────
// libpcap 1.10.3 parses each octet as plain decimal (`pcap_atoin`), so `010` in
// a dotted quad is 10, not octal. Expected trees hand-derived from issue #191.

#[test]
fn zero_padded_dotted_octets_are_decimal() {
    for (padded, plain) in [
        ("host 010.1.2.3", "host 10.1.2.3"),
        ("host 1.2.3.04", "host 1.2.3.4"),
        ("host 192.168.001.001", "host 192.168.1.1"),
        ("host 00.0.0.1", "host 0.0.0.1"),
        ("net 010.0.0.0/8", "net 10.0.0.0/8"),
        (
            "net 10.0.0.0 mask 255.255.255.000",
            "net 10.0.0.0 mask 255.255.255.0",
        ),
        ("net 10.0.0.0 mask 255.255.255.000", "net 10.0.0.0/24"),
        // The 1-3 octet forms already accepted padding; they keep doing so.
        ("net 010.1.2", "net 10.1.2"),
        ("host 10.01", "host 10.1"),
    ] {
        assert_eq!(ast(padded), ast(plain), "{padded:?} vs {plain:?}");
    }
}

#[test]
fn malformed_dotted_addresses_are_still_errors() {
    for f in [
        "host 10.256.0.1",
        "host 0x0a.0.0.1",
        "host 1.2.3.4.5",
        "host 1.2.3.",
        "net 10.0.0.0 mask 255.255.255.256",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

// ── `/` before a prefix length is an ordinary token (#194, #173) ──────────────
// libpcap 1.10.3 grammar: `HID '/' NUM`, `HID6 '/' NUM`, `HID NETMASK HID`; a bare
// number after an address is a syntax error. Expected trees hand-derived from
// that and issues #194 and #173.

#[test]
fn whitespace_and_hex_around_the_prefix_slash() {
    for (spaced, glued) in [
        ("net 10.0.0.0 / 8", "net 10.0.0.0/8"),
        ("net 10.0.0.0 /8", "net 10.0.0.0/8"),
        ("net 10.0.0.0/ 8", "net 10.0.0.0/8"),
        ("net 10.0.0.0/0x8", "net 10.0.0.0/8"),
        ("net 10.0.0.0/010", "net 10.0.0.0/8"),
        ("net 2001:db8:: /32", "net 2001:db8::/32"),
        ("net 2001:db8::/ 32", "net 2001:db8::/32"),
        ("net 2001:db8::/0x20", "net 2001:db8::/32"),
        (
            "src net fe80:: /10 and port 80",
            "src net fe80::/10 and port 80",
        ),
    ] {
        assert_eq!(ast(spaced), ast(glued), "{spaced:?} vs {glued:?}");
    }
}

#[test]
fn bare_number_after_a_network_is_a_syntax_error() {
    for f in [
        "net 10.0.0.0 8",
        "net 10 8",
        "net 2001:db8:: 32",
        "src net 192.168.1.0 24 and port 80",
        "net 10 mask 255.0.0.0",
        "net 10.0.0.0/",
        "net 10.0.0.0/abc",
        "net 2001:db8::/",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

#[test]
fn slash_prefix_regressions() {
    // Behaviour-preservation guards: a prefix still combines with `and`, and a
    // `/` in a byte-access expression is still division.
    assert!(pktbaffle::parse("net 10.0.0.0/8 and tcp").is_ok());
    assert!(pktbaffle::parse("ip[2] / 2 = 1").is_ok());
    assert!(pktbaffle::parse("net 10.0.0.0/33").is_err());
    assert!(pktbaffle::parse("net 2001:db8::/129").is_err());
}

#[test]
fn ipv6_net_starting_with_double_colon_takes_a_prefix() {
    for f in [
        "net ::/0",
        "net ::1/128",
        "net ::ffff:0:0/96",
        "net ::ffff:1.2.3.4/128",
        "ip6 net ::/32",
        "src net ::1/128",
        "dst net ::/0",
        "not net ::/0",
        "net ::/0 and tcp",
        "net ::1 /128",
        "net :: / 0",
    ] {
        assert!(pktbaffle::parse(f).is_ok(), "{f:?} must compile");
    }
    // The same network spelled with a leading digit is the same tree.
    for n in 0..=128 {
        assert_eq!(
            ast(&format!("net ::/{n}")),
            ast(&format!("net 0::/{n}")),
            "/{n}"
        );
    }
    assert!(pktbaffle::parse("net ::/129").is_err());
}

#[test]
fn host_ipv6_accepts_only_a_slash_128() {
    // libpcap: `host ::1/128` is a /128 net; any other length is "Mask syntax
    // for networks only".
    assert_eq!(ast("host ::1/128"), ast("host ::1"));
    assert_eq!(ast("src ::1/128"), ast("src host ::1"));
    for f in ["host ::1/64", "host ::1/129", "host 10.0.0.1/32"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Diagnostics for malformed numbers and prefix lengths (#210) ───────────────
// Every input below is rejected by libpcap 1.10.3 too; only the diagnostic was
// wrong. Most of the fix landed with #157 (numbers), #191 (dotted octets) and
// #194 (the lexer no longer reads prefix lengths), so those tests are guards
// that fail on `main`; the offset of a missing prefix length is new here.

/// Rejected filters, with non-ASCII input, that cover every lexer error path.
const REJECTED: &[&str] = &[
    "net 10.0.0.0/",
    "net 10.0.0.0/abc",
    "net 10.0.0.0/99999999999999999999999",
    "host 2001:db8::1/",
    "ip6 net fe80::/\u{e9}",
    "host 10.0.0.256",
    "host 1.2.3.4.5",
    "port 12abc",
    "ip[0x]=1",
    "ip[0x1g]=1",
    "port 99999999999999999999",
    "greater 4294967296",
    "port 08",
    "tcp port ???",
    "\u{e9}",
    "host 10.0.0.1 \u{1f980}",
    "port 80 \u{e9}\u{e9}",
    ".1.2.3",
];

#[test]
fn lex_error_offset_and_char_agree() {
    for f in REJECTED {
        if let Err(pktbaffle::Error::LexError { offset, ch }) = pktbaffle::parse(f) {
            assert!(
                f.is_char_boundary(offset) && f[offset..].starts_with(ch),
                "{f:?}: LexError {{ offset: {offset}, ch: {ch:?} }} does not point at {ch:?}"
            );
        }
    }
    // The characters the lexer really does not know keep their exact position.
    assert_eq!(
        pktbaffle::parse("tcp port ???").unwrap_err(),
        pktbaffle::Error::LexError { offset: 9, ch: '?' }
    );
    assert_eq!(
        pktbaffle::parse("port 80 \u{e9}\u{e9}").unwrap_err(),
        pktbaffle::Error::LexError {
            offset: 8,
            ch: '\u{e9}'
        }
    );
}

#[test]
fn malformed_number_error_names_the_literal() {
    for (f, literal) in [
        ("port 99999999999999999999", "99999999999999999999"),
        ("host 10.0.0.256", "10.0.0.256"),
        ("ip[0x]=1", "0x"),
        ("port 12abc", "12abc"),
        ("port 08", "08"),
    ] {
        match pktbaffle::parse(f) {
            Err(pktbaffle::Error::ParseError { message }) => {
                assert!(
                    message.contains(&format!("'{literal}'")),
                    "{f:?}: {message}"
                )
            }
            other => panic!("{f:?}: expected a ParseError naming {literal:?}, got {other:?}"),
        }
    }
}

#[test]
fn over_32_bit_literals_are_one_kind_of_error() {
    // `greater 4294967296` used to fail in the parser and a larger literal in
    // the lexer, with two different error kinds.
    let kind = |f| std::mem::discriminant(&pktbaffle::parse(f).unwrap_err());
    assert_eq!(
        kind("greater 4294967296"),
        kind("greater 99999999999999999999")
    );
    assert_eq!(kind("greater 4294967296"), kind("greater 0x100000000"));
}

#[test]
fn missing_prefix_length_reports_the_slash_offset() {
    for (f, slash) in [
        ("net 10.0.0.0/", 12),
        ("net 10.0.0.0/abc", 12),
        ("net 10.0.0.0 / and tcp", 13),
        ("host 2001:db8::1/", 16),
        ("net 2001:db8::/", 14),
    ] {
        match pktbaffle::parse(f) {
            Err(pktbaffle::Error::ParseError { message }) => assert!(
                message.contains(&format!("at offset {slash}")) && f.as_bytes()[slash] == b'/',
                "{f:?}: {message}"
            ),
            other => panic!("{f:?}: expected a ParseError, got {other:?}"),
        }
    }
}

// ── A bare integer is an IPv4 host or net (#190) ──────────────────────────────
// libpcap 1.10.3 `gen_ncode`: `host N` is the exact 32-bit address N; `net N`
// shifts N (and an all-ones mask) left a byte at a time until the top byte is
// non-zero. Expected trees hand-derived from that and issue #190.

#[test]
fn host_takes_a_bare_integer_as_the_address() {
    for (bare, dotted) in [
        ("host 10", "host 0.0.0.10"),
        ("src host 10", "src host 0.0.0.10"),
        ("dst host 10", "dst host 0.0.0.10"),
        ("ip host 10", "ip host 0.0.0.10"),
        ("host 0x0a000001", "host 10.0.0.1"),
        ("host 167772161", "host 10.0.0.1"),
        ("host 4294967295", "host 255.255.255.255"),
        ("host 0", "host 0.0.0.0"),
        // After a direction, the type keyword is optional (like `src 1.2.3.4`).
        ("src 10", "src host 0.0.0.10"),
        ("dst 0x0a000001", "dst host 10.0.0.1"),
    ] {
        assert_eq!(ast(bare), ast(dotted), "{bare:?} vs {dotted:?}");
    }
}

#[test]
fn net_promotes_a_short_integer_to_a_prefix() {
    for (bare, cidr) in [
        ("net 10", "net 10.0.0.0/8"),
        ("net 255", "net 255.0.0.0/8"),
        ("net 256", "net 1.0.0.0/16"),
        ("net 300", "net 1.44.0.0/16"),
        ("net 65536", "net 1.0.0.0/24"),
        ("net 16777216", "net 1.0.0.0/32"),
        ("net 4294967295", "net 255.255.255.255/32"),
        ("src net 256", "src net 1.0.0.0/16"),
        ("dst net 65536", "dst net 1.0.0.0/24"),
        // `net 0` has no byte to shift: libpcap treats it as the exact address.
        ("net 0", "net 0.0.0.0/32"),
    ] {
        assert_eq!(ast(bare), ast(cidr), "{bare:?} vs {cidr:?}");
    }
}

#[test]
fn bare_integer_over_32_bits_is_still_rejected() {
    for f in [
        "host 4294967296",
        "net 4294967296",
        "src 4294967296",
        "host 0x100000000",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Dotted IPv4 host/net: the written octet count sets the mask (#158) ────────
// libpcap 1.10.3 `gen_ncode`: `v <<= 32 - vlen; mask <<= 32 - vlen` with vlen = 8
// per octet written, for both `host` and `net`: `10` is /8, `10.0` /16, `10.0.0`
// /24, `10.0.0.0` /32. Expected trees hand-derived from that and issue #158.

#[test]
fn net_mask_comes_from_the_octets_written() {
    for (short, cidr) in [
        ("net 10.0.0.0", "net 10.0.0.0/32"),
        ("net 192.168.1.0", "net 192.168.1.0/32"),
        ("net 192.168.1.77", "net 192.168.1.77/32"),
        ("net 10.0", "net 10.0.0.0/16"),
        ("net 10.0.0", "net 10.0.0.0/24"),
        ("net 10.1.0", "net 10.1.0.0/24"),
        ("net 10.1", "net 10.1.0.0/16"),
        ("src net 10.0", "src net 10.0.0.0/16"),
        ("dst net 10.0.0", "dst net 10.0.0.0/24"),
        // Unchanged: one octet, an explicit prefix, an explicit mask.
        ("net 10", "net 10.0.0.0/8"),
        ("net 192.168", "net 192.168.0.0/16"),
        ("net 10.0.1", "net 10.0.1.0/24"),
        ("net 10.1/24", "net 10.1.0.0/24"),
        ("net 10.0.0.0 mask 255.255.0.0", "net 10.0.0.0/16"),
    ] {
        assert_eq!(ast(short), ast(cidr), "{short:?} vs {cidr:?}");
    }
}

#[test]
fn host_with_fewer_than_four_octets_is_a_network() {
    for (host, net) in [
        ("host 10.1", "net 10.1.0.0/16"),
        ("host 10.1.2", "net 10.1.2.0/24"),
        ("src host 10.1", "src net 10.1.0.0/16"),
        ("dst host 10.1.2", "dst net 10.1.2.0/24"),
        ("src and dst host 10.1", "src and dst net 10.1.0.0/16"),
        ("src 10.1", "src net 10.1.0.0/16"),
        ("ip host 10.1", "ip net 10.1.0.0/16"),
        // Four octets stay an exact host.
        ("host 10.1.2.3", "net 10.1.2.3/32"),
    ] {
        // `host x.y.z.w` is a `Host`, not a /32 `Net`; compare the others only.
        if host == "host 10.1.2.3" {
            assert!(matches!(
                ast(host),
                pktbaffle::ast::Expr::Primitive(pktbaffle::ast::Primitive::Host { .. })
            ));
            continue;
        }
        assert_eq!(ast(host), ast(net), "{host:?} vs {net:?}");
    }
}

#[test]
fn short_dotted_address_without_a_qualifier_is_an_error() {
    // libpcap: a bare id is a syntax error. Reading `10.1` as the host
    // 10.1.0.0 (the old behaviour) was a silent wrong match.
    for f in ["10.1", "10.1.2", "tcp and 10.1", "10.1 and tcp"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Digit-first IPv6 with an embedded IPv4 tail (#192) ────────────────────────
// libpcap 1.10.3 compiles these to the same program as the hex-group spelling
// (issue #192).

#[test]
fn digit_first_ipv6_embedded_ipv4_equals_hex_spelling() {
    for (dotted, hex) in [
        ("host 64:ff9b::192.0.2.1", "host 64:ff9b::c000:201"),
        ("host 2001:db8::1.2.3.4", "host 2001:db8::102:304"),
        ("host 1:2:3:4:5:6:1.2.3.4", "host 1:2:3:4:5:6:102:304"),
        ("host 1::1.2.3.4", "host 1::102:304"),
        ("src host 64:ff9b::192.0.2.1", "src host 64:ff9b::c000:201"),
        ("net 64:ff9b::192.0.2.1/128", "net 64:ff9b::c000:201/128"),
    ] {
        assert_eq!(ast(dotted), ast(hex), "{dotted:?} vs {hex:?}");
    }
    // Unaffected, and a malformed tail is still an error.
    assert!(pktbaffle::parse("net 64:ff9b::/96").is_ok());
    assert!(pktbaffle::parse("host 64:ff9b::c000:201").is_ok());
    for f in ["host 1::1.2.3", "host 1::1.2.3.4.5", "host 1::1.2.3.256"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

// ── IPv6 `net <addr>` without a prefix is a /128 (#174) ───────────────────────
// libpcap 1.10.3 (`HID6` with no `/len` in grammar.y: gen_mcode6 with 128) compiles
// `net 2001:db8::1` to the same match as `host 2001:db8::1` and `net .../128`.

#[test]
fn ipv6_net_without_prefix_is_slash_128() {
    for (bare, explicit) in [
        ("net ::1", "net ::1/128"),
        ("net 2001:db8::1", "net 2001:db8::1/128"),
        ("net 2001:db8::", "net 2001:db8::/128"),
        ("ip6 net ::1", "ip6 net ::1/128"),
        ("src net fe80::1", "src net fe80::1/128"),
        ("dst net fe80::1", "dst net fe80::1/128"),
        ("src or dst net fe80::1", "net fe80::1/128"),
        ("src and dst net fe80::1", "src and dst net fe80::1/128"),
        ("net ::1 and tcp", "net ::1/128 and tcp"),
    ] {
        assert_eq!(ast(bare), ast(explicit), "{bare:?} vs {explicit:?}");
    }
}

#[test]
fn ipv6_net_prefix_forms_unchanged() {
    // Behaviour-preservation guards.
    assert!(pktbaffle::parse("net 2001:db8::/32").is_ok());
    assert!(pktbaffle::parse("net ::1/129").is_err());
    assert!(pktbaffle::parse("net ::1/").is_err());
}

// ── `net` with bits outside the prefix/mask is an error (#208) ────────────────
// libpcap 1.10.3 (`gen_mcode` / `gen_mcode6`) fails with `non-network bits set in
// "<addr>/<len>"` whenever `addr & ~mask != 0`, `/0` included. Rejected and
// accepted lists are those of issue #208 (hand-derived; no live libpcap).

#[test]
fn net_with_bits_outside_the_mask_is_rejected() {
    for net in [
        "10.1.0.1/24",
        "10.1.2/16", // 10.1.2 is promoted to 10.1.2.0
        "192.168.1.5/24",
        "10.1.2.0 mask 255.255.0.0",
        "10.0.0.0 mask 0.0.0.0",
        "10.0.0.0 mask 0.255.255.255",
        "10.0.0.0/0",
        "2001:db8::1/32",
        "fe80::1/10",
        "2001:db8::/0",
    ] {
        for dir in ["", "src ", "dst ", "src or dst ", "src and dst "] {
            let f = format!("{dir}net {net}");
            let e = pktbaffle::parse(&f).expect_err(&f).to_string();
            assert!(e.contains("non-network bits set"), "{f:?}: {e}");
        }
    }
}

#[test]
fn net_within_the_mask_is_still_accepted() {
    for f in [
        "net 10.1/24",
        "net 10.0.0.0 mask 255.0.255.0",
        "net 0.0.0.0/0",
        "net 0.0.0.0 mask 0.0.0.0",
        "net 10.0.0.0/8",
        "net 10.1.2.3/32",
        "net 10.1.2.3 mask 255.255.255.255",
        "net 2001:db8::/32",
        "net fe80::/10",
        "net 2001:db8::/128",
        "net ::/0",
        // No `/len` or `mask`: the length comes from the octets written (#158, #190, #174).
        "net 10",
        "net 10.1",
        "net 10.1.2.3",
        "net 2001:db8::1",
    ] {
        assert!(pktbaffle::parse(f).is_ok(), "{f:?} must compile");
    }
    assert_eq!(ast("net 10.1/24"), ast("net 10.1.0.0/24"));
}

// ── Regression: IpNet::from_prefix must not panic or wrap above /32 (#187) ───
// `!0u32 << (32 - prefix_len)` underflowed the `u8` for prefix_len > 32: a
// debug-build panic, or (release) a shift count masked to 5 bits and a wrong
// mask (33 -> 0x80000000, 40 -> 0xff000000, 64 -> 0xffffffff, 255 ->
// 0xfffffffe).  libpcap 1.10.3 rejects `net 10.0.0.0/33` ("mask length must
// be <= 32"); the string form already does too.  `from_prefix` returns `Self`,
// so out-of-range lengths are documented to clamp to /32 (hand-derived: no
// libpcap run, there is no programmatic libpcap equivalent).

#[test]
fn ipnet_from_prefix_in_range_masks() {
    use pktbaffle::ast::IpNet;
    use std::net::Ipv4Addr;

    let a = Ipv4Addr::new(10, 1, 2, 3);
    for (len, mask) in [
        (0u8, 0u32),
        (1, 0x8000_0000),
        (8, 0xff00_0000),
        (24, 0xffff_ff00),
        (31, 0xffff_fffe),
        (32, 0xffff_ffff),
    ] {
        assert_eq!(IpNet::from_prefix(a, len).mask, mask, "/{len}");
    }
}

#[test]
fn ipnet_from_prefix_above_32_clamps_and_never_panics() {
    use pktbaffle::ast::IpNet;
    use std::net::Ipv4Addr;

    on_small_stack(512, || {
        let a = Ipv4Addr::new(10, 1, 2, 3);
        for len in [33u8, 34, 40, 64, 128, 255] {
            let net = IpNet::from_prefix(a, len);
            assert_eq!(net.mask, 0xffff_ffff, "/{len} must clamp to /32");
            assert_eq!(net.addr, a);
        }
    });
}

#[test]
fn net_string_prefix_above_32_is_still_a_parse_error() {
    use pktbaffle::{parse, Error};

    for f in ["net 10.0.0.0/33", "net 10.0.0.0/255", "src net 10.0.0.0/64"] {
        assert!(
            matches!(parse(f), Err(Error::ParseError { .. })),
            "parse({f:?}) must be a ParseError"
        );
    }
    assert!(parse("net 10.0.0.0/32").is_ok());
    // `net 10.0.0.0/0` has host bits set and is rejected since #208.
    assert!(parse("net 0.0.0.0/0").is_ok());
}

// ── IPv4-only vs dual-stack protocol numbers (#130) ───────────────────────────

/// Bare `proto N`, `esp`, `ah` and `pim` match IPv4 and IPv6 in libpcap
/// 1.10.3; `ip proto N`, `vrrp` and `igrp` stay IPv4-only.
#[test]
fn bare_proto_is_distinct_from_ip_proto() {
    use pktbaffle::ast::{Expr, Primitive, Proto};

    for (filter, want) in [
        ("proto 6", Primitive::AnyIpProto(6)),
        ("esp", Primitive::AnyIpProto(50)),
        ("ah", Primitive::AnyIpProto(51)),
        ("pim", Primitive::AnyIpProto(103)),
        ("ip proto 6", Primitive::Proto(Proto::Num(6))),
        ("vrrp", Primitive::Proto(Proto::Num(112))),
        ("igrp", Primitive::Proto(Proto::Num(9))),
        ("ip6 proto 6", Primitive::Proto(Proto::Ip6Proto(6))),
    ] {
        assert_eq!(pktbaffle::parse(filter).unwrap(), Expr::Primitive(want));
    }
}

// ── Protocol keyword after a direction qualifier is rejected (#204) ──────────
// libpcap's grammar is `proto dir type`; `dir proto type` is a syntax error
// in libpcap 1.10.3.

#[test]
fn protocol_after_direction_is_rejected() {
    for f in [
        "dst tcp port 80",
        "src and dst tcp port 80",
        "src or dst tcp port 80",
        "dst udp port 53",
        "src sctp port 80",
        "dst tcp portrange 1-5",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
        assert!(
            compile(f, LinkType::Ethernet, Target::Classic).is_err(),
            "{f:?} must be rejected (Classic)"
        );
        assert!(
            compile(f, LinkType::Ethernet, Target::Extended).is_err(),
            "{f:?} must be rejected (Extended)"
        );
    }
}

#[test]
fn protocol_before_direction_is_accepted() {
    for f in [
        "tcp dst port 80",
        "tcp src and dst port 80",
        "tcp src or dst port 80",
        "udp dst port 53",
        "sctp src port 80",
        "tcp dst portrange 1-5",
    ] {
        assert!(pktbaffle::parse(f).is_ok(), "{f:?} must parse");
        compile(f, LinkType::Ethernet, Target::Classic)
            .unwrap_or_else(|e| panic!("compile({f:?}, Classic) failed: {e}"));
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

// ── Direction qualifier order (#195) ──────────────────────────────────────────
// libpcap 1.10.3 accepts both `src or dst` and `dst or src` (same for `and`),
// and rejects a dangling `src and X` / `dst or X` without the opposite keyword.

#[test]
fn dst_first_direction_qualifiers_match_src_first() {
    for (dst_first, src_first) in [
        ("dst or src host 1.2.3.4", "src or dst host 1.2.3.4"),
        ("dst and src port 80", "src and dst port 80"),
        ("dst or src net 10.0.0.0/8", "src or dst net 10.0.0.0/8"),
        (
            "ip6 dst or src host 2001:db8::1",
            "ip6 src or dst host 2001:db8::1",
        ),
        (
            "ether dst and src host aa:bb:cc:dd:ee:ff",
            "ether src and dst host aa:bb:cc:dd:ee:ff",
        ),
        (
            "tcp dst and src portrange 80-90",
            "tcp src and dst portrange 80-90",
        ),
        ("not dst or src host 1.2.3.4", "not src or dst host 1.2.3.4"),
    ] {
        assert_eq!(
            ast(dst_first),
            ast(src_first),
            "{dst_first:?} vs {src_first:?}"
        );
        for target in [Target::Classic, Target::Extended] {
            assert!(
                compile(dst_first, LinkType::Ethernet, target).is_ok(),
                "{dst_first:?} on {target:?}"
            );
        }
    }
}

#[test]
fn dangling_direction_connectives_are_errors() {
    for f in [
        "src and host 1.2.3.4",
        "src or port 80",
        "src and tcp port 80",
        "src and 1.2.3.4",
        "ether src or aa:bb:cc:dd:ee:ff",
    ] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Numeric field bounds (#161) ───────────────────────────────────────────────
// libpcap 1.10.3 rejects vlan > 4095 and mpls > 1048575, and out-of-range
// protocol numbers must not silently wrap into a different valid value.

#[test]
fn out_of_range_numeric_fields_are_rejected() {
    for f in [
        "vlan 4096",
        "vlan 65536",
        "vlan 65636",
        "vlan 4294967297",
        "mpls 1048576",
        "mpls 4294967296",
        "mpls 4294967297",
        "proto 256",
        "proto 262",
        "proto 0x10006",
        "ether proto 0x10800",
        "ether proto 65536",
        "ip proto 262",
    ] {
        for target in [Target::Classic, Target::Extended] {
            assert!(
                compile(f, LinkType::Ethernet, target).is_err(),
                "{f:?} must be rejected on {target:?}"
            );
        }
    }
    let vlan_err = compile("vlan 65636", LinkType::Ethernet, Target::Classic)
        .unwrap_err()
        .to_string();
    assert!(
        vlan_err.contains("VLAN tag 65636 greater than maximum 4095"),
        "got: {vlan_err}"
    );
    let mpls_err = compile("mpls 1048576", LinkType::Ethernet, Target::Classic)
        .unwrap_err()
        .to_string();
    assert!(
        mpls_err.contains("MPLS label 1048576 greater than maximum 1048575"),
        "got: {mpls_err}"
    );
}

#[test]
fn numeric_field_boundaries_still_compile() {
    for f in [
        "vlan 4095",
        "mpls 1048575",
        "ether proto 0xffff",
        "proto 255",
        "ip proto 255",
    ] {
        for target in [Target::Classic, Target::Extended] {
            assert!(
                compile(f, LinkType::Ethernet, target).is_ok(),
                "{f:?} must compile on {target:?}"
            );
        }
    }
}

/// Bare `proto` takes a number only; libpcap 1.10.3 gives a syntax error for
/// the names.
#[test]
fn bare_proto_rejects_protocol_names() {
    for f in ["proto tcp", "proto udp", "proto icmp", "proto ah"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

/// `\name` and names that are no keywords, as libpcap 1.10.3 resolves them
/// (#170). A name builds what its number does.
#[test]
fn protocol_names_are_their_numbers() {
    for (named, numeric) in [
        (r"ip proto \tcp", "ip proto 6"),
        (r"ip proto \icmp", "ip proto 1"),
        (r"ip proto \vrrp", "ip proto 112"),
        (r"ip6 proto \udp", "ip6 proto 17"),
        (r"ip protochain \tcp", "ip protochain 6"),
        (r"ip6 protochain \tcp", "ip6 protochain 6"),
        ("protochain 6", "ip protochain 6 or ip6 protochain 6"),
        (r"protochain \tcp", "protochain 6"),
        (r"proto \udp", "proto 17"),
        ("proto gre", "proto 47"),
        ("ip proto gre", "ip proto 47"),
        (r"ip proto \gre", "ip proto 47"),
        ("ip proto ospf", "ip proto 89"),
        ("ip proto TCP", "ip proto 6"),
        ("ip proto IPSEC-AH", "ip proto 51"),
        ("ip6 proto ipv6-icmp", "ip6 proto 58"),
        (r"ip proto\tcp", "ip proto 6"),
        (r"ip proto \tcp or \udp", "ip proto 6 or ip proto 17"),
        (r"ip proto (\tcp or 17)", "ip proto 6 or ip proto 17"),
        (r"ip proto not \tcp", "not ip proto 6"),
        // Without the `\`, `udp` is a primitive and does not inherit.
        (r"ip proto \tcp or udp", "ip proto 6 or udp"),
        (r"ether proto \ip", "ether proto 0x800"),
        (r"ether proto \ip6", "ether proto 0x86dd"),
        (r"ether proto \arp", "ether proto 0x806"),
        (r"ether proto \rarp", "ether proto 0x8035"),
        (r"ether proto \decnet", "ether proto 0x6003"),
        (r"ether proto \lat", "ether proto 0x6004"),
        (r"ether proto \mopdl", "ether proto 0x6001"),
        (r"ether proto \moprc", "ether proto 0x6002"),
        (r"ether proto \sca", "ether proto 0x6007"),
        ("ether proto loopback", "ether proto 0x9000"),
        (r"ether proto \aarp", "ether proto 0x80f3"),
        (r"ether proto \atalk", "ether proto 0x809b"),
        (r"ether proto \ipx", "ether proto 0xe0"),
        (r"ether proto \iso", "ether proto 0xfe"),
        (r"ether proto \netbeui", "ether proto 0xf0"),
        (r"ether proto \stp", "ether proto 0x42"),
        // Accepted without the `\`, as an extension.
        ("ether proto stp or decnet", "ether proto 0x42 or decnet"),
        ("iso proto isis", "iso proto 0x83"),
        ("ip proto isis", "ip proto 124"),
        (
            r"ether proto \ip or \arp",
            "ether proto 0x800 or ether proto 0x806",
        ),
    ] {
        assert_eq!(ast(named), ast(numeric), "{named:?} vs {numeric:?}");
    }
}

/// The keywords of #176 are short for these, as in libpcap's `gen_proto_abbrev`.
#[test]
fn link_protocol_keywords_are_their_numbers() {
    for (keyword, long) in [
        ("aarp", "ether proto 0x80f3"),
        ("atalk", "ether proto 0x809b"),
        ("decnet", "ether proto 0x6003"),
        ("ipx", "ether proto 0xe0"),
        ("iso", "ether proto 0xfe"),
        ("lat", "ether proto 0x6004"),
        ("mopdl", "ether proto 0x6001"),
        ("moprc", "ether proto 0x6002"),
        ("netbeui", "ether proto 0xf0"),
        ("sca", "ether proto 0x6007"),
        ("stp", "ether proto 0x42"),
        ("clnp", "iso proto 0x81"),
        ("esis", "iso proto 0x82"),
        ("es-is", r"iso proto \esis"),
        ("isis", "iso proto 0x83"),
        ("is-is", r"iso proto \isis"),
        ("carp", "ip proto 112"),
        ("carp[0] = 1", "vrrp[0] = 1"),
        (
            "link host 00:11:22:33:44:55",
            "ether host 00:11:22:33:44:55",
        ),
        ("link src 00:11:22:33:44:55", "ether src 00:11:22:33:44:55"),
        ("link broadcast", "ether broadcast"),
        ("link multicast", "ether multicast"),
        ("link proto 0x800", "ether proto 0x800"),
        ("link[0] & 1 != 0", "ether[0] & 1 != 0"),
        // So are the rest of libpcap's words for it (#197).
        ("ppp[0] = 1", "ether[0] = 1"),
        ("ip[0] = slip[1]", "ip[0] = ether[1]"),
        ("fddi src 00:11:22:33:44:55", "ether src 00:11:22:33:44:55"),
        ("tr multicast", "ether multicast"),
        ("wlan proto 0x800", "ether proto 0x800"),
        // LLC types and IS-IS PDU types (#297).
        ("llc RR", "llc rr"),
        ("iih", "isis proto 15 or isis proto 16 or isis proto 17"),
        ("csnp", "is-is proto (24 or 25)"),
        ("decnet host 10.1", "decnet src or dst host 10241"),
        (
            "decnet src 10.1 or 10.2",
            "decnet src 10.1 or decnet src 10.2",
        ),
        // Syntax that libpcap 1.10.5 accepts (#307).
        ("vlan (5)", "vlan 5"),
        ("not vlan ((5)) and (ip)", "not vlan 5 and ip"),
        ("vlan and (ip)", "vlan and ip"),
        ("mpls (5) and mpls (6)", "mpls 5 and mpls 6"),
        ("(pppoes (5))", "pppoes 5"),
        ("length > 64", "len > 64"),
        ("length - 14 > 100", "len - 14 > 100"),
        ("ip[length - 30] = 1", "ip[len - 30] = 1"),
        ("byte 0 = 1", "ether[0] = 1"),
        ("byte 0 == 1", "ether[0] = 1"),
        ("byte 0x10 < 5", "ether[16] < 5"),
        ("not byte 0 > 5", "not ether[0] > 5"),
        ("byte 0 & 1", "ether[0] & 1 != 0"),
        ("byte 0 | 1 or ip", "ether[0] | 1 != 0 or ip"),
        ("byte 4294967295 = 0", "ether[-1] = 0"),
        // A keyword does not inherit a qualifier.
        ("port 80 or stp", "port 80 or ether proto 0x42"),
        ("not stp", "not ether proto 0x42"),
        ("iso proto (0x82 or 0x83)", "esis or isis"),
    ] {
        assert_eq!(ast(keyword), ast(long), "{keyword:?} vs {long:?}");
    }
}

#[test]
fn unknown_protocol_names_are_rejected() {
    // libpcap 1.10.3 has no `icmp6` or `igrp` either: they are only keywords.
    for (filter, name) in [
        (r"ip proto \icmp6", "icmp6"),
        (r"ip proto \igrp", "igrp"),
        (r"proto \icmp6", "icmp6"),
        ("ip proto foo", "foo"),
        (r"ip proto \6", "6"),
        (r"ip proto \tcp&&udp", "tcp&&udp"),
    ] {
        let err = pktbaffle::parse(filter).expect_err(filter).to_string();
        let want = format!("unknown ip proto '{name}'");
        assert!(err.contains(&want), "{filter:?}: {err}");
    }
    let err = pktbaffle::parse(r"ether proto \foo")
        .unwrap_err()
        .to_string();
    assert!(err.contains("ether proto 'foo'"), "{err}");
    // `isis` is no EtherType, and `stp` no OSI protocol.
    for f in [r"ether proto \isis", r"iso proto \stp", "iso proto 256"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
    // A name is an id: it needs a qualifier, and one that takes names.
    for f in [r"\tcp", r"ip \tcp", r"tcp or \udp", r"host \foo"] {
        assert!(pktbaffle::parse(f).is_err(), "{f:?} must be rejected");
    }
}

/// Every numeric field accepts its maximum and names the field, the value and
/// the maximum when rejecting more. (The lexer rejects numbers over 32 bits.)
#[test]
fn every_numeric_field_is_bounded() {
    for (prefix, what, max) in [
        ("vlan", "VLAN tag", 4095u64),
        ("mpls", "MPLS label", 0xf_ffff),
        ("pppoes", "PPPoE session number", 0xffff),
        ("proto", "IP protocol number", 0xff),
        ("ip proto", "IP protocol number", 0xff),
        ("ip6 proto", "IP protocol number", 0xff),
        ("ip protochain", "IP protocol number", 0xff),
        ("protochain", "IP protocol number", 0xff),
        ("ether proto", "EtherType", 0xffff),
        ("isis proto", "IS-IS PDU type", 0xff),
        ("decnet host", "DECnet address", 0xffff),
        ("port", "port number", 0xffff),
        ("tcp dst port", "port number", 0xffff),
        ("portrange 1-", "port number", 0xffff),
        ("net 0.0.0.0/", "IPv4 prefix length", 32),
        ("net ::/", "IPv6 prefix length", 128),
    ] {
        let f = format!("{prefix} {max}");
        assert!(pktbaffle::parse(&f).is_ok(), "{f:?} must parse");
        for n in [max + 1, 0xffff_ffff] {
            let f = format!("{prefix} {n}");
            let err = pktbaffle::parse(&f).expect_err(&f).to_string();
            let want = format!("{what} {n} greater than maximum {max}");
            assert!(err.contains(&want), "{f:?}: {err}");
        }
    }
    assert!(pktbaffle::parse("portrange 1-65535").is_ok());
    for (f, n) in [("portrange 1-65536", 65536), ("portrange 70000-1", 70000)] {
        let err = pktbaffle::parse(f).expect_err(f).to_string();
        let want = format!("port number {n} greater than maximum 65535");
        assert!(err.contains(&want), "{f:?}: {err}");
    }
}

// ── Reversed portrange bounds (#153) ──────────────────────────────────────────
// libpcap 1.10.3 swaps `portrange LO-HI` when LO > HI; every spelling shares
// `parse_portrange`.

#[test]
fn reversed_portrange_bounds_are_swapped() {
    for (reversed, sorted) in [
        ("portrange 100-50", "portrange 50-100"),
        ("src portrange 100-50", "src portrange 50-100"),
        ("dst portrange 2032-1000", "dst portrange 1000-2032"),
        ("tcp portrange 90-60", "tcp portrange 60-90"),
        ("udp src portrange 2000-1000", "udp src portrange 1000-2000"),
        ("tcp dst portrange 65535-0", "tcp dst portrange 0-65535"),
    ] {
        assert_eq!(ast(reversed), ast(sorted), "{reversed:?} vs {sorted:?}");
        let classic_rev = compile(reversed, LinkType::Ethernet, Target::Classic).unwrap();
        let classic_sorted = compile(sorted, LinkType::Ethernet, Target::Classic).unwrap();
        assert_eq!(
            classic_rev.instructions(),
            classic_sorted.instructions(),
            "{reversed:?} vs {sorted:?} on Classic"
        );
        let extended_rev = compile(reversed, LinkType::Ethernet, Target::Extended).unwrap();
        let extended_sorted = compile(sorted, LinkType::Ethernet, Target::Extended).unwrap();
        assert_eq!(
            extended_rev.as_extended().unwrap().instructions(),
            extended_sorted.as_extended().unwrap().instructions(),
            "{reversed:?} vs {sorted:?} on Extended"
        );
    }
}

// ── Byte accesses carry their header checks (#131) ───────────────────────────
// What libpcap 1.10.3 checks before the load (`tcpdump -d`).

/// The terms of an `and` chain.
fn and_terms(e: &pktbaffle::ast::Expr) -> Vec<&pktbaffle::ast::Primitive> {
    use pktbaffle::ast::Expr;
    match e {
        Expr::And(a, b) => [and_terms(a), and_terms(b)].concat(),
        Expr::Primitive(p) => vec![p],
        other => panic!("not an `and` chain: {other:?}"),
    }
}

#[test]
fn byte_access_parses_as_header_checks_and_access() {
    use pktbaffle::ast::{ArithTerm, Layer, Primitive, Proto};

    for (filter, proto, layer) in [
        ("ip[8] = 64", Proto::Ip, Layer::Net),
        ("ip6[6] = 6", Proto::Ip6, Layer::Net),
        ("tcp[13] = 2", Proto::Num(6), Layer::Trans),
        ("udp[0:2] = 53", Proto::Num(17), Layer::Trans),
        ("icmp[0] = 8", Proto::Icmp, Layer::Trans),
    ] {
        let expr = ast(filter);
        let terms = and_terms(&expr);
        assert_eq!(terms[0], &Primitive::Proto(proto), "{filter}");
        let Some(Primitive::Relation(relation)) = terms.last() else {
            panic!("{filter}: {terms:?}");
        };
        let ArithTerm::Load(load) = relation.left.terms()[0] else {
            panic!("{filter}: {relation:?}");
        };
        assert_eq!(load.layer, layer, "{filter}");
        // Transport accesses also require "not a later fragment":
        // ip[6:2] & 0x1fff = 0.
        if layer == Layer::Trans {
            assert_eq!(terms.len(), 3, "{filter}");
            let fragment_check = ast("ip[6:2] & 0x1fff = 0");
            assert_eq!(terms[1], and_terms(&fragment_check)[1], "{filter}");
        } else {
            assert_eq!(terms.len(), 2, "{filter}");
        }
    }

    for filter in ["tcp[0:3] = 0", "ip[0:0] = 0", "udp[] = 0", "tcp[13] &"] {
        assert!(pktbaffle::parse(filter).is_err(), "{filter}");
    }
}

/// The changelog says that every public `ast` enum is `#[non_exhaustive]` (#218).
#[test]
fn ast_enums_are_non_exhaustive() {
    let lines: Vec<&str> = include_str!("../src/ast.rs").lines().collect();
    let enums: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].starts_with("pub enum "))
        .collect();
    assert!(!enums.is_empty());
    for i in enums {
        assert_eq!(lines[i - 1], "#[non_exhaustive]", "{}", lines[i]);
    }
}
