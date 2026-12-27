//! Tests for the guard-eliding codegen and post-resolution peephole passes.
//!
//! Two sections:
//! - Shape pins: compound filters must compile to the compact, libpcap-style
//!   layouts (no re-checked guards, no `ja` trampolines on hot paths).
//! - VM semantics (behind the `vm` feature): the optimizations must not
//!   change which packets match, including the corner cases they are most
//!   likely to break — guard elision across AND, guard hoisting in front of
//!   OR, and invalidation of the cached transport offset when X is
//!   clobbered between OR arms.

use pktbaffle::bpf::Insn;
use pktbaffle::{compile, LinkType, Target};

const LDH_ABS: u16 = 0x28;
const LDB_ABS: u16 = 0x30;
const LDH_IND: u16 = 0x48;
const LD_MEM: u16 = 0x60;
const LDX_MSH: u16 = 0xb1;
const JA: u16 = 0x05;
const AND_K: u16 = 0x54;
const JEQ_K: u16 = 0x15;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;
const ACCEPT: u32 = 0xffff_ffff;
const DROP: u32 = 0;

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

fn eth(filter: &str) -> Vec<Insn> {
    compile(filter, LinkType::Ethernet, Target::Classic)
        .unwrap_or_else(|e| panic!("compile({filter:?}): {e}"))
        .instructions()
        .to_vec()
}

// ─────────────────────────────────────────────────────────────────────────────
// Shape pins
// ─────────────────────────────────────────────────────────────────────────────

/// `tcp and port 80` must be exactly `tcp port 80`: the dual-stack port
/// prologue covers the protocol check, which is not emitted separately.
#[test]
fn tcp_and_port_80_is_tcp_port_80() {
    let prog = eth("tcp and port 80");
    assert_eq!(prog.len(), 18); // libpcap 1.10.3: 20
    assert_eq!(prog, eth("tcp port 80"));
}

/// `tcp` checks IPv4 and IPv6 as libpcap 1.10.3 does (12 instructions there),
/// looking through one IPv6 fragment header, with a single final comparison.
fn l4_check(tail: &[Insn]) -> Vec<Insn> {
    let mut prog = vec![
        insn(LDH_ABS, 0, 0, 12),
        insn(JEQ_K, 5, 0, 0x0800),                    // IPv4 → [7]
        insn(JEQ_K, 0, 4 + tail.len() as u8, 0x86dd), // neither → last insn
        insn(LDB_ABS, 0, 0, 20),                      // IPv6 next header
        insn(JEQ_K, 0, 3, 44),                        // no fragment header → tail
        insn(LDB_ABS, 0, 0, 54),                      // next header inside it
        insn(JA, 0, 0, 1),                            // → tail
        insn(LDB_ABS, 0, 0, 23),                      // IPv4 protocol
    ];
    prog.extend_from_slice(tail);
    prog
}

/// `tcp or udp` must load the protocol once and share it; jump threading
/// removes the OR trampoline.
#[test]
fn tcp_or_udp_is_canonical_12_instructions() {
    assert_eq!(
        eth("tcp or udp"),
        l4_check(&[
            insn(JEQ_K, 1, 0, 6),  // TCP → ACCEPT
            insn(JEQ_K, 0, 1, 17), // UDP → ACCEPT, else DROP
            insn(RET_K, 0, 0, ACCEPT),
            insn(RET_K, 0, 0, DROP),
        ])
    );
}

/// `not tcp` is `tcp` with accept and drop swapped — the NOT trampoline is
/// threaded away entirely.
#[test]
fn not_tcp_is_tcp_with_swapped_targets() {
    let ret = |k| insn(RET_K, 0, 0, k);
    let tcp = l4_check(&[insn(JEQ_K, 0, 1, 6), ret(ACCEPT), ret(DROP)]);
    assert_eq!(eth("tcp"), tcp);
    let mut not_tcp = l4_check(&[insn(JEQ_K, 1, 0, 6), ret(ACCEPT), ret(DROP)]);
    not_tcp[2].jf -= 1; // not IP → ACCEPT
    assert_eq!(eth("not tcp"), not_tcp);
}

/// A conjunct that only restates established facts adds no instructions.
#[test]
fn redundant_conjuncts_are_free() {
    assert_eq!(
        eth("ip and tcp"),
        eth("ip proto 6"),
        "'ip and tcp' ≡ 'ip proto 6'"
    );
    assert_eq!(
        eth("tcp and ip"),
        eth("ip proto 6"),
        "'tcp and ip' ≡ 'ip proto 6'"
    );
    assert_eq!(eth("tcp and tcp"), eth("tcp"), "'tcp and tcp' ≡ 'tcp'");
    assert_eq!(
        eth("ip6 and icmp6"),
        eth("icmp6"),
        "'ip6 and icmp6' ≡ 'icmp6'"
    );
    assert_eq!(
        eth("ip and host 1.2.3.4"),
        eth("ip host 1.2.3.4"),
        "'ip and host' ≡ 'ip host'"
    );
}

/// OR arms that all need the port prologue share a single hoisted copy:
/// exactly one MSH and one ethertype load in the whole program.
#[test]
fn or_of_ports_shares_one_prologue() {
    for filter in ["port 80 or port 443", "tcp port 80 or tcp port 443"] {
        let prog = eth(filter);
        let msh_count = prog.iter().filter(|i| i.code == LDX_MSH).count();
        assert_eq!(msh_count, 1, "{filter:?}: expected exactly one MSH");
        let eth_loads = prog
            .iter()
            .filter(|i| i.code == LDH_ABS && i.k == 12)
            .count();
        assert_eq!(
            eth_loads, 1,
            "{filter:?}: expected exactly one ethertype load"
        );
    }
}

/// `tcp and (port 80 or port 443)` runs every guard once and then only the
/// four port comparisons (libpcap 1.10.3: 23 instructions, in an order
/// that changes the verdict on some truncated packets).
#[test]
fn tcp_and_port_or_port_is_24_instructions() {
    let prog = eth("tcp and (port 80 or port 443)");
    assert_eq!(prog.len(), 24);
    // One guard each: ethertype, protocol, fragment, MSH.
    assert_eq!(prog.iter().filter(|i| i.code == LDX_MSH).count(), 1);
    assert_eq!(prog.iter().filter(|i| i.code == JSET_K).count(), 1);
    assert_eq!(
        prog.iter()
            .filter(|i| i.code == LDH_ABS && i.k == 12)
            .count(),
        1
    );
    // Four port comparisons, src/dst × 80/443, of two loads.
    let count = |code| prog.iter().filter(|i| i.code == code).count();
    assert_eq!((count(LDH_IND), count(LD_MEM)), (2, 2));
}

/// Loads from the packet, the instructions Linux expands most.
fn packet_loads(prog: &[Insn]) -> usize {
    let is_load = |i: &&Insn| matches!(i.code & 0xe7, 0x20 | 0x40) || i.code == LDX_MSH;
    prog.iter().filter(is_load).count()
}

/// A list loads each field once, however long it is, and 250 terms fit the
/// default `net.core.optmem_max` of Linux 6.6, which refuses a filter over
/// about 2546 instructions once expanded: up to 19 for a load, 2 for others
/// (#265).
#[test]
fn list_length_does_not_add_packet_loads() {
    let port = |i: usize| (i + 1).to_string();
    let host = |i: usize| format!("10.0.{}.{}", i / 250, i % 250);
    let range = |i: usize| format!("{}-{}", 10 * i + 1, 10 * i + 5);
    type Arg<'a> = &'a dyn Fn(usize) -> String;
    // (operator, term, its argument, loads on Ethernet and RawIp). On Ethernet
    // a `host` list also loads the addresses of ARP and RARP (#140).
    let lists: [(&str, &str, Arg, usize); 11] = [
        ("or", "port", &port, 7),
        ("and", "not port", &port, 7),
        ("or", "tcp dst port", &port, 6),
        ("and", "not tcp dst port", &port, 6),
        ("or", "host", &host, 3),
        ("and", "not host", &host, 3),
        ("or", "src host", &host, 2),
        ("or", "arp host", &host, 3),
        ("or", "portrange", &range, 7),
        ("and", "not portrange", &range, 7),
        ("and", "not udp dst portrange", &range, 6),
    ];
    for link in [LinkType::Ethernet, LinkType::RawIp] {
        for (op, term, arg, mut loads) in lists {
            if link == LinkType::RawIp && term.starts_with("arp") {
                continue;
            }
            if link == LinkType::Ethernet && !term.starts_with("arp") {
                loads += match term {
                    "src host" => 1,
                    t if t.ends_with("host") => 2,
                    _ => 0,
                };
            }
            for n in [3, 50, 250] {
                let terms: Vec<_> = (0..n).map(|i| format!("{term} {}", arg(i))).collect();
                let prog = compile(&terms.join(&format!(" {op} ")), link, Target::Classic)
                    .unwrap_or_else(|e| panic!("{n} x {term:?}: {e}"));
                let prog = prog.as_classic().unwrap().instructions();
                assert_eq!(packet_loads(prog), loads, "{n} x {term:?} on {link:?}");
                if !term.contains("range") {
                    let expanded = 19 * loads + 2 * (prog.len() - loads);
                    assert!(expanded < 2546, "{n} x {term:?}: {expanded}");
                }
            }
        }
    }
}

/// Fields only some terms read must not cost a store per term.
#[test]
fn long_src_and_dst_list_still_fits() {
    let pair = |i: usize| {
        format!(
            "(src host 10.0.{0}.{1} and dst host 10.1.{0}.{1})",
            i / 250,
            i % 250
        )
    };
    let filter = |n| {
        let pairs: Vec<_> = (0..n).map(pair).collect();
        format!("{} or host 1.1.1.1 or host 2.2.2.2", pairs.join(" or "))
    };
    // Twice the size with ARP and RARP (#140): libpcap 1.10.3 needs 4841
    // instructions for 500 pairs.
    eth(&filter(500));
    eth(&filter(1000)
        .replace("(src", "(ip src")
        .replace("and dst", "and ip dst"));
    compile(&filter(1000), LinkType::RawIp, Target::Classic).unwrap();
}

/// The programs of libpcap 1.10.3 (`tcpdump -d`), which returns 262144 where
/// these return 0xffffffff: IPv4, then ARP and RARP (#140, #190).
#[test]
fn host_and_net_programs_are_libpcaps() {
    let ld = |k| insn(0x20, 0, 0, k);
    let jeq = |k, jt, jf| insn(JEQ_K, jt, jf, k);
    let mask = insn(AND_K, 0, 0, 0xffff_0000);
    let ret = |k| insn(RET_K, 0, 0, k);
    #[rustfmt::skip]
    let host_10 = [
        insn(LDH_ABS, 0, 0, 12), jeq(0x0800, 0, 4),
        ld(26), jeq(10, 8, 0), ld(30), jeq(10, 6, 7),
        jeq(0x0806, 1, 0), jeq(0x8035, 0, 5),
        ld(28), jeq(10, 2, 0), ld(38), jeq(10, 0, 1),
        ret(ACCEPT), ret(DROP),
    ];
    assert_eq!(eth("host 10"), host_10);
    let net = 0x0100_0000;
    #[rustfmt::skip]
    let net_256 = [
        insn(LDH_ABS, 0, 0, 12), jeq(0x0800, 0, 6),
        ld(26), mask, jeq(net, 11, 0), ld(30), mask, jeq(net, 8, 9),
        jeq(0x0806, 1, 0), jeq(0x8035, 0, 7),
        ld(28), mask, jeq(net, 3, 0), ld(38), mask, jeq(net, 0, 1),
        ret(ACCEPT), ret(DROP),
    ];
    assert_eq!(eth("net 256"), net_256);
}

/// The guards in front of a `not` chain stay shared.
#[test]
fn not_port_chain_after_a_protocol_shares_one_prologue() {
    let prog = eth("tcp and not port 1 and not port 2 and not port 3");
    assert_eq!(prog.iter().filter(|i| i.code == LDX_MSH).count(), 1);
    assert_eq!(
        eth("not port 1 and not port 2 and not port 3"),
        eth("not (port 1 or port 2 or port 3)")
    );
}

/// Compounds carry no `ja` after jump threading beyond the one that joins the
/// IPv4 and IPv6 paths of the single shared check.
#[test]
fn no_ja_trampolines_in_simple_compounds() {
    for filter in [
        "tcp or udp",
        "not tcp",
        "tcp and port 80",
        "not (tcp and port 80)",
    ] {
        let prog = eth(filter);
        assert_eq!(
            prog.iter().filter(|i| i.code == JA).count(),
            1,
            "{filter:?} should need no other ja after threading: {prog:?}"
        );
    }
}

/// On RawIp, `ip` checks the version nibble, as libpcap 1.10.3 does.
#[test]
fn rawip_ip_checks_version_nibble() {
    let prog = compile("ip", LinkType::RawIp, Target::Classic).unwrap();
    assert_eq!(
        prog.instructions(),
        [
            insn(LDB_ABS, 0, 0, 0),
            insn(AND_K, 0, 0, 0xf0),
            insn(JEQ_K, 0, 1, 0x40),
            insn(RET_K, 0, 0, ACCEPT),
            insn(RET_K, 0, 0, DROP),
        ]
    );
}

/// The fragment guard and MSH stay present when the prologue is elided into
/// an AND chain — only the duplicated checks disappear.
#[test]
fn elided_prologue_keeps_fragment_guard_and_msh() {
    for filter in ["tcp and port 80", "tcp and portrange 1000-2000"] {
        let prog = eth(filter);
        assert!(
            prog.iter().any(|i| i.code == JSET_K && i.k == 0x1fff),
            "{filter:?} must keep the fragment guard"
        );
        assert!(
            prog.iter().any(|i| i.code == LDX_MSH),
            "{filter:?} must keep the MSH load"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// VM semantics
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "vm")]
mod semantics {
    use super::*;

    fn matches(filter: &str, pkt: &[u8]) -> bool {
        matches_on(filter, LinkType::Ethernet, pkt)
    }

    /// `filter` compiled for Ethernet, or `None` if no packet can match it: an
    /// error, as in libpcap 1.10.3.
    fn satisfiable(filter: &str) -> Option<pktbaffle::Program> {
        match compile(filter, LinkType::Ethernet, Target::Classic) {
            Err(e) if e.to_string().contains("rejects all packets") => None,
            result => Some(result.unwrap_or_else(|e| panic!("compile({filter:?}): {e}"))),
        }
    }

    fn matches_on(filter: &str, link: LinkType, pkt: &[u8]) -> bool {
        let prog = compile(filter, link, Target::Classic)
            .unwrap_or_else(|e| panic!("compile({filter:?}): {e}"));
        prog.as_classic().unwrap().matches(pkt)
    }

    // ── packet builders ──────────────────────────────────────────────────────

    /// Ethernet + IPv4 (with `opt_words` option words) + 8 bytes of L4 header
    /// carrying src/dst ports, then 4 payload bytes.
    fn v4(proto: u8, sport: u16, dport: u16, frag: u16, opt_words: u8) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&0x0800u16.to_be_bytes());
        let ihl = 5 + opt_words;
        p.push(0x40 | ihl); // version 4 + IHL
        p.push(0);
        let total = 20 + opt_words as u16 * 4 + 12;
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0, 0]); // id
        p.extend_from_slice(&frag.to_be_bytes()); // flags + fragment offset
        p.push(64); // TTL
        p.push(proto);
        p.extend_from_slice(&[0, 0]); // checksum
        p.extend_from_slice(&[10, 0, 0, 1]); // src IP
        p.extend_from_slice(&[10, 0, 0, 2]); // dst IP
        p.resize(p.len() + opt_words as usize * 4, 0);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 1]); // seq / rest of L4 header
        p.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        p
    }

    /// Ethernet + IPv6 + 8 bytes of L4 header carrying src/dst ports.
    fn v6(nh: u8, sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&0x86ddu16.to_be_bytes());
        p.push(0x60); // version 6
        p.extend_from_slice(&[0, 0, 0]); // traffic class + flow label
        p.extend_from_slice(&12u16.to_be_bytes()); // payload length
        p.push(nh);
        p.push(64); // hop limit
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 1]);
        p.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        p
    }

    fn tcp4(sport: u16, dport: u16) -> Vec<u8> {
        v4(6, sport, dport, 0, 0)
    }
    fn udp4(sport: u16, dport: u16) -> Vec<u8> {
        v4(17, sport, dport, 0, 0)
    }
    fn tcp6(sport: u16, dport: u16) -> Vec<u8> {
        v6(6, sport, dport)
    }

    fn arp() -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&0x0806u16.to_be_bytes());
        p.resize(p.len() + 28, 0);
        p
    }

    // ── guard elision across AND ─────────────────────────────────────────────

    #[test]
    fn tcp_and_port_80_semantics() {
        assert!(matches("tcp and port 80", &tcp4(80, 12345)));
        assert!(matches("tcp and port 80", &tcp4(12345, 80)));
        assert!(!matches("tcp and port 80", &tcp4(81, 12345)));
        assert!(!matches("tcp and port 80", &udp4(80, 12345)));
        // `tcp` is dual-stack (libpcap 1.10.3; #130).
        assert!(matches("tcp and port 80", &tcp6(80, 12345)));
        assert!(!matches("tcp and port 80", &v6(17, 80, 12345)));
        // Non-first fragment: the elided prologue must keep the frag guard.
        assert!(!matches("tcp and port 80", &v4(6, 80, 443, 0x0005, 0)));
        // IP options: MSH must still locate the transport header.
        assert!(matches("tcp and port 80", &v4(6, 80, 443, 0, 2)));
        assert!(!matches("tcp and port 80", &v4(6, 90, 443, 0, 2)));
    }

    #[test]
    fn chained_port_filters_reuse_one_prologue() {
        let f = "src port 80 and dst port 443";
        assert!(matches(f, &tcp4(80, 443)));
        assert!(matches(f, &udp4(80, 443)));
        assert!(!matches(f, &tcp4(443, 80)));
        assert!(!matches(f, &tcp4(80, 80)));
    }

    #[test]
    fn port_then_proto_qualified_port_narrows() {
        // The second primitive needs a narrower protocol set than the
        // established prologue provides and must re-check.
        let f = "port 80 and tcp port 80";
        assert!(matches(f, &tcp4(80, 1)));
        assert!(!matches(f, &udp4(80, 1)));
    }

    #[test]
    fn tcp_and_not_port_22_semantics() {
        assert!(matches("tcp and not port 22", &tcp4(80, 443)));
        assert!(!matches("tcp and not port 22", &tcp4(22, 443)));
        assert!(!matches("tcp and not port 22", &tcp4(443, 22)));
        assert!(!matches("tcp and not port 22", &udp4(80, 443)));
    }

    // ── guard hoisting in front of OR ────────────────────────────────────────

    #[test]
    fn or_of_ports_semantics() {
        let f = "port 80 or port 443";
        assert!(matches(f, &tcp4(80, 1)));
        assert!(matches(f, &tcp4(1, 443)));
        assert!(matches(f, &udp4(443, 1)));
        // The hoisted prologue must keep the IPv6 path alive.
        assert!(matches(f, &tcp6(1, 443)));
        assert!(!matches(f, &tcp4(1, 2)));
        assert!(!matches(f, &v4(1, 80, 443, 0, 0))); // ICMP has no ports
        assert!(!matches(f, &arp()));
    }

    #[test]
    fn or_of_protos_semantics() {
        let f = "tcp or udp";
        assert!(matches(f, &tcp4(1, 2)));
        assert!(matches(f, &udp4(1, 2)));
        assert!(!matches(f, &v4(1, 0, 0, 0, 0))); // ICMP
        assert!(!matches(f, &arp()));
        // Dual-stack, as in libpcap 1.10.3 (#130).
        assert!(matches(f, &tcp6(1, 2)));
        assert!(!matches(f, &v6(58, 0, 0))); // ICMPv6
    }

    #[test]
    fn or_of_proto_port_conjunctions_semantics() {
        let f = "(tcp and port 80) or (udp and port 53)";
        assert!(matches(f, &tcp4(80, 1)));
        assert!(matches(f, &udp4(1, 53)));
        assert!(!matches(f, &tcp4(53, 1)));
        assert!(!matches(f, &udp4(80, 1)));
        // Dual-stack, as in libpcap 1.10.3 (#130).
        assert!(matches(f, &tcp6(80, 1)));
        assert!(!matches(f, &tcp6(53, 1)));
    }

    #[test]
    fn or_of_hosts_semantics() {
        let f = "host 10.0.0.1 or host 10.0.0.2 or host 10.0.0.9";
        assert!(matches(f, &tcp4(1, 2))); // src 10.0.0.1, dst 10.0.0.2
        let mut other = tcp4(1, 2);
        other[26..30].copy_from_slice(&[10, 0, 0, 7]); // src
        other[30..34].copy_from_slice(&[10, 0, 0, 8]); // dst
        assert!(!matches(f, &other));
        other[30..34].copy_from_slice(&[10, 0, 0, 9]);
        assert!(matches(f, &other));
    }

    // ── X-clobber invalidation between OR arms ──────────────────────────────

    /// The left arm's transport byte-access clobbers X after the hoisted
    /// prologue; the right arm must re-establish the transport offset rather
    /// than trust the stale X. On IPv6 a stale X is observable: MSH applied
    /// to the IPv6 header yields a wrong offset.
    #[test]
    fn x_clobber_between_or_arms_is_reestablished() {
        let f = "(port 80 and tcp[0] = tcp[4]) or port 443";
        // IPv6 TCP src 80 → enters the left arm, whose byte access mangles
        // X (MSH applied to the IPv6 header); tcp[0] ≠ tcp[4] fails the arm;
        // the right arm must still match dst port 443 at the proper IPv6
        // transport offset. With a stale X the load lands far outside the
        // transport header.
        assert!(matches(f, &tcp6(80, 443)));
        // Same packet but dst 444: the right arm must fail.
        assert!(!matches(f, &tcp6(80, 444)));
        // IPv4: force tcp[0] (0x00, sport high byte) ≠ tcp[4] so the left
        // arm fails after clobbering X.
        let mut hit = tcp4(80, 443);
        hit[14 + 20 + 4] = 7;
        assert!(matches(f, &hit));
        let mut miss = tcp4(80, 444);
        miss[14 + 20 + 4] = 7;
        assert!(!matches(f, &miss));
        // When the byte equality holds, the left arm accepts on its own.
        assert!(matches(f, &tcp4(80, 444)));
    }

    // ── NOT around compounds ─────────────────────────────────────────────────

    #[test]
    fn not_of_conjunction_semantics() {
        let f = "not (tcp and port 80)";
        assert!(!matches(f, &tcp4(80, 1)));
        assert!(!matches(f, &tcp4(1, 80)));
        assert!(matches(f, &tcp4(1, 2)));
        assert!(matches(f, &udp4(80, 1)));
        assert!(matches(f, &arp()));
    }

    #[test]
    fn vlan_then_ip_needs_a_whole_tag() {
        // `ip` is tested behind the tag, so neither a plain IPv4 frame nor one
        // that merely has the tag's ethertype matches.
        let f = "vlan and ip and tcp port 80";
        assert!(!matches(f, &tcp4(80, 1)));
        let mut tagged = tcp4(80, 1);
        tagged[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        assert!(!matches(f, &tagged));
    }

    // ── other link types ─────────────────────────────────────────────────────

    #[test]
    fn rawip_elision_semantics() {
        let f = "tcp and port 80";
        // Strip the 14-byte Ethernet header for RawIp.
        assert!(matches_on(f, LinkType::RawIp, &tcp4(80, 1)[14..]));
        assert!(!matches_on(f, LinkType::RawIp, &udp4(80, 1)[14..]));
        assert!(!matches_on(f, LinkType::RawIp, &tcp4(81, 82)[14..]));
        assert!(matches_on("ip", LinkType::RawIp, &tcp4(1, 2)[14..]));
        assert!(!matches_on("ip", LinkType::RawIp, &tcp6(1, 2)[14..]));
    }

    // ── compositional equivalence ────────────────────────────────────────────

    /// For every pair of primitives and every corpus packet, the compiled
    /// compound must agree with the boolean combination of the individually
    /// compiled primitives. This cross-checks guard elision and hoisting:
    /// each primitive compiled alone carries no inherited facts, so any
    /// unsound elision in the compound shows up as a mismatch.
    ///
    /// `vlan`, `mpls` and `pppoes` are left out: they change what later
    /// primitives mean (see `ENCAP_VERDICTS` in `vm_parity.rs`).
    ///
    /// Packets are sized so no in-pool primitive performs an out-of-bounds
    /// load on them; an OOB aborts the whole program rather than just one
    /// arm, which would make the OR comparison invalid.
    #[test]
    fn compositional_semantics_against_primitive_pool() {
        let pool = [
            "tcp",
            "udp",
            "icmp",
            "ip",
            "ip6",
            "arp",
            "host 10.0.0.1",
            "src host 10.0.0.2",
            "host 2001:db8::1",
            "net 10.0.0.0/8",
            "net fc00::/7",
            "port 80",
            "src port 80",
            "dst port 443",
            "portrange 53-100",
            "tcp port 80",
            "udp port 53",
            "sctp port 9899",
            "ether host aa:bb:cc:dd:ee:ff",
            "ether multicast",
            "ether proto 0x8100",
            "pppoed",
            "ip multicast",
            "ip broadcast",
            "ip6 multicast",
            "icmp6",
            "proto 47",
            "ip6 proto 58",
            "len > 50",
            "tcp[13] & 0x02 != 0",
        ];

        let mut corpus: Vec<Vec<u8>> = vec![
            tcp4(80, 443),
            tcp4(443, 80),
            tcp4(22, 23),
            udp4(53, 1024),
            udp4(80, 53),
            v4(1, 0, 0, 0, 0),         // ICMP
            v4(47, 0, 0, 0, 0),        // GRE
            v4(6, 80, 443, 0x0005, 0), // non-first fragment
            v4(6, 80, 443, 0, 2),      // IP options
            tcp6(80, 443),
            tcp6(1, 2),
            v6(17, 53, 80),
            v6(58, 0, 0), // ICMPv6
            arp(),
        ];
        // Multicast / broadcast variants.
        let mut mcast = tcp4(1, 2);
        mcast[0] = 0x01;
        mcast[30..34].copy_from_slice(&[224, 0, 0, 1]);
        corpus.push(mcast);
        let mut bcast = udp4(67, 68);
        bcast[30..34].copy_from_slice(&[255, 255, 255, 255]);
        corpus.push(bcast);
        // Pad everything so no pool primitive loads out of bounds.
        for pkt in &mut corpus {
            while pkt.len() < 64 {
                pkt.push(0);
            }
        }

        let progs: Vec<_> = pool
            .iter()
            .map(|f| {
                compile(f, LinkType::Ethernet, Target::Classic)
                    .unwrap_or_else(|e| panic!("compile({f:?}): {e}"))
            })
            .collect();
        let truth: Vec<Vec<bool>> = progs
            .iter()
            .map(|p| {
                corpus
                    .iter()
                    .map(|pkt| p.as_classic().unwrap().matches(pkt))
                    .collect()
            })
            .collect();

        for (i, a) in pool.iter().enumerate() {
            for (j, b) in pool.iter().enumerate() {
                for (expr, expect) in [
                    (
                        format!("{a} and {b}"),
                        (0..corpus.len())
                            .map(|k| truth[i][k] && truth[j][k])
                            .collect::<Vec<_>>(),
                    ),
                    (
                        format!("{a} or {b}"),
                        (0..corpus.len())
                            .map(|k| truth[i][k] || truth[j][k])
                            .collect(),
                    ),
                    (
                        format!("{a} and not {b}"),
                        (0..corpus.len())
                            .map(|k| truth[i][k] && !truth[j][k])
                            .collect(),
                    ),
                    (
                        format!("not ({a} or {b})"),
                        (0..corpus.len())
                            .map(|k| !(truth[i][k] || truth[j][k]))
                            .collect(),
                    ),
                ] {
                    let prog = satisfiable(&expr);
                    for (k, pkt) in corpus.iter().enumerate() {
                        let matches = |p: &pktbaffle::Program| p.as_classic().unwrap().matches(pkt);
                        assert_eq!(
                            prog.as_ref().is_some_and(matches),
                            expect[k],
                            "{expr:?} disagrees with composed primitives on packet #{k}"
                        );
                    }
                }
            }
        }
    }

    /// Same property for a sample of three-way nestings, exercising facts
    /// across deeper AND/OR/NOT structure.
    #[test]
    fn compositional_semantics_three_way() {
        let triples = [
            ("ip", "tcp", "port 80"),
            ("tcp", "port 80", "port 443"),
            ("ip6", "icmp6", "len > 50"),
            ("ether proto 0x8100", "ip", "tcp port 80"),
            ("port 80", "tcp port 80", "udp"),
            ("host 10.0.0.1", "tcp", "dst port 443"),
            ("net 10.0.0.0/8", "udp port 53", "ip multicast"),
            ("tcp[13] & 0x02 != 0", "port 80", "icmp"),
        ];
        let corpus: Vec<Vec<u8>> = vec![
            tcp4(80, 443),
            tcp4(443, 80),
            udp4(53, 80),
            v4(1, 0, 0, 0, 0),
            tcp6(80, 443),
            v6(58, 0, 0),
            arp(),
        ]
        .into_iter()
        .map(|mut p| {
            while p.len() < 64 {
                p.push(0);
            }
            p
        })
        .collect();

        let run = |f: &str, pkt: &[u8]| -> bool {
            satisfiable(f).is_some_and(|p| p.as_classic().unwrap().matches(pkt))
        };

        for (a, b, c) in triples {
            for pkt in &corpus {
                let (ta, tb, tc) = (run(a, pkt), run(b, pkt), run(c, pkt));
                for (expr, want) in [
                    (format!("{a} and {b} and {c}"), ta && tb && tc),
                    (format!("{a} and ({b} or {c})"), ta && (tb || tc)),
                    (format!("({a} and {b}) or {c}"), (ta && tb) || tc),
                    (format!("{a} or ({b} and {c})"), ta || (tb && tc)),
                    (format!("{a} and not ({b} or {c})"), ta && !(tb || tc)),
                    (format!("not ({a} and {b}) and {c}"), !(ta && tb) && tc),
                ] {
                    assert_eq!(
                        run(&expr, pkt),
                        want,
                        "{expr:?} disagrees with composed primitives"
                    );
                }
            }
        }
    }

    /// Sharing loads must not change which packets are too short to judge:
    /// each term is evaluated in order, and one that reads past the end of the
    /// packet rejects it.
    #[test]
    fn negated_terms_judge_truncated_packets_in_order() {
        // `src net` reads past the end before `ip` is known not to match.
        let f = "not (len > 60 or src net fe80::/64 and udp[0:2] = 1) and not ip";
        assert!(matches(f, &tcp6(1, 2)[..54]));
        assert!(!matches(f, &tcp6(1, 2)[..14]));
        // UDP passes `port 1`, whose port is missing; `tcp portrange` alone
        // would have let the packet through.
        let f = "not (port 1 and tcp[0:2] = tcp[2:2]) and not tcp portrange 1-443";
        assert!(matches(f, &udp4(1, 2)));
        assert!(!matches(f, &udp4(1, 2)[..34]));
        // The cheap test decides, so the missing ethertype is never read.
        let f = "not (len > 60 and port 1) and not (len > 60 and port 2)";
        assert!(matches(f, &[0; 10]));
        // Source ports decide before the missing destination port is read.
        for (f, want) in [
            ("port 1 or port 2", false),
            ("src port 1 or src port 2", true),
        ] {
            assert!(matches(f, &tcp4(1, 9)[..36]), "{f}");
            assert_eq!(matches(f, &tcp4(2, 9)[..36]), want, "{f}");
        }
    }

    #[test]
    fn linux_sll_elision_semantics() {
        // SLL: 16-byte pseudo-header, protocol field at offset 14.
        let f = "tcp and port 80";
        let mut pkt = vec![0u8; 14];
        pkt.extend_from_slice(&0x0800u16.to_be_bytes());
        pkt.extend_from_slice(&tcp4(80, 1)[14..]);
        assert!(matches_on(f, LinkType::LinuxSll, &pkt));
        let mut bad = pkt.clone();
        bad[16 + 9] = 17; // proto → UDP
        assert!(!matches_on(f, LinkType::LinuxSll, &bad));
    }
}
