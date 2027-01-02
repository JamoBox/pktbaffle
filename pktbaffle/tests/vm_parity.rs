//! VM-based libpcap expression parity tests.
//!
//! Compiles filter expressions and runs the software BPF VM against
//! byte-accurate synthetic packets to verify match/no-match semantics,
//! ensuring feature parity with the libpcap expression language.

#![cfg(feature = "vm")]

mod common;

use common::packets::*;
use pktbaffle::{compile, LinkType, Target};

// ── Core helper ──────────────────────────────────────────────────────────────

fn run_filter(filter: &str, pkt: &[u8]) -> bool {
    let prog = compile(filter, LinkType::Ethernet, Target::Classic)
        .unwrap_or_else(|e| panic!("compile({filter:?}): {e}"));
    pktbaffle::vm::run(prog.instructions(), pkt)
}

// ── Empty filter ─────────────────────────────────────────────────────────────

/// As libpcap 1.10.3 (#168).
#[test]
fn empty_filter_matches_everything() {
    for filter in ["", " \t\n"] {
        for pkt in [&[][..], &[0], &tcp(IP_A, IP_B, 1234, 80)] {
            assert!(run_filter(filter, pkt), "{filter:?} on {} bytes", pkt.len());
        }
    }
}

// ── Host filters ─────────────────────────────────────────────────────────────

#[test]
fn host_matches_src_ip() {
    assert!(run_filter("host 192.168.1.1", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn host_matches_dst_ip() {
    assert!(run_filter("host 192.168.1.1", &tcp(IP_B, IP_A, 1234, 80)));
}

#[test]
fn host_rejects_unrelated_ips() {
    assert!(!run_filter("host 192.168.1.1", &tcp(IP_B, IP_C, 1234, 80)));
}

#[test]
fn src_host_matches() {
    assert!(run_filter(
        "src host 192.168.1.1",
        &tcp(IP_A, IP_B, 1234, 80)
    ));
}

#[test]
fn src_host_rejects_when_only_dst_matches() {
    assert!(!run_filter(
        "src host 192.168.1.1",
        &tcp(IP_B, IP_A, 1234, 80)
    ));
}

#[test]
fn dst_host_matches() {
    assert!(run_filter(
        "dst host 192.168.1.1",
        &tcp(IP_B, IP_A, 1234, 80)
    ));
}

#[test]
fn dst_host_rejects_when_only_src_matches() {
    assert!(!run_filter(
        "dst host 192.168.1.1",
        &tcp(IP_A, IP_B, 1234, 80)
    ));
}

// ── Protocol filters ─────────────────────────────────────────────────────────

#[test]
fn proto_tcp_matches() {
    assert!(run_filter("tcp", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn proto_tcp_rejects_udp() {
    assert!(!run_filter("tcp", &udp(IP_A, IP_B, 1234, 53)));
}

#[test]
fn proto_udp_matches() {
    assert!(run_filter("udp", &udp(IP_A, IP_B, 1234, 53)));
}

#[test]
fn proto_udp_rejects_tcp() {
    assert!(!run_filter("udp", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn proto_icmp_matches() {
    assert!(run_filter("icmp", &eth_ipv4_icmp(IP_A, IP_B, 8, 0)));
}

#[test]
fn proto_icmp_rejects_tcp() {
    assert!(!run_filter("icmp", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn proto_arp_matches() {
    assert!(run_filter("arp", &eth_arp(IP_A, IP_B)));
}

#[test]
fn proto_arp_rejects_tcp() {
    assert!(!run_filter("arp", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn proto_ip_matches_ipv4() {
    assert!(run_filter("ip", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn proto_ip_rejects_ipv6() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u8];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2u8];
    assert!(!run_filter("ip", &eth_ipv6_tcp(src, dst, 1234, 80, 0x02)));
}

// ── IPv6 ─────────────────────────────────────────────────────────────────────

#[test]
fn ip6_matches() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u8];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2u8];
    assert!(run_filter("ip6", &eth_ipv6_tcp(src, dst, 1234, 80, 0x02)));
}

#[test]
fn ip6_rejects_ipv4() {
    assert!(!run_filter("ip6", &tcp(IP_A, IP_B, 1234, 80)));
}

// ── Port filters ─────────────────────────────────────────────────────────────

#[test]
fn tcp_port_matches_src_port() {
    assert!(run_filter("tcp port 80", &tcp(IP_A, IP_B, 80, 4321)));
}

#[test]
fn tcp_port_matches_dst_port() {
    assert!(run_filter("tcp port 80", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn tcp_port_rejects_wrong_port() {
    assert!(!run_filter("tcp port 80", &tcp(IP_A, IP_B, 1234, 443)));
}

#[test]
fn tcp_port_rejects_udp_with_matching_port() {
    assert!(!run_filter("tcp port 80", &udp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn udp_port_matches() {
    assert!(run_filter("udp port 53", &udp(IP_A, IP_B, 1234, 53)));
}

#[test]
fn udp_port_rejects_tcp() {
    assert!(!run_filter("udp port 53", &tcp(IP_A, IP_B, 1234, 53)));
}

#[test]
fn udp_port_rejects_wrong_port() {
    assert!(!run_filter("udp port 53", &udp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn bare_port_matches_tcp() {
    assert!(run_filter("port 80", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn bare_port_matches_udp() {
    assert!(run_filter("port 80", &udp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn bare_port_rejects_wrong_port() {
    assert!(!run_filter("port 80", &tcp(IP_A, IP_B, 1234, 443)));
}

#[test]
fn src_port_matches() {
    assert!(run_filter("tcp src port 1234", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn src_port_rejects_when_only_dst_matches() {
    assert!(!run_filter(
        "tcp src port 1234",
        &tcp(IP_A, IP_B, 4321, 1234)
    ));
}

#[test]
fn dst_port_matches() {
    assert!(run_filter("tcp dst port 443", &tcp(IP_A, IP_B, 1234, 443)));
}

#[test]
fn dst_port_rejects_when_only_src_matches() {
    assert!(!run_filter("tcp dst port 443", &tcp(IP_A, IP_B, 443, 1234)));
}

// ── MAC addresses ────────────────────────────────────────────────────────────

#[test]
fn every_form_of_a_mac_address_matches_the_same_frames() {
    let [to_b, to_a] = [(MAC_B, MAC_A), (MAC_A, MAC_B)]
        .map(|(dst, src)| eth_ipv4_tcp(dst, src, IP_A, IP_B, 1234, 80, 0x02, 0));
    for mac in [
        "aa:bb:cc:dd:ee:ff",
        "aa-bb-cc-dd-ee-ff",
        "aa.bb.cc.dd.ee.ff",
        "aabb.ccdd.eeff",
        "aabbccddeeff",
    ] {
        let filter = format!("ether src {mac}");
        assert!(run_filter(&filter, &to_b), "{filter}");
        assert!(!run_filter(&filter, &to_a), "{filter}");
    }
}

// ── Port range ────────────────────────────────────────────────────────────────

#[test]
fn portrange_matches_src_in_range() {
    // Both src and dst in [1024, 65535]
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 8080, 9090, 0x02, 0);
    assert!(run_filter("portrange 1024-65535", &pkt));
}

#[test]
fn portrange_rejects_when_both_ports_below_range() {
    // src=80, dst=443 — both below 1024
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 80, 443, 0x02, 0);
    assert!(!run_filter("portrange 1024-65535", &pkt));
}

#[test]
fn portrange_numbers_are_decimal_like_libpcap() {
    // libpcap 1.10.4 compiles `portrange 010-020` to 10-20, not 8-16 (#207).
    let to_port = |port| eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, port, 0x02, 0);
    for (port, matches) in [(8, false), (10, true), (20, true), (21, false)] {
        assert_eq!(run_filter("portrange 010-020", &to_port(port)), matches);
    }
    assert!(run_filter("port pop-3", &to_port(110)));
    assert!(!run_filter("port pop-3", &to_port(3)));
}

#[test]
fn reversed_portrange_bounds_match_like_libpcap() {
    // libpcap 1.10.3 treats `portrange 100-50` as `portrange 50-100`.
    let pkt50 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 50, 0x02, 0);
    let pkt85 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 85, 0x02, 0);
    let pkt100 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 100, 0x02, 0);
    let pkt101 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 101, 0x02, 0);
    let pkt49 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 49, 0x02, 0);
    assert!(run_filter("portrange 100-50", &pkt50));
    assert!(run_filter("portrange 100-50", &pkt85));
    assert!(run_filter("portrange 100-50", &pkt100));
    assert!(!run_filter("portrange 100-50", &pkt101));
    assert!(!run_filter("portrange 100-50", &pkt49));

    let udp1500 = eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 1500, 53);
    assert!(run_filter("udp src portrange 2000-1000", &udp1500));
    let v6tcp85 = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 85, 0x02);
    assert!(run_filter("dst portrange 90-80", &v6tcp85));
    assert!(run_filter("tcp dst portrange 90-80", &pkt85));
}

// ── Logical operators ─────────────────────────────────────────────────────────

#[test]
fn and_tcp_port_80() {
    let match_pkt = tcp(IP_A, IP_B, 1234, 80);
    let wrong_proto = udp(IP_A, IP_B, 1234, 80);
    let wrong_port = tcp(IP_A, IP_B, 1234, 443);
    assert!(run_filter("tcp and port 80", &match_pkt));
    assert!(!run_filter("tcp and port 80", &wrong_proto));
    assert!(!run_filter("tcp and port 80", &wrong_port));
}

#[test]
fn or_tcp_udp() {
    assert!(run_filter("tcp or udp", &tcp(IP_A, IP_B, 1234, 80)));
    assert!(run_filter("tcp or udp", &udp(IP_A, IP_B, 1234, 53)));
    assert!(!run_filter("tcp or udp", &eth_arp(IP_A, IP_B)));
}

#[test]
fn not_arp() {
    assert!(run_filter("not arp", &tcp(IP_A, IP_B, 1234, 80)));
    assert!(!run_filter("not arp", &eth_arp(IP_A, IP_B)));
}

#[test]
fn not_tcp() {
    assert!(!run_filter("not tcp", &tcp(IP_A, IP_B, 1234, 80)));
    assert!(run_filter("not tcp", &udp(IP_A, IP_B, 1234, 53)));
}

#[test]
fn host_and_port_combined() {
    let match_pkt = tcp(IP_A, IP_B, 1234, 80);
    let wrong_ip = tcp(IP_C, IP_B, 1234, 80);
    let wrong_port = tcp(IP_A, IP_B, 1234, 443);
    assert!(run_filter("host 192.168.1.1 and tcp port 80", &match_pkt));
    assert!(!run_filter("host 192.168.1.1 and tcp port 80", &wrong_ip));
    assert!(!run_filter("host 192.168.1.1 and tcp port 80", &wrong_port));
}

#[test]
fn paren_or_and_combined() {
    let tcp80 = tcp(IP_A, IP_B, 1234, 80);
    let tcp443 = tcp(IP_A, IP_B, 1234, 443);
    let udp53 = udp(IP_A, IP_B, 1234, 53);
    let tcp8080 = tcp(IP_A, IP_B, 1234, 8080);
    assert!(run_filter("(port 80 or port 443) and tcp", &tcp80));
    assert!(run_filter("(port 80 or port 443) and tcp", &tcp443));
    assert!(!run_filter("(port 80 or port 443) and tcp", &udp53)); // wrong protocol
    assert!(!run_filter("(port 80 or port 443) and tcp", &tcp8080)); // wrong port
}

/// A protocol before `port` restricts it.
#[test]
fn protocol_qualifies_port() {
    let match_pkt = tcp(IP_A, IP_B, 1234, 80);
    let wrong = udp(IP_A, IP_B, 1234, 80);
    assert!(run_filter("tcp port 80", &match_pkt));
    assert!(!run_filter("tcp port 80", &wrong));
}

/// `and`/`or` have equal precedence and associate left to right (#128).
///
/// Expected verdicts are libpcap 1.10.3 `pcap_compile` + `pcap_offline_filter`
/// results recorded in issue #128, not derived from pktbaffle: libpcap parses
/// `X or Y and Z` as `(X or Y) and Z`. The two MATCH entries on the `tcp or udp`
/// filter are not in the issue; they follow from that same documented parse.
#[test]
fn or_then_and_has_equal_precedence_like_libpcap() {
    const NOMATCH: bool = false;
    const MATCH: bool = true;
    const OTHER: [u8; 4] = [9, 9, 9, 9];
    const TARGET: [u8; 4] = [10, 0, 0, 1];
    const DST: [u8; 4] = [8, 8, 8, 8];

    let cases: [(&str, Vec<u8>, bool); 6] = [
        // The issue's headline case: host guards BOTH port tests.
        (
            "port 22 or port 80 and host 10.0.0.1",
            tcp(OTHER, DST, 1234, 22),
            NOMATCH,
        ),
        (
            "port 22 or port 80 and host 10.0.0.1",
            tcp(TARGET, DST, 1234, 80),
            MATCH,
        ),
        (
            "port 22 or port 80 and host 10.0.0.1",
            tcp(OTHER, DST, 1234, 80),
            NOMATCH,
        ),
        (
            "tcp or udp and host 10.0.0.1",
            tcp(OTHER, DST, 1234, 80),
            NOMATCH,
        ),
        (
            "tcp or udp and host 10.0.0.1",
            tcp(TARGET, DST, 1234, 80),
            MATCH,
        ),
        (
            "tcp or udp and host 10.0.0.1",
            udp(TARGET, DST, 1234, 53),
            MATCH,
        ),
    ];

    // The tree shape is link-independent, but codegen is not: run each packet
    // on Ethernet, RawIp (Ethernet header stripped), LinuxSll (cooked header)
    // and BsdLoopback (address family).
    for (filter, eth_pkt, expected) in &cases {
        let mut sll = vec![0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
        sll.extend_from_slice(&eth_pkt[14..]);
        let null = [&[2, 0, 0, 0], &eth_pkt[14..]].concat();
        for (link, pkt) in [
            (LinkType::Ethernet, &eth_pkt[..]),
            (LinkType::RawIp, &eth_pkt[14..]),
            (LinkType::LinuxSll, &sll[..]),
            (LinkType::BsdLoopback, &null[..]),
        ] {
            let prog = compile(filter, link, Target::Classic).unwrap();
            assert_eq!(
                pktbaffle::vm::run(prog.instructions(), pkt),
                *expected,
                "{filter:?} on {link:?}"
            );
        }
    }
}

/// The address family is in the byte order of the capturing machine, and its
/// value for IPv6 depends on the system (#315).
#[test]
fn bsd_loopback_works_for_captures_from_any_system() {
    let v4 = &udp(IP_A, IP_B, 1234, 53)[14..];
    let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
    v6.extend([0; 32]);
    v6.extend([0x04, 0xd2, 0, 53, 0, 8, 0, 0]);
    for (family, ip, yes, no) in [
        (2u32, v4, "ip", "ip6"),
        (24, &v6, "ip6", "ip"), // NetBSD, OpenBSD and Npcap
        (28, &v6, "ip6", "ip"), // FreeBSD
        (30, &v6, "ip6", "ip"), // macOS
    ] {
        for header in [family.to_le_bytes(), family.to_be_bytes()] {
            let pkt = [&header, ip].concat();
            let matches = |filter: &str| {
                let prog = compile(filter, LinkType::BsdLoopback, Target::Classic).unwrap();
                pktbaffle::vm::run(prog.instructions(), &pkt)
            };
            for filter in [yes, "udp", "udp dst port 53", "port 1234", "not tcp"] {
                assert!(matches(filter), "{filter:?} on {header:?}");
            }
            for filter in [no, "tcp", "udp src port 53", "port 80"] {
                assert!(!matches(filter), "{filter:?} on {header:?}");
            }
            // Raw offsets count from the address family.
            let family = u32::from_be_bytes(header);
            assert!(matches(&format!("ether[0:4] = {family}")));
        }
    }
}

// ── Packet length filters ─────────────────────────────────────────────────────
// Base TCP packet (no payload): 14 + 20 + 20 = 54 bytes.

#[test]
fn less_accepts_short_packet() {
    // 'less N' = len <= N (libpcap semantics)
    let pkt = tcp(IP_A, IP_B, 1234, 80); // 54 bytes
    assert!(run_filter("less 64", &pkt));
}

#[test]
fn less_rejects_long_packet() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 50); // 104 bytes
    assert!(!run_filter("less 64", &pkt));
}

#[test]
fn greater_accepts_large_packet() {
    // 'greater N' = len >= N (libpcap semantics)
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 100); // 154 bytes
    assert!(run_filter("greater 100", &pkt));
}

#[test]
fn greater_rejects_small_packet() {
    let pkt = tcp(IP_A, IP_B, 1234, 80); // 54 bytes
    assert!(!run_filter("greater 100", &pkt));
}

#[test]
fn len_eq_exact_match() {
    let pkt = tcp(IP_A, IP_B, 1234, 80); // 54 bytes
    assert!(run_filter("len = 54", &pkt));
    assert!(!run_filter("len = 55", &pkt));
}

#[test]
fn len_ne_matches() {
    let pkt = tcp(IP_A, IP_B, 1234, 80); // 54 bytes
    assert!(run_filter("len != 100", &pkt));
    assert!(!run_filter("len != 54", &pkt));
}

#[test]
fn len_lt_matches() {
    let pkt = tcp(IP_A, IP_B, 1234, 80); // 54 bytes
    assert!(run_filter("len < 100", &pkt));
    assert!(!run_filter("len < 54", &pkt));
}

#[test]
fn len_gt_matches() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 100); // 154 bytes
    assert!(run_filter("len > 100", &pkt));
    assert!(!run_filter("len > 200", &pkt));
}

// ── TCP flags (raw byte access) ───────────────────────────────────────────────

#[test]
fn tcp_syn_flag() {
    let syn = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0); // SYN
    let ack = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x10, 0); // ACK
    assert!(run_filter("tcp[13] & 0x02 != 0", &syn));
    assert!(!run_filter("tcp[13] & 0x02 != 0", &ack));
}

#[test]
fn tcp_ack_flag() {
    let ack = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x10, 0); // ACK
    let syn = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0); // SYN
    assert!(run_filter("tcp[13] & 0x10 != 0", &ack));
    assert!(!run_filter("tcp[13] & 0x10 != 0", &syn));
}

#[test]
fn tcp_fin_flag() {
    let fin = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x01, 0); // FIN
    let syn = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0); // SYN
    assert!(run_filter("tcp[13] & 0x01 != 0", &fin));
    assert!(!run_filter("tcp[13] & 0x01 != 0", &syn));
}

#[test]
fn tcp_rst_flag() {
    let rst = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x04, 0); // RST
    let syn = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0); // SYN
    assert!(run_filter("tcp[13] & 0x04 != 0", &rst));
    assert!(!run_filter("tcp[13] & 0x04 != 0", &syn));
}

/// Byte accesses need their header to be there, as in libpcap (#131): `ip` /
/// `ip6` the IP version; `tcp`, `udp` and `icmp` IPv4, the protocol and not a
/// later fragment. Otherwise `tcp[13]` reads IPv6 address bytes as TCP flags.
/// Verdicts are from libpcap 1.10.3.
#[test]
fn byte_access_requires_its_header() {
    // An ACK whose source address has 0x02 where `tcp[13]` lands if X is 0.
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_ack = eth_ipv6_tcp(src, IPV6_B, 1234, 80, 0x10);
    let syn = tcp(IP_A, IP_B, 1234, 80);
    let mut later_frag = syn.clone();
    later_frag[21] = 1;
    let mut udp_syn = syn.clone();
    udp_syn[23] = IPPROTO_UDP;
    let arp = eth_arp(IP_A, IP_B);
    // Which of [v6_ack, syn, later_frag, udp_syn, arp] each filter matches.
    let pkts = [&v6_ack, &syn, &later_frag, &udp_syn, &arp];
    for (filter, want) in [
        ("tcp and tcp[13] & 2 != 0", [0, 1, 0, 0, 0]),
        ("tcp[13] & 2 != 0", [0, 1, 0, 0, 0]),
        ("not tcp[13] & 2 != 0", [1, 0, 1, 1, 1]),
        ("udp[13] & 2 != 0", [0, 0, 0, 1, 0]),
        ("icmp[13] & 2 != 0", [0, 0, 0, 0, 0]),
        ("tcp and ip[8] = 32", [0, 0, 0, 0, 0]),
        ("proto 6 and ip[8] = 64", [0, 1, 1, 0, 0]),
        ("ip[0] >= 0", [0, 1, 1, 1, 0]),
        ("ip6[0] >= 0", [1, 0, 0, 0, 0]),
        ("tcp and ip6[6] = 6", [1, 0, 0, 0, 0]),
        ("tcp[0:2] < tcp[2:2]", [0, 0, 0, 0, 0]),
        ("tcp[0:2] > tcp[2:2]", [0, 1, 0, 0, 0]),
        ("tcp[13] < ip[8]", [0, 1, 0, 0, 0]),
        ("ether[12] < ip[8]", [0, 1, 1, 1, 0]),
    ] {
        let got = pkts.map(|p| run_filter(filter, p) as i32);
        assert_eq!(got, want, "{filter}");
    }
}

/// Accessors and arithmetic of #141, #145, #146 and #186.
#[test]
fn byte_access_verdicts_match_libpcap() {
    /// `p` with the transport header at `at` starting with `l4`.
    fn l4(mut p: Vec<u8>, at: usize, l4: &[u8]) -> Vec<u8> {
        p[at..at + l4.len()].copy_from_slice(l4);
        p
    }
    let v4 = |proto, start: &[u8]| (0x0800, l4(ip_packet(false, None, proto), 20, start));
    let v6 = |ext, proto, at, start: &[u8]| (0x86dd, l4(ip_packet(true, ext, proto), at, start));
    let arp = |op| {
        let mut p = eth_arp(IP_A, IP_B)[14..].to_vec();
        p[7] = op;
        p
    };
    let syn = [0, 80, 0, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02];
    let mut later_igmp = v4(2, &[0x11]);
    later_igmp.1[7] = 1;
    let mut short_icmp6 = v6(None, 58, 40, &[128]);
    short_icmp6.1.truncate(40);
    let mut short_arp = arp(2);
    short_arp.truncate(7);
    let packets: [(u16, Vec<u8>); 17] = [
        v4(6, &syn),
        v4(1, &[8]),
        v4(2, &[0x11]),
        later_igmp,
        v4(9, &[0x11]),
        v4(103, &[0x20]),
        v4(112, &[0x21]),
        v4(132, &[0, 80]),
        v6(None, 6, 40, &syn),
        v6(None, 58, 40, &[128]),
        v6(None, 58, 40, &[135]),
        // An echo request inside a fragment header.
        v6(Some((44, 0)), 58, 48, &[128]),
        short_icmp6,
        (0x0806, arp(1)),
        (0x0806, arp(2)),
        (0x0806, short_arp),
        (0x8035, arp(3)),
    ];

    // Per packet, from libpcap 1.10.3 (`pcap_compile`, `pcap_offline_filter`),
    // the same for EN10MB and LINUX_SLL, and for RAW without the last four.
    #[rustfmt::skip]
    let table = [
        ("ip[0] + 1 * 2 = 0x47",                                    "xxxxxxxx........."),
        ("ip[0] & 0xf << 2 = 0x14",                                 "................."),
        ("ip[0] & 0xf << 2 = 4",                                    "xxxxxxxx........."),
        ("ip[0] | 1 & 2 = 0x45",                                    "xxxxxxxx........."),
        ("ip[0] ^ 1 | 1 = 0x44",                                    "xxxxxxxx........."),
        ("tcp[12] & 0xf0 >> 2 = 0x10",                              "x................"),
        ("tcp[12] & 0xf0 >> 2 = 20",                                "................."),
        ("(tcp[12] & 0xf0) >> 2 = 20",                              "x................"),
        ("not (tcp[12] & 0xf0) >> 2 = 20",                          ".xxxxxxxxxxxxxxxx"),
        ("tcp[tcpflags] & (tcp-syn|tcp-ack) = (tcp-syn|tcp-ack)",   "................."),
        ("tcp and tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn",     "x................"),
        ("arp[7] = 2",                                              "..............x.."),
        ("arp[7] = 1",                                              ".............x..."),
        ("arp[6:2] = 2",                                            "..............x.."),
        ("not arp[7] = 2",                                          "xxxxxxxxxxxxxx..x"),
        ("rarp[7] = 3",                                             "................x"),
        ("igmp[0] = 0x11",                                          "..x.............."),
        ("igmp[0] = 0x12",                                          "................."),
        ("not igmp[0] = 0x11",                                      "xx.xxxxxxxxxxxxxx"),
        ("igrp[0] = 0x11",                                          "....x............"),
        ("pim[0] = 0x20",                                           ".....x..........."),
        ("vrrp[0] = 0x21",                                          "......x.........."),
        ("sctp[0:2] = 80",                                          ".......x........."),
        ("icmp[0] = 8",                                             ".x..............."),
        ("icmp6[0] = 128",                                          ".........x......."),
        ("icmp6[icmp6type] = 135",                                  "..........x......"),
        ("icmp6[0] = 0x60",                                         "................."),
        ("icmp6[0] = 8",                                            "................."),
        ("not icmp6[0] = 128",                                      "xxxxxxxxx.xx.xxxx"),
        ("icmp6[0] > ip6[7]",                                       ".........xx......"),
        ("ip[2 * 3 ^ 1] = 0",                                       "xxxxxxxx........."),
        ("ip[8 + ((0 - 1) >> 31)] = 1",                             ".x..............."),
    ];
    for (filter, want) in table {
        for (link, header) in [
            (LinkType::Ethernet, Some(12)),
            (LinkType::LinuxSll, Some(14)),
            (LinkType::RawIp, None),
        ] {
            let prog = match compile(filter, link, Target::Classic) {
                Ok(prog) => prog,
                // RAW has no ARP; here it is an error and not a never-match.
                Err(_) if link == LinkType::RawIp && filter.contains("arp") => continue,
                Err(e) => panic!("compile({filter:?}): {e}"),
            };
            let run = |(ethertype, p): &(u16, Vec<u8>)| {
                let mut frame = Vec::new();
                if let Some(n) = header {
                    frame.resize(n, 0);
                    frame.extend(ethertype.to_be_bytes());
                } else if *ethertype != 0x0800 && *ethertype != 0x86dd {
                    return '.';
                }
                frame.extend(p);
                if pktbaffle::vm::run(prog.instructions(), &frame) {
                    'x'
                } else {
                    '.'
                }
            };
            let got: String = packets.iter().map(run).collect();
            let n = if header.is_some() { 17 } else { 13 };
            assert_eq!(got[..n], want[..n], "{filter} on {link:?}");
        }
    }
}

/// Arithmetic on both sides and computed offsets (#169, #152), and `ether[n]` on
/// RawIp (#177).
#[test]
fn arithmetic_verdicts_match_libpcap() {
    let tcp = |flags, options: usize, payload: &[u8]| {
        let mut p = vec![0x04, 0xd2, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend([(5 + options as u8 / 4) << 4, flags, 0x20, 0, 0, 0, 0, 0]);
        p.extend(vec![1; options]);
        p.extend(payload);
        p
    };
    let ip = |proto, options: usize, body: &[u8]| {
        let len = (20 + options + body.len()) as u8;
        let mut p = vec![0x45 + options as u8 / 4, 0, 0, len, 0, 1, 0, 0, 64, proto];
        p.extend([0, 0, 10, 0, 0, 1, 192, 168, 1, 1]);
        p.extend(vec![1; options]);
        p.extend(body);
        p
    };
    let (get, post) = (b"GET / HTTP/1.1", b"POST / HTTP/1.1");
    let mut ip6 = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
    ip6.extend([0; 32]);
    ip6.extend([128, 0, 0, 0, 0, 0, 0, 0]);
    let packets = [
        ip(6, 0, &tcp(0x02, 0, b"")),
        ip(6, 0, &tcp(0x12, 0, b"")),
        ip(6, 0, &tcp(0x10, 0, b"")),
        ip(6, 0, &tcp(0x18, 0, get)),
        ip(6, 0, &tcp(0x18, 12, get)),
        ip(6, 8, &tcp(0x18, 12, get)),
        ip(6, 8, &tcp(0x18, 0, post)),
        ip(17, 0, &[0, 53, 0, 53, 0, 208, 0, 0].repeat(26)),
        ip(1, 4, &[8, 0, 0, 0, 0, 1, 0, 1]),
        // Cut off in the TCP header.
        ip(6, 0, &tcp(0x02, 0, b"")[..12]),
        ip6,
    ];
    // Per packet, from libpcap 1.10.3 (`pcap_compile`, `pcap_offline_filter`):
    // on EN10MB and on RAW.
    #[rustfmt::skip]
    let table = [
        ("tcp[tcpflags] & (tcp-syn|tcp-ack) != 0",                           "xxxxxxx....", "xxxxxxx...."),
        ("tcp[tcpflags] & (tcp-syn|tcp-ack) = (tcp-syn|tcp-ack)",            ".x.........", ".x........."),
        ("tcp[13] & -17 != 0",                                               "xx.xxxx....", "xx.xxxx...."),
        ("ip[0] & -16 = 0x40",                                               "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[8] = -1",                                                       "...........", "..........."),
        ("ip[8] > -1",                                                       "...........", "..........."),
        ("(ip[0] & 0xf) = 5",                                                "xxxxx..x.x.", "xxxxx..x.x."),
        ("ip[8] = 60 + 4",                                                   "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[8] = ip[8] & 0xff",                                             "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[8] - ip[9] < 60",                                               "xxxxxxxx.x.", "xxxxxxxx.x."),
        ("ip[9] = igmp[0]",                                                  "...........", "..........."),
        ("0x45 = ip[0]",                                                     "xxxxx..x.x.", "xxxxx..x.x."),
        ("64 < len",                                                         "...xxxxx...", "....xx.x..."),
        ("icmp-echo = icmp[0]",                                              "........x..", "........x.."),
        ("ip[2:2] = len - 14",                                               "xxxxxxxxxx.", "..........."),
        ("ip[2:2] = len",                                                    "...........", "xxxxxxxxxx."),
        ("len - 14 > 100",                                                   ".......x...", ".......x..."),
        ("len & 4 = 0",                                                      "....xx.x...", "xxx.xx..xxx"),
        ("ether[len - 1] = 0",                                               "xxx....x.xx", "xxx....x.xx"),
        ("ether[len] = 0",                                                   "...........", "..........."),
        ("ip[len] = 0",                                                      "...........", "..........."),
        ("not ip[len] = 0",                                                  "..........x", "..........x"),
        ("ip[(ip[0]&0xf)*4] = 4",                                             "xxxxxxx..x.", "xxxxxxx..x."),
        ("ip[ip[0]&0xf*4] = 0",                                               "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[ip[0] - 70] = 0",                                                ".....xx....", ".....xx...."),
        ("tcp[tcp[12]] = 0",                                                 "...........", "..........."),
        ("tcp[tcp[12]>>4] = 0",                                              "xxxxxxx....", "xxxxxxx...."),
        ("tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420",                    "...xxx.....", "...xxx....."),
        ("not tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420",                "......xxx.x", "......xxx.x"),
        ("ip[2:2] - ((ip[0] & 0xf) << 2) - ((tcp[12] & 0xf0) >> 2) != 0",    "...xxxxx...", "...xxxxx..."),
        ("icmp6[ip6[6] - 58] = 128",                                         "..........x", "..........x"),
        ("ip[2:2] / ip[1] = 0",                                              "...........", "..........."),
        ("1 << ip[8] = 0",                                                   "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("100 - ip[8] = 36",                                                 "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ether[0] = 0x45",                                                  "...........", "xxxxx..x.x."),
        ("ether[0] & 0xf0 = 0x40",                                           "...........", "xxxxxxxxxx."),
        ("not ether[0] = 0x45",                                              "xxxxxxxxxxx", ".....xx.x.x"),
        ("ether[12:2] = 0x0800",                                             "xxxxxxxxxx.", "..........."),
        ("ether[0] > 0x40",                                                  "...........", "xxxxxxxxxxx"),
        // `%` (#198), from libpcap 1.10.4.
        ("ip[0] % 16 = 5",                                                     "xxxxx..x.x.", "xxxxx..x.x."),
        ("ip[0] % 4 + 1 = 4",                                                  "xxxxx..x.x.", "xxxxx..x.x."),
        ("ip[2:2] % ip[8] = 40",                                               "xxx........", "xxx........"),
        ("100 % ip[8] = 36",                                                   "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("len % 4 = 2",                                                        "xxx....xxxx", "...xxx....."),
        ("ip[(ip[0] % 64) * 4] = 4",                                           "xxxxxxx..x.", "xxxxxxx..x."),
        ("ip[16:4] % -16 = 0xc0a80101",                                        "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[2:2] % ip[1] = 0",                                                "...........", "..........."),
        ("not ip[2:2] % ip[1] = 0",                                            "..........x", "..........x"),
        // libpcap needs `1 *` before a divisor or count that starts with the
        // wrong number, and gives these verdicts with it.
        ("ip[8] % ip[0] = 64",                                                 "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[0] / ip[0] = 1",                                                  "xxxxxxxxxx.", "xxxxxxxxxx."),
        ("ip[8] << ip[32] = 64",                                               ".....xxx...", ".....xxx..."),
    ];
    for (filter, eth, raw) in table {
        for (link, want) in [(LinkType::Ethernet, eth), (LinkType::RawIp, raw)] {
            let prog = compile(filter, link, Target::Classic)
                .unwrap_or_else(|e| panic!("compile({filter:?}): {e}"));
            let run = |p: &Vec<u8>| {
                let mut frame = Vec::new();
                if link == LinkType::Ethernet {
                    frame.resize(12, 0);
                    frame.extend(if p[0] == 0x60 { [0x86, 0xdd] } else { [8, 0] });
                }
                frame.extend(p);
                match pktbaffle::vm::run(prog.instructions(), &frame) {
                    true => 'x',
                    false => '.',
                }
            };
            let got: String = packets.iter().map(run).collect();
            assert_eq!(got, want, "{filter} on {link:?}");
        }
    }
}

/// `%` on packet fields (#198). Verdicts from libpcap 1.10.4, the same on all
/// three link types.
#[test]
fn modulo_verdicts_match_libpcap() {
    let packets = [0, 6, 13].map(|tos| {
        let mut p = tcp(IP_A, IP_B, 1234, 80);
        p[15] = tos;
        p
    });
    for (filter, want) in [
        ("ip[1] % 7 = 6", [false, true, true]),
        ("ip[1] % 3 = 1", [false, false, true]),
        // No match for a zero divisor, whatever surrounds it.
        ("100 % ip[1] = 9", [false, false, true]),
        ("not 100 % ip[1] = 9", [false, true, false]),
    ] {
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
            let prog = compile(filter, link, Target::Classic).unwrap();
            let got = packets
                .each_ref()
                .map(|p| pktbaffle::vm::run(prog.instructions(), &reframe(link, p)));
            assert_eq!(got, want, "{filter} on {link:?}");
        }
    }
}

// ── Named flag constants ──────────────────────────────────────────────────────

#[test]
fn tcpflags_constant_syn() {
    let syn = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    let ack = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x10, 0);
    assert!(run_filter("tcp[tcpflags] & tcp-syn != 0", &syn));
    assert!(!run_filter("tcp[tcpflags] & tcp-syn != 0", &ack));
}

#[test]
fn icmp_echo_named_constant() {
    let echo_req = eth_ipv4_icmp(IP_A, IP_B, 8, 0); // type=8 = echo request
    let echo_rep = eth_ipv4_icmp(IP_A, IP_B, 0, 0); // type=0 = echo reply
    assert!(run_filter("icmp[icmptype] = icmp-echo", &echo_req));
    assert!(!run_filter("icmp[icmptype] = icmp-echo", &echo_rep));
}

// ── IPv4 raw byte access ──────────────────────────────────────────────────────

#[test]
fn ip_ttl_byte_access() {
    // ip[8] = TTL in the IPv4 header; our packets use TTL=64.
    let pkt = tcp(IP_A, IP_B, 1234, 80);
    assert!(run_filter("ip[8] = 64", &pkt));
    assert!(!run_filter("ip[8] = 128", &pkt));
}

#[test]
fn ip_ttl_via_nested_offset_expressions() {
    // 20 levels of `(` / unary `-` around the offset 8 (#135) still match as
    // ip[8] does: well inside the nesting limit.
    let pkt = tcp(IP_A, IP_B, 1234, 80);
    let nested = [
        format!("{}8{}", "(".repeat(20), ")".repeat(20)),
        format!("{}8", "-".repeat(20)),
        format!("{}8{}", "-(".repeat(20), ")".repeat(20)),
    ];
    for offset in nested {
        assert!(run_filter(&format!("ip[{offset}] = 64"), &pkt), "{offset}");
        assert!(
            !run_filter(&format!("ip[{offset}] = 128"), &pkt),
            "{offset}"
        );
    }
}

#[test]
fn ip_ttl_via_folded_offset_expressions() {
    // Each of these is ip[8], the TTL (64), in libpcap's unsigned 32-bit
    // arithmetic (#186).
    let pkt = tcp(IP_A, IP_B, 1234, 80);
    for offset in ["1<<3", "16/2", "-4/-2+8", "(1<<30)/(1<<27)", "0-4294967288"] {
        assert!(run_filter(&format!("ip[{offset}] = 64"), &pkt), "{offset}");
        assert!(
            !run_filter(&format!("ip[{offset}] = 128"), &pkt),
            "{offset}"
        );
    }
}

// ── Ethernet MAC address filters ──────────────────────────────────────────────
// eth_ipv4_tcp(dst_mac, src_mac, ...): bytes 0–5 = dst, bytes 6–11 = src.

#[test]
fn ether_host_matches_src_mac() {
    // src_mac = MAC_A = aa:bb:cc:dd:ee:ff
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("ether host aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_host_matches_dst_mac() {
    // dst_mac = MAC_A = aa:bb:cc:dd:ee:ff
    let pkt = eth_ipv4_tcp(MAC_A, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("ether host aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_host_rejects_unrelated_mac() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("ether host aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_src_matches() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("ether src aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_src_rejects_when_only_dst() {
    let pkt = eth_ipv4_tcp(MAC_A, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("ether src aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_dst_matches() {
    let pkt = eth_ipv4_tcp(MAC_A, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("ether dst aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_dst_rejects_when_only_src() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("ether dst aa:bb:cc:dd:ee:ff", &pkt));
}

#[test]
fn ether_broadcast_matches() {
    let pkt = eth_ipv4_tcp(MAC_BCAST, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("ether broadcast", &pkt));
}

#[test]
fn ether_broadcast_rejects_unicast() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("ether broadcast", &pkt));
}

#[test]
fn ether_multicast_matches() {
    // Multicast MACs have bit 0 of byte 0 set (e.g. 01:00:5e:xx:xx:xx).
    let pkt = eth_ipv4_tcp(MAC_MCAST, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("ether multicast", &pkt));
}

#[test]
fn ether_multicast_rejects_unicast() {
    // MAC_A has bit 0 of byte 0 clear (0xaa = 0b10101010), so it is a unicast
    // destination; `ether multicast` must not match it.
    let pkt = eth_ipv4_tcp(MAC_A, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("ether multicast", &pkt));
}

// ── VLAN filters ──────────────────────────────────────────────────────────────

#[test]
fn vlan_any_matches_tagged() {
    let pkt = eth_vlan_ipv4_tcp(100, IP_A, IP_B, 1234, 80, 0x02);
    assert!(run_filter("vlan", &pkt));
}

#[test]
fn vlan_any_rejects_untagged() {
    assert!(!run_filter("vlan", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn vlan_id_matches_correct_vlan() {
    let pkt = eth_vlan_ipv4_tcp(100, IP_A, IP_B, 1234, 80, 0x02);
    assert!(run_filter("vlan 100", &pkt));
}

#[test]
fn vlan_id_rejects_wrong_vlan() {
    let pkt = eth_vlan_ipv4_tcp(200, IP_A, IP_B, 1234, 80, 0x02);
    assert!(!run_filter("vlan 100", &pkt));
}

#[test]
fn vlan_and_tcp_port() {
    let vlan_tcp80 = eth_vlan_ipv4_tcp(10, IP_A, IP_B, 1234, 80, 0x02);
    let vlan_tcp443 = eth_vlan_ipv4_tcp(10, IP_A, IP_B, 1234, 443, 0x02);
    let plain_tcp80 = tcp(IP_A, IP_B, 1234, 80);
    assert!(run_filter("vlan and tcp port 80", &vlan_tcp80));
    assert!(!run_filter("vlan and tcp port 80", &vlan_tcp443));
    assert!(!run_filter("vlan and tcp port 80", &plain_tcp80));
}

// ── Network (CIDR) filters ────────────────────────────────────────────────────

#[test]
fn net_cidr_matches_src_in_subnet() {
    let pkt = tcp([192, 168, 1, 50], IP_B, 1234, 80);
    assert!(run_filter("net 192.168.1.0/24", &pkt));
}

#[test]
fn net_cidr_matches_dst_in_subnet() {
    let pkt = tcp(IP_B, [192, 168, 1, 100], 1234, 80);
    assert!(run_filter("net 192.168.1.0/24", &pkt));
}

#[test]
fn net_cidr_rejects_outside_subnet() {
    let pkt = tcp([192, 168, 2, 1], [10, 0, 0, 2], 1234, 80);
    assert!(!run_filter("net 192.168.1.0/24", &pkt));
}

#[test]
fn net_mask_syntax_matches() {
    let pkt = tcp([10, 0, 0, 5], IP_B, 1234, 80);
    assert!(run_filter("net 10.0.0.0 mask 255.0.0.0", &pkt));
}

#[test]
fn net_mask_syntax_rejects_outside() {
    // Both src (192.168.0.1) and dst (172.16.0.1) are outside 10.0.0.0/8.
    let pkt = tcp([192, 168, 0, 1], [172, 16, 0, 1], 1234, 80);
    assert!(!run_filter("net 10.0.0.0 mask 255.0.0.0", &pkt));
}

// ── ip broadcast ─────────────────────────────────────────────────────────────

/// The host bits of the destination are all ones or all zeros (#159). Verdicts
/// from libpcap (`pcap_compile` + `pcap_offline_filter`), the same on all three
/// link types.
#[test]
fn ip_broadcast_has_libpcap_verdicts() {
    use common::ebpf_interp::{run_ebpf, Endian, Verdict};
    use pktbaffle::compile_with_netmask;

    let ip = |dst| tcp(IP_A, dst, 1234, 80);
    let frames = [
        ip([172, 16, 9, 255]),
        ip([172, 16, 9, 0]),
        ip([255; 4]),
        ip([172, 16, 9, 7]),
        ip([172, 16, 255, 255]),
        ip([172, 16, 0, 0]),
        ip([0; 4]),
        // Ends inside the address, which rejects it with `not` too.
        ip([172, 16, 9, 255])[..33].to_vec(),
    ];
    let table = [
        ("ip broadcast", [255, 255, 255, 0], [1, 1, 1, 0, 1, 1, 1, 0]),
        ("ip broadcast", [255, 255, 0, 0], [0, 0, 1, 0, 1, 1, 1, 0]),
        ("ip broadcast", [0, 0, 0, 0], [0, 0, 1, 0, 0, 0, 1, 0]),
        (
            "ip broadcast",
            [255, 255, 255, 254],
            [1, 1, 1, 1, 1, 1, 1, 0],
        ),
        (
            "not ip broadcast",
            [255, 255, 255, 0],
            [0, 0, 0, 1, 0, 0, 0, 0],
        ),
        (
            "not ip broadcast",
            [255, 255, 0, 0],
            [1, 1, 0, 1, 0, 0, 0, 0],
        ),
        ("not ip broadcast", [0, 0, 0, 0], [1, 1, 0, 1, 1, 1, 0, 0]),
        (
            "ip broadcast or ip multicast",
            [255, 255, 0, 0],
            [0, 0, 1, 0, 1, 1, 1, 0],
        ),
    ];
    for (filter, mask, want) in table {
        for &link in ALL_LINKS {
            let [cbpf, ebpf] = [Target::Classic, Target::Extended]
                .map(|target| compile_with_netmask(filter, link, target, mask.into()).unwrap());
            for (n, (frame, want)) in frames.iter().zip(want).enumerate() {
                let frame = reframe(link, frame);
                let got = pktbaffle::vm::run(cbpf.instructions(), &frame);
                assert_eq!(got, want == 1, "{filter} {mask:?} {link:?} frame {n}");
                for host in [Endian::Little, Endian::Big] {
                    let insns = ebpf.as_extended().unwrap().instructions();
                    let got = run_ebpf(insns, &frame, host) == Ok(Verdict::Match);
                    assert_eq!(got, want == 1, "eBPF {filter} {mask:?} {link:?} frame {n}");
                }
            }
        }
    }
}

// ── ip multicast ─────────────────────────────────────────────────────────────

/// Any destination from 224.0.0.0 up, with class E and the limited broadcast
/// (#184). Verdicts from libpcap 1.10.3, the same on all three link types.
#[test]
fn ip_multicast_has_libpcap_verdicts() {
    let ip = |dst| tcp(IP_A, dst, 1234, 80);
    let mut ip6 = vec![0xff; 14 + 40];
    ip6[12..15].copy_from_slice(&[0x86, 0xdd, 0x60]);
    let frames = [
        ip([224, 0, 0, 1]),
        ip([239, 255, 255, 250]),
        ip([240, 0, 0, 1]),
        ip([255; 4]),
        ip([223, 255, 255, 255]),
        ip([10, 0, 0, 1]),
        ip6,
        // Only the first byte of the address is read.
        ip([224, 0, 0, 1])[..31].to_vec(),
    ];
    let table = [
        ("ip multicast", [1, 1, 1, 1, 0, 0, 0, 1]),
        ("not ip multicast", [0, 0, 0, 0, 1, 1, 1, 0]),
        ("ip multicast or ip6 multicast", [1, 1, 1, 1, 0, 0, 1, 1]),
    ];
    check_verdicts(ALL_LINKS, &table, &frames);
}

// ── IPv6 host filters ─────────────────────────────────────────────────────────

#[test]
fn ipv6_host_matches_src() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(run_filter("host 2001:db8::1", &pkt));
}

#[test]
fn ipv6_host_matches_dst() {
    let pkt = eth_ipv6_tcp(IPV6_B, IPV6_A, 1234, 80, 0x02);
    assert!(run_filter("host 2001:db8::1", &pkt));
}

#[test]
fn ipv6_host_rejects_unrelated() {
    let pkt = eth_ipv6_tcp(IPV6_B, IPV6_B, 1234, 80, 0x02);
    assert!(!run_filter("host 2001:db8::1", &pkt));
}

#[test]
fn ipv6_host_rejects_ipv4() {
    assert!(!run_filter("host 2001:db8::1", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn ipv6_src_host_matches() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(run_filter("src host 2001:db8::1", &pkt));
}

#[test]
fn ipv6_src_host_rejects_when_only_dst() {
    let pkt = eth_ipv6_tcp(IPV6_B, IPV6_A, 1234, 80, 0x02);
    assert!(!run_filter("src host 2001:db8::1", &pkt));
}

#[test]
fn ipv6_dst_host_matches() {
    let pkt = eth_ipv6_tcp(IPV6_B, IPV6_A, 1234, 80, 0x02);
    assert!(run_filter("dst host 2001:db8::1", &pkt));
}

#[test]
fn ipv6_dst_host_rejects_when_only_src() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(!run_filter("dst host 2001:db8::1", &pkt));
}

// ── Directional net filters ───────────────────────────────────────────────────

#[test]
fn src_net_cidr_matches_src_in_subnet() {
    let pkt = tcp([192, 168, 1, 50], [10, 0, 0, 1], 1234, 80);
    assert!(run_filter("src net 192.168.1.0/24", &pkt));
}

#[test]
fn src_net_cidr_rejects_when_only_dst_in_subnet() {
    let pkt = tcp([10, 0, 0, 1], [192, 168, 1, 100], 1234, 80);
    assert!(!run_filter("src net 192.168.1.0/24", &pkt));
}

#[test]
fn dst_net_cidr_matches_dst_in_subnet() {
    let pkt = tcp([10, 0, 0, 1], [192, 168, 1, 100], 1234, 80);
    assert!(run_filter("dst net 192.168.1.0/24", &pkt));
}

#[test]
fn dst_net_cidr_rejects_when_only_src_in_subnet() {
    let pkt = tcp([192, 168, 1, 50], [10, 0, 0, 1], 1234, 80);
    assert!(!run_filter("dst net 192.168.1.0/24", &pkt));
}

// ── Directional portrange filters ─────────────────────────────────────────────

#[test]
fn src_portrange_matches_src_in_range() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 8080, 80, 0x02, 0);
    assert!(run_filter("src portrange 1024-65535", &pkt));
}

#[test]
fn src_portrange_rejects_src_outside_range() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 80, 8080, 0x02, 0);
    assert!(!run_filter("src portrange 1024-65535", &pkt));
}

#[test]
fn dst_portrange_matches_dst_in_range() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 80, 8080, 0x02, 0);
    assert!(run_filter("dst portrange 1024-65535", &pkt));
}

#[test]
fn dst_portrange_rejects_dst_outside_range() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 8080, 80, 0x02, 0);
    assert!(!run_filter("dst portrange 1024-65535", &pkt));
}

// ── Protocol-qualified portrange ──────────────────────────────────────────────

#[test]
fn tcp_portrange_matches_tcp() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 8080, 9090, 0x02, 0);
    assert!(run_filter("tcp portrange 1024-65535", &pkt));
}

#[test]
fn tcp_portrange_rejects_udp() {
    let pkt = eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 8080, 9090);
    assert!(!run_filter("tcp portrange 1024-65535", &pkt));
}

#[test]
fn tcp_portrange_rejects_ports_outside_range() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 80, 443, 0x02, 0);
    assert!(!run_filter("tcp portrange 1024-65535", &pkt));
}

#[test]
fn udp_portrange_matches_udp() {
    let pkt = eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 8080, 9090);
    assert!(run_filter("udp portrange 1024-65535", &pkt));
}

#[test]
fn udp_portrange_rejects_tcp() {
    let pkt = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 8080, 9090, 0x02, 0);
    assert!(!run_filter("udp portrange 1024-65535", &pkt));
}

// ── IPv6 with transport port filters ─────────────────────────────────────────

#[test]
fn ip6_and_tcp_port_matches() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(run_filter("ip6 and tcp port 80", &pkt));
}

#[test]
fn ip6_and_tcp_port_rejects_wrong_port() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 443, 0x02);
    assert!(!run_filter("ip6 and tcp port 80", &pkt));
}

#[test]
fn ip6_and_tcp_port_rejects_ipv4() {
    assert!(!run_filter(
        "ip6 and tcp port 80",
        &tcp(IP_A, IP_B, 1234, 80)
    ));
}

#[test]
fn ip6_and_udp_port_matches() {
    let pkt = eth_ipv6_udp(IPV6_A, IPV6_B, 1234, 53);
    assert!(run_filter("ip6 and udp port 53", &pkt));
}

#[test]
fn ip6_and_udp_port_rejects_ipv4() {
    assert!(!run_filter(
        "ip6 and udp port 53",
        &udp(IP_A, IP_B, 1234, 53)
    ));
}

// ── IPv6 multicast ────────────────────────────────────────────────────────────

#[test]
fn ip6_multicast_matches_ff02_group() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_MCAST, 1234, 80, 0x02);
    assert!(run_filter("ip6 multicast", &pkt));
}

#[test]
fn ip6_multicast_rejects_unicast_dst() {
    let pkt = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(!run_filter("ip6 multicast", &pkt));
}

#[test]
fn ip6_multicast_rejects_ipv4() {
    assert!(!run_filter(
        "ip6 multicast",
        &tcp(IP_A, [224, 0, 0, 1], 1234, 80)
    ));
}

// ── Bare broadcast / multicast ────────────────────────────────────────────────
// pktbaffle implements these as Ethernet-layer only checks:
//   broadcast  →  dst MAC == FF:FF:FF:FF:FF:FF
//   multicast  →  bit 0 of dst MAC byte 0 is set
//
// So does libpcap: without a protocol both are about the link layer.
//
// Note: MAC_B = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66] — 0x11 & 0x01 = 1, so
// MAC_B is itself a multicast address.  Tests that want a unicast destination
// must use MAC_A = [0xaa, ...] (0xaa & 0x01 = 0).

#[test]
fn bare_broadcast_matches_ether_broadcast_dst() {
    let pkt = eth_ipv4_tcp(MAC_BCAST, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("broadcast", &pkt));
}

#[test]
fn bare_broadcast_rejects_unicast_dst_mac() {
    // MAC_A destination (0xaa:bb:... → not all-FF, not multicast).
    let pkt = eth_ipv4_tcp(MAC_A, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("broadcast", &pkt));
}

#[test]
fn bare_multicast_matches_ether_multicast_dst() {
    // MAC_MCAST = 01:00:5e:... — bit 0 of byte 0 is set → multicast.
    let pkt = eth_ipv4_tcp(MAC_MCAST, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(run_filter("multicast", &pkt));
}

#[test]
fn bare_multicast_rejects_unicast_dst_mac() {
    // MAC_A = aa:bb:cc:... — 0xaa & 0x01 = 0 → unicast destination.
    let pkt = eth_ipv4_tcp(MAC_A, MAC_B, IP_A, IP_B, 1234, 80, 0x02, 0);
    assert!(!run_filter("multicast", &pkt));
}

// ── ether proto ───────────────────────────────────────────────────────────────

#[test]
fn ether_proto_0x0800_matches_ipv4() {
    assert!(run_filter("ether proto 0x0800", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn ether_proto_0x0800_rejects_arp() {
    assert!(!run_filter("ether proto 0x0800", &eth_arp(IP_A, IP_B)));
}

#[test]
fn ether_proto_ip_alias_matches_ipv4() {
    assert!(run_filter("ether proto ip", &tcp(IP_A, IP_B, 1234, 80)));
}

#[test]
fn ether_proto_ip_alias_rejects_arp() {
    assert!(!run_filter("ether proto ip", &eth_arp(IP_A, IP_B)));
}

#[test]
fn ether_proto_arp_matches_arp() {
    assert!(run_filter("ether proto arp", &eth_arp(IP_A, IP_B)));
}

#[test]
fn ether_proto_arp_rejects_ipv4() {
    assert!(!run_filter("ether proto arp", &tcp(IP_A, IP_B, 1234, 80)));
}

// ── Additional ICMP named constants ──────────────────────────────────────────

#[test]
fn icmp_echoreply_constant() {
    let reply = eth_ipv4_icmp(IP_B, IP_A, 0, 0); // type=0 = echo reply
    let request = eth_ipv4_icmp(IP_A, IP_B, 8, 0);
    assert!(run_filter("icmp[icmptype] = icmp-echoreply", &reply));
    assert!(!run_filter("icmp[icmptype] = icmp-echoreply", &request));
}

#[test]
fn icmp_unreach_constant() {
    let unreach = eth_ipv4_icmp(IP_B, IP_A, 3, 0); // type=3 = destination unreachable
    let echo = eth_ipv4_icmp(IP_A, IP_B, 8, 0);
    assert!(run_filter("icmp[icmptype] = icmp-unreach", &unreach));
    assert!(!run_filter("icmp[icmptype] = icmp-unreach", &echo));
}

#[test]
fn icmp_redirect_constant() {
    let redirect = eth_ipv4_icmp(IP_B, IP_A, 5, 0); // type=5 = redirect
    let echo = eth_ipv4_icmp(IP_A, IP_B, 8, 0);
    assert!(run_filter("icmp[icmptype] = icmp-redirect", &redirect));
    assert!(!run_filter("icmp[icmptype] = icmp-redirect", &echo));
}

// ── Long and/not chains (#149) ───────────────────────────────────────────────
// These used to abort with a stack overflow. Expected verdicts are
// hand-derived from libpcap semantics (`tcp and tcp ...` is `tcp`; an even
// number of `!` cancels out); libpcap was not run for these.

#[test]
fn long_and_chain_matches_like_tcp() {
    let f = vec!["tcp"; 5000].join(" and ");
    assert!(run_filter(&f, &tcp(IP_A, IP_B, 1234, 80)));
    assert!(!run_filter(&f, &udp(IP_A, IP_B, 1234, 53)));
}

#[test]
fn long_not_chain_matches_by_parity() {
    let tcp_pkt = tcp(IP_A, IP_B, 1234, 80);
    let udp_pkt = udp(IP_A, IP_B, 1234, 53);
    let even = format!("{}tcp", "!".repeat(5000));
    let odd = format!("{}tcp", "not ".repeat(5001));
    assert!(run_filter(&even, &tcp_pkt));
    assert!(!run_filter(&even, &udp_pkt));
    assert!(!run_filter(&odd, &tcp_pkt));
    assert!(run_filter(&odd, &udp_pkt));
}

// ── Deeply nested parentheses (#199) ────────────────────────────────────────
// libpcap 1.10.3 accepts up to 9995 nested parentheses (per the issue);
// parentheses do not change the meaning, so these match like `tcp` and
// `not tcp` (hand-derived).

#[test]
fn thousand_nested_parens_match_like_tcp() {
    let tcp_pkt = tcp(IP_A, IP_B, 1234, 80);
    let udp_pkt = udp(IP_A, IP_B, 1234, 53);
    let f = format!("{}tcp{}", "(".repeat(1000), ")".repeat(1000));
    assert!(run_filter(&f, &tcp_pkt));
    assert!(!run_filter(&f, &udp_pkt));
    let not_f = format!("not {f}");
    assert!(!run_filter(&not_f, &tcp_pkt));
    assert!(run_filter(&not_f, &udp_pkt));
}

// ── Very long chains, now compiled in linear time (#202) ────────────────────
// Hand-derived verdicts, as for #149 above: a 32000-term `tcp and ...` is
// `tcp`, and 256000 `!`s cancel out.

#[test]
fn very_long_and_and_not_chains_match_like_tcp() {
    let tcp_pkt = tcp(IP_A, IP_B, 1234, 80);
    let udp_pkt = udp(IP_A, IP_B, 1234, 53);
    for f in [
        vec!["tcp"; 32_000].join(" and "),
        format!("{}tcp", "!".repeat(256_000)),
    ] {
        assert!(run_filter(&f, &tcp_pkt));
        assert!(!run_filter(&f, &udp_pkt));
    }
}

// ── Integer literals: a leading 0 is octal (#157) ────────────────────────────
// libpcap 1.10.3 reads `010` as 8 (scanner.l `stou`). Verdicts hand-derived from
// that and issue #157 (no live libpcap was available).

#[test]
fn octal_port_matches_decimal_value_on_every_link() {
    let on_dport = |dport| tcp(IP_A, IP_B, 1234, dport);
    for (pkt, want) in [(on_dport(8), true), (on_dport(10), false)] {
        let mut sll = vec![0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
        sll.extend_from_slice(&pkt[14..]);
        for (link, bytes) in [
            (LinkType::Ethernet, &pkt[..]),
            (LinkType::RawIp, &pkt[14..]),
            (LinkType::LinuxSll, &sll[..]),
        ] {
            let prog = compile("tcp port 010", link, Target::Classic).unwrap();
            assert_eq!(
                pktbaffle::vm::run(prog.instructions(), bytes),
                want,
                "{link:?}"
            );
        }
    }
}

#[test]
fn octal_byte_offset_loads_ip_ttl() {
    // ip[010] is ip[8] (the TTL), not ip[10] (checksum high byte).
    let mut ttl1 = tcp(IP_A, IP_B, 1234, 80);
    ttl1[14 + 8] = 1;
    let mut csum1 = tcp(IP_A, IP_B, 1234, 80);
    csum1[14 + 10] = 1;
    assert!(run_filter("ip[010] = 1", &ttl1));
    assert!(!run_filter("ip[010] = 1", &csum1));
}

#[test]
fn octal_ip_proto_ether_proto_vlan_and_len() {
    let mut proto15 = tcp(IP_A, IP_B, 1234, 80);
    proto15[14 + 9] = 15;
    assert!(run_filter("ip proto 017", &proto15));
    assert!(!run_filter("ip proto 017", &tcp(IP_A, IP_B, 1234, 80)));

    // 0100 is 64, an LLC SAP (#160).
    let mut dsap40 = tcp(IP_A, IP_B, 1234, 80);
    dsap40[12..15].copy_from_slice(&[0x00, 0x28, 0x40]);
    assert!(run_filter("ether proto 0100", &dsap40));
    assert!(!run_filter("ether proto 0100", &tcp(IP_A, IP_B, 1234, 80)));

    assert!(run_filter(
        "vlan 010",
        &eth_vlan_ipv4_tcp(8, IP_A, IP_B, 1234, 80, 2)
    ));
    assert!(!run_filter(
        "vlan 010",
        &eth_vlan_ipv4_tcp(10, IP_A, IP_B, 1234, 80, 2)
    ));

    // 54 bytes of headers: 10 payload bytes make 64 (= 0100), 46 make 100.
    let len64 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 10);
    let len100 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 46);
    assert!(run_filter("len = 0100", &len64));
    assert!(!run_filter("len = 0100", &len100));
}

#[test]
fn octal_cidr_prefix_is_a_slash_8() {
    // net 10.0.0.0/010 is /8: 10.64.0.1 and 10.128.0.1 match (a /10 would not
    // match 10.128.x.x); 11.0.0.1 does not.
    for (src, want) in [
        ([10, 64, 0, 1], true),
        ([10, 128, 0, 1], true),
        ([11, 0, 0, 1], false),
    ] {
        assert_eq!(
            run_filter("net 10.0.0.0/010", &tcp(src, IP_C, 1234, 80)),
            want,
            "{src:?}"
        );
    }
}

// ── Zero-padded octets in dotted IPv4 literals (#191) ────────────────────────
// `host 010.1.2.3` is 10.1.2.3 (decimal octets), as in libpcap 1.10.3.
// Verdicts hand-derived from issue #191 (no live libpcap was available).

#[test]
fn zero_padded_host_matches_decimal_address() {
    let src_10 = tcp([10, 1, 2, 3], IP_B, 1234, 80);
    let dst_10 = tcp(IP_B, [10, 1, 2, 3], 1234, 80);
    let src_8 = tcp([8, 1, 2, 3], IP_B, 1234, 80);
    for f in ["host 010.1.2.3", "host 10.001.002.003"] {
        assert!(run_filter(f, &src_10), "{f} src");
        assert!(run_filter(f, &dst_10), "{f} dst");
        assert!(!run_filter(f, &src_8), "{f} must not match 8.1.2.3");
    }
}

#[test]
fn zero_padded_netmask_is_a_slash_24() {
    let f = "net 192.168.1.0 mask 255.255.255.000";
    assert!(run_filter(f, &tcp([192, 168, 1, 77], IP_B, 1234, 80)));
    assert!(!run_filter(f, &tcp([192, 168, 2, 77], IP_B, 1234, 80)));
}

// ── IPv6 nets starting with `::` and spaced prefixes (#173, #194) ────────────
// Verdicts hand-derived from issues #173 and #194 (no live libpcap was
// available): `net ::ffff:0:0/96` matches IPv4-mapped addresses.

fn v6_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

const V6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[test]
fn net_double_colon_zero_matches_any_ipv6_not_ipv4() {
    let v6 = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(run_filter("net ::/0", &v6));
    assert!(!run_filter("net ::/0", &tcp(IP_A, IP_B, 1234, 80)));
    assert!(!run_filter("not net ::/0", &v6));
}

#[test]
fn net_loopback_slash_128_matches_src_or_dst() {
    let to_lo = eth_ipv6_tcp(IPV6_A, V6_LOOPBACK, 1234, 80, 0x02);
    let from_lo = eth_ipv6_tcp(V6_LOOPBACK, IPV6_A, 1234, 80, 0x02);
    let other = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    for f in ["net ::1/128", "host ::1/128", "net ::1 / 128"] {
        assert!(run_filter(f, &to_lo), "{f} dst");
        assert!(run_filter(f, &from_lo), "{f} src");
        assert!(!run_filter(f, &other), "{f} other");
    }
    assert!(run_filter("src net ::1/128", &from_lo));
    assert!(!run_filter("src net ::1/128", &to_lo));
}

#[test]
fn net_ipv4_mapped_slash_96() {
    let mapped = eth_ipv6_tcp(IPV6_A, v6_mapped(1, 2, 3, 4), 1234, 80, 0x02);
    let plain = eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02);
    assert!(run_filter("net ::ffff:0:0/96", &mapped));
    assert!(!run_filter("net ::ffff:0:0/96", &plain));
}

#[test]
fn spaced_and_hex_ipv4_prefix_match_like_glued() {
    for f in ["net 10.0.0.0 / 8", "net 10.0.0.0/ 8", "net 10.0.0.0/0x8"] {
        assert!(run_filter(f, &tcp([10, 128, 0, 1], IP_C, 1234, 80)), "{f}");
        assert!(!run_filter(f, &tcp([11, 0, 0, 1], IP_C, 1234, 80)), "{f}");
    }
}

// ── A bare integer is an IPv4 host or net (#190) ─────────────────────────────
// Verdicts from the packets named in issue #190 (hand-derived from libpcap's
// `gen_ncode`; no live libpcap was available).

#[test]
fn host_bare_integer_is_the_exact_address() {
    let src_10 = tcp([0, 0, 0, 10], [9, 9, 9, 9], 1234, 80);
    let dst_10 = tcp([9, 9, 9, 9], [0, 0, 0, 10], 1234, 80);
    let dotted_10 = tcp([10, 0, 0, 0], [9, 9, 9, 9], 1234, 80);
    for f in ["host 10", "ip host 10", "host 0xa"] {
        assert!(run_filter(f, &src_10), "{f} src");
        assert!(run_filter(f, &dst_10), "{f} dst");
        assert!(!run_filter(f, &dotted_10), "{f} must not match 10.0.0.0");
    }
    assert!(run_filter("src host 10", &src_10));
    assert!(!run_filter("src host 10", &dst_10));
    assert!(run_filter("dst host 10", &dst_10));
    assert!(!run_filter("dst host 10", &src_10));
    assert!(run_filter(
        "host 0x0a000001",
        &tcp([10, 0, 0, 1], [9, 9, 9, 9], 1, 2)
    ));
}

#[test]
fn net_bare_integer_shifts_into_a_prefix() {
    // (filter, matching source, non-matching source)
    for (f, yes, no) in [
        ("net 256", [1, 0, 0, 5], [1, 1, 0, 5]),
        ("net 300", [1, 44, 5, 5], [1, 45, 5, 5]),
        ("net 65536", [1, 0, 0, 77], [1, 0, 1, 77]),
        ("net 16777216", [1, 0, 0, 0], [1, 0, 0, 1]),
        ("net 10", [10, 9, 9, 9], [11, 9, 9, 9]),
    ] {
        assert!(run_filter(f, &tcp(yes, [9, 9, 9, 9], 1234, 80)), "{f} yes");
        assert!(run_filter(f, &tcp([9, 9, 9, 9], yes, 1234, 80)), "{f} dst");
        assert!(!run_filter(f, &tcp(no, [9, 9, 9, 9], 1234, 80)), "{f} no");
    }
}

// ── Dotted IPv4 host/net: the written octet count sets the mask (#158) ───────
// Verdicts are the libpcap 1.10.3 results tabulated in issue #158 (packet
// `Ether()/IP(src=..., dst="192.0.2.1")/TCP()`), plus the matching cases that
// follow from the same masks.

fn src_pkt(src: [u8; 4]) -> Vec<u8> {
    tcp(src, [192, 0, 2, 1], 1234, 80)
}

#[test]
fn net_dotted_mask_follows_octet_count() {
    for (f, src, want) in [
        // All NOMATCH in libpcap (the old trailing-zero guess matched them).
        ("net 10.0.0.0", [10, 0, 0, 1], false),
        ("net 10.0.0.0", [10, 3, 4, 5], false),
        ("net 192.168.1.0", [192, 168, 1, 77], false),
        ("net 10.0", [10, 1, 1, 1], false),
        ("net 10.0.0", [10, 0, 1, 1], false),
        ("net 10.1.0", [10, 1, 1, 1], false),
        ("net 0", [0, 1, 2, 3], false),
        // What the same masks do match.
        ("net 10.0.0.0", [10, 0, 0, 0], true),
        ("net 192.168.1.0", [192, 168, 1, 0], true),
        ("net 10.0", [10, 0, 5, 5], true),
        ("net 10.0.0", [10, 0, 0, 9], true),
        ("net 10.1.0", [10, 1, 0, 200], true),
        ("net 0", [0, 0, 0, 0], true),
        // `net 10` stays /8.
        ("net 10", [10, 99, 1, 1], true),
        ("net 10", [11, 0, 0, 1], false),
    ] {
        assert_eq!(run_filter(f, &src_pkt(src)), want, "{f} on src {src:?}");
    }
}

#[test]
fn host_short_dotted_matches_the_network() {
    // MATCH in libpcap: `host 10.1` is 10.1.0.0/16, `host 10.1.2` is /24.
    for f in ["host 10.1", "ip host 10.1", "src host 10.1"] {
        assert!(run_filter(f, &src_pkt([10, 1, 2, 3])), "{f}");
    }
    assert!(run_filter("dst host 10.1", &tcp(IP_B, [10, 1, 9, 9], 1, 2)));
    assert!(!run_filter("src host 10.1", &src_pkt([10, 2, 2, 3])));
    assert!(run_filter("host 10.1.2", &src_pkt([10, 1, 2, 77])));
    assert!(!run_filter("host 10.1.2", &src_pkt([10, 1, 3, 77])));
    // Four octets are still the exact host.
    assert!(!run_filter("host 10.1.2.3", &src_pkt([10, 1, 2, 4])));
}

// ── Digit-first IPv6 with an embedded IPv4 tail (#192) ───────────────────────
// Issue #192: the NAT64 packet `Ether()/IPv6(dst="64:ff9b::c000:201")/TCP()`
// matches `host 64:ff9b::192.0.2.1`; dst `...c000:202` does not.

#[test]
fn nat64_dotted_host_matches_hex_address() {
    let nat64 = |tail: [u8; 4]| {
        let mut a = [0u8; 16];
        a[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
        a[12..].copy_from_slice(&tail);
        a
    };
    let hit = eth_ipv6_tcp(IPV6_A, nat64([0xc0, 0x00, 0x02, 0x01]), 1234, 80, 0x02);
    let miss = eth_ipv6_tcp(IPV6_A, nat64([0xc0, 0x00, 0x02, 0x02]), 1234, 80, 0x02);
    assert!(run_filter("host 64:ff9b::192.0.2.1", &hit));
    assert!(run_filter("dst host 64:ff9b::192.0.2.1", &hit));
    assert!(!run_filter("src host 64:ff9b::192.0.2.1", &hit));
    assert!(!run_filter("host 64:ff9b::192.0.2.1", &miss));
}

// ── IPv6 `net <addr>` without a prefix is a /128 (#174) ──────────────────────
// Issue #174's packets: a has src 2001:db8::1, b has dst 2001:db8::1, c has src
// 2001:db8::2. `net 2001:db8::1` matches a and b, not c, exactly like `host` and
// `net .../128`.

#[test]
fn ipv6_net_without_prefix_matches_like_host() {
    let a = eth_ipv6_tcp(IPV6_A, V6_LOOPBACK, 1234, 80, 0x02);
    let b = eth_ipv6_udp(V6_LOOPBACK, IPV6_A, 1234, 53);
    let c = eth_ipv6_tcp(IPV6_B, V6_LOOPBACK, 1234, 80, 0x02);
    for f in ["net 2001:db8::1", "host 2001:db8::1", "net 2001:db8::1/128"] {
        assert!(run_filter(f, &a), "{f} a");
        assert!(run_filter(f, &b), "{f} b");
        assert!(!run_filter(f, &c), "{f} c");
    }
    assert!(run_filter("src net 2001:db8::1", &a));
    assert!(!run_filter("src net 2001:db8::1", &b));
    assert!(run_filter("dst net 2001:db8::1", &b));
    assert!(!run_filter("dst net 2001:db8::1", &a));
    assert!(!run_filter("net 2001:db8::1", &tcp(IP_A, IP_B, 1234, 80)));
}

// ── `net` with bits outside the prefix/mask is an error (#208) ────────────────
// The nets libpcap 1.10.3 still accepts (issue #208) match exactly their
// addresses; the rejected ones never reach the VM (see integration.rs).
// Verdicts hand-derived from the issue.

/// `head` zero-padded to 15 bytes, then `last`.
fn v6(head: &[u8], last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..head.len()].copy_from_slice(head);
    a[15] = last;
    a
}

#[test]
fn accepted_ipv4_nets_still_match() {
    let hit = |f: &str, ip: [u8; 4]| run_filter(f, &tcp(ip, IP_C, 1234, 80));
    // 10.1/24 is 10.1.0.0/24
    assert!(hit("net 10.1/24", [10, 1, 0, 200]));
    assert!(!hit("net 10.1/24", [10, 1, 1, 200]));
    // A non-contiguous mask keeps matching on the bits it names.
    assert!(hit("net 10.0.0.0 mask 255.0.255.0", [10, 99, 0, 7]));
    assert!(!hit("net 10.0.0.0 mask 255.0.255.0", [10, 99, 1, 7]));
    // /0 with a zero address is every IPv4 packet, and no IPv6 one.
    assert!(hit("net 0.0.0.0/0", IP_A));
    assert!(!run_filter(
        "net 0.0.0.0/0",
        &eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02)
    ));
}

#[test]
fn accepted_ipv6_nets_still_match() {
    let hit =
        |f: &str, src: [u8; 16]| run_filter(f, &eth_ipv6_tcp(src, IPV6_MCAST, 1234, 80, 0x02));
    assert!(hit(
        "net 2001:db8::/32",
        v6(&[0x20, 0x01, 0x0d, 0xb8, 0, 5], 7)
    ));
    assert!(!hit("net 2001:db8::/32", v6(&[0x20, 0x01, 0x0d, 0xb9], 1)));
    // fe80::/10 covers fe80:: through febf:: and not fec0::.
    assert!(hit("net fe80::/10", v6(&[0xfe, 0x80], 1)));
    assert!(hit("net fe80::/10", v6(&[0xfe, 0xbf], 1)));
    assert!(!hit("net fe80::/10", v6(&[0xfe, 0xc0], 1)));
    // A /128 is that one address.
    assert!(hit("net 2001:db8::/128", v6(&[0x20, 0x01, 0x0d, 0xb8], 0)));
    assert!(!hit("net 2001:db8::/128", v6(&[0x20, 0x01, 0x0d, 0xb8], 1)));
}

// ── MPLS ethertype and label (#185, #147) ─────────────────────────────────────
// libpcap 1.10.3 matches only EtherType 0x8847 and checks the label for it.

#[test]
fn mpls_matches_unicast_and_checks_label() {
    let unicast_100 = eth_mpls(0x8847, 100);
    let multicast_100 = eth_mpls(0x8848, 100);
    assert!(run_filter("mpls", &unicast_100));
    assert!(run_filter("mpls 100", &unicast_100));
    assert!(!run_filter("mpls 200", &unicast_100));
    assert!(!run_filter("mpls", &multicast_100));
    assert!(!run_filter("mpls 100", &multicast_100));
}

// ── Encapsulation: vlan / mpls / pppoes move the headers (#138, #139, #142, #155)

/// libpcap 1.10.3's verdicts (`pcap_compile` + `pcap_offline_filter` on
/// DLT_EN10MB) for [`encap_frames`], in that order. Everything after one of
/// these keywords is decoded past its header, on both sides of an `or` and
/// after `not` too: `vlan 100 or vlan 200` looks for 200 in a second tag, and
/// `not vlan and ip` for the ethertype behind a tag that is not there.
const ENCAP_VERDICTS: &[(&str, &str)] = &[
    (
        "ether src aa:bb:cc:dd:ee:ff and vlan 100 and ip",
        "0000010011011000000000",
    ),
    ("len > 10 and vlan and tcp", "0000011100011000000000"),
    ("(vlan 100 or vlan 200) and tcp", "0000000000000110000000"),
    ("vlan 100 or vlan 200", "0000011011111110000001"),
    ("vlan 100 and vlan 5 or tcp", "0000000000000110000000"),
    ("vlan and vlan", "0000000000000110000000"),
    ("vlan and vlan and ip", "0000000000000110000000"),
    (
        "vlan 5 and vlan 200 and tcp port 80",
        "0000000000000100000000",
    ),
    ("vlan and not vlan", "0000011111111000000001"),
    ("not vlan and ip", "0000000000000000000000"),
    ("vlan or ip", "0000011111111110000001"),
    ("vlan and not tcp and not vlan", "0000000011100000000001"),
    ("vlan and ip[9] = 17", "0000000010000000000000"),
    ("tcp or (vlan and tcp)", "1100011100011000000000"),
    ("udp or (vlan and udp)", "0010000010000000000000"),
    ("icmp or (vlan and icmp)", "0001000001000000000000"),
    ("icmp6 or (vlan and icmp6)", "0000100000100000000000"),
    ("port 80 or (vlan and port 80)", "1110011110011000000000"),
    (
        "tcp port 80 or (vlan and tcp port 80)",
        "1100011100011000000000",
    ),
    (
        "(vlan 100 and tcp) or (vlan 200 and tcp)",
        "0000011000011100000000",
    ),
    ("tcp or (vlan and udp)", "1100000010000000000000"),
    (
        "vlan and (tcp port 80 or tcp port 443)",
        "0000011100011000000000",
    ),
    ("vlan", "0000011111111110000001"),
    ("vlan 100", "0000011011111010000001"),
    ("vlan 5 and vlan 100", "0000000000000000000000"),
    ("vlan 100 and vlan 5", "0000000000000010000000"),
    ("mpls and ip", "0000000000000001000000"),
    ("mpls 100 and tcp", "0000000000000001100000"),
    ("mpls and host 192.168.1.1", "0000000000000001000000"),
    ("mpls and ip6", "0000000000000000100000"),
    ("mpls 100 and mpls 200", "0000000000000000010000"),
    (
        "mpls 100 and mpls 200 and tcp port 80",
        "0000000000000000010000",
    ),
    ("mpls and not ip", "0000000000000000111000"),
    ("mpls or ip", "0000000000000001111000"),
    ("pppoes and ip", "0000000000000000000100"),
    ("pppoes 0x27 and tcp port 80", "0000000000000000000110"),
    ("pppoes 0x28 and tcp port 80", "0000000000000000000000"),
    ("pppoes and ip6", "0000000000000000000010"),
    ("pppoes and host 192.168.1.1", "0000000000000000000100"),
    ("pppoes and ip[9] = 6", "0000000000000000000100"),
    ("pppoes and ether[0:2] = 0x57", "0000000000000000000010"),
    ("pppoes and not ip", "0000000000000000000010"),
    ("pppoes or ip", "0000000000000000000110"),
    ("vlan and pppoes and ip", "0000000000000000000001"),
    (
        "vlan and pppoes and tcp dst port 80",
        "0000000000000000000001",
    ),
    ("vlan or pppoes and tcp", "0000000000000000000001"),
];

/// Each frame carries ports 1234 -> 80 behind IPv4 or IPv6.
fn encap_frames() -> [Vec<u8>; 22] {
    let ip4 = |proto| (0x0800, ip_packet(false, None, proto));
    let ip6 = |proto| (0x86dd, ip_packet(true, None, proto));
    let wrap = |header: &[u8], (ty, inner): (u16, Vec<u8>)| {
        [header, &ty.to_be_bytes()[..], &inner[..]].concat()
    };
    let tag = |tpid: u16, vid: u8, inner| (tpid, wrap(&[0x20, vid], inner));
    let mpls = |labels: &[u32], inner: Vec<u8>| {
        let entries = labels.iter().enumerate().flat_map(|(i, label)| {
            let bottom = (i + 1 == labels.len()) as u32;
            (label << 12 | bottom << 8 | 64).to_be_bytes()
        });
        (0x8847, entries.chain(inner).collect())
    };
    // The PPP protocol number replaces the ethertype.
    let pppoe = |ppp: u16, inner: Vec<u8>| (0x8864, wrap(&[0x11, 0, 0, 0x27, 0, 42], (ppp, inner)));
    [
        ip4(6),
        ip6(6),
        ip4(17),
        ip4(1),
        ip6(58),
        tag(0x8100, 100, ip4(6)),
        tag(0x8100, 100, ip6(6)),
        tag(0x8100, 200, ip4(6)),
        tag(0x8100, 100, ip4(17)),
        tag(0x8100, 100, ip4(1)),
        tag(0x8100, 100, ip6(58)),
        tag(0x88a8, 100, ip4(6)),
        tag(0x9100, 100, ip4(6)),
        tag(0x88a8, 5, tag(0x8100, 200, ip4(6))),
        tag(0x8100, 100, tag(0x8100, 5, ip4(6))),
        mpls(&[100], ip4(6).1),
        mpls(&[100], ip6(6).1),
        mpls(&[100, 200], ip4(6).1),
        mpls(&[100], vec![0; 60]),
        pppoe(0x0021, ip4(6).1),
        pppoe(0x0057, ip6(6).1),
        tag(0x8100, 100, pppoe(0x0021, ip4(6).1)),
    ]
    .map(|frame| wrap(&[MAC_B, MAC_A].concat(), frame))
}

#[test]
fn encapsulation_has_libpcap_verdicts() {
    let frames = encap_frames();
    for (filter, row) in ENCAP_VERDICTS {
        let row = <[u8; 22]>::try_from(row.as_bytes()).unwrap();
        let row = row.map(|c| c - b'0');
        check_verdicts(&[LinkType::Ethernet], &[(filter, row)], &frames);
    }
}

/// libpcap 1.10.3 gives a cooked capture the same shift for `pppoes`. It has
/// no `vlan` or `mpls` there (#181).
#[test]
fn encapsulation_on_linux_sll() {
    let frames = encap_frames();
    for filter in ["pppoes and ip", "pppoes 0x27 and tcp port 80"] {
        let (_, row) = ENCAP_VERDICTS.iter().find(|r| r.0 == filter).unwrap();
        let frames: Vec<_> = frames
            .iter()
            .cloned()
            .zip(row.bytes().map(|c| c == b'1'))
            .collect();
        check_list(&[LinkType::LinuxSll], filter, &frames);
    }
}

// ── Geneve (#196) ────────────────────────────────────────────────────────────

/// IP headers for around Geneve: IPv4, IPv4 with options, IPv6.
fn geneve_outers() -> [Vec<u8>; 3] {
    let ip4 = ip_packet(false, None, 17)[..20].to_vec();
    let mut ip4_options = [&ip4[..], &[1; 8]].concat();
    ip4_options[0] = 0x47;
    [ip4, ip4_options, ip_packet(true, None, 17)[..40].to_vec()]
}

/// libpcap 1.10.3's verdicts (`pcap_compile` + `pcap_offline_filter` on
/// DLT_EN10MB) for the frames in [`geneve_has_libpcap_verdicts`], in that order.
const GENEVE_VERDICTS: &[(&str, [u8; 9])] = &[
    ("geneve", [1, 1, 1, 1, 1, 0, 0, 0, 0]),
    ("geneve 100", [1, 1, 0, 1, 0, 0, 0, 0, 0]),
    ("geneve 101", [0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("geneve (0xffffff)", [0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("not geneve", [0, 0, 0, 0, 0, 1, 1, 1, 1]),
    ("not geneve 100", [0, 0, 1, 0, 1, 1, 1, 1, 1]),
    ("udp and geneve", [1, 1, 1, 1, 1, 0, 0, 0, 0]),
    ("geneve and ip", [1, 1, 0, 1, 0, 0, 0, 0, 0]),
    ("geneve and ip6", [0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("geneve 100 and host 10.1.1.1", [1, 1, 0, 0, 0, 0, 0, 0, 0]),
    (
        "geneve 100 and not host 10.1.1.1",
        [0, 0, 0, 1, 0, 0, 0, 0, 0],
    ),
    ("geneve and tcp port 80", [1, 1, 0, 0, 1, 0, 0, 0, 0]),
    ("geneve and udp dst port 80", [0, 0, 0, 1, 0, 0, 0, 0, 0]),
    (
        "geneve and vlan 5 and tcp port 443",
        [0, 0, 1, 0, 0, 0, 0, 0, 0],
    ),
    ("geneve and tcp[13] = 2", [1, 1, 0, 0, 0, 0, 0, 0, 0]),
    (
        "geneve and ether src aa:bb:cc:dd:ee:ff",
        [1, 1, 1, 0, 0, 0, 0, 0, 0],
    ),
    (
        "geneve and not ether multicast",
        [0, 0, 0, 1, 1, 0, 0, 0, 0],
    ),
    ("geneve and ether proto 0x86dd", [0, 0, 0, 0, 1, 0, 0, 0, 0]),
    (
        "geneve 100 and (tcp or udp) and dst port 80",
        [1, 1, 0, 1, 0, 0, 0, 0, 0],
    ),
];

#[test]
fn geneve_has_libpcap_verdicts() {
    let [ip4, ip4_options, ip6] = geneve_outers();
    let inner = tcp([10, 1, 1, 1], [10, 2, 2, 2], 1234, 80);
    let inner_vlan = eth_vlan_ipv4_tcp(5, IP_A, IP_B, 1234, 443, 2);
    let first = eth_geneve(&ip4, 0, 100, 0x6558, &inner);
    let (mut version_1, mut fragment) = (first.clone(), first.clone());
    version_1[42] |= 0x40;
    fragment[21] = 1;
    let frames = [
        first,
        eth_geneve(&ip6, 2, 100, 0x6558, &inner),
        eth_geneve(&ip4_options, 1, 200, 0x6558, &inner_vlan),
        // Without an Ethernet header inside.
        eth_geneve(&ip4, 1, 100, 0x0800, &ip_packet(false, None, 17)),
        eth_geneve(&ip6, 0, 0xff_ffff, 0x86dd, &ip_packet(true, None, 6)),
        version_1,
        fragment,
        udp(IP_A, IP_B, 1234, 53),
        tcp(IP_A, IP_B, 1234, 80),
    ];
    check_verdicts(&[LinkType::Ethernet], GENEVE_VERDICTS, &frames);
}

/// Behind `geneve` a filter gives the verdict it gives for the inner frame
/// alone, and after a `geneve` that does not match the one it gives for the
/// packet itself. libpcap 1.10.3 reads uninitialised memory for the latter.
#[test]
fn geneve_moves_the_rest_of_the_filter() {
    let links = [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll];
    let [ip4, ip4_options, ip6] = geneve_outers();
    let nested = eth_geneve(&ip6, 1, 7, 0x6558, &tcp(IP_A, IP_B, 1234, 80));
    let plain: Vec<_> = encap_frames().into_iter().chain([nested]).collect();
    let mut wrapped = Vec::new();
    for (n, frame) in plain.iter().enumerate() {
        let (outer, options) = [(&ip4, 0), (&ip4_options, 3), (&ip6, 63)][n % 3];
        wrapped.push(eth_geneve(outer, options, 100, 0x6558, frame));
    }
    let more = [
        "geneve",
        "geneve 7 and tcp port 80",
        "geneve 8 or vlan 100",
        "geneve 8 or geneve 7",
        "vlan and (geneve or ip)",
        "pppoes and (geneve or ip)",
        "not geneve and tcp",
        "(geneve and udp) or port 80",
        "ether src aa:bb:cc:dd:ee:ff and not ether multicast",
        "ip protochain 6 or ip6 protochain 58",
        "tcp[((tcp[12] & 0xf0) >> 2):2] = 0 or tcp[0:2] + 1 = ip[8] * 2 + 1107",
        "portrange 70-90 and not udp port 80",
    ];
    for filter in ENCAP_VERDICTS.iter().map(|r| r.0).chain(more) {
        let verdicts = |frames: &[Vec<u8>]| -> Vec<_> {
            let frames = frames.iter().cloned();
            frames
                .zip(plain.iter().map(|inner| run_filter(filter, inner)))
                .collect()
        };
        check_list(
            &links,
            &format!("geneve and ({filter})"),
            &verdicts(&wrapped),
        );
        check_list(
            &links,
            &format!("geneve 100 and ({filter})"),
            &verdicts(&wrapped),
        );
        // Nothing in `plain` has VNI 9.
        for f in [
            format!("geneve 9 or ({filter})"),
            format!("not geneve 9 and ({filter})"),
            format!("(geneve 9 and vlan and udp) or ({filter})"),
        ] {
            check_list(&links[..1], &f, &verdicts(&plain));
        }
    }
}

/// Without an Ethernet header inside, MAC address primitives do not match, and
/// `ether[...]` counts from the start of the payload, as in libpcap 1.10.4.
#[test]
fn geneve_without_a_frame_inside() {
    let inner = ip_packet(false, None, 6);
    for outer in geneve_outers() {
        let frame = eth_geneve(&outer, 2, 100, 0x0800, &inner);
        for (filter, want) in [
            ("geneve and ether src aa:bb:cc:dd:ee:ff", false),
            ("geneve and ether multicast", false),
            ("geneve and ether[0] = 0x45", true),
            ("geneve and ether[0] != 0x45", false),
            ("geneve and not ether[0] = 0x45", false),
            ("geneve and ether[len - len] = 0x45", true),
            ("geneve and ether[9] = ip[9] and tcp", true),
            ("geneve and ether[0] = 0x46 or ip", true),
        ] {
            assert_eq!(run_filter(filter, &frame), want, "{filter}");
        }
    }
}

/// The tag in the metadata is that of the outer frame, so as in libpcap 1.10.3 a
/// `vlan` after `geneve` does not look there.
#[test]
fn live_vlan_after_geneve_reads_the_packet() {
    let inner = eth_vlan_ipv4_tcp(5, IP_A, IP_B, 1234, 80, 2);
    let frame = eth_geneve(&geneve_outers()[0], 0, 100, 0x6558, &inner);
    let filter = "geneve and vlan 5 and tcp port 80";
    for tag in [None, Some(5), Some(7)] {
        assert!(run_linux_live(filter, &frame, 0, tag), "{tag:?}");
        assert!(!run_linux_live("geneve and vlan 7", &frame, 0, tag));
    }
    let filter = "vlan 7 and geneve and vlan 5 and tcp port 80";
    assert!(run_linux_live(filter, &frame, 0, Some(7)));
    assert!(!run_linux_live(filter, &frame, 0, Some(5)));
    // Sent frames still have their tag.
    let tagged = [&frame[..12], &[0x81, 0, 0, 7], &frame[12..]].concat();
    assert!(run_linux_live(filter, &tagged, 0, None));
    assert!(!run_linux_live(filter, &frame, 0, None));
}

/// An unread encapsulation header drops the packet, as in libpcap.
#[test]
fn truncated_encapsulation_never_matches() {
    let frames = encap_frames();
    for (filter, frame, len) in [
        ("vlan and not ip", 5, 17),
        ("mpls and not ip", 15, 16),
        ("mpls 100 and not mpls", 15, 17),
        ("pppoes and not ip", 19, 21),
    ] {
        assert!(!run_filter(filter, &frames[frame][..len]), "{filter}");
    }
}

// ── vlan, inbound and outbound on a live Linux socket (#143, #178) ───────────────────────────────────────

/// Verdicts of the kernel (6.6) running what libpcap 1.10.3 compiles for a live
/// handle, for each of [`encap_frames`] and one SYN segment in VLAN 100, sent on
/// `lo`: 1 if only the copy being sent matches, 2 if only the received copy,
/// 3 if both. The received copy has its 0x8100 or 0x88a8 tag in the metadata.
const LINUX_LIVE_VERDICTS: &[(&str, &str)] = &[
    ("vlan", "00000333333333300000033"),
    ("vlan 100", "00000330333330300000033"),
    ("vlan 200", "00000003000000000000000"),
    ("not vlan", "33333000000000033333300"),
    ("not vlan 100", "33333003000003033333300"),
    ("ip and not vlan", "30330000000000000000000"),
    ("vlan and ip", "00000303330330000000003"),
    ("vlan 100 and tcp port 80", "00000330000330000000003"),
    ("vlan and tcp[13] = 2", "00000000000000000000003"),
    ("not vlan and tcp[13] = 2", "00000000000000000000000"),
    ("not (vlan and tcp[13] = 2)", "33333333333333333333330"),
    ("vlan and ip[9] = 6", "00000303000330000000003"),
    ("vlan and ether[12:2] = 0x800", "00000202220200000000002"),
    ("vlan 100 or vlan 200", "00000330333333300000033"),
    ("vlan 100 and vlan 5", "00000000000000300000000"),
    ("vlan and vlan", "00000000000003300000000"),
    ("vlan and vlan and tcp", "00000000000003300000000"),
    ("tcp or (vlan and tcp)", "33000333000330000000003"),
    ("(vlan and tcp) or tcp", "00000333000330000000003"),
    ("(vlan 100 and ip6) or arp", "00000030003000000000000"),
    ("not (vlan and ip)", "33333030003003333333330"),
    ("pppoes and ip or tcp", "00000000000000000003320"),
    ("tcp", "33000222000200000000002"),
    ("inbound", "22222222222222222222222"),
    ("outbound", "11111111111111111111111"),
    ("not inbound", "11111111111111111111111"),
    ("not outbound", "22222222222222222222222"),
    ("inbound and tcp", "22000222000200000000002"),
    ("vlan and inbound", "00000222222222200000022"),
    ("outbound and vlan 100", "00000110111110100000011"),
    ("vlan 5 or outbound", "11111111111113111111111"),
    ("not (vlan and outbound)", "33333222222222233333322"),
    ("inbound or tcp", "33222222222222222222222"),
    ("mpls and outbound", "00000000000000011110000"),
    (
        "(outbound or vlan) and tcp[13] = 2",
        "00000000000000000000002",
    ),
];

/// Run a [`pktbaffle::codegen::compile_linux_live`] program as Linux does for a packet with this
/// type and tag in its metadata: the software VM has none, so put the values in.
fn run_linux_live(filter: &str, pkt: &[u8], pkttype: u32, tag: Option<u16>) -> bool {
    use pktbaffle::bpf::{Insn, BPF_ABS, BPF_B, BPF_H, BPF_LD};
    const LDB: u16 = BPF_LD | BPF_B | BPF_ABS;
    const LDH: u16 = BPF_LD | BPF_H | BPF_ABS;
    let expr = pktbaffle::parse(filter).unwrap();
    let prog = pktbaffle::codegen::compile_linux_live(&expr, LinkType::Ethernet).unwrap();
    let insns: Vec<Insn> = prog
        .instructions()
        .iter()
        .map(|&i| match (i.code, i.k) {
            (LDH, 0xffff_f004) => Insn::ld_imm(pkttype),
            (LDB, 0xffff_f02c) => Insn::ld_imm(tag.unwrap_or(0) as u32),
            (LDB, 0xffff_f030) => Insn::ld_imm(tag.is_some() as u32),
            _ => i,
        })
        .collect();
    pktbaffle::vm::run(&insns, pkt)
}

#[test]
fn linux_live_has_libpcap_verdicts() {
    let mut frames = encap_frames().to_vec();
    let mut syn = frames[5].clone();
    syn[14 + 4 + 20 + 13] = 0x02;
    frames.push(syn);

    for (filter, row) in LINUX_LIVE_VERDICTS {
        assert_eq!(row.len(), frames.len());
        for (i, (frame, want)) in frames.iter().zip(row.bytes()).enumerate() {
            let (received, tag) = match frame[12..14] {
                [0x81, 0x00] | [0x88, 0xa8] => (
                    [&frame[..12], &frame[16..]].concat(),
                    Some(u16::from_be_bytes([frame[14], frame[15]])),
                ),
                _ => (frame.clone(), None),
            };
            let got = run_linux_live(filter, frame, 4, None) as u8
                + 2 * run_linux_live(filter, &received, 2, tag) as u8;
            assert_eq!(got, want - b'0', "{filter:?} on frame {i}");
        }
    }
}

/// libpcap 1.10.3 looks for the packet type 20 bytes too far after `pppoes`,
/// at the queue number. pktbaffle does not.
#[test]
fn linux_live_direction_after_pppoes() {
    let frames = encap_frames();
    for (filter, frame, pkttype, want) in [
        ("pppoes and outbound", 19, 4, true),
        ("pppoes and outbound", 19, 0, false),
        ("pppoes and inbound", 19, 4, false),
        ("pppoes and inbound", 19, 0, true),
        ("vlan and pppoes and outbound", 21, 4, true),
    ] {
        let got = run_linux_live(filter, &frames[frame], pkttype, None);
        assert_eq!(got, want, "{filter:?}, type {pkttype}");
    }
}

/// Verdicts of libpcap 1.10.3 (`pcap_compile` + `pcap_offline_filter`, on
/// DLT_LINUX_SLL) for a TCP, then a UDP packet, each of type 0 to 4.
/// 4 is `PACKET_OUTGOING`.
#[test]
fn linux_sll_direction_has_libpcap_verdicts() {
    use common::ebpf_interp::{run_ebpf, Endian, Verdict};

    let frames = [6, 17].map(|proto| {
        [0, 1, 2, 3, 4].map(|pkttype| {
            let header = [0, pkttype, 0, 1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0x08, 0x00];
            [&header[..], &ip_packet(false, None, proto)].concat()
        })
    });
    for (filter, want) in [
        ("outbound", [0, 0, 0, 0, 1, 0, 0, 0, 0, 1]),
        ("inbound", [1, 1, 1, 1, 0, 1, 1, 1, 1, 0]),
        ("not inbound", [0, 0, 0, 0, 1, 0, 0, 0, 0, 1]),
        ("ip and outbound", [0, 0, 0, 0, 1, 0, 0, 0, 0, 1]),
        ("inbound or tcp", [1, 1, 1, 1, 1, 1, 1, 1, 1, 0]),
        ("outbound and udp", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ("not (udp and inbound)", [1, 1, 1, 1, 1, 0, 0, 0, 0, 1]),
        ("ip6 or outbound", [0, 0, 0, 0, 1, 0, 0, 0, 0, 1]),
        ("ip6 or inbound", [1, 1, 1, 1, 0, 1, 1, 1, 1, 0]),
    ] {
        let classic = compile(filter, LinkType::LinuxSll, Target::Classic).unwrap();
        let extended = compile(filter, LinkType::LinuxSll, Target::Extended).unwrap();
        for (n, (pkt, want)) in frames.as_flattened().iter().zip(want).enumerate() {
            let got = pktbaffle::vm::run(classic.instructions(), pkt);
            assert_eq!(got, want == 1, "{filter:?} on packet {n}");
            for endian in [Endian::Little, Endian::Big] {
                let insns = extended.as_extended().unwrap().instructions();
                let got = run_ebpf(insns, pkt, endian) == Ok(Verdict::Match);
                assert_eq!(got, want == 1, "eBPF {endian:?} {filter:?} on packet {n}");
            }
        }
    }
    // libpcap 1.10.3 reads the type from the wrong place here too.
    let filter = compile("pppoes or outbound", LinkType::LinuxSll, Target::Classic).unwrap();
    for (n, pkt) in frames.as_flattened().iter().enumerate() {
        assert_eq!(pktbaffle::vm::run(filter.instructions(), pkt), n % 5 == 4);
    }
}

/// Only a filter that needs the metadata gets a different program, and only the
/// first `vlan` can have its tag in the metadata.
#[test]
fn linux_live_differs_only_where_metadata_is_needed() {
    use pktbaffle::codegen::{compile, compile_linux_live};
    let both = |filter: &str, link| {
        let expr = pktbaffle::parse(filter).unwrap();
        let live = compile_linux_live(&expr, link).unwrap().to_string();
        (live, compile(&expr, link).unwrap().to_string())
    };
    for (filter, link) in [
        ("tcp port 80 or arp", LinkType::Ethernet),
        ("pppoes and ip", LinkType::Ethernet),
        ("tcp port 80", LinkType::RawIp),
        ("pppoes and ip", LinkType::LinuxSll),
        ("inbound and tcp", LinkType::LinuxSll),
    ] {
        let (live, file) = both(filter, link);
        assert_eq!(live, file, "{filter}");
    }
    let (live, file) = both("vlan 100 and vlan 5 and tcp", LinkType::Ethernet);
    assert_eq!(live.matches("[vlanp]").count(), 1, "{live}");
    assert_eq!(live.matches("[vlan_tci]").count(), 1, "{live}");
    assert!(!file.contains("[vlan"), "{file}");

    for link in [LinkType::Ethernet, LinkType::RawIp] {
        let expr = pktbaffle::parse("outbound").unwrap();
        let live = compile_linux_live(&expr, link).unwrap().to_string();
        assert!(live.starts_with("(000) ldh      [type]\n"), "{live}");
    }
}

// ── IpNet::from_prefix above /32 clamps instead of wrapping (#187) ──────────
// Before the fix a release build returned mask 0x80000000 for /33, so the
// program tested only the top address bit: 1.1.1.1 -> 200.9.9.9 matched
// (src top bit clear).  Hand-derived: /33 is documented to clamp to /32, i.e.
// it matches exactly like `net 10.1.2.3/32`.  libpcap rejects the string form.

#[test]
fn from_prefix_above_32_matches_like_a_host_mask() {
    use pktbaffle::ast::{Dir, Expr, IpNet, Primitive};
    use pktbaffle::codegen;
    use std::net::Ipv4Addr;

    let host = tcp([10, 1, 2, 3], [1, 1, 1, 1], 1234, 80);
    let other = tcp([1, 1, 1, 1], [200, 9, 9, 9], 1234, 80);
    let neighbour = tcp([10, 1, 2, 4], [1, 1, 1, 1], 1234, 80);
    for len in [33u8, 64, 255] {
        let net = IpNet::from_prefix(Ipv4Addr::new(10, 1, 2, 3), len);
        let e = Expr::Primitive(Primitive::Net {
            net,
            dir: Dir::SrcOrDst,
        });
        let prog = codegen::compile(&e, LinkType::Ethernet).unwrap();
        assert!(pktbaffle::vm::run(prog.instructions(), &host), "/{len}");
        assert!(!pktbaffle::vm::run(prog.instructions(), &other), "/{len}");
        assert!(
            !pktbaffle::vm::run(prog.instructions(), &neighbour),
            "/{len}"
        );
    }
    assert!(run_filter("net 10.1.2.3/32", &host));
    assert!(!run_filter("net 10.1.2.3/32", &other));
    assert!(!run_filter("net 10.1.2.3/32", &neighbour));
}

// ── vm::run: JA with a huge `k` must fault, not wrap pc backwards (#188) ────
// `pc.wrapping_add(k as usize)` wrapped on 32-bit targets, so `ja 0xFFFFFFFF`
// jumped to itself and `vm::run` never returned (on 64-bit it walked off the
// end and returned false).  The verdicts below are the issue's observations
// on x86_64 (hang on i686): libpcap 1.10.3 `bpf_validate()` rejects `ja 5`
// and `ja 0xFFFFFFFE` on a 2-insn program; `ja 0xFFFFFFFF` is not a clean
// oracle (libpcap has its own u_int wrap quirk), so those are hand-derived.
// Only a 32-bit run can fail before the fix; the loop is bounded by a
// timeout so a regression fails instead of hanging the suite.

/// Run `vm::run` on a small-stack thread, failing (not hanging) after 10 s.
fn run_bounded(insns: Vec<pktbaffle::bpf::Insn>, pkt: &'static [u8]) -> bool {
    use std::sync::mpsc;
    use std::time::Duration;

    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            let r = std::panic::catch_unwind(|| pktbaffle::vm::run(&insns, pkt));
            let _ = tx.send(r);
        })
        .expect("spawn thread");
    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(verdict)) => verdict,
        Ok(Err(_)) => panic!("vm::run panicked"),
        Err(_) => panic!("vm::run did not return within 10 s (hang)"),
    }
}

#[test]
fn ja_with_huge_k_is_a_fault_not_a_wrapped_jump() {
    use pktbaffle::bpf::{Insn, BPF_ACCEPT};

    // Self-loop on 32-bit before the fix.
    assert!(!run_bounded(
        vec![Insn::ja(u32::MAX), Insn::ret_k(BPF_ACCEPT)],
        b"x"
    ));
    // Backward loop to pc 0 on 32-bit before the fix.
    assert!(!run_bounded(
        vec![
            Insn::ld_imm(1),
            Insn::ja(0xFFFF_FFFE),
            Insn::ret_k(BPF_ACCEPT)
        ],
        b"x"
    ));
    // Nearby huge and merely out-of-range targets fault as well.
    for k in [0x8000_0000, 0xFFFF_FFFD, 5] {
        assert!(
            !run_bounded(vec![Insn::ja(k), Insn::ret_k(BPF_ACCEPT)], b"x"),
            "ja {k:#x}"
        );
    }
}

#[test]
fn ja_forward_within_program_still_works() {
    use pktbaffle::bpf::{Insn, BPF_ACCEPT};

    // [ja 1, ret 0, ret ACCEPT]: the control from the issue.
    assert!(run_bounded(
        vec![Insn::ja(1), Insn::ret_k(0), Insn::ret_k(BPF_ACCEPT)],
        b"x"
    ));
    // Jumping to exactly the last instruction is in range.
    assert!(run_bounded(
        vec![Insn::ja(0), Insn::ret_k(BPF_ACCEPT)],
        b"x"
    ));
}

// ── Malformed cBPF opcodes make the VM return false (#201) ──────────────────
// `vm::run` used to mask individual bit fields, so malformed opcodes ran as if
// they were valid ones (RET|X returned k, MISC 0xff ran as TXA, ...).  libpcap
// 1.10.3's `bpf_validate()` accepts them (it checks class and mode only), but
// `bpf_filter()` switches on the exact opcode and hits `abort()` for each
// code below (the issue ran `pcap_offline_filter`: SIGABRT), and the kernel's
// `bpf_check_classic()` rejects them with EINVAL; the documented pktbaffle
// contract is `false`.  The verdicts for the issue's seven programs are the
// issue's observations of the old behaviour inverted; the valid siblings are
// hand-derived.

fn raw(code: u16, k: u32) -> pktbaffle::bpf::Insn {
    pktbaffle::bpf::Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn vm(insns: &[pktbaffle::bpf::Insn], pkt: &[u8]) -> bool {
    pktbaffle::vm::run(insns, pkt)
}

#[test]
fn malformed_opcodes_from_the_issue_return_false() {
    use pktbaffle::bpf::Insn;

    let jeq3 = Insn {
        code: 0x15,
        jt: 0,
        jf: 1,
        k: 3,
    };
    // RET|X (0x0e) is not an opcode; it used to return k.
    assert!(!vm(&[raw(0x0e, 1)], &[]));
    // MISC 0xff used to run as TXA: ldx #5 ; ld #0 ; <0xff> ; ret a.
    assert!(!vm(
        &[raw(0x01, 5), raw(0x00, 0), raw(0xff, 0), raw(0x16, 0)],
        &[]
    ));
    // LD|H|LEN (0x88) used to run as LD LEN: ld len ; jeq #3 ; ret 1 ; ret 0.
    assert!(!vm(
        &[raw(0x88, 0), jeq3, raw(0x06, 1), raw(0x06, 0)],
        &[1, 2, 3]
    ));
    // LD|B|IMM (0x10) used to run as LD IMM.
    assert!(!vm(&[raw(0x10, 7), raw(0x16, 0)], &[]));
    // ST with stray bits (0x62) used to store to M[0].
    assert!(!vm(
        &[
            raw(0x00, 9),
            raw(0x62, 0),
            raw(0x00, 0),
            raw(0x60, 0),
            raw(0x16, 0)
        ],
        &[]
    ));
    // ALU NEG|X (0x8c) used to negate.
    assert!(!vm(&[raw(0x00, 5), raw(0x8c, 0), raw(0x16, 0)], &[]));
    // LDX|H|IMM (0x09) used to load the immediate.
    assert!(!vm(&[raw(0x09, 3), raw(0x87, 0), raw(0x16, 0)], &[]));
}

#[test]
fn valid_siblings_of_the_malformed_opcodes_still_run() {
    use pktbaffle::bpf::Insn;

    let jeq3 = Insn {
        code: 0x15,
        jt: 0,
        jf: 1,
        k: 3,
    };
    assert!(vm(&[raw(0x06, 1)], &[])); // RET|K
    assert!(vm(
        &[raw(0x01, 5), raw(0x00, 0), raw(0x87, 0), raw(0x16, 0)],
        &[]
    )); // TXA
    assert!(vm(
        &[raw(0x80, 0), jeq3, raw(0x06, 1), raw(0x06, 0)],
        &[1, 2, 3]
    )); // LD|W|LEN
    assert!(vm(&[raw(0x00, 7), raw(0x16, 0)], &[])); // LD|W|IMM
    assert!(vm(
        &[
            raw(0x00, 9),
            raw(0x02, 0),
            raw(0x00, 0),
            raw(0x60, 0),
            raw(0x16, 0)
        ],
        &[]
    )); // ST, LD|W|MEM
    assert!(vm(&[raw(0x00, 5), raw(0x84, 0), raw(0x16, 0)], &[])); // ALU NEG|K
    assert!(vm(&[raw(0x01, 3), raw(0x87, 0), raw(0x16, 0)], &[])); // LDX|W|IMM
    assert!(!vm(&[raw(0x16, 0)], &[])); // RET|A with A = 0: the issue's baseline
}

/// The 49 opcodes `vm::run` implements, written out by hand from libpcap's
/// `bpf_filter()` switch.
const VALID_OPCODES: &[u16] = &[
    // LD: W/H/B ABS, W/H/B IND, W LEN, W IMM, W MEM
    0x20, 0x28, 0x30, 0x40, 0x48, 0x50, 0x80, 0x00, 0x60,
    // LDX: W IMM, W LEN, W MEM, B MSH
    0x01, 0x81, 0x61, 0xb1, // ST, STX
    0x02, 0x03, // ALU K/X: add sub mul div or and lsh rsh; NEG (K only); MOD XOR K/X
    0x04, 0x0c, 0x14, 0x1c, 0x24, 0x2c, 0x34, 0x3c, 0x44, 0x4c, 0x54, 0x5c, 0x64, 0x6c, 0x74, 0x7c,
    0x84, 0x94, 0x9c, 0xa4, 0xac, // JMP: JA (K only), JEQ/JGT/JGE/JSET K/X
    0x05, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d, 0x45, 0x4d, // RET K/A, TAX, TXA
    0x06, 0x16, 0x07, 0x87,
];

#[test]
fn only_exact_cbpf_opcodes_execute_and_disassemble() {
    use pktbaffle::bpf::{Insn, BPF_ACCEPT};

    assert_eq!(VALID_OPCODES.len(), 49);
    let pkt = [0u8; 16];
    for code in 0..=u16::MAX {
        let insn = Insn {
            code,
            jt: 0,
            jf: 0,
            k: 1,
        };
        let shown = insn.to_string();
        if VALID_OPCODES.contains(&code) {
            assert!(!shown.contains(".word"), "{code:#06x} is valid: {shown}");
        } else {
            assert!(
                shown.contains(".word") && shown.contains("invalid"),
                "{code:#06x} must be marked invalid: {shown}"
            );
            // Were it executed, a non-jump opcode would fall through to the
            // accepting `ret`.
            assert!(!vm(&[insn, Insn::ret_k(BPF_ACCEPT)], &pkt), "{code:#06x}");
        }
    }
}

#[test]
fn compiled_programs_contain_only_valid_opcodes() {
    // Every opcode `compile()` emits (all link types, byte access, arithmetic,
    // vlan/mpls, protochain, ...) must stay inside the valid set.
    let filters = [
        "tcp",
        "udp or icmp",
        "ip6 and tcp port 80",
        "host 10.0.0.1 and not port 22",
        "net 10.0.0.0/8",
        "ether host aa:bb:cc:dd:ee:ff",
        "ether broadcast",
        "vlan 100 and tcp",
        "mpls 5",
        "pppoes 7",
        "len > 100 and len <= 1500",
        "tcp[13] & 2 != 0",
        "tcp[tcpflags] & tcp-syn != 0",
        "ip[2:2] + 20 > 40",
        "ip[0] & 0xf * 4 = 20",
        "ip[1] - 1 = ip[2]",
        "ip[0] ^ 1 = 4",
        "ip[0] << 1 = 4",
        "ip[0] >> 1 & 3 = 2",
        "ip[0] - 1 = 2",
        "ip[8] * 2 / 2 = 64",
        "ip[8] % 7 = ip[9] % ip[8]",
        "icmp[icmptype] = icmp-echo",
        "ip6 protochain 6",
        "ip protochain 17",
        "portrange 1000-2000",
        "ip multicast or ip6 multicast",
        "arp or rarp",
        "greater 100 or less 50",
    ];
    for &link in &[LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for f in filters {
            let prog = match compile(f, link, Target::Classic) {
                Ok(p) => p,
                // Ethernet-only primitives are rejected on the other links.
                Err(_) if link != LinkType::Ethernet => continue,
                Err(e) => panic!("compile({f:?}): {e}"),
            };
            for insn in prog.instructions() {
                assert!(
                    VALID_OPCODES.contains(&insn.code),
                    "{f:?} on {link:?} emitted opcode {:#06x}",
                    insn.code
                );
            }
        }
    }
}

// ── Classic programs are capped at BPF_MAXINSNS (4096) insns (#203) ─────────
// A filter that compiles to exactly 4096 insns still runs correctly in the VM.
// Hand-derived: `ether[14]` of the test frames is 0x45, so `n` times `+1` gives
// `0x45 + n` and (via the 8-bit `ldb`) never wraps.

#[test]
fn program_of_exactly_4096_insns_runs() {
    use pktbaffle::bpf::BPF_MAXINSNS;

    let overhead = compile("ether[14]+1 = 0", LinkType::Ethernet, Target::Classic)
        .unwrap()
        .len()
        - 1;
    let n = BPF_MAXINSNS - overhead;
    let f = format!("ether[14]{} = {}", "+1".repeat(n), 0x45 + n);
    let prog = compile(&f, LinkType::Ethernet, Target::Classic).unwrap();
    assert_eq!(prog.len(), BPF_MAXINSNS);
    let hit = tcp(IP_A, IP_B, 1234, 80);
    assert_eq!(hit[14], 0x45);
    assert!(pktbaffle::vm::run(prog.instructions(), &hit));
    let mut miss = hit.clone();
    miss[14] = 0x46;
    assert!(!pktbaffle::vm::run(prog.instructions(), &miss));
    assert!(!pktbaffle::vm::run(
        prog.instructions(),
        &udp(IP_A, IP_B, 1234, 53)[..14]
    ));
}

// ── Dual-stack protocol checks (#130) ────────────────────────────────────────

/// `(filter, IP protocol, verdicts)`. Verdicts are from libpcap 1.10.3
/// (`pcap_compile` + `bpf_filter`, the same on DLT_EN10MB, DLT_RAW and
/// DLT_LINUX_SLL) for packets carrying that protocol in: IPv4, IPv6, an IPv6
/// first fragment, an IPv6 later fragment, IPv6 behind a hop-by-hop header.
const PROTO_VERDICTS: &[(&str, u8, [bool; 5])] = &[
    ("tcp", 6, [true, true, true, true, false]),
    ("udp", 17, [true, true, true, true, false]),
    ("sctp", 132, [true, true, true, true, false]),
    ("esp", 50, [true, true, true, true, false]),
    ("ah", 51, [true, true, true, true, false]),
    ("pim", 103, [true, true, true, true, false]),
    ("proto 6", 6, [true, true, true, true, false]),
    ("proto 47", 47, [true, true, true, true, false]),
    // `proto N` is dual-stack even where the keyword is IPv4-only.
    ("proto 1", 1, [true, true, true, true, false]),
    ("tcp or udp", 6, [true, true, true, true, false]),
    ("tcp or udp", 17, [true, true, true, true, false]),
    ("icmp or tcp", 6, [true, true, true, true, false]),
    ("ip and tcp", 6, [true, false, false, false, false]),
    ("tcp and ip", 6, [true, false, false, false, false]),
    (
        "tcp and host 10.0.0.1",
        6,
        [true, false, false, false, false],
    ),
    ("ip6 and tcp", 6, [false, true, true, true, false]),
    ("tcp and ip6", 6, [false, true, true, true, false]),
    ("ip6 and udp", 17, [false, true, true, true, false]),
    ("ip proto 6", 6, [true, false, false, false, false]),
    ("icmp", 1, [true, false, false, false, false]),
    ("igmp", 2, [true, false, false, false, false]),
    ("vrrp", 112, [true, false, false, false, false]),
    ("igrp", 9, [true, false, false, false, false]),
    ("ip6 proto 6", 6, [false, true, true, true, false]),
    ("icmp6", 58, [false, true, true, true, false]),
    // Port checks do not look through the fragment header.
    ("tcp port 80", 6, [true, true, false, false, false]),
    ("tcp and port 80", 6, [true, true, false, false, false]),
    (
        "(tcp or udp) and port 80",
        17,
        [true, true, false, false, false],
    ),
    ("tcp and not port 22", 6, [true, true, true, true, false]),
];

/// Both backends match libpcap on every link type, and none of the filters
/// accepts the same packets carrying an unrelated protocol (89, OSPF).
#[test]
fn protocol_checks_are_dual_stack_like_libpcap() {
    use common::ebpf_interp::{run_ebpf, Endian, Verdict};

    let shapes = [
        (false, None),
        (true, None),
        (true, Some((44, 0x0001))),
        (true, Some((44, 0x0028))),
        (true, Some((0, 0))),
    ];
    let mut bad = Vec::new();
    for &(filter, proto, want) in PROTO_VERDICTS {
        for (link, header) in [
            (LinkType::Ethernet, 12),
            (LinkType::RawIp, 0),
            (LinkType::LinuxSll, 14),
        ] {
            let cbpf = compile(filter, link, Target::Classic).unwrap();
            let ebpf = compile(filter, link, Target::Extended).unwrap();
            for ((v6, ext), want) in shapes.into_iter().zip(want) {
                for (proto, want) in [(proto, want), (89, false)] {
                    let mut pkt = vec![0; header];
                    if header != 0 {
                        pkt.extend(if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 }.to_be_bytes());
                    }
                    pkt.extend(ip_packet(v6, ext, proto));
                    let c = pktbaffle::vm::run(cbpf.instructions(), &pkt);
                    let insns = ebpf.as_extended().unwrap().instructions();
                    let e = run_ebpf(insns, &pkt, Endian::Little) == Ok(Verdict::Match);
                    if (c, e) != (want, want) {
                        bad.push(format!(
                            "{filter:?} {link:?} v6={v6} ext={ext:?} proto={proto}: \
                             want {want}, cBPF {c}, eBPF {e}"
                        ));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// `proto 44` is the fragment header itself, so it must not share the
/// looked-through protocol number with `tcp` (verdicts from libpcap 1.10.3).
#[test]
fn proto_44_matches_the_fragment_header() {
    for filter in ["proto 44", "proto 44 or tcp", "tcp or proto 44"] {
        for (inner, ext, want) in [(17, Some((44, 0)), true), (17, None, false)] {
            let mut pkt = vec![0; 12];
            pkt.extend(ETHERTYPE_IPV6.to_be_bytes());
            pkt.extend(ip_packet(true, ext, inner));
            assert_eq!(run_filter(filter, &pkt), want, "{filter:?} {ext:?}");
        }
    }
}
// ── Filters longer than a conditional jump reaches (#151) ────────────────────
// jt / jf are 8 bits, so far targets go through a `ja`; these filters used to
// fail with "too complex". Verdicts are libpcap 1.10.3's (pcap_compile +
// bpf_filter on the same bytes; DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL).

const ALL_LINKS: &[LinkType] = &[
    LinkType::Ethernet,
    LinkType::RawIp,
    LinkType::LinuxSll,
    LinkType::BsdLoopback,
];

/// `term(1) op term(2) op ... op term(n)`.
fn list(n: u32, op: &str, term: impl Fn(u32) -> String) -> String {
    let terms: Vec<_> = (1..=n).map(term).collect();
    terms.join(&format!(" {op} "))
}

/// An Ethernet frame as `link` has it.
fn reframe(link: LinkType, frame: &[u8]) -> Vec<u8> {
    match link {
        LinkType::Ethernet => frame.to_vec(),
        LinkType::RawIp => frame[14..].to_vec(),
        LinkType::LinuxSll => [&[0; 14], &frame[12..]].concat(),
        LinkType::BsdLoopback => [&[2, 0, 0, 0], &frame[14..]].concat(),
        _ => unimplemented!("{link:?}"),
    }
}

/// Every jump of `filter` stays inside the program, and it gives each Ethernet
/// frame, re-framed for the link type, the stated verdict.
fn check_list(links: &[LinkType], filter: &str, frames: &[(Vec<u8>, bool)]) {
    for &link in links {
        let prog = compile(filter, link, Target::Classic)
            .unwrap_or_else(|e| panic!("{link:?} {filter:.60}: {e}"));
        let insns = prog.instructions();
        for (i, insn) in insns.iter().enumerate() {
            let far = match insn.code {
                0x05 => 1 + insn.k as usize,
                c if c & 0x07 == 0x05 => 1 + insn.jt.max(insn.jf) as usize,
                _ => 0,
            };
            assert!(i + far < insns.len(), "insn {i}");
        }
        for (n, (frame, want)) in frames.iter().enumerate() {
            let got = pktbaffle::vm::run(insns, &reframe(link, frame));
            assert_eq!(got, *want, "{link:?} frame {n}: {filter:.60}");
        }
    }
}

#[test]
fn long_host_lists() {
    let ip = |i: u32| [10, 0, (i >> 8) as u8, i as u8];
    for n in [52, 100, 1000] {
        let f = list(n, "or", |i| format!("host 10.0.{}.{}", i >> 8, i & 255));
        let frames = [
            (tcp(ip(1), IP_A, 1, 2), true),
            (tcp(IP_A, ip(1), 1, 2), true),
            (tcp(IP_A, ip(n / 2), 1, 2), true),
            (udp(ip(n), IP_A, 1, 2), true),
            (tcp(IP_A, ip(n), 1, 2), true),
            (tcp(ip(n + 1), IP_A, 1, 2), false),
            (tcp(IP_A, IP_C, 1, 2), false),
        ];
        check_list(ALL_LINKS, &f, &frames);
        // The same list behind `not`, and as one operand of an `and`.
        let inverted = frames.clone().map(|(p, want)| (p, !want));
        check_list(ALL_LINKS, &format!("not ({f})"), &inverted);
        let and = frames.map(|(p, want)| (p.clone(), want && p[23] == IPPROTO_UDP));
        check_list(ALL_LINKS, &format!("udp and ({f})"), &and);
    }
}

#[test]
fn long_port_and_net_lists() {
    let frame = |port| tcp(IP_A, IP_C, 5000, port);
    let ports = list(100, "or", |i| format!("port {i}"));
    check_list(
        ALL_LINKS,
        &ports,
        &[
            (frame(1), true),
            (udp(IP_A, IP_C, 50, 5000), true),
            (frame(100), true),
            (frame(101), false),
            (eth_ipv4_icmp(IP_A, IP_C, 8, 0), false),
        ],
    );
    let not_ports = list(30, "and", |i| format!("not port {}", 1000 + i));
    check_list(
        ALL_LINKS,
        &not_ports,
        &[
            (frame(1001), false),
            (udp(IP_A, IP_C, 1015, 5000), false),
            (frame(1030), false),
            (frame(1031), true),
            (eth_ipv4_icmp(IP_A, IP_C, 8, 0), true),
        ],
    );
    let nets = list(37, "or", |i| format!("net 10.{i}.0.0/16"));
    check_list(
        ALL_LINKS,
        &nets,
        &[
            (tcp([10, 1, 2, 3], IP_A, 1, 2), true),
            (tcp(IP_A, [10, 18, 2, 3], 1, 2), true),
            (tcp(IP_A, [10, 37, 2, 3], 1, 2), true),
            (tcp(IP_A, [10, 38, 2, 3], 1, 2), false),
        ],
    );
}

#[test]
fn long_ipv6_host_list() {
    let ip = |i: u8| {
        let mut a = IPV6_A;
        a[15] = i;
        a
    };
    let f = list(16, "or", |i| format!("host 2001:db8::{i:x}"));
    let frames = [
        (eth_ipv6_tcp(ip(1), ip(99), 1, 2, 0), true),
        (eth_ipv6_tcp(ip(99), ip(8), 1, 2, 0), true),
        (eth_ipv6_tcp(ip(99), ip(16), 1, 2, 0), true),
        (eth_ipv6_tcp(ip(99), ip(17), 1, 2, 0), false),
        (tcp(IP_A, IP_C, 1, 2), false),
    ];
    check_list(ALL_LINKS, &f, &frames);
}

#[test]
fn long_lists_that_only_overflow_before_optimization() {
    let eth = &[LinkType::Ethernet];

    let src_hosts = |n| list(n, "or", |i| format!("src host 10.0.0.{i}"));
    let from = |i| tcp([10, 0, 0, i], IP_A, 1, 2);
    let frames = [
        (from(1), true),
        (from(60), true),
        (from(120), true),
        (from(121), false),
    ];
    check_list(eth, &src_hosts(120), &frames);
    // Once for IPv4 and once for ARP and RARP (#140).
    let prog = compile(&src_hosts(86), LinkType::Ethernet, Target::Classic).unwrap();
    assert_eq!(prog.len(), 2 * 86 + 8);

    let proto = |n| {
        let mut p = from(1);
        p[23] = n;
        p
    };
    let frames = [
        (proto(1), true),
        (proto(60), true),
        (proto(120), true),
        (proto(121), false),
    ];
    check_list(eth, &list(120, "or", |i| format!("ip proto {i}")), &frames);

    let mac = |i| eth_ipv4_tcp(MAC_B, [2, 0, 0, 0, 0, i], IP_A, IP_C, 1, 2, 0, 0);
    let frames = [
        (mac(1), true),
        (mac(100), true),
        (mac(200), true),
        (mac(201), false),
    ];
    let f = list(200, "or", |i| format!("ether src 02:00:00:00:00:{i:02x}"));
    check_list(eth, &f, &frames);

    // Thresholds 999 down to 800: longer packets match earlier arms.
    let len = |n: usize| eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_C, 1, 2, 0, n - 54);
    let frames = [
        (len(1000), true),
        (len(900), true),
        (len(801), true),
        (len(800), false),
    ];
    let f = list(200, "or", |i| format!("len > {}", 1000 - i));
    check_list(eth, &f, &frames);
}

// ── A qualified primitive is one operand of `not` (#136) ─────────────────────

/// Each filter gives `frames` the verdicts of its row (1 = match) on `links`,
/// for both targets.
fn check_verdicts<const N: usize>(
    links: &[LinkType],
    table: &[(&str, [u8; N])],
    frames: &[Vec<u8>; N],
) {
    use common::ebpf_interp::{run_ebpf, Endian, Verdict};

    for (filter, want) in table {
        let frames: Vec<_> = frames.iter().cloned().zip(want.map(|w| w == 1)).collect();
        check_list(links, filter, &frames);
        for &link in links {
            let prog = compile(filter, link, Target::Extended).unwrap();
            let insns = prog.as_extended().unwrap().instructions();
            for (n, (frame, want)) in frames.iter().enumerate() {
                for host in [Endian::Little, Endian::Big] {
                    let got = run_ebpf(insns, &reframe(link, frame), host) == Ok(Verdict::Match);
                    assert_eq!(got, *want, "eBPF {link:?} {host:?} frame {n}: {filter}");
                }
            }
        }
    }
}

/// libpcap 1.10.3's verdicts (`pcap_compile` + `bpf_filter`, the same on
/// DLT_EN10MB, DLT_RAW and DLT_LINUX_SLL) for the frames in
/// [`qualified_primitives_match_like_libpcap`], in that order.
const QUALIFIED_VERDICTS: &[(&str, [u8; 8])] = &[
    ("ip host 10.0.0.1", [0, 1, 0, 0, 0, 0, 0, 1]),
    ("not ip host 10.0.0.1", [1, 0, 1, 1, 1, 1, 1, 0]),
    ("! ip host 10.0.0.1", [1, 0, 1, 1, 1, 1, 1, 0]),
    ("not ip src 10.0.0.1", [1, 0, 1, 1, 1, 1, 1, 1]),
    ("not ip dst 10.0.0.1", [1, 1, 1, 1, 1, 1, 1, 0]),
    ("not ip net 10.0.0.0/8", [1, 0, 1, 1, 1, 1, 0, 0]),
    ("not ip6 host ::1", [1, 1, 1, 1, 0, 1, 1, 1]),
    ("not tcp dst port 80", [1, 0, 1, 1, 0, 1, 1, 1]),
    ("not udp src port 53", [1, 1, 0, 1, 1, 1, 1, 1]),
    ("not tcp src or dst port 80", [1, 0, 1, 1, 0, 1, 1, 1]),
    ("not tcp src and dst port 80", [1, 1, 1, 1, 1, 1, 1, 1]),
    ("not tcp dst portrange 20-30", [0, 1, 1, 0, 1, 1, 1, 1]),
    ("udp or not ip src 10.0.0.1", [1, 0, 1, 1, 1, 1, 1, 1]),
    ("sctp dst port 80", [0, 0, 0, 0, 0, 0, 0, 1]),
    ("not sctp dst port 80", [1, 1, 1, 1, 1, 1, 1, 0]),
];

#[test]
fn qualified_primitives_match_like_libpcap() {
    let (x, a, b) = ([10, 0, 0, 1], [8, 8, 8, 8], [9, 9, 9, 9]);
    let mut loopback6 = [0; 16];
    loopback6[15] = 1;
    let mut sctp = vec![0; 12];
    sctp.extend(ETHERTYPE_IPV4.to_be_bytes());
    sctp.extend(ip_packet(false, None, 132)); // 1234 -> 80
    let frames = [
        tcp(a, b, 1234, 22),
        tcp(x, b, 1234, 80),
        udp(a, b, 53, 80),
        eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 22, 0x02),
        eth_ipv6_tcp(loopback6, IPV6_B, 1234, 80, 0x02),
        eth_arp(a, b),
        eth_ipv4_icmp([10, 0, 0, 2], b, 8, 0),
        sctp,
    ];
    check_verdicts(ALL_LINKS, QUALIFIED_VERDICTS, &frames);
}

// ── Inherited qualifiers (#137) and ARP / RARP addresses (#140) ───────────────

/// The frames of the two tables below. The last is cut before the addresses.
fn address_frames() -> [Vec<u8>; 11] {
    let (a, b, x) = ([10, 0, 0, 1], [10, 0, 0, 2], [9, 9, 9, 9]);
    let rarp = |spa, tpa| {
        let mut p = eth_arp(spa, tpa);
        p[12..14].copy_from_slice(&0x8035u16.to_be_bytes());
        p
    };
    let mut loopback6 = [0; 16];
    loopback6[15] = 1;
    [
        tcp(a, x, 1234, 80),
        tcp(x, b, 443, 1234),
        tcp(a, b, 1, 2),
        udp(b, x, 53, 81),
        tcp([0, 0, 0, 10], [192, 168, 3, 4], 80, 443),
        eth_arp(a, x),
        eth_arp(x, b),
        rarp(b, a),
        eth_arp([10, 1, 2, 3], [1, 0, 7, 7]),
        eth_ipv6_tcp(loopback6, IPV6_B, 1234, 80, 0x02),
        tcp(a, x, 1, 2)[..24].to_vec(),
    ]
}

/// libpcap 1.10.3's verdicts (`pcap_compile` + `pcap_offline_filter`, the same
/// on DLT_EN10MB and DLT_LINUX_SLL) for [`address_frames`].
#[rustfmt::skip]
const INHERITED_VERDICTS: &[(&str, [u8; 11])] = &[
    ("src host 10.0.0.1 or 10.0.0.2", [1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0]),
    ("dst host 10.0.0.1 or 10.0.0.2", [0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0]),
    ("ip src host 10.0.0.1 or 10.0.0.2", [1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0]),
    ("src host 10.0.0.1 or 10.0.0.2 or 9.9.9.9", [1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0]),
    ("src host ::1 or ::2", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
    ("src host 10.0.0.1 and not 10.0.0.2", [1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
    ("not src host 10.0.0.1 or 10.0.0.2", [0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0]),
    ("src net 10.0.0.0/8 or 192.168.0.0", [1, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0]),
    ("port 80 or 443", [1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0]),
    ("tcp dst port 80 or 443", [1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0]),
    ("udp port 53 or 5353", [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
    ("port 80 or not 443", [1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0]),
    ("port 80 and 443", [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ("net 9.0.0.0/8 or 192.168.0.0/16", [1, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0]),
    ("net 9.9 or 192.168", [1, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0]),
    ("host 9.9.9.9 or 10.1", [1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0]),
    ("host (0.0.0.10 or 10.0.0.2)", [0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0]),
    ("host (not 10.0.0.1)", [0, 1, 0, 1, 1, 0, 1, 0, 1, 1, 0]),
    ("port (80 or 443)", [1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0]),
    ("port 80 or (udp port 53 or 81) or 443", [1, 1, 0, 1, 1, 0, 0, 0, 0, 1, 0]),
    ("ip proto (6 or 17)", [1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1]),
    ("proto 6 or 1", [1, 1, 1, 0, 1, 0, 0, 0, 0, 1, 1]),
    ("ether proto 0x800 or 0x806", [1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1]),
    ("portrange 80-90 or 440-450", [1, 1, 0, 1, 1, 0, 0, 0, 0, 1, 0]),
    ("portrange (1-5 or 81)", [0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0]),
    ("tcp port 80 or 443 and host 9.9.9.9 or 10.0.0.2", [1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0]),
];

/// As [`INHERITED_VERDICTS`]. Includes the masks of #158 and #190, and those
/// of #208, where an empty one reads no address.
#[rustfmt::skip]
const ADDRESS_VERDICTS: &[(&str, [u8; 11])] = &[
    ("host 10.0.0.1", [1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0]),
    ("src host 10.0.0.1", [1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
    ("dst host 10.0.0.2", [0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("src and dst host 10.0.0.1", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("net 10.0.0.0/8", [1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0]),
    ("src net 10.0.0.0/8", [1, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0]),
    ("dst net 10.0.0.0/24", [0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0]),
    ("not host 10.0.0.1", [0, 1, 0, 1, 1, 0, 1, 0, 1, 1, 0]),
    ("ip host 10.0.0.1", [1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("ip net 10.0.0.0/8", [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]),
    ("arp host 10.0.0.2", [0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("arp src net 10.0.0.0/8", [0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0]),
    ("arp dst host 10.0.0.1 or 10.0.0.2", [0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("rarp host 10.0.0.1", [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("rarp net 10", [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("arp and host 10.0.0.1", [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]),
    ("host 10.0.0.1 and tcp", [1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("tcp and not host 10.0.0.1", [0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0]),
    ("host 10.0.0.1 and 10.0.0.2", [0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("src host 10.0.0.1 and dst host 10.0.0.2", [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("host 10.0.0.2 and not 10.0.0.1", [0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0]),
    ("host 10.0.0.1 or 10.0.0.2 or 10.1.2", [1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0]),
    ("port 80 or host 10.0.0.2 or 9.9.9.9", [1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0]),
    ("net 10.0", [1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0]),
    ("net 10.1.2", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ("net 10.1.0", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("host 10.1", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ("host 10.1.2", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ("net 10", [1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0]),
    ("net 10.0.0.0", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("host 10", [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ("src host 10", [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ("net 256", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ("net 65536", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("net 0.0.0.0/0", [1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1]),
    ("src net 0.0.0.0/0", [1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1]),
    ("arp net 0.0.0.0/0", [0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0]),
    ("not net 0.0.0.0/0", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
    ("net ::/0", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
    ("net 10.1/24", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("net 10.0.0.0 mask 255.0.255.0", [1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0]),
];

const FRAMED: &[LinkType] = &[LinkType::Ethernet, LinkType::LinuxSll];

#[test]
fn inherited_qualifiers_match_like_libpcap() {
    check_verdicts(FRAMED, INHERITED_VERDICTS, &address_frames());
}

#[test]
fn hosts_and_nets_match_arp_and_rarp_like_libpcap() {
    check_verdicts(FRAMED, ADDRESS_VERDICTS, &address_frames());
}

/// ARP behind a tag or in a PPPoE session, but not in MPLS, which has no
/// ethertype. Verdicts from libpcap 1.10.3 on DLT_EN10MB.
#[test]
fn hosts_match_arp_behind_encapsulations_like_libpcap() {
    let [ip, _, _, _, _, arp, _, rarp, ..] = address_frames();
    let tag = |f: &[u8]| [&f[..12], &[0x81, 0, 0, 5], &f[12..]].concat();
    let label = [0x88, 0x47, 0, 0, 0x51, 0x40];
    let ppp = |proto: [u8; 2]| [&[0x88, 0x64, 0x11, 0, 0, 5, 0, 0x2a], &proto[..]].concat();
    let frames = [
        tag(&ip),
        tag(&arp),
        tag(&rarp),
        arp.clone(),
        [&ip[..12], &label, &ip[14..]].concat(),
        [&ip[..12], &ppp([0, 0x21]), &ip[14..]].concat(),
        tag(&tag(&arp)),
        [&arp[..12], &ppp([8, 6]), &arp[14..]].concat(),
    ];
    #[rustfmt::skip]
    let table = [
        ("vlan and host 10.0.0.1", [1, 1, 1, 0, 0, 0, 0, 0]),
        ("vlan and host 10.0.0.2 or 9.9.9.9", [1, 1, 1, 0, 0, 0, 0, 0]),
        ("vlan 5 and arp host 10.0.0.1", [0, 1, 0, 0, 0, 0, 0, 0]),
        ("vlan and not host 10.0.0.1", [0, 0, 0, 0, 0, 0, 1, 0]),
        ("vlan and vlan and host 10.0.0.1", [0, 0, 0, 0, 0, 0, 1, 0]),
        ("host 10.0.0.1 or (vlan and host 10.0.0.1)", [1, 1, 1, 1, 0, 0, 0, 0]),
        ("mpls and host 10.0.0.1", [0, 0, 0, 0, 1, 0, 0, 0]),
        ("mpls and net 10 or 11", [0, 0, 0, 0, 1, 0, 0, 0]),
        ("pppoes and host 10.0.0.1", [0, 0, 0, 0, 0, 1, 0, 1]),
        ("pppoes and arp host 10.0.0.1", [0, 0, 0, 0, 0, 0, 0, 1]),
    ];
    check_verdicts(&[LinkType::Ethernet], &table, &frames);
}

/// #208: with an empty mask nothing is read past the ethertype. libpcap 1.10.3
/// matches all of these, cut right after the ethertype and in the header.
#[test]
fn empty_masks_match_truncated_packets() {
    for (f, frame) in [
        ("net 0.0.0.0/0", tcp([1; 4], [2; 4], 1, 2)),
        ("net 0.0.0.0/0", eth_arp([1; 4], [2; 4])),
        ("net ::/0", eth_ipv6_tcp(IPV6_A, IPV6_B, 1, 2, 0x02)),
    ] {
        let short = [14, 20].map(|n| frame[..n].to_vec());
        check_verdicts(&[LinkType::Ethernet], &[(f, [1, 1])], &short);
    }
}

/// libpcap 1.10.3 on DLT_RAW: `arp` is never true, so a filter that needs it
/// is an error and any other goes on without it.
#[test]
fn arp_is_never_true_on_rawip() {
    let (a, x) = ([10, 0, 0, 1], [9, 9, 9, 9]);
    let frames = [tcp(a, x, 1, 2), udp(x, a, 1, 2)].map(|f| f[14..].to_vec());
    for (f, want) in [
        ("host 10.0.0.1", [true, true]),
        ("src host 10.0.0.1", [true, false]),
        ("not arp host 10.0.0.1", [true, true]),
        (
            "ip src host 10.0.0.1 or arp dst host 10.0.0.1",
            [true, false],
        ),
        ("arp host 10.0.0.1 or tcp", [true, false]),
    ] {
        let prog = compile(f, LinkType::RawIp, Target::Classic).unwrap();
        let got = frames
            .clone()
            .map(|p| prog.as_classic().unwrap().matches(&p));
        assert_eq!(got, want, "{f}");
    }
    for f in ["arp", "arp host 10.0.0.1", "rarp net 10 or 11"] {
        for target in [Target::Classic, Target::Extended] {
            assert!(compile(f, LinkType::RawIp, target).is_err(), "{f}");
        }
    }
}

// ── The protocol goes before the direction (#204) ────────────────────────────

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`].
const PROTO_DIR_VERDICTS: &[(&str, [u8; 8])] = &[
    ("tcp dst port 80", [1, 0, 1, 0, 0, 0, 0, 0]),
    ("tcp src and dst port 80", [1, 0, 0, 0, 0, 0, 0, 0]),
    ("tcp src or dst port 80", [1, 1, 1, 0, 0, 0, 0, 0]),
    ("udp dst port 53", [0, 0, 0, 1, 0, 0, 0, 0]),
    ("sctp src port 80", [0, 0, 0, 0, 0, 1, 0, 0]),
    ("tcp dst portrange 1-5", [0, 1, 0, 0, 0, 0, 0, 0]),
];

#[test]
fn protocol_before_direction_matches_like_libpcap() {
    let sctp = |ports: [u8; 4]| {
        let mut p = vec![0; 12];
        p.extend(ETHERTYPE_IPV4.to_be_bytes());
        p.extend(ip_packet(false, None, 132));
        p[34..38].copy_from_slice(&ports);
        p
    };
    let frames = [
        tcp(IP_A, IP_B, 80, 80),
        tcp(IP_A, IP_B, 80, 5),
        eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02),
        udp(IP_A, IP_B, 1234, 53),
        udp(IP_A, IP_B, 53, 80),
        sctp([0, 80, 0, 5]),
        sctp([0, 5, 0, 80]),
        eth_arp(IP_A, IP_B),
    ];
    check_verdicts(ALL_LINKS, PROTO_DIR_VERDICTS, &frames);
}

// ── Unqualified ports include SCTP (#154) ─────────────────────────────────────

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`], for packets with
/// ports 1234 -> 80 (or the same bytes): SCTP over IPv4 and IPv6, TCP, UDP over
/// IPv6, ICMP, ESP over IPv4 and IPv6.
const UNQUALIFIED_PORT_VERDICTS: &[(&str, [u8; 7])] = &[
    ("port 80", [1, 1, 1, 1, 0, 0, 0]),
    ("src port 1234", [1, 1, 1, 1, 0, 0, 0]),
    ("src port 80", [0, 0, 0, 0, 0, 0, 0]),
    ("dst port 80", [1, 1, 1, 1, 0, 0, 0]),
    ("portrange 70-90", [1, 1, 1, 1, 0, 0, 0]),
    ("not port 80", [0, 0, 0, 0, 1, 1, 1]),
    ("sctp and port 80", [1, 1, 0, 0, 0, 0, 0]),
    ("sctp dst port 80", [1, 1, 0, 0, 0, 0, 0]),
    ("sctp port 80 and portrange 50-1000", [1, 1, 0, 0, 0, 0, 0]),
    // What is proven about the protocol before `port` still holds.
    ("(tcp or udp) and port 80", [0, 0, 1, 1, 0, 0, 0]),
    (
        "(tcp port 80 or udp port 80) and dst port 80",
        [0, 0, 1, 1, 0, 0, 0],
    ),
    ("(tcp or udp or sctp) and port 80", [1, 1, 1, 1, 0, 0, 0]),
];

#[test]
fn unqualified_ports_match_sctp_like_libpcap() {
    let frames = [
        (false, 132),
        (true, 132),
        (false, 6),
        (true, 17),
        (false, 1),
        (false, 50),
        (true, 50),
    ]
    .map(|(v6, proto)| {
        let mut p = vec![0; 12];
        p.extend(if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 }.to_be_bytes());
        p.extend(ip_packet(v6, None, proto));
        p
    });
    check_verdicts(ALL_LINKS, UNQUALIFIED_PORT_VERDICTS, &frames);
}

// ── Direction qualifier order (#195) ──────────────────────────────────────────

#[test]
fn dst_first_direction_qualifiers_match_like_libpcap() {
    let same = tcp(IP_B, IP_B, 80, 80);
    assert!(run_filter("dst and src host 10.0.0.1", &same));
    assert!(run_filter("dst and src port 80", &same));
    assert!(!run_filter(
        "dst and src host 10.0.0.1",
        &tcp(IP_A, IP_B, 80, 80)
    ));

    let one_side = tcp(IP_A, IP_B, 1234, 80);
    assert!(run_filter("dst or src host 10.0.0.1", &one_side));
    assert!(!run_filter(
        "dst or src host 192.168.1.1",
        &tcp(IP_C, IP_B, 1234, 80)
    ));
}

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`].
const DST_FIRST_VERDICTS: &[(&str, [u8; 8])] = &[
    ("dst or src host 1.2.3.4", [1, 1, 1, 0, 0, 0, 0, 0]),
    ("dst and src host 1.2.3.4", [1, 0, 0, 0, 0, 0, 0, 0]),
    ("dst or src port 80", [1, 1, 1, 0, 1, 0, 1, 0]),
    ("dst and src port 80", [1, 0, 0, 0, 0, 0, 0, 0]),
    ("dst or src net 10.0.0.0/8", [0, 1, 1, 0, 0, 0, 0, 0]),
    ("not dst or src net 10.0.0.0/8", [1, 0, 0, 1, 1, 1, 1, 1]),
    ("ip6 dst or src host 2001:db8::1", [0, 0, 0, 0, 0, 1, 0, 0]),
    ("ip6 dst and src host 2001:db8::2", [0, 0, 0, 0, 0, 0, 1, 0]),
    ("tcp dst and src portrange 80-90", [1, 1, 0, 0, 0, 1, 0, 0]),
    ("not tcp dst or src port 80", [0, 0, 0, 1, 1, 1, 0, 1]),
];

/// The same on DLT_EN10MB only.
const ETHER_DST_FIRST_VERDICTS: &[(&str, [u8; 3])] = &[
    ("ether dst and src host aa:bb:cc:dd:ee:ff", [1, 0, 0]),
    ("ether dst or src host aa:bb:cc:dd:ee:ff", [1, 1, 0]),
];

#[test]
fn dst_first_qualifiers_have_libpcap_verdicts() {
    let x = [1, 2, 3, 4];
    let frames = [
        tcp(x, x, 80, 80),
        tcp(x, IP_B, 80, 90),
        tcp(IP_B, x, 1234, 80),
        tcp(IP_A, IP_C, 1234, 22),
        udp(IP_A, IP_C, 80, 53),
        eth_ipv6_tcp(IPV6_A, IPV6_B, 85, 90, 0x02),
        eth_ipv6_tcp(IPV6_B, IPV6_B, 1234, 80, 0x02),
        eth_arp(IP_A, IP_C),
    ];
    check_verdicts(ALL_LINKS, DST_FIRST_VERDICTS, &frames);

    let frames = [(MAC_A, MAC_A), (MAC_A, MAC_B), (MAC_B, MAC_B)]
        .map(|(dst, src)| eth_ipv4_tcp(dst, src, IP_A, IP_B, 1234, 80, 0x02, 0));
    check_verdicts(&[LinkType::Ethernet], ETHER_DST_FIRST_VERDICTS, &frames);
}

// ── Numeric field bounds (#161) ──────────────────────────────────────────────
// The largest values that fit; tests/integration.rs has the rejected ones.

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`].
const MAX_PROTO_VERDICTS: &[(&str, [u8; 5])] = &[
    ("proto 255", [1, 1, 0, 0, 0]),
    ("ip proto 255", [1, 0, 0, 0, 0]),
    ("proto 6", [0, 0, 1, 1, 0]),
    ("proto 0", [0, 0, 0, 0, 1]),
];

/// The same on DLT_EN10MB only.
const MAX_LINK_VERDICTS: &[(&str, [u8; 6])] = &[
    ("vlan 4095", [1, 0, 0, 0, 0, 0]),
    ("vlan 100", [0, 1, 0, 0, 0, 0]),
    ("mpls 1048575", [0, 0, 1, 0, 0, 0]),
    ("mpls 100", [0, 0, 0, 1, 0, 0]),
    ("ether proto 65535", [0, 0, 0, 0, 1, 0]),
    ("ether proto 0x800", [0, 0, 0, 0, 0, 1]),
];

fn frame(ethertype: u16, payload: impl AsRef<[u8]>) -> Vec<u8> {
    [&[0; 12], &ethertype.to_be_bytes()[..], payload.as_ref()].concat()
}

#[test]
fn largest_numeric_fields_match_like_libpcap() {
    let frames = [
        frame(ETHERTYPE_IPV4, ip_packet(false, None, 255)),
        frame(ETHERTYPE_IPV6, ip_packet(true, None, 255)),
        frame(ETHERTYPE_IPV4, ip_packet(false, None, 6)),
        frame(ETHERTYPE_IPV6, ip_packet(true, None, 6)),
        frame(ETHERTYPE_IPV4, ip_packet(false, None, 0)),
    ];
    check_verdicts(ALL_LINKS, MAX_PROTO_VERDICTS, &frames);

    let mpls = |label: u32| {
        let entry = (label << 12 | 0x100 | 64).to_be_bytes().to_vec();
        frame(0x8847, [entry, ip_packet(false, None, 6)].concat())
    };
    let frames = [
        eth_vlan_ipv4_tcp(4095, IP_A, IP_B, 1234, 80, 0x02),
        eth_vlan_ipv4_tcp(100, IP_A, IP_B, 1234, 80, 0x02),
        mpls(0xfffff),
        mpls(100),
        frame(0xffff, vec![0; 40]),
        tcp(IP_A, IP_B, 1234, 80),
    ];
    check_verdicts(&[LinkType::Ethernet], MAX_LINK_VERDICTS, &frames);
}

// ── Protocol names (#170) ────────────────────────────────────────────────────

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`].
const NAMED_PROTO_VERDICTS: &[(&str, [u8; 8])] = &[
    (r"ip proto \tcp", [1, 0, 0, 0, 0, 0, 0, 0]),
    (r"ip proto \icmp", [0, 0, 0, 0, 1, 0, 0, 0]),
    (r"ip6 proto \udp", [0, 0, 0, 1, 0, 0, 0, 0]),
    (r"ip protochain \tcp", [1, 0, 0, 0, 0, 0, 0, 0]),
    (r"proto \udp", [0, 1, 0, 1, 0, 0, 0, 0]),
    ("ip proto gre", [0, 0, 0, 0, 0, 1, 0, 0]),
    ("ip proto ospf", [0, 0, 0, 0, 0, 0, 1, 0]),
    (r"ip proto \tcp or \udp", [1, 1, 0, 0, 0, 0, 0, 0]),
    (r"ip proto \tcp or udp", [1, 1, 0, 1, 0, 0, 0, 0]),
    (r"ip proto not \tcp", [0, 1, 1, 1, 1, 1, 1, 1]),
];

/// The same on DLT_EN10MB only.
const NAMED_ETHERTYPE_VERDICTS: &[(&str, [u8; 4])] = &[
    (r"ether proto \ip", [1, 0, 0, 0]),
    (r"ether proto \arp", [0, 1, 0, 0]),
    (r"ether proto \ip6", [0, 0, 1, 0]),
    (r"ether proto \decnet", [0, 0, 0, 1]),
    (r"ether proto (\ip or \arp)", [1, 1, 0, 0]),
];

#[test]
fn protocol_names_match_like_libpcap() {
    let frames = [
        tcp(IP_A, IP_B, 1234, 80),
        udp(IP_A, IP_B, 1234, 53),
        eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02),
        frame(ETHERTYPE_IPV6, ip_packet(true, None, 17)),
        frame(ETHERTYPE_IPV4, ip_packet(false, None, 1)),
        frame(ETHERTYPE_IPV4, ip_packet(false, None, 47)),
        frame(ETHERTYPE_IPV4, ip_packet(false, None, 89)),
        eth_arp(IP_A, IP_B),
    ];
    check_verdicts(ALL_LINKS, NAMED_PROTO_VERDICTS, &frames);

    let frames = [
        tcp(IP_A, IP_B, 1234, 80),
        eth_arp(IP_A, IP_B),
        eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 80, 0x02),
        frame(0x6003, vec![0; 46]),
    ];
    check_verdicts(&[LinkType::Ethernet], NAMED_ETHERTYPE_VERDICTS, &frames);
}

// ── Reversed `portrange` on every link type and target (#153) ────────────────

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`].
const REVERSED_PORTRANGE_VERDICTS: &[(&str, [u8; 6])] = &[
    ("tcp portrange 90-80", [0, 1, 1, 0, 1, 0]),
    ("dst portrange 90-81", [0, 0, 1, 0, 0, 0]),
    ("src portrange 90-80", [0, 0, 0, 0, 1, 0]),
    ("not tcp portrange 90-80", [1, 0, 0, 1, 0, 1]),
    ("sctp portrange 90-80", [0, 0, 0, 0, 0, 1]),
    ("sctp dst portrange 90-80", [0, 0, 0, 0, 0, 1]),
    ("sctp src portrange 90-80", [0, 0, 0, 0, 0, 0]),
];

#[test]
fn reversed_portrange_has_libpcap_verdicts() {
    let mut sctp = vec![0; 12];
    sctp.extend(ETHERTYPE_IPV4.to_be_bytes());
    sctp.extend(ip_packet(false, None, 132)); // 1234 -> 80
    let frames = [
        tcp(IP_A, IP_B, 1234, 79),
        tcp(IP_A, IP_B, 1234, 80),
        eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, 90, 0x02),
        tcp(IP_A, IP_B, 91, 1234),
        tcp(IP_A, IP_B, 85, 1234),
        sctp,
    ];
    check_verdicts(ALL_LINKS, REVERSED_PORTRANGE_VERDICTS, &frames);
}

#[test]
fn hand_built_reversed_portrange_is_swapped() {
    use pktbaffle::{ast, codegen};

    let range = |lo, hi| {
        let range = ast::Primitive::PortRange {
            lo,
            hi,
            dir: ast::Dir::Dst,
            proto: None,
        };
        codegen::compile(&ast::Expr::Primitive(range), LinkType::Ethernet).unwrap()
    };
    assert_eq!(range(90, 80).instructions(), range(80, 90).instructions());
}

// ── Tab, CR and LF separate like a space (#209) ──────────────────────────────
// libpcap 1.10.3 skips only these; libpcap_compat.rs has the rejected ones.

#[test]
fn accepted_separators_match_like_space() {
    let tcp80 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 0);
    let udp53 = eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 1234, 53);
    for f in ["tcp\tport 80", "tcp\rport 80", "tcp\nport 80"] {
        assert!(run_filter(f, &tcp80), "{f:?}");
        assert!(!run_filter(f, &udp53), "{f:?}");
    }
}

#[test]
fn shift_boundary_31_matches_packet_bits() {
    // libpcap 1.10.3 accepts both filters. The loaded word is the IPv4
    // identification/fragment field; the expected bits are hand-derived.
    for (filter, yes, no) in [
        ("ip[4:4] << 31 = 0x80000000", 1u32, 2u32),
        ("ip[4:4] >> 31 = 1", 0x80000000u32, 1u32),
    ] {
        let mut positive = tcp(IP_A, IP_B, 1234, 80);
        let mut negative = positive.clone();
        positive[18..22].copy_from_slice(&yes.to_be_bytes());
        negative[18..22].copy_from_slice(&no.to_be_bytes());
        assert!(run_filter(filter, &positive), "{filter}");
        assert!(!run_filter(filter, &negative), "{filter}");
    }
}

// ── `==` is `=` (#150); less/greater are inclusive (#213) ────────────────────

#[test]
fn double_equals_and_inclusive_lengths() {
    let syn = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 80, 443, 0x02, 0);
    let ack = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 443, 0x10, 0);
    let len60 = eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80, 0x02, 6);
    let udp53 = eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 1234, 53);
    let echo = eth_ipv4_icmp(IP_A, IP_B, 8, 0);
    let reply = eth_ipv4_icmp(IP_A, IP_B, 0, 0);
    let [b63, b64, b65] = [vec![0; 63], vec![0; 64], vec![0; 65]];
    // (filter, matching frame, non-matching frame); verdicts from libpcap 1.10.3.
    let cases = [
        ("len == 60", &len60, &syn),
        ("ip[9] == 6", &syn, &udp53),
        ("tcp[13] == 2", &syn, &ack),
        ("tcp[0:2] == 80", &syn, &ack),
        ("icmp[icmptype] == icmp-echo", &echo, &reply),
        ("less 64", &b64, &b65),
        ("greater 64", &b64, &b63),
        ("len < 64", &b63, &b64),
        ("len > 64", &b65, &b64),
    ];
    for (filter, yes, no) in cases {
        for (pkt, want) in [(yes, true), (no, false)] {
            assert_eq!(run_filter(filter, pkt), want, "{filter} on {pkt:02x?}");
            // The IPv4 cases again without a link header and as Linux SLL.
            if pkt.get(12..14) != Some(&[0x08, 0x00][..]) || filter.starts_with("len") {
                continue;
            }
            let raw = pkt[14..].to_vec();
            let mut sll = vec![0; 14];
            sll.extend_from_slice(&pkt[12..]);
            for (link, frame) in [(LinkType::RawIp, raw), (LinkType::LinuxSll, sll)] {
                let p = compile(filter, link, Target::Classic).unwrap();
                let got = pktbaffle::vm::run(p.instructions(), &frame);
                assert_eq!(got, want, "{filter} on {link:?}");
            }
        }
    }
}

// ── Every and / or / not combination of three primitives (#128) ──────────────

/// Verdicts of libpcap 1.10.3 for each filter the loops below build with `and`
/// / `or`, in loop order: two hex digits per filter, bit `i` set if packet `i`
/// matched. Made once with `pcap_compile` (optimize = 1) and
/// `pcap_offline_filter` on these eight packets; DLT_EN10MB, DLT_RAW and
/// DLT_LINUX_SLL gave the same string. CI has no libpcap, so it is pinned here.
const AND_OR_NOT_VERDICTS: &str = concat!(
    "8020401008020401f8f2f4f18f2f4f1fe0b0d0700e0b0d07fefbfdf7efbfdf7f",
    "8020080240100401eabaaeabd5755d57a8a28a2a54514515fefbefbffdf7df7f",
    "8040201008040201f8f4f2f18f4f2f1fe0d0b0700e0d0b07fefdfbf7efdfbf7f",
    "8040080420100201ecdccecdb3733b37c8c48c4c32312313fefdefdffbf7bf7f",
    "8008200240041001eaaebaabd55d7557a88aa22a54455115feeffbbffddff77f",
    "8008400420021001eccedccdb33b7337c88cc44c32233113feeffddffbbff77f",
);

/// All 3! orders of three independent primitives, every `and` / `or`
/// between them and every placing of `not`, on the eight packets
/// that give the primitives every combination of truth values.
#[test]
fn and_or_not_combinations_match_libpcap() {
    use common::ebpf_interp::{run_ebpf, Endian, Verdict};

    // Packet `i`: bit 2 = IPv6, bit 1 = UDP (else TCP), bit 0 = port 80.
    let packets: Vec<Vec<u8>> = (0..8)
        .map(|i| {
            let port = if i & 1 != 0 { 80 } else { 22 };
            match (i & 4 != 0, i & 2 != 0) {
                (false, false) => tcp(IP_A, IP_B, 1234, port),
                (false, true) => udp(IP_A, IP_B, 1234, port),
                (true, false) => eth_ipv6_tcp(IPV6_A, IPV6_B, 1234, port, 0x02),
                (true, true) => eth_ipv6_udp(IPV6_A, IPV6_B, 1234, port),
            }
        })
        .collect();
    let links: Vec<(LinkType, Vec<Vec<u8>>)> = vec![
        (LinkType::Ethernet, packets.clone()),
        (
            LinkType::RawIp,
            packets.iter().map(|p| p[14..].to_vec()).collect(),
        ),
        (
            LinkType::LinuxSll,
            packets
                .iter()
                .map(|p| {
                    let mut sll = vec![0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0];
                    sll.extend_from_slice(&p[12..]);
                    sll
                })
                .collect(),
        ),
    ];

    const PRIMITIVES: [&str; 3] = ["udp", "port 80", "ip6"];
    const ORDERS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    const OPERATORS: [&str; 2] = ["and", "or"];

    let mut bad = Vec::new();
    let mut checked = 0;
    for (order_index, order) in ORDERS.into_iter().enumerate() {
        for (first, op1) in OPERATORS.into_iter().enumerate() {
            for (second, op2) in OPERATORS.into_iter().enumerate() {
                for nots in 0..8 {
                    let [a, b, c] = std::array::from_fn(|i| {
                        let not = if nots >> i & 1 != 0 { "not " } else { "" };
                        format!("{not}{}", PRIMITIVES[order[i]])
                    });
                    let filter = format!("{a} {op1} {b} {op2} {c}");
                    let at = 2 * (((order_index * 2 + first) * 2 + second) * 8 + nots);
                    let want = u8::from_str_radix(&AND_OR_NOT_VERDICTS[at..at + 2], 16).unwrap();
                    for (link, packets) in &links {
                        let (cbpf, ebpf) = match (
                            compile(&filter, *link, Target::Classic),
                            compile(&filter, *link, Target::Extended),
                        ) {
                            (Ok(c), Ok(e)) => (c, e),
                            (c, e) => panic!("{filter:?} {link:?}: {:?} {:?}", c.err(), e.err()),
                        };
                        checked += 1;
                        let insns = ebpf.as_extended().unwrap().instructions();
                        let mut got = (0u8, 0u8);
                        for (i, packet) in packets.iter().enumerate() {
                            got.0 |= u8::from(pktbaffle::vm::run(cbpf.instructions(), packet)) << i;
                            let e = run_ebpf(insns, packet, Endian::Little) == Ok(Verdict::Match);
                            got.1 |= u8::from(e) << i;
                        }
                        if got != (want, want) {
                            bad.push(format!(
                                "{filter:?} {link:?}: want {want:02x}, cBPF {:02x}, eBPF {:02x}",
                                got.0, got.1
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(checked >= 6 * 4 * 8 * 3, "only {checked} checked");
    assert!(
        bad.is_empty(),
        "{} differ:\n{}",
        bad.len(),
        bad[..bad.len().min(20)].join("\n")
    );
}

// ── `!` / `not` chains around the old depth limit (#135) ─────────────────────

/// libpcap 1.10.3 gives an even chain the verdicts of `tcp` and an odd one
/// those of `not tcp`.
#[test]
fn not_chains_keep_their_parity() {
    let packets = [tcp(IP_A, IP_B, 1234, 80), udp(IP_A, IP_B, 1234, 53)];
    for n in [2, 3, 255, 256, 257] {
        for not in ["!", "not "] {
            let filter = format!("{}tcp", not.repeat(n));
            let got = packets.each_ref().map(|p| run_filter(&filter, p));
            assert_eq!(got, [n % 2 == 0, n % 2 != 0], "{not:?} x {n}");
        }
    }
}

// ── Packets cut short by a snaplen ───────────────────────────────────────────

/// `len` is the original length (#165). The verdicts are those of libpcap 1.10.3
/// (`pcap_offline_filter` with `caplen` 60 and `len` 1500).
#[test]
fn len_of_a_truncated_packet_is_the_wire_length() {
    let mut pkt = [0u8; 60];
    pkt[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
    for (filter, want) in [
        ("greater 1000", true),
        ("len > 1000", true),
        ("len == 1500", true),
        ("less 100", false),
        ("len <= 100", false),
    ] {
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
            let prog = compile(filter, link, Target::Classic).unwrap();
            let prog = prog.as_classic().unwrap();
            assert_eq!(prog.matches_with_len(&pkt, 1500), want, "{filter} {link:?}");
            // Without the wire length, it is a 60-byte packet.
            assert_eq!(prog.matches(&pkt), !want, "{filter} {link:?}");
        }
    }
}

// ── `ether proto` numbers in an 802.2 LLC header (#160) ──────────────────────

/// Verdicts of libpcap 1.10.3 (`pcap_compile` + `bpf_filter`) on DLT_EN10MB and
/// on DLT_LINUX_SLL, for the frames of [`ether_proto_looks_into_llc`].
type LlcRow = (&'static str, [u8; 16], [u8; 16]);
#[rustfmt::skip]
const LLC_VERDICTS: &[LlcRow] = &[
    (
        "ether proto 0x42",
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
    ),
    (
        "not ether proto 0x42",
        [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1],
        [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1],
    ),
    (
        "ether proto 0100",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 1",
        [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 1500",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 0xfe",
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 0xe0",
        [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1],
    ),
    (
        "ether proto 0x809b",
        [0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 0x80f3",
        [0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 0x5dd",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
    ),
    (
        "ether proto 0x8137",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
    ),
    (
        "ether proto 0x42 or 0xfe",
        [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
        [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
    ),
    (
        "not ether proto 0xe0 and not ether proto 0x809b",
        [1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0],
        [1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0],
    ),
    (
        "ether proto 0x42 or ether proto 0x809b",
        [1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0],
        [1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0],
    ),
];

/// Up to 1500 the number is an LLC SAP, not an ethertype, and AppleTalk, its
/// ARP and IPX are looked for in SNAP too.
#[test]
fn ether_proto_looks_into_llc() {
    for link in [LinkType::Ethernet, LinkType::LinuxSll] {
        // The field before the LLC header: a length or, on a cooked capture, a
        // number for each kind of frame.
        let sll = link == LinkType::LinuxSll;
        let llc = |len: u16| if sll { 4 } else { len };
        let frame = |field: u16, payload: &[u8]| frame(field, [payload, &[0; 12]].concat());
        let cut = |payload: &[u8]| self::frame(llc(5), payload);
        let frames = [
            frame(llc(5), &[0x42, 0x42, 3]),
            frame(llc(0x42), &[0x43, 0x43, 3]),
            frame(0x42, &[1, 2, 3]),
            frame(llc(5), &[0xfe, 0xfe, 3]),
            frame(llc(5), &[0xfe, 0x06, 3]),
            frame(llc(20), &[0xaa, 0xaa, 3, 0, 0, 0, 0x80, 0xf3]),
            frame(llc(20), &[0xaa, 0xaa, 3, 8, 0, 7, 0x80, 0x9b]),
            frame(llc(20), &[0xaa, 0xaa, 3, 0, 0, 0, 0x81, 0x37]),
            frame(0x809b, &[]),
            frame(0x80f3, &[]),
            frame(0x8137, &[]),
            frame(llc(5), &[0xe0, 0xe0, 3]),
            frame(if sll { 1 } else { 1500 }, &[0xff, 0xff]), // IPX without LLC
            frame(1501, &[0x42, 0x42, 3]),
            cut(&[0x42]),
            cut(&[0xe0]),
        ];
        for &(filter, ethernet, cooked) in LLC_VERDICTS {
            let want = if sll { cooked } else { ethernet };
            check_verdicts(&[link], &[(filter, want)], &frames);
        }
    }
}

/// An LLC number says nothing about the ethertype, so nothing that follows can
/// skip its own check. libpcap 1.10.3 has the same length for each number.
#[test]
fn ether_proto_llc_program_lengths() {
    for (n, ethernet, cooked) in [
        ("0", 6, 6),
        ("6", 6, 6),
        ("0x42", 6, 6),
        ("0xfe", 6, 6),
        ("1500", 6, 6),
        ("0xe0", 13, 12),
        ("0x809b", 9, 9),
        ("0x80f3", 9, 9),
        ("0x5dd", 4, 4),
        ("0x0800", 4, 4),
    ] {
        for (link, want) in [(LinkType::Ethernet, ethernet), (LinkType::LinuxSll, cooked)] {
            let filter = format!("ether proto {n}");
            let prog = compile(&filter, link, Target::Classic).unwrap();
            assert_eq!(prog.instructions().len(), want, "{filter} {link:?}");
        }
    }
    // The frame is IPv4 only in the first of these.
    let [ip, stp] = [[0x08, 0x00], [0x00, 0x26]].map(|field| {
        let mut frame = udp(IP_A, IP_B, 1234, 53);
        frame[12..14].copy_from_slice(&field);
        frame
    });
    for filter in ["ether proto 0x45 or udp", "udp or ether proto 0x45"] {
        assert!(run_filter(filter, &ip) && run_filter(filter, &stp));
        let both = format!("({filter}) and udp");
        assert!(run_filter(&both, &ip) && !run_filter(&both, &stp));
    }
}

// ── Keywords for protocols of the link-layer header (#176) ───────────────────

/// Verdicts of libpcap 1.10.3 (`pcap_compile` + `bpf_filter`) on DLT_EN10MB for
/// the frames of [`link_protocol_keywords_match_like_libpcap`].
#[rustfmt::skip]
const LINK_PROTO_VERDICTS: &[(&str, [u8; 15])] = &[
    ("stp", [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("not stp", [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
    ("llc", [1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ("not llc", [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]),
    ("iso", [0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ("netbeui", [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("clnp", [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("esis", [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("isis", [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("not isis", [1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]),
    ("isis or esis", [0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (r"iso proto \isis", [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (r"iso proto (\clnp or 0x82)", [0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("carp", [0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("not carp", [1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1]),
    ("mopdl", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ("moprc", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]),
    ("decnet", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("lat", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("sca", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ("decnet[0] = 1", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("lat or sca", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0]),
    ("not decnet and not llc", [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 0]),
    ("stp or carp or llc", [1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
];

#[test]
fn link_protocol_keywords_match_like_libpcap() {
    let frame = |field: u16, payload: &[u8]| frame(field, [payload, &[0; 12]].concat());
    // IP protocol 112 is CARP and VRRP, over IPv4 only.
    let mut ip4 = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 255, 112, 0, 0];
    ip4.extend([IP_A, IP_B].concat());
    let mut ip6 = vec![0x60, 0, 0, 0, 0, 0, 112, 64];
    ip6.extend([0; 32]);
    let frames = [
        frame(5, &[0x42, 0x42, 3]),
        frame(5, &[0xfe, 0xfe, 3, 0x81]),
        frame(5, &[0xfe, 0xfe, 3, 0x82]),
        frame(5, &[0xfe, 0xfe, 3, 0x83]),
        frame(5, &[0xf0, 0xf0, 3]),
        frame(1500, &[0xff, 0xff]), // IPX without LLC
        frame(0x0800, &ip4),
        frame(0x86dd, &ip6),
        frame(0x6001, &[1]),
        frame(0x6002, &[1]),
        frame(0x6003, &[1]),
        frame(0x6004, &[1]),
        frame(0x6007, &[1]),
        frame(0x0800, &[0xfe, 0xfe, 3, 0x83]),
        self::frame(5, [0xfe, 0xfe, 3]), // cut before the NLPID
    ];
    check_verdicts(&[LinkType::Ethernet], LINK_PROTO_VERDICTS, &frames);
}

/// The OSI protocol number is after the LLC header on a cooked capture too.
/// libpcap 1.10.3 looks for it at the start of that header, where it can never
/// be. After `pppoes` there is no LLC header.
#[test]
fn osi_protocols_outside_ethernet() {
    let sll = [&[0; 14][..], &[0, 4, 0xfe, 0xfe, 3, 0x83]].concat();
    let ppp = frame(0x8864, [0x11, 0, 0, 1, 0, 3, 0, 0x23, 0x83]);
    for (link, filter, frame, want) in [
        (LinkType::LinuxSll, "isis", &sll, true),
        (LinkType::LinuxSll, "esis", &sll, false),
        (LinkType::Ethernet, "pppoes and isis", &ppp, true),
        (LinkType::Ethernet, "pppoes and clnp", &ppp, false),
    ] {
        let prog = compile(filter, link, Target::Classic).unwrap();
        let got = prog.as_classic().unwrap().matches(frame);
        assert_eq!(got, want, "{filter} {link:?}");
    }
}

// ── LLC types, DECnet addresses and IS-IS PDU types (#297) ───────────────────

/// Verdicts of libpcap 1.10.3 (`pcap_compile` + `bpf_filter`) on DLT_EN10MB for
/// the frames of [`llc_types_match_like_libpcap`].
#[rustfmt::skip]
const LLC_TYPE_VERDICTS: &[(&str, [u8; 16])] = &[
    ("llc i", [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc s", [0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc u", [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0]),
    ("llc rr", [0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc rnr", [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc rej", [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc ui", [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc ua", [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc disc", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
    ("llc dm", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ("llc sabme", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]),
    ("llc test", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("llc xid", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("llc frmr", [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
    ("llc UI", [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("not llc ui", [1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 1]),
    ("llc rr or llc rnr", [0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("llc s and not llc rr", [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
];

#[test]
fn llc_types_match_like_libpcap() {
    let control = |byte| frame(5, [&[0x42, 0x42, byte][..], &[0; 12]].concat());
    let frames = [
        control(0x10),
        control(0x01),
        control(0x11), // poll/final
        control(0x05),
        control(0x09),
        control(0x03),
        control(0x13), // poll/final
        control(0x63),
        control(0x43),
        control(0x0f),
        control(0x6f),
        control(0xe3),
        control(0xaf),
        control(0x87),
        frame(5, [0x42, 0x42]),    // cut before the control byte
        frame(5, [0xff, 0xff, 3]), // IPX without LLC
    ];
    check_verdicts(&[LinkType::Ethernet], LLC_TYPE_VERDICTS, &frames);
}

/// Likewise, on DLT_EN10MB and DLT_LINUX_SLL, for the frames of
/// [`decnet_addresses_match_like_libpcap`].
#[rustfmt::skip]
const DECNET_VERDICTS: &[(&str, [u8; 9])] = &[
    ("decnet host 10.1", [1, 1, 1, 1, 1, 1, 0, 0, 0]),
    ("decnet src 10.1", [1, 1, 1, 1, 0, 1, 0, 0, 0]),
    ("decnet dst 10.1", [0, 0, 0, 0, 1, 1, 0, 0, 0]),
    ("decnet src and dst 10.1", [0, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("decnet src host 10.1023", [0, 0, 0, 0, 1, 0, 0, 0, 0]),
    ("decnet dst 10.1023", [1, 1, 1, 1, 0, 0, 0, 0, 1]),
    ("decnet net 10.1", [1, 1, 1, 1, 1, 1, 0, 0, 0]),
    ("decnet host 10241", [1, 1, 1, 1, 1, 1, 0, 0, 0]),
    ("not decnet src 10.1", [0, 0, 0, 0, 1, 0, 1, 1, 0]),
    ("decnet src (10.1 or 10.1023)", [1, 1, 1, 1, 1, 1, 0, 0, 0]),
    ("decnet dst 10.1 or 10.1023", [1, 1, 1, 1, 1, 1, 0, 0, 1]),
    ("decnet host 10.2", [0, 0, 0, 0, 0, 0, 0, 0, 0]),
];

#[test]
fn decnet_addresses_match_like_libpcap() {
    // 10.1 and 10.1023, in little-endian order.
    let [a, b] = [10 << 10 | 1, 10 << 10 | 1023].map(u16::to_le_bytes);
    let frame =
        |field: u16, payload: &[&[u8]]| frame(field, [&[20, 0], &payload.concat()[..]].concat());
    let short = |dst: [u8; 2], src: [u8; 2]| [&[2][..], &dst, &src, &[0; 13]].concat();
    let long = |dst: [u8; 2], src: [u8; 2]| {
        let hiord = [0, 0, 0xaa, 0, 4, 0];
        [&[6][..], &hiord, &dst, &hiord, &src, &[0; 16]].concat()
    };
    let frames = [
        frame(0x6003, &[&short(b, a)]),
        frame(0x6003, &[&[0x81], &short(b, a)]), // with a padding byte
        frame(0x6003, &[&long(b, a)]),
        frame(0x6003, &[&[0x81], &long(b, a)]),
        frame(0x6003, &[&short(a, b)]),
        frame(0x6003, &[&long(a, a)]),
        frame(0x6003, &[&[0], &short(b, a)]), // no such padding
        frame(0x0800, &[&short(b, a)]),
        frame(0x6003, &[&[2], &b]), // cut before the source
    ];
    let links = [LinkType::Ethernet, LinkType::LinuxSll];
    check_verdicts(&links, DECNET_VERDICTS, &frames);
}

/// Likewise, on DLT_EN10MB, for the frames of
/// [`isis_pdu_types_match_like_libpcap`].
#[rustfmt::skip]
const ISIS_TYPE_VERDICTS: &[(&str, [u8; 13])] = &[
    ("l1", [1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0]),
    ("l2", [0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0]),
    ("iih", [1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("lsp", [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("snp", [0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0]),
    ("csnp", [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0]),
    ("psnp", [0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0]),
    ("isis proto 15", [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("isis proto 0", [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
    ("is-is proto (18 or 20)", [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("isis proto 24 or 25", [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0]),
    ("not l1", [0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0]),
    ("l1 and l2", [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("isis and not iih", [0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0]),
    ("esis or csnp", [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0]),
];

/// A cooked capture gives the same. There libpcap 1.10.3 never matches, as for
/// `isis` itself: see [`osi_protocols_outside_ethernet`].
#[test]
fn isis_pdu_types_match_like_libpcap() {
    for link in [LinkType::Ethernet, LinkType::LinuxSll] {
        // `LINUX_SLL_P_802_2` is also a length on Ethernet.
        let osi = |proto, rest: &[u8]| frame(4, [&[0xfe, 0xfe, 3, proto, 27, 1, 0], rest].concat());
        let isis = |pdu_type| osi(0x83, &[pdu_type, 0, 0]);
        let mut ip = isis(15);
        ip[12] = 8;
        ip[13] = 0;
        let frames = [
            isis(15),
            isis(16),
            isis(17),
            isis(18),
            isis(20),
            isis(24),
            isis(25),
            isis(26),
            isis(27),
            isis(0),
            osi(0x82, &[15, 0, 0]),
            ip,
            osi(0x83, &[]), // cut before the PDU type
        ];
        check_verdicts(&[link], ISIS_TYPE_VERDICTS, &frames);
    }
}

/// Both follow the headers, and PPP has no LLC header before IS-IS.
#[test]
fn isis_and_decnet_after_encapsulation() {
    let session = |rest: &[u8]| frame(0x8864, [&[0x11, 0, 0, 1, 0, 9], rest].concat());
    let tagged = |rest: &[u8]| frame(0x8100, [&[0, 5], rest].concat());
    let ppp_isis = session(&[0, 0x23, 0x83, 27, 1, 0, 24]);
    let ppp_decnet = session(&[0, 0x27, 20, 0, 2, 1, 0x28, 2, 0x28, 0]);
    let vlan_isis = tagged(&[0, 30, 0xfe, 0xfe, 3, 0x83, 27, 1, 0, 24]);
    let vlan_llc = tagged(&[0, 5, 0x42, 0x42, 3]);
    // libpcap 1.10.3 gives the same verdicts.
    for (filter, frame, want) in [
        ("pppoes and csnp", &ppp_isis, true),
        ("pppoes and lsp", &ppp_isis, false),
        ("pppoes and decnet dst 10.1", &ppp_decnet, true),
        ("pppoes and decnet src 10.1", &ppp_decnet, false),
        ("vlan and l1", &vlan_isis, true),
        ("vlan and l2", &vlan_isis, false),
        ("vlan and llc ui", &vlan_llc, true),
        ("vlan and llc xid", &vlan_llc, false),
    ] {
        assert_eq!(run_filter(filter, frame), want, "{filter}");
    }
}

// ── Named constants and service names (#166, #171, #175) ─────────────────────

/// libpcap 1.10.3's verdicts, as for [`QUALIFIED_VERDICTS`], with Debian 12's
/// `/etc/services`.
const NAME_VERDICTS: &[(&str, [u8; 6])] = &[
    ("port http", [1, 0, 0, 0, 0, 0]),
    ("not port http", [0, 1, 1, 1, 1, 1]),
    ("port domain", [0, 0, 0, 1, 0, 0]),
    ("portrange 80-http", [1, 0, 1, 0, 0, 0]),
    ("portrange http-www", [1, 0, 0, 0, 0, 0]),
    ("tcp[tcpflags:1] = tcp-syn", [1, 0, 0, 0, 0, 0]),
    ("icmp6[icmp6type] = icmp6-echo", [0, 0, 0, 0, 1, 0]),
    ("icmp6[icmp6type:1] = icmp6-echoreply", [0, 0, 0, 0, 0, 1]),
];

#[test]
fn names_have_libpcap_verdicts() {
    let icmp6 = |ty| {
        let mut p = eth_ipv6_tcp(IPV6_A, IPV6_B, 0, 0, 0);
        p[20] = 58;
        p[54] = ty;
        p
    };
    let frames = [
        tcp(IP_A, IP_B, 1234, 80),
        eth_ipv4_tcp(MAC_B, MAC_A, IP_A, IP_B, 1234, 81, 0x10, 0),
        eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 1234, 80),
        eth_ipv4_udp(MAC_B, MAC_A, IP_A, IP_B, 1234, 53),
        icmp6(128),
        icmp6(129),
    ];
    check_verdicts(ALL_LINKS, NAME_VERDICTS, &frames);
}

// ── Header chains: `protochain` (#163, #189) ─────────────────────────────────

/// Ethernet / IP / a header of each type in `chain`, the last without a chain
/// of its own. AH is 24 bytes long, a fragment header 8, any other 16.
fn chained(v6: bool, chain: &[u8]) -> Vec<u8> {
    let mut p = ip_packet(v6, None, chain[0]);
    p.truncate(if v6 { 40 } else { 20 });
    for next in chain.windows(2) {
        let (len, size) = match next[0] {
            51 => (4, 24),
            44 => (0, 8),
            _ => (1, 16),
        };
        // Not a protocol any test looks for, should the walk go astray.
        let mut header = vec![0xfd; size];
        header[..2].copy_from_slice(&[next[1], len]);
        p.extend(header);
    }
    p.extend([0xfd; 20]);
    frame(if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 }, p)
}

/// libpcap 1.10.3's verdicts (`pcap_compile` + `bpf_filter`, the same on
/// DLT_EN10MB, DLT_RAW and DLT_LINUX_SLL) for the frames in
/// [`protochain_walks_headers_like_libpcap`], in that order: 5 IPv4, 10 IPv6.
const PROTOCHAIN_VERDICTS: &[(&str, [u8; 15])] = &[
    (
        "ip protochain 6",
        [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ip protochain 50",
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ip protochain 51",
        [0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
    (
        "ip6 protochain 6",
        [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0],
    ),
    (
        "ip6 protochain 0",
        [0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0],
    ),
    (
        "ip6 protochain 60",
        [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0],
    ),
    (
        "ip6 protochain 59",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ),
    (
        "ip6 protochain 44 and ip6 protochain 6",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
    ),
    (
        "ip6 protochain 6 and not ip6 proto 6",
        [0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0],
    ),
    (
        "ip6 proto 0 and ip6 protochain 6",
        [0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0],
    ),
    (
        "ip6 and not ip6 protochain 6",
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1],
    ),
    (
        "protochain 6",
        [1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0],
    ),
    (
        "ip protochain 6 or ip6 protochain 6",
        [1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0],
    ),
    (
        "not protochain 6",
        [0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1],
    ),
    (
        "protochain 6 and not tcp",
        [0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0],
    ),
    (
        "tcp or protochain 17",
        [1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0],
    ),
    (
        "protochain (6 or 17)",
        [1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0],
    ),
    (
        r"protochain \udp",
        [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0],
    ),
];

#[test]
fn protochain_walks_headers_like_libpcap() {
    let frames = [
        chained(false, &[6]),
        chained(false, &[51, 6]),
        chained(false, &[17]),
        chained(false, &[51, 50]),
        // Only IPv6 has the other headers.
        chained(false, &[60, 6]),
        chained(true, &[6]),
        chained(true, &[0, 6]),
        chained(true, &[43, 6]),
        chained(true, &[60, 6]),
        chained(true, &[44, 6]),
        chained(true, &[0, 60, 6]),
        chained(true, &[51, 6]),
        chained(true, &[17]),
        chained(true, &[0, 17]),
        // "No next header" ends the chain.
        chained(true, &[59, 6]),
    ];
    check_verdicts(ALL_LINKS, PROTOCHAIN_VERDICTS, &frames);
}

/// Where this differs from libpcap 1.10.3 (`pcap_compile` + `bpf_filter`):
/// that misses the first two, as it loses the offset after an AH, and the
/// third, as it takes the reserved byte of a fragment header for a length. It
/// matches the last, as it has no limit on the number of headers.
#[test]
fn protochain_differs_from_libpcap() {
    let up_to_8 = [[60; 8].as_slice(), &[6]].concat();
    let past_8 = [[60; 9].as_slice(), &[6]].concat();
    let mut reserved = chained(true, &[44, 60, 6]);
    reserved[14 + 40 + 1] = 1;
    let frames = [
        chained(false, &[51, 51, 6]),
        chained(true, &[0, 51, 60, 6]),
        reserved,
        chained(true, &up_to_8),
        chained(true, &past_8),
    ];
    let table = [
        ("protochain 6", [1, 1, 1, 1, 0]),
        ("not protochain 6", [0, 0, 0, 0, 1]),
    ];
    check_verdicts(ALL_LINKS, &table, &frames);
}

/// A header that is cut off drops the packet, whatever `not` is around it.
/// Verdicts of libpcap 1.10.3.
#[test]
fn protochain_drops_truncated_chains() {
    let mut whole = chained(true, &[0, 17]);
    whole.truncate(14 + 40 + 2);
    let cut = whole[..14 + 40 + 1].to_vec();
    let mut cut_fragment = chained(true, &[44, 6]);
    cut_fragment.truncate(14 + 40 + 1);
    let table = [
        ("not protochain 6", [1, 0, 0]),
        ("protochain 0", [1, 1, 0]),
        ("protochain 6", [0, 0, 0]),
    ];
    check_verdicts(ALL_LINKS, &table, &[whole, cut, cut_fragment]);
}
