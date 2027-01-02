//! Libpcap filter expression compatibility manifest.
//!
//! # Parity strategy
//!
//! Parity with libpcap's `pcap_compile(3)` / `pcap-filter(7)` is maintained
//! across three dimensions:
//!
//! ## 1. Syntax parity
//! Every primitive class from the pcap-filter(7) man page has a corresponding
//! compile test here.  Tests are organised to mirror the man-page sections so
//! gaps are easy to spot.  A primitive that compiles without error is
//! considered syntactically supported.
//!
//! ## 2. Semantic parity
//! Compile-only tests cannot catch off-by-one offsets, wrong masks, or
//! misidentified protocol numbers.  All supported primitives must also appear
//! in `tests/vm_parity.rs`, where crafted byte-accurate packets are run
//! through the software BPF VM to verify match/no-match behaviour.
//!
//! ## 3. Optimization parity
//! The `optimization_budgets` module asserts upper bounds on instruction
//! counts for the most commonly used filter patterns.  These bounds are
//! intentionally loose (current count + 4) so they do not break on minor
//! refactors, but they will catch pathological regressions where a pattern
//! suddenly balloons.  Exact instruction-sequence pinning lives in
//! `tests/bytecode.rs`.
//!
//! # Differences from libpcap
//!
//! Listed in `docs/libpcap-differences.md`.
//! `listed_differences_are_real` in `tests/docs_examples.rs` checks the
//! filters there, so a change to one of them has to update the list.

#[cfg(feature = "vm")]
mod common;

use pktbaffle::{compile, LinkType, Target};

fn eth(filter: &str) -> pktbaffle::Program {
    compile(filter, LinkType::Ethernet, Target::Classic)
        .unwrap_or_else(|e| panic!("compile({filter:?}) failed: {e}"))
}

fn compiles(filters: &[&str]) {
    for f in filters {
        eth(f);
    }
}

fn try_eth(filter: &str) -> Result<pktbaffle::Program, pktbaffle::Error> {
    compile(filter, LinkType::Ethernet, Target::Classic)
}

// ── Syntax parity: host primitives ───────────────────────────────────────────
// pcap-filter(7): host, src host, dst host, src or dst host, src and dst host

#[test]
fn host_primitives() {
    compiles(&[
        "host 192.168.1.1",
        "src host 10.0.0.1",
        "dst host 172.16.0.1",
        "src or dst host 1.2.3.4",
        "src and dst host 1.2.3.4",
        // libpcap 1.10.3 accepts both orders for `src/dst or/and src/dst`.
        "dst or src host 1.2.3.4",
        "dst and src port 80",
        "dst or src net 10.0.0.0/8",
        "ip6 dst or src host 2001:db8::1",
        "ether dst and src host aa:bb:cc:dd:ee:ff",
        "tcp dst and src portrange 80-90",
        "not dst or src host 1.2.3.4",
        "host 2001:db8::1",
        "src host ::1",
        "dst host 2001:db8::ff",
    ]);
}

#[test]
fn dangling_direction_connectives_are_rejected() {
    for f in [
        "src and host 1.2.3.4",
        "src or port 80",
        "src and tcp port 80",
        "src and 1.2.3.4",
        "ether src or aa:bb:cc:dd:ee:ff",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Syntax parity: network primitives ────────────────────────────────────────
// pcap-filter(7): net, src net, dst net, net mask

#[test]
fn network_primitives() {
    compiles(&[
        "net 10.0.0.0/8",
        "net 10.0.0.0 mask 255.0.0.0",
        "src net 192.168.0.0/16",
        "dst net 10.0.0.0/8",
        "src net 192.168.0.0 mask 255.255.0.0",
        "dst net 2001:db8::/32",
    ]);
}

// ── Syntax parity: port primitives ───────────────────────────────────────────
// pcap-filter(7): port, src port, dst port, proto port, proto src/dst port

#[test]
fn port_primitives() {
    compiles(&[
        "port 80",
        "src port 1024",
        "dst port 443",
        "tcp port 80",
        "udp port 53",
        "sctp port 9000",
        "tcp src port 1024",
        "tcp dst port 443",
        "udp src port 5353",
        "udp dst port 123",
        "not ip host 10.0.0.1",
        "not ip src 10.0.0.1",
        "not ip6 net 2001:db8::/32",
        "not tcp dst port 80",
        "not sctp src portrange 1-5",
    ]);
}

/// An unqualified port may be SCTP's, so these are not "expression rejects all
/// packets" (#154). libpcap 1.10.3 accepts the first three only.
#[test]
fn sctp_with_an_unqualified_port() {
    eth("sctp and port 80");
    eth("sctp port 53 and portrange 50-1000");
    eth("src and dst port 443 and sctp port 443");
    assert!(try_eth("tcp and sctp port 80").is_err());
    assert!(try_eth("(tcp or udp) and sctp port 80").is_err());
}

// ── Syntax parity: portrange primitives ──────────────────────────────────────
// pcap-filter(7): portrange, src portrange, dst portrange, proto portrange

#[test]
fn portrange_primitives() {
    compiles(&[
        "portrange 1024-65535",
        "src portrange 1024-65535",
        "dst portrange 1024-65535",
        "tcp portrange 1024-65535",
        "udp portrange 1024-65535",
        "tcp src portrange 1024-65535",
        "tcp dst portrange 1024-65535",
    ]);
}

#[test]
fn reversed_portrange_bounds() {
    // libpcap 1.10.3 swaps LO and HI when LO > HI.
    for (reversed, sorted) in [
        ("portrange 100-50", "portrange 50-100"),
        ("src portrange 100-50", "src portrange 50-100"),
        ("dst portrange 65535-0", "dst portrange 0-65535"),
        ("tcp portrange 90-60", "tcp portrange 60-90"),
        ("udp src portrange 2000-1000", "udp src portrange 1000-2000"),
    ] {
        assert_eq!(
            eth(reversed).instructions(),
            eth(sorted).instructions(),
            "{reversed:?} vs {sorted:?}"
        );
    }
}

// ── Syntax parity: protocol keywords ─────────────────────────────────────────
// pcap-filter(7): ip, ip6, arp, rarp, tcp, udp, icmp, icmp6, ah, esp,
//                 pim, igrp, vrrp, igmp, sctp

#[test]
fn protocol_keywords() {
    compiles(&[
        "ip", "ip6", "arp", "rarp", "tcp", "udp", "icmp", "icmp6", "ah", "esp", "pim", "igrp",
        "vrrp", "sctp", "carp", "stp", "ipx", "iso", "netbeui", "atalk", "aarp", "decnet", "lat",
        "sca", "moprc", "mopdl", "isis", "is-is", "esis", "es-is", "clnp", "llc", "l1", "l2",
        "iih", "lsp", "snp", "csnp", "psnp",
    ]);
}

#[test]
fn llc_types_decnet_addresses_and_isis_pdu_types() {
    compiles(&[
        "llc i",
        "llc s",
        "llc u",
        "llc rr",
        "llc rnr",
        "llc rej",
        "llc ui",
        "llc ua",
        "llc disc",
        "llc dm",
        "llc sabme",
        "llc test",
        "llc xid",
        "llc frmr",
        "decnet host 10.1",
        "decnet src 63.1023",
        "decnet dst host 0.1",
        "decnet src and dst 10.1",
        "decnet net 10.1",
        "isis proto 15",
        "is-is proto (15 or 16)",
    ]);
}

/// The program lengths of libpcap 1.10.3: the arms of an `or` share the check
/// for IS-IS.
#[test]
fn llc_and_isis_type_program_lengths() {
    for (filter, want) in [
        ("llc i", 8),
        ("llc rr", 9),
        ("isis proto 24", 10),
        ("csnp", 11),
        ("iih", 12),
        ("snp", 13),
        ("l1", 14),
        ("not l2", 14),
    ] {
        assert_eq!(eth(filter).instructions().len(), want, "{filter}");
    }
}

/// All but DECnet addresses out of range and `mpls and llc`, which compiles but
/// never matches, are errors in libpcap 1.10.3 too; the docs list those
/// differences (#176).
#[test]
fn link_protocol_keywords_rejected() {
    for (filter, why) in [
        ("stp host 1.2.3.4", "'stp' cannot qualify an address"),
        ("stp proto 6", "'stp' cannot qualify a protocol"),
        ("llc host 1.2.3.4", "'llc' cannot qualify an address"),
        ("llc proto 6", "'llc' cannot qualify a protocol"),
        ("proto isis", r"write '\isis'"),
        ("isis host 1.2.3.4", "'isis' cannot qualify an address"),
        ("l1 host 1.2.3.4", "expected 'and' or 'or'"),
        ("csnp proto 1", "'csnp' cannot qualify a protocol"),
        ("isis proto lsp", "expected IS-IS PDU type"),
        ("decnet proto 1", "'decnet' cannot qualify a protocol"),
        ("decnet port 80", "'decnet' cannot qualify a port"),
        ("decnet src port 80", "'decnet' cannot qualify a port"),
        ("decnet 10.1", ""),
        ("decnet host foo", "expected a DECnet address"),
        ("decnet host ::1", "expected a DECnet address"),
        ("decnet host 10.1.2", "expected a DECnet address"),
        ("decnet host 64.1", "malformed DECnet address '64.1'"),
        ("decnet host 10.1024", "malformed DECnet address '10.1024'"),
        ("decnet net 10.1/16", ""),
        ("host 10.1023", "invalid IPv4 address '10.1023'"),
        ("ppp", ""),
        ("port lat", ""),
        ("isis and esis", "rejects all packets"),
        ("mpls and stp", "over mpls"),
        ("mpls and llc", "over mpls"),
        ("pppoes and llc", "after pppoes"),
        ("llc foo", "unknown LLC type name 'foo'"),
        ("llc rr or ui", ""),
        ("mpls and l1", "over mpls"),
    ] {
        let err = try_eth(filter).expect_err(filter).to_string();
        assert!(err.contains(why), "{filter:?}: {err}");
    }
    for link in [LinkType::LinuxSll, LinkType::RawIp, LinkType::BsdLoopback] {
        for filter in ["llc", "llc rr", "llc u"] {
            assert!(compile(filter, link, Target::Classic).is_err());
        }
    }
    // There is no link-layer header to match.
    for link in [LinkType::RawIp, LinkType::BsdLoopback] {
        for filter in ["stp", "isis", "l1", "decnet host 10.1", "arp"] {
            assert!(compile(filter, link, Target::Classic).is_err());
        }
    }
    // libpcap 1.10.4 rejects these on DLT_NULL.
    for filter in [
        "vlan",
        "mpls",
        "ether host 1:2:3:4:5:6",
        "ether multicast",
        "inbound",
    ] {
        assert!(compile(filter, LinkType::BsdLoopback, Target::Classic).is_err());
    }
}

// ── Syntax parity: ip proto / ip6 proto / ip6 protochain ─────────────────────
// pcap-filter(7): ip proto p, ip6 proto p, ip protochain p, ip6 protochain p,
//                 protochain p

#[test]
fn ip_proto_and_protochain() {
    compiles(&[
        "ip proto 6",
        "ip6 proto 58",
        "ip protochain 6",
        "ip6 protochain 58",
        "protochain 6",
        "protochain 6 and not tcp",
        r"protochain \tcp",
        "protochain (6 or 17)",
        r"ip proto \tcp",
        r"ip6 proto \udp",
        r"ip protochain \tcp",
        r"proto \udp",
        "ip proto gre",
        "ip proto ospf",
        // Accepted as an extension: libpcap wants the `\`.
        "ip proto tcp",
        "ip6 proto icmp6",
    ]);
}

// ── Syntax parity: Ethernet primitives ───────────────────────────────────────
// pcap-filter(7): ether host, ether src, ether dst, ether broadcast,
//                 ether multicast, ether proto

#[test]
fn ethernet_primitives() {
    compiles(&[
        "ether host aa:bb:cc:dd:ee:ff",
        "ether src 11:22:33:44:55:66",
        "ether dst aa:bb:cc:dd:ee:ff",
        "ether broadcast",
        "ether multicast",
        "ether src host 11:22:33:44:55:66",
        "ether src or dst 11:22:33:44:55:66",
        "ether src (11:22:33:44:55:66)",
        "ether proto 0x0800",
        r"ether proto \ip",
        r"ether proto \arp",
        r"ether proto \ip6",
        // Accepted as an extension: libpcap wants the `\`.
        "ether proto ip",
        "ether proto arp",
        "ether proto ip6",
    ]);
}

/// All a syntax error in libpcap 1.10.3 (#180). The direction used to be
/// dropped, so `ether src broadcast` tested the destination.
#[test]
fn ether_direction_needs_a_mac_address() {
    for f in [
        "ether src broadcast",
        "ether dst broadcast",
        "ether src or dst broadcast",
        "ether src multicast",
        "ether dst multicast",
        "ether src and dst multicast",
        "ether src proto 0x800",
        "ether dst proto 0x800",
        r"ether src proto \ip",
        "ether src ip",
        "ether dst arp",
        "ether src and ip",
        "ether ip",
        "ether ip6",
        "ether arp",
        "ether rarp",
        "ether 00:11:22:33:44:55",
        "ether not 00:11:22:33:44:55",
        "ether (00:11:22:33:44:55)",
    ] {
        for link in [LinkType::Ethernet, LinkType::LinuxSll] {
            for target in [Target::Classic, Target::Extended] {
                assert!(compile(f, link, target).is_err(), "{f:?} on {link:?}");
            }
        }
    }
}

// ── Syntax parity: broadcast / multicast ─────────────────────────────────────
//
// Semantic gap vs libpcap:
//
//   libpcap `broadcast` = ether broadcast OR ip broadcast
//   pktbaffle `broadcast` = ether broadcast only (all-FF dst MAC)
//
//   libpcap `multicast` = ether multicast OR ip multicast OR ip6 multicast
//   pktbaffle `multicast` = ether multicast only (bit 0 of dst MAC byte 0)
//
// The Ethernet-layer check is correct; the IP/IPv6 layer checks are missing.
// Workarounds: use `ether broadcast or ip broadcast` and
// `ether multicast or ip multicast or ip6 multicast` explicitly.

#[test]
fn broadcast_and_multicast() {
    compiles(&["broadcast", "multicast", "ip multicast", "ip6 multicast"]);
}

/// As in libpcap 1.10.3, `ip broadcast` needs a netmask, and 255.255.255.255
/// (`PCAP_NETMASK_UNKNOWN`) is an error too (#159).
#[test]
fn ip_broadcast_needs_a_netmask() {
    use pktbaffle::{codegen::compile_linux_live, compile_with_netmask, parse};

    let live = |expr: &_, link| compile_linux_live(expr, link).map(pktbaffle::Program::Classic);
    for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for f in ["ip broadcast", "tcp or not ip broadcast"] {
            let mut expr = parse(f).unwrap();
            let unknown = "netmask not known";
            let mut errors = vec![(live(&expr, link), unknown)];
            for target in [Target::Classic, Target::Extended] {
                compile_with_netmask(f, link, target, [255, 255, 255, 0].into()).unwrap();
                errors.push((compile(f, link, target), unknown));
                let slash_32 = compile_with_netmask(f, link, target, [255; 4].into());
                errors.push((slash_32, "no host bits"));
            }
            for (e, want) in errors {
                let e = e.unwrap_err().to_string();
                assert!(e.contains(want), "{f} {link:?}: {e}");
            }
            expr.set_netmask([255, 255, 255, 0].into());
            live(&expr, link).unwrap();
        }
    }
}

// ── Syntax parity: packet length ─────────────────────────────────────────────
// pcap-filter(7): less, greater, len

#[test]
fn packet_length() {
    compiles(&[
        "less 64",
        "greater 1500",
        "len = 60",
        "len != 60",
        "len < 64",
        "len <= 64",
        "len > 1000",
        "len >= 1000",
    ]);
}

// ── Syntax parity: VLAN / MPLS / PPPoE ───────────────────────────────────────

#[test]
fn encapsulation_primitives() {
    compiles(&[
        "vlan",
        "vlan 100",
        "mpls",
        "mpls 12345",
        "pppoed",
        "pppoes",
        "pppoes 100",
    ]);
}

/// As in libpcap 1.10.3, on every link type: what is inside is Ethernet (#196).
#[test]
fn geneve() {
    let links = [
        LinkType::Ethernet,
        LinkType::RawIp,
        LinkType::LinuxSll,
        LinkType::BsdLoopback,
    ];
    for target in [Target::Classic, Target::Extended] {
        for link in links {
            for f in [
                "geneve",
                "geneve 100",
                "geneve (100)",
                "geneve 0xffffff",
                "not geneve",
                "geneve and vlan 5 and mpls and ip",
                "geneve and ether host aa:bb:cc:dd:ee:ff",
                "geneve 1 and geneve 2 and llc",
            ] {
                compile(f, link, target).unwrap_or_else(|e| panic!("{f:?} {link:?}: {e}"));
            }
        }
        for (f, why) in [
            (
                "geneve 16777216",
                "Geneve VNI 16777216 greater than maximum 16777215",
            ),
            ("geneve (1 or 2)", "')'"),
            ("geneve foo", ""),
            ("geneve and mpls and vlan", "no VLAN match after MPLS"),
        ] {
            let e = compile(f, LinkType::Ethernet, target).expect_err(f);
            assert!(e.to_string().contains(why), "{f:?}: {e}");
        }
    }
    // For packets that are not Geneve, `vlan` is about the packet itself here.
    assert!(compile("geneve or vlan", LinkType::RawIp, Target::Classic).is_err());
}

/// libpcap 1.10.3 rejects each of the first list ("no VLAN match after MPLS",
/// "no VLAN support for PPP", "unsupported protocol over mpls", ...) and
/// accepts the second (#142).
#[test]
fn impossible_encapsulations_are_rejected() {
    for target in [Target::Classic, Target::Extended] {
        for f in [
            "mpls and vlan",
            "mpls or vlan 5",
            "mpls and arp",
            "mpls and pppoes",
            "mpls and pppoed",
            "mpls and ether proto 0x88cc",
            "pppoes and vlan",
            "vlan and pppoes and vlan",
            "pppoes and ether host aa:bb:cc:dd:ee:ff",
            "pppoes and ether multicast",
            "pppoes and mpls and ether broadcast",
        ] {
            assert!(compile(f, LinkType::Ethernet, target).is_err(), "{f:?}");
        }
        for f in [
            "vlan and mpls and ip",
            "vlan and pppoes and tcp",
            "vlan and pppoes and mpls 5 and ip6",
            "pppoes and pppoes",
            "pppoes and arp",
            "mpls and ether host aa:bb:cc:dd:ee:ff",
            "mpls and ether[0] = 1",
        ] {
            compile(f, LinkType::Ethernet, target).unwrap_or_else(|e| panic!("{f:?}: {e}"));
        }
    }
}

// ── Syntax parity: packet data / byte access ──────────────────────────────────
// pcap-filter(7): expr relop expr, where expr can use proto[offset:size],
//                 named field constants (tcpflags, icmptype, etc.)

#[test]
fn byte_access() {
    compiles(&[
        "tcp[13] & 0x02 != 0",
        "tcp[tcpflags] & tcp-syn != 0",
        "tcp[tcpflags] & tcp-ack != 0",
        "tcp[tcpflags] & tcp-fin != 0",
        "tcp[tcpflags] & tcp-rst != 0",
        "tcp[tcpflags] & tcp-push != 0",
        "tcp[tcpflags] & tcp-urg != 0",
        "ip[8] = 64",
        "ip[6:2] & 0x1fff != 0",
        "icmp[icmptype] = icmp-echo",
        "icmp[icmptype] = icmp-echoreply",
        "icmp[icmptype] = icmp-unreach",
        "icmp[icmptype] = icmp-redirect",
        "tcp[0:2] = 80",
        "ip[8]-1 < 64",
        // libpcap 1.10.3 accepts constant arithmetic inside `[...]`.
        "ip[1<<3] = 0",
        "ip[8/2] = 0",
        "ip[-4/-2+2] = 0",
    ]);
    // The examples of #169, #152 and #177, all accepted by libpcap 1.10.3.
    for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for filter in [
            "tcp[tcpflags] & (tcp-syn|tcp-ack) != 0",
            "(ip[0] & 0xf) = 5",
            "ip[8] = ip[8] & 0xff",
            "ip[8]-ip[9] < 64",
            "ip[9] = igmp[0]",
            "ip[2:2] = len - 14",
            "ether[len - 1] = 0",
            "ether[len] = 0",
            "len + 0 > 100",
            "len & 4 = 0",
            "icmp-echo = icmp[0]",
            "2 = len",
            "1 = 1",
            "",
            "ip[ip[0]&0xf*4] = 0",
            "tcp[tcp[12]>>4] = 0",
            "tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420",
            "ether[0] = 0x45",
        ] {
            for target in [Target::Classic, Target::Extended] {
                let result = compile(filter, link, target);
                assert!(
                    result.is_ok(),
                    "{filter} on {link:?}, {target:?}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn byte_access_offset_nested_parens_and_unary_minus_accepted() {
    // libpcap 1.10.3 compiles all of these.
    eth("ip[((1))] = 0");
    eth(&format!(
        "ip[{}1{}] = 0",
        "(".repeat(3000),
        ")".repeat(3000)
    ));
    eth(&format!("ip[{}1] = 0", "-".repeat(3000)));
    eth(&format!(
        "ip[{}1{}] = 0",
        "-(".repeat(3000),
        ")".repeat(3000)
    ));
}

/// The accessors of #145 and #146 compile to what `tcpdump -d` of libpcap
/// 1.10.3 prints, other than the snapshot length in the last `ret #k`.
#[test]
fn protocol_accessors_compile_to_the_libpcap_program() {
    use pktbaffle::bpf::{Insn, BPF_ACCEPT};

    let ends = [Insn::ret_k(BPF_ACCEPT), Insn::ret_k(0)];
    let arp = |ethertype| {
        vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(ethertype, 0, 3),
            Insn::ldb_abs(21),
            Insn::jeq_k(2, 0, 1),
        ]
    };
    let icmp6 = |n| {
        vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(0x86dd, 0, 5),
            Insn::ldb_abs(20),
            Insn::jeq_k(0x3a, 0, 3),
            Insn::ldb_abs(54),
            Insn::jeq_k(n, 0, 1),
        ]
    };
    for (filter, mut want) in [
        ("arp[7] = 2", arp(0x806)),
        ("rarp[7] = 2", arp(0x8035)),
        ("decnet[7] = 2", arp(0x6003)),
        ("mopdl[7] = 2", arp(0x6001)),
        ("icmp6[0] = 128", icmp6(128)),
        ("icmp6[icmp6type] = 135", icmp6(135)),
    ] {
        want.extend(ends);
        assert_eq!(eth(filter).instructions(), want, "{filter}");
    }
}

#[test]
fn unsupported_index_operations_rejected() {
    // libpcap 1.10.3: "unsupported index operation", and "syntax error" for a
    // `[` with no protocol (#145).
    for filter in [
        "ah[0] = 0",
        "esp[0] = 0",
        "stp[0] = 0",
        "aarp[0] = 0",
        "isis[0] = 0",
        "l1[0] = 0",
        "llc[0] = 0",
        "[0] = 1",
        "tcp and [0] = 1",
    ] {
        assert!(try_eth(filter).is_err(), "{filter:?} must be rejected");
    }
}

#[test]
fn byte_access_offset_shift_overflow_rejected() {
    // libpcap 1.10.3 rejects both at pcap_compile() time with
    // "shift by more than 31 bits" (#134).  pktbaffle must return Err, not
    // panic or silently compile `ip[1<<63]` as `ip[0]`.
    assert!(try_eth("ip[1<<63] = 0").is_err());
    assert!(try_eth("ip[(1<<63)/-1] = 0").is_err());
}

// ── Syntax parity: logical operators ─────────────────────────────────────────

#[test]
fn logical_operators() {
    compiles(&[
        "tcp and port 80",
        "tcp port 80",
        "tcp or udp",
        "not arp",
        "!arp",
        "(port 80 or port 443) and tcp and host 1.2.3.4",
        // Unparenthesised `or` followed by `and` is accepted by libpcap 1.10.3 (it
        // parses as `(a or b) and c`); the verdicts are checked in `vm_parity.rs`.
        "port 22 or port 80 and host 10.0.0.1",
        "tcp or udp and host 10.0.0.1",
    ]);
}

/// libpcap 1.10.3 accepts 9995 nested parentheses around `tcp` and rejects
/// 9996 ("memory exhausted"); results recorded in #199.
#[test]
fn nested_parens_accepted_up_to_libpcap_limit() {
    let parens = |n: usize| format!("{}tcp{}", "(".repeat(n), ")".repeat(n));
    eth(&parens(128));
    eth(&parens(1000));
    eth(&parens(9995));
    assert!(try_eth(&parens(9996)).is_err());
}

/// libpcap 1.10.3 compiles long flat chains (#149, #202 report a 15000-term
/// `tcp or ...`); that a 32000-term `tcp and ...` and a 256000-deep `!` chain
/// are accepted is hand-derived, not re-run here. pktbaffle compiles both in
/// linear time (#202).
#[test]
fn long_and_and_not_chains_accepted() {
    eth(&vec!["tcp"; 32_000].join(" and "));
    eth(&format!("{}tcp", "!".repeat(256_000)));
}

// ── Syntax parity: link types ─────────────────────────────────────────────────

#[test]
fn rawip_host() {
    compile("host 10.0.0.1", LinkType::RawIp, Target::Classic).unwrap();
}

#[test]
fn rawip_tcp_port() {
    compile("tcp port 443", LinkType::RawIp, Target::Classic).unwrap();
}

/// The version nibble selects IPv4 or IPv6 on DLT_RAW, as in libpcap 1.10.3.
#[test]
fn rawip_ip6() {
    for f in ["ip6", "ip6 and tcp", "icmp6", "host 2001:db8::1"] {
        compile(f, LinkType::RawIp, Target::Classic).unwrap();
        compile(f, LinkType::RawIp, Target::Extended).unwrap();
    }
}

#[test]
fn linuxsll_host() {
    compile("host 10.0.0.1", LinkType::LinuxSll, Target::Classic).unwrap();
}

#[test]
fn linuxsll_tcp_port() {
    compile("tcp port 443", LinkType::LinuxSll, Target::Classic).unwrap();
}

#[test]
fn form_feed_is_not_filter_whitespace() {
    // libpcap 1.10.3 accepts only space, tab, CR and LF as separators.
    for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for target in [Target::Classic, Target::Extended] {
            for f in ["tcp\x0cport 80", "\x0ctcp", "tcp\x0c"] {
                assert!(
                    compile(f, link, target).is_err(),
                    "{f:?} must be rejected ({link:?}, {target:?})"
                );
            }
        }
    }
    for f in ["tcp\rport 80", "\ttcp\n"] {
        eth(f);
    }
    assert!(try_eth("tcp\x0bport 80").is_err());
}

// ── Unsupported features: must return Err, never panic ───────────────────────

#[test]
fn gateway_returns_error() {
    assert!(
        try_eth("gateway foo").is_err(),
        "`gateway` must return an error (requires ARP table lookup)"
    );
}

// ── Primitives of the Ethernet header (#181) ─────────────────────────────────

/// libpcap 1.10.3 rejects these on DLT_LINUX_SLL and DLT_RAW. A cooked header
/// has no destination address, and no tag or label after it.
#[test]
fn ethernet_primitives_are_errors_on_other_link_types() {
    let rejected = [
        "ether host 00:11:22:33:44:55",
        "ether src 00:11:22:33:44:55",
        "ether dst 00:00:00:01:00:06",
        "ether broadcast",
        "broadcast",
        "ether multicast",
        "multicast",
        "not multicast",
        "vlan",
        "vlan 5",
        "ip or vlan",
        "mpls",
        "mpls 5",
        "ip or mpls",
    ];
    for target in [Target::Classic, Target::Extended] {
        for f in rejected {
            compile(f, LinkType::Ethernet, target).unwrap();
            for link in [LinkType::LinuxSll, LinkType::RawIp] {
                assert!(compile(f, link, target).is_err(), "{f} {link:?}");
            }
        }
        // MPLS inside PPP does not depend on the link type.
        for f in ["ether proto 0x800", "ip", "host 10.0.0.1", "tcp port 80"]
            .into_iter()
            .chain(["pppoes and mpls", "pppoes and mpls 5 and mpls and ip"])
        {
            compile(f, LinkType::LinuxSll, target).unwrap();
        }
    }
    for f in rejected {
        let live = pktbaffle::codegen::compile_linux_live;
        assert!(live(&pktbaffle::parse(f).unwrap(), LinkType::LinuxSll).is_err());
    }
}

// ── inbound / outbound (#178) ─────────────────────────────────────────────────

/// Like libpcap 1.10.3: in the packet data for DLT_LINUX_SLL, and otherwise in
/// the metadata of a live Linux socket, so an error for a capture file.
#[test]
fn inbound_and_outbound_compile_where_the_direction_is_known() {
    use pktbaffle::codegen::compile_linux_live;
    for filter in ["inbound", "outbound", "not inbound", "ip and outbound"] {
        assert!(try_eth(filter).is_err(), "{filter}");
        for target in [Target::Classic, Target::Extended] {
            compile(filter, LinkType::LinuxSll, target).unwrap();
        }
        let expr = pktbaffle::parse(filter).unwrap();
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
            compile_linux_live(&expr, link).unwrap();
        }
    }
}

/// Syntax errors in libpcap 1.10.5 too (#307).
#[test]
fn numbers_in_parentheses_byte_and_ifindex_take_no_more_than_in_libpcap() {
    for filter in [
        "vlan (5 or 6)",
        "vlan (ip)",
        "vlan ()",
        "vlan (5",
        "vlan ((5)",
        "vlan (-5)",
        "vlan (not 5)",
        "vlan (2+3)",
        "vlan (5) 6",
        "vlan (4096)",
        "mpls (1048576)",
        "pppoes (65536)",
        "less (5)",
        "length 5",
        "length[0] = 1",
        "byte",
        "byte 0",
        "byte 0 != 1",
        "byte 0 >= 1",
        "byte 0 <= 1",
        "byte 0 ^ 1",
        "byte (0) = 1",
        "byte 0 = (1)",
        "byte 0 = 1 + 1",
        "byte 0 & 1 != 0",
        "byte -1 = 0",
        "byte 0 = 1 or 2",
        "ether byte 0 = 1",
        "ifindex",
        "ifindex (1)",
        "ifindex > 1",
        "ifindex 1 or 2",
    ] {
        assert!(pktbaffle::parse(filter).is_err(), "{filter}");
    }
}

/// As in libpcap, only for a live Linux socket, whatever the link type (#307).
#[test]
fn ifindex_compiles_for_a_live_linux_socket_only() {
    let links = [
        LinkType::Ethernet,
        LinkType::RawIp,
        LinkType::LinuxSll,
        LinkType::BsdLoopback,
    ];
    let live = |filter: &str, link| {
        let expr = pktbaffle::parse(filter).unwrap();
        pktbaffle::codegen::compile_linux_live(&expr, link).map(|p| p.to_string())
    };
    for link in links {
        for target in [Target::Classic, Target::Extended] {
            let e = compile("ip and ifindex 1", link, target).unwrap_err();
            assert!(e.to_string().contains("compile_linux_live"), "{e}");
        }
        let prog = live("ifindex 1", link).unwrap();
        assert!(
            prog.starts_with("(000) ld       [ifidx]\n(001) jeq      #0x1 "),
            "{prog}"
        );
    }
    let either = live("ifindex 1 or ifindex 2", LinkType::Ethernet).unwrap();
    assert_eq!(either.matches("[ifidx]").count(), 1, "{either}");
    live("ifindex 1 and ifindex 2", LinkType::Ethernet).unwrap_err();
}

/// A live filter is rejected only if it cannot match with the first tag in the
/// metadata, nor with it in the data.
#[test]
fn live_filters_that_never_match_are_rejected() {
    let live = |filter| {
        let expr = pktbaffle::parse(filter).unwrap();
        pktbaffle::codegen::compile_linux_live(&expr, LinkType::Ethernet)
    };
    // libpcap 1.10.3 compiles these for a live handle.
    for filter in [
        "vlan and not vlan",
        "vlan 1 and vlan 2",
        "vlan 1 and not vlan 1",
        "ip and vlan and ip",
        "ether proto 0x8100 and vlan",
        "ether proto 0x0800 and vlan",
        "not ether proto 0x8100 and vlan",
        "inbound or outbound",
        "vlan and (inbound and outbound or tcp)",
    ] {
        live(filter).unwrap_or_else(|e| panic!("{filter}: {e}"));
    }
    // It rejects these ("expression rejects all packets"), but not the last two.
    for filter in [
        "inbound and outbound",
        "not (inbound or outbound)",
        "inbound and vlan and outbound",
        "vlan and ip and ip6",
        "ip and vlan and ip6",
        "ether proto 0x0800 and vlan and vlan",
    ] {
        let e = live(filter).unwrap_err().to_string();
        assert!(
            e.contains("expression rejects all packets"),
            "{filter}: {e}"
        );
    }
}

// ── Classic programs over BPF_MAXINSNS (4096) are an error (#203) ────────────
// libpcap 1.10.3 `pcap_compile` returns the oversized program (4207 insns for
// the issue's 4200-term filter) and only fails at `pcap_setfilter`; the Linux
// kernel rejects more than 4096 insns at SO_ATTACH_FILTER with EINVAL.  The
// issue observed pktbaffle emitting 4204 insns for that filter and 4211 for
// Target::Extended.  pktbaffle now fails earlier, for Classic only: a
// deliberate divergence from libpcap (hand-derived expectations below).

/// `ether[14]+1+...+1 = value` with `terms` straight-line `+1` terms (no jumps).
fn plus_one_chain(terms: usize, value: u32) -> String {
    format!("ether[14]{} = {value}", "+1".repeat(terms))
}

#[test]
fn classic_program_over_bpf_maxinsns_is_an_error() {
    use pktbaffle::bpf::BPF_MAXINSNS;
    use pktbaffle::Error;

    assert_eq!(BPF_MAXINSNS, 4096);
    let f = plus_one_chain(4200, 5);
    match compile(&f, LinkType::Ethernet, Target::Classic) {
        Err(Error::CodegenError { message }) => {
            assert!(message.contains("BPF_MAXINSNS"), "message: {message}");
            assert!(message.contains("4096"), "message: {message}");
        }
        other => panic!("expected CodegenError, got {other:?}"),
    }
}

#[test]
fn classic_program_of_exactly_bpf_maxinsns_still_compiles() {
    use pktbaffle::bpf::BPF_MAXINSNS;

    // Each `+1` is one instruction, so the fixed overhead is len(n) - n.
    let overhead = eth(&plus_one_chain(10, 5)).len() - 10;
    let n = BPF_MAXINSNS - overhead;
    assert_eq!(eth(&plus_one_chain(n, 5)).len(), BPF_MAXINSNS);
    assert!(try_eth(&plus_one_chain(n + 1, 5)).is_err(), "4097 insns");
}

#[test]
fn extended_program_over_4096_insns_still_compiles() {
    // The 4096 limit is classic BPF's; the kernel allows far more eBPF insns.
    let f = plus_one_chain(4200, 5);
    let p = compile(&f, LinkType::Ethernet, Target::Extended).unwrap();
    assert!(p.len() > 4096, "{} insns", p.len());
}

// ── Long lists compile, as in libpcap 1.10.3 (#151) ──────────────────────────
// Jumps over more than 255 instructions used to be "too complex".

#[test]
fn long_lists_compile() {
    let hosts = |n: u32| {
        let host = |i| format!("host 10.0.{}.{}", i >> 8, i & 255);
        (1..=n).map(host).collect::<Vec<_>>().join(" or ")
    };
    eth(&hosts(1000));
    // libpcap compiles this too; pktbaffle stops at BPF_MAXINSNS (see above).
    let err = try_eth(&hosts(1100)).unwrap_err().to_string();
    assert!(err.contains("BPF_MAXINSNS"), "{err}");

    // Arms and jumps the optimizer removes leave nothing behind.
    let bytes = |f: &str| eth(f).to_le_bytes();
    assert_eq!(bytes(&vec!["tcp"; 1000].join(" or ")), bytes("tcp"));
    assert_eq!(bytes(&format!("{}tcp", "!".repeat(5000))), bytes("tcp"));
}

// ── Optimization budgets ─────────────────────────────────────────────────────
//
// Upper bounds on instruction counts for common filter patterns.
// These are intentionally loose (headroom above current output) so that minor
// refactors don't break them, while still catching pathological regressions.
//
// Reference counts (Ethernet link type, Classic BPF target, as of 2026-06):
//   tcp             → 11 insns  (budget: 12)
//   udp             → 11 insns  (budget: 12)
//   host addr       →  8 insns  (budget: 14)
//   src host addr   →  6 insns  (budget: 10)
//   net addr/prefix → 10 insns  (budget: 16)
//   tcp port N      → 18 insns  (budget: 24)
//   port N          → 20 insns  (budget: 26)
//   tcp and port N  → 13 insns  (budget: 18)
//   ip multicast    →  7 insns  (budget: 12)
//   ether broadcast →  6 insns  (budget: 10)
//   vlan            →  4 insns  (budget:  8)
//   less N          →  4 insns  (budget:  8)
//   greater N       →  4 insns  (budget:  8)
//
// Note: pktbaffle emits dual IPv4+IPv6 paths for transport-layer filters,
// which is why counts are higher than single-protocol libpcap output on
// systems where libpcap omits the IPv6 path.

mod optimization_budgets {
    use pktbaffle::{compile, LinkType, Target};

    fn insn_count(filter: &str) -> usize {
        compile(filter, LinkType::Ethernet, Target::Classic)
            .unwrap_or_else(|e| panic!("compile({filter:?}): {e}"))
            .len()
    }

    #[test]
    fn tcp_budget() {
        assert!(
            insn_count("tcp") <= 12, // libpcap 1.10.3: 12, IPv4 and IPv6 (#130)
            "`tcp` must compile to ≤ 12 instructions (got {})",
            insn_count("tcp")
        );
    }

    #[test]
    fn udp_budget() {
        assert!(insn_count("udp") <= 12); // as `tcp`
    }

    #[test]
    fn host_ipv4_budget() {
        assert!(insn_count("host 192.168.1.1") <= 14);
    }

    #[test]
    fn src_host_ipv4_budget() {
        assert!(insn_count("src host 192.168.1.1") <= 10);
    }

    #[test]
    fn net_ipv4_budget() {
        assert!(insn_count("net 192.168.0.0/16") <= 18); // libpcap 1.10.3: 18, with ARP
    }

    #[test]
    fn tcp_port_budget() {
        assert!(insn_count("tcp port 80") <= 24);
    }

    #[test]
    fn port_budget() {
        assert!(insn_count("port 80") <= 26);
    }

    #[test]
    fn tcp_and_port_budget() {
        assert!(insn_count("tcp and port 80") <= 18);
    }

    #[test]
    fn ip_multicast_budget() {
        assert!(insn_count("ip multicast") <= 12);
    }

    #[test]
    fn ether_broadcast_budget() {
        assert!(insn_count("ether broadcast") <= 10);
    }

    #[test]
    fn vlan_budget() {
        assert!(insn_count("vlan") <= 8);
    }

    #[test]
    fn less_budget() {
        assert!(insn_count("less 64") <= 8);
    }

    #[test]
    fn greater_budget() {
        assert!(insn_count("greater 1500") <= 8);
    }

    // Combination patterns that exercise guard-hoisting and dedup.
    #[test]
    fn host_and_tcp_port_budget() {
        // Guard-hoisting should keep this well below 2× single-filter cost.
        assert!(insn_count("host 1.2.3.4 and tcp port 80") <= 28);
    }

    #[test]
    fn tcp_or_udp_budget() {
        assert!(insn_count("tcp or udp") <= 14);
    }
}

// ── Integer literals: C syntax (#157) ────────────────────────────────────────
// libpcap 1.10.3's scanner: `0x` hex, leading `0` octal, `08` rejected.
// Hand-derived from scanner.l and issue #157 (no live libpcap was available).

#[test]
fn leading_zero_integer_literals_accepted() {
    for f in [
        "tcp port 010",
        "port 00",
        "ip proto 017",
        "ether proto 0100",
        "vlan 010",
        "len = 0100",
        "ip[010] = 1",
        "net 10.0.0.0/010",
        "net 10.0.0.0/0x8",
    ] {
        eth(f);
    }
}

#[test]
fn non_octal_integer_literals_rejected() {
    for f in [
        "tcp port 08",
        "tcp port 09",
        "ether proto 0800",
        "vlan 08",
        "less 08",
        "ip[08] = 1",
        "net 10.0.0.0/08",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Zero-padded octets in dotted IPv4 literals (#191) ────────────────────────
// libpcap 1.10.3 reads each octet as decimal. Hand-derived from issue #191.

#[test]
fn zero_padded_dotted_octets_accepted_on_both_targets() {
    for f in [
        "host 010.1.2.3",
        "host 1.2.3.04",
        "host 192.168.001.001",
        "host 00.0.0.1",
        "net 010.0.0.0/8",
        "net 10.0.0.0 mask 255.255.255.000",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

#[test]
fn bad_dotted_octets_rejected() {
    for f in ["host 10.256.0.1", "host 0x0a.0.0.1", "host 1.2.3.4.5"] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

// ── `/` before a prefix length is an ordinary token (#194, #173) ─────────────
// libpcap 1.10.3 accepts these (verified against it in issues #194 and #173)
// and rejects a bare number after an address.

#[test]
fn net_prefix_spelling_accepted() {
    for f in [
        "net 10.0.0.0 / 8",
        "net 10.0.0.0/ 8",
        "net 10.0.0.0/0x8",
        "net 2001:db8:: /32",
        "net 2001:db8::/0x20",
        "net ::/0",
        "net ::1/128",
        "net ::ffff:0:0/96",
        "ip6 net ::/32",
        "src net ::1/128",
        "net ::/0 and tcp",
        "host ::1/128",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

#[test]
fn net_prefix_syntax_errors_rejected() {
    for f in [
        "net 10.0.0.0 8",
        "net 10 8",
        "net 2001:db8:: 32",
        "net 10 mask 255.0.0.0",
        "net ::/129",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

// ── A bare integer is an IPv4 host or net (#190) ─────────────────────────────
// libpcap 1.10.3 accepts a plain integer wherever an IPv4 address is expected
// (issue #190); the 32-bit limit applies.

#[test]
fn bare_integer_host_and_net_accepted() {
    for f in [
        "host 10",
        "src host 10",
        "dst host 10",
        "ip host 10",
        "host 0x0a000001",
        "src 10",
        "net 256",
        "net 300",
        "net 65536",
        "net 16777216",
        "net 0",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

#[test]
fn bare_integer_over_32_bits_rejected() {
    for f in ["host 4294967296", "net 4294967296"] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

// ── Dotted IPv4 host/net: the written octet count sets the mask (#158) ───────
// libpcap 1.10.3 promotes a short dotted id by its octet count (issue #158).

#[test]
fn short_dotted_host_and_net_accepted() {
    for f in [
        "net 10.0.0.0",
        "net 10.0",
        "net 10.0.0",
        "host 10.1",
        "host 10.1.2",
        "src host 10.1",
        "ip host 10.1",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

#[test]
fn short_dotted_address_without_qualifier_rejected() {
    assert!(try_eth("10.1").is_err(), "libpcap: syntax error");
}

// ── Inherited qualifiers and lists of ids (#137, #167) ───────────────────────
// Accepted by libpcap 1.10.3; tests/integration.rs has what they mean, and what
// it rejects.

#[test]
fn inherited_qualifiers_accepted_on_both_targets() {
    for f in [
        "src host 1.2.3.4 or 1.2.3.5",
        "port 80 or 443",
        "tcp dst port 80 or 443",
        "net 10.0.0.0/8 or 192.168.0.0/16",
        "ether src aa:bb:cc:dd:ee:ff or 11:22:33:44:55:66",
        "host (1.2.3.4 or 1.2.3.5)",
        "tcp dst port (80 or 443)",
        "port (80)",
        "net (10.0.0.0/8 or 192.168.0.0/16)",
        "ip proto (6 or 17)",
        "ip proto (6)",
        "ip protochain (6)",
        "ether proto (0x800)",
        "portrange (80-90 or 100-110)",
        "ether host (aa:bb:cc:dd:ee:ff or 11:22:33:44:55:66)",
        "host (not 1.2.3.4)",
        "arp src net 10.0.0.0/8 or 11.0.0.0/8",
        "rarp dst host 1.2.3.4",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

// ── Digit-first IPv6 with an embedded IPv4 tail (#192) ───────────────────────
// libpcap 1.10.3 accepts all of these (issue #192).

#[test]
fn digit_first_ipv6_embedded_ipv4_accepted_on_both_targets() {
    for f in [
        "host 64:ff9b::192.0.2.1",
        "host 2001:db8::1.2.3.4",
        "host 1:2:3:4:5:6:1.2.3.4",
        "host 1::1.2.3.4",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

// ── IPv6 `net <addr>` without a prefix is a /128 (#174) ──────────────────────
// libpcap 1.10.3 accepts all of these (issue #174).

#[test]
fn ipv6_net_without_prefix_accepted_on_both_targets() {
    for f in [
        "net ::1",
        "net 2001:db8::1",
        "net 2001:db8::",
        "ip6 net ::1",
        "src net fe80::1",
        "dst net fe80::1",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
    assert!(try_eth("net ::1/129").is_err());
}

// ── `net` with bits outside the prefix/mask is an error (#208) ───────────────
// libpcap 1.10.3 fails with `non-network bits set in "..."` for each of these and
// accepts the second list (issue #208; hand-derived, no live libpcap).

#[test]
fn net_non_network_bits_rejected_on_both_targets() {
    for f in [
        "net 10.1.0.1/24",
        "net 10.1.2/16",
        "net 10.1.2.0 mask 255.255.0.0",
        "net 10.0.0.0 mask 0.0.0.0",
        "net 10.0.0.0 mask 0.255.255.255",
        "net 10.0.0.0/0",
        "net 2001:db8::1/32",
        "net fe80::1/10",
        "net 2001:db8::/0",
        "src net 192.168.1.5/24",
        "dst net 192.168.1.5/24",
        "src or dst net 192.168.1.5/24",
        "src and dst net 192.168.1.5/24",
        "ip6 net 2001:db8::1/32",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected (Classic)");
        assert!(
            compile(f, LinkType::Ethernet, Target::Extended).is_err(),
            "{f:?} must be rejected (Extended)"
        );
    }
}

#[test]
fn net_within_the_mask_accepted_on_both_targets() {
    for f in [
        "net 10.1/24",
        "net 10.0.0.0 mask 255.0.255.0",
        "net 0.0.0.0/0",
        "net 10.0.0.0/8",
        "net 2001:db8::/32",
        "net fe80::/10",
        "net 2001:db8::/128",
        "net ::/0",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

// ── Direction after protocol keyword is rejected (#204) ─────────────────────
// libpcap 1.10.3: `dir proto type` is a syntax error; `proto dir type` is valid.

#[test]
fn direction_after_protocol_rejected() {
    for f in [
        "dst tcp port 80",
        "src and dst tcp port 80",
        "src or dst tcp port 80",
        "dst udp port 53",
        "src sctp port 80",
        "dst tcp portrange 1-5",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected (Classic)");
        assert!(
            compile(f, LinkType::Ethernet, Target::Extended).is_err(),
            "{f:?} must be rejected (Extended)"
        );
    }
    for f in [
        "tcp dst port 80",
        "tcp src and dst port 80",
        "tcp src or dst port 80",
        "udp dst port 53",
        "sctp src port 80",
        "tcp dst portrange 1-5",
    ] {
        eth(f);
        compile(f, LinkType::Ethernet, Target::Extended)
            .unwrap_or_else(|e| panic!("compile({f:?}, Extended) failed: {e}"));
    }
}

// ── Numeric field bounds (#161) ───────────────────────────────────────────────

#[test]
fn numeric_field_boundaries() {
    eth("vlan 4095");
    eth("mpls 1048575");
    eth("ether proto 0xffff");
    for f in [
        "vlan 4096",
        "vlan 65636",
        "mpls 1048576",
        "proto 256",
        "ether proto 65536",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

// libpcap 1.10.3 rejects constant shifts above 31 bits, including folded
// offsets. Such ALU instructions are also rejected by BPF verifiers (#205).
#[test]
fn oversized_constant_shifts_are_rejected() {
    for filter in [
        "ip[0] << 32 = 0",
        "ip[0] >> 40 = 0",
        "tcp[0] << 0xffffffff = 0",
        "ip[1<<32] = 0",
        "ip[1>>32] = 0",
        "ip[0] = ip[1>>40]",
    ] {
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
            for target in [Target::Classic, Target::Extended] {
                let error = compile(filter, link, target).expect_err(filter);
                assert!(
                    error.to_string().contains("shift by more than 31 bits"),
                    "{filter}: {error}"
                );
            }
        }
    }
}

#[test]
fn constant_shifts_at_31_bits_remain_supported() {
    for filter in ["ip[0] << 31 = 0", "ip[0] >> 31 = 0", "ip[1>>31] = 0"] {
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
            for target in [Target::Classic, Target::Extended] {
                compile(filter, link, target).unwrap_or_else(|e| panic!("{filter}: {e}"));
            }
        }
    }
}

// ── `==` (#150) ──────────────────────────────────────────────────────────────
// libpcap 1.10.3 scans `==` as `=`; anything longer or split is a syntax error.

#[test]
fn double_equals_is_the_same_as_equals() {
    for target in [Target::Classic, Target::Extended] {
        let bytes = |f| {
            let p = compile(f, LinkType::Ethernet, target).unwrap();
            p.to_le_bytes()
        };
        assert_eq!(bytes("len == 60"), bytes("len = 60"));
        assert_eq!(bytes("len==60"), bytes("len = 60"));
        for bad in [
            "len = = 60",
            "len === 60",
            "len !== 60",
            "len <== 60",
            "len >== 60",
            "len =!= 60",
            "len == == 60",
        ] {
            assert!(compile(bad, LinkType::Ethernet, target).is_err(), "{bad:?}");
        }
    }
}

// ── and / or precedence (#128) ───────────────────────────────────────────────
// libpcap 1.10.3 accepts these; `and` and `or` have equal precedence there, so
// each pair is the same program. Verdicts for every combination are in
// `vm_parity.rs`.
#[test]
fn and_or_have_equal_precedence() {
    for (flat, grouped) in [
        (
            "port 22 or port 80 and host 10.0.0.1",
            "(port 22 or port 80) and host 10.0.0.1",
        ),
        (
            "tcp or udp and host 10.0.0.1",
            "(tcp or udp) and host 10.0.0.1",
        ),
        ("udp and port 80 or ip6", "(udp and port 80) or ip6"),
        ("udp or port 80 or ip6", "(udp or port 80) or ip6"),
    ] {
        assert_eq!(
            eth(flat).to_le_bytes(),
            eth(grouped).to_le_bytes(),
            "{flat}"
        );
    }
}

// ── Byte accesses (#131) ─────────────────────────────────────────────────────
// libpcap 1.10.3 accepts each of the first list on DLT_EN10MB, DLT_RAW and
// DLT_LINUX_SLL and rejects each of the second.
#[test]
fn ip_and_transport_byte_accesses_accept_and_reject() {
    for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for target in [Target::Classic, Target::Extended] {
            for f in [
                "ip[8] = 64",
                "ip6[6] = 6",
                "tcp[13] & 2 != 0",
                "udp[0:2] = 53",
                "icmp[0] = 8",
                "tcp[0:2] > tcp[2:2]",
            ] {
                compile(f, link, target).unwrap_or_else(|e| panic!("{f:?} {link:?}: {e}"));
            }
            for f in [
                "tcp[0:3] = 0",
                "ip[0:0] = 0",
                "ip6[0:8] = 0",
                "udp[] = 0",
                "tcp[13] &",
                "icmp[0] =",
                // No packet is both: "expression rejects all packets".
                "tcp[0:2] > udp[2:2]",
            ] {
                assert!(compile(f, link, target).is_err(), "{f:?} {link:?}");
            }
        }
    }
}

// ── IPv6 fragment header (#164) ──────────────────────────────────────────────

/// Verdicts of libpcap 1.10.3 (`pcap_compile` + `pcap_offline_filter`, the same
/// on DLT_EN10MB, DLT_RAW and DLT_LINUX_SLL). One string per carried protocol
/// (6, 17, 58, 132), one digit per packet shape: IPv4, IPv6, IPv6 first
/// fragment, IPv6 later fragment, IPv6 behind a hop-by-hop header.
#[cfg(feature = "vm")]
#[test]
fn ipv6_fragment_header_verdicts() {
    use common::ebpf_interp::{run_ebpf, Endian, Verdict};
    use common::packets::ip_packet;

    let shapes = [
        (false, None),
        (true, None),
        (true, Some((44, 0x0001))),
        (true, Some((44, 0x0028))),
        (true, Some((0, 0))),
    ];
    for (filter, want) in [
        ("ip6 proto 6", ["01110", "00000", "00000", "00000"]),
        ("ip6 proto 17", ["00000", "01110", "00000", "00000"]),
        ("icmp6", ["00000", "00000", "01110", "00000"]),
        ("tcp", ["11110", "00000", "00000", "00000"]),
        ("udp", ["00000", "11110", "00000", "00000"]),
        ("sctp", ["00000", "00000", "00000", "11110"]),
        ("ip6 and not tcp", ["00001", "01111", "01111", "01111"]),
    ] {
        let cbpf = eth(filter);
        let ebpf = compile(filter, LinkType::Ethernet, Target::Extended).unwrap();
        let insns = ebpf.as_extended().unwrap().instructions();
        for (proto, want) in [6, 17, 58, 132].into_iter().zip(want) {
            for ((v6, ext), want) in shapes.into_iter().zip(want.chars()) {
                let mut packet = vec![0; 12];
                packet.extend(if v6 { [0x86, 0xdd] } else { [0x08, 0x00] });
                packet.extend(ip_packet(v6, ext, proto));
                let c = pktbaffle::vm::run(cbpf.instructions(), &packet);
                let e = run_ebpf(insns, &packet, Endian::Little) == Ok(Verdict::Match);
                let want = want == '1';
                assert_eq!(
                    (c, e),
                    (want, want),
                    "{filter:?} proto={proto} v6={v6} ext={ext:?}"
                );
            }
        }
    }
}

// ── Named constants and service names (#166, #171, #175) ─────────────────────
// Every pair compiles to one program in libpcap 1.10.3 too, with Debian 12's
// /etc/services, and it rejects every filter in the second test.

#[test]
fn names_compile_like_the_numbers_they_stand_for() {
    let mut pairs = vec![
        ("tcp[tcpflags:1] & tcp-syn != 0", "tcp[13] & 2 != 0"),
        ("tcp[tcpflags:2] = 2", "tcp[13:2] = 2"),
        ("tcp[tcpflags: 1] = 2", "tcp[13:1] = 2"),
        ("tcp[tcp-fin:2] = 0", "tcp[1:2] = 0"),
        ("icmp[icmptype:1] = 8", "icmp[0:1] = 8"),
        ("icmp[icmptype:icmpcode] = 8", "icmp[0:1] = 8"),
        ("icmp6[icmp6type:1] = 128", "icmp6[0:1] = 128"),
        ("ip[icmptype:1] = 0x45", "ip[0:1] = 0x45"),
        ("icmp6[icmp6type] = icmp6-echo", "icmp6[0] = 128"),
        ("ip6 proto icmp6-echo", "ip6 proto 128"),
        ("port icmp6-echo", "port 128"),
        ("port http", "tcp port 80"),
        ("port www", "tcp port 80"),
        ("tcp port ssh", "tcp port 22"),
        ("src port telnet", "tcp src port 23"),
        ("port ftp-data", "tcp port 20"),
        ("port tftp", "udp port 69"),
        ("port domain", "port 53"),
        ("udp port domain", "udp port 53"),
        ("sctp port domain", "sctp port 53"),
        // The `\` that protocol names take (#170) works here too.
        (r"port \http", "tcp port 80"),
        (r"portrange \ssh-telnet", "tcp portrange 22-23"),
        (r"ip proto \tcp or port http", "ip proto 6 or tcp port 80"),
        ("port http or https", "tcp port 80 or port 443"),
        ("port (http or 22)", "tcp port 80 or port 22"),
        ("port not http", "not tcp port 80"),
        ("portrange ssh-telnet", "tcp portrange 22-23"),
        ("portrange telnet-ssh", "tcp portrange 22-23"),
        ("portrange http-https", "portrange 80-443"),
        ("portrange tftp-http", "portrange 69-80"),
        ("udp portrange tftp-http", "udp portrange 69-80"),
        ("portrange 80-http", "portrange 80"),
        ("portrange http-80", "portrange 80"),
        ("udp portrange 80-http", "udp portrange 80"),
        ("portrange 20-ftp-data", "portrange 20"),
        // A `-` before a digit is part of a name too (#207).
        ("port pop-3", "tcp port 110"),
        ("port x11-0", "tcp port 6000"),
        ("port x11-7", "tcp port 6007"),
        ("portrange http-pop-3", "tcp portrange 80-110"),
        ("portrange 80-pop-3", "portrange 80-110"),
        ("portrange x11-1", "portrange 1-6000"),
        (r"portrange \80-90", "portrange 80-90"),
        // The numbers in a range are decimal, and a number alone is not.
        ("portrange 010-020", "portrange 10-20"),
        ("portrange 08-09", "portrange 8-9"),
        ("portrange 010", "portrange 8"),
        // Extensions to libpcap, which rejects these.
        ("portrange 0x50-0x5a", "portrange 80-90"),
        ("portrange 80 - 90", "portrange 80-90"),
        ("portrange 80 -90", "portrange 80-90"),
        ("portrange 80- 90", "portrange 80-90"),
        ("portrange 010 - 020", "portrange 10-20"),
        ("portrange http - https", "portrange http-https"),
        ("portrange 20 - ftp-data", "portrange 20"),
        ("portrange 1-2 or 3 - 4", "portrange 1-2 or portrange 3-4"),
        ("ip[10-2] = 64", "ip[10 - 2] = 64"),
        ("ip[010-2] = 64", "ip[6] = 64"),
        ("ip[8--2] = 0", "ip[10] = 0"),
        ("ip[8]-1-1 < 64", "ip[8] - 1 - 1 < 64"),
        ("tcp[tcpflags-1] = 0", "tcp[12] = 0"),
        ("tcp[tcpflags] & tcp-syn-1 != 0", "tcp[13] & 1 != 0"),
        ("len-14 > 100", "len - 14 > 100"),
        ("0x10-2 = len", "14 = len"),
        ("64-ip[8] = 3", "64 - ip[8] = 3"),
        ("len-14-ip[2:2] > 0", "len - 14 - ip[2:2] > 0"),
        ("ip[20-ip[0]] = 1", "ip[20 - ip[0]] = 1"),
        // With arithmetic and computed offsets (#169, #152), in libpcap 1.10.4.
        ("ether[len:1] = 0", "ether[len] = 0"),
        ("ether[len:2] = 0", "ether[(len):2] = 0"),
        ("ip[tcpflags:1] = ip[icmptype:1] + 1", "ip[13] = ip[0] + 1"),
        ("icmp6-echo = icmp6[icmp6type:1]", "128 = icmp6[0]"),
        ("port http or 2 = len", "tcp port 80 or 2 = len"),
        (
            "port http or len - 14 > 100",
            "tcp port 80 or len - 14 > 100",
        ),
        (
            "portrange 80-http or 90-https",
            "portrange 80 or portrange 90-443",
        ),
    ];
    let icmp6 = [
        ("len = icmp6-destinationunreach", "len = 1"),
        ("len = icmp6-packettoobig", "len = 2"),
        ("len = icmp6-timeexceeded", "len = 3"),
        ("len = icmp6-parameterproblem", "len = 4"),
        ("len = icmp6-echo", "len = 128"),
        ("len = icmp6-echoreply", "len = 129"),
        ("len = icmp6-multicastlistenerquery", "len = 130"),
        ("len = icmp6-multicastlistenerreportv1", "len = 131"),
        ("len = icmp6-multicastlistenerdone", "len = 132"),
        ("len = icmp6-routersolicit", "len = 133"),
        ("len = icmp6-routeradvert", "len = 134"),
        ("len = icmp6-neighborsolicit", "len = 135"),
        ("len = icmp6-neighboradvert", "len = 136"),
        ("len = icmp6-redirect", "len = 137"),
        ("len = icmp6-routerrenum", "len = 138"),
        ("len = icmp6-nodeinformationquery", "len = 139"),
        ("len = icmp6-nodeinformationresponse", "len = 140"),
        ("len = icmp6-ineighbordiscoverysolicit", "len = 141"),
        ("len = icmp6-ineighbordiscoveryadvert", "len = 142"),
        ("len = icmp6-multicastlistenerreportv2", "len = 143"),
        ("len = icmp6-homeagentdiscoveryrequest", "len = 144"),
        ("len = icmp6-homeagentdiscoveryreply", "len = 145"),
        ("len = icmp6-mobileprefixsolicit", "len = 146"),
        ("len = icmp6-mobileprefixadvert", "len = 147"),
        ("len = icmp6-certpathsolicit", "len = 148"),
        ("len = icmp6-certpathadvert", "len = 149"),
        ("len = icmp6-multicastrouteradvert", "len = 151"),
        ("len = icmp6-multicastroutersolicit", "len = 152"),
        ("len = icmp6-multicastrouterterm", "len = 153"),
    ];
    pairs.extend(icmp6);
    for (named, number) in pairs {
        for target in [Target::Classic, Target::Extended] {
            let [named, number] = [named, number].map(|f| {
                let prog = compile(f, LinkType::Ethernet, target);
                format!("{:?}", prog.unwrap_or_else(|e| panic!("{f:?}: {e}")))
            });
            assert_eq!(named, number);
        }
    }
}

/// Verdicts from libpcap 1.10.4 (#193).
#[test]
fn every_form_of_a_mac_address() {
    for (forms, colons) in [
        (
            &[
                "aa-bb-cc-dd-ee-ff",
                "aa.bb.cc.dd.ee.ff",
                "aabb.ccdd.eeff",
                "aabbccddeeff",
                "AABBCCDDEEFF",
            ][..],
            "aa:bb:cc:dd:ee:ff",
        ),
        (&["a-b-c-d-e-f"], "0a:0b:0c:0d:0e:0f"),
        (&["1.2.3.4.5.6", "1-2-3-4-5-6"], "01:02:03:04:05:06"),
        (
            &["00-11-22-33-44-55", "0011.2233.4455", "001122334455"],
            "00:11:22:33:44:55",
        ),
    ] {
        for form in forms {
            for qualifier in ["ether host", "ether src", "ether dst host"] {
                for target in [Target::Classic, Target::Extended] {
                    let [form, colons] = [form, colons].map(|mac| {
                        let f = format!("{qualifier} {mac}");
                        let prog = compile(&f, LinkType::Ethernet, target);
                        format!("{:?}", prog.unwrap_or_else(|e| panic!("{f:?}: {e}")))
                    });
                    assert_eq!(form, colons);
                }
            }
        }
    }
    for mac in [
        "000:11:22:33:44:55",
        "0aa:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:0ff",
        "aa:bb:cc:dd:ee:ff:00",
        "aa:bb-cc:dd-ee:ff",
        "aa-bb-cc-dd-ee",
        "aa-bb-cc-dd-ee-ff-11",
        "aabb-ccdd-eeff",
        "aabb:ccdd:eeff",
        "aab.ccdd.eeff",
        "aabbccddeef",
        "0xaabbccddee",
    ] {
        for qualifier in ["ether host", "ether src"] {
            let f = format!("{qualifier} {mac}");
            assert!(try_eth(&f).is_err(), "{f:?} must be rejected");
        }
    }
    // A MAC address in any form, and so neither a number nor an IP address.
    for f in [
        "host aabbccddeeff",
        "net 0001.0002.0003",
        "len = 123456789012",
        "portrange 00-11-22-33-44-55",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

/// Words with a `-` that are neither arithmetic nor a range (#207). libpcap
/// 1.10.4 rejects them too.
#[test]
fn ambiguous_or_broken_hyphens_are_rejected() {
    for f in [
        "portrange 80-",
        "portrange -90",
        "portrange 80--90",
        "portrange 80_90",
        "portrange pop-3",
        "portrange 1-2 or 3-4 > len",
        "port 80-90",
        "udp port pop-3",
        "ip[pop-3] = 0",
        "64-ip = 3",
        "64-pop3[8] = 3",
        "ip[1-2-3-4-5-6] = 0",
        // libpcap compiles this one, as `portrange 80-90`.
        "portrange 80-90-100",
    ] {
        assert!(try_eth(f).is_err(), "{f:?} must be rejected");
    }
}

#[test]
fn unknown_names_are_rejected() {
    for (f, why) in [
        ("udp port http", "the port is a tcp service, not udp"),
        ("sctp port http", "the port is a tcp service, not sctp"),
        ("tcp port tftp", "the port is a udp service, not tcp"),
        ("udp portrange ssh-telnet", "the port is a tcp service"),
        ("port nosuchservice", "unknown port 'nosuchservice'"),
        ("port HTTP", "unknown port 'HTTP'"),
        // Services and protocols are looked up separately.
        (r"port \tcp", "unknown port 'tcp'"),
        ("ip proto http", "unknown ip proto 'http'"),
        ("portrange ssh-nosuch", "unknown port 'nosuch'"),
        ("portrange ftp-data", "unknown port 'data'"),
        ("portrange ftp-data-22", "unknown port 'data-22'"),
        ("portrange http", "expected '-'"),
        (
            "portrange 80-",
            "expected a port number or service name, got end of filter",
        ),
        (
            "portrange 80--90",
            "expected a port number or service name, got '-'",
        ),
        ("http", "needs a qualifier"),
        ("tcp or http", "needs a qualifier"),
        ("host http", "expected an IP address"),
        ("tcp[tcpflags::1] = 2", ""),
        ("tcp[tcpflags:1:1] = 2", ""),
        ("len = icmp6-unreach", ""),
        ("len = icmp6-toobig", ""),
        ("len = icmp6-paramprob", ""),
        ("len = icmp6-multicastlistenerreport", ""),
    ] {
        let err = try_eth(f).expect_err(f).to_string();
        assert!(err.contains(why), "{f:?}: {err}");
    }
}
