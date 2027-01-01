//! eBPF codegen tests: verify instruction structure and bounds-check presence.
//!
//! These tests compile filters with `Target::Extended` and check that:
//! 1. Every program has a valid prologue and epilogue.
//! 2. Every packet read is preceded by a bounds-check `jgt_reg` instruction.
//! 3. Return values use XDP_PASS / XDP_DROP semantics.
//! 4. Logical combinators (AND, OR, NOT) produce non-empty programs.

use pktbaffle::ebpf::{
    Insn, BPF_ALU, BPF_ALU64, BPF_END, BPF_EXIT, BPF_H, BPF_JGT, BPF_JMP, BPF_JNE, BPF_K, BPF_LDX,
    BPF_MEM, BPF_MOV, BPF_TO_BE, BPF_W, BPF_X, R1, R2, R3, R4, R5, R6, XDP_DROP, XDP_PASS,
};
use pktbaffle::{compile, compile_with_netmask, LinkType, Target};

fn ebpf_eth(filter: &str) -> Vec<Insn> {
    compile(filter, LinkType::Ethernet, Target::Extended)
        .unwrap_or_else(|e| panic!("ebpf compile({filter:?}): {e}"))
        .as_extended()
        .expect("expected Extended program")
        .instructions()
        .to_vec()
}

fn ebpf_compile_err(filter: &str, link: LinkType) -> bool {
    compile(filter, link, Target::Extended).is_err()
}

// ── Prologue / epilogue structure ─────────────────────────────────────────────

// Every eBPF program must begin with two LDX_W instructions that load
// xdp_md->data and xdp_md->data_end from the context (R1).
#[test]
fn prologue_loads_data_and_data_end() {
    let prog = ebpf_eth("tcp");
    assert!(prog.len() >= 4, "program too short");

    let ldx_w_code = BPF_LDX | BPF_MEM | BPF_W;

    // insns[0]: r2 = *(u32 *)(r1 + 0)   — data
    assert_eq!(prog[0].code, ldx_w_code, "insns[0] must be LDX_W");
    assert_eq!(prog[0].dst(), R2);
    assert_eq!(prog[0].src(), R1);
    assert_eq!(prog[0].off, 0);

    // insns[1]: r3 = *(u32 *)(r1 + 4)   — data_end
    assert_eq!(prog[1].code, ldx_w_code, "insns[1] must be LDX_W");
    assert_eq!(prog[1].dst(), R3);
    assert_eq!(prog[1].src(), R1);
    assert_eq!(prog[1].off, 4);
}

// The last four instructions must be: mov r0=XDP_PASS, exit, mov r0=XDP_DROP, exit.
#[test]
fn epilogue_has_pass_and_drop_blocks() {
    let prog = ebpf_eth("tcp");
    let n = prog.len();
    assert!(n >= 4);

    let mov_k = BPF_ALU64 | BPF_MOV | BPF_K;
    let exit = BPF_JMP | BPF_EXIT;

    assert_eq!(prog[n - 4].code, mov_k, "n-4 must be MOV64_IMM (XDP_PASS)");
    assert_eq!(prog[n - 4].imm, XDP_PASS);
    assert_eq!(prog[n - 3].code, exit, "n-3 must be EXIT");
    assert_eq!(prog[n - 2].code, mov_k, "n-2 must be MOV64_IMM (XDP_DROP)");
    assert_eq!(prog[n - 2].imm, XDP_DROP);
    assert_eq!(prog[n - 1].code, exit, "n-1 must be EXIT");
}

// ── Bounds checks ──────────────────────────────────────────────────────────────

fn count_bounds_checks(prog: &[Insn]) -> usize {
    let jgt_reg = BPF_JMP | BPF_JGT | BPF_X;
    prog.iter()
        .filter(|i| i.code == jgt_reg && i.src() == R3)
        .count()
}

// Each filter compiles to at least this many instructions and bounds checks.
// The prologue is 2 instructions and the epilogue 4.
#[test]
fn programs_have_a_body_and_bounds_checks() {
    use LinkType::{Ethernet, LinuxSll, RawIp};
    for (link, filter, min_len, min_checks) in [
        // Protocols
        (Ethernet, "tcp", 5, 1),
        (Ethernet, "udp", 5, 0),
        (Ethernet, "icmp", 5, 0),
        (Ethernet, "arp", 5, 0),
        (Ethernet, "ip", 5, 0),
        (Ethernet, "ip6", 5, 0),
        // Ports
        (Ethernet, "port 80", 7, 0),
        (Ethernet, "tcp port 80", 7, 2),
        (Ethernet, "tcp port 443", 7, 0),
        (Ethernet, "udp port 53", 7, 0),
        (Ethernet, "portrange 1024-65535", 7, 0),
        // Hosts and networks
        (Ethernet, "host 1.2.3.4", 5, 0),
        (Ethernet, "host 192.168.1.1", 5, 1),
        (Ethernet, "src host 10.0.0.1", 5, 0),
        (Ethernet, "dst host 10.0.0.2", 5, 0),
        (Ethernet, "net 10.0.0.0/8", 5, 0),
        (Ethernet, "ether host aa:bb:cc:dd:ee:ff", 5, 2),
        // Encapsulation
        (Ethernet, "vlan 100", 5, 2),
        (Ethernet, "mpls", 5, 0),
        // Length: no packet read, so no bounds check is required
        (Ethernet, "less 64", 7, 0),
        (Ethernet, "greater 1500", 7, 0),
        (Ethernet, "len = 60", 7, 0),
        (Ethernet, "len != 60", 7, 0),
        (Ethernet, "len > 1000", 7, 0),
        (Ethernet, "len >= 1000", 7, 0),
        (Ethernet, "len < 64", 7, 0),
        (Ethernet, "len <= 64", 7, 0),
        // Byte access, broadcast and multicast
        (Ethernet, "tcp[13] & 0x02 != 0", 7, 1),
        (Ethernet, "ether multicast", 5, 1),
        (Ethernet, "ip broadcast", 5, 0),
        (Ethernet, "ip multicast", 5, 0),
        (Ethernet, "ip6 multicast", 5, 0),
        // Logical combinators
        (Ethernet, "tcp and port 80", 7, 0),
        (Ethernet, "tcp or udp", 7, 0),
        (Ethernet, "not arp", 5, 0),
        (Ethernet, "(tcp or udp) and port 53", 9, 0),
        // IPv6 with ports (issue #12)
        (Ethernet, "ip6 and tcp port 80", 9, 2),
        (Ethernet, "ip6 and udp port 53", 9, 0),
        (Ethernet, "ip6 and port 80", 9, 0),
        (Ethernet, "ip6 and portrange 1024-65535", 9, 0),
        // Other link types
        (RawIp, "host 192.168.1.1", 5, 1),
        (LinuxSll, "tcp port 443", 7, 0),
    ] {
        let prog = compile_with_netmask(filter, link, Target::Extended, [255, 255, 255, 0].into())
            .unwrap_or_else(|e| panic!("ebpf compile({filter:?}, {link:?}): {e}"));
        let prog = prog.as_extended().unwrap().instructions();
        let (len, checks) = (prog.len(), count_bounds_checks(prog));
        assert!(
            len >= min_len,
            "{filter} on {link:?}: only {len} instructions"
        );
        assert!(
            checks >= min_checks,
            "{filter} on {link:?}: only {checks} bounds checks"
        );
    }
}

// Length comparison accesses no packet bytes; only computes data_end - data.
#[test]
fn len_filter_no_packet_bounds_check() {
    let prog = ebpf_eth("less 64");
    // No LDX-based bounds check needed (arithmetic only).
    assert_eq!(count_bounds_checks(&prog), 0);
}

// ── Error cases ────────────────────────────────────────────────────────────────

#[test]
fn rawip_ether_host_is_error() {
    assert!(ebpf_compile_err(
        "ether host aa:bb:cc:dd:ee:ff",
        LinkType::RawIp
    ));
}

// ── to_le_bytes encoding ──────────────────────────────────────────────────────

#[test]
fn to_le_bytes_length_matches_instruction_count() {
    let prog = compile("tcp port 80", LinkType::Ethernet, Target::Extended).unwrap();
    assert_eq!(prog.to_le_bytes().len(), prog.len() * 8);
}

// ── Capabilities ──────────────────────────────────────────────────────────────

/// The table in `docs/usage.md` of filters that need CAP_PERFMON to load is right (#216).
/// The verifier (checked on Linux 6.18) wants it for two instructions: adding a
/// register to a packet pointer, and subtracting one packet pointer from another.
#[test]
fn cap_perfmon_table_is_right() {
    let rows = include_str!("../docs/usage.md")
        .lines()
        .skip_while(|l| *l != "| Filters | `CAP_PERFMON` | Examples |")
        .skip(2)
        .take_while(|l| l.starts_with('|'));
    let mut counts = [0; 2];
    for row in rows {
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        let expected = match cells[2] {
            "needed" => true,
            "not needed" => false,
            other => panic!("{other:?} in {row}"),
        };
        // The examples are the text between backticks.
        for filter in cells[3].split('`').skip(1).step_by(2) {
            let needs_perfmon = ebpf_eth(filter)
                .iter()
                .any(|i| [Insn::add64_reg(R5, R6), Insn::sub64_reg(R4, R2)].contains(i));
            assert_eq!(needs_perfmon, expected, "{filter}");
            counts[expected as usize] += 1;
        }
    }
    // Guards against the extraction silently finding nothing.
    assert!(counts.iter().all(|&n| n > 5), "{counts:?}");
}

// ── Target enum distinguishes programs ────────────────────────────────────────

#[test]
fn classic_program_has_no_extended() {
    let prog = compile("tcp", LinkType::Ethernet, Target::Classic).unwrap();
    assert!(prog.as_classic().is_some());
    assert!(prog.as_extended().is_none());
}

#[test]
fn extended_program_has_no_classic() {
    let prog = compile("tcp", LinkType::Ethernet, Target::Extended).unwrap();
    assert!(prog.as_extended().is_some());
    assert!(prog.as_classic().is_none());
}

// ── IPv6 dual-stack port filters (issue #12) ──────────────────────────────────

// tcp port 80 must reference the IPv6 ethertype (0x86dd) somewhere in its
// instruction stream, proving that an IPv6 path is generated.
#[test]
fn tcp_port_has_ipv6_path() {
    let prog = ebpf_eth("tcp port 80");
    let has_ipv6 = prog.iter().any(|i| i.imm == 0x86dd);
    assert!(
        has_ipv6,
        "tcp port 80 must include an IPv6 path (no imm == 0x86dd found)"
    );
}

// udp port 53 must also carry an IPv6 path.
#[test]
fn udp_port_has_ipv6_path() {
    let prog = ebpf_eth("udp port 53");
    let has_ipv6 = prog.iter().any(|i| i.imm == 0x86dd);
    assert!(
        has_ipv6,
        "udp port 53 must include an IPv6 path (no imm == 0x86dd found)"
    );
}

// ip6 and tcp port 80 must NOT contain a JNE-imm(0x0800) instruction.
// Such an instruction forces ethertype == IPv4, contradicting the outer ip6 guard
// and making the filter drop every IPv6 packet.
#[test]
fn ip6_and_tcp_port_no_ipv4_guard() {
    let jne_k = BPF_JMP | BPF_JNE | BPF_K;
    let prog = ebpf_eth("ip6 and tcp port 80");
    let bad = prog
        .iter()
        .filter(|i| i.code == jne_k && i.imm == 0x0800)
        .count();
    assert_eq!(
        bad, 0,
        "ip6 and tcp port 80 must not emit jne 0x0800; found {bad} such instruction(s)"
    );
}

// ip6 and udp port 53 — same invariant.
#[test]
fn ip6_and_udp_port_no_ipv4_guard() {
    let jne_k = BPF_JMP | BPF_JNE | BPF_K;
    let prog = ebpf_eth("ip6 and udp port 53");
    let bad = prog
        .iter()
        .filter(|i| i.code == jne_k && i.imm == 0x0800)
        .count();
    assert_eq!(
        bad, 0,
        "ip6 and udp port 53 must not emit jne 0x0800; found {bad} such instruction(s)"
    );
}

// ip6 and portrange 1024-65535 — same invariant.
#[test]
fn ip6_and_portrange_no_ipv4_guard() {
    let jne_k = BPF_JMP | BPF_JNE | BPF_K;
    let prog = ebpf_eth("ip6 and portrange 1024-65535");
    let bad = prog
        .iter()
        .filter(|i| i.code == jne_k && i.imm == 0x0800)
        .count();
    assert_eq!(
        bad, 0,
        "ip6 and portrange must not emit jne 0x0800; found {bad} such instruction(s)"
    );
}

// ── Byte order of multi-byte loads (issue #129) ───────────────────────────────

// `LDX MEM` reads in host byte order, but every packet field is compared with a
// network-order constant, so each 16/32-bit load of packet data must be followed
// directly by a `BPF_END` to-BE of the same width. (Execution-based coverage
// lives in `ebpf_exec.rs`; this guards every codegen path, incl. link types the
// corpus there does not run.) The prologue's ctx loads (base R1) are host-order
// pointers and must NOT be swapped.
#[test]
fn multibyte_packet_loads_are_followed_by_byte_swap() {
    let filters = [
        "tcp",
        "udp",
        "ip",
        "ip6",
        "arp",
        "port 80",
        "src portrange 1000-2000",
        "tcp dst port 443",
        "ip6 and tcp port 80",
        "host 10.0.0.1",
        "src or dst host 10.0.0.1",
        "net 10.0.0.0/8",
        "host 2001:db8::1",
        "net 2001:db8::/33",
        "ether host 11:22:33:44:55:66",
        "ip broadcast",
        "ip multicast",
        "vlan 100",
        "mpls 100",
        "pppoes 7",
        "ip[2:2] = 40",
        "ip[12:4] = 5",
        "ether[12:2] = 0x0800",
        "tcp[0:2] = 1234",
        "tcp[4:4] = 1",
        "udp[2:2] = 53",
    ];
    let mut checked = 0;
    for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for filter in filters {
            // Some filters are rejected on some link types (e.g. ether host on RawIp).
            let netmask = [255, 255, 255, 0].into();
            let Ok(prog) = compile_with_netmask(filter, link, Target::Extended, netmask) else {
                continue;
            };
            let prog = prog.as_extended().unwrap().instructions();
            for (i, insn) in prog.iter().enumerate() {
                let size = insn.code & 0x18;
                let is_wide_ldx = insn.code & 0x07 == BPF_LDX && (size == BPF_H || size == BPF_W);
                if !is_wide_ldx || insn.src() == R1 {
                    continue;
                }
                let want = if size == BPF_H { 16 } else { 32 };
                let next = prog[i + 1];
                assert_eq!(
                    (next.code, next.dst(), next.imm),
                    (BPF_ALU | BPF_END | BPF_TO_BE, insn.dst(), want),
                    "{filter:?} on {link:?}: insn {i} is a {want}-bit packet load not followed by be{want}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 100, "only {checked} wide loads inspected");
}

#[test]
fn prologue_ctx_loads_are_not_byte_swapped() {
    let prog = ebpf_eth("tcp");
    assert_ne!(prog[2].code, BPF_ALU | BPF_END | BPF_TO_BE);
}

#[test]
fn byte_swap_encoding() {
    // BPF_ALU | BPF_END | BPF_TO_BE == 0xdc; imm is the width in bits.
    assert_eq!(
        Insn::be16(R4).to_le_bytes(),
        [0xdc, 0x04, 0, 0, 16, 0, 0, 0]
    );
    assert_eq!(
        Insn::be32(R4).to_le_bytes(),
        [0xdc, 0x04, 0, 0, 32, 0, 0, 0]
    );
}
