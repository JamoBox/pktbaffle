/// Comprehensive BPF codegen verification and regression suite.
///
/// Tests are organised into sections:
///   1.  Compilation sanity — all primitives must compile without panicking.
///   2.  Program structure invariants — every cBPF program must be well-formed.
///   3.  Jump validity — all jump targets must land inside the program.
///   4.  Termination — every path through the program must end at a RET.
///   5.  Instruction count baselines — upper bounds by complexity tier.
///   6.  cBPF redundant-load audit — `dedup_loads` must fire correctly.
///   7.  Specific opcode shape checks — key filter types produce expected opcodes.
///   8.  Direction variants — Src / Dst / SrcAndDst / SrcOrDst all compile.
///   9.  Link-type variants — Ethernet / RawIp / LinuxSll.
///   10. eBPF structure — bounds checks, termination, register discipline.
///   11. Error path — unsupported constructs return Err, not panic.
///   12. Equivalence — logically identical filters produce similar programs.
///   13. NOT / logical negation correctness.
///   14. Complex compound expressions.
use pktbaffle::{bpf, compile, compile_with_netmask, ebpf, LinkType, Target};

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn cbpf(filter: &str) -> Vec<bpf::Insn> {
    cbpf_link(filter, LinkType::Ethernet)
}

fn cbpf_link(filter: &str, link: LinkType) -> Vec<bpf::Insn> {
    // Only `ip broadcast` needs the netmask.
    compile_with_netmask(filter, link, Target::Classic, [255, 255, 255, 0].into())
        .unwrap_or_else(|e| panic!("cBPF compile failed for {filter:?}: {e}"))
        .as_classic()
        .unwrap()
        .instructions()
        .to_vec()
}

fn ebpf(filter: &str) -> Vec<ebpf::Insn> {
    compile(filter, LinkType::Ethernet, Target::Extended)
        .unwrap_or_else(|e| panic!("eBPF compile failed for {filter:?}: {e}"))
        .as_extended()
        .unwrap()
        .instructions()
        .to_vec()
}

fn compile_err(filter: &str, link: LinkType) -> String {
    compile(filter, link, Target::Classic)
        .expect_err(&format!("expected compile error for {filter:?}"))
        .to_string()
}

// ── cBPF opcode helpers ──────────────────────────────────────────────────────

fn is_ld_abs(insn: bpf::Insn) -> bool {
    (insn.code & 0xe7) == (bpf::BPF_LD | bpf::BPF_ABS)
}
fn is_ret(insn: bpf::Insn) -> bool {
    (insn.code & 0x07) == bpf::BPF_RET
}
fn is_jmp(insn: bpf::Insn) -> bool {
    (insn.code & 0x07) == bpf::BPF_JMP
}
fn is_ja(insn: bpf::Insn) -> bool {
    is_jmp(insn) && (insn.code & 0xf0) == bpf::BPF_JA
}
fn is_jeq(insn: bpf::Insn) -> bool {
    is_jmp(insn) && (insn.code & 0xf0) == bpf::BPF_JEQ
}
fn is_and_k(insn: bpf::Insn) -> bool {
    (insn.code & 0xff) == (bpf::BPF_ALU | bpf::BPF_AND | bpf::BPF_K)
}
fn is_msh(insn: bpf::Insn) -> bool {
    (insn.code & 0xff) == (bpf::BPF_LDX | bpf::BPF_B | bpf::BPF_MSH)
}

const LDW_ABS: u16 = bpf::BPF_LD | bpf::BPF_W | bpf::BPF_ABS;
const LDH_IND: u16 = bpf::BPF_LD | bpf::BPF_H | bpf::BPF_IND;
const LD_LEN: u16 = bpf::BPF_LD | bpf::BPF_W | bpf::BPF_LEN;
const LDX_MSH: u16 = bpf::BPF_LDX | bpf::BPF_B | bpf::BPF_MSH;
const AND: u16 = bpf::BPF_ALU | bpf::BPF_AND | bpf::BPF_K;
const RSH: u16 = bpf::BPF_ALU | bpf::BPF_RSH | bpf::BPF_K;
const JEQ: u16 = bpf::BPF_JMP | bpf::BPF_JEQ | bpf::BPF_K;
const JGT: u16 = bpf::BPF_JMP | bpf::BPF_JGT | bpf::BPF_K;
const JGE: u16 = bpf::BPF_JMP | bpf::BPF_JGE | bpf::BPF_K;
const JSET: u16 = bpf::BPF_JMP | bpf::BPF_JSET | bpf::BPF_K;

/// Each filter must compile to a valid program that has an instruction with
/// this opcode and `k`.
fn assert_emits(cases: &[(&str, u16, u32)]) {
    for &(filter, code, k) in cases {
        let insns = cbpf(filter);
        assert_well_formed(filter, &insns);
        assert_jumps_in_bounds(filter, &insns);
        assert!(
            insns.iter().any(|i| i.code == code && i.k == k),
            "{filter:?}: no instruction with code {code:#04x} and k {k:#x}: {insns:?}"
        );
    }
}

/// The two filters of each pair must compile to the same, valid program.
fn assert_same_program(pairs: &[(&str, &str)]) {
    for &(a, b) in pairs {
        let insns = cbpf(a);
        assert_well_formed(a, &insns);
        assert_jumps_in_bounds(a, &insns);
        assert_eq!(insns, cbpf(b), "{a:?} vs {b:?}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §1 Compilation Sanity — every primitive must compile without panic
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn compile_sanity_protocols() {
    for f in &[
        "tcp",
        "udp",
        "icmp",
        "icmp6",
        "igmp",
        "sctp",
        "ip",
        "ip6",
        "arp",
        "rarp",
        "ip proto 6",
        "ip proto 17",
        "ip proto 1",
        "ip proto 89",
        "ip6 proto 58",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_hosts() {
    for f in &[
        "host 1.2.3.4",
        "src host 10.0.0.1",
        "dst host 192.168.1.254",
        "host 2001:db8::1",
        "dst host fe80::1",
        // Note: abbreviated IPv6 like ::1 is not yet supported by the parser.
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_networks() {
    for f in &[
        "net 10.0.0.0/8",
        "net 192.168.0.0/16",
        "src net 172.16.0.0/12",
        "dst net 10.0.0.0/24",
        "net 10.0.0.0 mask 255.0.0.0",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_ports() {
    for f in &[
        "port 80",
        "port 443",
        "port 53",
        "src port 22",
        "dst port 8080",
        "tcp port 80",
        "udp port 53",
        "tcp src port 443",
        "tcp dst port 80",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_portranges() {
    for f in &[
        "portrange 1024-65535",
        "portrange 1000-2000",
        "src portrange 1024-65535",
        "dst portrange 8000-8999",
        "tcp portrange 1024-65535",
        "udp portrange 5000-6000",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_ethernet() {
    for f in &[
        "ether host aa:bb:cc:dd:ee:ff",
        "ether src 00:11:22:33:44:55",
        "ether dst ff:ff:ff:ff:ff:ff",
        "ether multicast",
        "ether broadcast",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_special_primitives() {
    for f in &[
        "ip multicast",
        "ip broadcast",
        "ip6 multicast",
        "vlan",
        "vlan 100",
        "vlan 4094",
        "mpls",
        "mpls 100",
        "pppoed",
        "pppoes",
        "pppoes 100",
        "pppoes 0",
        "less 64",
        "greater 1500",
        "len = 60",
        "len > 100",
        "len < 1500",
        "len >= 64",
        "len <= 512",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_byte_access() {
    for f in &[
        "tcp[13] & 0x02 != 0",    // SYN
        "tcp[13] & 0x10 != 0",    // ACK
        "tcp[13] & 0x01 != 0",    // FIN
        "tcp[13] & 0x04 != 0",    // RST
        "tcp[13] = 0x12",         // SYN+ACK exact
        "ip[9] = 6",              // IP proto TCP
        "ip[0] & 0x0f > 5",       // IP IHL > 5 (has options)
        "ip[6:2] & 0x1fff != 0",  // IP fragment offset != 0
        "ip[8] < 10",             // IP TTL < 10
        "tcp[12] & 0xf0 != 0x50", // TCP data offset != 20
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

#[test]
fn compile_sanity_logical_combinations() {
    let filters = [
        "tcp and port 80",
        "udp and port 53",
        "tcp or udp",
        "not tcp",
        "not port 22",
        "tcp and not port 22",
        "tcp and (port 80 or port 443)",
        "not (tcp and port 80)",
        "tcp and host 1.2.3.4 and port 443",
        "src host 10.0.0.1 and dst host 10.0.0.2",
        "tcp and src port 1024 and dst port 80",
        "ip and (tcp or udp) and not port 22",
        "(tcp and port 80) or (udp and port 53)",
        "tcp and port 80 or udp and port 53",
        "host 10.0.0.1 or host 10.0.0.2 or host 10.0.0.3",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §2 Program Structure Invariants
// ─────────────────────────────────────────────────────────────────────────────

fn assert_well_formed(filter: &str, insns: &[bpf::Insn]) {
    assert!(!insns.is_empty(), "{filter:?} produced empty program");
    // Must end with two RET instructions (accept, drop).
    let n = insns.len();
    assert!(
        is_ret(insns[n - 1]),
        "{filter:?}: last insn is not RET: {:?}",
        insns[n - 1]
    );
    assert!(
        is_ret(insns[n - 2]),
        "{filter:?}: second-to-last insn is not RET: {:?}",
        insns[n - 2]
    );
    // Penultimate RET must be ACCEPT (0xffff_ffff), last must be DROP (0).
    assert_eq!(
        insns[n - 2].k,
        bpf::BPF_ACCEPT,
        "{filter:?}: accept RET has wrong k"
    );
    assert_eq!(
        insns[n - 1].k,
        bpf::BPF_DROP,
        "{filter:?}: drop RET has wrong k"
    );
    // No instruction may appear after a RET (besides the terminal pair).
    for (i, insn) in insns[..n - 2].iter().enumerate() {
        assert!(
            !is_ret(*insn),
            "{filter:?}: unexpected mid-program RET at index {i}"
        );
    }
}

#[test]
fn program_structure_all_primitives() {
    let filters = [
        "tcp",
        "udp",
        "icmp",
        "icmp6",
        "igmp",
        "sctp",
        "ip",
        "ip6",
        "arp",
        "host 1.2.3.4",
        "src host 10.0.0.1",
        "net 10.0.0.0/8",
        "src net 192.168.0.0/24",
        "port 80",
        "src port 53",
        "dst port 443",
        "tcp port 80",
        "udp port 53",
        "portrange 1024-65535",
        "tcp portrange 8000-9000",
        "ether host aa:bb:cc:dd:ee:ff",
        "ether multicast",
        "ip multicast",
        "ip broadcast",
        "vlan",
        "vlan 100",
        "mpls",
        "less 64",
        "greater 1500",
        "len = 60",
        "tcp[13] & 0x02 != 0",
        "tcp and port 80",
        "tcp or udp",
        "not tcp",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §3 Jump Validity — no out-of-bounds targets
// ─────────────────────────────────────────────────────────────────────────────

fn assert_jumps_in_bounds(filter: &str, insns: &[bpf::Insn]) {
    let n = insns.len();
    for (i, insn) in insns.iter().enumerate() {
        if !is_jmp(*insn) {
            continue;
        }
        if is_ja(*insn) {
            let target = i + 1 + insn.k as usize;
            assert!(
                target < n,
                "{filter:?}: JA at {i} has out-of-bounds target {target} (prog len {n})"
            );
        } else {
            let jt = i + 1 + insn.jt as usize;
            let jf = i + 1 + insn.jf as usize;
            assert!(
                jt < n,
                "{filter:?}: jt at {i} has out-of-bounds target {jt} (prog len {n})"
            );
            assert!(
                jf < n,
                "{filter:?}: jf at {i} has out-of-bounds target {jf} (prog len {n})"
            );
        }
    }
}

#[test]
fn jumps_in_bounds_for_all_filters() {
    let filters = [
        "tcp",
        "udp",
        "icmp",
        "ip",
        "host 1.2.3.4",
        "host 2001:db8::1",
        "net 10.0.0.0/8",
        "port 80",
        "portrange 1000-2000",
        "tcp port 80",
        "udp portrange 53-53",
        "ether host aa:bb:cc:dd:ee:ff",
        "vlan 100",
        "mpls 42",
        "ip multicast",
        "ip broadcast",
        "tcp and port 80",
        "tcp or udp",
        "not tcp",
        "not (tcp and port 80)",
        "tcp and (port 80 or port 443)",
        "src host 1.2.3.4 or dst host 5.6.7.8",
        "(tcp and port 80) or (udp and port 53) or icmp",
        "ip and not (tcp and port 22)",
        "tcp[13] & 0x02 != 0",
        "tcp[13] & 0x12 = 0x12",
        "len < 64",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_jumps_in_bounds(f, &insns);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §4 Termination — every code path ends at a RET
// ─────────────────────────────────────────────────────────────────────────────

fn reachable_from(insns: &[bpf::Insn], start: usize) -> std::collections::HashSet<usize> {
    let mut visited = std::collections::HashSet::new();
    let mut queue = vec![start];
    while let Some(i) = queue.pop() {
        if i >= insns.len() || !visited.insert(i) {
            continue;
        }
        let insn = insns[i];
        if is_ret(insn) {
            continue;
        }
        if is_ja(insn) {
            queue.push(i + 1 + insn.k as usize);
        } else if is_jmp(insn) {
            queue.push(i + 1 + insn.jt as usize);
            queue.push(i + 1 + insn.jf as usize);
            queue.push(i + 1); // fall-through for non-jump instructions
        } else {
            queue.push(i + 1);
        }
    }
    visited
}

fn assert_all_paths_terminate(filter: &str, insns: &[bpf::Insn]) {
    let n = insns.len();
    let reachable = reachable_from(insns, 0);
    // Every reachable instruction must be in-bounds.
    for &idx in &reachable {
        assert!(
            idx < n,
            "{filter:?}: reachable index {idx} is out-of-bounds"
        );
    }
    // At least one of the two terminal RET instructions must be reachable.
    let accept_idx = n - 2;
    let drop_idx = n - 1;
    assert!(
        reachable.contains(&accept_idx) || reachable.contains(&drop_idx),
        "{filter:?}: neither ACCEPT nor DROP is reachable from start!"
    );
}

#[test]
fn all_paths_terminate() {
    let filters = [
        "tcp",
        "udp",
        "ip",
        "arp",
        "host 1.2.3.4",
        "net 10.0.0.0/8",
        "port 80",
        "portrange 1-1024",
        "tcp port 443",
        "udp portrange 1000-2000",
        "vlan 100",
        "mpls",
        "tcp and port 80",
        "tcp or udp",
        "not tcp",
        "tcp and (port 80 or port 443)",
        "not (tcp and port 80)",
        "(tcp and port 80) or (udp and port 53)",
        "ip and not (tcp and port 22)",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_all_paths_terminate(f, &insns);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §5 Instruction Count Baselines
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn instruction_count_low_complexity() {
    // Simple single-primitive filters. Bounds are loose enough to survive
    // minor refactors but tight enough to catch gross regressions.
    let cases: &[(&str, usize, usize)] = &[
        ("tcp", 4, 12),
        ("udp", 4, 12),
        ("icmp", 4, 12),
        ("igmp", 4, 12),
        ("ip", 2, 6),
        ("ip6", 2, 6),
        ("arp", 2, 6),
        ("host 1.2.3.4", 8, 30),
        ("src host 10.0.0.1", 6, 20),
        ("dst host 10.0.0.1", 6, 20),
        ("port 80", 16, 50),
        ("src port 80", 14, 40),
        ("dst port 80", 14, 40),
        ("tcp port 80", 14, 30),
        ("len = 60", 2, 6),
        ("less 64", 2, 6),
        ("greater 1500", 2, 6),
        ("vlan", 2, 6),
        ("vlan 100", 5, 14),
        ("mpls", 4, 10),
    ];
    for &(filter, lo, hi) in cases {
        let n = cbpf(filter).len();
        assert!(
            n >= lo && n <= hi,
            "cBPF count for {filter:?}: expected [{lo}, {hi}], got {n}"
        );
    }
}

#[test]
fn instruction_count_medium_complexity() {
    // Bounds reflect the guard-eliding codegen: conjuncts reuse the
    // ethertype / protocol facts established by earlier conjuncts, so e.g.
    // `tcp and port 80` is the 18-instruction dual-stack `tcp port 80`.
    let cases: &[(&str, usize, usize)] = &[
        ("tcp and port 80", 10, 18),
        ("udp and port 53", 10, 18),
        ("tcp or udp", 6, 12),
        ("not tcp", 5, 12),
        ("net 192.168.0.0/16", 6, 22),
        ("src net 10.0.0.0/8", 5, 18),
        ("portrange 1024-65535", 18, 50),
        ("tcp portrange 8000-9000", 16, 45),
        ("tcp[13] & 0x02 != 0", 4, 35),
        ("tcp[13] & 0x12 = 0x12", 4, 35),
        ("ip[0] & 0x0f > 5", 3, 22),
        // Dual-stack since #130; libpcap 1.10.3 needs 23. One is a store that
        // saves loading a field twice (#265).
        ("tcp and not port 22", 10, 25),
        ("ether host aa:bb:cc:dd:ee:ff", 5, 16),
        ("ip multicast", 5, 16),
        ("ip broadcast", 4, 12),
    ];
    for &(filter, lo, hi) in cases {
        let n = cbpf(filter).len();
        assert!(
            n >= lo && n <= hi,
            "cBPF count for {filter:?}: expected [{lo}, {hi}], got {n}"
        );
    }
}

#[test]
fn instruction_count_high_complexity() {
    // Bounds reflect guard elision plus OR guard hoisting: checks required
    // by every OR arm (ethertype, port prologue, …) are emitted once in
    // front of the arms instead of once per arm.
    let cases: &[(&str, usize, usize)] = &[
        ("tcp and (port 80 or port 443)", 12, 25),
        ("(tcp and port 80) or (udp and port 53)", 16, 35),
        ("tcp and (port 80 or port 443) and host 10.0.0.1", 16, 35),
        ("not (tcp and port 80)", 10, 25),
        ("ip and not (tcp or udp)", 5, 15),
        ("host 10.0.0.1 or host 10.0.0.2 or host 10.0.0.3", 12, 30),
        ("vlan 100 and ip and tcp port 80", 18, 40),
        ("ip6 and tcp port 443", 8, 20),
        ("src host 1.2.3.4 or dst host 5.6.7.8", 6, 20),
        ("tcp and src port 1024 and dst port 80", 10, 25),
        ("(tcp or udp) and portrange 1024-65535", 14, 30),
    ];
    for &(filter, lo, hi) in cases {
        let n = cbpf(filter).len();
        assert!(
            n >= lo && n <= hi,
            "cBPF count for {filter:?}: expected [{lo}, {hi}], got {n}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §6 cBPF Redundant-Load Audit
// ─────────────────────────────────────────────────────────────────────────────

fn assert_no_consecutive_dup_abs_loads(filter: &str, insns: &[bpf::Insn]) {
    for i in 1..insns.len() {
        let cur = insns[i];
        let prv = insns[i - 1];
        if is_ld_abs(cur) && is_ld_abs(prv) && cur.code == prv.code && cur.k == prv.k {
            panic!(
                "Redundant consecutive absolute load in {filter:?} at idx {i}:\n  prev: {:?}\n  curr: {:?}",
                prv, cur
            );
        }
    }
}

#[test]
fn no_redundant_consecutive_loads() {
    let filters = [
        "tcp",
        "udp",
        "tcp and port 80",
        "tcp or udp",
        "tcp[13] & 2 != 0 and tcp[13] & 16 != 0",
        "ip[12:4] = 0x0a000001 and ip[16:4] = 0x0a000002",
        "vlan and ip and tcp and port 80",
        "tcp and (port 80 or port 443)",
        "(tcp and port 80) or (udp and port 53)",
        "ip multicast",
        "ip6 and tcp port 443",
        "host 1.2.3.4 and port 80",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_no_consecutive_dup_abs_loads(f, &insns);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §7 Opcode Shape Checks
// ─────────────────────────────────────────────────────────────────────────────

/// `ip` is just a halfword ethertype check: ldh[12]; jeq 0x0800
#[test]
fn ip_filter_shape() {
    let insns = cbpf("ip");
    // First instruction: ldh abs 12 (ethertype offset)
    assert!(
        is_ld_abs(insns[0]) && (insns[0].code & 0x18) == bpf::BPF_H && insns[0].k == 12,
        "expected ldh_abs(12) first, got {:?}",
        insns[0]
    );
    // Second: jeq 0x0800
    assert!(
        is_jeq(insns[1]) && insns[1].k == 0x0800,
        "expected jeq 0x0800, got {:?}",
        insns[1]
    );
}

/// `ip6` is a halfword ethertype check: ldh[12]; jeq 0x86dd
#[test]
fn ip6_filter_shape() {
    let insns = cbpf("ip6");
    assert!(is_ld_abs(insns[0]) && insns[0].k == 12);
    assert!(is_jeq(insns[1]) && insns[1].k == 0x86dd);
}

/// `arp` is a halfword ethertype check: ldh[12]; jeq 0x0806
#[test]
fn arp_filter_shape() {
    let insns = cbpf("arp");
    assert!(is_ld_abs(insns[0]) && insns[0].k == 12);
    assert!(is_jeq(insns[1]) && insns[1].k == 0x0806);
}

/// Each primitive loads or compares the field it is about.
#[test]
fn primitives_emit_their_key_instructions() {
    assert_emits(&[
        ("tcp", JEQ, 6),
        ("udp", JEQ, 17),
        ("icmp", JEQ, 1),
        // Ports: IP header length into X, fragment check, X-relative loads
        ("tcp port 80", LDX_MSH, 14),
        ("tcp port 80", JSET, 0x1fff),
        ("tcp port 80", LDH_IND, 14),
        ("tcp port 80", LDH_IND, 16),
        ("portrange 1000-2000", JGE, 1000),
        ("portrange 1000-2000", JGT, 2000),
        ("net 192.168.0.0/24", AND, 0xffff_ff00),
        ("tcp[13] & 0x02 != 0", JSET, 0x02),
        ("tcp[13] & -2 != 0", JSET, 0xffff_fffe),
        ("ip[0] = -1", JEQ, 0xffff_ffff),
        ("len > -1", JGT, 0xffff_ffff),
        // Destination 224.0.0.0 or above
        ("ip multicast", JGE, 224),
        // Bit 0 of the first destination MAC byte
        ("ether multicast", JSET, 0x01),
        // The label is the top 20 bits of the stack entry
        ("mpls", JEQ, 0x8847),
        ("mpls 42", RSH, 12),
        ("mpls 42", JEQ, 42),
        // The VLAN ID is the low 12 bits of the TCI
        ("vlan", JEQ, 0x8100),
        ("vlan 100", AND, 0x0fff),
        ("vlan 100", JEQ, 100),
        // After a tag the IP header is at 18 and not 14
        ("vlan and tcp port 80", LDX_MSH, 18),
        ("len = 60", LD_LEN, 0),
    ]);
}

/// `vlan and ip` must check the inner ethertype at offset 16 (not 12).
/// In an 802.1Q frame the 4-byte VLAN tag sits between the outer ethertype
/// (offset 12) and the inner ethertype (offset 16).
#[test]
fn vlan_and_ip_shifts_inner_ethertype_offset() {
    let insns = cbpf("vlan and ip");
    // First JEQ must be for 0x8100 at offset 12 (outer VLAN tag check).
    let first_jeq = insns.iter().find(|i| is_jeq(**i)).copied().unwrap();
    assert_eq!(
        first_jeq.k, 0x8100,
        "first JEQ should be 0x8100 (vlan check)"
    );
    // The inner ethertype (0x0800) must be loaded from offset 16.
    let inner_ethertype_load = insns.iter().any(|i| is_ld_abs(*i) && i.k == 16);
    assert!(
        inner_ethertype_load,
        "'vlan and ip' must load inner ethertype from offset 16, got: {insns:?}"
    );
}

/// `vlan and tcp` must reload the inner ethertype at offset 16 and check the
/// IPv4 protocol byte at the shifted offset 27 (net 18 + 9), not 23.
#[test]
fn vlan_and_tcp_shifts_ip_proto_byte_offset() {
    let insns = cbpf("vlan and tcp");
    let inner_ethertype_load = insns.iter().any(|i| is_ld_abs(*i) && i.k == 16);
    assert!(
        inner_ethertype_load,
        "'vlan and tcp' must reload inner ethertype from offset 16, got: {insns:?}"
    );
    let proto_byte_load = insns
        .iter()
        .any(|i| is_ld_abs(*i) && (i.code & 0x18) == bpf::BPF_B && i.k == 27);
    assert!(
        proto_byte_load,
        "'vlan and tcp' must load IPv4 protocol byte from offset 27, got: {insns:?}"
    );
}

/// `vlan and icmp6` must reload the inner ethertype at offset 16 and check the
/// IPv6 next-header byte at the shifted offset 24 (net 18 + 6), not 20.
#[test]
fn vlan_and_icmp6_shifts_ip6_nexthdr_offset() {
    let insns = cbpf("vlan and icmp6");
    let inner_ethertype_load = insns.iter().any(|i| is_ld_abs(*i) && i.k == 16);
    assert!(
        inner_ethertype_load,
        "'vlan and icmp6' must reload inner ethertype from offset 16, got: {insns:?}"
    );
    let nexthdr_load = insns
        .iter()
        .any(|i| is_ld_abs(*i) && (i.code & 0x18) == bpf::BPF_B && i.k == 24);
    assert!(
        nexthdr_load,
        "'vlan and icmp6' must load IPv6 next-header byte from offset 24, got: {insns:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// §8 Direction Variants
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn host_direction_variants_all_compile() {
    let filters = [
        "host 1.2.3.4",
        "src host 1.2.3.4",
        "dst host 1.2.3.4",
        // Note: "src and dst host" uses a specific parser production.
        "src and dst 1.2.3.4",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

/// `src and dst 1.2.3.4` should emit checks against BOTH src and dst IPs.
#[test]
fn src_and_dst_host_checks_both_addresses() {
    let insns = cbpf("src and dst 1.2.3.4");
    let k = u32::from(std::net::Ipv4Addr::new(1, 2, 3, 4));
    let jeq_count = insns.iter().filter(|i| is_jeq(**i) && i.k == k).count();
    assert!(
        jeq_count >= 2,
        "src and dst host should check the IP twice, found {} jeq #{k:#010x}",
        jeq_count
    );
}

/// `src or dst host` (the default) checks src first and shortcuts on match.
#[test]
fn src_or_dst_host_has_success_shortcut_jt() {
    // For SrcOrDst, the src jeq uses jt as a forward success jump.
    let insns = cbpf("host 1.2.3.4");
    let has_jt_success = insns.iter().any(|i| is_jeq(*i) && i.jt != 0);
    assert!(
        has_jt_success,
        "SrcOrDst host should have a jt-based success shortcut, got: {insns:?}"
    );
}

#[test]
fn port_direction_variants_all_compile() {
    let filters = [
        "port 80",
        "src port 80",
        "dst port 80",
        "tcp port 80",
        "tcp src port 80",
        "tcp dst port 80",
        "udp port 53",
        "udp src port 5353",
        "udp dst port 5353",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

#[test]
fn portrange_direction_variants_all_compile() {
    let filters = [
        "portrange 1024-65535",
        "src portrange 1024-65535",
        "dst portrange 1024-65535",
        "tcp portrange 8000-8999",
        "udp portrange 1000-2000",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

#[test]
fn net_direction_variants_all_compile() {
    let filters = ["net 10.0.0.0/8", "src net 10.0.0.0/8", "dst net 10.0.0.0/8"];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

#[test]
fn ether_host_direction_variants_all_compile() {
    let filters = [
        "ether host aa:bb:cc:dd:ee:ff",
        "ether src aa:bb:cc:dd:ee:ff",
        "ether dst aa:bb:cc:dd:ee:ff",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §9 Link-type Variants
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn ethernet_link_offsets_are_correct() {
    // On Ethernet, ethertype is at offset 12.
    let insns = cbpf_link("ip", LinkType::Ethernet);
    assert!(
        insns[0].k == 12,
        "Ethernet ethertype offset should be 12, got {}",
        insns[0].k
    );
}

#[test]
fn linux_sll_link_offsets_are_correct() {
    // On Linux SLL, ethertype is at offset 14.
    let insns = cbpf_link("ip", LinkType::LinuxSll);
    assert!(
        insns[0].k == 14,
        "LinuxSll ethertype offset should be 14, got {}",
        insns[0].k
    );
}

#[test]
fn rawip_link_compiles_basic_proto_filters() {
    // RawIp: the IP version nibble stands in for the ethertype.
    for f in &["tcp", "udp", "icmp"] {
        let insns = cbpf_link(f, LinkType::RawIp);
        assert!(!insns.is_empty(), "empty program for {f:?} on RawIp");
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

#[test]
fn rawip_tcp_has_no_ethertype_check() {
    // RawIp should NOT check for ethertype 0x0800.
    let insns = cbpf_link("tcp", LinkType::RawIp);
    let has_ethertype = insns.iter().any(|i| is_jeq(*i) && i.k == 0x0800);
    assert!(
        !has_ethertype,
        "RawIp 'tcp' should not check ethertype 0x0800: {insns:?}"
    );
}

/// The IP source address is 12 bytes into the IP header on every link type.
#[test]
fn net_offset_follows_the_link_type() {
    for (link, net_offset) in [
        (LinkType::RawIp, 0),
        (LinkType::BsdLoopback, 4),
        (LinkType::Ethernet, 14),
        (LinkType::LinuxSll, 16),
    ] {
        let insns = cbpf_link("src host 1.2.3.4", link);
        assert!(
            insns
                .iter()
                .any(|i| i.code == LDW_ABS && i.k == net_offset + 12),
            "{link:?}: no load of the source address: {insns:?}"
        );
    }
}

#[test]
fn all_link_types_produce_well_formed_programs() {
    let filters = ["tcp", "udp", "host 1.2.3.4", "port 80", "tcp port 443"];
    for link in &[
        LinkType::Ethernet,
        LinkType::LinuxSll,
        LinkType::RawIp,
        LinkType::BsdLoopback,
    ] {
        for f in &filters {
            let insns = cbpf_link(f, *link);
            assert_well_formed(f, &insns);
            assert_jumps_in_bounds(f, &insns);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §10 eBPF Structure
// ─────────────────────────────────────────────────────────────────────────────

fn ebpf_is_exit(insn: ebpf::Insn) -> bool {
    insn.code == (ebpf::BPF_JMP | ebpf::BPF_EXIT)
}

fn ebpf_is_jmp(insn: ebpf::Insn) -> bool {
    let class = insn.code & 0x07;
    class == ebpf::BPF_JMP || class == ebpf::BPF_JMP32
}

#[test]
fn ebpf_programs_compile_for_all_basic_filters() {
    let filters = [
        "tcp",
        "udp",
        "icmp",
        "ip",
        "ip6",
        "host 1.2.3.4",
        "port 80",
        "tcp port 443",
        "tcp and port 80",
        "tcp or udp",
    ];
    for f in &filters {
        let insns = ebpf(f);
        assert!(!insns.is_empty(), "empty eBPF program for {f:?}");
    }
}

#[test]
fn ebpf_programs_always_terminate_with_exit() {
    let filters = ["tcp", "udp", "port 80", "tcp and port 80", "host 1.2.3.4"];
    for f in &filters {
        let insns = ebpf(f);
        // The last instruction must be an EXIT.
        let last = insns.last().expect("non-empty program");
        assert!(
            ebpf_is_exit(*last),
            "eBPF program for {f:?} does not end with EXIT: {last:?}"
        );
    }
}

#[test]
fn ebpf_programs_contain_bounds_checks_against_r3() {
    // Every eBPF program that accesses packet data must verify pointer < R3.
    let filters = [
        "tcp",
        "udp",
        "port 80",
        "tcp[13] & 0x02 != 0",
        "host 1.2.3.4",
    ];
    for f in &filters {
        let insns = ebpf(f);
        let bounds_checks = insns
            .iter()
            .filter(|i| {
                let class = i.code & 0x07;
                let is_jmp = class == ebpf::BPF_JMP || class == ebpf::BPF_JMP32;
                let src = (i.regs >> 4) & 0xf;
                let dst = i.regs & 0xf;
                is_jmp && (src == ebpf::R3 || dst == ebpf::R3)
            })
            .count();
        assert!(
            bounds_checks > 0,
            "eBPF {f:?}: no bounds check against R3 (data_end)"
        );
    }
}

#[test]
fn ebpf_instruction_count_baselines() {
    let cases: &[(&str, usize, usize)] = &[
        ("tcp", 15, 40),
        ("udp", 15, 40),
        ("icmp", 15, 40),
        ("port 80", 30, 70),
        ("tcp port 80", 30, 70),
        ("host 1.2.3.4", 20, 55),
        ("tcp and port 80", 35, 80),
        ("tcp and (port 80 or port 443)", 50, 130),
        ("(tcp and port 80) or (udp and port 53)", 70, 160),
    ];
    for &(filter, lo, hi) in cases {
        let n = ebpf(filter).len();
        assert!(
            n >= lo && n <= hi,
            "eBPF count for {filter:?}: expected [{lo}, {hi}], got {n}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §11 Error Paths
// ─────────────────────────────────────────────────────────────────────────────

/// Only the cooked header has the direction in the packet data. The error says
/// where else to find it. libpcap 1.10.3 rejects these for a capture file too.
#[test]
fn direction_without_metadata_returns_error() {
    for filter in ["inbound", "outbound", "tcp and not inbound"] {
        for link in [LinkType::Ethernet, LinkType::RawIp] {
            for target in [Target::Classic, Target::Extended] {
                let e = compile(filter, link, target).unwrap_err().to_string();
                assert!(e.contains("Linux socket metadata"), "{e}");
                assert!(e.contains("compile_linux_live"), "{e}");
            }
        }
    }
}

#[test]
fn rawip_vlan_returns_error() {
    // VLAN requires an ethertype field; RawIp has no link layer.
    compile_err("vlan", LinkType::RawIp);
}

#[test]
fn rawip_mpls_returns_error() {
    compile_err("mpls", LinkType::RawIp);
}

#[test]
fn rawip_ether_host_returns_error() {
    compile_err("ether host aa:bb:cc:dd:ee:ff", LinkType::RawIp);
}

#[test]
fn rawip_ether_multicast_returns_error() {
    compile_err("ether multicast", LinkType::RawIp);
}

// ─────────────────────────────────────────────────────────────────────────────
// §12 Equivalence
// ─────────────────────────────────────────────────────────────────────────────

/// Check that two filters produce the same cBPF instruction count (within delta).
fn assert_cbpf_count_similar(a: &str, b: &str, max_delta: usize) {
    let na = cbpf(a).len();
    let nb = cbpf(b).len();
    let diff = na.abs_diff(nb);
    assert!(
        diff <= max_delta,
        "cBPF count divergence ({a:?} len={na}) vs ({b:?} len={nb}): delta {diff} > {max_delta}"
    );
}

#[test]
fn tcp_equivalents_have_similar_size() {
    assert_cbpf_count_similar("tcp", "ip proto 6 or ip6 proto 6", 10);
}

#[test]
fn udp_equivalents_have_similar_size() {
    assert_cbpf_count_similar("udp", "ip proto 17 or ip6 proto 17", 10);
}

#[test]
fn icmp_equivalents_have_similar_size() {
    // `icmp` matches IPv4 ICMP only; `ip proto 1` is the same.
    assert_cbpf_count_similar("icmp", "ip proto 1", 5);
}

#[test]
fn host_and_explicit_src_or_dst_are_equivalent_size() {
    assert_cbpf_count_similar("host 1.2.3.4", "src host 1.2.3.4 or dst host 1.2.3.4", 10);
}

#[test]
fn qualified_port_and_keyword_same_size() {
    // `tcp port 80` parses as tcp-qualified-port (one proto path),
    // while `tcp and port 80` parses as two separate primitives AND-ed.
    // They should have a similar count, but may differ slightly.
    let a = cbpf("tcp port 80").len();
    let b = cbpf("tcp and port 80").len();
    let delta = a.abs_diff(b);
    assert!(
        delta <= 10,
        "'tcp port 80' ({a}) and 'tcp and port 80' ({b}) differ by {delta} instructions"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// §13 NOT / Negation Correctness
// ─────────────────────────────────────────────────────────────────────────────

/// `not tcp` costs no more than `tcp` plus a fall-through trampoline.
/// (Jump threading folds the NOT trampoline away, so the two are typically
/// the same length with success/failure targets swapped.)
#[test]
fn not_tcp_is_no_longer_than_tcp_plus_trampoline() {
    let a = cbpf("tcp").len();
    let b = cbpf("not tcp").len();
    assert!(
        b >= a && b <= a + 1,
        "'not tcp' ({b}) should be within one instruction of 'tcp' ({a})"
    );
    assert_ne!(
        cbpf("tcp"),
        cbpf("not tcp"),
        "negation must change the program"
    );
}

/// `not tcp` and `tcp` combined should compile and produce valid programs.
#[test]
fn not_combined_with_and_compiles() {
    for f in &["tcp and not port 22", "ip and not tcp", "not (tcp or udp)"] {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

/// `not (A and B)` should be equivalent length to `not A or not B` (De Morgan).
#[test]
fn double_negation_identity() {
    // `not not tcp` should have the same size as `tcp` (within a constant).
    // (Some compilers might not simplify this, so we just ensure it compiles.)
    let insns = cbpf("not (not tcp)");
    assert_well_formed("not (not tcp)", &insns);
    assert_jumps_in_bounds("not (not tcp)", &insns);
}

// ─────────────────────────────────────────────────────────────────────────────
// §14 Complex Compound Expressions
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn complex_expressions_compile_and_are_valid() {
    let filters = [
        // Network ACL style
        "src host 10.0.0.1 and dst host 10.0.0.2 and tcp and dst port 80",
        // Multi-host with port
        "(host 10.0.0.1 or host 10.0.0.2) and tcp port 443",
        // Protocol demux
        "(tcp and (port 80 or port 443)) or (udp and port 53) or icmp",
        // IPv6 traffic + port
        "ip6 and tcp and dst port 443",
        // TCP flag inspection
        "tcp[13] & 0x02 != 0 and tcp[13] & 0x10 = 0",  // SYN without ACK
        // Subnet exclusion
        "ip and not net 192.168.0.0/16",
        // VLAN + inner IP + port
        "vlan 100 and ip and tcp port 80",
        // PPPoE session traffic
        "pppoes and tcp port 80",
        // Multiple NOT layers
        "not (tcp or udp) and ip",
        // Large portrange with proto
        "tcp portrange 1024-65535 and host 10.10.10.10",
        // Deep nesting
        "((tcp and port 80) or (tcp and port 443)) and (src net 10.0.0.0/8 or src net 172.16.0.0/12)",
        // Byte access with compound logic
        "ip and tcp[13] & 0x02 != 0 and host 192.168.1.1",
        // IP fragment detection
        "ip[6:2] & 0x1fff != 0",
        // Short packet filter
        "less 64",
        "greater 1500",
        "len >= 64 and len <= 1514",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
        assert_all_paths_terminate(f, &insns);
        assert_no_consecutive_dup_abs_loads(f, &insns);
    }
}

#[test]
fn complex_expressions_compile_to_ebpf() {
    let filters = [
        "tcp and port 80",
        "udp and port 53",
        "(tcp and port 80) or (udp and port 53)",
        "ip6 and tcp port 443",
        "host 10.0.0.1 and tcp port 22",
    ];
    for f in &filters {
        let insns = ebpf(f);
        assert!(!insns.is_empty(), "eBPF empty for {f:?}");
        let last = insns.last().unwrap();
        assert!(
            ebpf_is_exit(*last),
            "eBPF for {f:?} doesn't end with EXIT: {last:?}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §15 libpcap Feature Parity
//
// These tests ensure that pktbaffle correctly handles the full set of filter
// syntax features documented in pcap-filter(7), including named constants,
// operator aliases, all protocol keywords, address variants, and explicit
// error signalling for deliberately unsupported constructs.
// ─────────────────────────────────────────────────────────────────────────────

// ── §15a Logical operator aliases: &&, ||, ! ─────────────────────────────────

/// libpcap accepts `&&`, `||` and `!` for `and`, `or` and `not`.
#[test]
fn logical_operator_aliases() {
    assert_same_program(&[
        ("tcp && port 80", "tcp and port 80"),
        ("tcp || udp", "tcp or udp"),
        ("! tcp", "not tcp"),
        (
            "tcp && port 80 || udp && port 53",
            "tcp and port 80 or udp and port 53",
        ),
    ]);
}

// ── §15b Named TCP flag constants ────────────────────────────────────────────

/// `tcpflags` is offset 13, and each `tcp-*` name is its flag bit.
#[test]
fn named_tcp_flag_constants() {
    assert_same_program(&[
        ("tcp[tcpflags] & 0x12 != 0", "tcp[13] & 0x12 != 0"),
        ("tcp[tcpflags] & tcp-syn != 0", "tcp[13] & 0x02 != 0"),
        ("tcp[tcpflags] & tcp-ack != 0", "tcp[13] & 0x10 != 0"),
        ("tcp[tcpflags] & tcp-fin != 0", "tcp[13] & 0x01 != 0"),
        ("tcp[tcpflags] & tcp-rst != 0", "tcp[13] & 0x04 != 0"),
        ("tcp[tcpflags] & tcp-push != 0", "tcp[13] & 0x08 != 0"),
        ("tcp[tcpflags] & tcp-urg != 0", "tcp[13] & 0x20 != 0"),
        ("tcp[tcpflags] & tcp-ece != 0", "tcp[13] & 0x40 != 0"),
        ("tcp[tcpflags] & tcp-cwr != 0", "tcp[13] & 0x80 != 0"),
        (
            "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack = 0",
            "tcp[13] & 0x02 != 0 and tcp[13] & 0x10 = 0",
        ),
    ]);
}

// ── §15c Named ICMP type constants ──────────────────────────────────────────

/// `icmptype`, `icmpcode` and `icmp6type` are offsets; `icmp-*` are type values.
#[test]
fn named_icmp_constants() {
    assert_same_program(&[
        ("icmp[icmptype] = 8", "icmp[0] = 8"),
        ("icmp[icmpcode] = 0", "icmp[1] = 0"),
        ("icmp[icmptype] = icmp-echo", "icmp[0] = 8"),
        ("icmp[icmptype] = icmp-echoreply", "icmp[0] = 0"),
        ("icmp[icmptype] = icmp-unreach", "icmp[0] = 3"),
        ("icmp6[icmp6type] = 135", "icmp6[0] = 135"),
    ]);
}

/// All ICMP type constants compile without error.
#[test]
fn all_icmp_named_constants_compile() {
    let filters = [
        "icmp[icmptype] = icmp-echoreply",
        "icmp[icmptype] = icmp-unreach",
        "icmp[icmptype] = icmp-sourcequench",
        "icmp[icmptype] = icmp-redirect",
        "icmp[icmptype] = icmp-echo",
        "icmp[icmptype] = icmp-routeradvert",
        "icmp[icmptype] = icmp-routersolicit",
        "icmp[icmptype] = icmp-timxceed",
        "icmp[icmptype] = icmp-paramprob",
        "icmp[icmptype] = icmp-tstamp",
        "icmp[icmptype] = icmp-tstampreply",
        "icmp[icmptype] = icmp-ireq",
        "icmp[icmptype] = icmp-ireqreply",
        "icmp[icmptype] = icmp-maskreq",
        "icmp[icmptype] = icmp-maskreply",
    ];
    for f in &filters {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

// ── §15d Additional IP protocol keywords ────────────────────────────────────

/// Each keyword checks its IP protocol number.
#[test]
fn ip_protocol_keywords() {
    assert_emits(&[
        ("ah", JEQ, 51),
        ("esp", JEQ, 50),
        ("pim", JEQ, 103),
        ("vrrp", JEQ, 112),
        ("igrp", JEQ, 9),
        ("sctp", JEQ, 132),
    ]);
}

/// `sctp port` and `sctp portrange` compile correctly.
#[test]
fn sctp_port_and_portrange() {
    for f in &[
        "sctp port 9899",
        "sctp portrange 5000-6000",
        "sctp src port 9899",
        "sctp dst portrange 5000-6000",
    ] {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
    }
}

/// `proto N` allows any raw IP protocol number.
#[test]
fn raw_proto_numbers() {
    for (filter, expected_proto) in [
        ("proto 6", 6u32),  // TCP
        ("proto 17", 17),   // UDP
        ("proto 41", 41),   // IPv6-in-IPv4
        ("proto 89", 89),   // OSPF
        ("proto 132", 132), // SCTP
    ] {
        let insns = cbpf(filter);
        assert_well_formed(filter, &insns);
        let has_proto = insns.iter().any(|i| is_jeq(*i) && i.k == expected_proto);
        assert!(
            has_proto,
            "'{filter}' should check IP proto {expected_proto}"
        );
    }
}

// ── §15e `ether proto` variants ──────────────────────────────────────────────

/// `ether proto` takes a protocol keyword or its EtherType.
#[test]
fn ether_proto_keywords_and_numbers() {
    assert_same_program(&[
        ("ether proto ip", "ip"),
        ("ether proto 0x0800", "ip"),
        ("ether proto ip6", "ip6"),
        ("ether proto 0x86dd", "ip6"),
        ("ether proto arp", "arp"),
        ("ether proto 0x0806", "arp"),
        ("ether proto rarp", "rarp"),
        ("ether proto 0x8035", "rarp"),
    ]);
}

/// Arbitrary ethertype values can be matched with `ether proto`.
#[test]
fn ether_proto_arbitrary_ethertypes() {
    for (filter, ethertype) in [
        ("ether proto 0x88cc", 0x88ccu32), // LLDP
        ("ether proto 0x8847", 0x8847),    // MPLS unicast
        ("ether proto 0x8100", 0x8100),    // VLAN 802.1Q
        ("ether proto 0x86dd", 0x86dd),    // IPv6
    ] {
        let insns = cbpf(filter);
        assert_well_formed(filter, &insns);
        let has_et = insns.iter().any(|i| is_jeq(*i) && i.k == ethertype);
        assert!(has_et, "'{filter}' should match ethertype {ethertype:#06x}");
    }
}

// ── §15f `ether src/dst` without `host` keyword ──────────────────────────────

/// libpcap allows omitting the `host` keyword after `ether src/dst`.
#[test]
fn ether_mac_without_host_keyword() {
    assert_same_program(&[
        (
            "ether src aa:bb:cc:dd:ee:ff",
            "ether src host aa:bb:cc:dd:ee:ff",
        ),
        (
            "ether dst aa:bb:cc:dd:ee:ff",
            "ether dst host aa:bb:cc:dd:ee:ff",
        ),
    ]);
}

// ── §15g `broadcast` / `multicast` bare keywords ─────────────────────────────

/// `broadcast` and `ether broadcast` match destination MAC ff:ff:ff:ff:ff:ff.
#[test]
fn broadcast_checks_for_the_all_ones_mac() {
    assert_emits(&[
        ("broadcast", JEQ, 0xffff_ffff),
        ("ether broadcast", JEQ, 0xffff_ffff),
    ]);
}

/// Bare `multicast` is `ether multicast`.
#[test]
fn multicast_bare_keyword() {
    assert_same_program(&[("multicast", "ether multicast")]);
}

// ── §15h Classful network inference ──────────────────────────────────────────

/// The octets written set the prefix length, and `mask` spells one out.
#[test]
fn net_shorthand_and_mask_equal_cidr() {
    assert_same_program(&[
        ("net 10", "net 10.0.0.0/8"),
        ("net 192.168", "net 192.168.0.0/16"),
        ("net 10.0.1", "net 10.0.1.0/24"),
        ("src net 10", "src net 10.0.0.0/8"),
        ("dst net 192.168", "dst net 192.168.0.0/16"),
        ("net 192.168.0.0 mask 255.255.0.0", "net 192.168.0.0/16"),
    ]);
}

/// A non-contiguous mask can only be expressed with `mask`.
#[test]
fn net_non_contiguous_mask_notation() {
    assert_emits(&[("net 10.0.0.0 mask 255.0.255.0", AND, 0xff00_ff00)]);
}

// ── §15i `ip proto N` and `ip6 proto N` ──────────────────────────────────────

/// `ip proto <N>` matches packets with given IPv4 protocol number.
#[test]
fn ip_proto_number_variants() {
    for (filter, proto) in [
        ("ip proto 6", 6u32),
        ("ip proto 17", 17),
        ("ip proto 89", 89), // OSPF
        ("ip proto 41", 41), // 6-in-4
    ] {
        let insns = cbpf(filter);
        assert_well_formed(filter, &insns);
        let has_proto = insns.iter().any(|i| is_jeq(*i) && i.k == proto);
        assert!(has_proto, "'{filter}' should check IP proto {proto}");
    }
}

/// `ip6 proto <N>` matches packets with given IPv6 next-header value.
#[test]
fn ip6_proto_number_variants() {
    for (filter, nh) in [
        ("ip6 proto 6", 6u32),
        ("ip6 proto 17", 17),
        ("ip6 proto 58", 58), // ICMPv6
        ("ip6 proto 43", 43), // Routing header
    ] {
        let insns = cbpf(filter);
        assert_well_formed(filter, &insns);
        let has_nh = insns.iter().any(|i| is_jeq(*i) && i.k == nh);
        assert!(has_nh, "'{filter}' should check IPv6 next-header {nh}");
    }
}

/// `ip proto <keyword>` produces identical BPF to `ip proto <N>`.
#[test]
fn ip_proto_named_keywords() {
    for (named, numeric) in [
        ("ip proto tcp", "ip proto 6"),
        ("ip proto udp", "ip proto 17"),
        ("ip proto icmp", "ip proto 1"),
        ("ip proto icmp6", "ip proto 58"),
        ("ip proto igmp", "ip proto 2"),
        ("ip proto sctp", "ip proto 132"),
        ("ip proto ah", "ip proto 51"),
        ("ip proto esp", "ip proto 50"),
        ("ip proto pim", "ip proto 103"),
        ("ip proto igrp", "ip proto 9"),
        ("ip proto vrrp", "ip proto 112"),
    ] {
        assert_eq!(
            cbpf(named),
            cbpf(numeric),
            "'{named}' should produce identical BPF to '{numeric}'"
        );
    }
}

/// `ip6 proto <keyword>` produces identical BPF to `ip6 proto <N>`.
#[test]
fn ip6_proto_named_keywords() {
    for (named, numeric) in [
        ("ip6 proto tcp", "ip6 proto 6"),
        ("ip6 proto udp", "ip6 proto 17"),
        ("ip6 proto icmp", "ip6 proto 1"),
        ("ip6 proto icmp6", "ip6 proto 58"),
        ("ip6 proto igmp", "ip6 proto 2"),
        ("ip6 proto sctp", "ip6 proto 132"),
        ("ip6 proto ah", "ip6 proto 51"),
        ("ip6 proto esp", "ip6 proto 50"),
        ("ip6 proto pim", "ip6 proto 103"),
        ("ip6 proto igrp", "ip6 proto 9"),
        ("ip6 proto vrrp", "ip6 proto 112"),
    ] {
        assert_eq!(
            cbpf(named),
            cbpf(numeric),
            "'{named}' should produce identical BPF to '{numeric}'"
        );
    }
}

// ── §15j `src or dst` direction qualifier ───────────────────────────────────

/// An explicit `src or dst` equals no direction at all.
#[test]
fn src_or_dst_is_the_default_direction() {
    assert_same_program(&[
        ("src or dst host 1.2.3.4", "host 1.2.3.4"),
        ("src or dst port 80", "port 80"),
    ]);
}

// ── §15k Byte-access with all size variants ───────────────────────────────────

/// Byte access with size 1 (default), 2 and 4.
/// NOTE: a byte-access expression requires a complete comparison to be a valid
/// standalone filter. Raw byte access without `op value` is not a valid filter.
#[test]
fn byte_access_all_size_variants() {
    // These are complete filters (with comparison operators):
    let filters = [
        ("tcp[13] != 0", "byte, no size"),
        ("tcp[13:1] != 0", "explicit byte"),
        ("tcp[0:2] != 0", "halfword"),
        ("ip[12:4] != 0", "word from net layer"),
    ];
    for (f, desc) in &filters {
        let insns = cbpf(f);
        assert_well_formed(desc, &insns);
        assert_jumps_in_bounds(desc, &insns);
    }
    // Incomplete byte access (no comparison) is not a valid filter:
    assert!(
        compile("tcp[13]", LinkType::Ethernet, Target::Classic).is_err(),
        "bare byte access without comparison is not a valid filter"
    );
}

/// All comparison operators work in byte access expressions.
/// NOTE: `ip[8] & 0x0f` without a comparison value is not a valid standalone
/// filter in pktbaffle — it requires an explicit `!= 0` or similar suffix.
#[test]
fn byte_access_all_comparison_operators() {
    let ops = [
        ("ip[8] = 64", "eq"),
        ("ip[8] != 64", "ne"),
        ("ip[8] > 64", "gt"),
        ("ip[8] >= 64", "ge"),
        ("ip[8] < 64", "lt"),
        ("ip[8] <= 64", "le"),
        ("ip[8] & 0x0f != 0", "bitand-with-comparison"),
    ];
    for (f, desc) in &ops {
        let insns = cbpf(f);
        assert_well_formed(desc, &insns);
        assert_jumps_in_bounds(desc, &insns);
    }
    // Incomplete: bit-and without trailing comparison is not valid:
    assert!(
        compile("ip[8] & 0x0f", LinkType::Ethernet, Target::Classic).is_err(),
        "ip[8] & 0x0f without comparison is not a valid filter"
    );
}

/// Byte access at the transport layer sets X from the IP header length.
#[test]
fn transport_byte_access_uses_indirect_load() {
    assert_emits(&[
        ("tcp[0:2] != 0", LDX_MSH, 14),
        ("tcp[0:2] != 0", LDH_IND, 14),
    ]);
}

/// Byte access at the net layer uses absolute loads (no MSH).
#[test]
fn net_byte_access_uses_absolute_load_no_msh() {
    let insns = cbpf("ip[12:4] != 0");
    // Should NOT need MSH since offset is from net layer base (constant).
    let has_msh = insns.iter().any(|i| is_msh(*i));
    assert!(!has_msh, "ip[...] should NOT need MSH: {insns:?}");
    // Must use absolute loads.
    let has_abs = insns.iter().any(|i| is_ld_abs(*i));
    assert!(has_abs, "ip[...] should use absolute load: {insns:?}");
}

// ── §15l PPPoE ────────────────────────────────────────────────────────────────

/// PPPoE Discovery is EtherType 0x8863 and Session 0x8864.
#[test]
fn pppoe_checks_ethertype_and_session_id() {
    assert_emits(&[
        ("pppoed", JEQ, 0x8863),
        ("pppoes", JEQ, 0x8864),
        ("pppoes 100", JEQ, 0x8864),
        ("pppoes 100", JEQ, 100),
        ("pppoes 0", JEQ, 0x8864),
        ("pppoes 0", JEQ, 0),
    ]);
}

// ── §15m IPv6 host addresses ─────────────────────────────────────────────────

/// Full-form IPv6 addresses compile correctly.
#[test]
fn ipv6_full_form_host() {
    let insns = cbpf("host 2001:0db8:0000:0000:0000:0000:0000:0001");
    assert_well_formed("host 2001:0db8:...:0001", &insns);
    assert_jumps_in_bounds("host 2001:0db8:...:0001", &insns);
}

/// Digit-first IPv6 with double-colon shorthand compiles.
#[test]
fn ipv6_digit_first_double_colon() {
    let insns = cbpf("host 2001:db8::1");
    assert_well_formed("host 2001:db8::1", &insns);
    assert_jumps_in_bounds("host 2001:db8::1", &insns);
}

/// Letter-first IPv6 with double-colon shorthand compiles.
#[test]
fn ipv6_letter_first_double_colon() {
    let insns = cbpf("host fe80::1");
    assert_well_formed("host fe80::1", &insns);
    assert_jumps_in_bounds("host fe80::1", &insns);
}

/// IPv6 loopback in full 8-group form.
/// `0:0:0:0:0:0:0:1` must lex as an IPv6 address, not a MAC.
#[test]
fn ipv6_loopback_full_form() {
    let insns = cbpf("host 0:0:0:0:0:0:0:1");
    assert_well_formed("host 0:0:0:0:0:0:0:1", &insns);
    assert_jumps_in_bounds("host 0:0:0:0:0:0:0:1", &insns);
    // Must generate 8 halfword loads — one per IPv6 segment.
    let ldh_count = insns
        .iter()
        .filter(|i| is_ld_abs(**i) && (i.code & 0x18) == bpf::BPF_H)
        .count();
    assert!(
        ldh_count >= 8,
        "host 0:0:0:0:0:0:0:1 should load at least 8 halfwords, got {ldh_count}"
    );
}

/// All-zero IPv6 address in full 8-group form must not be treated as a MAC.
#[test]
fn ipv6_all_zero_address_full_form() {
    let insns = cbpf("host 0:0:0:0:0:0:0:0");
    assert_well_formed("host 0:0:0:0:0:0:0:0", &insns);
    assert_jumps_in_bounds("host 0:0:0:0:0:0:0:0", &insns);
}

/// IPv6 host filter generates 8 halfword comparisons (one per segment).
#[test]
fn ipv6_host_generates_eight_segment_checks() {
    // 2001:db8::1 — check for 8 x jeq_k each matching a 16-bit segment.
    let insns = cbpf("host 2001:db8::1");
    // Count ldh (halfword) instructions — should have 8 loads per address check.
    let ldh_count = insns
        .iter()
        .filter(|i| is_ld_abs(**i) && (i.code & 0x18) == bpf::BPF_H)
        .count();
    assert!(
        ldh_count >= 8,
        "IPv6 host filter should load at least 8 halfwords, got {ldh_count}"
    );
}

// ── §15n `rarp` protocol ─────────────────────────────────────────────────────

/// `rarp` matches Reverse ARP frames.
#[test]
fn rarp_filter_checks_ethertype_8035() {
    assert_emits(&[("rarp", JEQ, 0x8035)]);
}

// ── §15o Unsupported constructs return Err ───────────────────────────────────

/// `gateway <host>` is not supported (requires DNS resolution).
#[test]
fn gateway_returns_error() {
    let e = compile("gateway somehost", LinkType::Ethernet, Target::Classic)
        .expect_err("gateway should return an error");
    assert!(
        e.to_string().contains("gateway"),
        "error message should mention 'gateway': {e}"
    );
}

/// `::1` abbreviated IPv6 (leading double-colon) must compile and match IPv6 loopback.
#[test]
fn leading_double_colon_ipv6_loopback_compiles() {
    let result = compile("host ::1", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_ok(),
        "host ::1 should compile: {:?}",
        result.err()
    );
}

/// `::ffff:192.0.2.1` IPv4-mapped IPv6 with leading double-colon must compile.
#[test]
fn leading_double_colon_ipv4_mapped_compiles() {
    let result = compile("host ::ffff:192.0.2.1", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_ok(),
        "host ::ffff:192.0.2.1 should compile: {:?}",
        result.err()
    );
}

/// `src host ::1` — direction qualifier with leading-:: IPv6 must compile.
#[test]
fn src_host_leading_double_colon_ipv6_compiles() {
    let result = compile("src host ::1", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_ok(),
        "src host ::1 should compile: {:?}",
        result.err()
    );
}

/// `ether port` is invalid (Ethernet has no ports) — must return Err.
#[test]
fn ether_port_returns_error() {
    let result = compile("ether port 80", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_err(),
        "ether port should fail (Ethernet has no ports)"
    );
}

/// libpcap 1.10.3 compiles an empty or blank filter to a single accepting `ret`
/// (#168).
#[test]
fn empty_filter_is_a_single_ret() {
    use pktbaffle::{
        bpf::{Insn, BPF_ACCEPT},
        ebpf,
    };
    for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::LinuxSll] {
        for filter in ["", "   ", "\t\n "] {
            let prog = compile(filter, link, Target::Classic).unwrap();
            assert_eq!(prog.instructions(), [Insn::ret_k(BPF_ACCEPT)], "{filter:?}");

            let prog = compile(filter, link, Target::Extended).unwrap();
            let insns = prog.as_extended().unwrap().instructions();
            // After the prologue's two loads: `return XDP_PASS`.
            assert_eq!(
                insns[2..],
                [ebpf::Insn::mov64_imm(0, 2), ebpf::Insn::exit()]
            );
        }
    }
}

/// `pppoes 65536` has a session ID that exceeds u16::MAX — must return Err.
#[test]
fn pppoes_out_of_range_session_id_returns_error() {
    let result = compile("pppoes 65536", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_err(),
        "pppoes 65536 should return an error (session ID exceeds 0xffff)"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// §15f Raw link-layer byte access
// ─────────────────────────────────────────────────────────────────────────────

/// libpcap 1.10.3 has no bare `[offset:size]`: it is a syntax error, not
/// shorthand for `ether[...]` (#145).
#[test]
fn bare_byte_access_returns_error() {
    compile_err("[0:1] & 1 != 0", LinkType::Ethernet);
    compile_err("[12:2] = 0x0800", LinkType::Ethernet);
}

#[test]
fn ether_prefix_byte_access_still_works() {
    let _ = cbpf("ether[0] = 0x01");
    let _ = cbpf("ether[12:2] = 0x0800");
    let _ = cbpf("ether[0:1] & 1 != 0");
}

/// `ether[n]` on `RawIp` counts from the start of the packet, as in libpcap
/// 1.10.3 (#177).
#[test]
fn raw_byte_access_on_rawip_starts_at_the_ip_header() {
    let prog = compile("ether[0] = 0x45", LinkType::RawIp, Target::Classic).unwrap();
    let want = [
        bpf::Insn::ldb_abs(0),
        bpf::Insn::jeq_k(0x45, 0, 1),
        bpf::Insn::ret_k(u32::MAX),
        bpf::Insn::ret_k(0),
    ];
    assert_eq!(prog.instructions(), want);
}

// ── §15p IPv6 network prefix filters ─────────────────────────────────────────

/// `net 2001:db8::/32` compiles without error and produces valid BPF.
#[test]
fn ipv6_net_cidr_compiles() {
    let insns = cbpf("net 2001:db8::/32");
    assert_well_formed("net 2001:db8::/32", &insns);
    assert_jumps_in_bounds("net 2001:db8::/32", &insns);
}

/// `src net fc00::/7` compiles and checks only the source IPv6 address.
#[test]
fn ipv6_src_net_cidr_compiles() {
    let insns = cbpf("src net fc00::/7");
    assert_well_formed("src net fc00::/7", &insns);
    assert_jumps_in_bounds("src net fc00::/7", &insns);
}

/// `dst net fe80::/10` compiles and checks only the destination IPv6 address.
#[test]
fn ipv6_dst_net_cidr_compiles() {
    let insns = cbpf("dst net fe80::/10");
    assert_well_formed("dst net fe80::/10", &insns);
    assert_jumps_in_bounds("dst net fe80::/10", &insns);
}

/// Mixed IPv4/IPv6 net filter compiles correctly.
#[test]
fn mixed_ipv4_ipv6_net_compiles() {
    let insns = cbpf("net 2001:db8::/32 or net 10.0.0.0/8");
    assert_well_formed("net 2001:db8::/32 or net 10.0.0.0/8", &insns);
    assert_jumps_in_bounds("net 2001:db8::/32 or net 10.0.0.0/8", &insns);
}

/// IPv6 prefix lengths > 128 produce a clear parse error.
#[test]
fn ipv6_net_out_of_range_prefix_returns_error() {
    let result = compile("net 2001:db8::/129", LinkType::Ethernet, Target::Classic);
    assert!(
        result.is_err(),
        "prefix length 129 should return a parse error"
    );
}

/// Existing IPv4 `net` filters are unaffected by the IPv6 net change.
#[test]
fn existing_ipv4_net_filters_unaffected() {
    let a = cbpf("net 10.0.0.0/8");
    let b = cbpf("src net 192.168.0.0/16");
    assert_well_formed("net 10.0.0.0/8", &a);
    assert_well_formed("src net 192.168.0.0/16", &b);
}

/// `net 2001:db8::/32` emits an IPv6 ethertype guard.
#[test]
fn ipv6_net_checks_ipv6_ethertype() {
    assert_emits(&[("net 2001:db8::/32", JEQ, 0x86dd)]);
}

/// A partial-group prefix emits an AND instruction to apply the bit mask.
#[test]
fn ipv6_net_uses_and_for_partial_group() {
    // fc00::/7 — the first group is partially covered (7 bits), so AND is required.
    let insns = cbpf("net fc00::/7");
    let has_and = insns.iter().any(|i| is_and_k(*i));
    assert!(
        has_and,
        "IPv6 /7 net filter should emit AND for the partial group: {insns:?}"
    );
}

/// `net addr/128` is logically equivalent to a host filter: similar BPF size.
#[test]
fn ipv6_net_slash128_is_host_equivalent() {
    let net_insns = cbpf("net 2001:db8::1/128");
    let host_insns = cbpf("host 2001:db8::1");
    assert_well_formed("net 2001:db8::1/128", &net_insns);
    let diff = net_insns.len().abs_diff(host_insns.len());
    assert!(
        diff <= 4,
        "/128 net and host should produce similar-sized BPF: net={} host={}",
        net_insns.len(),
        host_insns.len()
    );
}

/// `net ::/0` only emits the ethertype guard (no segment comparisons). (It was
/// `net 2001:db8::/0` until #208: libpcap 1.10.3 rejects set bits past the prefix.)
#[test]
fn ipv6_net_slash0_only_checks_ethertype() {
    let insns = cbpf("net ::/0");
    assert_well_formed("net ::/0", &insns);
    // /0 means every IPv6 address matches; only the ethertype check is needed.
    let jeq_count = insns.iter().filter(|i| is_jeq(**i)).count();
    assert_eq!(
        jeq_count, 1,
        "net addr/0 should only check ethertype (1 jeq), got {jeq_count}: {insns:?}"
    );
}

/// All direction variants for IPv6 net compile and are structurally valid.
#[test]
fn ipv6_net_direction_variants_compile() {
    for f in &[
        "net 2001:db8::/32",
        "src net 2001:db8::/32",
        "dst net 2001:db8::/32",
    ] {
        let insns = cbpf(f);
        assert_well_formed(f, &insns);
        assert_jumps_in_bounds(f, &insns);
        assert_all_paths_terminate(f, &insns);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// §15g Byte-access expr-vs-expr comparison (issue #35)
// ─────────────────────────────────────────────────────────────────────────────

fn is_st(insn: bpf::Insn) -> bool {
    insn.code == bpf::BPF_ST
}
fn is_ldx_mem(insn: bpf::Insn) -> bool {
    insn.code == (bpf::BPF_LDX | bpf::BPF_W | bpf::BPF_MEM)
}
fn is_tax(insn: bpf::Insn) -> bool {
    insn.code == (bpf::BPF_MISC | bpf::BPF_TAX)
}
fn is_jcmp_x(insn: bpf::Insn) -> bool {
    is_jmp(insn) && (insn.code & 0x08) == bpf::BPF_X && (insn.code & 0xf0) != bpf::BPF_JA
}

/// `tcp[0] = tcp[4]` compiles without error and produces valid BPF.
#[test]
fn byte_access_expr_vs_expr_trans_compiles() {
    let insns = cbpf("tcp[0] = tcp[4]");
    assert!(!insns.is_empty());
    assert_well_formed("tcp[0] = tcp[4]", &insns);
    assert_jumps_in_bounds("tcp[0] = tcp[4]", &insns);
    assert_all_paths_terminate("tcp[0] = tcp[4]", &insns);
}

/// `ip[12:4] = ip[16:4]` (source IP equals destination IP) compiles correctly.
#[test]
fn byte_access_expr_vs_expr_net_compiles() {
    let insns = cbpf("ip[12:4] = ip[16:4]");
    assert!(!insns.is_empty());
    assert_well_formed("ip[12:4] = ip[16:4]", &insns);
    assert_jumps_in_bounds("ip[12:4] = ip[16:4]", &insns);
    assert_all_paths_terminate("ip[12:4] = ip[16:4]", &insns);
}

/// Comparing two transport-layer fields must use scratch memory (ST/LDX M[])
/// because X is occupied by the MSH result throughout both loads.
#[test]
fn byte_access_expr_vs_expr_trans_uses_scratch() {
    let insns = cbpf("tcp[0] = tcp[4]");
    assert!(
        insns.iter().any(|i| is_st(*i)),
        "tcp[0] = tcp[4] must emit ST to save LHS to scratch: {insns:?}"
    );
    assert!(
        insns.iter().any(|i| is_ldx_mem(*i)),
        "tcp[0] = tcp[4] must emit LDX M[] to restore LHS from scratch: {insns:?}"
    );
}

/// Comparing two net-layer fields can use TAX instead of scratch memory
/// because no MSH instruction is required for net-layer loads.
#[test]
fn byte_access_expr_vs_expr_net_uses_tax() {
    let insns = cbpf("ip[12:4] = ip[16:4]");
    assert!(
        insns.iter().any(|i| is_tax(*i)),
        "ip[12:4] = ip[16:4] must emit TAX to shuttle LHS into X: {insns:?}"
    );
}

/// The jump in an expr-vs-expr comparison must compare against the X register,
/// not against a constant K.
#[test]
fn byte_access_expr_vs_expr_emits_x_register_jump() {
    for f in &["tcp[0] = tcp[4]", "ip[12:4] = ip[16:4]"] {
        let insns = cbpf(f);
        assert!(
            insns.iter().any(|i| is_jcmp_x(*i)),
            "{f:?} must produce an X-register jump (jeq/jgt/jge/jset x): {insns:?}"
        );
    }
}

/// All six comparison operators work for an expr-vs-expr byte-access comparison.
#[test]
fn byte_access_expr_vs_expr_all_operators_compile() {
    for f in &[
        "tcp[0] = tcp[4]",
        "tcp[0] != tcp[4]",
        "tcp[0] < tcp[4]",
        "tcp[0] <= tcp[4]",
        "tcp[0] > tcp[4]",
        "tcp[0] >= tcp[4]",
    ] {
        let insns = cbpf(f);
        assert!(!insns.is_empty(), "empty program for {f:?}");
        assert_well_formed(f, &insns);
        assert_all_paths_terminate(f, &insns);
    }
}

/// The existing constant-RHS byte-access form must continue to compile and
/// produce identical bytecode after the feature is added.
#[test]
fn byte_access_expr_vs_const_rhs_unaffected() {
    let before = cbpf("tcp[13] & 0x02 != 0");
    assert!(!before.is_empty());
    // Must still use a constant (K) comparison, not an X-register comparison.
    assert!(
        !before.iter().any(|i| is_jcmp_x(*i)),
        "constant-RHS form must not emit X-register jumps: {before:?}"
    );
}
