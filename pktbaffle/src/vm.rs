//! Software cBPF interpreter, to match packets without the kernel.
//!
//! Evaluates a classic BPF program against a packet byte slice, such as a packet
//! from a capture file. For a compiled filter,
//! [`Program::matches`](crate::bpf::Program::matches) is the shorter way to call
//! this. The functions here take any instructions, such as some written by hand.
//!
//! Nothing here panics or fails, whatever the instructions and the packet are.
//! Out-of-bounds packet loads, out-of-range jumps and scratch slots, and any
//! malformed opcode (one that is not an exact cBPF opcode, as libpcap's
//! `bpf_filter` and the kernel require) cause the program to return false.

use crate::bpf::{
    is_valid_opcode, Insn, BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_B, BPF_DIV, BPF_H, BPF_IMM,
    BPF_IND, BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_LD, BPF_LDX, BPF_LEN,
    BPF_LSH, BPF_MEM, BPF_MEMWORDS, BPF_MISC, BPF_MOD, BPF_MSH, BPF_MUL, BPF_NEG, BPF_OR, BPF_RET,
    BPF_RSH, BPF_ST, BPF_STX, BPF_SUB, BPF_W, BPF_X, BPF_XOR,
};

/// Returns `true` if `insns` accepts `pkt`, `false` if it drops it or faults
/// (see the [module docs](self): invalid opcode, out-of-range jump, bad load, ...).
///
/// `len` is the length of `pkt`. If `pkt` may have been cut short by a snaplen,
/// use [`run_with_len`].
///
/// # Example
///
/// ```
/// use pktbaffle::{compile, vm, LinkType, Target};
///
/// let prog = compile("arp", LinkType::Ethernet, Target::Classic)?;
///
/// let mut frame = [0u8; 42]; // an Ethernet header and 28 bytes of ARP
/// frame[12..14].copy_from_slice(&[0x08, 0x06]); // EtherType
/// assert!(vm::run(prog.instructions(), &frame));
///
/// frame[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
/// assert!(!vm::run(prog.instructions(), &frame));
/// # Ok::<(), pktbaffle::Error>(())
/// ```
pub fn run(insns: &[Insn], pkt: &[u8]) -> bool {
    run_with_len(insns, pkt, pkt.len() as u32)
}

/// Like [`run`], for a packet that was `wire_len` bytes long before it was cut
/// to the bytes in `pkt`, as in libpcap's `bpf_filter`. `len`, `less` and
/// `greater` use `wire_len`; loads are still limited to `pkt`.
///
/// # Example
///
/// ```
/// use pktbaffle::{compile, vm, LinkType, Target};
///
/// let prog = compile("len > 1000", LinkType::Ethernet, Target::Classic)?;
///
/// let captured = [0u8; 60]; // the first 60 bytes of a 1500-byte packet
/// assert!(vm::run_with_len(prog.instructions(), &captured, 1500));
/// assert!(!vm::run(prog.instructions(), &captured));
/// # Ok::<(), pktbaffle::Error>(())
/// ```
pub fn run_with_len(insns: &[Insn], pkt: &[u8], wire_len: u32) -> bool {
    inner(insns, pkt, wire_len).unwrap_or(false)
}

fn inner(insns: &[Insn], pkt: &[u8], wire_len: u32) -> Option<bool> {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut scratch = [0u32; BPF_MEMWORDS as usize];
    let mut pc = 0usize;

    loop {
        let insn = *insns.get(pc)?;
        pc += 1;
        // The decoding below masks fields; only exact cBPF opcodes may run.
        if !is_valid_opcode(insn.code) {
            return None;
        }

        match insn.code & 0x07 {
            BPF_LD => {
                let mode = insn.code & 0xe0;
                a = match mode {
                    BPF_ABS => sized_load(pkt, insn.k, insn.code & 0x18)?,
                    BPF_IND => sized_load(pkt, x.checked_add(insn.k)?, insn.code & 0x18)?,
                    BPF_LEN => wire_len,
                    BPF_IMM => insn.k,
                    BPF_MEM => *scratch.get(insn.k as usize)?,
                    _ => return None,
                };
            }
            BPF_LDX => {
                let size = insn.code & 0x18;
                let mode = insn.code & 0xe0;
                x = if size == BPF_B && mode == BPF_MSH {
                    4 * (*pkt.get(insn.k as usize)? as u32 & 0xf)
                } else {
                    match mode {
                        BPF_IMM => insn.k,
                        BPF_MEM => *scratch.get(insn.k as usize)?,
                        BPF_LEN => wire_len,
                        _ => return None,
                    }
                };
            }
            BPF_ST => *scratch.get_mut(insn.k as usize)? = a,
            BPF_STX => *scratch.get_mut(insn.k as usize)? = x,
            BPF_ALU => {
                let v = if uses_x(insn) { x } else { insn.k };
                a = match insn.code & 0xf0 {
                    BPF_ADD => a.wrapping_add(v),
                    BPF_SUB => a.wrapping_sub(v),
                    BPF_MUL => a.wrapping_mul(v),
                    // No result for a zero divisor: the packet is dropped.
                    BPF_DIV => a.checked_div(v)?,
                    BPF_MOD => a.checked_rem(v)?,
                    BPF_OR => a | v,
                    BPF_AND => a & v,
                    // As libpcap; Linux uses the low 5 bits of X.
                    BPF_LSH => a.checked_shl(v).unwrap_or(0),
                    BPF_RSH => a.checked_shr(v).unwrap_or(0),
                    BPF_NEG => a.wrapping_neg(),
                    BPF_XOR => a ^ v,
                    _ => return None,
                };
            }
            BPF_JMP => {
                let op = insn.code & 0xf0;
                if op == BPF_JA {
                    // A target past `usize::MAX` (32-bit) must fault, not wrap
                    // to a backward jump; `insns.get(pc)?` rejects the rest.
                    pc = pc.checked_add(insn.k as usize)?;
                    continue;
                }
                let v = if uses_x(insn) { x } else { insn.k };
                let taken = match op {
                    BPF_JEQ => a == v,
                    BPF_JGT => a > v,
                    BPF_JGE => a >= v,
                    BPF_JSET => (a & v) != 0,
                    _ => return None,
                };
                pc += if taken {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            BPF_RET => {
                let retval = if insn.code & 0x10 != 0 { a } else { insn.k };
                return Some(retval != 0);
            }
            BPF_MISC => {
                if insn.code & 0x80 != 0 {
                    a = x; // TXA
                } else {
                    x = a; // TAX
                }
            }
            _ => return None,
        }
    }
}

/// Returns `true` if an ALU/JMP instruction's second operand is the `X`
/// register rather than the immediate `k`.
#[inline]
fn uses_x(insn: Insn) -> bool {
    insn.code & 0x08 == BPF_X
}

#[inline]
fn sized_load(pkt: &[u8], off: u32, size: u16) -> Option<u32> {
    let off = off as usize;
    match size {
        BPF_W => {
            let b = pkt.get(off..off.checked_add(4)?)?;
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
        BPF_H => {
            let b = pkt.get(off..off.checked_add(2)?)?;
            Some(u16::from_be_bytes([b[0], b[1]]) as u32)
        }
        BPF_B => Some(*pkt.get(off)? as u32),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::{Insn, BPF_ACCEPT};

    #[test]
    fn accept_all() {
        assert!(run(&[Insn::ret_k(BPF_ACCEPT)], b"hello"));
    }

    #[test]
    fn drop_all() {
        assert!(!run(&[Insn::ret_k(0)], b"hello"));
    }

    #[test]
    fn ethertype_check() {
        let insns = vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 1),
            Insn::ret_k(BPF_ACCEPT),
            Insn::ret_k(0),
        ];
        let mut pkt = vec![0u8; 14];
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        assert!(run(&insns, &pkt));
        pkt[13] = 0x06;
        assert!(!run(&insns, &pkt));
    }

    #[test]
    fn out_of_bounds_drops() {
        let insns = vec![Insn::ldh_abs(1000), Insn::ret_k(BPF_ACCEPT)];
        assert!(!run(&insns, b"short"));
    }

    /// `ld #len` and `ldx #len` read the wire length; loads stop at `pkt`.
    #[test]
    fn wire_length() {
        let accept = Insn::ret_k(BPF_ACCEPT);
        let ld_len = Insn::stmt(BPF_LD | BPF_W | BPF_LEN, 0);
        let ldx_len = Insn::stmt(BPF_LDX | BPF_W | BPF_LEN, 0);
        let txa = Insn::stmt(BPF_MISC | 0x80, 0);
        let is_1500 = [Insn::jeq_k(1500, 0, 1), accept, Insn::ret_k(0)];
        let pkt = [0; 60];
        for load in [&[ld_len][..], &[ldx_len, txa]] {
            let insns = [load, &is_1500].concat();
            assert!(run_with_len(&insns, &pkt, 1500));
            assert!(!run(&insns, &pkt));
        }
        assert!(run_with_len(&[Insn::ldb_abs(59), accept], &pkt, 1500));
        assert!(!run_with_len(&[Insn::ldb_abs(100), accept], &pkt, 1500));
    }

    #[test]
    fn proto_check() {
        let insns = vec![
            Insn::ldb_abs(23),
            Insn::jeq_k(6, 0, 1),
            Insn::ret_k(BPF_ACCEPT),
            Insn::ret_k(0),
        ];
        let mut pkt = vec![0u8; 34];
        pkt[14] = 0x45;
        pkt[23] = 6;
        assert!(run(&insns, &pkt));
        pkt[23] = 17;
        assert!(!run(&insns, &pkt));
    }

    #[test]
    fn modulo() {
        use crate::bpf::BPF_TAX;
        let is_1 = [Insn::jeq_k(1, 0, 1), Insn::ret_k(1), Insn::ret_k(0)];
        let mod_k = [&[Insn::ldb_abs(0), Insn::mod_k(3)], &is_1[..]].concat();
        assert!(run(&mod_k, &[7]));
        assert!(!run(&mod_k, &[8]));

        // P[1] % P[0]; a zero divisor drops the packet.
        let mod_x = [
            Insn::ldb_abs(0),
            Insn::stmt(BPF_MISC | BPF_TAX, 0),
            Insn::ldb_abs(1),
            Insn::stmt(BPF_ALU | BPF_MOD | BPF_X, 0),
            Insn::ret_k(BPF_ACCEPT),
        ];
        assert!(run(&mod_x, &[3, 7]));
        assert!(!run(&mod_x, &[0, 7]));
    }

    #[test]
    fn scratch_memory() {
        use crate::bpf::{BPF_MEM, BPF_ST};
        let insns = vec![
            Insn::ld_imm(42),
            Insn {
                code: BPF_ST,
                jt: 0,
                jf: 0,
                k: 0,
            },
            Insn::ld_imm(0),
            Insn {
                code: BPF_LD | BPF_MEM,
                jt: 0,
                jf: 0,
                k: 0,
            },
            Insn::jeq_k(42, 0, 1),
            Insn::ret_k(BPF_ACCEPT),
            Insn::ret_k(0),
        ];
        assert!(run(&insns, b"x"));
    }

    #[test]
    fn out_of_range_scratch_load_drops() {
        use crate::bpf::BPF_MEM;
        // M[16] is out of range (16 valid slots: 0..=15).
        let insns = vec![
            Insn {
                code: BPF_LD | BPF_MEM,
                jt: 0,
                jf: 0,
                k: BPF_MEMWORDS,
            },
            Insn::ret_k(BPF_ACCEPT),
        ];
        assert!(!run(&insns, b"x"));
    }

    #[test]
    fn out_of_range_scratch_store_drops() {
        use crate::bpf::BPF_ST;
        let insns = vec![
            Insn::ld_imm(1),
            Insn {
                code: BPF_ST,
                jt: 0,
                jf: 0,
                k: BPF_MEMWORDS,
            },
            Insn::ret_k(BPF_ACCEPT),
        ];
        assert!(!run(&insns, b"x"));
    }
}
