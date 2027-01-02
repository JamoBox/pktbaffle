//! Compiles a parsed filter to extended BPF.
//!
//! Most programs need only [`pktbaffle::compile`](crate::compile) with
//! [`Target::Extended`](crate::Target::Extended), which takes the filter as a
//! string. Use [`compile`] here if you have an [`Expr`].
//!
//! The optimised classic program is translated for the XDP hook, one instruction
//! at a time, so both targets always agree on what a filter matches. The rest of
//! this page describes the result, for those who read or debug it.
//!
//! # Register conventions
//!
//! | Reg | Role |
//! |-----|------|
//! | R0  | Return value (XDP_PASS / XDP_DROP) |
//! | R1  | XDP context pointer (`xdp_md *`) |
//! | R2  | Packet data start, set in prologue, preserved |
//! | R3  | Packet data end, set in prologue, preserved |
//! | R4  | Classic accumulator `A`, zero-extended |
//! | R5  | Scratch: end of the bytes being loaded |
//! | R6  | Classic index register `X`, zero-extended |
//! | R7-R9 | Classic scratch slots `M[0]` to `M[2]` |
//!
//! # Packet loads
//!
//! ```text
//! r5 = r2; r5 += offset + size;    (r5 += r6 first for an indirect load)
//! if r5 > r3: goto drop
//! r4 = ntoh(*(r5 - size))
//! ```
//!
//! If the program computes offsets (it has a `tax` or an `ldx M[k]`), an indirect
//! load starts with `if r6 > 0xffff - offset - size: goto drop`: the verifier only
//! allows adding a register to a packet pointer if it knows a bound for it.
//!
//! As in classic BPF, a load past the end of the packet drops it whatever
//! `not` or `or` surrounds the load.

use crate::ast::Expr;
use crate::bpf;
use crate::codegen::{self, LinkType};
use crate::ebpf::*;
use crate::error::{Error, Result};
use crate::optimizer::CACHE_SLOTS;

/// The verifier rejects packet accesses that end beyond this offset.
const MAX_PACKET_OFF: u32 = 0xffff;

/// Compile a filter expression into an eBPF [`Program`] for the given link type.
///
/// The generated program targets the XDP hook and returns `XDP_PASS` (2) for
/// matching packets and `XDP_DROP` (1) for non-matching packets.
///
/// # Example
///
/// ```
/// use pktbaffle::{ebpf_codegen, parse, LinkType};
///
/// let prog = ebpf_codegen::compile(&parse("arp")?, LinkType::Ethernet)?;
/// let bytes = prog.to_le_bytes(); // for bpf(2), on a little-endian host
/// # Ok::<(), pktbaffle::Error>(())
/// ```
///
/// # Errors
///
/// Returns [`Error::CodegenError`] for whatever [`codegen::compile`] rejects,
/// other than long programs, for packet offsets past 65535, which eBPF cannot
/// address, and for arithmetic that needs more than 3 scratch slots.
pub fn compile(expr: &Expr, link: LinkType) -> Result<Program> {
    translate(&codegen::generate(expr, link, false)?).map(Program::new)
}

/// Copy a 32-bit value. The verifier applies what it learns about a register
/// to plain copies of it too, so a long `portrange` list would have it follow
/// every combination of source and destination ranges. An ALU operation makes
/// the copy a value of its own.
fn copy(dst: u8, src: u8) -> [Insn; 2] {
    [Insn::mov64_reg(dst, src), Insn::or32_imm(dst, 0)]
}

fn translate(prog: &[bpf::Insn]) -> Result<Vec<Insn>> {
    let mut out = vec![
        Insn::ldx_w(R2, R1, 0), // xdp_md->data
        Insn::ldx_w(R3, R1, 4), // xdp_md->data_end
    ];
    // Jumps as (index in `out`, index in `prog`), and where in `out` each
    // instruction of `prog` starts.
    let mut jumps = Vec::new();
    let mut start = Vec::with_capacity(prog.len() + 1);
    let is_drop = |i: &bpf::Insn| *i == bpf::Insn::ret_k(bpf::BPF_DROP);
    let drop = prog.iter().position(is_drop).unwrap_or(prog.len());

    // Otherwise X only ever holds a header length, which has a bound.
    const TAX: u16 = bpf::BPF_MISC | bpf::BPF_TAX;
    const LDX_MEM: u16 = bpf::BPF_LDX | bpf::BPF_MEM;
    let computes_offsets = prog.iter().any(|i| matches!(i.code, TAX | LDX_MEM));

    for (i, &insn) in prog.iter().enumerate() {
        start.push(out.len());
        // ponytail: slots are registers; spill to the stack if filters need
        // more. That takes 16 fields in one expression, evenly nested.
        if insn.code == bpf::BPF_ST && insn.k >= CACHE_SLOTS {
            return Err(Error::CodegenError {
                message: "arithmetic expression needs too much scratch memory for eBPF".into(),
            });
        }
        // Size, ALU, jump and operand bits are the same in both instruction sets.
        let code = insn.code as u8;
        let k = insn.k as i32;
        let (src, imm) = if code & BPF_X != 0 { (R6, 0) } else { (0, k) };
        match (insn.code & 0x07, insn.code & 0xe0) {
            (bpf::BPF_LD, bpf::BPF_LEN) => {
                out.extend([Insn::mov64_reg(R4, R3), Insn::sub64_reg(R4, R2)])
            }
            (bpf::BPF_LD, mode @ (bpf::BPF_ABS | bpf::BPF_IND))
            | (bpf::BPF_LDX, mode @ bpf::BPF_MSH) => {
                let (size, swap) = match insn.code & 0x18 {
                    bpf::BPF_W => (4, Some(Insn::be32(R4))),
                    bpf::BPF_H => (2, Some(Insn::be16(R4))),
                    _ => (1, None),
                };
                let end = insn.k.saturating_add(size);
                if end > MAX_PACKET_OFF {
                    return Err(Error::CodegenError {
                        message: format!("packet offset {} is out of reach of eBPF", insn.k),
                    });
                }
                if mode == bpf::BPF_IND && computes_offsets {
                    jumps.push((out.len(), drop));
                    let max = (MAX_PACKET_OFF - end) as i32;
                    out.push(Insn::new(BPF_JMP | BPF_JGT | BPF_K, R6, 0, 0, max));
                }
                out.push(Insn::mov64_reg(R5, R2));
                if mode == bpf::BPF_IND {
                    out.push(Insn::add64_reg(R5, R6));
                }
                out.push(Insn::add64_imm(R5, end as i32));
                jumps.push((out.len(), drop));
                out.push(Insn::jgt_reg(R5, R3, 0));
                let dst = if mode == bpf::BPF_MSH { R6 } else { R4 };
                let load = BPF_LDX | BPF_MEM | (code & 0x18);
                out.push(Insn::new(load, dst, R5, -(size as i16), 0));
                out.extend(swap);
                if mode == bpf::BPF_MSH {
                    out.extend([Insn::and32_imm(R6, 0x0f), Insn::lsh32_imm(R6, 2)]);
                }
            }
            (bpf::BPF_LD, bpf::BPF_IMM) => {
                out.push(Insn::new(BPF_ALU | BPF_MOV | BPF_K, R4, 0, 0, k))
            }
            (bpf::BPF_LDX, bpf::BPF_IMM) => out.push(Insn::mov64_imm(R6, k)),
            (bpf::BPF_LD, bpf::BPF_MEM) if insn.k < CACHE_SLOTS => {
                out.extend(copy(R4, R7 + insn.k as u8))
            }
            (bpf::BPF_LDX, bpf::BPF_MEM) if insn.k < CACHE_SLOTS => {
                out.push(Insn::mov64_reg(R6, R7 + insn.k as u8))
            }
            (bpf::BPF_ST, _) if insn.k < CACHE_SLOTS => out.extend(copy(R7 + insn.k as u8, R4)),
            (bpf::BPF_MISC, bpf::BPF_TAX) => out.push(Insn::mov64_reg(R6, R4)),
            (bpf::BPF_MISC, bpf::BPF_TXA) => out.extend(copy(R4, R6)),
            (bpf::BPF_ALU, _) if src == R6 => {
                match insn.code & 0xf0 {
                    // Classic BPF drops the packet; eBPF makes a quotient 0
                    // and a remainder the dividend.
                    bpf::BPF_DIV | bpf::BPF_MOD => {
                        jumps.push((out.len(), drop));
                        out.push(Insn::jeq_imm(R6, 0, 0));
                    }
                    // eBPF only looks at the low 5 bits, but everything is
                    // shifted out, as in libpcap.
                    bpf::BPF_LSH | bpf::BPF_RSH => {
                        out.extend([Insn::jle_imm(R6, 31, 1), Insn::mov64_imm(R4, 0)])
                    }
                    _ => {}
                }
                out.push(Insn::new(code, R4, R6, 0, 0));
            }
            (bpf::BPF_ALU, _) => out.push(Insn::new(code, R4, src, 0, imm)),
            (bpf::BPF_JMP, _) if code & 0xf0 == BPF_JA => {
                jumps.push((out.len(), i + 1 + insn.k as usize));
                out.push(Insn::ja(0));
            }
            (bpf::BPF_JMP, _) => {
                // Falling through on "true" needs the opposite test, which
                // `jset` does not have.
                let inverse = match code & 0xf0 {
                    BPF_JEQ => Some(BPF_JNE),
                    BPF_JGT => Some(BPF_JLE),
                    BPF_JGE => Some(BPF_JLT),
                    _ => None,
                };
                let (op, taken, other) = match inverse {
                    Some(op) if insn.jt == 0 => (op, insn.jf, insn.jt),
                    _ => (code & 0xf0, insn.jt, insn.jf),
                };
                // `BPF_JMP` sign-extends its immediate to 64 bits (#132);
                // `BPF_JMP32` does not, but needs Linux 5.1.
                let class = if imm < 0 { BPF_JMP32 } else { BPF_JMP };
                jumps.push((out.len(), i + 1 + taken as usize));
                out.push(Insn::new(class | op | (code & BPF_X), R4, src, 0, imm));
                if other != 0 {
                    jumps.push((out.len(), i + 1 + other as usize));
                    out.push(Insn::ja(0));
                }
            }
            (bpf::BPF_RET, _) => {
                let verdict = if k == 0 { XDP_DROP } else { XDP_PASS };
                out.extend([Insn::mov64_imm(R0, verdict), Insn::exit()]);
            }
            _ => unreachable!("not emitted by the classic code generator: {insn}"),
        }
    }

    // A filter that accepts whatever it can read has no drop of its own.
    start.push(out.len());
    if drop == prog.len() && jumps.iter().any(|&(_, to)| to == drop) {
        out.extend([Insn::mov64_imm(R0, XDP_DROP), Insn::exit()]);
    }
    for (_, to) in &mut jumps {
        *to = start[*to];
    }
    link_jumps(out, &jumps)
}
