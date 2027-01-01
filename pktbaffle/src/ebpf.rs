//! Extended BPF (eBPF) instruction encoding.
//!
//! [`compile`](crate::compile) with [`Target::Extended`](crate::Target::Extended)
//! returns a [`Program`] of these [`Insn`]s. You need this module only to look at
//! the instructions, or to write some by hand. To load a program, its
//! [bytes](Program::to_le_bytes) are enough on a little-endian host.
//!
//! Each instruction is 64 bits: opcode (8), regs (8), offset (16), imm (32).
//! Registers are encoded as `(dst & 0xf) | ((src & 0xf) << 4)` in the `regs` byte.
//!
//! An opcode is a class, such as [`BPF_ALU`], combined with an operation and an
//! operand, or with a size and a mode: `BPF_ALU | BPF_ADD | BPF_K`. The constants
//! have the names and values of the kernel's `linux/bpf.h`. The constructors of
//! [`Insn`] cover everything that pktbaffle emits.

use std::collections::VecDeque;

use crate::error::{Error, Result};

// ── Instruction classes (low 3 bits of opcode) ──────────────────────────────
/// Class: non-standard loads, such as the two-instruction 64-bit constant
/// (`lddw`). pktbaffle never emits it.
pub const BPF_LD: u8 = 0x00;
/// Class: load from memory into a register.
pub const BPF_LDX: u8 = 0x01;
/// Class: store a constant in memory. pktbaffle never emits it.
pub const BPF_ST: u8 = 0x02;
/// Class: store a register in memory. pktbaffle never emits it.
pub const BPF_STX: u8 = 0x03;
/// Class: 32-bit arithmetic. The upper half of `dst` becomes 0.
pub const BPF_ALU: u8 = 0x04;
/// Class: jump, comparing 64 bits.
pub const BPF_JMP: u8 = 0x05;
/// Class: jump, comparing 32 bits. It needs Linux 5.1. pktbaffle emits it only to
/// compare with or test a constant of `0x80000000` or above, as in
/// `ip[12:4] = 0xc0a80001`.
pub const BPF_JMP32: u8 = 0x06;
/// Class: 64-bit arithmetic.
pub const BPF_ALU64: u8 = 0x07;

// ── Size modifiers (bits 4:3, memory class) ──────────────────────────────────
/// Access size: 32 bits.
pub const BPF_W: u8 = 0x00;
/// Access size: 16 bits.
pub const BPF_H: u8 = 0x08;
/// Access size: 8 bits.
pub const BPF_B: u8 = 0x10;
/// Access size: 64 bits.
pub const BPF_DW: u8 = 0x18;

// ── Mode modifier (bits 7:5, memory class) ───────────────────────────────────
/// Access mode: ordinary memory, at a register plus `off`.
pub const BPF_MEM: u8 = 0x60;

// ── Source operand (bit 3, ALU/JMP) ─────────────────────────────────────────
/// Second operand of an ALU or jump instruction: the constant `imm`.
pub const BPF_K: u8 = 0x00;
/// Second operand of an ALU or jump instruction: the `src` register.
pub const BPF_X: u8 = 0x08;

// ── 32-bit ALU operations (high nibble of opcode) ────────────────────────────
/// ALU operation: `dst += v`, where `v` is the operand that [`BPF_K`] or
/// [`BPF_X`] selects.
pub const BPF_ADD: u8 = 0x00;
/// ALU operation: `dst -= v`.
pub const BPF_SUB: u8 = 0x10;
/// ALU operation: `dst *= v`.
pub const BPF_MUL: u8 = 0x20;
/// ALU operation: `dst /= v`, unsigned.
pub const BPF_DIV: u8 = 0x30;
/// ALU operation: `dst |= v`.
pub const BPF_OR: u8 = 0x40;
/// ALU operation: `dst &= v`.
pub const BPF_AND: u8 = 0x50;
/// ALU operation: `dst <<= v`.
pub const BPF_LSH: u8 = 0x60;
/// ALU operation: `dst >>= v`, filling with zeros.
pub const BPF_RSH: u8 = 0x70;
/// ALU operation: `dst %= v`, unsigned.
pub const BPF_MOD: u8 = 0x90;
/// ALU operation: `dst ^= v`.
pub const BPF_XOR: u8 = 0xa0;
/// ALU operation: `dst = v`.
pub const BPF_MOV: u8 = 0xb0;
/// Byte swap (ALU class only). Bit 3 of the opcode selects [`BPF_TO_LE`] or
/// [`BPF_TO_BE`]; `imm` is the width in bits (16, 32 or 64).
pub const BPF_END: u8 = 0xd0;
/// [`BPF_END`] direction: convert from host order to little-endian.
pub const BPF_TO_LE: u8 = 0x00;
/// [`BPF_END`] direction: convert from host order to big-endian (network order).
pub const BPF_TO_BE: u8 = 0x08;

// ── Jump operations (high nibble of opcode) ──────────────────────────────────
/// Jump operation: always, by `off` instructions.
pub const BPF_JA: u8 = 0x00;
/// Jump operation: by `off` if `dst == v`, where `v` is the operand that
/// [`BPF_K`] or [`BPF_X`] selects. Otherwise the next instruction runs.
pub const BPF_JEQ: u8 = 0x10;
/// Jump operation: if `dst > v`, unsigned.
pub const BPF_JGT: u8 = 0x20;
/// Jump operation: if `dst >= v`, unsigned.
pub const BPF_JGE: u8 = 0x30;
/// Jump operation: if `dst & v` is not 0.
pub const BPF_JSET: u8 = 0x40;
/// Jump operation: if `dst != v`.
pub const BPF_JNE: u8 = 0x50;
/// Jump operation: if `dst < v`, unsigned.
pub const BPF_JLT: u8 = 0xa0;
/// Jump operation: if `dst <= v`, unsigned.
pub const BPF_JLE: u8 = 0xb0;
/// Jump operation: end the program and return [`R0`].
pub const BPF_EXIT: u8 = 0x90;

// ── Registers ────────────────────────────────────────────────────────────────

/// Return value register. Set to [`XDP_PASS`] or [`XDP_DROP`] before `exit`.
pub const R0: u8 = 0;
/// First function argument; holds the XDP context pointer (`xdp_md *`).
pub const R1: u8 = 1;
/// Packet data start — loaded from `xdp_md->data` in the prologue.
pub const R2: u8 = 2;
/// Packet data end — loaded from `xdp_md->data_end` in the prologue.
pub const R3: u8 = 3;
/// Classic accumulator `A`: loaded packet values and computed results.
pub const R4: u8 = 4;
/// Address scratch register: end of the bytes being loaded.
pub const R5: u8 = 5;
/// Classic index register `X`: IP header length, or a value to compare with.
pub const R6: u8 = 6;
/// Classic scratch slot `M[0]`.
pub const R7: u8 = 7;
/// Frame pointer (read-only stack base).
pub const R10: u8 = 10;

// ── XDP return codes ─────────────────────────────────────────────────────────

/// XDP return code: drop the packet and recycle the buffer.
pub const XDP_DROP: i32 = 1;
/// XDP return code: pass the packet up the networking stack.
pub const XDP_PASS: i32 = 2;

/// A single eBPF instruction (8 bytes).
///
/// This is the layout of the kernel's `struct bpf_insn` on little-endian hosts.
/// On big-endian hosts the kernel has `dst` in the high half of `regs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Insn {
    /// Opcode: class, operation and operand, or class, size and mode.
    pub code: u8,
    /// Packed registers: `(dst & 0xf) | ((src & 0xf) << 4)`.
    pub regs: u8,
    /// Signed offset: of a jump, in instructions after the next one, or of a
    /// memory access, in bytes from the address register.
    pub off: i16,
    /// Constant operand.
    pub imm: i32,
}

impl Insn {
    /// Construct an eBPF instruction from its raw fields.
    ///
    /// `dst` and `src` are register numbers (0–10); they are packed into the
    /// `regs` byte automatically as `(dst & 0xf) | ((src & 0xf) << 4)`.
    #[inline]
    pub fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst & 0xf) | ((src & 0xf) << 4),
            off,
            imm,
        }
    }

    /// Destination register number (low nibble of `regs`).
    #[inline]
    pub fn dst(&self) -> u8 {
        self.regs & 0xf
    }

    /// Source register number (high nibble of `regs`).
    #[inline]
    pub fn src(&self) -> u8 {
        (self.regs >> 4) & 0xf
    }

    // ── 64-bit ALU ───────────────────────────────────────────────────────────

    /// `dst = src` (64-bit register copy).
    pub fn mov64_reg(dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)
    }

    /// `dst = imm` (64-bit, sign-extended).
    pub fn mov64_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)
    }

    /// `dst += src` (64-bit).
    pub fn add64_reg(dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0)
    }

    /// `dst += imm` (64-bit, sign-extended immediate).
    pub fn add64_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)
    }

    /// `dst -= src` (64-bit).
    pub fn sub64_reg(dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU64 | BPF_SUB | BPF_X, dst, src, 0, 0)
    }

    // ── 32-bit ALU ───────────────────────────────────────────────────────────

    /// `dst &= imm` (32-bit).
    pub fn and32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_AND | BPF_K, dst, 0, 0, imm)
    }

    /// `dst |= imm` (32-bit).
    pub fn or32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_OR | BPF_K, dst, 0, 0, imm)
    }

    /// `dst ^= imm` (32-bit).
    pub fn xor32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_XOR | BPF_K, dst, 0, 0, imm)
    }

    /// `dst += imm` (32-bit).
    pub fn add32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_ADD | BPF_K, dst, 0, 0, imm)
    }

    /// `dst -= imm` (32-bit).
    pub fn sub32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_SUB | BPF_K, dst, 0, 0, imm)
    }

    /// `dst *= imm` (32-bit).
    pub fn mul32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_MUL | BPF_K, dst, 0, 0, imm)
    }

    /// `dst /= imm` (32-bit).
    pub fn div32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_DIV | BPF_K, dst, 0, 0, imm)
    }

    /// `dst %= imm` (32-bit).
    pub fn mod32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_MOD | BPF_K, dst, 0, 0, imm)
    }

    /// `dst >>= imm` (32-bit logical right shift).
    pub fn rsh32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_RSH | BPF_K, dst, 0, 0, imm)
    }

    /// `dst <<= imm` (32-bit logical left shift).
    pub fn lsh32_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_LSH | BPF_K, dst, 0, 0, imm)
    }

    // ── Byte swap (BPF_END) ──────────────────────────────────────────────────

    /// `dst = htobe16(dst)`: convert the low 16 bits from host to big-endian
    /// order, zero-extended to 64 bits. On a big-endian host this only
    /// truncates.
    pub fn be16(dst: u8) -> Self {
        Self::new(BPF_ALU | BPF_END | BPF_TO_BE, dst, 0, 0, 16)
    }

    /// `dst = htobe32(dst)`: convert the low 32 bits from host to big-endian
    /// order, zero-extended to 64 bits. On a big-endian host this only
    /// truncates.
    pub fn be32(dst: u8) -> Self {
        Self::new(BPF_ALU | BPF_END | BPF_TO_BE, dst, 0, 0, 32)
    }

    // ── Memory loads (LDX MEM) ───────────────────────────────────────────────

    /// `dst = *(u8 *)(src + off)`.
    pub fn ldx_b(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | BPF_B, dst, src, off, 0)
    }

    /// `dst = *(u16 *)(src + off)`, zero-extended.
    ///
    /// The load is in **host** byte order, not network order: follow it with
    /// [`Insn::be16`] before comparing a big-endian packet field with a
    /// network-order constant.
    pub fn ldx_h(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | BPF_H, dst, src, off, 0)
    }

    /// `dst = *(u32 *)(src + off)`, zero-extended.
    ///
    /// Host byte order, like [`Insn::ldx_h`]: follow with [`Insn::be32`] for a
    /// big-endian packet field.
    pub fn ldx_w(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | BPF_W, dst, src, off, 0)
    }

    // ── Jumps ────────────────────────────────────────────────────────────────

    /// Unconditional jump: `PC += off + 1`.
    pub fn ja(off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JA, 0, 0, off, 0)
    }

    /// `if dst == imm: PC += off + 1`.
    pub fn jeq_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JEQ | BPF_K, dst, 0, off, imm)
    }

    /// `if dst != imm: PC += off + 1`.
    pub fn jne_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JNE | BPF_K, dst, 0, off, imm)
    }

    /// `if dst > imm: PC += off + 1` (unsigned).
    pub fn jgt_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JGT | BPF_K, dst, 0, off, imm)
    }

    /// `if dst >= imm: PC += off + 1` (unsigned).
    pub fn jge_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JGE | BPF_K, dst, 0, off, imm)
    }

    /// `if dst < imm: PC += off + 1` (unsigned).
    pub fn jlt_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JLT | BPF_K, dst, 0, off, imm)
    }

    /// `if dst <= imm: PC += off + 1` (unsigned).
    pub fn jle_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JLE | BPF_K, dst, 0, off, imm)
    }

    /// `if dst & imm != 0: PC += off + 1`.
    pub fn jset_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JSET | BPF_K, dst, 0, off, imm)
    }

    /// `if dst > src: PC += off + 1` (unsigned, register comparison).
    pub fn jgt_reg(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JGT | BPF_X, dst, src, off, 0)
    }

    /// Program exit (returns R0 to the kernel).
    pub fn exit() -> Self {
        Self::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
    }

    /// Encode as 8 raw bytes (little-endian). This matches the kernel's
    /// `struct bpf_insn` on little-endian hosts only.
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.code;
        b[1] = self.regs;
        b[2..4].copy_from_slice(&self.off.to_le_bytes());
        b[4..8].copy_from_slice(&self.imm.to_le_bytes());
        b
    }
}

/// A compiled eBPF program for the XDP hook.
///
/// Comes from [`compile`](crate::compile) with
/// [`Target::Extended`](crate::Target::Extended), which also says what it takes
/// to load one.
#[derive(Debug, Clone)]
pub struct Program {
    insns: Vec<Insn>,
}

impl Program {
    pub(crate) fn new(insns: Vec<Insn>) -> Self {
        Self { insns }
    }

    /// The instruction slice.
    pub fn instructions(&self) -> &[Insn] {
        &self.insns
    }

    /// Number of instructions in the program.
    pub fn len(&self) -> usize {
        self.insns.len()
    }

    /// Returns `true` if the program contains no instructions.
    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Encode as raw bytes (8 bytes per instruction, little-endian). `bpf(2)`
    /// takes them as they are on little-endian hosts only; see [`Insn`].
    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.insns.len() * 8);
        for insn in &self.insns {
            out.extend_from_slice(&insn.to_le_bytes());
        }
        out
    }
}
// ── Jump linking ─────────────────────────────────────────────────────────────

/// Age, in instructions, at which a way to a jump target is renewed by a relay.
/// Half of `i16::MAX`: the other half is room for the relays of one group.
const RELAY_SPACING: usize = i16::MAX as usize / 2;

/// Fill in every jump's `off`, inserting `ja` relays where a distance does not
/// fit in an `i16` (#200).
///
/// `jumps` holds `(jump index, target index)` for every jump in `insns`, in any
/// order; targets are absolute and forward. A program in which every distance
/// fits comes back with only the offsets filled in. Otherwise it is rebuilt
/// from the end: whatever follows the write position is final, so an offset is
/// known as soon as it is written. When the nearest way to a still-wanted
/// target gets `RELAY_SPACING` old, a `ja` to it is added (grouped with others
/// nearly as old, behind a `ja` over the group where code falls through), and
/// all earlier jumps to that target share it. Linear in the output length.
///
/// Relays may separate any two instructions, so `insns` must not contain the
/// two-slot `lddw`. Fails if so many targets are live at once that their
/// relays cannot stay in range.
pub(crate) fn link_jumps(mut insns: Vec<Insn>, jumps: &[(usize, usize)]) -> Result<Vec<Insn>> {
    if jumps
        .iter()
        .all(|&(from, to)| to - from - 1 <= i16::MAX as usize)
    {
        for &(from, to) in jumps {
            insns[from].off = (to - from - 1) as i16;
        }
        return Ok(insns);
    }

    let len = insns.len();
    let mut target = vec![0; len]; // 0: not a jump
    let mut first = vec![len; len]; // earliest jump to each instruction
    for &(from, to) in jumps {
        target[from] = to;
        first[to] = first[to].min(from);
    }

    // `out` is the program backwards, and positions below are indices into it.
    let mut out: Vec<Insn> = Vec::with_capacity(len + len / 64);
    let mut latest = vec![0; len]; // nearest way to each target so far
    let mut ageing = VecDeque::new(); // (position, target), oldest first
    for i in (0..len).rev() {
        // Relays between instructions `i` and `i + 1`.
        let start = out.len();
        if matches!(ageing.front(), Some(&(pos, _)) if start - pos >= RELAY_SPACING) {
            // Take those nearly as old too, to share one `ja` over the group.
            while let Some(&(pos, to)) = ageing.front() {
                if pos + RELAY_SPACING - RELAY_SPACING / 16 > start {
                    break;
                }
                ageing.pop_front();
                if first[to] <= i {
                    let relay = Insn::ja(offset(out.len(), latest[to])?);
                    latest[to] = out.len();
                    ageing.push_back((out.len(), to));
                    out.push(relay);
                }
            }
            if out.len() - start > RELAY_SPACING / 2 {
                return Err(too_far());
            }
            let falls_through =
                !matches!(insns[i].code, c if c == BPF_JMP | BPF_JA || c == BPF_JMP | BPF_EXIT);
            if falls_through && out.len() > start {
                out.push(Insn::ja(offset(out.len(), start - 1)?));
            }
        }

        let mut insn = insns[i];
        if target[i] != 0 {
            insn.off = offset(out.len(), latest[target[i]])?;
        }
        if first[i] < len {
            latest[i] = out.len();
            ageing.push_back((out.len(), i));
        }
        out.push(insn);
    }
    out.reverse();
    Ok(out)
}

/// `off` of a jump written at position `from` to position `to < from` of a
/// program being built backwards.
fn offset(from: usize, to: usize) -> Result<i16> {
    i16::try_from(from - to - 1).map_err(|_| too_far())
}

fn too_far() -> Error {
    Error::CodegenError {
        message: "filter expression is too complex: eBPF jump offset overflow".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `len` instructions that record their own index in `imm`, with a
    /// conditional jump wherever `jumps` says.
    fn program(len: usize, jumps: &[(usize, usize)]) -> Vec<Insn> {
        let mut insns: Vec<_> = (0..len).map(|i| Insn::mov64_imm(R0, i as i32)).collect();
        for &(from, _) in jumps {
            insns[from] = Insn::jeq_imm(R4, from as i32, 0);
        }
        insns[len - 1] = Insn::exit();
        insns
    }

    /// Link, then check that both edges of every instruction still lead where
    /// they did and that no relay is dead code (the kernel rejects that).
    /// Returns the number of instructions added.
    fn link_and_check(len: usize, jumps: &[(usize, usize)]) -> usize {
        let insns = program(len, jumps);
        let out = link_jumps(insns.clone(), jumps).unwrap();

        // The original instruction that execution at `pc` reaches.
        let land = |mut pc: usize| {
            while out[pc].code == BPF_JMP | BPF_JA {
                pc += 1 + usize::try_from(out[pc].off).unwrap();
            }
            pc
        };
        let at: Vec<usize> = (0..out.len())
            .filter(|&pc| out[pc].code != BPF_JMP | BPF_JA)
            .collect();
        assert_eq!(at.len(), len, "original instructions, once each");
        for &(from, to) in jumps {
            let pc = at[from];
            let off = usize::try_from(out[pc].off).unwrap();
            assert_eq!(land(pc + 1 + off), at[to], "jump {from} -> {to}");
        }
        for i in 0..len - 1 {
            assert_eq!(land(at[i] + 1), at[i + 1], "fall-through of {i}");
        }

        let mut reached = vec![false; out.len()];
        reached[0] = true;
        for (pc, insn) in out.iter().enumerate() {
            assert!(reached[pc], "unreachable instruction at {pc}");
            if insn.code == BPF_JMP | BPF_EXIT {
                continue;
            }
            if insn.code != BPF_JMP | BPF_JA {
                reached[pc + 1] = true;
            }
            if insn.code & 7 == BPF_JMP {
                reached[pc + 1 + insn.off as usize] = true;
            }
        }
        out.len() - len
    }

    const MAX: usize = i16::MAX as usize;

    #[test]
    fn a_jump_of_32767_needs_no_relay() {
        assert_eq!(link_and_check(MAX + 10, &[(0, MAX + 1)]), 0);
    }

    #[test]
    fn a_jump_of_32768_gets_a_relay() {
        // Renewed every half range: twice a `ja` over and a relay.
        assert_eq!(link_and_check(MAX + 10, &[(0, MAX + 2)]), 4);
    }

    #[test]
    fn a_relay_can_need_a_further_relay() {
        let added = link_and_check(10 * MAX, &[(0, 10 * MAX - 1)]);
        assert!((18..50).contains(&added), "{added}");
    }

    #[test]
    fn jumps_to_one_target_share_its_relays() {
        let len = 200_000;
        let jumps: Vec<_> = (0..len - 1).step_by(10).map(|i| (i, len - 1)).collect();
        let added = link_and_check(len, &jumps);
        assert!(added < 30, "{added}");
    }

    #[test]
    fn overlapping_jumps_to_many_targets() {
        let jumps: Vec<_> = (0..1000).map(|i| (i, 100_000 + 7 * i)).collect();
        link_and_check(120_000, &jumps);
    }

    #[test]
    fn too_many_live_targets_is_an_error() {
        let n = 3 * MAX;
        let jumps: Vec<_> = (0..n).map(|i| (i, n + i)).collect();
        let out = link_jumps(program(2 * n + 1, &jumps), &jumps);
        assert!(matches!(out, Err(Error::CodegenError { .. })));
    }
}
