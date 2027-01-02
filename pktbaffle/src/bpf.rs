//! Classic BPF (cBPF) instruction encoding.
//!
//! [`compile`](crate::compile) with [`Target::Classic`](crate::Target::Classic)
//! returns a [`Program`] of these [`Insn`]s. You need this module only to look at
//! the instructions, or to write some by hand.
//!
//! Each instruction is a 64-bit struct: opcode (16), jump-true (8),
//! jump-false (8), constant (32).  [`Insn`] has the layout of the kernel's
//! `struct bpf_insn` / `struct sock_filter`, in host byte order like them.
//!
//! # The machine
//!
//! A classic BPF program has two 32-bit registers, the accumulator `A` and the
//! index register `X`, and 16 slots of scratch memory, `M[0]` to `M[15]`. Packet
//! fields are read in network byte order, and reading past the end of the packet
//! drops it. Jumps only go forward, so every program ends.
//!
//! An opcode is a class, such as [`BPF_LD`], combined with a size and a mode, or
//! with an operation and an operand: `BPF_JMP | BPF_JEQ | BPF_K`. The constants
//! have the names and values of `linux/filter.h` and `pcap/bpf.h`.
//!
//! # Example
//!
//! Accept IPv4 packets in Ethernet frames, as the filter `ip` does:
//!
//! ```
//! use pktbaffle::bpf::{Insn, BPF_ACCEPT, BPF_DROP};
//! use pktbaffle::{compile, LinkType, Target};
//!
//! let insns = [
//!     Insn::ldh_abs(12),          // A = the EtherType
//!     Insn::jeq_k(0x0800, 0, 1),  // if A != 0x0800, skip one instruction
//!     Insn::ret_k(BPF_ACCEPT),
//!     Insn::ret_k(BPF_DROP),
//! ];
//! let prog = compile("ip", LinkType::Ethernet, Target::Classic)?;
//! assert_eq!(prog.instructions(), insns);
//! # Ok::<(), pktbaffle::Error>(())
//! ```

// ── Instruction classes ──────────────────────────────────────────────────────
/// Class: load a value into the accumulator `A`.
pub const BPF_LD: u16 = 0x00;
/// Class: load a value into the index register `X`.
pub const BPF_LDX: u16 = 0x01;
/// Class: store `A` in scratch memory, `M[k] = A`.
pub const BPF_ST: u16 = 0x02;
/// Class: store `X` in scratch memory, `M[k] = X`.
pub const BPF_STX: u16 = 0x03;
/// Class: arithmetic on `A`.
pub const BPF_ALU: u16 = 0x04;
/// Class: jump, always forward.
pub const BPF_JMP: u16 = 0x05;
/// Class: return, which ends the program. 0 drops the packet; anything else
/// accepts it, up to that many bytes.
pub const BPF_RET: u16 = 0x06;
/// Class: copy between `A` and `X`.
pub const BPF_MISC: u16 = 0x07;

// ── Size modifiers (LD/LDX) ──────────────────────────────────────────────────
/// Load size: a 32-bit word.
pub const BPF_W: u16 = 0x00;
/// Load size: a 16-bit half-word.
pub const BPF_H: u16 = 0x08;
/// Load size: one byte.
pub const BPF_B: u16 = 0x10;

// ── Mode modifiers (LD/LDX) ─────────────────────────────────────────────────
/// Load mode: the constant `k`.
pub const BPF_IMM: u16 = 0x00;
/// Load mode: the packet at offset `k`.
pub const BPF_ABS: u16 = 0x20;
/// Load mode: the packet at offset `X + k`.
pub const BPF_IND: u16 = 0x40;
/// Load mode: the scratch memory slot `M[k]`.
pub const BPF_MEM: u16 = 0x60;
/// Load mode: the length of the packet.
pub const BPF_LEN: u16 = 0x80;
/// Load mode: `4 * (P[k] & 0xf)`, the length of an IPv4 header that starts at
/// `k`. Only for a byte load into `X`.
pub const BPF_MSH: u16 = 0xa0;

// ── ALU operations ───────────────────────────────────────────────────────────
/// ALU operation: `A += v`, where `v` is the operand that [`BPF_K`] or
/// [`BPF_X`] selects.
pub const BPF_ADD: u16 = 0x00;
/// ALU operation: `A -= v`.
pub const BPF_SUB: u16 = 0x10;
/// ALU operation: `A *= v`.
pub const BPF_MUL: u16 = 0x20;
/// ALU operation: `A /= v`, unsigned. A zero in `X` drops the packet.
pub const BPF_DIV: u16 = 0x30;
/// ALU operation: `A |= v`.
pub const BPF_OR: u16 = 0x40;
/// ALU operation: `A &= v`.
pub const BPF_AND: u16 = 0x50;
/// ALU operation: `A <<= v`.
pub const BPF_LSH: u16 = 0x60;
/// ALU operation: `A >>= v`, filling with zeros.
pub const BPF_RSH: u16 = 0x70;
/// ALU operation: `A = -A`. Takes no operand.
pub const BPF_NEG: u16 = 0x80;
/// ALU operation: `A %= v`, unsigned. A zero in `X` drops the packet.
pub const BPF_MOD: u16 = 0x90;
/// ALU operation: `A ^= v`.
pub const BPF_XOR: u16 = 0xa0;

// ── Jump operations ──────────────────────────────────────────────────────────
/// Jump operation: always, by `k` instructions.
pub const BPF_JA: u16 = 0x00;
/// Jump operation: by `jt` if `A == v`, else by `jf`. `v` is the operand that
/// [`BPF_K`] or [`BPF_X`] selects.
pub const BPF_JEQ: u16 = 0x10;
/// Jump operation: by `jt` if `A > v` (unsigned), else by `jf`.
pub const BPF_JGT: u16 = 0x20;
/// Jump operation: by `jt` if `A >= v` (unsigned), else by `jf`.
pub const BPF_JGE: u16 = 0x30;
/// Jump operation: by `jt` if `A & v` is not 0, else by `jf`.
pub const BPF_JSET: u16 = 0x40;

// ── Source operand ───────────────────────────────────────────────────────────
/// Operand of an ALU, jump or return instruction: the constant `k`.
pub const BPF_K: u16 = 0x00;
/// Operand of an ALU or jump instruction: the index register `X`.
pub const BPF_X: u16 = 0x08;

// ── Return value source ──────────────────────────────────────────────────────
/// Operand of a return instruction: the accumulator `A`.
pub const BPF_A: u16 = 0x10;

// ── MISC operations ──────────────────────────────────────────────────────────
/// Misc operation: copy `A` to `X`.
pub const BPF_TAX: u16 = 0x00;
/// Misc operation: copy `X` to `A`.
pub const BPF_TXA: u16 = 0x80;

// ── Pseudo-constant: return "accept this packet" ────────────────────────────
/// A return value meaning "accept the full packet".
pub const BPF_ACCEPT: u32 = 0xffff_ffff;
/// A return value meaning "drop the packet".
pub const BPF_DROP: u32 = 0;

/// The longest classic BPF program the Linux kernel accepts (`BPF_MAXINSNS`):
/// `setsockopt(SO_ATTACH_FILTER)` fails with `EINVAL` for a longer one.
/// [`crate::compile`] with [`crate::Target::Classic`] returns
/// [`crate::Error::CodegenError`] rather than a program over this length.
///
/// Linux can refuse a shorter program too, with `ENOMEM`: it expands each
/// instruction, a packet load to 9-19, and charges the result to the socket
/// (`net.core.optmem_max`).
pub const BPF_MAXINSNS: usize = 4096;

/// How many scratch slots `M[]` a classic program has.
pub(crate) const BPF_MEMWORDS: u32 = 16;

/// `SKF_AD_OFF + SKF_AD_PKTTYPE`: a load here gives the `PACKET_*` type of the
/// packet, which Linux keeps in its metadata.
pub(crate) const SKF_AD_PKTTYPE: u32 = 0xffff_f000 + 4;
/// `SKF_AD_OFF + SKF_AD_IFINDEX`: a load here gives the index of the interface
/// the packet was seen on.
pub(crate) const SKF_AD_IFINDEX: u32 = 0xffff_f000 + 8;
/// `SKF_AD_OFF + SKF_AD_VLAN_TAG`: a load here gives the VLAN tag that Linux
/// moved from the packet to its metadata.
pub(crate) const SKF_AD_VLAN_TAG: u32 = 0xffff_f000 + 44;
/// `SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT`: 1 if there is such a tag, else 0.
pub(crate) const SKF_AD_VLAN_TAG_PRESENT: u32 = 0xffff_f000 + 48;

/// A single classic BPF instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Insn {
    /// Opcode word (class | size | mode or op | src).
    pub code: u16,
    /// Jump offset if comparison is true.
    pub jt: u8,
    /// Jump offset if comparison is false.
    pub jf: u8,
    /// Immediate constant / memory slot / packet offset.
    pub k: u32,
}

impl Insn {
    /// Any instruction but a conditional jump (the kernel's `BPF_STMT`).
    pub(crate) fn stmt(code: u16, k: u32) -> Self {
        Self::jump(code, k, 0, 0)
    }

    /// A conditional jump (the kernel's `BPF_JUMP`).
    pub(crate) fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }

    /// Load a 32-bit word from the packet at absolute offset `k`.
    #[inline]
    pub fn ldw_abs(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_W | BPF_ABS, k)
    }

    /// Load a 16-bit half-word from the packet at absolute offset `k`.
    #[inline]
    pub fn ldh_abs(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_H | BPF_ABS, k)
    }

    /// Load a byte from the packet at absolute offset `k`.
    #[inline]
    pub fn ldb_abs(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_B | BPF_ABS, k)
    }

    /// Load a 32-bit word from the packet at (X + `k`).
    #[inline]
    pub fn ldw_ind(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_W | BPF_IND, k)
    }

    /// Load a byte from the packet at (X + `k`).
    #[inline]
    pub fn ldb_ind(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_B | BPF_IND, k)
    }

    /// Load a 16-bit half-word from the packet at (X + `k`).
    #[inline]
    pub fn ldh_ind(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_H | BPF_IND, k)
    }

    /// BPF_MSH: load `4*(P[k:1] & 0xf)` into X (computes IPv4 IHL).
    #[inline]
    pub fn ldx_msh(k: u32) -> Self {
        Self::stmt(BPF_LDX | BPF_B | BPF_MSH, k)
    }

    /// Load 32-bit immediate into X.
    #[inline]
    pub fn ldx_imm(k: u32) -> Self {
        Self::stmt(BPF_LDX | BPF_W | BPF_IMM, k)
    }

    /// Load immediate into A.
    #[inline]
    pub fn ld_imm(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_IMM, k)
    }

    /// AND accumulator with constant `k`.
    #[inline]
    pub fn and_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_AND | BPF_K, k)
    }

    /// OR accumulator with constant `k`.
    #[inline]
    pub fn or_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_OR | BPF_K, k)
    }

    /// RSH accumulator by `k` bits.
    #[inline]
    pub fn rsh_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_RSH | BPF_K, k)
    }

    /// ADD constant `k` to accumulator.
    #[inline]
    pub fn add_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_ADD | BPF_K, k)
    }

    /// SUB constant `k` from accumulator.
    #[inline]
    pub fn sub_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_SUB | BPF_K, k)
    }

    /// MUL accumulator by constant `k`.
    #[inline]
    pub fn mul_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_MUL | BPF_K, k)
    }

    /// DIV accumulator by constant `k`.
    #[inline]
    pub fn div_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_DIV | BPF_K, k)
    }

    /// MOD accumulator by constant `k`.
    #[inline]
    pub fn mod_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_MOD | BPF_K, k)
    }

    /// LSH accumulator by `k` bits.
    #[inline]
    pub fn lsh_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_LSH | BPF_K, k)
    }

    /// XOR accumulator with constant `k`.
    #[inline]
    pub fn xor_k(k: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_XOR | BPF_K, k)
    }

    /// Jump: `A == k` → jt, else jf.
    #[inline]
    pub fn jeq_k(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JEQ | BPF_K, k, jt, jf)
    }

    /// Jump: `A > k` → jt, else jf.
    #[inline]
    pub fn jgt_k(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JGT | BPF_K, k, jt, jf)
    }

    /// Jump: `A >= k` → jt, else jf.
    #[inline]
    pub fn jge_k(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JGE | BPF_K, k, jt, jf)
    }

    /// Jump: `A & k != 0` → jt, else jf.
    #[inline]
    pub fn jset_k(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JSET | BPF_K, k, jt, jf)
    }

    /// Jump: `A == X` → jt, else jf.
    #[inline]
    pub fn jeq_x(jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JEQ | BPF_X, 0, jt, jf)
    }

    /// Jump: `A > X` → jt, else jf.
    #[inline]
    pub fn jgt_x(jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JGT | BPF_X, 0, jt, jf)
    }

    /// Jump: `A >= X` → jt, else jf.
    #[inline]
    pub fn jge_x(jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JGE | BPF_X, 0, jt, jf)
    }

    /// Jump: `A & X != 0` → jt, else jf.
    #[inline]
    pub fn jset_x(jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JSET | BPF_X, 0, jt, jf)
    }

    /// Copy accumulator to X register (`A → X`).
    #[inline]
    pub fn tax() -> Self {
        Self::stmt(BPF_MISC | BPF_TAX, 0)
    }

    /// Store accumulator to scratch memory slot `k` (`M[k] = A`).
    #[inline]
    pub fn st(k: u32) -> Self {
        Self::stmt(BPF_ST, k)
    }

    /// Load X register from scratch memory slot `k` (`X = M[k]`).
    #[inline]
    pub fn ldx_mem(k: u32) -> Self {
        Self::stmt(BPF_LDX | BPF_W | BPF_MEM, k)
    }

    /// Load accumulator from scratch memory slot `k` (`A = M[k]`).
    #[inline]
    pub(crate) fn ld_mem(k: u32) -> Self {
        Self::stmt(BPF_LD | BPF_MEM, k)
    }

    /// Copy X register to accumulator (`X → A`).
    #[inline]
    pub(crate) fn txa() -> Self {
        Self::stmt(BPF_MISC | BPF_TXA, 0)
    }

    /// Add X register to accumulator (`A += X`).
    #[inline]
    pub(crate) fn add_x() -> Self {
        Self::stmt(BPF_ALU | BPF_ADD | BPF_X, 0)
    }

    /// Unconditional jump forward by `offset` instructions.
    #[inline]
    pub fn ja(offset: u32) -> Self {
        Self::stmt(BPF_JMP | BPF_JA, offset)
    }

    /// Return with immediate value `k`.
    #[inline]
    pub fn ret_k(k: u32) -> Self {
        Self::stmt(BPF_RET | BPF_K, k)
    }

    /// Encode as 8 raw bytes (little-endian). This matches the kernel's
    /// `struct sock_filter` on little-endian hosts only.
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&self.code.to_le_bytes());
        b[2] = self.jt;
        b[3] = self.jf;
        b[4..8].copy_from_slice(&self.k.to_le_bytes());
        b
    }
}

impl std::fmt::Display for Insn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_insn(f, self, None)
    }
}

/// Returns `true` if `code` is one of the exact cBPF opcodes that libpcap's
/// `bpf_filter()` and the Linux kernel's `bpf_check_classic()` execute and
/// that [`crate::vm`] implements. Stray bits (`RET|X`, `LD|B|IMM`, `NEG|X`,
/// `ST` with size bits, MISC codes other than TAX/TXA, ...) are not valid.
pub(crate) fn is_valid_opcode(code: u16) -> bool {
    let (size, mode, op) = (code & 0x18, code & 0xe0, code & 0xf0);
    let src = code & 0x08;
    code <= 0xff
        && match code & 0x07 {
            BPF_LD => matches!(
                (size, mode),
                (BPF_W | BPF_H | BPF_B, BPF_ABS | BPF_IND) | (BPF_W, BPF_IMM | BPF_MEM | BPF_LEN)
            ),
            BPF_LDX => matches!(
                (size, mode),
                (BPF_W, BPF_IMM | BPF_MEM | BPF_LEN) | (BPF_B, BPF_MSH)
            ),
            BPF_ST | BPF_STX => code & 0xf8 == 0,
            BPF_ALU => match op {
                BPF_NEG => src == BPF_K,
                BPF_ADD | BPF_SUB | BPF_MUL | BPF_DIV | BPF_OR | BPF_AND | BPF_LSH | BPF_RSH
                | BPF_MOD | BPF_XOR => true,
                _ => false,
            },
            BPF_JMP => match op {
                BPF_JA => src == BPF_K,
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => true,
                _ => false,
            },
            BPF_RET => code == BPF_RET | BPF_K || code == BPF_RET | BPF_A,
            _ => code == BPF_MISC | BPF_TAX || code == BPF_MISC | BPF_TXA,
        }
}

/// Format a single instruction, optionally with its program counter so that
/// jump targets can be printed as absolute instruction indices (matching
/// libpcap's `bpf_dump` output). With `pc = None` (standalone `Insn` Display)
/// jump offsets are printed as raw relative values.
fn fmt_insn(f: &mut std::fmt::Formatter<'_>, insn: &Insn, pc: Option<usize>) -> std::fmt::Result {
    let code = insn.code;
    let k = insn.k;
    if !is_valid_opcode(code) {
        return write!(f, "{:<8} 0x{:04x}  ; invalid opcode", ".word", code);
    }
    let class = code & 0x07;
    let size = code & 0x18;
    let mode = code & 0xe0;

    match class {
        BPF_LD => {
            let mnem = match size {
                BPF_W => "ld",
                BPF_H => "ldh",
                BPF_B => "ldb",
                _ => "ld?",
            };
            match mode {
                // `tcpdump -d` has these names too.
                BPF_ABS if k == SKF_AD_PKTTYPE => write!(f, "{:<8} [type]", mnem),
                BPF_ABS if k == SKF_AD_IFINDEX => write!(f, "{:<8} [ifidx]", mnem),
                BPF_ABS if k == SKF_AD_VLAN_TAG => write!(f, "{:<8} [vlan_tci]", mnem),
                BPF_ABS if k == SKF_AD_VLAN_TAG_PRESENT => write!(f, "{:<8} [vlanp]", mnem),
                BPF_ABS => write!(f, "{:<8} [{}]", mnem, k),
                BPF_IND => write!(f, "{:<8} [x + {}]", mnem, k),
                BPF_MEM => write!(f, "{:<8} M[{}]", mnem, k),
                BPF_LEN => write!(f, "{:<8} #pktlen", mnem),
                BPF_IMM => write!(f, "{:<8} #0x{:x}", mnem, k),
                _ => write!(f, "{:<8} ?mode=0x{:x}", mnem, mode),
            }
        }
        BPF_LDX => match (size, mode) {
            (BPF_B, BPF_MSH) => write!(f, "{:<8} 4*([{}]&0xf)", "ldxb", k),
            (_, BPF_IMM) => write!(f, "{:<8} #0x{:x}", "ldx", k),
            (_, BPF_MEM) => write!(f, "{:<8} M[{}]", "ldx", k),
            (_, BPF_LEN) => write!(f, "{:<8} #pktlen", "ldx"),
            _ => write!(f, "{:<8} ?mode=0x{:x}", "ldx", mode),
        },
        BPF_ST => write!(f, "{:<8} M[{}]", "st", k),
        BPF_STX => write!(f, "{:<8} M[{}]", "stx", k),
        BPF_ALU => {
            let op = code & 0xf0;
            let src = code & 0x08;
            if op == BPF_NEG {
                return write!(f, "neg");
            }
            let mnem = match op {
                BPF_ADD => "add",
                BPF_SUB => "sub",
                BPF_MUL => "mul",
                BPF_DIV => "div",
                BPF_OR => "or",
                BPF_AND => "and",
                BPF_LSH => "lsh",
                BPF_RSH => "rsh",
                BPF_MOD => "mod",
                BPF_XOR => "xor",
                _ => "alu?",
            };
            if src == BPF_X {
                write!(f, "{:<8} x", mnem)
            } else {
                write!(f, "{:<8} #0x{:x}", mnem, k)
            }
        }
        BPF_JMP => {
            let op = code & 0xf0;
            let src = code & 0x08;
            if op == BPF_JA {
                // Wraps at 32 bits like libpcap, where `usize` could overflow.
                let target = pc.map_or(k, |i| k.wrapping_add(i as u32 + 1));
                return write!(f, "{:<8} {}", "ja", target);
            }
            let mnem = match op {
                BPF_JEQ => "jeq",
                BPF_JGT => "jgt",
                BPF_JGE => "jge",
                BPF_JSET => "jset",
                _ => "jmp?",
            };
            let operand = if src == BPF_X {
                "x".to_string()
            } else {
                format!("#0x{:x}", k)
            };
            let abs_jt = pc.map_or(insn.jt as usize, |i| i + 1 + insn.jt as usize);
            let abs_jf = pc.map_or(insn.jf as usize, |i| i + 1 + insn.jf as usize);
            write!(
                f,
                "{:<8} {:<16} jt {:<5} jf {}",
                mnem, operand, abs_jt, abs_jf
            )
        }
        BPF_RET => {
            if code & 0x10 != 0 {
                write!(f, "{:<8} a", "ret")
            } else {
                write!(f, "{:<8} #0x{:x}", "ret", k)
            }
        }
        BPF_MISC => match code & 0xf8 {
            0x80 => write!(f, "txa"), // BPF_TXA
            _ => write!(f, "tax"),    // BPF_TAX (0x00) and fallthrough
        },
        _ => unreachable!("class is low 3 bits of code, always 0–7"),
    }
}

/// A compiled classic BPF program.
///
/// Comes from [`compile`](crate::compile) with
/// [`Target::Classic`](crate::Target::Classic), or from
/// [`codegen`](crate::codegen). It prints as a listing in the style of
/// `tcpdump -d`:
///
/// ```
/// use pktbaffle::{compile, LinkType, Target};
///
/// let prog = compile("arp", LinkType::Ethernet, Target::Classic)?;
/// let prog = prog.as_classic().unwrap();
/// assert_eq!(
///     prog.to_string(),
///     "(000) ldh      [12]\n\
///      (001) jeq      #0x806           jt 2     jf 3\n\
///      (002) ret      #0xffffffff\n\
///      (003) ret      #0x0\n"
/// );
/// # Ok::<(), pktbaffle::Error>(())
/// ```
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

    /// Encode the entire program as raw bytes (8 bytes per instruction,
    /// little-endian). This is what `SO_ATTACH_FILTER` and `BIOCSETF` take on
    /// little-endian hosts only; [`instructions`](Self::instructions) has the
    /// kernel's layout on every host.
    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.insns.len() * 8);
        for insn in &self.insns {
            out.extend_from_slice(&insn.to_le_bytes());
        }
        out
    }

    /// Number of instructions.
    pub fn len(&self) -> usize {
        self.insns.len()
    }

    /// Returns `true` if the program contains no instructions.
    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Run the program against `pkt` using the software VM.
    ///
    /// Returns `true` if the program accepts the packet, `false` if it drops
    /// it or encounters an invalid instruction / out-of-bounds access.
    ///
    /// `len`, `less` and `greater` use the length of `pkt`. If `pkt` may have
    /// been cut short by a snaplen, use [`matches_with_len`](Self::matches_with_len).
    ///
    /// There is an example on the
    /// [front page](crate#matching-packets-without-the-kernel).
    #[cfg(feature = "vm")]
    pub fn matches(&self, pkt: &[u8]) -> bool {
        crate::vm::run(&self.insns, pkt)
    }

    /// Like [`matches`](Self::matches), for a packet that was `wire_len` bytes
    /// long before a snaplen cut it to the bytes in `pkt`.
    ///
    /// `len`, `less` and `greater` use `wire_len`, as libpcap's
    /// `pcap_offline_filter` uses `h->len`. A load past the end of `pkt` still
    /// drops the packet.
    ///
    /// ```
    /// use pktbaffle::{compile, LinkType, Target};
    ///
    /// let prog = compile("greater 1000", LinkType::Ethernet, Target::Classic)?;
    /// let prog = prog.as_classic().unwrap();
    ///
    /// let captured = [0u8; 60]; // the first 60 bytes of a 1500-byte packet
    /// assert!(prog.matches_with_len(&captured, 1500));
    /// assert!(!prog.matches(&captured));
    /// # Ok::<(), pktbaffle::Error>(())
    /// ```
    #[cfg(feature = "vm")]
    pub fn matches_with_len(&self, pkt: &[u8], wire_len: u32) -> bool {
        crate::vm::run_with_len(&self.insns, pkt, wire_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_ldh_abs() {
        assert_eq!(Insn::ldh_abs(12).to_string(), "ldh      [12]");
    }

    #[test]
    fn display_ldb_abs() {
        assert_eq!(Insn::ldb_abs(23).to_string(), "ldb      [23]");
    }

    #[test]
    fn display_ldw_abs() {
        assert_eq!(
            Insn {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: 0
            }
            .to_string(),
            "ld       [0]"
        );
    }

    #[test]
    fn display_ldx_msh() {
        assert_eq!(Insn::ldx_msh(14).to_string(), "ldxb     4*([14]&0xf)");
    }

    #[test]
    fn display_and_k() {
        assert_eq!(Insn::and_k(0xff).to_string(), "and      #0xff");
    }

    #[test]
    fn display_mod() {
        assert_eq!(Insn::mod_k(16).to_string(), "mod      #0x10");
        let mod_x = Insn::stmt(BPF_ALU | BPF_MOD | BPF_X, 0);
        assert_eq!(mod_x.to_string(), "mod      x");
    }

    #[test]
    fn display_neg() {
        let insn = Insn {
            code: BPF_ALU | BPF_NEG,
            jt: 0,
            jf: 0,
            k: 0,
        };
        assert_eq!(insn.to_string(), "neg");
    }

    #[test]
    fn display_ja() {
        assert_eq!(Insn::ja(3).to_string(), "ja       3");
    }

    #[test]
    fn display_jeq_k_standalone() {
        // Standalone (no pc): jt/jf printed as stored raw offsets.
        let insn = Insn::jeq_k(0x800, 1, 14);
        assert_eq!(insn.to_string(), "jeq      #0x800           jt 1     jf 14");
    }

    #[test]
    fn display_ret_accept() {
        assert_eq!(Insn::ret_k(BPF_ACCEPT).to_string(), "ret      #0xffffffff");
    }

    #[test]
    fn display_ret_drop() {
        assert_eq!(Insn::ret_k(BPF_DROP).to_string(), "ret      #0x0");
    }

    #[test]
    fn display_tax_txa() {
        let tax = Insn {
            code: BPF_MISC | BPF_TAX,
            jt: 0,
            jf: 0,
            k: 0,
        };
        let txa = Insn {
            code: BPF_MISC | BPF_TXA,
            jt: 0,
            jf: 0,
            k: 0,
        };
        assert_eq!(tax.to_string(), "tax");
        assert_eq!(txa.to_string(), "txa");
    }

    #[test]
    fn display_marks_invalid_opcode() {
        // RET|X is not a cBPF opcode (#201): it must not print as `ret #0x1`.
        let insn = Insn {
            code: 0x0e,
            jt: 0,
            jf: 0,
            k: 1,
        };
        assert_eq!(insn.to_string(), ".word    0x000e  ; invalid opcode");
        let prog = Program::new(vec![insn]);
        assert_eq!(
            prog.to_string(),
            "(000) .word    0x000e  ; invalid opcode\n"
        );
    }

    #[test]
    fn display_program_absolute_jump_targets() {
        // jeq at instruction index 1, jt=1 → abs 3, jf=13 → abs 15
        let prog = Program::new(vec![Insn::ldh_abs(12), Insn::jeq_k(0x800, 1, 13)]);
        let s = prog.to_string();
        assert!(s.contains("(000) ldh      [12]"), "got: {s}");
        assert!(s.contains("jt 3"), "got: {s}");
        assert!(s.contains("jf 15"), "got: {s}");
    }

    #[test]
    fn display_program_absolute_ja_target() {
        // ja at instruction index 0, k=1 → abs 2
        let prog = Program::new(vec![Insn::ja(1), Insn::ret_k(0), Insn::ret_k(1)]);
        let s = prog.to_string();
        assert!(s.contains("(000) ja       2"), "got: {s}");
    }

    #[test]
    fn display_program_ja_target_wraps() {
        let prog = Program::new(vec![Insn::ja(0), Insn::ja(u32::MAX - 1)]);
        let s = prog.to_string();
        assert!(s.contains("(001) ja       0"), "got: {s}");
    }
}

impl std::fmt::Display for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, insn) in self.insns.iter().enumerate() {
            write!(f, "({:03}) ", i)?;
            fmt_insn(f, insn, Some(i))?;
            writeln!(f)?;
        }
        Ok(())
    }
}
