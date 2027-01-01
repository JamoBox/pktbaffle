//! **pktbaffle** — compile libpcap-style packet filter expressions into
//! classic BPF (cBPF) or extended BPF (eBPF) programs.
//!
//! # Overview
//!
//! `pktbaffle` turns the same filter syntax used by `tcpdump` and
//! `pcap_compile(3)` into compact bytecode with no C runtime dependency.
//! The output can be attached to a raw socket with `SO_ATTACH_FILTER`
//! (classic BPF) or loaded as an XDP program (extended BPF). Extended output is
//! XDP-only (`BPF_PROG_TYPE_XDP`): it reads `struct xdp_md` and returns
//! `XDP_PASS` for a match and `XDP_DROP` otherwise.
//!
//! # Quick start
//!
//! ```rust
//! use pktbaffle::{compile, LinkType, Target};
//!
//! // Classic BPF — attach to a raw socket with SO_ATTACH_FILTER
//! let prog = compile("tcp port 443", LinkType::Ethernet, Target::Classic).unwrap();
//! assert!(prog.len() > 0);
//! let bytes = prog.to_le_bytes(); // 8 bytes per instruction, little-endian
//!
//! // eBPF — load as an XDP program (this one needs CAP_PERFMON, see `Target::Extended`)
//! let prog = compile("tcp port 443", LinkType::Ethernet, Target::Extended).unwrap();
//! let bytes = prog.to_le_bytes();
//! ```
//!
//! # Filter syntax
//!
//! The filter language is a subset of the libpcap expression syntax.
//! Primitives are combined with `and`, `or`, `not` (or `!`). As in libpcap, two
//! primitives side by side (`tcp !udp`) are an error, and `and` and `or` have equal precedence and associate left to right (so
//! `a or b and c` is `(a or b) and c`); only `not` binds tighter.
//! Parentheses may nest up to 9995 deep, as in libpcap 1.10.3; deeper nesting
//! is an [`Error::ParseError`].
//!
//! | Expression | Matches |
//! |---|---|
//! | `host 192.168.1.1` | IPv4 src or dst, or ARP / RARP sender or target |
//! | `src host 10.0.0.1` | Source (ARP: sender) only |
//! | `ip host 10.0.0.1` | IPv4 only, not ARP |
//! | `net 10.0.0.0/8` | Any address in 10.0.0.0/8 |
//! | `tcp port 443` | TCP to/from port 443 |
//! | `udp portrange 1024-65535` | UDP ephemeral ports |
//! | `port 80 or 443` | HTTP or HTTPS: `port 80 or port 443` |
//! | `tcp and not port 22` | TCP excluding SSH |
//! | `ether host aa:bb:cc:dd:ee:ff` | Ethernet MAC address |
//! | `vlan 100` | VLAN-tagged, ID 100 |
//! | `mpls` | Any MPLS-labeled packet |
//! | `ip multicast` | IPv4 destination 224.0.0.0 or above |
//! | `ip6 and tcp port 80` | IPv6 HTTP traffic |
//! | `len <= 64` | Packets ≤ 64 bytes |
//! | `tcp[13] & 0x02 != 0` | TCP SYN flag (raw byte access) |
//!
//! The [filter reference] covers every primitive, operator and named constant.
//!
//! [filter reference]: https://github.com/JamoBox/pktbaffle/blob/main/pktbaffle/docs/filter-syntax.md
//!
//! # Compilation pipeline
//!
//! Calling [`compile`] runs the following stages in sequence:
//!
//! 1. **Lex** — tokenise the input string into a stream of spanned tokens.
//! 2. **Parse** — build an [`ast::Expr`] tree.
//! 3. **Codegen** ([`codegen::compile`]) — emit classic BPF instructions with a
//!    two-pass jump-patch strategy, tracking facts proven on the fall-through
//!    path (ethertype, protocol, transport offset) so compound filters check
//!    each guard once.
//! 4. **Optimize** ([`optimizer::optimize`]) — thread
//!    jumps through `ja` trampolines, drop or cache repeated loads, remove
//!    unreachable instructions, and lay out the final jump offsets.
//! 5. **Translate** ([`ebpf_codegen::compile`], extended BPF only) — turn each
//!    classic instruction into eBPF, adding the bounds checks XDP needs.
//!
//! You can stop after any stage if you only need the intermediate
//! representation. [`parse`] is a convenience wrapper for steps 1–2.
//!
//! # Link types
//!
//! [`LinkType`] tells the compiler how to interpret packet offsets:
//!
//! | Variant | Header | Typical use |
//! |---|---|---|
//! | [`LinkType::Ethernet`] | 14-byte Ethernet II | `AF_PACKET` / `pcap` |
//! | [`LinkType::RawIp`] | None — packet starts at IP | `SOCK_RAW` + `IPPROTO_*` |
//! | [`LinkType::LinuxSll`] | 16-byte Linux SLL (not SLL2) | `any` interface in `pcap` |
//!
//! # Feature flags
//!
//! | Feature | Description |
//! |---|---|
//! | `vm` | Enable the software cBPF interpreter (`bpf::Program::matches`, `matches_with_len`) |

#![forbid(unsafe_code)]

pub mod ast;
pub mod bpf;
pub mod codegen;
pub mod ebpf;
pub mod ebpf_codegen;
pub mod error;
mod lexer;
pub mod optimizer;
mod parser;
mod services;
#[cfg(feature = "vm")]
pub mod vm;

use std::net::Ipv4Addr;

pub use codegen::LinkType;
pub use error::{Error, Result};

// Re-export instruction types for downstream code that inspects programs.
pub use bpf::Insn;

/// Compilation target: classic BPF or extended BPF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Classic BPF (cBPF) — for `SO_ATTACH_FILTER` / raw socket filters.
    ///
    /// For a filter with `vlan`, `inbound` or `outbound` on a Linux `AF_PACKET`
    /// socket, use [`codegen::compile_linux_live`] instead: the VLAN tag of a
    /// received frame and the direction are not in the packet data there.
    ///
    /// The kernel accepts at most [`bpf::BPF_MAXINSNS`] (4096) instructions,
    /// so [`compile`] returns [`Error::CodegenError`] instead of a longer
    /// program. It can refuse a shorter one with `ENOMEM`; see there.
    Classic,
    /// Extended BPF (eBPF) — for XDP only (`BPF_PROG_TYPE_XDP`).
    ///
    /// The program reads `struct xdp_md` and returns `XDP_PASS` for a match
    /// and `XDP_DROP` otherwise; it cannot be used with other program types.
    ///
    /// # Loading
    ///
    /// Loading an XDP program takes `CAP_BPF` and `CAP_NET_ADMIN`. The verifier
    /// also wants `CAP_PERFMON` (or `CAP_SYS_ADMIN`, which root has) for filters
    /// that use the packet length or an offset known only at run time:
    ///
    /// - `port` and `portrange`, and `tcp[...]`, `udp[...]` and other fields
    ///   after the IPv4 header, whose length varies
    /// - `len`, `less` and `greater`
    /// - `protochain`, and offsets computed from the packet, such as
    ///   `ether[ether[0]]`
    ///
    /// Without it `bpf(2)` fails with `EACCES`. `tcp`, `host`, `net`, `ip[8] = 64`
    /// and the like do not need it.
    ///
    /// # Program size
    ///
    /// [`compile`] does not check the program against the kernel's limits, so
    /// `bpf(2)` can still refuse a long one with `E2BIG`. The kernel takes at most
    /// 1,000,000 instructions, but the verifier usually gives up long before that,
    /// at 8192 branches left to follow: about 4100 IPv4 hosts joined by `or` on
    /// Linux 6.18.
    Extended,
}

/// A compiled packet filter program, either cBPF or eBPF.
#[derive(Debug, Clone)]
pub enum Program {
    Classic(bpf::Program),
    Extended(ebpf::Program),
}

impl Program {
    /// Number of instructions in the program.
    pub fn len(&self) -> usize {
        match self {
            Program::Classic(p) => p.len(),
            Program::Extended(p) => p.len(),
        }
    }

    /// Returns `true` if the program contains no instructions.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Encode the program as raw bytes (8 bytes per instruction, little-endian).
    ///
    /// On a little-endian host (x86_64, arm64) this is the layout of the kernel's
    /// `struct sock_filter` (cBPF) or `struct bpf_insn` (eBPF), as used by
    /// `SO_ATTACH_FILTER` and `bpf(2)`. Those structs are in host byte order, so
    /// on a big-endian host the bytes are not a valid program. Use the
    /// instructions themselves there: [`bpf::Insn`] has the kernel's layout on
    /// every host, and [`ebpf::Insn`] needs the two halves of `regs` swapped.
    ///
    /// # Example
    ///
    /// ```rust
    /// use pktbaffle::{compile, LinkType, Target};
    /// let prog = compile("tcp", LinkType::Ethernet, Target::Classic).unwrap();
    /// let bytes = prog.to_le_bytes();
    /// assert_eq!(bytes.len() % 8, 0); // always a multiple of 8
    /// ```
    pub fn to_le_bytes(&self) -> Vec<u8> {
        match self {
            Program::Classic(p) => p.to_le_bytes(),
            Program::Extended(p) => p.to_le_bytes(),
        }
    }

    /// Return the classic BPF instruction slice.
    ///
    /// # Panics
    ///
    /// Panics if this is an eBPF program. Use [`as_classic`][Program::as_classic]
    /// for a non-panicking alternative.
    pub fn instructions(&self) -> &[bpf::Insn] {
        self.as_classic()
            .expect("instructions() called on an eBPF program; use as_extended() instead")
            .instructions()
    }

    /// Return a reference to the inner [`bpf::Program`], or `None` if this is an eBPF program.
    ///
    /// # Example
    ///
    /// ```rust
    /// use pktbaffle::{compile, LinkType, Target};
    /// let prog = compile("tcp", LinkType::Ethernet, Target::Classic).unwrap();
    /// let cbpf = prog.as_classic().expect("should be cBPF");
    /// assert!(cbpf.len() > 0);
    /// ```
    pub fn as_classic(&self) -> Option<&bpf::Program> {
        match self {
            Program::Classic(p) => Some(p),
            Program::Extended(_) => None,
        }
    }

    /// Return a reference to the inner [`ebpf::Program`], or `None` if this is a classic BPF program.
    ///
    /// # Example
    ///
    /// ```rust
    /// use pktbaffle::{compile, LinkType, Target};
    /// let prog = compile("tcp", LinkType::Ethernet, Target::Extended).unwrap();
    /// let ebpf = prog.as_extended().expect("should be eBPF");
    /// assert!(ebpf.len() > 0);
    /// ```
    pub fn as_extended(&self) -> Option<&ebpf::Program> {
        match self {
            Program::Classic(_) => None,
            Program::Extended(p) => Some(p),
        }
    }
}

/// Parse and compile a filter expression into a [`Program`].
///
/// As in libpcap, a filter that is empty or only whitespace matches every packet.
///
/// # Errors
///
/// Returns [`Error::LexError`] for unrecognised characters,
/// [`Error::ParseError`] for grammatically invalid expressions (including
/// malformed numbers such as `08` or `10.0.0.256`), and
/// [`Error::CodegenError`] for constructs that cannot be represented in
/// the chosen target for the chosen link type, for `ip broadcast` (see
/// [`compile_with_netmask`]), for filters that no packet can match
/// (`tcp and udp`), and for a [`Target::Classic`] program longer than
/// [`bpf::BPF_MAXINSNS`] (4096) instructions, which the kernel would reject at
/// `SO_ATTACH_FILTER`. A program under that length can
/// still be refused there with `ENOMEM`; see [`bpf::BPF_MAXINSNS`].
/// The length of a [`Target::Extended`] program is not checked; see there.
pub fn compile(filter: &str, link: LinkType, target: Target) -> Result<Program> {
    compile_expr(&parse(filter)?, link, target)
}

/// [`compile`] for packets from an IPv4 network with this netmask, which
/// `ip broadcast` needs to tell a broadcast address. Nothing else uses it.
///
/// This is the `netmask` argument of libpcap's `pcap_compile`. As there,
/// `ip broadcast` is an error with 255.255.255.255, which has no host bits, and
/// matches every IPv4 packet with 255.255.255.254.
///
/// # Example
///
/// ```rust
/// use pktbaffle::{compile, compile_with_netmask, LinkType, Target};
///
/// let (link, target) = (LinkType::Ethernet, Target::Classic);
/// // Matches 192.168.1.255, 192.168.1.0 and 255.255.255.255, for example.
/// let prog = compile_with_netmask("ip broadcast", link, target, [255, 255, 255, 0].into());
/// assert!(prog.is_ok());
/// assert!(compile("ip broadcast", link, target).is_err());
/// ```
///
/// # Errors
///
/// As [`compile`], but `ip broadcast` compiles unless `netmask` is
/// 255.255.255.255.
pub fn compile_with_netmask(
    filter: &str,
    link: LinkType,
    target: Target,
    netmask: Ipv4Addr,
) -> Result<Program> {
    let mut expr = parse(filter)?;
    expr.set_netmask(netmask);
    compile_expr(&expr, link, target)
}

fn compile_expr(expr: &ast::Expr, link: LinkType, target: Target) -> Result<Program> {
    match target {
        Target::Classic => codegen::compile(expr, link).map(Program::Classic),
        Target::Extended => ebpf_codegen::compile(expr, link).map(Program::Extended),
    }
}

/// Parse a filter expression string into an [`ast::Expr`] without generating code.
///
/// Useful for inspecting or transforming the filter tree before compilation,
/// or for validating syntax without committing to a [`Target`] or [`LinkType`].
///
/// An empty or whitespace-only filter, which matches every packet, parses to the
/// same tree as `0 = 0`.
///
/// # Errors
///
/// Returns [`Error::LexError`] or [`Error::ParseError`] on invalid input.
///
/// # Example
///
/// ```rust
/// use pktbaffle::parse;
///
/// let expr = parse("host 192.168.1.1 and tcp port 22").unwrap();
/// // Inspect the AST:
/// println!("{expr:#?}");
/// ```
pub fn parse(filter: &str) -> Result<ast::Expr> {
    let tokens = lexer::lex(filter)?;
    parser::parse(filter, &tokens)
}
