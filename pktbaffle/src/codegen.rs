//! BPF bytecode compiler.
//!
//! Each call to `emit_expr` returns two patch lists:
//! - `success`: instruction slots that must be patched to jump to the ACCEPT
//!   instruction once the final program length is known.
//! - `failure`: instruction slots that must be patched to jump to the DROP
//!   instruction.
//!
//! Primitives emit code that **falls through on success** (no explicit success
//! jump for the common case) and **branches on failure** (jf → DROP patch).
//! Short-circuit `SrcOrDst` checks need explicit success jumps that skip the
//! second address check; those are returned as success patches so AND parents
//! can resolve them to the start of the next child.
//!
//! # Path facts
//!
//! The emitter tracks `Facts` — predicates already proven true on the
//! current fall-through path, such as "the ethertype check for 0x0800 has
//! passed" or "X holds the transport-header offset". Because AND chains fall
//! through on success, a fact established by one conjunct dominates all later
//! conjuncts, which can then skip re-emitting the same guard. This is what
//! turns `tcp and port 80` into a single linear check sequence instead of two
//! back-to-back ones.
//!
//! `tcp` alone matches IPv4 and IPv6, so an AND chain that starts with such a
//! check first gets the guards of the whole chain: `tcp and host 1.2.3.4` then
//! needs only the IPv4 check, and `tcp and port 80` only the port prologue.
//!
//! Facts are control-flow sensitive:
//! - **AND** accumulates facts left to right.
//! - **OR** restores the entry facts before emitting the right arm (the right
//!   arm is reached from the left arm's failure points), and keeps only facts
//!   established by *both* arms after the join. Guards required by every arm
//!   (per `required_guards`) are hoisted in front of the OR so each arm can
//!   elide them.
//! - **NOT** restores the entry facts afterwards: its success path is the
//!   inner failure path, which proves nothing new.
//! - Any instruction that writes the X register invalidates the
//!   "X holds the transport-header offset" fact; any that writes the
//!   accumulator, the "A holds the L4 protocol number" fact.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::ast::*;
use crate::bpf::{
    Insn, Program, BPF_ACCEPT, BPF_DROP, BPF_LD, BPF_LDX, BPF_LEN, BPF_MAXINSNS, BPF_MISC, BPF_TAX,
};
use crate::error::{Error, Result};
use crate::optimizer::{optimize, writes_a};

// ── Link type ────────────────────────────────────────────────────────────────

/// Which link-layer framing wraps the packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// IEEE 802.3 / Ethernet II (14-byte header).
    Ethernet,
    /// Raw IPv4 or IPv6 (no link-layer header).
    RawIp,
    /// Linux "cooked" capture (SLL/SLL2, 16-byte header).
    LinuxSll,
}

impl LinkType {
    /// Byte offset where the IP header begins.
    pub(crate) fn net_offset(self) -> u32 {
        match self {
            LinkType::Ethernet => 14,
            LinkType::RawIp => 0,
            LinkType::LinuxSll => 16,
        }
    }

    /// Byte offset of the Ethernet-type / protocol field, if present.
    pub(crate) fn ether_proto_offset(self) -> Option<u32> {
        match self {
            LinkType::Ethernet => Some(12),
            LinkType::LinuxSll => Some(14),
            LinkType::RawIp => None,
        }
    }
}

// ── Patch bookkeeping ─────────────────────────────────────────────────────────

/// A slot in an instruction that needs its jump offset filled in later.
#[derive(Debug, Clone, Copy)]
enum Patch {
    /// Patch the `jt` field of `insns[idx]`.
    Jt(usize),
    /// Patch the `jf` field of `insns[idx]`.
    Jf(usize),
    /// Patch the `k` field of a JA instruction at `insns[idx]`.
    Ja(usize),
}

/// The two patch lists returned by every emit call.
#[derive(Default)]
struct Patches {
    /// When resolved, these slots will jump to the ACCEPT instruction.
    success: Vec<Patch>,
    /// When resolved, these slots will jump to the DROP instruction.
    failure: Vec<Patch>,
}

/// `a` and `b` in one list, appending the shorter to the longer: a chain
/// accumulates one long list, and copying it at every level was quadratic
/// (#202). Order is irrelevant: every patch in a list resolves to one target.
pub(crate) fn concat<T>(mut a: Vec<T>, mut b: Vec<T>) -> Vec<T> {
    if a.len() < b.len() {
        std::mem::swap(&mut a, &mut b);
    }
    a.extend(b);
    a
}

/// One step of the iterative `Codegen::emit_expr`: either an expression to
/// emit, or the rest of an operator, run once the operand(s) before it are
/// done, carrying the state the recursive form kept in locals.
enum Work<'e> {
    Emit(&'e Expr),
    AndRight {
        right: &'e Expr,
        hoist_failure: Vec<Patch>,
    },
    AndDone {
        left_failure: Vec<Patch>,
        vlan_bump: bool,
    },
    OrRight {
        right: &'e Expr,
        hoist_failure: Vec<Patch>,
        branch_facts: Facts,
        x_writes_before: u64,
    },
    OrDone {
        left_success: Vec<Patch>,
        ja_idx: usize,
        left_facts: Facts,
        hoist_failure: Vec<Patch>,
    },
    NotDone {
        entry_facts: Facts,
        x_writes_before: u64,
    },
}

// ── L4 protocol sets ──────────────────────────────────────────────────────────

/// The set of L4 protocol numbers a port prologue admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum L4Set {
    /// Exactly one protocol number.
    One(u8),
    /// TCP (6) or UDP (17) — the unqualified `port` / `portrange` set.
    TcpOrUdp,
}

impl L4Set {
    fn contains(self, p: u8) -> bool {
        match self {
            L4Set::One(x) => x == p,
            L4Set::TcpOrUdp => p == 6 || p == 17,
        }
    }

    fn subset_of(self, other: L4Set) -> bool {
        match (self, other) {
            (L4Set::One(a), o) => o.contains(a),
            (L4Set::TcpOrUdp, L4Set::TcpOrUdp) => true,
            (L4Set::TcpOrUdp, L4Set::One(_)) => false,
        }
    }

    /// Smallest representable set containing both, if one exists.
    fn join(a: L4Set, b: L4Set) -> Option<L4Set> {
        if a == b {
            Some(a)
        } else if a.subset_of(L4Set::TcpOrUdp) && b.subset_of(L4Set::TcpOrUdp) {
            Some(L4Set::TcpOrUdp)
        } else {
            None
        }
    }
}

/// Map a port-filter protocol qualifier to its L4 protocol set.
fn l4set_for(proto: Option<Proto>) -> Result<L4Set> {
    match proto {
        None => Ok(L4Set::TcpOrUdp),
        Some(Proto::Tcp) => Ok(L4Set::One(6)),
        Some(Proto::Udp) => Ok(L4Set::One(17)),
        Some(Proto::Sctp) => Ok(L4Set::One(132)),
        Some(pr) => Err(Error::CodegenError {
            message: format!("port filter with proto {:?} is not supported", pr),
        }),
    }
}

// ── Path facts ────────────────────────────────────────────────────────────────

/// Predicates proven true on the current fall-through emission path.
///
/// The first two are pure packet facts (the packet does not change, so once
/// a check has passed on this path it stays true). `ports_ready` additionally
/// asserts machine state — X holds the transport-header offset and the IPv4
/// fragment guard has passed — and is invalidated whenever X is written.
#[derive(Debug, Default, Clone, PartialEq)]
struct Facts {
    /// The link-layer protocol field equals this value.
    ethertype: Option<u32>,
    /// `emit_l4` has passed for a protocol in this set: the packet is IPv4
    /// carrying it, or IPv6 carrying it directly or inside one fragment header.
    l4: Option<L4Set>,
    /// A holds the number `emit_l4` tests, if `Codegen::a_writes` still has
    /// this value.
    l4_in_a: Option<u64>,
    /// A port prologue admitting this protocol set has fully passed:
    /// X = transport-header offset relative to `net_offset`, and the packet
    /// is not a non-initial IPv4 fragment.
    ports_ready: Option<L4Set>,
}

impl Facts {
    /// Facts valid where two paths join: only what holds on both.
    fn meet(a: &Facts, b: &Facts) -> Facts {
        fn both<T: Copy + PartialEq>(x: Option<T>, y: Option<T>) -> Option<T> {
            match (x, y) {
                (Some(p), Some(q)) if p == q => Some(p),
                _ => None,
            }
        }
        // The proven protocol set at a join is the union of the two paths'
        // sets, when that union is representable.
        let join = |x: Option<L4Set>, y: Option<L4Set>| L4Set::join(x?, y?);
        Facts {
            ethertype: both(a.ethertype, b.ethertype),
            l4: join(a.l4, b.l4),
            l4_in_a: both(a.l4_in_a, b.l4_in_a),
            ports_ready: join(a.ports_ready, b.ports_ready),
        }
    }
}

// ── Required-guard analysis ───────────────────────────────────────────────────

/// Guards an expression requires on every accepting path.
///
/// Used to hoist checks shared by all arms of an OR: if every arm can only
/// accept packets satisfying guard `g`, then `l or r ≡ g and (l or r)`, and
/// emitting `g` once up front lets each arm elide it via [`Facts`].
#[derive(Debug, Default, Clone, PartialEq)]
struct GuardSet {
    ethertype: Option<u32>,
    /// The protocol an `emit_l4` check requires; see [`Facts::l4`].
    l4: Option<u8>,
    port_prereqs: Option<L4Set>,
    /// Not a guard: the expression starts with an `emit_l4` check, so its
    /// guards can go first without loading anything earlier than it would.
    l4_first: bool,
    /// Not a guard: past its ethertype guard, the expression starts by loading
    /// the L4 protocol number, which OR arms can share.
    l4_load: bool,
}

impl GuardSet {
    /// Guards required by a conjunction: anything either side requires.
    ///
    /// If each side pins a different value both are required; keep the left.
    fn union(mut self, other: GuardSet) -> GuardSet {
        self.ethertype = self.ethertype.or(other.ethertype);
        // Whatever follows `vlan` is tested at shifted offsets, not here.
        if self.ethertype != Some(0x8100) {
            self.l4 = self.l4.or(other.l4);
        }
        self.port_prereqs = self.port_prereqs.or(other.port_prereqs);
        // `tcp and port 80` needs the same prologue as `tcp port 80`.
        if let (Some(n), Some(set)) = (self.l4, self.port_prereqs) {
            if set.contains(n) {
                self.port_prereqs = Some(L4Set::One(n));
            }
        }
        self.l4_load &= self.port_prereqs.is_none();
        self
    }

    /// Guards required by a disjunction: only what both sides require.
    fn intersect(self, other: GuardSet) -> GuardSet {
        fn both<T: Copy + PartialEq>(x: Option<T>, y: Option<T>) -> Option<T> {
            match (x, y) {
                (Some(p), Some(q)) if p == q => Some(p),
                _ => None,
            }
        }
        GuardSet {
            ethertype: both(self.ethertype, other.ethertype),
            l4: both(self.l4, other.l4),
            port_prereqs: both(self.port_prereqs, other.port_prereqs),
            l4_first: self.l4_first && other.l4_first,
            // Different ethertype guards would overwrite the shared load.
            l4_load: self.l4_load && other.l4_load && self.ethertype == other.ethertype,
        }
    }
}

/// Guard sets of `And` / `Or` nodes already computed, keyed by node address
/// (stable: the AST is borrowed for the whole compile).
type GuardMemo = HashMap<*const Expr, GuardSet>;

/// Evaluated post-order with an explicit stack: and/or chains nest one level
/// per term, so recursion would overflow on long chains (#149). Each OR asks
/// for its arms' guards, and an OR chain contains every shorter chain, so
/// results are memoised per node; recomputing them was quadratic (#202).
fn required_guards(expr: &Expr, memo: &mut GuardMemo) -> GuardSet {
    enum Step<'e> {
        Visit(&'e Expr),
        /// Both operands of this `And` / `Or` are on `done`.
        Combine(&'e Expr),
    }
    let mut todo = vec![Step::Visit(expr)];
    let mut done: Vec<GuardSet> = Vec::new();
    while let Some(step) = todo.pop() {
        match step {
            Step::Visit(e) => match e {
                _ if memo.contains_key(&(e as *const Expr)) => {
                    done.push(memo[&(e as *const Expr)].clone())
                }
                Expr::And(l, r) | Expr::Or(l, r) => {
                    todo.extend([Step::Combine(e), Step::Visit(r), Step::Visit(l)])
                }
                // A negated check proves nothing about what its parent requires.
                Expr::Not(_) => done.push(GuardSet::default()),
                Expr::Primitive(p) => done.push(primitive_guards(p)),
            },
            Step::Combine(e) => {
                let r = done.pop().expect("right operand");
                let l = done.pop().expect("left operand");
                let g = match e {
                    Expr::And(..) => l.union(r),
                    _ => l.intersect(r),
                };
                memo.insert(e, g.clone());
                done.push(g);
            }
        }
    }
    done.pop().expect("one result")
}

/// What a protocol primitive tests: the ethertype it pins, if any, and the L4
/// protocol number. A number without an ethertype matches IPv4 and IPv6.
pub(crate) fn proto_match(proto: Proto) -> (Option<u32>, Option<u8>) {
    match proto {
        Proto::Ip => (Some(0x0800), None),
        Proto::Ip6 => (Some(0x86dd), None),
        Proto::Arp => (Some(0x0806), None),
        Proto::Rarp => (Some(0x8035), None),
        Proto::Tcp => (None, Some(6)),
        Proto::Udp => (None, Some(17)),
        Proto::Sctp => (None, Some(132)),
        Proto::Icmp => (Some(0x0800), Some(1)),
        Proto::Igmp => (Some(0x0800), Some(2)),
        Proto::Num(n) => (Some(0x0800), Some(n)),
        Proto::Icmp6 => (Some(0x86dd), Some(58)),
        Proto::Ip6Proto(n) => (Some(0x86dd), Some(n)),
    }
}

fn primitive_guards(prim: &Primitive) -> GuardSet {
    let mut g = GuardSet::default();
    match prim {
        Primitive::Proto(p) => (g.ethertype, g.l4) = proto_match(*p),
        Primitive::AnyIpProto(n) => g.l4 = Some(*n),
        Primitive::Host { addr, .. } => {
            g.ethertype = Some(match addr {
                IpAddr::V4(_) => 0x0800,
                IpAddr::V6(_) => 0x86dd,
            });
        }
        Primitive::Net { .. } | Primitive::IpBroadcast | Primitive::IpMulticast => {
            g.ethertype = Some(0x0800);
        }
        Primitive::Net6 { .. } | Primitive::Ip6Multicast => {
            g.ethertype = Some(0x86dd);
        }
        Primitive::Port { proto, .. } | Primitive::PortRange { proto, .. } => {
            g.port_prereqs = l4set_for(*proto).ok();
        }
        Primitive::EtherProto(et) => g.ethertype = Some(*et as u32),
        Primitive::Vlan { .. } => g.ethertype = Some(0x8100),
        Primitive::PppoeDiscovery => g.ethertype = Some(0x8863),
        Primitive::PppoeSession { .. } => g.ethertype = Some(0x8864),
        Primitive::IpProtoChain(n) => (g.ethertype, g.l4) = (Some(0x0800), Some(*n)),
        Primitive::Ip6ProtoChain(n) => (g.ethertype, g.l4) = (Some(0x86dd), Some(*n)),
        // MPLS matches two ethertypes; the rest imply no hoistable guard.
        Primitive::Mpls { .. }
        | Primitive::EtherHost { .. }
        | Primitive::EtherMulticast
        | Primitive::Len { .. }
        | Primitive::ByteAccess(_)
        | Primitive::Inbound
        | Primitive::Outbound => {}
    }
    g.l4_first = g.l4.is_some();
    // 44 is the fragment header itself: `emit_l4` does not look through it.
    g.l4_load = g.l4.is_some_and(|n| n != 44);
    g
}

// ── Compiler state ────────────────────────────────────────────────────────────

struct Codegen {
    insns: Vec<Insn>,
    link: LinkType,
    /// Predicates proven on the current fall-through path.
    facts: Facts,
    /// Counts instructions that write X; used to detect clobbers across an
    /// OR arm or NOT body whose entry facts are later restored.
    x_writes: u64,
    /// Counts instructions that write A; see [`Facts::l4_in_a`].
    a_writes: u64,
    /// Number of 802.1Q VLAN headers that have been matched so far in the
    /// current AND-chain.  Each VLAN tag adds 4 bytes before the next
    /// ethertype / IP header, so all layer-3+ offsets must be shifted by
    /// `vlan_depth * 4`.
    vlan_depth: u32,
}

impl Codegen {
    fn new(link: LinkType) -> Self {
        Self {
            insns: Vec::new(),
            link,
            facts: Facts::default(),
            x_writes: 0,
            a_writes: 0,
            vlan_depth: 0,
        }
    }

    /// Byte offset where the network (IP) header begins, accounting for any
    /// matched VLAN tags.
    fn net_offset(&self) -> u32 {
        self.link.net_offset() + self.vlan_depth * 4
    }

    /// Byte offset of the ethertype / protocol field, accounting for any
    /// matched VLAN tags.  Returns `None` for `RawIp` (no link header).
    fn ether_proto_offset(&self) -> Option<u32> {
        self.link
            .ether_proto_offset()
            .map(|o| o + self.vlan_depth * 4)
    }

    fn push(&mut self, insn: Insn) -> usize {
        // Writing X invalidates the "X holds the transport offset" fact.
        let class = insn.code & 0x07;
        if class == BPF_LDX || insn.code == (BPF_MISC | BPF_TAX) {
            self.x_writes += 1;
            self.facts.ports_ready = None;
        }
        self.a_writes += writes_a(insn) as u64;
        let idx = self.insns.len();
        self.insns.push(insn);
        idx
    }

    // Resolve a patch to point to `target_idx`.
    fn resolve(&mut self, patch: Patch, target_idx: usize) -> Result<()> {
        match patch {
            Patch::Jt(i) => {
                self.insns[i].jt = Self::offset(i, target_idx)?;
            }
            Patch::Jf(i) => {
                self.insns[i].jf = Self::offset(i, target_idx)?;
            }
            Patch::Ja(i) => {
                let off = Self::offset(i, target_idx)? as u32;
                self.insns[i].k = off;
            }
        }
        Ok(())
    }

    fn resolve_all(&mut self, patches: Vec<Patch>, target_idx: usize) -> Result<()> {
        for p in patches {
            self.resolve(p, target_idx)?;
        }
        Ok(())
    }

    fn offset(from: usize, to: usize) -> Result<u8> {
        debug_assert!(to > from, "BPF jump target must be forward");
        let diff = to - from - 1;
        if diff > 255 {
            return Err(Error::CodegenError {
                message:
                    "filter expression is too complex: BPF jump offset exceeds 255 instructions"
                        .into(),
            });
        }
        Ok(diff as u8)
    }

    // ── expression dispatch ──────────────────────────────────────────────────

    /// Emit `expr`, returning its patch lists.
    ///
    /// The walk uses an explicit work stack instead of recursion: and/or/not
    /// chains nest one AST level per term, and recursing overflowed the stack
    /// on long ones (#149). Each operator runs as steps between its operands;
    /// finished operands wait on `done` as their patches plus whether they
    /// are, or begin with (as the leftmost leaf of an AND chain), a `vlan`
    /// check. Carrying that bit up, like memoising guard sets, keeps the walk
    /// linear in chain length (#202).
    fn emit_expr(&mut self, expr: &Expr) -> Result<Patches> {
        let mut work = vec![Work::Emit(expr)];
        let mut done: Vec<(Patches, bool)> = Vec::new();
        let mut guards = GuardMemo::new();
        while let Some(step) = work.pop() {
            match step {
                Work::Emit(Expr::Primitive(p)) => {
                    let leading_vlan = matches!(p, Primitive::Vlan { .. });
                    done.push((self.emit_primitive(p)?, leading_vlan));
                }
                Work::Emit(e @ Expr::And(left, right)) => {
                    let hoist_failure = if required_guards(left, &mut guards).l4_first {
                        let mut g = required_guards(e, &mut guards);
                        // The port prologue replaces a single protocol check;
                        // the arms of `(tcp or udp) and port 53` still need theirs.
                        g.port_prereqs = g.port_prereqs.filter(|_| g.l4.is_some());
                        self.emit_hoist(g)?
                    } else {
                        Vec::new()
                    };
                    work.push(Work::AndRight {
                        right,
                        hoist_failure,
                    });
                    work.push(Work::Emit(left));
                }
                Work::Emit(Expr::Or(left, right)) => {
                    // Guards required by *every* arm are emitted once in
                    // front of the OR, so each arm can elide them.
                    let common = required_guards(left, &mut guards)
                        .intersect(required_guards(right, &mut guards));
                    let hoist_failure = self.emit_hoist(common)?;
                    // Each arm starts from the post-hoist facts: the right arm
                    // is reached from failure points inside the left arm,
                    // where only those hold.
                    work.push(Work::OrRight {
                        right,
                        hoist_failure,
                        branch_facts: self.facts.clone(),
                        x_writes_before: self.x_writes,
                    });
                    work.push(Work::Emit(left));
                }
                Work::Emit(Expr::Not(inner)) => {
                    work.push(Work::NotDone {
                        entry_facts: self.facts.clone(),
                        x_writes_before: self.x_writes,
                    });
                    work.push(Work::Emit(inner));
                }

                // AND: left falls through to right on success.
                Work::AndRight {
                    right,
                    hoist_failure,
                } => {
                    // When the left side matches a VLAN tag (or an AND-chain
                    // that begins with one), shift all layer-3+ offsets in the
                    // right side by 4 bytes to account for the 802.1Q header
                    // inserted before the inner payload.
                    let (left_p, vlan_bump) = done.pop().expect("AND left operand");
                    // Resolve left's explicit success jumps to the start of right.
                    let right_start = self.insns.len();
                    self.resolve_all(left_p.success, right_start)?;
                    if vlan_bump {
                        self.vlan_depth += 1;
                    }
                    work.push(Work::AndDone {
                        left_failure: concat(left_p.failure, hoist_failure),
                        vlan_bump,
                    });
                    work.push(Work::Emit(right));
                }
                Work::AndDone {
                    left_failure,
                    vlan_bump,
                } => {
                    let (right_p, _) = done.pop().expect("AND right operand");
                    if vlan_bump {
                        self.vlan_depth -= 1;
                        // Proven inside the tag, at shifted offsets.
                        self.facts.l4 = None;
                        self.facts.l4_in_a = None;
                    }
                    let patches = Patches {
                        success: right_p.success,
                        failure: concat(left_failure, right_p.failure),
                    };
                    // An AND chain begins with whatever its left side does.
                    done.push((patches, vlan_bump));
                }

                // OR: left's failures redirect to right; left's implicit
                // fall-through (success) jumps past right via an inserted JA.
                Work::OrRight {
                    right,
                    hoist_failure,
                    branch_facts,
                    x_writes_before,
                } => {
                    let (left_p, _) = done.pop().expect("OR left operand");
                    let left_facts = std::mem::replace(&mut self.facts, branch_facts);
                    if self.x_writes != x_writes_before {
                        // The left arm may have clobbered X before any of its
                        // failure edges, so the right arm cannot trust a
                        // pre-established transport offset.
                        self.facts.ports_ready = None;
                    }
                    // Unconditional jump inserted after left's fall-through
                    // success path.
                    let ja_idx = self.push(Insn::ja(0));
                    let right_start = self.insns.len();
                    // Left's failures now try the right branch.
                    self.resolve_all(left_p.failure, right_start)?;
                    work.push(Work::OrDone {
                        left_success: left_p.success,
                        ja_idx,
                        left_facts,
                        hoist_failure,
                    });
                    work.push(Work::Emit(right));
                }
                Work::OrDone {
                    left_success,
                    ja_idx,
                    left_facts,
                    hoist_failure,
                } => {
                    let (right_p, _) = done.pop().expect("OR right operand");
                    // After the join, keep only facts both arms established.
                    self.facts = Facts::meet(&left_facts, &self.facts);
                    // Collect all success patches: left's explicit success
                    // jumps + the JA inserted between the arms + right's
                    // success patches.
                    let mut success = left_success;
                    success.push(Patch::Ja(ja_idx));
                    let success = concat(success, right_p.success);
                    let failure = concat(right_p.failure, hoist_failure);
                    done.push((Patches { success, failure }, false));
                }

                // NOT: swap success ↔ failure, insert a JA to handle the
                // fall-through success path of the inner expression (which
                // becomes NOT's failure).
                Work::NotDone {
                    entry_facts,
                    x_writes_before,
                } => {
                    let (inner_p, _) = done.pop().expect("NOT operand");
                    // NOT's success path is the inner *failure* path: only
                    // facts already proven at entry still hold there.
                    self.facts = entry_facts;
                    if self.x_writes != x_writes_before {
                        self.facts.ports_ready = None;
                    }
                    // Insert a JA that the inner fall-through (success) hits →
                    // NOT's failure.
                    let ja_idx = self.push(Insn::ja(0));
                    // inner_p.failure patches now point to NOT's success
                    // (fall-through past JA). inner_p.success patches and the
                    // new JA become NOT's failure.
                    let not_succ_start = self.insns.len();
                    self.resolve_all(inner_p.failure, not_succ_start)?;
                    let mut failure = inner_p.success;
                    failure.push(Patch::Ja(ja_idx));
                    // Fall-through is the success path.
                    done.push((
                        Patches {
                            success: Vec::new(),
                            failure,
                        },
                        false,
                    ));
                }
            }
        }
        Ok(done.pop().expect("one result").0)
    }

    /// Emit `guards` ahead of an expression that requires them, returning
    /// their failure patches, which join the expression's failure list.
    fn emit_hoist(&mut self, guards: GuardSet) -> Result<Vec<Patch>> {
        let mut failure = Vec::new();
        if let Some(et) = guards.ethertype {
            failure.extend(self.emit_ethertype(et)?.failure);
        }
        if let Some(set) = guards.port_prereqs {
            failure.extend(self.emit_port_prereqs_set(set)?.failure);
        }
        if let Some(n) = guards.l4 {
            failure.extend(self.emit_l4(n)?.failure);
        } else if guards.l4_load {
            failure.extend(self.load_l4(true)?);
        }
        Ok(failure)
    }

    // ── primitives ────────────────────────────────────────────────────────────

    fn emit_primitive(&mut self, prim: &Primitive) -> Result<Patches> {
        match prim {
            Primitive::Proto(p) => self.emit_proto(*p),
            Primitive::AnyIpProto(n) => self.emit_l4(*n),
            Primitive::Host { addr, dir } => self.emit_host(*addr, *dir),
            Primitive::Net { net, dir } => self.emit_net(net, *dir),
            Primitive::Net6 { net, dir } => self.emit_net6(net, *dir),
            Primitive::Port { port, dir, proto } => self.emit_port(*port, *dir, *proto),
            Primitive::PortRange { lo, hi, dir, proto } => {
                self.emit_portrange(*lo, *hi, *dir, *proto)
            }
            Primitive::EtherHost { addr, dir } => self.emit_ether_host(addr, *dir),
            Primitive::EtherProto(et) => self.emit_ethertype(*et as u32),
            Primitive::EtherMulticast => self.emit_ether_multicast(),
            Primitive::IpBroadcast => self.emit_ip_broadcast(),
            Primitive::IpMulticast => self.emit_ip_multicast(),
            Primitive::Ip6Multicast => self.emit_ip6_multicast(),
            Primitive::Vlan { id } => self.emit_vlan(*id),
            Primitive::Mpls { label } => self.emit_mpls(*label),
            Primitive::PppoeDiscovery => self.emit_ethertype(0x8863),
            Primitive::PppoeSession { session_id } => self.emit_pppoe_session(*session_id),
            Primitive::IpProtoChain(n) => self.emit_proto(Proto::Num(*n)),
            Primitive::Ip6ProtoChain(n) => self.emit_proto(Proto::Ip6Proto(*n)),
            Primitive::Len { op, value } => self.emit_len(*op, *value),
            Primitive::Inbound | Primitive::Outbound => Err(Error::CodegenError {
                message: "inbound/outbound direction cannot be expressed in standard BPF".into(),
            }),
            Primitive::ByteAccess(ba) => self.emit_byte_access(ba),
        }
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    fn check_byte(&mut self, off: u32, expected: u32) -> Patches {
        self.push(Insn::ldb_abs(off));
        let idx = self.push(Insn::jeq_k(expected, 0, 0xff));
        Patches {
            success: vec![],
            failure: vec![Patch::Jf(idx)],
        }
    }

    fn check_word(&mut self, off: u32, expected: u32) -> Patches {
        self.push(Insn::ldw_abs(off));
        let idx = self.push(Insn::jeq_k(expected, 0, 0xff));
        Patches {
            success: vec![],
            failure: vec![Patch::Jf(idx)],
        }
    }

    /// Load what tells IPv4 from IPv6 into A, and return the value it has for
    /// each: the ethertype, or the version nibble on RawIp.
    fn load_ip_version(&mut self) -> (u32, u32) {
        if let Some(off) = self.ether_proto_offset() {
            self.push(Insn::ldh_abs(off));
            (0x0800, 0x86dd)
        } else {
            self.push(Insn::ldb_abs(self.net_offset()));
            self.push(Insn::and_k(0xf0));
            (0x40, 0x60)
        }
    }

    fn emit_ethertype(&mut self, et: u32) -> Result<Patches> {
        if self.facts.ethertype == Some(et) {
            // Already proven on this path.
            return Ok(Patches::default());
        }
        let (v4, v6) = self.load_ip_version();
        let k = match et {
            0x0800 => v4,
            0x86dd => v6,
            _ if self.link == LinkType::RawIp => {
                return Err(Error::CodegenError {
                    message: format!("ethertype 0x{:04x} cannot be matched on RawIp captures", et),
                })
            }
            _ => et,
        };
        let idx = self.push(Insn::jeq_k(k, 0, 0xff));
        // Record the fact unless the path already pins a different
        // ethertype, in which case the fall-through is unreachable at
        // runtime and the original fact stays.
        self.facts.ethertype.get_or_insert(et);
        Ok(Patches {
            success: vec![],
            failure: vec![Patch::Jf(idx)],
        })
    }

    /// Emit an IPv4 ethertype guard.
    fn ip4_guard(&mut self) -> Result<Patches> {
        self.emit_ethertype(0x0800)
    }

    // ── protocol ──────────────────────────────────────────────────────────────

    fn emit_proto(&mut self, proto: Proto) -> Result<Patches> {
        let (et, l4) = proto_match(proto);
        let mut p = match et {
            Some(et) => self.emit_ethertype(et)?,
            None => Patches::default(),
        };
        if let Some(n) = l4 {
            p.failure.extend(self.emit_l4(n)?.failure);
        }
        Ok(p)
    }

    /// Emit an L4 protocol check for whichever IP versions the current facts
    /// still allow.
    fn emit_l4(&mut self, n: u8) -> Result<Patches> {
        if self.facts.l4 == Some(L4Set::One(n)) {
            return Ok(Patches::default());
        }
        let mut failure = self.load_l4(n != 44)?;
        failure.push(Patch::Jf(self.push(Insn::jeq_k(n as u32, 0, 0xff))));
        self.prove_l4(L4Set::One(n));
        Ok(Patches {
            success: vec![],
            failure,
        })
    }

    /// Record that the L4 protocol is in `set`, unless a single one is known.
    fn prove_l4(&mut self, set: L4Set) {
        if !matches!(self.facts.l4, Some(L4Set::One(_))) {
            self.facts.l4 = Some(set);
        }
    }

    /// Load the L4 protocol number into A: the IPv4 protocol, or the IPv6 next
    /// header. With `follow_frag`, a next header of 44 (fragment) is replaced
    /// by the one inside the fragment header, whatever the fragment offset, as
    /// libpcap does. Returns the failure patches for "not an IP packet".
    ///
    ///   [load version] [jeq v4 → V4] [jeq v6 jf→FAIL]
    ///   — IPv6 path: ldb next-header, jeq 44 jf→END, ldb fragment next-header, ja→END
    ///   — V4: ldb proto
    ///   — END
    fn load_l4(&mut self, follow_frag: bool) -> Result<Vec<Patch>> {
        if follow_frag && self.facts.l4_in_a == Some(self.a_writes) {
            return Ok(Vec::new());
        }
        let net_off = self.net_offset();
        let mut failure = Vec::new();
        let mut done = Vec::new();
        let mut to_v4 = None;
        let known_v4 = self.facts.ethertype == Some(0x0800);
        let known_v6 = self.facts.ethertype == Some(0x86dd);
        if !known_v4 && !known_v6 {
            let (v4, v6) = self.load_ip_version();
            to_v4 = Some(Patch::Jt(self.push(Insn::jeq_k(v4, 0xff, 0))));
            failure.push(Patch::Jf(self.push(Insn::jeq_k(v6, 0, 0xff))));
        }
        if !known_v4 {
            self.push(Insn::ldb_abs(net_off + 6));
            if follow_frag {
                done.push(Patch::Jf(self.push(Insn::jeq_k(44, 0, 0xff))));
                self.push(Insn::ldb_abs(net_off + 40));
            }
        }
        if let Some(to_v4) = to_v4 {
            done.push(Patch::Ja(self.push(Insn::ja(0))));
            self.resolve(to_v4, self.insns.len())?;
        }
        if !known_v6 {
            self.push(Insn::ldb_abs(net_off + 9));
        }
        self.resolve_all(done, self.insns.len())?;
        self.facts.l4_in_a = follow_frag.then_some(self.a_writes);
        Ok(failure)
    }

    // ── host ─────────────────────────────────────────────────────────────────

    fn emit_host(&mut self, addr: IpAddr, dir: Dir) -> Result<Patches> {
        match addr {
            IpAddr::V4(a) => self.emit_host4(a, dir),
            IpAddr::V6(a) => self.emit_host6(a, dir),
        }
    }

    fn emit_host4(&mut self, addr: Ipv4Addr, dir: Dir) -> Result<Patches> {
        let mut p = self.ip4_guard()?;
        let base = self.net_offset();
        let src_off = base + 12; // IPv4 source address
        let dst_off = base + 16; // IPv4 destination address
        let k = u32::from(addr);
        let q = self.check_addr4(k, src_off, dst_off, dir);
        p.failure.extend(q.failure);
        p.success.extend(q.success);
        Ok(p)
    }

    /// Emit a single-address 4-byte check with direction.
    fn check_addr4(&mut self, k: u32, src_off: u32, dst_off: u32, dir: Dir) -> Patches {
        match dir {
            Dir::Src => {
                self.push(Insn::ldw_abs(src_off));
                let i = self.push(Insn::jeq_k(k, 0, 0xff));
                Patches {
                    success: vec![],
                    failure: vec![Patch::Jf(i)],
                }
            }
            Dir::Dst => {
                self.push(Insn::ldw_abs(dst_off));
                let i = self.push(Insn::jeq_k(k, 0, 0xff));
                Patches {
                    success: vec![],
                    failure: vec![Patch::Jf(i)],
                }
            }
            Dir::SrcAndDst => {
                self.push(Insn::ldw_abs(src_off));
                let i1 = self.push(Insn::jeq_k(k, 0, 0xff));
                self.push(Insn::ldw_abs(dst_off));
                let i2 = self.push(Insn::jeq_k(k, 0, 0xff));
                Patches {
                    success: vec![],
                    failure: vec![Patch::Jf(i1), Patch::Jf(i2)],
                }
            }
            Dir::SrcOrDst => {
                // src matches → jt jumps past dst check (success shortcut).
                self.push(Insn::ldw_abs(src_off));
                let i_src = self.push(Insn::jeq_k(k, 0xff, 0)); // jt=success patch
                self.push(Insn::ldw_abs(dst_off));
                let i_dst = self.push(Insn::jeq_k(k, 0, 0xff));
                Patches {
                    success: vec![Patch::Jt(i_src)],
                    failure: vec![Patch::Jf(i_dst)],
                }
            }
        }
    }

    fn emit_host6(&mut self, addr: std::net::Ipv6Addr, dir: Dir) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x86dd)?;
        let base = self.net_offset();
        let src_off = base + 8;
        let dst_off = base + 24;
        let segs = addr.segments();

        let check_ip6_addr = |cg: &mut Codegen, off: u32, fail: &mut Vec<Patch>| {
            for (i, &seg) in segs.iter().enumerate() {
                cg.push(Insn::ldh_abs(off + i as u32 * 2));
                let idx = cg.push(Insn::jeq_k(seg as u32, 0, 0xff));
                fail.push(Patch::Jf(idx));
            }
        };

        match dir {
            Dir::Src => check_ip6_addr(self, src_off, &mut p.failure),
            Dir::Dst => check_ip6_addr(self, dst_off, &mut p.failure),
            Dir::SrcAndDst => {
                check_ip6_addr(self, src_off, &mut p.failure);
                check_ip6_addr(self, dst_off, &mut p.failure);
            }
            Dir::SrcOrDst => {
                // Emit src check; on complete success skip dst check via JA.
                // Collect src failures; redirect them to dst check.
                let mut src_fails = Vec::new();
                check_ip6_addr(self, src_off, &mut src_fails);
                let ja_idx = self.push(Insn::ja(0)); // jump to success
                let dst_start = self.insns.len();
                // Resolve src failures to dst start.
                for fp in src_fails {
                    self.resolve(fp, dst_start)?;
                }
                check_ip6_addr(self, dst_off, &mut p.failure);
                p.success.push(Patch::Ja(ja_idx));
            }
        }
        Ok(p)
    }

    // ── network ───────────────────────────────────────────────────────────────

    fn emit_net(&mut self, net: &IpNet, dir: Dir) -> Result<Patches> {
        let mut p = self.ip4_guard()?;
        let base = self.net_offset();
        let src_off = base + 12;
        let dst_off = base + 16;
        let mask = net.mask;
        let masked = u32::from(net.addr) & mask;

        let check = |cg: &mut Codegen, off: u32, fail: &mut Vec<Patch>| {
            cg.push(Insn::ldw_abs(off));
            cg.push(Insn::and_k(mask));
            let idx = cg.push(Insn::jeq_k(masked, 0, 0xff));
            fail.push(Patch::Jf(idx));
        };

        match dir {
            Dir::Src => check(self, src_off, &mut p.failure),
            Dir::Dst => check(self, dst_off, &mut p.failure),
            Dir::SrcAndDst => {
                check(self, src_off, &mut p.failure);
                check(self, dst_off, &mut p.failure);
            }
            Dir::SrcOrDst => {
                self.push(Insn::ldw_abs(src_off));
                self.push(Insn::and_k(mask));
                let i_src = self.push(Insn::jeq_k(masked, 0xff, 0));
                self.push(Insn::ldw_abs(dst_off));
                self.push(Insn::and_k(mask));
                let i_dst = self.push(Insn::jeq_k(masked, 0, 0xff));
                p.success.push(Patch::Jt(i_src));
                p.failure.push(Patch::Jf(i_dst));
            }
        }
        Ok(p)
    }

    fn emit_net6(&mut self, net: &Ipv6Net, dir: Dir) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x86dd)?;
        let base = self.net_offset();
        let src_off = base + 8;
        let dst_off = base + 24;
        let segs = net.addr.segments();
        let prefix_len = net.prefix_len;

        let check_net6 = |cg: &mut Codegen, addr_off: u32, fail: &mut Vec<Patch>| {
            for (i, &seg) in segs.iter().enumerate() {
                let start_bit = i as u32 * 16;
                if start_bit >= prefix_len as u32 {
                    break;
                }
                let end_bit = start_bit + 16;
                let off = addr_off + i as u32 * 2;
                cg.push(Insn::ldh_abs(off));
                if end_bit <= prefix_len as u32 {
                    let idx = cg.push(Insn::jeq_k(seg as u32, 0, 0xff));
                    fail.push(Patch::Jf(idx));
                } else {
                    let bits = prefix_len as u32 - start_bit;
                    let mask = (0xffffu32 << (16 - bits)) & 0xffff;
                    let expected = (seg as u32) & mask;
                    cg.push(Insn::and_k(mask));
                    let idx = cg.push(Insn::jeq_k(expected, 0, 0xff));
                    fail.push(Patch::Jf(idx));
                }
            }
        };

        match dir {
            Dir::Src => check_net6(self, src_off, &mut p.failure),
            Dir::Dst => check_net6(self, dst_off, &mut p.failure),
            Dir::SrcAndDst => {
                check_net6(self, src_off, &mut p.failure);
                check_net6(self, dst_off, &mut p.failure);
            }
            Dir::SrcOrDst => {
                let mut src_fails = Vec::new();
                check_net6(self, src_off, &mut src_fails);
                let ja_idx = self.push(Insn::ja(0));
                let dst_start = self.insns.len();
                for fp in src_fails {
                    self.resolve(fp, dst_start)?;
                }
                check_net6(self, dst_off, &mut p.failure);
                p.success.push(Patch::Ja(ja_idx));
            }
        }
        Ok(p)
    }

    // ── port ─────────────────────────────────────────────────────────────────

    fn emit_port(&mut self, port: u16, dir: Dir, proto: Option<Proto>) -> Result<Patches> {
        let mut p = self.emit_port_prereqs(proto)?;
        let base = self.net_offset();
        // With X = IHL*4 (from MSH), transport header is at X + base.
        // Source port: transport+0, destination port: transport+2.
        let src_port_off = base; // IND: P[X + base + 0]
        let dst_port_off = base + 2; // IND: P[X + base + 2]
        let k = port as u32;

        match dir {
            Dir::Src => {
                self.push(Insn::ldh_ind(src_port_off));
                let i = self.push(Insn::jeq_k(k, 0, 0xff));
                p.failure.push(Patch::Jf(i));
            }
            Dir::Dst => {
                self.push(Insn::ldh_ind(dst_port_off));
                let i = self.push(Insn::jeq_k(k, 0, 0xff));
                p.failure.push(Patch::Jf(i));
            }
            Dir::SrcAndDst => {
                self.push(Insn::ldh_ind(src_port_off));
                let i1 = self.push(Insn::jeq_k(k, 0, 0xff));
                self.push(Insn::ldh_ind(dst_port_off));
                let i2 = self.push(Insn::jeq_k(k, 0, 0xff));
                p.failure.extend([Patch::Jf(i1), Patch::Jf(i2)]);
            }
            Dir::SrcOrDst => {
                self.push(Insn::ldh_ind(src_port_off));
                let i_src = self.push(Insn::jeq_k(k, 0xff, 0));
                self.push(Insn::ldh_ind(dst_port_off));
                let i_dst = self.push(Insn::jeq_k(k, 0, 0xff));
                p.success.push(Patch::Jt(i_src));
                p.failure.push(Patch::Jf(i_dst));
            }
        }
        Ok(p)
    }

    fn emit_portrange(
        &mut self,
        lo: u16,
        hi: u16,
        dir: Dir,
        proto: Option<Proto>,
    ) -> Result<Patches> {
        let mut p = self.emit_port_prereqs(proto)?;
        let base = self.net_offset();
        let src_port_off = base;
        let dst_port_off = base + 2;

        // Check lo <= A <= hi: jge lo (fail if A < lo), then jgt hi (fail if A > hi).
        let check_range = |cg: &mut Codegen, off: u32, fail: &mut Vec<Patch>| {
            cg.push(Insn::ldh_ind(off));
            // A >= lo? if not (A < lo) → fail
            let i_lo = cg.push(Insn::jge_k(lo as u32, 0, 0xff)); // jf=fail
            fail.push(Patch::Jf(i_lo));
            // A <= hi? jgt hi → fail (A > hi)
            let i_hi = cg.push(Insn::jgt_k(hi as u32, 0xff, 0)); // jt=fail
            fail.push(Patch::Jt(i_hi));
        };

        match dir {
            Dir::Src => check_range(self, src_port_off, &mut p.failure),
            Dir::Dst => check_range(self, dst_port_off, &mut p.failure),
            Dir::SrcAndDst => {
                check_range(self, src_port_off, &mut p.failure);
                check_range(self, dst_port_off, &mut p.failure);
            }
            Dir::SrcOrDst => {
                let mut src_fails = Vec::new();
                check_range(self, src_port_off, &mut src_fails);
                let ja_idx = self.push(Insn::ja(0));
                let dst_start = self.insns.len();
                for fp in src_fails {
                    self.resolve(fp, dst_start)?;
                }
                check_range(self, dst_port_off, &mut p.failure);
                p.success.push(Patch::Ja(ja_idx));
            }
        }
        Ok(p)
    }

    /// Emit prerequisites for a port/portrange filter.
    ///
    /// On return X holds the L4 header offset relative to `net_offset`:
    /// IHL*4 for IPv4 packets, 40 for IPv6 packets. The fall-through path
    /// leads directly into the port-number check. Failure patches are set for
    /// wrong ethertype, wrong protocol, or a non-first IPv4 fragment.
    fn emit_port_prereqs(&mut self, proto: Option<Proto>) -> Result<Patches> {
        let want = l4set_for(proto)?;
        self.emit_port_prereqs_set(want)
    }

    /// Emit the port prologue for the protocol set `want`, eliding whatever
    /// the current [`Facts`] already prove.
    ///
    /// When the ethertype is undetermined, the full dual-path layout is
    /// emitted:
    ///   [load version] [jeq v6 → ipv6] [jeq v4 jf→FAIL]
    ///   — IPv4 path: ldb proto, proto check, ldh frag, jset 0x1fff→FAIL, ldxb MSH, ja→port
    ///   — IPv6 path: ldb next-header, nh check, ldx #40
    ///   — port check (fall-through from both paths)
    ///
    /// When the path already proves IPv4 (or IPv6), only that single path is
    /// emitted, and the IPv4 protocol check is skipped too when the protocol
    /// is already pinned to a member of `want`.
    fn emit_port_prereqs_set(&mut self, want: L4Set) -> Result<Patches> {
        let have = self.facts.ports_ready;
        if have.is_some_and(|have| have.subset_of(want)) {
            // An earlier, at-least-as-strict prologue already passed.
            return Ok(Patches::default());
        }

        let mut p = Patches::default();
        let net_off = self.net_offset();

        // Protocols already proven on this path leave only themselves. The IPv6
        // next header still has to be read: `emit_l4` looks through a fragment
        // header, but port checks do not (nor do libpcap's).
        let known_l4 = self.facts.l4.filter(|l4| l4.subset_of(want));
        let want = known_l4.unwrap_or(want);

        let known_v4 = self.facts.ethertype == Some(0x0800);
        let known_v6 = self.facts.ethertype == Some(0x86dd);
        let mut to_v6 = None;
        if !known_v4 && !known_v6 {
            // IPv6 branches away; the IPv4 check falls through.
            let (v4, v6) = self.load_ip_version();
            to_v6 = Some(Patch::Jt(self.push(Insn::jeq_k(v6, 0xff, 0))));
            if known_l4.is_none() {
                let i_is_ip4 = self.push(Insn::jeq_k(v4, 0, 0xff)); // jf → FAIL
                p.failure.push(Patch::Jf(i_is_ip4));
            }
        }

        // If `have` is set, X and the fragment guard are already in place from
        // a broader prologue; only the protocol has to be narrowed.
        if !known_v6 {
            if known_l4.is_none() {
                self.push(Insn::ldb_abs(net_off + 9)); // IP protocol byte
                self.emit_l4_set_check(want, &mut p.failure)?;
            }
            if have.is_none() {
                // Non-first fragments lack the L4 header at the expected offset.
                self.push(Insn::ldh_abs(net_off + 6)); // flags + fragment offset
                let i_frag = self.push(Insn::jset_k(0x1fff, 0xff, 0)); // jt → FAIL
                p.failure.push(Patch::Jt(i_frag));
                self.push(Insn::ldx_msh(net_off)); // X = IHL * 4
            }
        }
        let mut skip_v6 = None;
        if let Some(to_v6) = to_v6 {
            skip_v6 = Some(Patch::Ja(self.push(Insn::ja(0))));
            self.resolve(to_v6, self.insns.len())?;
        }
        if !known_v4 {
            self.push(Insn::ldb_abs(net_off + 6)); // IPv6 next header
            self.emit_l4_set_check(want, &mut p.failure)?;
            if have.is_none() {
                self.push(Insn::ldx_imm(40)); // IPv6 header is always 40 bytes
            }
        }
        if let Some(skip_v6) = skip_v6 {
            // Both paths converge here.
            self.resolve(skip_v6, self.insns.len())?;
        }

        self.facts.ports_ready = Some(want);
        self.prove_l4(want);
        Ok(p)
    }

    /// Emit an L4 protocol match against A (which must already hold the
    /// protocol / next-header byte).
    /// For [`L4Set::TcpOrUdp`], the TCP jeq's jt is resolved immediately to
    /// jump past the UDP check so it doesn't leak into the success patches.
    fn emit_l4_set_check(&mut self, want: L4Set, failure: &mut Vec<Patch>) -> Result<()> {
        match want {
            L4Set::One(n) => {
                let i = self.push(Insn::jeq_k(n as u32, 0, 0xff));
                failure.push(Patch::Jf(i));
            }
            L4Set::TcpOrUdp => {
                // Accept TCP (6) or UDP (17): jt on TCP shortcut jumps past UDP check.
                let i_tcp = self.push(Insn::jeq_k(6, 0xff, 0));
                let i_udp = self.push(Insn::jeq_k(17, 0, 0xff));
                failure.push(Patch::Jf(i_udp));
                let after = self.insns.len();
                self.resolve(Patch::Jt(i_tcp), after)?;
            }
        }
        Ok(())
    }

    // ── Ethernet host ─────────────────────────────────────────────────────────

    fn emit_ether_host(&mut self, addr: &MacAddr, dir: Dir) -> Result<Patches> {
        if self.link == LinkType::RawIp {
            return Err(Error::CodegenError {
                message: "ether host cannot be used with RawIp link type".into(),
            });
        }
        let check_mac = |cg: &mut Codegen, offset: u32, fail: &mut Vec<Patch>| {
            let word = u32::from_be_bytes([addr.0[0], addr.0[1], addr.0[2], addr.0[3]]);
            cg.push(Insn::ldw_abs(offset));
            let i1 = cg.push(Insn::jeq_k(word, 0, 0xff));
            fail.push(Patch::Jf(i1));
            let half = u32::from_be_bytes([0, 0, addr.0[4], addr.0[5]]);
            cg.push(Insn::ldh_abs(offset + 4));
            let i2 = cg.push(Insn::jeq_k(half, 0, 0xff));
            fail.push(Patch::Jf(i2));
        };

        let mut p = Patches::default();
        match dir {
            Dir::Src => check_mac(self, 6, &mut p.failure),
            Dir::Dst => check_mac(self, 0, &mut p.failure),
            Dir::SrcAndDst => {
                check_mac(self, 0, &mut p.failure);
                check_mac(self, 6, &mut p.failure);
            }
            Dir::SrcOrDst => {
                let mut src_fails = Vec::new();
                check_mac(self, 0, &mut src_fails); // dst MAC at offset 0
                let ja_idx = self.push(Insn::ja(0));
                let src_start = self.insns.len();
                for fp in src_fails {
                    self.resolve(fp, src_start)?;
                }
                check_mac(self, 6, &mut p.failure); // src MAC at offset 6
                p.success.push(Patch::Ja(ja_idx));
            }
        }
        Ok(p)
    }

    // ── Ethernet multicast ────────────────────────────────────────────────────

    fn emit_ether_multicast(&mut self) -> Result<Patches> {
        if self.link == LinkType::RawIp {
            return Err(Error::CodegenError {
                message: "ether multicast cannot be used with RawIp link type".into(),
            });
        }
        // Destination MAC is at offset 0; check bit 0 of its first byte.
        self.push(Insn::ldb_abs(0));
        let idx = self.push(Insn::jset_k(0x01, 0, 0xff)); // bit set → fall through; else fail
        Ok(Patches {
            success: vec![],
            failure: vec![Patch::Jf(idx)],
        })
    }

    // ── IP broadcast / multicast ──────────────────────────────────────────────

    fn emit_ip_broadcast(&mut self) -> Result<Patches> {
        let mut p = self.ip4_guard()?;
        // Check destination IP == 255.255.255.255 (limited broadcast).
        let dst_off = self.net_offset() + 16;
        let q = self.check_word(dst_off, 0xffffffff);
        p.failure.extend(q.failure);
        Ok(p)
    }

    fn emit_ip_multicast(&mut self) -> Result<Patches> {
        let mut p = self.ip4_guard()?;
        // Destination IP & 0xf0000000 == 0xe0000000 (224.0.0.0/4).
        let dst_off = self.net_offset() + 16;
        self.push(Insn::ldw_abs(dst_off));
        self.push(Insn::and_k(0xf000_0000));
        let idx = self.push(Insn::jeq_k(0xe000_0000, 0, 0xff));
        p.failure.push(Patch::Jf(idx));
        Ok(p)
    }

    fn emit_ip6_multicast(&mut self) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x86dd)?;
        // First byte of destination IPv6 address == 0xff.
        // IPv6 dst starts at net_offset + 24.
        let dst_off = self.net_offset() + 24;
        let q = self.check_byte(dst_off, 0xff);
        p.failure.extend(q.failure);
        Ok(p)
    }

    // ── VLAN ──────────────────────────────────────────────────────────────────

    fn emit_vlan(&mut self, id: Option<u16>) -> Result<Patches> {
        // VLAN tag uses ethertype 0x8100 (802.1Q).
        let mut p = self.emit_ethertype(0x8100)?;
        if let Some(vid) = id {
            // VLAN TCI is the next 16-bit field after the ethertype.
            // On Ethernet: offset 14; on LinuxSll: offset 16.
            let tci_off = self.ether_proto_offset().unwrap_or(14) + 2;
            self.push(Insn::ldh_abs(tci_off));
            self.push(Insn::and_k(0x0fff)); // VLAN ID is lower 12 bits
            let idx = self.push(Insn::jeq_k(vid as u32, 0, 0xff));
            p.failure.push(Patch::Jf(idx));
        }
        Ok(p)
    }

    // ── MPLS ──────────────────────────────────────────────────────────────────

    fn emit_mpls(&mut self, label: Option<u32>) -> Result<Patches> {
        // MPLS unicast ethertype is 0x8847; multicast is 0x8848.
        // Emit: ethertype == 0x8847 OR ethertype == 0x8848.
        if let Some(off) = self.ether_proto_offset() {
            self.push(Insn::ldh_abs(off));
            let i_unicast = self.push(Insn::jeq_k(0x8847, 0xff, 0)); // match → success branch
            let i_mcast = self.push(Insn::jeq_k(0x8848, 0, 0xff)); // no match → fail
            let mut p = Patches {
                success: vec![Patch::Jt(i_unicast)],
                failure: vec![Patch::Jf(i_mcast)],
            };
            if let Some(lbl) = label {
                // MPLS label stack entry is at ether_proto_offset + 2.
                // Label is the top 20 bits of the 32-bit label stack entry.
                let lse_off = off + 2;
                self.push(Insn::ldw_abs(lse_off));
                self.push(Insn::rsh_k(12));
                let idx = self.push(Insn::jeq_k(lbl, 0, 0xff));
                p.failure.push(Patch::Jf(idx));
            }
            Ok(p)
        } else {
            Err(Error::CodegenError {
                message: "mpls cannot be matched on RawIp captures".into(),
            })
        }
    }

    // ── PPPoE session ─────────────────────────────────────────────────────────

    fn emit_pppoe_session(&mut self, session_id: Option<u16>) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x8864)?;
        if let Some(id) = session_id {
            // PPPoE session ID is at bytes 2–3 of the PPPoE header, which
            // immediately follows the 2-byte ethertype field.
            // Absolute offset: ether_proto_offset + 4.
            let sid_off = self.ether_proto_offset().unwrap_or(12) + 4;
            self.push(Insn::ldh_abs(sid_off));
            let idx = self.push(Insn::jeq_k(id as u32, 0, 0xff));
            p.failure.push(Patch::Jf(idx));
        }
        Ok(p)
    }

    // ── length predicates ─────────────────────────────────────────────────────

    fn emit_len(&mut self, op: CmpOp, value: u32) -> Result<Patches> {
        self.push(Insn {
            code: BPF_LD | BPF_LEN,
            jt: 0,
            jf: 0,
            k: 0,
        });
        self.emit_cmp(op, value)
    }

    // ── raw byte access ───────────────────────────────────────────────────────

    fn emit_byte_access(&mut self, ba: &ByteAccess) -> Result<Patches> {
        match &ba.rhs {
            CmpRhs::Const(value) => self.emit_byte_access_const(ba, *value),
            CmpRhs::Load(rhs_load) => self.emit_byte_access_load(ba, rhs_load),
        }
    }

    fn emit_byte_access_const(&mut self, ba: &ByteAccess, value: u32) -> Result<Patches> {
        match ba.layer {
            Layer::Raw => {
                if self.link == LinkType::RawIp {
                    return Err(Error::CodegenError {
                        message: "raw link-layer byte access cannot be used with RawIp link type"
                            .into(),
                    });
                }
                let off = ba.offset as u32;
                self.load_sized(off, ba.size, false);
            }
            Layer::Net => {
                let off = self.net_offset() + ba.offset as u32;
                self.load_sized(off, ba.size, false);
            }
            Layer::Trans => {
                self.push(Insn::ldx_msh(self.net_offset()));
                let off = self.net_offset() + ba.offset as u32;
                self.load_sized(off, ba.size, true);
            }
        }

        self.emit_alu_ops(&ba.alu_ops)?;
        self.emit_cmp(ba.op, value)
    }

    fn emit_alu_ops(&mut self, ops: &[(ArithOp, u32)]) -> Result<()> {
        for &(aop, operand) in ops {
            match aop {
                ArithOp::And => {
                    self.push(Insn::and_k(operand));
                }
                ArithOp::Or => {
                    self.push(Insn::or_k(operand));
                }
                ArithOp::Xor => {
                    self.push(Insn::xor_k(operand));
                }
                ArithOp::Add => {
                    self.push(Insn::add_k(operand));
                }
                ArithOp::Sub => {
                    self.push(Insn::sub_k(operand));
                }
                ArithOp::Mul => {
                    self.push(Insn::mul_k(operand));
                }
                ArithOp::Div => {
                    if operand == 0 {
                        return Err(Error::CodegenError {
                            message: "division by zero in byte-access expression".into(),
                        });
                    }
                    self.push(Insn::div_k(operand));
                }
                ArithOp::Mod => {
                    return Err(Error::CodegenError {
                        message:
                            "modulo (%) is not supported in classic BPF byte-access expressions"
                                .into(),
                    });
                }
                ArithOp::Shl => {
                    self.push(Insn::lsh_k(operand));
                }
                ArithOp::Shr => {
                    self.push(Insn::rsh_k(operand));
                }
            }
        }
        Ok(())
    }

    /// Emit code for an expr-vs-expr byte-access comparison (`lhs op rhs_load`).
    ///
    /// Strategy:
    /// - If neither side is transport-layer, use TAX to shuttle the LHS value
    ///   into X (no scratch memory needed since MSH is not required).
    /// - If either side is transport-layer, use scratch memory slot 0 to
    ///   preserve the LHS value across the MSH + indirect load of the RHS.
    fn emit_byte_access_load(&mut self, ba: &ByteAccess, rhs: &ByteLoad) -> Result<Patches> {
        let net = self.net_offset();
        let lhs_trans = ba.layer == Layer::Trans;
        let rhs_trans = rhs.layer == Layer::Trans;

        if lhs_trans || rhs_trans {
            // At least one side needs MSH; use scratch memory for LHS.

            // Load LHS into A.
            if lhs_trans {
                self.push(Insn::ldx_msh(net));
                let off = net + ba.offset as u32;
                self.load_sized(off, ba.size, true);
            } else {
                let off = self.layer_offset(ba.layer, ba.offset as u32);
                self.load_sized(off, ba.size, false);
            }
            self.emit_alu_ops(&ba.alu_ops)?;
            // Save LHS to scratch M[0].
            self.push(Insn::st(0));

            // Load RHS into A.  If LHS was Trans, X still holds IHL*4 from the
            // MSH above — no need to reload it.
            if rhs_trans {
                if !lhs_trans {
                    self.push(Insn::ldx_msh(net));
                }
                let off = net + rhs.offset as u32;
                self.load_sized(off, rhs.size, true);
            } else {
                let off = self.layer_offset(rhs.layer, rhs.offset as u32);
                self.load_sized(off, rhs.size, false);
            }

            // Restore LHS from scratch into X, then compare A (RHS) vs X (LHS).
            self.push(Insn::ldx_mem(0));
        } else {
            // Neither side needs MSH; use TAX for a shorter sequence.
            let lhs_off = self.layer_offset(ba.layer, ba.offset as u32);
            self.load_sized(lhs_off, ba.size, false);
            self.emit_alu_ops(&ba.alu_ops)?;
            self.push(Insn::tax());
            let rhs_off = self.layer_offset(rhs.layer, rhs.offset as u32);
            self.load_sized(rhs_off, rhs.size, false);
            // A = RHS, X = LHS — fall through to emit_cmp_x below.
        }

        self.emit_cmp_x(ba.op)
    }

    /// Compute the absolute packet byte offset for `layer` + `offset`.
    fn layer_offset(&self, layer: Layer, offset: u32) -> u32 {
        match layer {
            Layer::Raw => offset,
            Layer::Net | Layer::Trans => self.net_offset() + offset,
        }
    }

    fn load_sized(&mut self, off: u32, size: AccessSize, indirect: bool) {
        let insn = match (size, indirect) {
            (AccessSize::Byte, false) => Insn::ldb_abs(off),
            (AccessSize::Half, false) => Insn::ldh_abs(off),
            (AccessSize::Word, false) => Insn::ldw_abs(off),
            (AccessSize::Byte, true) => Insn::ldb_ind(off),
            (AccessSize::Half, true) => Insn::ldh_ind(off),
            (AccessSize::Word, true) => Insn::ldw_ind(off),
        };
        self.push(insn);
    }

    fn emit_cmp(&mut self, op: CmpOp, value: u32) -> Result<Patches> {
        let (insn, fail_field) = match op {
            CmpOp::Eq => (Insn::jeq_k(value, 0, 0xff), PatchField::Jf),
            CmpOp::Ne => (Insn::jeq_k(value, 0xff, 0), PatchField::Jt), // equal → fail
            CmpOp::Gt => (Insn::jgt_k(value, 0, 0xff), PatchField::Jf),
            CmpOp::Ge => (Insn::jge_k(value, 0, 0xff), PatchField::Jf),
            CmpOp::Lt => (Insn::jge_k(value, 0xff, 0), PatchField::Jt), // ge → fail → lt succeeds
            CmpOp::Le => (Insn::jgt_k(value, 0xff, 0), PatchField::Jt), // gt → fail → le succeeds
            CmpOp::BitAnd => (Insn::jset_k(value, 0, 0xff), PatchField::Jf), // not set → fail
        };
        let idx = self.push(insn);
        let patch = match fail_field {
            PatchField::Jt => Patch::Jt(idx),
            PatchField::Jf => Patch::Jf(idx),
        };
        Ok(Patches {
            success: vec![],
            failure: vec![patch],
        })
    }

    /// Emit an X-register comparison for an expr-vs-expr test.
    ///
    /// At the call site: A = RHS value, X = LHS value.
    /// We want to test `LHS op RHS`, i.e. `X op A`.
    fn emit_cmp_x(&mut self, op: CmpOp) -> Result<Patches> {
        // A=RHS, X=LHS. Rewrite `X op A` in terms of BPF's `A op X`:
        //   X == A  ↔  A == X     → jeq_x, fail=jf
        //   X != A  ↔  A != X     → jeq_x (inverted), fail=jt
        //   X <  A  ↔  A >  X     → jgt_x, fail=jf
        //   X <= A  ↔  A >= X     → jge_x, fail=jf
        //   X >  A  ↔  NOT(A>=X)  → jge_x (inverted), fail=jt
        //   X >= A  ↔  NOT(A>X)   → jgt_x (inverted), fail=jt
        //   X &  A  ↔  A &  X     → jset_x, fail=jf
        let (insn, fail_field) = match op {
            CmpOp::Eq => (Insn::jeq_x(0, 0xff), PatchField::Jf),
            CmpOp::Ne => (Insn::jeq_x(0xff, 0), PatchField::Jt),
            CmpOp::Lt => (Insn::jgt_x(0, 0xff), PatchField::Jf),
            CmpOp::Le => (Insn::jge_x(0, 0xff), PatchField::Jf),
            CmpOp::Gt => (Insn::jge_x(0xff, 0), PatchField::Jt),
            CmpOp::Ge => (Insn::jgt_x(0xff, 0), PatchField::Jt),
            CmpOp::BitAnd => (Insn::jset_x(0, 0xff), PatchField::Jf),
        };
        let idx = self.push(insn);
        let patch = match fail_field {
            PatchField::Jt => Patch::Jt(idx),
            PatchField::Jf => Patch::Jf(idx),
        };
        Ok(Patches {
            success: vec![],
            failure: vec![patch],
        })
    }
}

enum PatchField {
    Jt,
    Jf,
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Compile a filter expression into a cBPF [`Program`] for the given link type.
///
/// This is the low-level entry point used by [`pktbaffle::compile`][crate::compile]
/// when [`Target::Classic`][crate::Target::Classic] is selected.
/// Most callers should use [`pktbaffle::compile`][crate::compile] instead.
///
/// # Errors
///
/// Returns [`Error::CodegenError`] for filter
/// constructs that are valid syntax but cannot be represented in classic BPF
/// for the requested link type (e.g. `inbound`/`outbound` direction primitives),
/// and when the finished program is longer than
/// [`BPF_MAXINSNS`] (4096) instructions, the most the
/// kernel accepts for `SO_ATTACH_FILTER`.
pub fn compile(expr: &Expr, link: LinkType) -> Result<Program> {
    let mut cg = Codegen::new(link);
    let patches = cg.emit_expr(expr)?;

    // Emit terminal instructions.
    let accept_idx = cg.insns.len();
    cg.push(Insn::ret_k(BPF_ACCEPT));
    let drop_idx = cg.insns.len();
    cg.push(Insn::ret_k(BPF_DROP));

    // Resolve all pending patches.
    cg.resolve_all(patches.success, accept_idx)?;
    cg.resolve_all(patches.failure, drop_idx)?;

    // Peephole passes run last: they rewrite and renumber concrete jump
    // offsets, so every patch must already be resolved.
    let mut insns = cg.insns;
    optimize(&mut insns);

    // The kernel rejects longer programs at SO_ATTACH_FILTER (EINVAL); fail
    // here with a reason. libpcap only fails later, at pcap_setfilter.
    if insns.len() > BPF_MAXINSNS {
        return Err(Error::CodegenError {
            message: format!(
                "filter expression is too complex: classic BPF program is {} instructions, \
                 over the BPF_MAXINSNS limit of {BPF_MAXINSNS}",
                insns.len()
            ),
        });
    }

    Ok(Program::new(insns))
}
