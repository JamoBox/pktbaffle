//! Compiles a parsed filter to classic BPF.
//!
//! Most programs need only [`pktbaffle::compile`](crate::compile), which takes
//! the filter as a string. Use this module if you have an [`Expr`], or if the
//! program is for a live capture on Linux:
//!
//! - [`compile`] is for everything that works on the packet alone: capture files,
//!   the software VM, macOS, Windows, and most filters on Linux.
//! - [`compile_linux_live`] is for a Linux `AF_PACKET` socket, where `vlan`,
//!   `inbound`, `outbound` and `ifindex` have to look in the kernel's packet metadata.
//!
//! Both return an optimized [`bpf::Program`](crate::bpf::Program). For eBPF see
//! [`ebpf_codegen`](crate::ebpf_codegen).

// How it works
//
// Each call to `emit_expr` returns two patch lists:
// - `success`: instruction slots that must be patched to jump to the ACCEPT
//   instruction once the final program length is known.
// - `failure`: instruction slots that must be patched to jump to the DROP
//   instruction.
//
// Primitives emit code that **falls through on success** (no explicit success
// jump for the common case) and **branches on failure** (jf → DROP patch).
// Short-circuit `SrcOrDst` checks need explicit success jumps that skip the
// second address check; those are returned as success patches so AND parents
// can resolve them to the start of the next child.
//
// # Path facts
//
// The emitter tracks `Facts` — predicates already proven true on the
// current fall-through path, such as "the ethertype check for 0x0800 has
// passed" or "X holds the transport-header offset". Because AND chains fall
// through on success, a fact established by one conjunct dominates all later
// conjuncts, which can then skip re-emitting the same guard. This is what
// turns `tcp and port 80` into a single linear check sequence instead of two
// back-to-back ones.
//
// `tcp` alone matches IPv4 and IPv6, so an AND chain that starts with such a
// check first gets the guards of the whole chain: `tcp and host 1.2.3.4` then
// needs only the IPv4 check, and `tcp and port 80` only the port prologue.
//
// Facts are control-flow sensitive:
// - **AND** accumulates facts left to right.
// - **OR** restores the entry facts before emitting the right arm (the right
//   arm is reached from the left arm's failure points), and keeps only facts
//   established by *both* arms after the join. Guards required by every arm
//   (per `required_guards`) are hoisted in front of the OR so each arm can
//   elide them.
// - **NOT** restores the entry facts afterwards: its success path is the
//   inner failure path, which proves nothing new.
// - Any instruction that writes the X register invalidates the
//   "X holds the transport-header offset" fact; any that writes the
//   accumulator, the "A holds the L4 protocol number" fact.
//
// # ARP and RARP
//
// An IPv4 `host` or `net` matches the addresses of ARP and RARP too. The
// largest expressions with nothing else in them are emitted twice, for IPv4
// and for the others, unless the path or an operand of the same AND leaves
// only one of those.
//
// # Encapsulation
//
// `vlan`, `mpls` and `pppoes` move the headers (`Encap`) for everything
// written after them, across `and`, `or`, `not` and parentheses alike, as in
// libpcap. Facts and guards hold for one state and are never used in another.
//
// How far `geneve` moves them depends on the packet: on the length of the IP
// header and the Geneve options, and on whether an Ethernet header comes next.
// So it leaves two offsets in scratch memory, and an `Off` can be relative to
// either. What follows it is emitted again (`Codegen::again`), once for packets
// where it did not match, whose headers have not moved, and once for the others.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Add, Sub};

use crate::ast::*;
use crate::bpf::*;
use crate::error::{Error, Result};
use crate::optimizer::{never_accepts, optimize_wide, targets, writes_a};

// ── Link type ────────────────────────────────────────────────────────────────

/// Which link-layer framing wraps the packets.
///
/// A filter is compiled for one link type, because that decides where in the
/// packet each header starts. It has to be that of the packets: with a wrong one
/// the filter compiles, but matches the wrong packets.
///
/// More may be added, so a `match` needs a `_` arm.
///
/// # Example
///
/// ```
/// use pktbaffle::{compile, LinkType, Target};
///
/// // The protocol is at byte 9 of the IPv4 header, which comes after 14 bytes
/// // of Ethernet header, or first if there is none.
/// let ethernet = compile("ip proto 6", LinkType::Ethernet, Target::Classic)?;
/// assert!(ethernet.as_classic().unwrap().to_string().contains("ldb      [23]"));
///
/// let raw = compile("ip proto 6", LinkType::RawIp, Target::Classic)?;
/// assert!(raw.as_classic().unwrap().to_string().contains("ldb      [9]"));
/// # Ok::<(), pktbaffle::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkType {
    /// IEEE 802.3 / Ethernet II (`DLT_EN10MB`, 14-byte header). For Ethernet and
    /// Wi-Fi interfaces, the loopback interface on Linux, and most capture files.
    Ethernet,
    /// Raw IPv4 or IPv6, without a link-layer header (`DLT_RAW`). For TUN
    /// interfaces and raw IP sockets.
    RawIp,
    /// Linux "cooked" capture v1 (`DLT_LINUX_SLL`, 16-byte header). For captures
    /// of the `any` interface, `tcpdump -i any -y LINUX_SLL`. SLL2 is not
    /// supported. As in libpcap, `ether host`, `broadcast`, `multicast`, `vlan`
    /// and `mpls` are errors on every link type but [`Ethernet`](Self::Ethernet).
    LinuxSll,
    /// BSD loopback (`DLT_NULL`): a 4-byte address family, then the IPv4 or IPv6
    /// header. For the loopback and most tunnel interfaces on macOS, and Npcap's
    /// loopback adapter on Windows.
    ///
    /// Filters tell IPv4 from IPv6 by the version in the IP header. The byte
    /// order of the address family and its value for IPv6 depend on the system
    /// that captured the packet, so these work for captures from all of them.
    BsdLoopback,
}

impl LinkType {
    /// Byte offset where the IP header begins.
    fn net_offset(self) -> u32 {
        match self {
            LinkType::Ethernet => 14,
            LinkType::RawIp => 0,
            LinkType::LinuxSll => 16,
            LinkType::BsdLoopback => 4,
        }
    }

    /// Byte offset of the Ethernet-type / protocol field, if present.
    fn ether_proto_offset(self) -> Option<u32> {
        match self {
            LinkType::Ethernet => Some(12),
            LinkType::LinuxSll => Some(14),
            // BsdLoopback has an address family instead, whose value varies.
            LinkType::RawIp | LinkType::BsdLoopback => None,
        }
    }
}

// ── Encapsulation ─────────────────────────────────────────────────────────────

/// The scratch slot for where the Ethernet header in a Geneve packet starts. If
/// there is none, 14 bytes before the network header, where it would start.
const INNER_LINK: u32 = 0;

/// The scratch slot for where the ethertype of what is in a Geneve packet is: in
/// the Ethernet header, or without one in the Geneve header.
const INNER_PROTO: u32 = 1;

/// A place in the packet: `k` bytes from the start or, behind `geneve`, from the
/// offset in a scratch slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Off {
    slot: Option<u32>,
    k: u32,
}

impl Off {
    fn fixed(k: u32) -> Off {
        Off { slot: None, k }
    }
}

impl Add<u32> for Off {
    type Output = Off;
    fn add(self, n: u32) -> Off {
        Off {
            k: self.k.wrapping_add(n),
            ..self
        }
    }
}

impl Sub<u32> for Off {
    type Output = Off;
    fn sub(self, n: u32) -> Off {
        Off {
            k: self.k.wrapping_sub(n),
            ..self
        }
    }
}

/// Where the headers are. Every `vlan`, `mpls`, `pppoes` and `geneve` moves them
/// for the rest of the filter, in source order.
#[derive(Debug, Clone, Copy)]
struct Encap {
    /// The framing: that of the capture, or Ethernet after `geneve`.
    link_type: LinkType,
    /// Start of the link-layer header, or the PPP header after `pppoes`.
    link: Off,
    /// The ethertype or, after `pppoes`, PPP protocol field. `None` on
    /// RawIp and BsdLoopback and after `mpls`, where the IP version nibble has
    /// to do.
    proto: Option<Off>,
    /// Start of the network header.
    net: Off,
    /// Inside an MPLS label stack; the last label is just before `net`.
    mpls: bool,
}

impl Encap {
    fn new(link: LinkType) -> Encap {
        Encap {
            link_type: link,
            link: Off::fixed(0),
            proto: link.ether_proto_offset().map(Off::fixed),
            net: Off::fixed(link.net_offset()),
            mpls: false,
        }
    }

    /// Behind `geneve`, decoded as Ethernet.
    fn in_geneve() -> Encap {
        let at = |slot| Off {
            slot: Some(slot),
            k: 0,
        };
        Encap {
            link_type: LinkType::Ethernet,
            link: at(INNER_LINK),
            proto: Some(at(INNER_PROTO)),
            net: at(INNER_LINK) + LinkType::Ethernet.net_offset(),
            mpls: false,
        }
    }

    fn in_ppp(&self) -> bool {
        self.link.k > 0
    }

    /// The first scratch slot that holds no offset.
    fn free_slot(&self) -> u32 {
        self.net.slot.map_or(0, |_| INNER_PROTO + 1)
    }
}

/// The highest value of the Ethernet type field that is a frame length. What
/// follows then is an 802.2 LLC header, and `ether proto` numbers up to this
/// are LLC SAPs.
const ETHERMTU: u32 = 1500;

/// True for the `ether proto` numbers that libpcap looks for in an 802.2 LLC
/// header: SAPs and, as SNAP, AppleTalk and its ARP.
fn may_be_llc(et: u32) -> bool {
    et <= ETHERMTU || matches!(et, 0x809b | 0x80f3)
}

/// The EtherType of DECnet Phase IV.
pub(crate) const DECNET: u16 = 0x6003;

/// The OSI protocol number of IS-IS.
pub(crate) const ISIS: u8 = 0x83;

/// The PPP protocol number for an ethertype, as libpcap maps them.
fn ppp_protocol(et: u32) -> u32 {
    match et {
        0x0800 => 0x0021,
        0x86dd => 0x0057,
        0x0600 => 0x0025, // XNS
        0x809b => 0x0029, // AppleTalk
        0x00fe => 0x0023, // OSI
        0x0042 => 0x0031, // spanning tree
        0x00e0 => 0x002b, // IPX
        _ if et == DECNET.into() => 0x0027,
        _ => et,
    }
}

// ── Patch bookkeeping ─────────────────────────────────────────────────────────

/// A jump target of an instruction that is not known yet.
#[derive(Debug, Clone, Copy)]
enum Patch {
    /// The `jt` target of `insns[idx]`.
    Jt(usize),
    /// The `jf` target of `insns[idx]`.
    Jf(usize),
    /// The target of the JA instruction at `insns[idx]`.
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

impl From<Patch> for Patches {
    /// Falls through on success; `patch` is the only way to fail.
    fn from(patch: Patch) -> Self {
        Patches {
            success: Vec::new(),
            failure: vec![patch],
        }
    }
}

fn unsupported<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::CodegenError {
        message: message.into(),
    })
}

/// The error for a primitive that only [`compile_linux_live`] takes. `what` is the
/// primitive and its verb.
fn needs_metadata<T>(what: &str) -> Result<T> {
    unsupported(format!(
        "{what} Linux socket metadata: \
         use codegen::compile_linux_live on a live AF_PACKET socket"
    ))
}

/// `a` and `b` in one list, appending the shorter to the longer: a chain
/// accumulates one long list, and copying it at every level was quadratic
/// (#202). Order is irrelevant: every patch in a list resolves to one target.
fn concat<T>(mut a: Vec<T>, mut b: Vec<T>) -> Vec<T> {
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
    /// The expression has been emitted for IPv4; the same again for ARP.
    ArpLeg {
        expr: &'e Expr,
        not_ip4: Vec<Patch>,
        entry_facts: Facts,
    },
    ArpDone {
        ip4: Patches,
        not_arp: Patch,
        entry_facts: Facts,
    },
}

// ── L4 protocol sets ──────────────────────────────────────────────────────────

/// The set of L4 protocol numbers a port prologue admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum L4Set {
    /// Exactly one protocol number.
    One(u8),
    /// TCP (6), UDP (17) or SCTP (132) — the unqualified `port` / `portrange`
    /// set, as in libpcap (#154).
    TcpUdpSctp,
}

impl L4Set {
    fn contains(self, p: u8) -> bool {
        match self {
            L4Set::One(x) => x == p,
            L4Set::TcpUdpSctp => matches!(p, 6 | 17 | 132),
        }
    }

    fn subset_of(self, other: L4Set) -> bool {
        match (self, other) {
            (L4Set::One(a), o) => o.contains(a),
            (L4Set::TcpUdpSctp, L4Set::TcpUdpSctp) => true,
            (L4Set::TcpUdpSctp, L4Set::One(_)) => false,
        }
    }

    /// Smallest representable set containing both, if one exists. It may be
    /// larger than their union: a proven set only bounds the protocol.
    fn join(a: L4Set, b: L4Set) -> Option<L4Set> {
        if a == b {
            Some(a)
        } else if a.subset_of(L4Set::TcpUdpSctp) && b.subset_of(L4Set::TcpUdpSctp) {
            Some(L4Set::TcpUdpSctp)
        } else {
            None
        }
    }
}

/// Map a port-filter protocol qualifier to its L4 protocol set.
fn l4set_for(proto: Option<Proto>) -> Result<L4Set> {
    match proto {
        None => Ok(L4Set::TcpUdpSctp),
        Some(Proto::Tcp) => Ok(L4Set::One(6)),
        Some(Proto::Udp) => Ok(L4Set::One(17)),
        Some(Proto::Sctp) => Ok(L4Set::One(132)),
        Some(pr) => unsupported(format!("port filter with proto {pr:?} is not supported")),
    }
}

// ── Protocol chains ───────────────────────────────────────────────────────────

/// How many headers `protochain` looks past. RFC 8200 expects each extension
/// header once, and destination options twice, so at most 6 that can be walked.
const MAX_CHAIN: usize = 8;

// ── Path facts ────────────────────────────────────────────────────────────────

/// Predicates proven true on the current fall-through emission path.
///
/// `ethertype` and `l4` are pure packet facts (the packet does not change, so
/// once a check has passed on this path it stays true). `ports_ready`
/// additionally asserts machine state — X holds the transport-header offset and
/// the IPv4 fragment guard has passed — and is invalidated whenever X is
/// written.
#[derive(Debug, Default, Clone, PartialEq)]
struct Facts {
    /// The [`Codegen::epoch`] everything below was proven in.
    epoch: u32,
    /// The packet is of this ethertype, however `Encap` has that tested.
    ethertype: Option<u32>,
    /// `emit_iso_proto` has passed for this OSI protocol.
    iso: Option<u8>,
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

/// The value `x` and `y` agree on.
fn both<T: Copy + PartialEq>(x: Option<T>, y: Option<T>) -> Option<T> {
    x.filter(|_| x == y)
}

impl Facts {
    /// Nothing is proven yet in `epoch`.
    fn none_at(epoch: u32) -> Facts {
        Facts {
            epoch,
            ..Facts::default()
        }
    }

    /// These facts if they are from `epoch`, else none.
    fn at(self, epoch: u32) -> Facts {
        if self.epoch == epoch {
            self
        } else {
            Facts::none_at(epoch)
        }
    }

    /// Facts valid where two paths join: only what holds on both. Both must
    /// be about the same headers.
    fn meet(a: &Facts, b: &Facts) -> Facts {
        // The protocol at a join is in the union of the two paths' sets, so
        // in any set containing both.
        let join = |x: Option<L4Set>, y: Option<L4Set>| L4Set::join(x?, y?);
        Facts {
            epoch: b.epoch,
            ethertype: both(a.ethertype, b.ethertype),
            iso: both(a.iso, b.iso),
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
    /// The OSI protocol that the expression tests before anything else.
    iso: Option<u8>,
    /// The protocol an `emit_l4` check requires; see [`Facts::l4`].
    l4: Option<u8>,
    port_prereqs: Option<L4Set>,
    /// Not a guard: the expression starts with an `emit_l4` check, so its
    /// guards can go first without loading anything earlier than it would.
    l4_first: bool,
    /// Not a guard: past its ethertype guard, the expression starts by loading
    /// the L4 protocol number, which OR arms can share.
    l4_load: bool,
    /// The packet is IPv4 or IPv6.
    ip: bool,
    /// The packet is IPv4, ARP or RARP: what `host` and `net` match (#140).
    ip4_addr: bool,
    /// Not a guard: the expression starts with an IPv4 `host` or `net`, so an
    /// ethertype guard can go first without loading anything earlier.
    ip4_addr_first: bool,
    /// Not a guard: nothing but IPv4 `host`s and `net`s is tested, in any
    /// combination.
    only_ip4_addrs: bool,
    /// Not a guard: the expression is an OR of such terms, none of them `src
    /// and dst`, or one of them. Each may have `ip`, `arp` or `rarp` in front,
    /// all the same: that is `ethertype`.
    ip4_addr_list: bool,
    /// Not a guard: the expression contains an encapsulation keyword, so what
    /// follows it tests other headers.
    shifts: bool,
}

impl GuardSet {
    /// Guards required by a conjunction: anything either side requires.
    ///
    /// If each side pins a different value both are required; keep the left. Its
    /// `iso` is also the only one tested first.
    fn union(mut self, other: GuardSet) -> GuardSet {
        if self.shifts {
            return self;
        }
        self.shifts = other.shifts;
        self.ethertype = self.ethertype.or(other.ethertype);
        self.l4 = self.l4.or(other.l4);
        self.port_prereqs = self.port_prereqs.or(other.port_prereqs);
        self.ip |= other.ip;
        self.ip4_addr |= other.ip4_addr;
        // `host 1.2.3.4 and tcp` cannot match ARP.
        if self.ip && self.ip4_addr {
            self.ethertype = self.ethertype.or(Some(0x0800));
        }
        self.only_ip4_addrs &= other.only_ip4_addrs;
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
        if self.shifts {
            return GuardSet::shifting(true);
        }
        GuardSet {
            ethertype: both(self.ethertype, other.ethertype),
            iso: both(self.iso, other.iso),
            l4: both(self.l4, other.l4),
            port_prereqs: both(self.port_prereqs, other.port_prereqs),
            l4_first: self.l4_first && other.l4_first,
            // Different ethertype guards would overwrite the shared load.
            l4_load: self.l4_load && other.l4_load && self.ethertype == other.ethertype,
            ip: self.ip && other.ip,
            ip4_addr: self.ip4_addr && other.ip4_addr,
            ip4_addr_first: self.ip4_addr_first,
            only_ip4_addrs: self.only_ip4_addrs && other.only_ip4_addrs,
            ip4_addr_list: self.ip4_addr_list
                && other.ip4_addr_list
                && self.ethertype == other.ethertype,
            shifts: other.shifts,
        }
    }

    /// No guards.
    fn shifting(shifts: bool) -> GuardSet {
        GuardSet {
            shifts,
            ..GuardSet::default()
        }
    }
}

/// Guard sets of `And` / `Or` / `Not` nodes already computed, keyed by node
/// address (stable: the AST is borrowed for the whole compile).
type GuardMemo = HashMap<*const Expr, GuardSet>;

/// Evaluated post-order with an explicit stack: and/or chains nest one level
/// per term, so recursion would overflow on long chains (#149). Each OR asks
/// for its arms' guards, and an OR chain contains every shorter chain, so
/// results are memoised per node; recomputing them was quadratic (#202).
fn required_guards(expr: &Expr, memo: &mut GuardMemo) -> GuardSet {
    enum Step<'e> {
        Visit(&'e Expr),
        /// The operands of this `And` / `Or` / `Not` are on `done`.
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
                Expr::Not(inner) => todo.extend([Step::Combine(e), Step::Visit(inner)]),
                Expr::Primitive(p) => done.push(primitive_guards(p)),
            },
            Step::Combine(e) => {
                let r = done.pop().expect("operand");
                let mut left = || done.pop().expect("left operand");
                let g = match e {
                    Expr::And(l, _) => {
                        // `arp host A`; the list flag of `r` with that ethertype.
                        let list = r.ip4_addr_list && r.ethertype.is_none() && is_ip4_family(l);
                        GuardSet {
                            ip4_addr_list: list,
                            ..left().union(r)
                        }
                    }
                    Expr::Or(..) => left().intersect(r),
                    // A negated check proves nothing about what its parent requires.
                    _ => GuardSet {
                        only_ip4_addrs: r.only_ip4_addrs,
                        ..GuardSet::shifting(r.shifts)
                    },
                };
                memo.insert(e, g.clone());
                done.push(g);
            }
        }
    }
    done.pop().expect("one result")
}

/// True for `ip`, `arp` and `rarp`, which `host` and `net` look into.
fn is_ip4_family(expr: &Expr) -> bool {
    use Proto::{Arp, Ip, Rarp};
    matches!(expr, Expr::Primitive(Primitive::Proto(Ip | Arp | Rarp)))
}

/// What a protocol primitive tests: the ethertype it pins, if any, and the L4
/// protocol number. A number without an ethertype matches IPv4 and IPv6.
fn proto_match(proto: Proto) -> (Option<u32>, Option<u8>) {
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
        Primitive::Host {
            addr: IpAddr::V4(_),
            dir,
        }
        | Primitive::Net { dir, .. } => {
            g.ip4_addr = true;
            g.ip4_addr_first = true;
            g.only_ip4_addrs = true;
            g.ip4_addr_list = *dir != Dir::SrcAndDst;
        }
        Primitive::IpBroadcast { .. } | Primitive::IpMulticast => {
            g.ethertype = Some(0x0800);
        }
        Primitive::Host { .. } | Primitive::Net6 { .. } | Primitive::Ip6Multicast => {
            g.ethertype = Some(0x86dd);
        }
        Primitive::Port { proto, .. } | Primitive::PortRange { proto, .. } => {
            g.port_prereqs = l4set_for(*proto).ok();
        }
        Primitive::EtherProto(et) => {
            g.ethertype = Some(*et as u32).filter(|&et| !may_be_llc(et));
        }
        Primitive::Vlan { .. }
        | Primitive::Mpls { .. }
        | Primitive::PppoeSession { .. }
        | Primitive::Geneve { .. } => g.shifts = true,
        Primitive::IsoProto(n) => g.iso = Some(*n),
        Primitive::IsisProto(_) => g.iso = Some(ISIS),
        Primitive::PppoeDiscovery => g.ethertype = Some(0x8863),
        // The number may be that of any header in the chain, so it pins no `l4`.
        Primitive::IpProtoChain(_) => g.ethertype = Some(0x0800),
        Primitive::Ip6ProtoChain(_) => g.ethertype = Some(0x86dd),
        // The rest imply no hoistable guard.
        Primitive::EtherHost { .. }
        | Primitive::EtherMulticast
        | Primitive::Llc
        | Primitive::Len { .. }
        | Primitive::Relation(_)
        | Primitive::Inbound
        | Primitive::Outbound
        | Primitive::Ifindex(_) => {}
    }
    g.ip =
        matches!(g.ethertype, Some(0x0800 | 0x86dd)) || g.l4.is_some() || g.port_prereqs.is_some();
    g.l4_first = g.l4.is_some();
    // 44 is the fragment header itself: `emit_l4` does not look through it.
    g.l4_load = g.l4.is_some_and(|n| n != 44);
    g
}

// ── Negation chains ─────────────────────────────────────────────────────────

/// Rewrite `x and not a and not b` to `x and not (a or b)`, so that `a` and
/// `b` share their guards like the arms of any OR instead of each checking
/// them again (#265). Both forms test the same things in the same order.
///
/// Neither `a` nor `b` may contain an `and`. What they share is then what
/// every term in them tests first, so testing it up front loads the same
/// fields. In `len > 60 and port 1` the port guards may never be reached, and
/// whether they are decides the verdict on a truncated packet.
///
/// Works bottom-up without recursion, like `emit_expr` (#149).
fn merge_negations(expr: &Expr) -> Expr {
    // Reversed, this has every operand before its operator, left before right.
    let mut nodes = Vec::new();
    let mut todo = vec![expr];
    while let Some(e) = todo.pop() {
        nodes.push(e);
        match e {
            Expr::And(l, r) | Expr::Or(l, r) => todo.extend([&**l, &**r]),
            Expr::Not(inner) => todo.push(inner),
            Expr::Primitive(_) => {}
        }
    }

    let take = |e: &mut Expr| Box::new(std::mem::replace(e, placeholder()));
    // Finished operands, whether they contain an `and`, and whether the last
    // operand of their outermost `and` (or else they themselves) does.
    let mut done: Vec<(Expr, bool, bool)> = Vec::new();
    for e in nodes.into_iter().rev() {
        if let Expr::Primitive(_) = e {
            done.push((e.clone(), false, false));
            continue;
        }
        let (mut r, r_and, _) = done.pop().expect("operand");
        if let Expr::Not(_) = e {
            done.push((Expr::Not(Box::new(r)), r_and, r_and));
            continue;
        }
        let (mut l, l_and, l_last_and) = done.pop().expect("left operand");
        if let Expr::Or(..) = e {
            let has_and = l_and || r_and;
            done.push((Expr::Or(Box::new(l), Box::new(r)), has_and, has_and));
            continue;
        }
        let last = match &mut l {
            Expr::And(_, last) => &mut **last,
            only => only,
        };
        let merged = match (last, &mut r) {
            (Expr::Not(a), Expr::Not(b)) if !l_last_and && !r_and => {
                **a = Expr::Or(take(a), take(b));
                l
            }
            _ => Expr::And(Box::new(l), Box::new(r)),
        };
        done.push((merged, true, r_and));
    }
    done.pop().expect("one result").0
}

// ── Arithmetic ────────────────────────────────────────────────────────────────

fn size_bits(size: AccessSize) -> u16 {
    match size {
        AccessSize::Byte => BPF_B,
        AccessSize::Half => BPF_H,
        AccessSize::Word => BPF_W,
    }
}

fn alu_op(op: ArithOp) -> u16 {
    match op {
        ArithOp::And => BPF_AND,
        ArithOp::Or => BPF_OR,
        ArithOp::Xor => BPF_XOR,
        ArithOp::Add => BPF_ADD,
        ArithOp::Sub => BPF_SUB,
        ArithOp::Mul => BPF_MUL,
        ArithOp::Div => BPF_DIV,
        ArithOp::Mod => BPF_MOD,
        ArithOp::Shl => BPF_LSH,
        ArithOp::Shr => BPF_RSH,
    }
}

fn commutes(op: ArithOp) -> bool {
    use ArithOp::{Add, And, Mul, Or, Xor};
    matches!(op, Add | And | Mul | Or | Xor)
}

/// `op` for the operands the other way round.
fn flip(op: CmpOp) -> CmpOp {
    match op {
        CmpOp::Lt => CmpOp::Gt,
        CmpOp::Le => CmpOp::Ge,
        CmpOp::Gt => CmpOp::Lt,
        CmpOp::Ge => CmpOp::Le,
        CmpOp::Eq | CmpOp::Ne | CmpOp::BitAnd => op,
    }
}

/// One step of `Codegen::eval`.
enum Step {
    /// Evaluate the value that this term completes, using scratch slots from
    /// the second number up.
    Eval(usize, u32),
    Emit(Insn),
    /// Load the field at the offset in A, using the scratch slot if needed.
    LoadAt(ByteLoad, u32),
}

/// How the terms of an expression nest, by the index of each.
struct Shape {
    /// The last term of the left operand of a binary operator. That of the
    /// right one is always the term before the operator.
    left: Vec<usize>,
    /// What evaluating up to here overwrites besides A: 0 for nothing, 1 for X,
    /// n + 1 for X and n scratch slots.
    cost: Vec<u32>,
}

impl Shape {
    /// `moved` is true if the headers are at offsets from scratch memory.
    fn of(terms: &[ArithTerm], moved: bool) -> Shape {
        let mut shape = Shape {
            left: vec![0; terms.len()],
            cost: vec![0; terms.len()],
        };
        // The last term of each value so far.
        let mut values: Vec<usize> = Vec::new();
        for (i, term) in terms.iter().enumerate() {
            shape.cost[i] = match *term {
                ArithTerm::Const(_) | ArithTerm::Len => 0,
                ArithTerm::Load(load) => (moved || load.layer == Layer::Trans) as u32,
                ArithTerm::LoadAt(load) => {
                    let own = 1 + (moved && load.layer == Layer::Trans) as u32;
                    shape.cost[values.pop().expect("an offset")].max(own)
                }
                ArithTerm::Neg => shape.cost[values.pop().expect("an operand")],
                ArithTerm::Binary(op) => {
                    let r = values.pop().expect("a right operand");
                    let l = values.pop().expect("a left operand");
                    shape.left[i] = l;
                    let is_const = |i: usize| matches!(terms[i], ArithTerm::Const(_));
                    if is_const(r) || (is_const(l) && commutes(op)) {
                        shape.cost[l].max(shape.cost[r])
                    } else {
                        let (_, in_x) = shape.order(l, r, commutes(op));
                        let (a, b) = (shape.cost[l], shape.cost[r]);
                        a.max(b).max(if in_x { 1 } else { a.min(b).max(1) + 1 })
                    }
                }
            };
            values.push(i);
        }
        shape
    }

    /// Whether to evaluate `l` before `r`, and whether the first of them can
    /// wait in X for the other. The one that needs more scratch slots goes
    /// first, so that a chain of any length needs only one.
    ///
    /// The order makes no difference to the verdict: a load past the end of the
    /// packet drops it wherever it is.
    fn order(&self, l: usize, r: usize, commutative: bool) -> (bool, bool) {
        let (a, b) = (self.cost[l], self.cost[r]);
        let l_first = a > b || (a == b && commutative);
        (l_first, a.min(b) == 0 && (commutative || !l_first))
    }

    /// Push the steps, last one first, that leave `l` in A and `r` in X. If
    /// `commutative` it may be the other way round: returns whether it is.
    fn pair(
        &self,
        steps: &mut Vec<Step>,
        l: usize,
        r: usize,
        commutative: bool,
        slot: u32,
    ) -> bool {
        let (l_first, in_x) = self.order(l, r, commutative);
        let (first, second) = if l_first { (l, r) } else { (r, l) };
        if in_x {
            steps.extend([
                Step::Eval(second, slot),
                Step::Emit(Insn::tax()),
                Step::Eval(first, slot),
            ]);
        } else {
            if l_first && !commutative {
                steps.push(Step::Emit(Insn::ld_mem(slot)));
                steps.push(Step::Emit(Insn::tax()));
            } else {
                steps.push(Step::Emit(Insn::ldx_mem(slot)));
            }
            steps.extend([
                Step::Eval(second, slot + 1),
                Step::Emit(Insn::st(slot)),
                Step::Eval(first, slot),
            ]);
        }
        l_first && commutative
    }
}

// ── Compiler state ────────────────────────────────────────────────────────────

struct Codegen {
    insns: Vec<Insn>,
    /// Absolute jump targets of each instruction, parallel to `insns`. The
    /// offsets in `insns` are placeholders until the optimizer lays them out.
    targets: Vec<[usize; 2]>,
    link: LinkType,
    /// Predicates proven on the current fall-through path.
    facts: Facts,
    /// Counts instructions that write X; used to detect clobbers across an
    /// OR arm or NOT body whose entry facts are later restored.
    x_writes: u64,
    /// Counts instructions that write A; see [`Facts::l4_in_a`].
    a_writes: u64,
    /// Where the headers are for the primitives still to be emitted.
    encap: Encap,
    /// Counts the changes of `encap`.
    epoch: u32,
    /// The program can read Linux's packet metadata. See [`compile_linux_live`].
    live: bool,
    /// Where the first `vlan` goes if the tag is not in the metadata, and the
    /// number of that `vlan`. `Some` once it has looked there: any other tag is
    /// in the packet.
    tag_in_data: Option<(usize, Patch)>,
    /// Where each `geneve` goes if it matches, by its number.
    geneve: BTreeMap<usize, Vec<Patch>>,
    /// How many `vlan` and `geneve` keywords have been emitted in this copy of
    /// the filter, which numbers them.
    keywords: usize,
    /// The number of the keyword at which this copy is entered, and the
    /// instruction. See [`Self::again`].
    entry: Option<(usize, usize)>,
    /// Whether each instruction can be reached, parallel to `insns`.
    live_insns: Vec<bool>,
    /// Whether the next instruction can be reached.
    reached: bool,
    /// The filter has a `geneve`; see [`Self::dead`].
    splits: bool,
}

impl Codegen {
    fn new(link: LinkType, live: bool) -> Self {
        Self {
            insns: Vec::new(),
            targets: Vec::new(),
            link,
            facts: Facts::default(),
            x_writes: 0,
            a_writes: 0,
            encap: Encap::new(link),
            epoch: 0,
            live,
            tag_in_data: None,
            geneve: BTreeMap::new(),
            keywords: 0,
            entry: None,
            live_insns: Vec::new(),
            reached: true,
            splits: false,
        }
    }

    /// Byte offset where the network (IP) header begins, past the
    /// encapsulation matched so far.
    fn net_offset(&self) -> Off {
        self.encap.net
    }

    /// Byte offset of the ethertype / PPP protocol field, past the
    /// encapsulation matched so far. `None` if there is none: on `RawIp` and
    /// `BsdLoopback`, and after `mpls`.
    fn ether_proto_offset(&self) -> Option<Off> {
        self.encap.proto
    }

    /// Decode everything emitted from here on as `encap`.
    fn enter(&mut self, encap: Encap) {
        self.encap = encap;
        self.epoch += 1;
        self.facts = Facts::none_at(self.epoch);
    }

    /// True where no packet gets to, in a filter with `geneve`. In `geneve and
    /// vlan or ip`, for packets that are not Geneve, that is the `vlan`: it is
    /// no error on `RawIp`, and the `ip` is not behind a tag.
    fn dead(&self) -> bool {
        self.splits && !self.reached
    }

    /// Count a `vlan` or `geneve`. Returns its number, and whether this copy of
    /// the filter is entered here.
    fn keyword(&mut self) -> (usize, bool) {
        let n = self.keywords;
        self.keywords += 1;
        let here = self.entry.as_mut().filter(|entry| entry.0 == n);
        let enters = here.is_some();
        if let Some(entry) = here {
            entry.1 = self.insns.len();
            self.reached = true;
        }
        (n, enters)
    }

    /// Emit another copy of the filter, for the packets that get to keyword `n`
    /// by `from`. The optimizer drops what comes before that. No fact proven
    /// there is used later, because they do not outlive the keyword.
    fn again(&mut self, expr: &Expr, n: usize, from: Vec<Patch>, p: &mut Patches) -> Result<()> {
        p.success.push(Patch::Ja(self.push(Insn::ja(0))));
        self.enter(Encap::new(self.link));
        self.keywords = 0;
        self.entry = Some((n, 0));
        let copy = self.emit_expr(expr)?;
        let (_, start) = self.entry.expect("set above");
        self.resolve_all(from, start);
        p.success.extend(copy.success);
        p.failure.extend(copy.failure);
        Ok(())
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
        self.targets.push(targets(idx, insn));
        self.live_insns.push(self.reached);
        self.reached &= insn.code != (BPF_JMP | BPF_JA);
        idx
    }

    /// Load the field at `off` into A. Overwrites X if that is not fixed.
    fn ld(&mut self, size: u16, off: Off) {
        let mode = match off.slot {
            Some(slot) => {
                self.push(Insn::ldx_mem(slot));
                BPF_IND
            }
            None => BPF_ABS,
        };
        self.push(Insn::stmt(BPF_LD | size | mode, off.k));
    }

    /// Set X so that the header after the IPv4 header at `net` is `net.k` bytes
    /// past it. Overwrites A if `net` is not fixed.
    fn ldx_ip4_end(&mut self, net: Off) {
        if net.slot.is_none() {
            self.push(Insn::ldx_msh(net.k)); // X = IHL * 4
            return;
        }
        self.ld(BPF_B, net);
        self.push(Insn::and_k(0x0f));
        self.push(Insn::lsh_k(2));
        self.push(Insn::add_x());
        self.push(Insn::tax());
    }

    /// The same for the IPv6 header, which is always 40 bytes.
    fn ldx_ip6_end(&mut self, net: Off) {
        let Some(slot) = net.slot else {
            self.push(Insn::ldx_imm(40));
            return;
        };
        self.push(Insn::ld_mem(slot));
        self.push(Insn::add_k(40));
        self.push(Insn::tax());
    }

    /// Set X as [`Self::ldx_ip4_end`] or [`Self::ldx_ip6_end`] does, but leave A
    /// as it is, using scratch slot `slot` if needed.
    fn ldx_ip_end_keeping_a(&mut self, v6: bool, net: Off, slot: u32) -> Result<()> {
        let moved = net.slot.is_some();
        if moved {
            self.store(slot)?;
        }
        if v6 {
            self.ldx_ip6_end(net);
        } else {
            self.ldx_ip4_end(net);
        }
        if moved {
            self.push(Insn::ld_mem(slot));
        }
        Ok(())
    }

    // Resolve a patch to point to `target_idx`.
    fn resolve(&mut self, patch: Patch, target_idx: usize) {
        let (Patch::Jt(from) | Patch::Jf(from) | Patch::Ja(from)) = patch;
        self.reached |= self.live_insns[from] && target_idx == self.insns.len();
        match patch {
            Patch::Jt(i) => self.targets[i][0] = target_idx,
            Patch::Jf(i) => self.targets[i][1] = target_idx,
            Patch::Ja(i) => self.targets[i] = [target_idx; 2],
        }
    }

    fn resolve_all(&mut self, patches: Vec<Patch>, target_idx: usize) {
        for p in patches {
            self.resolve(p, target_idx);
        }
    }

    // ── expression dispatch ──────────────────────────────────────────────────

    /// Emit `expr`, returning its patch lists.
    ///
    /// The walk uses an explicit work stack instead of recursion: and/or/not
    /// chains nest one AST level per term, and recursing overflowed the stack
    /// on long ones (#149). Each operator runs as steps between its operands;
    /// finished operands wait on `done` as their patches. Memoising guard sets
    /// keeps the walk linear in chain length (#202).
    fn emit_expr(&mut self, expr: &Expr) -> Result<Patches> {
        let mut work = vec![Work::Emit(expr)];
        let mut done: Vec<Patches> = Vec::new();
        let mut guards = GuardMemo::new();
        while let Some(step) = work.pop() {
            match step {
                Work::Emit(e) if self.dead() && !required_guards(e, &mut guards).shifts => {
                    done.push(Patches::default())
                }
                Work::Emit(e) if self.wants_arp_leg(required_guards(e, &mut guards)) => {
                    // Nothing in `e` but IPv4 addresses, which ARP and RARP
                    // carry too, elsewhere: test the ethertype once, then all
                    // of `e` at either place.
                    let entry_facts = self.facts.clone();
                    let not_ip4 = self.emit_ethertype(0x0800)?.failure;
                    self.facts.ethertype = Some(0x0800);
                    work.push(Work::ArpLeg {
                        expr: e,
                        not_ip4,
                        entry_facts,
                    });
                    work.push(Work::Emit(e));
                }
                Work::ArpLeg {
                    expr,
                    not_ip4,
                    entry_facts,
                } => {
                    let mut ip4 = done.pop().expect("IPv4 leg");
                    ip4.success.push(Patch::Ja(self.push(Insn::ja(0))));
                    self.resolve_all(not_ip4, self.insns.len());
                    // Cannot fail: there is an ethertype.
                    self.load_ip_version(&mut Vec::new());
                    let is_arp = Patch::Jt(self.push(Insn::jeq_k(0x0806, 0, 0)));
                    let not_arp = self.eq(0x8035);
                    self.resolve(is_arp, self.insns.len());
                    // Or RARP: the addresses are at the same offsets.
                    self.facts.ethertype = Some(0x0806);
                    work.push(Work::ArpDone {
                        ip4,
                        not_arp,
                        entry_facts,
                    });
                    work.push(Work::Emit(expr));
                }
                Work::ArpDone {
                    ip4,
                    not_arp,
                    entry_facts,
                } => {
                    let mut p = done.pop().expect("ARP leg");
                    p.success = concat(p.success, ip4.success);
                    p.failure = concat(p.failure, ip4.failure);
                    p.failure.push(not_arp);
                    // Either leg only loaded A, and proved nothing they share.
                    self.facts = entry_facts;
                    done.push(p);
                }
                Work::Emit(e) if required_guards(e, &mut guards).ip4_addr_list => {
                    let et = required_guards(e, &mut guards).ethertype;
                    done.push(self.emit_ip4_addr_list(e, et)?);
                }
                Work::Emit(Expr::Primitive(p)) => done.push(self.emit_primitive(p)?),
                Work::Emit(e @ Expr::And(left, right)) => {
                    let first = required_guards(left, &mut guards);
                    let hoist_failure = if first.l4_first {
                        let mut g = required_guards(e, &mut guards);
                        // The port prologue replaces a single protocol check;
                        // the arms of `(tcp or udp) and port 53` still need theirs.
                        g.port_prereqs = g.port_prereqs.filter(|_| g.l4.is_some());
                        self.emit_hoist(g)?
                    } else if first.ip4_addr_first {
                        let ethertype = required_guards(e, &mut guards).ethertype;
                        self.emit_hoist(GuardSet {
                            ethertype,
                            ..GuardSet::default()
                        })?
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
                    let left_p = done.pop().expect("AND left operand");
                    // Resolve left's explicit success jumps to the start of right.
                    let right_start = self.insns.len();
                    self.resolve_all(left_p.success, right_start);
                    work.push(Work::AndDone {
                        left_failure: concat(left_p.failure, hoist_failure),
                    });
                    work.push(Work::Emit(right));
                }
                Work::AndDone { left_failure } => {
                    let right_p = done.pop().expect("AND right operand");
                    done.push(Patches {
                        success: right_p.success,
                        failure: concat(left_failure, right_p.failure),
                    });
                }

                // OR: left's failures redirect to right; left's implicit
                // fall-through (success) jumps past right via an inserted JA.
                Work::OrRight {
                    right,
                    hoist_failure,
                    branch_facts,
                    x_writes_before,
                } => {
                    let left_p = done.pop().expect("OR left operand");
                    // The right arm is decoded past whatever the left entered.
                    let branch_facts = branch_facts.at(self.epoch);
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
                    self.resolve_all(left_p.failure, right_start);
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
                    let right_p = done.pop().expect("OR right operand");
                    // After the join, keep only facts both arms established.
                    self.facts = Facts::meet(&left_facts.at(self.epoch), &self.facts);
                    // Collect all success patches: left's explicit success
                    // jumps + the JA inserted between the arms + right's
                    // success patches.
                    let mut success = left_success;
                    success.push(Patch::Ja(ja_idx));
                    let success = concat(success, right_p.success);
                    let failure = concat(right_p.failure, hoist_failure);
                    done.push(Patches { success, failure });
                }

                // NOT: swap success ↔ failure, insert a JA to handle the
                // fall-through success path of the inner expression (which
                // becomes NOT's failure).
                Work::NotDone {
                    entry_facts,
                    x_writes_before,
                } => {
                    let inner_p = done.pop().expect("NOT operand");
                    // NOT's success path is the inner *failure* path: only
                    // facts already proven at entry still hold there.
                    self.facts = entry_facts.at(self.epoch);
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
                    self.resolve_all(inner_p.failure, not_succ_start);
                    let mut failure = inner_p.success;
                    failure.push(Patch::Ja(ja_idx));
                    // Fall-through is the success path.
                    done.push(Patches {
                        success: Vec::new(),
                        failure,
                    });
                }
            }
        }
        Ok(done.pop().expect("one result"))
    }

    /// Emit `guards` ahead of an expression that requires them, returning
    /// their failure patches, which join the expression's failure list.
    fn emit_hoist(&mut self, guards: GuardSet) -> Result<Vec<Patch>> {
        let mut failure = Vec::new();
        if self.dead() {
            return Ok(failure);
        }
        let ip4 = guards.ip4_addr && !self.may_be_arp();
        if let Some(et) = guards.ethertype.or(ip4.then_some(0x0800)) {
            failure.extend(self.emit_ethertype(et)?.failure);
        }
        if let Some(n) = guards.iso {
            failure.extend(self.emit_iso_proto(n)?.failure);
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
            Primitive::Host { addr, dir } => match *addr {
                IpAddr::V4(a) => self.emit_ip4_addr(a.into(), u32::MAX, *dir),
                IpAddr::V6(a) => self.emit_ip6(a, 128, *dir),
            },
            Primitive::Net { net, dir } => self.emit_ip4_addr(net.addr.into(), net.mask, *dir),
            Primitive::Net6 { net, dir } => self.emit_ip6(net.addr, net.prefix_len, *dir),
            Primitive::Port { port, dir, proto } => self.emit_port(*port, *dir, *proto),
            Primitive::PortRange { lo, hi, dir, proto } => {
                self.emit_portrange(*lo, *hi, *dir, *proto)
            }
            Primitive::EtherHost { addr, dir } => self.emit_ether_host(addr, *dir),
            Primitive::EtherProto(et) => self.emit_ether_proto(*et as u32),
            Primitive::IsoProto(n) => self.emit_iso_proto(*n),
            Primitive::IsisProto(n) => self.emit_isis_proto(*n),
            Primitive::Llc => self.emit_llc(),
            Primitive::EtherMulticast => self.emit_ether_multicast(),
            Primitive::IpBroadcast { netmask } => self.emit_ip_broadcast(*netmask),
            Primitive::IpMulticast => self.emit_ip_multicast(),
            Primitive::Ip6Multicast => self.emit_ip6_multicast(),
            Primitive::Vlan { id } => self.emit_vlan(*id),
            Primitive::Geneve { vni } => self.emit_geneve(*vni),
            // Not reached, so nothing moves.
            _ if self.dead() => Ok(Patches::default()),
            Primitive::Mpls { label } => self.emit_mpls(*label),
            Primitive::PppoeDiscovery => self.emit_ethertype(0x8863),
            Primitive::PppoeSession { session_id } => self.emit_pppoe_session(*session_id),
            Primitive::IpProtoChain(n) => self.emit_protochain(0x0800, *n),
            Primitive::Ip6ProtoChain(n) => self.emit_protochain(0x86dd, *n),
            Primitive::Len { op, value } => self.emit_len(*op, *value),
            Primitive::Inbound => self.emit_direction(false),
            Primitive::Outbound => self.emit_direction(true),
            Primitive::Ifindex(n) => self.emit_ifindex(*n),
            Primitive::Relation(r) => self.emit_raw_relation(r),
        }
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    /// Fail unless A == `k`.
    fn eq(&mut self, k: u32) -> Patch {
        Patch::Jf(self.push(Insn::jeq_k(k, 0, 0)))
    }

    /// Succeed at once if A == `k`.
    fn is(&mut self, k: u32) -> Patch {
        Patch::Jt(self.push(Insn::jeq_k(k, 0, 0)))
    }

    /// Emit `check` at the source and/or destination offset, as `dir` asks,
    /// adding to `p`. `check` returns its failure patches.
    fn check_dir(
        &mut self,
        mut p: Patches,
        (src, dst): (Off, Off),
        dir: Dir,
        check: impl Fn(&mut Self, Off) -> Vec<Patch>,
    ) -> Patches {
        let (first, second) = match dir {
            Dir::Src => (src, None),
            Dir::Dst => (dst, None),
            Dir::SrcAndDst | Dir::SrcOrDst => (src.min(dst), Some(src.max(dst))),
        };
        let failure = check(self, first);
        if dir == Dir::SrcOrDst {
            // A match skips the second check, a failure leads to it.
            p.success.push(Patch::Ja(self.push(Insn::ja(0))));
            self.resolve_all(failure, self.insns.len());
        } else {
            p.failure.extend(failure);
        }
        if let Some(off) = second {
            p.failure.extend(check(self, off));
        }
        p
    }

    /// Load what tells IPv4 from IPv6 into A, and return the value it has for
    /// each: the ethertype or PPP protocol, or the version nibble on RawIp and
    /// BsdLoopback and after `mpls`. Adds to `failure` where the payload cannot
    /// be IP at all.
    fn load_ip_version(&mut self, failure: &mut Vec<Patch>) -> (u32, u32) {
        if let Some(off) = self.ether_proto_offset() {
            self.ld(BPF_H, off);
            return if self.encap.in_ppp() {
                (ppp_protocol(0x0800), ppp_protocol(0x86dd))
            } else {
                (0x0800, 0x86dd)
            };
        }
        if self.encap.mpls {
            // Another label follows unless this one is the bottom of the stack.
            failure.push(Patch::Jf(self.load_bottom_of_stack()));
        }
        self.ld(BPF_B, self.net_offset());
        self.push(Insn::and_k(0xf0));
        (0x40, 0x60)
    }

    /// Test the bottom-of-stack bit of the last MPLS label; `jt` if it is set.
    fn load_bottom_of_stack(&mut self) -> usize {
        self.ld(BPF_B, self.net_offset() - 2);
        self.push(Insn::jset_k(1, 0, 0))
    }

    fn emit_ethertype(&mut self, et: u32) -> Result<Patches> {
        if self.facts.ethertype == Some(et) {
            // Already proven on this path.
            return Ok(Patches::default());
        }
        let is_ip = matches!(et, 0x0800 | 0x86dd);
        if self.encap.mpls && !is_ip {
            // libpcap's wording.
            return unsupported("unsupported protocol over mpls");
        }
        if self.ether_proto_offset().is_none() && !is_ip {
            // Never true without one, as in libpcap: `ip or arp` is `ip` (#140).
            return Ok(Patch::Ja(self.push(Insn::ja(0))).into());
        }
        let mut p = Patches::default();
        let (v4, v6) = self.load_ip_version(&mut p.failure);
        let k = match et {
            0x0800 => v4,
            0x86dd => v6,
            _ if self.encap.in_ppp() => ppp_protocol(et),
            _ => et,
        };
        p.failure.push(self.eq(k));
        // Record the fact unless the path already pins a different
        // ethertype, in which case the fall-through is unreachable at
        // runtime and the original fact stays.
        self.facts.ethertype.get_or_insert(et);
        Ok(p)
    }

    /// Match `ether proto et`. A number that [`may_be_llc`] is looked for in
    /// the 802.2 LLC header of a frame that has one, as libpcap does (#160), so
    /// it proves no ethertype. The order of the loads is libpcap's too: it
    /// decides the verdict on a truncated frame.
    fn emit_ether_proto(&mut self, et: u32) -> Result<Patches> {
        let off = match self.ether_proto_offset() {
            Some(off) if may_be_llc(et) && !self.encap.in_ppp() => off,
            _ => return self.emit_ethertype(et),
        };
        let sll = self.encap.link_type == LinkType::LinuxSll;
        let mut p = Patches::default();

        self.ld(BPF_H, off);
        // The ethertypes of the protocols that have one.
        match et {
            0xe0 => p.success.push(self.is(0x8137)),
            0x809b | 0x80f3 => p.success.push(self.is(et)),
            _ => {}
        }
        // LINUX_SLL_P_802_3: Novell's IPX frames, without an LLC header.
        if et == 0xe0 && sll {
            p.success.push(self.is(1));
        }
        p.failure.push(if sll {
            self.eq(4) // LINUX_SLL_P_802_2
        } else {
            Patch::Jt(self.push(Insn::jgt_k(ETHERMTU, 0, 0)))
        });

        let llc = self.net_offset();
        match et {
            // IP, NetBEUI and OSI: the DSAP and the SSAP.
            0x06 | 0xf0 | 0xfe => {
                self.ld(BPF_H, llc);
                p.failure.push(self.eq(et << 8 | et));
            }
            0x809b => p.failure.extend(self.emit_snap(0x08_0007, et)),
            0x80f3 => p.failure.extend(self.emit_snap(0, et)),
            // IPX: by its DSAP or in SNAP.
            0xe0 if sll => {
                self.ld(BPF_B, llc);
                p.success.push(self.is(et));
                p.failure.extend(self.emit_snap(0, 0x8137));
            }
            // Likewise, or without an LLC header.
            0xe0 => {
                let not_snap = self.emit_snap(0, 0x8137);
                p.success.push(Patch::Ja(self.push(Insn::ja(0))));
                self.resolve_all(not_snap.into(), self.insns.len());
                self.ld(BPF_B, llc);
                p.success.push(self.is(et));
                self.ld(BPF_H, llc);
                p.failure.push(self.eq(0xffff));
            }
            // Any other: the DSAP.
            _ => {
                self.ld(BPF_B, llc);
                p.failure.push(self.eq(et));
            }
        }
        Ok(p)
    }

    /// Fail unless the LLC header is a SNAP header for protocol `et` of `oui`.
    fn emit_snap(&mut self, oui: u32, et: u32) -> [Patch; 2] {
        let llc = self.net_offset();
        self.ld(BPF_W, llc + 4);
        let proto = self.eq((oui & 0xffff) << 16 | et);
        self.ld(BPF_W, llc);
        [proto, self.eq(0xaaaa_0300 | oui >> 16)]
    }

    /// Match OSI protocol `n`, the first byte after the LLC header. PPP frames
    /// have no such header.
    fn emit_iso_proto(&mut self, n: u8) -> Result<Patches> {
        if self.facts.iso == Some(n) {
            return Ok(Patches::default());
        }
        let mut p = self.emit_ether_proto(0xfe)?;
        self.ld(BPF_B, self.osi_offset());
        p.failure.push(self.eq(n as u32));
        self.facts.iso.get_or_insert(n);
        Ok(p)
    }

    /// Byte offset of the OSI network-layer header.
    fn osi_offset(&self) -> Off {
        // libpcap 1.10.3 leaves the LLC header out on DLT_LINUX_SLL too, and so
        // never matches there.
        let llc_len = if self.encap.in_ppp() { 0 } else { 3 };
        self.net_offset() + llc_len
    }

    /// Match IS-IS packets of PDU type `n`, the fifth byte of their header.
    fn emit_isis_proto(&mut self, n: u8) -> Result<Patches> {
        let mut p = self.emit_iso_proto(ISIS)?;
        self.ld(BPF_B, self.osi_offset() + 4);
        p.failure.push(self.eq(n as u32));
        Ok(p)
    }

    /// Match frames with an LLC header: those with a length, except Novell's
    /// IPX frames, which start with 0xffff instead.
    fn emit_llc(&mut self) -> Result<Patches> {
        self.require_ether("LLC filters")?;
        let Some(off) = self.ether_proto_offset() else {
            return unsupported("unsupported protocol over mpls");
        };
        self.ld(BPF_H, off);
        let mut p: Patches = Patch::Jt(self.push(Insn::jgt_k(ETHERMTU, 0, 0))).into();
        self.ld(BPF_H, self.net_offset());
        p.failure.push(self.is(0xffff));
        Ok(p)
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
        failure.push(self.eq(n as u32));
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
            let (v4, v6) = self.load_ip_version(&mut failure);
            to_v4 = Some(Patch::Jt(self.push(Insn::jeq_k(v4, 0xff, 0))));
            failure.push(self.eq(v6));
        }
        if !known_v4 {
            self.ld(BPF_B, net_off + 6);
            if follow_frag {
                done.push(self.eq(44));
                self.ld(BPF_B, net_off + 40);
            }
        }
        if let Some(to_v4) = to_v4 {
            done.push(Patch::Ja(self.push(Insn::ja(0))));
            self.resolve(to_v4, self.insns.len());
        }
        if !known_v6 {
            self.ld(BPF_B, net_off + 9);
        }
        self.resolve_all(done, self.insns.len());
        self.facts.l4_in_a = follow_frag.then_some(self.a_writes);
        Ok(failure)
    }

    /// Match `n` against the protocol of the IP header and of each header that
    /// follows it: AH and, on IPv6, the hop-by-hop, routing, fragment and
    /// destination options headers, as in libpcap (#163).
    ///
    /// libpcap loops, which Linux refuses in a socket filter, so this is
    /// unrolled [`MAX_CHAIN`] times. After an AH, libpcap 1.10.3 loses the
    /// offset (it sets X to the length of the AH instead of adding it), and it
    /// takes the reserved byte of a fragment header for a length. This does
    /// neither.
    fn emit_protochain(&mut self, et: u32, n: u8) -> Result<Patches> {
        let mut p = self.emit_ethertype(et)?;
        let net = self.net_offset();
        let slot = self.encap.free_slot();
        let v6 = et == 0x86dd;
        // A = the protocol of the next header, which is X + `net.k` bytes in.
        self.ld(BPF_B, net + if v6 { 6 } else { 9 });
        self.ldx_ip_end_keeping_a(v6, net, slot)?;
        let options: &[u32] = if v6 { &[0, 60, 43] } else { &[] };
        let net = net.k;
        for _ in 0..MAX_CHAIN {
            p.success.push(self.is(n as u32));
            let is_option = options.iter().map(|&h| self.is(h)).collect();
            let is_fragment = v6.then(|| self.is(44));
            p.failure.push(self.eq(51));
            // The second byte is the length: of an AH in words, less 2, and of
            // the others in 8 bytes, less 1. A fragment header is 8 bytes long.
            self.push(Insn::ldb_ind(net + 1));
            self.push(Insn::add_k(2));
            self.push(Insn::lsh_k(2));
            if let Some(is_fragment) = is_fragment {
                let mut done = vec![Patch::Ja(self.push(Insn::ja(0)))];
                self.resolve_all(is_option, self.insns.len());
                self.push(Insn::ldb_ind(net + 1));
                self.push(Insn::add_k(1));
                self.push(Insn::lsh_k(3));
                done.push(Patch::Ja(self.push(Insn::ja(0))));
                self.resolve(is_fragment, self.insns.len());
                // Only loaded to drop a header that is cut off here, as libpcap does.
                self.push(Insn::ldb_ind(net + 1));
                self.push(Insn::ld_imm(8));
                self.resolve_all(done, self.insns.len());
            }
            self.push(Insn::add_x());
            self.push(Insn::st(slot));
            self.push(Insn::ldb_ind(net));
            self.push(Insn::ldx_mem(slot));
        }
        p.failure.push(self.eq(n as u32));
        Ok(p)
    }

    // ── host / network ────────────────────────────────────────────────────────

    /// True if the path does not rule out ARP and RARP.
    fn may_be_arp(&self) -> bool {
        self.ether_proto_offset().is_some()
            && self.facts.l4.is_none()
            && !matches!(self.facts.ethertype, Some(0x0800 | 0x86dd))
    }

    /// True for an expression to emit once for IPv4 and once for ARP.
    fn wants_arp_leg(&self, guards: GuardSet) -> bool {
        guards.only_ip4_addrs
            && guards.ip4_addr
            && self.may_be_arp()
            && !matches!(self.facts.ethertype, Some(0x0806 | 0x8035))
    }

    /// Check the ethertype unless the path has, and return the offsets of the
    /// source and destination IPv4 addresses under it.
    fn ip4_addr_offsets(&mut self, et: Option<u32>) -> Result<(Patches, (Off, Off))> {
        let et = et.or(self.facts.ethertype);
        let et = et
            .filter(|et| matches!(et, 0x0806 | 0x8035))
            .unwrap_or(0x0800);
        let p = self.emit_ethertype(et)?;
        let net = self.net_offset();
        let offsets = match et {
            0x0800 => (net + 12, net + 16),
            _ => (net + 14, net + 24), // sender, target
        };
        Ok((p, offsets))
    }

    /// Fail unless the word at `off` is `addr` under `mask`. As in libpcap, an
    /// empty mask loads nothing, so a truncated packet matches too (#208).
    fn emit_ip4_word(&mut self, off: Off, addr: u32, mask: u32) -> Option<Patch> {
        if mask == 0 {
            return None;
        }
        self.ld(BPF_W, off);
        if mask != u32::MAX {
            self.push(Insn::and_k(mask));
        }
        Some(self.eq(addr & mask))
    }

    /// Match an IPv4 address in an IPv4, ARP or RARP packet, whichever the
    /// path has established (see [`Self::wants_arp_leg`]).
    fn emit_ip4_addr(&mut self, addr: u32, mask: u32, dir: Dir) -> Result<Patches> {
        let (p, offsets) = self.ip4_addr_offsets(None)?;
        Ok(self.check_dir(p, offsets, dir, |cg, off| {
            cg.emit_ip4_word(off, addr, mask).into_iter().collect()
        }))
    }

    /// As in libpcap, the host bits are all zeros or all ones, and a netmask
    /// without host bits is an error (#159).
    fn emit_ip_broadcast(&mut self, netmask: Option<Ipv4Addr>) -> Result<Patches> {
        let Some(netmask) = netmask else {
            return unsupported("netmask not known, so 'ip broadcast' not supported");
        };
        let host_bits = !u32::from(netmask);
        if host_bits == 0 {
            return unsupported(
                "netmask 255.255.255.255 has no host bits, so 'ip broadcast' not supported",
            );
        }
        let mut p = self.emit_ethertype(0x0800)?;
        let dst = self.net_offset() + 16;
        self.ld(BPF_W, dst);
        p.success
            .push(Patch::Jf(self.push(Insn::jset_k(host_bits, 0, 0))));
        p.failure
            .extend(self.emit_ip4_word(dst, u32::MAX, host_bits));
        Ok(p)
    }

    /// As in libpcap, 240.0.0.0/4 and 255.255.255.255 count too (#184).
    fn emit_ip_multicast(&mut self) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x0800)?;
        // First byte of the destination address.
        self.ld(BPF_B, self.net_offset() + 16);
        p.failure.push(Patch::Jf(self.push(Insn::jge_k(224, 0, 0))));
        Ok(p)
    }

    /// Emit an expression with [`GuardSet::ip4_addr_list`] set. In each run of
    /// terms with one direction and no mask, every source address goes first,
    /// then every destination, so that a term costs no loads. That is the order
    /// libpcap's optimizer arrives at, which decides the verdict on a packet
    /// that ends between the two.
    fn emit_ip4_addr_list(&mut self, list: &Expr, et: Option<u32>) -> Result<Patches> {
        let mut terms = Vec::new();
        let mut todo = vec![list];
        while let Some(e) = todo.pop() {
            match e {
                Expr::Or(l, r) => todo.extend([&**r, &**l]),
                Expr::And(_, addr) => todo.push(addr),
                Expr::Primitive(Primitive::Host {
                    addr: IpAddr::V4(a),
                    dir,
                }) => terms.push((u32::from(*a), u32::MAX, *dir)),
                Expr::Primitive(Primitive::Net { net, dir }) => {
                    terms.push((net.addr.into(), net.mask, *dir))
                }
                _ => unreachable!("not a list of IPv4 addresses"),
            }
        }
        let (mut p, (src, dst)) = self.ip4_addr_offsets(et)?;
        if terms.iter().any(|&(_, mask, _)| mask == 0) {
            return Ok(p);
        }
        for run in terms.chunk_by(|a, b| a.1 == u32::MAX && (a.1, a.2) == (b.1, b.2)) {
            for (off, other) in [(src, Dir::Dst), (dst, Dir::Src)] {
                for &(addr, mask, _) in run.iter().filter(|(_, _, dir)| *dir != other) {
                    let next = self.emit_ip4_word(off, addr, mask);
                    p.success.push(Patch::Ja(self.push(Insn::ja(0))));
                    self.resolve_all(next.into_iter().collect(), self.insns.len());
                }
            }
        }
        p.failure.push(Patch::Ja(self.push(Insn::ja(0))));
        Ok(p)
    }

    /// Match the first `prefix_len` bits of an IPv6 address, 16 at a time.
    fn emit_ip6(&mut self, addr: Ipv6Addr, prefix_len: u8, dir: Dir) -> Result<Patches> {
        let p = self.emit_ethertype(0x86dd)?;
        let net = self.net_offset();
        Ok(self.check_dir(p, (net + 8, net + 24), dir, |cg, off| {
            let bits = (0..prefix_len as u32).step_by(16);
            bits.zip(addr.segments())
                .map(|(bit, seg)| {
                    cg.ld(BPF_H, off + bit / 8);
                    let mut seg = seg as u32;
                    let left = prefix_len as u32 - bit;
                    if left < 16 {
                        let mask = 0xffff << (16 - left) & 0xffff;
                        cg.push(Insn::and_k(mask));
                        seg &= mask;
                    }
                    cg.eq(seg)
                })
                .collect()
        }))
    }

    // ── port ─────────────────────────────────────────────────────────────────

    fn emit_port(&mut self, port: u16, dir: Dir, proto: Option<Proto>) -> Result<Patches> {
        let p = self.emit_port_prereqs(proto)?;
        // The transport header is at X + net.k.
        let net = self.net_offset();
        Ok(self.check_dir(p, (net, net + 2), dir, |cg, off| {
            cg.push(Insn::ldh_ind(off.k));
            vec![cg.eq(port as u32)]
        }))
    }

    fn emit_portrange(
        &mut self,
        lo: u16,
        hi: u16,
        dir: Dir,
        proto: Option<Proto>,
    ) -> Result<Patches> {
        // The parser already swaps reversed bounds; a hand-built AST may not.
        let (lo, hi) = (lo.min(hi), lo.max(hi));
        let p = self.emit_port_prereqs(proto)?;
        let net = self.net_offset();
        Ok(self.check_dir(p, (net, net + 2), dir, |cg, off| {
            cg.push(Insn::ldh_ind(off.k));
            vec![
                Patch::Jf(cg.push(Insn::jge_k(lo as u32, 0, 0))),
                Patch::Jt(cg.push(Insn::jgt_k(hi as u32, 0, 0))),
            ]
        }))
    }

    /// Emit prerequisites for a port/portrange filter.
    ///
    /// On return the L4 header is at X plus the constant part of `net_offset`:
    /// X is IHL*4 for IPv4 packets and 40 for IPv6 packets, and behind `geneve`
    /// more by the offset in the scratch slot. The fall-through path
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
        // If the offset is not fixed, loading the protocol overwrites X.
        let have = have.filter(|_| net_off.slot.is_none());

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
            let (v4, v6) = self.load_ip_version(&mut p.failure);
            to_v6 = Some(Patch::Jt(self.push(Insn::jeq_k(v6, 0xff, 0))));
            if known_l4.is_none() {
                p.failure.push(self.eq(v4));
            }
        }

        // If `have` is set, X and the fragment guard are already in place from
        // a broader prologue; only the protocol has to be narrowed.
        if !known_v6 {
            if known_l4.is_none() {
                self.ld(BPF_B, net_off + 9); // IP protocol byte
                p.failure.push(self.emit_l4_set_check(want));
            }
            if have.is_none() {
                // Non-first fragments lack the L4 header at the expected offset.
                self.ld(BPF_H, net_off + 6); // flags + fragment offset
                let i_frag = self.push(Insn::jset_k(0x1fff, 0xff, 0)); // jt → FAIL
                p.failure.push(Patch::Jt(i_frag));
                self.ldx_ip4_end(net_off);
            }
        }
        let mut skip_v6 = None;
        if let Some(to_v6) = to_v6 {
            skip_v6 = Some(Patch::Ja(self.push(Insn::ja(0))));
            self.resolve(to_v6, self.insns.len());
        }
        if !known_v4 {
            self.ld(BPF_B, net_off + 6); // IPv6 next header
            p.failure.push(self.emit_l4_set_check(want));
            if have.is_none() {
                self.ldx_ip6_end(net_off);
            }
        }
        if let Some(skip_v6) = skip_v6 {
            // Both paths converge here.
            self.resolve(skip_v6, self.insns.len());
        }

        self.facts.ports_ready = Some(want);
        self.prove_l4(want);
        Ok(p)
    }

    /// Emit an L4 protocol match against A (which must already hold the
    /// protocol / next-header byte).
    /// For [`L4Set::TcpUdpSctp`], the first two jeqs' jts are resolved
    /// immediately to jump past the last check so they don't leak into the
    /// success patches.
    fn emit_l4_set_check(&mut self, want: L4Set) -> Patch {
        match want {
            L4Set::One(n) => self.eq(n as u32),
            L4Set::TcpUdpSctp => {
                let is_tcp = Patch::Jt(self.push(Insn::jeq_k(6, 0, 0)));
                let is_udp = Patch::Jt(self.push(Insn::jeq_k(17, 0, 0)));
                let fail = self.eq(132);
                self.resolve_all(vec![is_tcp, is_udp], self.insns.len());
                fail
            }
        }
    }

    // ── Ethernet addresses ────────────────────────────────────────────────────

    fn require_ether(&self, what: &str) -> Result<()> {
        if self.encap.link_type != LinkType::Ethernet {
            // `LinuxSll` has the sender's address only, and no destination.
            return unsupported(format!("{what} are supported only on Ethernet"));
        }
        if self.encap.in_ppp() {
            return unsupported(format!("{what} cannot be used after pppoes"));
        }
        Ok(())
    }

    /// Fail if a Geneve packet has no Ethernet header inside. Nothing to check
    /// for other Ethernet headers.
    fn emit_inner_ether(&mut self) -> Option<Patch> {
        let slot = self.encap.link.slot.filter(|_| !self.encap.in_ppp())?;
        self.push(Insn::ld_mem(INNER_PROTO));
        self.push(Insn::ldx_mem(slot));
        self.push(Insn::stmt(BPF_ALU | BPF_SUB | BPF_X, 0));
        Some(self.eq(12))
    }

    /// For a primitive that tests the MAC addresses: an error where there can be
    /// none, and a failure if a Geneve packet has none inside.
    fn emit_mac_prereqs(&mut self, what: &str) -> Result<Patches> {
        self.require_ether(what)?;
        let mut p = Patches::default();
        p.failure.extend(self.emit_inner_ether());
        Ok(p)
    }

    fn emit_ether_host(&mut self, addr: &MacAddr, dir: Dir) -> Result<Patches> {
        let p = self.emit_mac_prereqs("ethernet addresses")?;
        let link = self.encap.link;
        let [a, b, c, d, e, f] = addr.0;
        Ok(self.check_dir(p, (link + 6, link), dir, |cg, off| {
            cg.ld(BPF_W, off);
            let word = cg.eq(u32::from_be_bytes([a, b, c, d]));
            cg.ld(BPF_H, off + 4);
            vec![word, cg.eq(u16::from_be_bytes([e, f]) as u32)]
        }))
    }

    fn emit_ether_multicast(&mut self) -> Result<Patches> {
        let mut p = self.emit_mac_prereqs("link-layer multicast filters")?;
        // Bit 0 of the first byte of the destination MAC.
        self.ld(BPF_B, self.encap.link);
        p.failure
            .push(Patch::Jf(self.push(Insn::jset_k(0x01, 0, 0))));
        Ok(p)
    }

    fn emit_ip6_multicast(&mut self) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x86dd)?;
        // First byte of the destination address.
        self.ld(BPF_B, self.net_offset() + 24);
        p.failure.push(self.eq(0xff));
        Ok(p)
    }

    // ── inbound / outbound ────────────────────────────────────────────────────

    /// Compare the packet type with `PACKET_OUTGOING`. It is not part of the
    /// headers that `vlan`, `mpls` and `pppoes` move past (libpcap 1.10.3 moves
    /// it after `pppoes`, and reads something else there).
    fn emit_direction(&mut self, outbound: bool) -> Result<Patches> {
        self.push(Insn::ldh_abs(match self.link {
            LinkType::LinuxSll => 0,
            _ if self.live => SKF_AD_PKTTYPE,
            _ => return needs_metadata("inbound and outbound need"),
        }));
        let outgoing = self.push(Insn::jeq_k(4, 0, 0));
        Ok(if outbound {
            Patch::Jf(outgoing).into()
        } else {
            Patch::Jt(outgoing).into()
        })
    }

    /// Compare the index of the interface. As for `emit_direction`, it does not
    /// move with the headers.
    fn emit_ifindex(&mut self, n: u32) -> Result<Patches> {
        if !self.live {
            return needs_metadata("ifindex needs");
        }
        self.push(Insn::ldw_abs(SKF_AD_IFINDEX));
        Ok(self.eq(n).into())
    }

    // ── VLAN ──────────────────────────────────────────────────────────────────

    fn emit_vlan(&mut self, id: Option<u16>) -> Result<Patches> {
        let (n, _) = self.keyword();
        if self.dead() {
            return Ok(Patches::default());
        }
        // All but the second are libpcap's wording.
        if self.encap.mpls {
            return unsupported("no VLAN match after MPLS");
        }
        let Some(off) = self.ether_proto_offset() else {
            return unsupported(format!(
                "vlan cannot be matched on {:?} captures",
                self.encap.link_type
            ));
        };
        if self.encap.in_ppp() {
            return unsupported("no VLAN support for PPP");
        }
        if self.encap.link_type == LinkType::LinuxSll {
            return unsupported("no VLAN support for Linux cooked v1");
        }
        // The metadata has no tag of a frame inside a Geneve packet.
        if self.live && self.tag_in_data.is_none() && off.slot.is_none() {
            self.push(Insn::ldb_abs(SKF_AD_VLAN_TAG_PRESENT));
            self.tag_in_data = Some((n, self.eq(1)));
            let mut p = Patches::default();
            if let Some(vid) = id {
                self.push(Insn::ldb_abs(SKF_AD_VLAN_TAG));
                self.push(Insn::and_k(0x0fff));
                p.failure.push(self.eq(vid as u32));
            }
            // The tag is not in the data, so nothing there moves.
            return Ok(p);
        }
        // 802.1Q, 802.1ad, or the older QinQ tag.
        self.ld(BPF_H, off);
        let tagged = [0x8100, 0x88a8].map(|et| Patch::Jt(self.push(Insn::jeq_k(et, 0, 0))));
        let mut p = Patches::from(self.eq(0x9100));
        self.resolve_all(tagged.into(), self.insns.len());
        if let Some(vid) = id {
            self.ld(BPF_H, self.net_offset());
            self.push(Insn::and_k(0x0fff)); // VLAN ID is lower 12 bits
            p.failure.push(self.eq(vid as u32));
        }
        self.enter(Encap {
            proto: Some(self.encap.net + 2),
            net: self.encap.net + 4,
            ..self.encap
        });
        Ok(p)
    }

    // ── MPLS ──────────────────────────────────────────────────────────────────

    fn emit_mpls(&mut self, label: Option<u32>) -> Result<Patches> {
        let mut p = if self.encap.mpls {
            // A further label, unless the last was the bottom of the stack.
            Patch::Jt(self.load_bottom_of_stack()).into()
        } else if self.ether_proto_offset().is_none() {
            return unsupported(format!(
                "mpls cannot be matched on {:?} captures",
                self.encap.link_type
            ));
        } else if self.encap.link_type == LinkType::LinuxSll && !self.encap.in_ppp() {
            return unsupported("no MPLS support for Linux cooked v1");
        } else {
            // Unicast only, as libpcap 1.10.3 (#185).
            self.emit_ethertype(if self.encap.in_ppp() { 0x0281 } else { 0x8847 })?
        };
        if let Some(label) = label {
            // The label is the top 20 bits of the 32-bit label stack entry.
            self.ld(BPF_W, self.net_offset());
            self.push(Insn::rsh_k(12));
            p.failure.push(self.eq(label));
        }
        self.enter(Encap {
            proto: None,
            net: self.encap.net + 4,
            mpls: true,
            ..self.encap
        });
        Ok(p)
    }

    // ── PPPoE session ─────────────────────────────────────────────────────────

    fn emit_pppoe_session(&mut self, session_id: Option<u16>) -> Result<Patches> {
        let mut p = self.emit_ethertype(0x8864)?;
        let net = self.net_offset();
        if let Some(id) = session_id {
            // Bytes 2–3 of the 6-byte PPPoE header.
            self.ld(BPF_H, net + 2);
            p.failure.push(self.eq(id as u32));
        }
        // The PPP header after it is just the protocol field.
        self.enter(Encap {
            link: net + 6,
            proto: Some(net + 6),
            net: net + 8,
            mpls: false,
            ..self.encap
        });
        Ok(p)
    }

    // ── Geneve ────────────────────────────────────────────────────────────────

    /// Match UDP to port 6081 with a Geneve header of version 0. If it matches,
    /// the packet goes on in another copy of the filter (see [`generate`]), so
    /// what follows here is only for the packets where it does not.
    fn emit_geneve(&mut self, vni: Option<u32>) -> Result<Patches> {
        self.splits = true;
        let (n, enters) = self.keyword();
        if enters {
            self.enter(Encap::in_geneve());
            return Ok(Patches::default());
        }
        if self.dead() {
            return Ok(Patches::default());
        }
        let mut p = self.emit_port(6081, Dir::Dst, Some(Proto::Udp))?;
        // Past the UDP header; X is as `emit_port` leaves it.
        let geneve = self.net_offset().k + 8;
        self.push(Insn::ldb_ind(geneve));
        p.failure
            .push(Patch::Jt(self.push(Insn::jset_k(0xc0, 0, 0))));
        if let Some(vni) = vni {
            self.push(Insn::ldw_ind(geneve + 4));
            self.push(Insn::rsh_k(8));
            p.failure.push(self.eq(vni));
        }
        // Transparent Ethernet bridging, or the ethertype of what follows.
        self.push(Insn::ldh_ind(geneve + 2));
        let no_ether = self.eq(0x6558);
        let header_end = |cg: &mut Self, plus: u32| {
            cg.push(Insn::ldb_ind(geneve));
            cg.push(Insn::and_k(0x3f)); // length of the options in words
            cg.push(Insn::lsh_k(2));
            cg.push(Insn::add_x());
            cg.push(Insn::add_k(plus));
            cg.push(Insn::st(INNER_LINK));
        };
        header_end(self, geneve + 8);
        self.push(Insn::add_k(12));
        self.push(Insn::st(INNER_PROTO));
        let ether = Patch::Ja(self.push(Insn::ja(0)));
        self.resolve(no_ether, self.insns.len());
        header_end(self, geneve + 8 - 14);
        self.push(Insn::txa());
        self.push(Insn::add_k(geneve + 2));
        self.push(Insn::st(INNER_PROTO));
        let other = Patch::Ja(self.push(Insn::ja(0)));
        self.geneve.entry(n).or_default().extend([ether, other]);
        Ok(p)
    }

    // ── length predicates ─────────────────────────────────────────────────────

    fn emit_len(&mut self, op: CmpOp, value: u32) -> Result<Patches> {
        self.push(Insn::stmt(BPF_LD | BPF_LEN, 0));
        Ok(self.emit_cmp(op, BPF_K, value))
    }

    // ── relations ─────────────────────────────────────────────────────────────

    /// Emit a relation. `ether[...]` counts from the Ethernet header or, like
    /// libpcap, if a Geneve packet has none inside, from the start of what is.
    /// So behind `geneve` the relation is emitted for either place.
    fn emit_raw_relation(&mut self, rel: &Relation) -> Result<Patches> {
        let is_raw = |t: &ArithTerm| match t {
            ArithTerm::Load(load) | ArithTerm::LoadAt(load) => load.layer == Layer::Raw,
            _ => false,
        };
        let raw = [&rel.left, &rel.right]
            .iter()
            .any(|e| e.terms().iter().any(is_raw));
        let no_ether = if raw { self.emit_inner_ether() } else { None };
        let mut p = self.emit_relation(rel)?;
        if let Some(no_ether) = no_ether {
            p.success.push(Patch::Ja(self.push(Insn::ja(0))));
            self.resolve(no_ether, self.insns.len());
            let link = self.encap.link;
            self.encap.link = link + LinkType::Ethernet.net_offset();
            let other = self.emit_relation(rel)?;
            self.encap.link = link;
            p.success.extend(other.success);
            p.failure.extend(other.failure);
        }
        Ok(p)
    }

    fn emit_relation(&mut self, rel: &Relation) -> Result<Patches> {
        let (mut left, mut op, mut right) = (&rel.left, rel.op, &rel.right);
        if let [ArithTerm::Const(_)] = left.terms() {
            (left, op, right) = (right, flip(op), left);
        }
        let terms = [left.terms(), right.terms()].concat();
        let slot = self.encap.free_slot();
        let shape = Shape::of(&terms, self.net_offset().slot.is_some());
        let (l, r) = (left.terms().len() - 1, terms.len() - 1);
        let mut steps = Vec::new();
        let (src, k) = match terms[r] {
            ArithTerm::Const(k) => {
                if let ArithTerm::Const(n) = terms[l] {
                    let holds = match op {
                        CmpOp::Eq => n == k,
                        CmpOp::Ne => n != k,
                        CmpOp::Lt => n < k,
                        CmpOp::Le => n <= k,
                        CmpOp::Gt => n > k,
                        CmpOp::Ge => n >= k,
                        CmpOp::BitAnd => n & k != 0,
                    };
                    return Ok(match holds {
                        true => Patches::default(),
                        false => Patch::Ja(self.push(Insn::ja(0))).into(),
                    });
                }
                // `x & mask != 0` is one test, which leaves `x` in A.
                if let ([.., ArithTerm::Const(mask), ArithTerm::Binary(ArithOp::And)], 0) =
                    (&terms[..r], k)
                {
                    if matches!(op, CmpOp::Eq | CmpOp::Ne) {
                        self.eval(&terms, &shape, vec![Step::Eval(l - 2, slot)])?;
                        let jump = self.push(Insn::jset_k(*mask, 0, 0));
                        return Ok(match op {
                            CmpOp::Eq => Patch::Jt(jump).into(),
                            _ => Patch::Jf(jump).into(),
                        });
                    }
                }
                steps.push(Step::Eval(l, slot));
                (BPF_K, k)
            }
            _ => {
                if shape.pair(&mut steps, l, r, true, slot) {
                    op = flip(op);
                }
                (BPF_X, 0)
            }
        };
        self.eval(&terms, &shape, steps)?;
        Ok(self.emit_cmp(op, src, k))
    }

    /// Store A in scratch slot `slot`, if there are that many.
    fn store(&mut self, slot: u32) -> Result<()> {
        if slot >= BPF_MEMWORDS {
            return unsupported("arithmetic expression needs too much scratch memory");
        }
        self.push(Insn::st(slot));
        Ok(())
    }

    /// Run `steps`, last one first, leaving the value of the last to run in A.
    fn eval(&mut self, terms: &[ArithTerm], shape: &Shape, mut steps: Vec<Step>) -> Result<()> {
        while let Some(step) = steps.pop() {
            let (i, slot) = match step {
                Step::Eval(i, slot) => (i, slot),
                Step::Emit(insn) => {
                    if insn.code == BPF_ST {
                        self.store(insn.k)?;
                    } else {
                        self.push(insn);
                    }
                    continue;
                }
                Step::LoadAt(load, slot) => {
                    let base = match load.layer {
                        Layer::Raw => self.encap.link,
                        Layer::Net | Layer::Trans => self.net_offset(),
                    };
                    if load.layer == Layer::Trans {
                        self.ldx_ip_end_keeping_a(false, base, slot)?;
                    } else if let Some(start) = base.slot {
                        self.push(Insn::ldx_mem(start));
                    }
                    if load.layer == Layer::Trans || base.slot.is_some() {
                        self.push(Insn::add_x());
                    }
                    self.push(Insn::tax());
                    let k = (base + load.offset as u32).k;
                    self.push(Insn::stmt(BPF_LD | size_bits(load.size) | BPF_IND, k));
                    continue;
                }
            };
            match terms[i] {
                ArithTerm::Const(k) => {
                    self.push(Insn::ld_imm(k));
                }
                ArithTerm::Len => {
                    self.push(Insn::stmt(BPF_LD | BPF_LEN, 0));
                }
                ArithTerm::Load(load) => self.load_field(load),
                ArithTerm::LoadAt(load) => {
                    steps.extend([Step::LoadAt(load, slot), Step::Eval(i - 1, slot)])
                }
                ArithTerm::Neg => {
                    let neg = Insn::stmt(BPF_ALU | BPF_NEG, 0);
                    steps.extend([Step::Emit(neg), Step::Eval(i - 1, slot)])
                }
                ArithTerm::Binary(op) => {
                    let (l, r) = (shape.left[i], i - 1);
                    let code = BPF_ALU | alu_op(op);
                    match (terms[l], terms[r]) {
                        (_, ArithTerm::Const(k)) => steps
                            .extend([Step::Emit(Insn::stmt(code | BPF_K, k)), Step::Eval(l, slot)]),
                        (ArithTerm::Const(k), _) if commutes(op) => steps
                            .extend([Step::Emit(Insn::stmt(code | BPF_K, k)), Step::Eval(r, slot)]),
                        _ => {
                            steps.push(Step::Emit(Insn::stmt(code | BPF_X, 0)));
                            shape.pair(&mut steps, l, r, commutes(op), slot);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Load a packet field into A. A transport-layer field needs the IPv4
    /// header length in X.
    fn load_field(&mut self, load: ByteLoad) {
        let (size, offset) = (size_bits(load.size), load.offset as u32);
        let net = self.net_offset();
        match load.layer {
            Layer::Raw => self.ld(size, self.encap.link + offset),
            Layer::Net => self.ld(size, net + offset),
            Layer::Trans => {
                self.ldx_ip4_end(net);
                self.push(Insn::stmt(BPF_LD | size | BPF_IND, (net + offset).k));
            }
        }
    }

    /// Test `A op k`, or `A op X` if `src` is `BPF_X`.
    fn emit_cmp(&mut self, op: CmpOp, src: u16, k: u32) -> Patches {
        // BPF has no `!=`, `<` or `<=`: those fail when the opposite is true.
        let (jump, fail): (_, fn(usize) -> Patch) = match op {
            CmpOp::Eq => (BPF_JEQ, Patch::Jf),
            CmpOp::Ne => (BPF_JEQ, Patch::Jt),
            CmpOp::Gt => (BPF_JGT, Patch::Jf),
            CmpOp::Le => (BPF_JGT, Patch::Jt),
            CmpOp::Ge => (BPF_JGE, Patch::Jf),
            CmpOp::Lt => (BPF_JGE, Patch::Jt),
            CmpOp::BitAnd => (BPF_JSET, Patch::Jf),
        };
        fail(self.push(Insn::jump(BPF_JMP | jump | src, k, 0, 0))).into()
    }
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Compile a filter expression into a cBPF [`Program`] for the given link type.
///
/// This is the low-level entry point used by [`pktbaffle::compile`][crate::compile]
/// when [`Target::Classic`][crate::Target::Classic] is selected.
/// Most callers should use [`pktbaffle::compile`][crate::compile] instead.
///
/// # Example
///
/// Compile one parsed filter for two link types:
///
/// ```
/// use pktbaffle::{codegen, parse, LinkType};
///
/// let filter = parse("udp port 53")?;
/// let ethernet = codegen::compile(&filter, LinkType::Ethernet)?;
/// let raw = codegen::compile(&filter, LinkType::RawIp)?;
/// assert_ne!(ethernet.instructions(), raw.instructions());
/// # Ok::<(), pktbaffle::Error>(())
/// ```
///
/// # Errors
///
/// Returns [`Error::CodegenError`] for filter
/// constructs that are valid syntax but cannot be represented in classic BPF
/// for the requested link type (e.g. `mpls` on anything but [`LinkType::Ethernet`]),
/// for filters that no packet can match (`tcp and udp`), for `inbound` and `outbound` unless the link type is [`LinkType::LinuxSll`]
/// and for `ifindex` (see [`compile_linux_live`]), for `ip broadcast` without a netmask (see
/// [`Expr::set_netmask`]),
/// and when the finished program is longer than
/// [`BPF_MAXINSNS`] (4096) instructions, the most the
/// kernel accepts for `SO_ATTACH_FILTER`. It can refuse a shorter program too;
/// see [`BPF_MAXINSNS`].
pub fn compile(expr: &Expr, link: LinkType) -> Result<Program> {
    generate(expr, link, false).and_then(program)
}

/// [`compile`] for a live Linux `AF_PACKET` socket (`SO_ATTACH_FILTER`).
///
/// Linux takes the outermost VLAN tag out of a received frame and keeps it in
/// the packet's metadata, so a program from [`compile`] never sees it: `vlan`
/// misses the frame and `not vlan` accepts it. Here the first `vlan` of the
/// filter looks in the metadata and then, for a frame that still has its tag
/// (such as one being sent), in the data. As in libpcap, what follows it is
/// shifted by 4 bytes only if that `vlan` was tested and the tag was not in the
/// metadata. This is for [`LinkType::Ethernet`] only.
///
/// `inbound` and `outbound` also need the metadata, except on
/// [`LinkType::LinuxSll`], whose header has the direction. [`compile`] rejects
/// them for the other link types. `ifindex` needs it for every link type, and
/// [`compile`] always rejects it. A filter with none of these primitives gives
/// the same program as [`compile`].
///
/// Use the result only on such a socket, with Linux 3.8 or later. Elsewhere
/// (capture files, the software VM, macOS, Windows, eBPF) there is no such
/// metadata, and reading it rejects the packet. From a `vlan` on, the program
/// holds the filter twice, which counts towards [`BPF_MAXINSNS`].
///
/// # Example
///
/// ```rust
/// use pktbaffle::{codegen::compile_linux_live, parse, LinkType};
///
/// let filter = parse("vlan 100 and udp port 53")?;
/// let prog = compile_linux_live(&filter, LinkType::Ethernet)?;
/// assert!(prog.to_string().contains("[vlanp]")); // as `tcpdump -d` shows it
/// # Ok::<(), pktbaffle::Error>(())
/// ```
///
/// # Errors
///
/// As [`compile`], but `inbound`, `outbound` and `ifindex` always compile.
pub fn compile_linux_live(expr: &Expr, link: LinkType) -> Result<Program> {
    generate(expr, link, true).and_then(program)
}

fn program(insns: Vec<Insn>) -> Result<Program> {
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

/// [`compile`] or, if `live`, [`compile_linux_live`], without the length limit.
pub(crate) fn generate(expr: &Expr, link: LinkType, live: bool) -> Result<Vec<Insn>> {
    let expr = merge_negations(expr);
    let mut cg = Codegen::new(link, live);
    let mut patches = cg.emit_expr(&expr)?;

    if let Some((n, tag_in_data)) = cg.tag_in_data {
        // So far nothing is shifted. A packet whose tag is in the data goes on
        // in a second copy of the filter, which it enters at the first `vlan`.
        cg.again(&expr, n, vec![tag_in_data], &mut patches)?;
    }
    // Likewise behind each `geneve` that matched. Only what comes before one in
    // the filter leads there, so in source order every jump is forward.
    while let Some((n, matched)) = cg.geneve.pop_first() {
        cg.again(&expr, n, matched, &mut patches)?;
    }

    // Emit terminal instructions.
    let accept_idx = cg.insns.len();
    cg.push(Insn::ret_k(BPF_ACCEPT));
    let drop_idx = cg.insns.len();
    cg.push(Insn::ret_k(BPF_DROP));

    // Resolve all pending patches.
    cg.resolve_all(patches.success, accept_idx);
    cg.resolve_all(patches.failure, drop_idx);

    if never_accepts(&cg.insns, &cg.targets) {
        // libpcap's error for `src host A and B` or `tcp and udp`.
        return unsupported("expression rejects all packets");
    }

    // Every patch must be resolved by now: the passes renumber jump targets,
    // then lay them out as offsets.
    Ok(optimize_wide(&cg.insns, cg.targets))
}
