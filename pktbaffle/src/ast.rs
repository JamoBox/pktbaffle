//! Abstract syntax tree for libpcap-style filter expressions.
//!
//! [`parse`](crate::parse) turns a filter string into an [`Expr`], and the
//! functions of [`codegen`](crate::codegen) compile one. You need this module only
//! to look at a filter, to change it before it is compiled, or to build one
//! without a string.
//!
//! An [`Expr`] combines [`Primitive`]s, the tests on a packet, with `and`, `or`
//! and `not`. Some keywords are short for several primitives, so the tree does
//! not always look like the filter.
//!
//! # Example
//!
//! ```
//! use pktbaffle::ast::{Dir, Expr, Primitive, Proto};
//!
//! let tcp = Expr::Primitive(Primitive::Proto(Proto::Tcp));
//! let to_53 = Expr::Primitive(Primitive::Port {
//!     port: 53,
//!     dir: Dir::Dst,
//!     proto: None,
//! });
//! let filter = Expr::And(Box::new(tcp), Box::new(Expr::Not(Box::new(to_53))));
//!
//! assert_eq!(filter, pktbaffle::parse("tcp and not dst port 53")?);
//! # Ok::<(), pktbaffle::Error>(())
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// Direction qualifier: which address(es) to test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dir {
    /// Match either source or destination: `src or dst`, and the default.
    SrcOrDst,
    /// Match only the source: `src`.
    Src,
    /// Match only the destination: `dst`.
    Dst,
    /// Match both source and destination at once: `src and dst`.
    SrcAndDst,
}

/// Protocol/address-type qualifier.
///
/// Nothing in an [`Expr`] holds one: the kind of address is in the variant of
/// [`Primitive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddrType {
    /// Default — inferred from the address literal.
    Unspecified,
    /// IP-level host address.
    Host,
    /// IP network address (with optional prefix length or netmask).
    Net,
    /// Transport-layer port.
    Port,
    /// Port range.
    PortRange,
    /// Link-layer (Ethernet) address.
    Ether,
}

/// An IPv4 network: address + 32-bit mask (may be non-contiguous for explicit `mask` syntax).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpNet {
    /// The network address, `10.0.0.0` in `net 10.0.0.0/8`.
    pub addr: std::net::Ipv4Addr,
    /// The network mask, `0xff00_0000` in `net 10.0.0.0/8`. Only the bits set
    /// here are compared.
    pub mask: u32,
}

/// An IPv6 network: address + prefix length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Net {
    /// The network address, `2001:db8::` in `net 2001:db8::/32`.
    pub addr: std::net::Ipv6Addr,
    /// How many leading bits are compared (0–128), 32 in `net 2001:db8::/32`.
    pub prefix_len: u8,
}

impl IpNet {
    /// Construct from a CIDR prefix length (0–32).
    ///
    /// Never panics. A `prefix_len` above 32 is out of range and is clamped
    /// to 32 (a host mask, `0xffff_ffff`) rather than wrapping. The string
    /// form is stricter: `net 10.0.0.0/33` is a parse error, as in libpcap
    /// ("mask length must be <= 32").
    ///
    /// # Example
    ///
    /// ```rust
    /// use std::net::Ipv4Addr;
    /// use pktbaffle::ast::IpNet;
    ///
    /// let net = IpNet::from_prefix(Ipv4Addr::new(10, 0, 0, 0), 8);
    /// assert_eq!(net.mask, 0xff00_0000);
    ///
    /// let host = IpNet::from_prefix(Ipv4Addr::new(192, 168, 1, 1), 32);
    /// assert_eq!(host.mask, 0xffff_ffff);
    /// ```
    pub fn from_prefix(addr: std::net::Ipv4Addr, prefix_len: u8) -> Self {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(prefix_len.min(32)))
            .unwrap_or(0);
        Self { addr, mask }
    }
}

/// A 48-bit Ethernet (MAC) address stored as six octets in network byte order.
///
/// # Example
///
/// ```rust
/// use pktbaffle::ast::MacAddr;
/// let addr = MacAddr([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
/// assert_eq!(addr.0[0], 0xaa);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAddr(pub [u8; 6]);

/// Known L4 / L3 protocol identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Proto {
    /// IPv4: `ip`.
    Ip,
    /// IPv6: `ip6`.
    Ip6,
    /// ARP: `arp`.
    Arp,
    /// Reverse ARP: `rarp`.
    Rarp,
    /// TCP over IPv4 or IPv6: `tcp`.
    Tcp,
    /// UDP over IPv4 or IPv6: `udp`.
    Udp,
    /// ICMP, which is over IPv4 only: `icmp`.
    Icmp,
    /// ICMPv6, which is over IPv6 only: `icmp6`.
    Icmp6,
    /// IGMP, which is over IPv4 only: `igmp`.
    Igmp,
    /// SCTP over IPv4 or IPv6: `sctp`.
    Sctp,
    /// IPv4 protocol number (0–255): `ip proto N`. See also
    /// [`Primitive::AnyIpProto`].
    Num(u8),
    /// IPv6 next-header protocol number: `ip6 proto N`.
    Ip6Proto(u8),
}

/// A leaf predicate in the filter tree: one test on a packet.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Primitive {
    /// Match a host IP address: `host 10.0.0.1`. IPv4 ones in ARP and RARP
    /// packets too.
    Host {
        /// The address, IPv4 or IPv6.
        addr: IpAddr,
        /// Which address of the packet to compare it with.
        dir: Dir,
    },
    /// Match packets on a transport-layer port: `port 53`, `tcp dst port 80`.
    Port {
        /// The port number.
        port: u16,
        /// Which port of the packet to compare it with.
        dir: Dir,
        /// [`Proto::Tcp`], [`Proto::Udp`] or [`Proto::Sctp`]; `None` for any of
        /// those three. Anything else can't be compiled.
        proto: Option<Proto>,
    },
    /// Match packets in a port range: `portrange 1024-65535`.
    PortRange {
        /// The first port of the range.
        lo: u16,
        /// The last port of the range, which is part of it.
        hi: u16,
        /// Which port of the packet to look at.
        dir: Dir,
        /// As for [`Port`](Self::Port).
        proto: Option<Proto>,
    },
    /// Match an IPv4 network, in ARP and RARP packets too: `net 10.0.0.0/8`.
    Net {
        /// The network.
        net: IpNet,
        /// Which address of the packet has to be in it.
        dir: Dir,
    },
    /// Match an IPv6 network prefix: `net 2001:db8::/32`.
    Net6 {
        /// The network.
        net: Ipv6Net,
        /// Which address of the packet has to be in it.
        dir: Dir,
    },
    /// Match on L4 / L3 protocol: `tcp`, `arp`, `ip proto 47`.
    Proto(Proto),
    /// Match on an IP protocol number over IPv4 or IPv6: `proto N`, `esp`,
    /// `ah`, `pim`.
    AnyIpProto(u8),
    /// Match on Ethernet MAC address: `ether host aa:bb:cc:dd:ee:ff`.
    /// [`LinkType::Ethernet`] only, as are
    /// [`EtherMulticast`](Self::EtherMulticast), [`Vlan`](Self::Vlan) and
    /// [`Mpls`](Self::Mpls).
    ///
    /// [`LinkType::Ethernet`]: crate::LinkType::Ethernet
    EtherHost {
        /// The MAC address.
        addr: MacAddr,
        /// Which address of the frame to compare it with.
        dir: Dir,
    },
    /// Match on Ethernet type field: `ether proto 0x0800`. As in libpcap, a
    /// number up to 1500 is looked for in the 802.2 LLC header instead, as the
    /// DSAP, and 0xe0 (IPX), 0x809b and 0x80f3 (AppleTalk) in both.
    EtherProto(u16),
    /// Match on the OSI network-layer protocol (NLPID): `iso proto N`, `clnp`
    /// (0x81), `esis` (0x82), `isis` (0x83).
    IsoProto(u8),
    /// Match on the PDU type of an IS-IS packet: `isis proto N`. `l1`, `csnp` and
    /// the like are several of these.
    IsisProto(u8),
    /// Match frames with an 802.2 LLC header: `llc`. [`LinkType::Ethernet`]
    /// only. `llc rr` and the like are this and a [`Relation`](Self::Relation)
    /// on the control byte.
    ///
    /// [`LinkType::Ethernet`]: crate::LinkType::Ethernet
    Llc,
    /// Match Ethernet multicast: `ether multicast`. Bit 0 of the first byte of
    /// the destination MAC address is set.
    EtherMulticast,
    /// Match IPv4 broadcast: `ip broadcast`. As in libpcap, a destination whose
    /// host bits, those not in `netmask`, are all ones or all zeros.
    ///
    /// [`parse`](crate::parse) leaves `netmask` at `None`, because the filter
    /// does not contain it, and [`Expr::set_netmask`] fills it in. Compiling
    /// `None` or 255.255.255.255, which has no host bits, is an error.
    IpBroadcast {
        /// The netmask of the IPv4 network the packets come from, if known.
        netmask: Option<Ipv4Addr>,
    },
    /// Match IPv4 multicast: `ip multicast`. As in libpcap, a destination of
    /// 224.0.0.0 or above.
    IpMulticast,
    /// Match IPv6 multicast, a destination in `ff00::/8`: `ip6 multicast`.
    Ip6Multicast,
    /// Match VLAN-tagged packets (ethertype 0x8100, 0x88a8 or 0x9100): `vlan`,
    /// `vlan 100`.
    ///
    /// As in libpcap, everything after this primitive in the filter is decoded
    /// behind the tag, whether joined by `and`, `or` or `not`. [`Mpls`] and
    /// [`PppoeSession`] do the same for their headers.
    ///
    /// [`Mpls`]: Primitive::Mpls
    /// [`PppoeSession`]: Primitive::PppoeSession
    Vlan {
        /// The VLAN ID (0–4095), or `None` for any.
        id: Option<u16>,
    },
    /// Match MPLS-labeled packets (ethertype 0x8847): `mpls`, `mpls 1024`. A
    /// second one matches the next label of the stack.
    Mpls {
        /// The label (0–1048575), or `None` for any.
        label: Option<u32>,
    },
    /// PPPoE Discovery (ethertype 0x8863): `pppoed`.
    PppoeDiscovery,
    /// PPPoE Session (ethertype 0x8864): `pppoes`, `pppoes 7`.
    PppoeSession {
        /// The session ID, or `None` for any.
        session_id: Option<u16>,
    },
    /// Match Geneve packets, UDP to port 6081 with a Geneve header of version 0:
    /// `geneve`, `geneve 100`.
    ///
    /// For packets that match, everything after this primitive in the filter is
    /// about the packet inside. For others it is about the packet itself, as if
    /// this were not there.
    Geneve {
        /// The virtual network identifier (0–16777215), or `None` for any.
        vni: Option<u32>,
    },
    /// The IPv4 header or an AH after it names this protocol: `ip protochain N`.
    /// Looks past up to 8 headers.
    IpProtoChain(u8),
    /// The IPv6 header or one of its extension headers (hop-by-hop, routing,
    /// fragment, destination options, AH) names this protocol:
    /// `ip6 protochain N`. Looks past up to 8 headers.
    Ip6ProtoChain(u8),
    /// The packet length and a constant: `len > 100`, `less 100`, `greater 100`.
    /// Anything else with `len` in it is a [`Relation`](Self::Relation).
    Len {
        /// How to compare the two, with the packet length on the left.
        op: CmpOp,
        /// The constant.
        value: u32,
    },
    /// Not sent by this host: `inbound`. The direction is in the
    /// [`LinkType::LinuxSll`](crate::LinkType::LinuxSll) header; for the other
    /// link types it is only in the metadata of a Linux socket, which
    /// [`compile_linux_live`](crate::codegen::compile_linux_live) can read.
    Inbound,
    /// Sent by this host: `outbound`. As [`Inbound`](Self::Inbound).
    Outbound,
    /// Seen on the network interface with this index: `ifindex 2`. It is only in
    /// the metadata of a Linux socket, for every link type, so only
    /// [`compile_linux_live`](crate::codegen::compile_linux_live) takes it.
    Ifindex(u32),
    /// Comparison of two arithmetic expressions: `tcp[13] & 2 != 0`.
    Relation(Relation),
}

/// Arithmetic / bitwise operator, on unsigned 32-bit values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArithOp {
    /// Addition, modulo 2^32: `+`.
    Add,
    /// Subtraction, modulo 2^32: `-`.
    Sub,
    /// Multiplication, modulo 2^32: `*`.
    Mul,
    /// Division: `/`. A zero divisor from the packet is no match.
    Div,
    /// Remainder: `%`. A zero divisor from the packet is no match.
    Mod,
    /// Bitwise AND: `&`.
    And,
    /// Bitwise OR: `|`.
    Or,
    /// Bitwise XOR: `^`.
    Xor,
    /// Shift left: `<<`.
    Shl,
    /// Shift right, filling with zeros: `>>`.
    Shr,
}

/// Comparison operator, on unsigned 32-bit values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CmpOp {
    /// Equal: `=` or `==`.
    Eq,
    /// Not equal: `!=`.
    Ne,
    /// Less than: `<`.
    Lt,
    /// Less than or equal: `<=`.
    Le,
    /// Greater than: `>`.
    Gt,
    /// Greater than or equal: `>=`.
    Ge,
    /// The two have a bit in common. Has no syntax of its own: the parser
    /// never returns it.
    BitAnd,
}

/// How many bytes a [`ByteLoad`] reads: the number after the `:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessSize {
    /// One byte: `ip[8]` or `ip[8:1]`.
    Byte,
    /// Two bytes: `ip[2:2]`.
    Half,
    /// Four bytes: `ip[12:4]`.
    Word,
}

/// Packet layer offset origin for a raw accessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Layer {
    /// Offset from the start of the packet (link-layer frame): `ether[n]`.
    Raw,
    /// Offset from the start of the network-layer header: `ip[n]`, `ip6[n]`,
    /// `arp[n]`.
    Net,
    /// Offset from the end of the IPv4 header, whose length is read from the
    /// packet: `tcp[n]`, `udp[n]`, `icmp[n]`. `icmp6[n]` is not this but
    /// [`Layer::Net`] at `40 + n`.
    Trans,
}

/// A packet field: `size` bytes at `offset` in `layer`, in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteLoad {
    /// Where `offset` counts from.
    pub layer: Layer,
    /// Added to the start of the layer modulo 2^32, as in libpcap: `ip[-1]` is
    /// the byte before the IP header.
    pub offset: i32,
    /// How many bytes to read.
    pub size: AccessSize,
}

/// One step of an [`Arith`]: takes its operands off a stack and pushes a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArithTerm {
    /// A constant.
    Const(u32),
    /// The packet length.
    Len,
    /// A field at a constant offset.
    Load(ByteLoad),
    /// A field at an offset read from the packet: the operand, added to
    /// [`ByteLoad::offset`].
    LoadAt(ByteLoad),
    /// The operand, negated.
    Neg,
    /// The operator applied to the last two values, the right one on top.
    Binary(ArithOp),
}

/// An arithmetic expression, as in `ip[2:2] - 4 * (ip[0] & 0xf)`.
///
/// Held in postfix order: `ip[8] - 1` is `[Load(ip[8]), Const(1),
/// Binary(Sub)]`. Unlike a tree this has no depth, so nothing that walks, drops
/// or prints a long expression can overflow the stack. Operations on constants
/// alone are already folded.
///
/// Only the parser builds these, so they always leave exactly one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arith(pub(crate) Vec<ArithTerm>);

impl Arith {
    /// The steps, in the order they are evaluated.
    pub fn terms(&self) -> &[ArithTerm] {
        &self.0
    }
}

/// A comparison such as `tcp[13] & 0x02 != 0` (SYN flag), `tcp[0] = tcp[4]` or
/// `len - 14 > ip[2:2]`.
///
/// This is only the loads and the comparison. That the headers are there at all
/// is checked by the primitives the parser puts before it: `tcp[13] = 2` is
/// `ip proto 6 and ip[6:2] & 0x1fff = 0 and <this>`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Relation {
    /// The expression before the operator.
    pub left: Arith,
    /// The operator.
    pub op: CmpOp,
    /// The expression after the operator.
    pub right: Arith,
}

/// A filter expression, or a part of one.
///
/// [`parse`](crate::parse) returns the whole filter as one of these.
///
/// `a or b or c` parses left-deep (`Or(Or(a, b), c)`), so a long chain is a
/// deep tree. Dropping, cloning, comparing (`==`) and compiling one all run in
/// constant stack, at any depth.
///
/// `Debug` output matches what `#[derive(Debug)]` would print (both `{:?}`
/// and `{:#?}`) for a tree up to 128 levels deep. Anything nested deeper is
/// printed as `..`, so formatting a very long chain returns a short string
/// instead of overflowing the stack (or producing hundreds of megabytes).
///
/// `Expr` implements [`Drop`], so its fields cannot be moved out by
/// destructuring a value; match on a reference instead (and clone what you
/// keep), or use [`std::mem::replace`].
#[non_exhaustive]
pub enum Expr {
    /// Logical AND: `a and b`, `a && b`. `b` is tested only if `a` matched.
    And(Box<Expr>, Box<Expr>),
    /// Logical OR: `a or b`, `a || b`. `b` is tested only if `a` did not match.
    Or(Box<Expr>, Box<Expr>),
    /// Logical NOT: `not a`, `! a`.
    Not(Box<Expr>),
    /// A leaf predicate.
    Primitive(Primitive),
}

/// Drops the tree with an explicit stack: `a or b or ...` and `!!!...x` nest
/// one level per term, so the default recursive drop would overflow the
/// stack on long chains (#149).
impl Drop for Expr {
    fn drop(&mut self) {
        fn take_children(e: &mut Expr, stack: &mut Vec<Expr>) {
            let mut take =
                |b: &mut Box<Expr>| stack.push(std::mem::replace(&mut **b, placeholder()));
            match e {
                Expr::And(l, r) | Expr::Or(l, r) => {
                    take(l);
                    take(r);
                }
                Expr::Not(inner) => take(inner),
                Expr::Primitive(_) => {}
            }
        }
        let mut stack = Vec::new();
        take_children(self, &mut stack);
        // Each popped node's children are detached before it drops, so its
        // own `drop` sees only leaves and never recurses further.
        while let Some(mut e) = stack.pop() {
            take_children(&mut e, &mut stack);
        }
    }
}

/// A unit-like leaf: building or replacing a node with it allocates nothing.
pub(crate) fn placeholder() -> Expr {
    Expr::Primitive(Primitive::IpBroadcast { netmask: None })
}

impl Expr {
    /// Set the IPv4 netmask of the network the packets come from, which every
    /// `ip broadcast` in the filter needs. It is the `netmask` argument of
    /// libpcap's `pcap_compile`, and changes nothing else.
    ///
    /// [`compile_with_netmask`](crate::compile_with_netmask) does this for a
    /// filter string. Use this method with the lower-level entry points, such as
    /// [`compile_linux_live`](crate::codegen::compile_linux_live).
    ///
    /// # Example
    ///
    /// ```rust
    /// use pktbaffle::{codegen::compile_linux_live, parse, LinkType};
    ///
    /// let mut filter = parse("inbound and ip broadcast")?;
    /// filter.set_netmask([255, 255, 255, 0].into());
    /// let prog = compile_linux_live(&filter, LinkType::Ethernet)?;
    /// # Ok::<(), pktbaffle::Error>(())
    /// ```
    pub fn set_netmask(&mut self, netmask: Ipv4Addr) {
        // An explicit stack, as everywhere: chains are deep trees (#149).
        let mut stack = vec![self];
        while let Some(e) = stack.pop() {
            match e {
                Expr::And(l, r) | Expr::Or(l, r) => stack.extend([&mut **l, &mut **r]),
                Expr::Not(x) => stack.push(x),
                Expr::Primitive(Primitive::IpBroadcast { netmask: m }) => *m = Some(netmask),
                Expr::Primitive(_) => {}
            }
        }
    }
}

/// Clones with an explicit stack (#229): each entry pairs a source node with
/// the empty slot in the new tree that it is copied into.
impl Clone for Expr {
    fn clone(&self) -> Self {
        let mut root = placeholder();
        let mut stack = vec![(self, &mut root)];
        while let Some((src, dst)) = stack.pop() {
            *dst = match src {
                Expr::And(..) => Expr::And(Box::new(placeholder()), Box::new(placeholder())),
                Expr::Or(..) => Expr::Or(Box::new(placeholder()), Box::new(placeholder())),
                Expr::Not(_) => Expr::Not(Box::new(placeholder())),
                Expr::Primitive(p) => Expr::Primitive(p.clone()),
            };
            match (src, dst) {
                (Expr::And(sl, sr), Expr::And(dl, dr)) | (Expr::Or(sl, sr), Expr::Or(dl, dr)) => {
                    stack.push((&**sr, &mut **dr));
                    stack.push((&**sl, &mut **dl));
                }
                (Expr::Not(s), Expr::Not(d)) => stack.push((&**s, &mut **d)),
                _ => {}
            }
        }
        root
    }
}

/// Compares with an explicit stack of node pairs (#229); same result as the
/// derived impl: same variant, equal children, equal leaf payloads.
impl PartialEq for Expr {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some(pair) = stack.pop() {
            match pair {
                (Expr::And(al, ar), Expr::And(bl, br)) | (Expr::Or(al, ar), Expr::Or(bl, br)) => {
                    stack.push((&**ar, &**br));
                    stack.push((&**al, &**bl));
                }
                (Expr::Not(a), Expr::Not(b)) => stack.push((&**a, &**b)),
                (Expr::Primitive(a), Expr::Primitive(b)) if a == b => {}
                _ => return false,
            }
        }
        true
    }
}

/// Deepest nesting level `Debug` prints in full; anything below it is `..`
/// (#229). Each level costs a few hundred bytes of stack in a debug build.
const DEBUG_MAX_DEPTH: usize = 128;

/// An `Expr` at a known nesting depth. Its `Debug` is what `derive` generates
/// for `Expr`, except that it stops at [`DEBUG_MAX_DEPTH`].
struct AtDepth<'a>(&'a Expr, usize);

impl fmt::Debug for AtDepth<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AtDepth(e, depth) = *self;
        if depth > DEBUG_MAX_DEPTH {
            return f.write_str("..");
        }
        let d = depth + 1;
        match e {
            Expr::And(l, r) => f
                .debug_tuple("And")
                .field(&AtDepth(l, d))
                .field(&AtDepth(r, d))
                .finish(),
            Expr::Or(l, r) => f
                .debug_tuple("Or")
                .field(&AtDepth(l, d))
                .field(&AtDepth(r, d))
                .finish(),
            Expr::Not(x) => f.debug_tuple("Not").field(&AtDepth(x, d)).finish(),
            Expr::Primitive(p) => f.debug_tuple("Primitive").field(p).finish(),
        }
    }
}

impl fmt::Debug for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&AtDepth(self, 0), f)
    }
}
