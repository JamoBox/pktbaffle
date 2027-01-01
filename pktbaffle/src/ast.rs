//! Abstract syntax tree for libpcap-style filter expressions.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// Direction qualifier: which address(es) to test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dir {
    /// Match either source or destination (default).
    SrcOrDst,
    /// Match only the source.
    Src,
    /// Match only the destination.
    Dst,
    /// Match both source AND destination simultaneously.
    SrcAndDst,
}

/// Protocol/address-type qualifier.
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
    pub addr: std::net::Ipv4Addr,
    /// 32-bit network mask.
    pub mask: u32,
}

/// An IPv6 network: address + prefix length (0–128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Net {
    pub addr: std::net::Ipv6Addr,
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
    Ip,
    Ip6,
    Arp,
    Rarp,
    Tcp,
    Udp,
    Icmp,
    Icmp6,
    Igmp,
    Sctp,
    /// IPv4 protocol number (0–255): `ip proto N`. See also
    /// [`Primitive::AnyIpProto`].
    Num(u8),
    /// IPv6 next-header protocol number.
    Ip6Proto(u8),
}

/// A leaf predicate in the filter tree.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Primitive {
    /// Match a host IP address; IPv4 ones in ARP and RARP packets too.
    Host { addr: IpAddr, dir: Dir },
    /// Match packets on a transport-layer port; without `proto`, a TCP, UDP or
    /// SCTP one.
    Port {
        port: u16,
        dir: Dir,
        proto: Option<Proto>,
    },
    /// Match packets in a port range (inclusive); `proto` as for `Port`.
    PortRange {
        lo: u16,
        hi: u16,
        dir: Dir,
        proto: Option<Proto>,
    },
    /// Match an IPv4 network, in ARP and RARP packets too.
    Net { net: IpNet, dir: Dir },
    /// Match an IPv6 network prefix.
    Net6 { net: Ipv6Net, dir: Dir },
    /// Match on L4 / L3 protocol.
    Proto(Proto),
    /// Match on an IP protocol number over IPv4 or IPv6: `proto N`, `esp`,
    /// `ah`, `pim`.
    AnyIpProto(u8),
    /// Match on Ethernet MAC address. [`LinkType::Ethernet`] only, as are
    /// [`EtherMulticast`](Self::EtherMulticast), [`Vlan`](Self::Vlan) and
    /// [`Mpls`](Self::Mpls).
    ///
    /// [`LinkType::Ethernet`]: crate::LinkType::Ethernet
    EtherHost { addr: MacAddr, dir: Dir },
    /// Match on Ethernet type field (e.g. 0x0800 for IP). As in libpcap, a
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
    /// Match Ethernet multicast (bit 0 of destination MAC first byte is set).
    EtherMulticast,
    /// Match IPv4 broadcast, as in libpcap: a destination whose host bits, those
    /// not in `netmask`, are all ones or all zeros.
    ///
    /// [`parse`](crate::parse) leaves `netmask` at `None`, because the filter
    /// does not contain it, and [`Expr::set_netmask`] fills it in. Compiling
    /// `None` or 255.255.255.255, which has no host bits, is an error.
    IpBroadcast { netmask: Option<Ipv4Addr> },
    /// Match IP multicast (destination IP 224.0.0.0 or above, as in libpcap).
    IpMulticast,
    /// Match IPv6 multicast (first byte of destination IPv6 address == 0xff).
    Ip6Multicast,
    /// Match VLAN-tagged packets (ethertype 0x8100, 0x88a8 or 0x9100),
    /// optionally with a specific VLAN ID.
    ///
    /// As in libpcap, everything after this primitive in the filter is decoded
    /// behind the tag, whether joined by `and`, `or` or `not`. [`Mpls`] and
    /// [`PppoeSession`] do the same for their headers.
    ///
    /// [`Mpls`]: Primitive::Mpls
    /// [`PppoeSession`]: Primitive::PppoeSession
    Vlan { id: Option<u16> },
    /// Match MPLS-labeled packets (ethertype 0x8847), optionally with a
    /// specific label. A second one matches the next label of the stack.
    Mpls { label: Option<u32> },
    /// PPPoE Discovery (ethertype 0x8863).
    PppoeDiscovery,
    /// PPPoE Session (ethertype 0x8864), optionally with a specific session ID.
    PppoeSession { session_id: Option<u16> },
    /// The IPv4 header or an AH after it names this protocol: `ip protochain N`.
    /// Looks past up to 8 headers.
    IpProtoChain(u8),
    /// The IPv6 header or one of its extension headers (hop-by-hop, routing,
    /// fragment, destination options, AH) names this protocol:
    /// `ip6 protochain N`. Looks past up to 8 headers.
    Ip6ProtoChain(u8),
    /// The packet length and a constant: `len > 100`, `less 100`, `greater 100`.
    /// Anything else with `len` in it is a [`Relation`](Self::Relation).
    Len { op: CmpOp, value: u32 },
    /// Not sent by this host. The direction is in the
    /// [`LinkType::LinuxSll`](crate::LinkType::LinuxSll) header; for the other
    /// link types it is only in the metadata of a Linux socket, which
    /// [`compile_linux_live`](crate::codegen::compile_linux_live) can read.
    Inbound,
    /// Sent by this host. As [`Inbound`](Self::Inbound).
    Outbound,
    /// Comparison of two arithmetic expressions: `tcp[13] & 2 != 0`.
    Relation(Relation),
}

/// Arithmetic / bitwise operator, on unsigned 32-bit values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

/// Comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// The two have a bit in common. Has no syntax of its own: the parser
    /// never returns it.
    BitAnd,
}

/// Load size (bytes) for a raw byte-access test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessSize {
    Byte,
    Half,
    Word,
}

/// Packet layer offset origin for a raw accessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Layer {
    /// Offset from the start of the packet (link-layer frame).
    Raw,
    /// Offset from the start of the network-layer (IP) header.
    Net,
    /// Offset from the end of the IPv4 header, whose length is read from the
    /// packet. `icmp6[n]` is not this but [`Layer::Net`] at `40 + n`.
    Trans,
}

/// A packet field: `size` bytes at `offset` in `layer`, in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteLoad {
    pub layer: Layer,
    /// Added to the start of the layer modulo 2^32, as in libpcap: `ip[-1]` is
    /// the byte before the IP header.
    pub offset: i32,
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
    pub left: Arith,
    pub op: CmpOp,
    pub right: Arith,
}

/// A node in the filter expression tree.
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
    /// Logical AND (short-circuiting).
    And(Box<Expr>, Box<Expr>),
    /// Logical OR (short-circuiting).
    Or(Box<Expr>, Box<Expr>),
    /// Logical NOT.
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
