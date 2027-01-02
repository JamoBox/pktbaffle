# Filter expression language

- [IP hosts and networks](#ip-hosts-and-networks)
- [Ports and port ranges](#ports-and-port-ranges)
- [Protocols](#protocols)
- [Direction qualifiers](#direction-qualifiers)
- [Logical operators](#logical-operators)
- [Ethernet and link layer](#ethernet-and-link-layer)
- [Link-layer protocols](#link-layer-protocols)
- [VLAN and MPLS](#vlan-and-mpls)
- [Geneve](#geneve)
- [Packet direction](#packet-direction)
- [Network interface](#network-interface)
- [Broadcast and multicast](#broadcast-and-multicast)
- [Packet length](#packet-length)
- [Raw byte access](#raw-byte-access)
- [Named constants](#named-constants)
- [Combining expressions](#combining-expressions)

The filter language is the one accepted by `tcpdump` and `pcap_compile(3)`, with [a few differences](libpcap-differences.md#differences-from-libpcap). A filter is a boolean expression over packet fields; packets that evaluate to `true` are accepted, all others are dropped. As in libpcap, an empty or whitespace-only filter accepts every packet.

Integer literals use C syntax, as in libpcap: decimal (`80`), hexadecimal (`0x50`), or octal with a leading `0` (`010` is 8, so `tcp port 010` matches port 8). `08`, `09` and `0800` are errors, as in libpcap, so write EtherTypes as `0x0800`; so is a literal over 32 bits. Twelve digits in a row are always a [MAC address](#ethernet-and-link-layer), so `len = 000000000012` is an error, as in libpcap. The octets of a dotted IPv4 address are always decimal, with leading zeros allowed (`host 010.1.2.3` is 10.1.2.3).

## IP hosts and networks

Match packets by source or destination IP address:

```
host 192.168.1.1          # src or dst IPv4 address
src host 10.0.0.1         # source address only
dst host 8.8.8.8          # destination address only
host 2001:db8::1          # IPv6 address
host 64:ff9b::192.0.2.1   # IPv6 address with an embedded IPv4 tail
```

As in libpcap, an IPv4 `host` or `net` also matches ARP and RARP packets with that sender (`src`) or target (`dst`) address, so `not host 10.0.0.1` leaves those out. Put a protocol first to look in one kind of packet only:

```
ip host 10.0.0.1          # IPv4 packets only
arp host 10.0.0.1         # ARP sender or target address
arp src net 10.0.0.0/8    # ARP sender address
rarp dst host 10.0.0.1    # RARP target address
```

Match by network prefix (CIDR notation or explicit mask):

```
net 192.168.0.0/24        # any host in 192.168.0.0/24
net 10.0.0.0/8            # any host in 10.0.0.0/8
src net 172.16.0.0/12     # source in 172.16.0.0/12
net 10.0.0.0 mask 255.0.0.0   # explicit mask (equivalent to /8)
dst net 192.168.1.0/24    # destination network
net 2001:db8::/32         # IPv6 prefix
net ::ffff:0:0/96         # IPv4-mapped IPv6 addresses
net ::/0                  # any IPv6 packet
net 2001:db8::1           # no length: a /128, matches like host 2001:db8::1
```

As in libpcap, the `/` is an ordinary token: `net 10.0.0.0 / 8` and `net 10.0.0.0/0x8` are the same as `net 10.0.0.0/8`, and the prefix length is required to follow it; a bare number after the address (`net 10.0.0.0 8`) is a syntax error, as is `net 10 mask 255.0.0.0`.

As in libpcap, an address with bits set outside its prefix or mask is an error rather than being silently masked: `net 192.168.1.5/24`, `net 10.1.2/16`, `net 10.0.0.0/0`, `net 10.0.0.0 mask 255.255.0.0` and `net 2001:db8::1/32` fail with `non-network bits set in "..."`. Use the network address (`net 192.168.1.0/24`); `net 0.0.0.0/0` and `net ::/0` are the match-all forms.

A plain integer is accepted wherever an IPv4 address is: `host 10` matches the exact address 0.0.0.10 (`host 0x0a000001` is 10.0.0.1), and `net N` shifts N left a byte at a time until its top byte is non-zero, giving that many bits of prefix: `net 10` is 10.0.0.0/8, `net 256` is 1.0.0.0/16, `net 65536` is 1.0.0.0/24, and `net 0` or `net 16777216` match one exact address. Values above 32 bits are errors.

A dotted address with fewer than four octets stands for the network it starts, with 8 bits of mask per octet written (libpcap's rule, for `host` as well as `net`): `net 10.0` is 10.0.0.0/16, `net 10.0.0` is /24, and `host 10.1` matches 10.1.0.0/16. With four octets and no `/len` or `mask`, `net 10.0.0.0` matches that one address only, not the /8 its zero octets might suggest. A short address with no `host` or `net` before it (`10.1`) is an error.

## Ports and port ranges

```
port 80                   # src or dst port 80 (TCP, UDP or SCTP)
tcp port 443              # TCP src or dst port 443
udp port 53               # UDP src or dst port 53
src port 1234             # source port only
dst port 22               # destination port only
tcp dst port 22           # TCP, destination port 22

portrange 1024-65535      # src or dst in range (TCP, UDP or SCTP)
tcp portrange 1024-65535  # TCP only
udp portrange 5000-6000   # UDP only
src portrange 32768-60999 # source port range

port http                 # by service name: TCP port 80
port domain               # port 53 (TCP, UDP or SCTP)
portrange ftp-ssh         # TCP ports 21-22
portrange 80-https        # ports 80-443
```

Service names come from a built-in copy of Debian 12's `/etc/services`, aliases included, and not from the system as in libpcap, so a filter compiles to the same program on every machine. Names a machine adds to its own services file are unknown here (`unknown port '...'`); use the number. Otherwise the rules are libpcap's:

- Names are case-sensitive.
- A service listed for only one of TCP and UDP matches only that protocol: `port http` is `tcp port 80`, and `udp port http` is an error. One listed for both matches SCTP as well.
- A `portrange` splits at its first `-` and needs a name or number on both sides. It is limited to one protocol only if both ends are services of that protocol. `portrange ftp-data` is therefore an error, but `port ftp-data` and `portrange 20-ftp-data` work.
- Numbers in a `portrange` are decimal, so `010-020` is ports 10 to 20, while `port 010` is port 8 as a leading `0` means octal everywhere else.
- Hex numbers (`portrange 0x50-0x5a`) and spaces around the `-` (`portrange 80 - 90`) work in a range, unlike in libpcap. With spaces, `08` and `09` are still errors: write `portrange 08-09` or `portrange 8 - 9`.

## Protocols

Match by IP protocol or ethertype:

```
tcp                       # TCP (IPv4 or IPv6)
udp                       # UDP (IPv4 or IPv6)
icmp                      # ICMPv4
icmp6                     # ICMPv6
arp                       # ARP
rarp                      # RARP
igmp                      # IGMP
sctp                      # SCTP (IPv4 or IPv6)
ah                        # Authentication Header (IPsec, proto 51)
esp                       # Encapsulating Security Payload (IPsec, proto 50)
pim                       # Protocol Independent Multicast (proto 103)
vrrp                      # Virtual Router Redundancy Protocol (proto 112)
carp                      # Common Address Redundancy Protocol (proto 112 too)

ip                        # Any IPv4 packet
ip6                       # Any IPv6 packet

proto 47                  # IP protocol number (47 = GRE), IPv4 or IPv6
ip proto 47               # The same, IPv4 only
ip6 proto 47              # The same, IPv6 only

ip proto gre              # A protocol by name
ip proto \tcp             # A name that is also a keyword takes a backslash

protochain 6              # TCP, also behind extension headers or an AH
ip protochain 6           # The same, IPv4 only
ip6 protochain 6          # The same, IPv6 only
```

`proto`, `ip proto`, `ip6 proto`, `protochain`, `ip protochain` and `ip6 protochain` take a number or a name. The names are those in Debian's `/etc/protocols`, such as `gre`, `ospf`, `eigrp`, `l2tp` and `ipv6-icmp`, in upper or lower case. They are built in, whereas libpcap reads the file on the host. Any other name is a `ParseError`; as in libpcap, that includes `\icmp6` and `\igrp`.

As in libpcap, a name that is also a keyword (`tcp`, `udp`, `icmp`, `ip`, ...) needs a backslash. pktbaffle also accepts these without one after `ip proto`, `ip6 proto`, `ip protochain` and `ip6 protochain` (`ip proto tcp`), and `ip`, `ip6`, `arp`, `rarp` and the [link-layer protocols](#link-layer-protocols) after `ether proto` and `iso proto`. That is an extension: libpcap and tcpdump report a syntax error, so write the backslash in filters you share with them. A backslash also needs quoting in most shells and in Rust strings: `r"ip proto \tcp"`.

`tcp`, `udp`, `sctp`, `ah`, `esp`, `pim` and `proto N` match IPv4 and IPv6, as in libpcap; `icmp`, `igmp`, `vrrp` and `carp` are IPv4-only. On IPv6 the protocol is the header's next-header field or, if that is a fragment header, the next header inside it.

`protochain N` compares N with the protocol in the IP header and then in each header after it, as far as it can follow them: authentication headers (AH) and, on IPv6, the hop-by-hop, routing, fragment and destination options headers. So `ip6 protochain 6` matches TCP behind any of these, and `ip6 protochain 44` any packet with a fragment header. It looks past up to 8 headers; with more, a later protocol is not found, so `not protochain 6` accepts TCP behind 9 headers. libpcap has no such limit, but it uses a loop, which the Linux kernel does not accept in a socket filter. Each walk adds about 75 instructions for IPv4 and 165 for IPv6 to a classic program.

## Direction qualifiers

A direction qualifier (`src`, `dst`) can precede any address or port primitive:

```
src host 1.2.3.4          # source address
dst host 1.2.3.4          # destination address
src port 12345            # source port
dst port 80               # destination port
src net 10.0.0.0/8        # source network
dst net 172.16.0.0/12     # destination network
src and dst host 1.2.3.4  # both src AND dst match (same host)
src or dst port 80        # either src OR dst port (same as just "port 80")
dst or src port 80        # the order of src and dst does not matter
```

When no direction qualifier is given, `src or dst` is implied — the primitive matches if either field satisfies the condition.

Qualifiers carry over to the addresses and numbers that follow; see [Logical operators](#logical-operators):

```
src host 10.0.0.1 or 10.0.0.2    # src host 10.0.0.1 or src host 10.0.0.2
tcp dst port (80 or 443)         # tcp dst port 80 or tcp dst port 443
```

A protocol, a direction and the address or port after them form one primitive, so `not` applies to all of it: `not ip host 1.2.3.4` is `not (ip and host 1.2.3.4)`, and `not tcp dst port 80` is `not (tcp and dst port 80)`.

## Logical operators

Combine primitives with boolean operators:

```
tcp and port 80                          # TCP AND port 80
port 80 or port 443                      # HTTP or HTTPS
tcp and not port 22                      # TCP but not SSH
host 10.0.0.1 and tcp and port 443       # HTTPS to/from 10.0.0.1
(port 80 or port 443) and host 10.0.0.1  # parentheses for grouping
```

An address or number without a qualifier takes those of the primitive before it: protocol, direction and type. A parenthesised list after a qualifier shares it:

```
port 80 or 443                           # port 80 or port 443
src host 10.0.0.1 and not 10.0.0.2       # src host 10.0.0.1 and not src host 10.0.0.2
net 10.0.0.0/8 or 192.168.0.0/16         # net 10.0.0.0/8 or net 192.168.0.0/16
host (10.0.0.1 or 10.0.0.2)              # host 10.0.0.1 or host 10.0.0.2
```

With none to take, as in `10.0.0.1`, `tcp or 80` or `(port 80) or 443`, it is a `ParseError`, as in libpcap.

A filter that no packet can match, such as `src host 10.0.0.1 and 10.0.0.2` or `tcp and udp`, is a `CodegenError` with libpcap's message, "expression rejects all packets".

Both word and symbol forms are accepted:

| Word  | Symbol | Meaning |
|-------|--------|---------|
| `and` | `&&`   | Both sides must match |
| `or`  | `\|\|` | Either side must match |
| `not` | `!`    | Negation |

Two primitives need an operator between them, as in libpcap: `host 10.0.0.1 port 80` and `tcp !udp` are errors, for which you can write `host 10.0.0.1 and port 80` and `tcp and !udp`.

Inside one primitive, only `ip`, `ip6`, `arp` and `rarp` go before an IP address, and only `tcp`, `udp` and `sctp` before a port, as in libpcap: `tcp host 10.0.0.1` and `ip port 80` are errors, for which you can write `tcp and host 10.0.0.1` and `ip and port 80`.

**Precedence:** `not` binds tightest. `and` and `or` have *equal* precedence and associate left to right, exactly
as in libpcap/tcpdump (see pcap-filter(7)). So `a or b and c` is `(a or b) and c`,
not `a or (b and c)`.

Use parentheses to override precedence:

```
# Without parens: parsed left to right as (port 22 or port 80) and host 10.0.0.1
port 22 or port 80 and host 10.0.0.1

# With parens: port 22 or (port 80 and host 10.0.0.1)
port 22 or (port 80 and host 10.0.0.1)
```

## Ethernet and link layer

Match by MAC address (only with `LinkType::Ethernet`, an error otherwise) or EtherType:

```
ether host aa:bb:cc:dd:ee:ff     # src or dst MAC
ether src aa:bb:cc:dd:ee:ff      # source MAC only
ether dst aa:bb:cc:dd:ee:ff      # destination MAC only
ether broadcast                  # ff:ff:ff:ff:ff:ff
ether proto 0x0800               # EtherType = IPv4
ether proto 0x0806               # EtherType = ARP
ether proto 0x86dd               # EtherType = IPv6
ether proto \arp                 # EtherType by name
ether proto 0x42                 # 802.2 LLC frame with DSAP 0x42 (spanning tree)
```

A MAC address can be written in any of libpcap's forms, in upper or lower case:

```
ether host aa:bb:cc:dd:ee:ff     # or a:b:c:d:e:f, with one digit for 0a to 0f
ether host aa-bb-cc-dd-ee-ff
ether host aa.bb.cc.dd.ee.ff
ether host aabb.ccdd.eeff
ether host aabbccddeeff
```

The names `ether proto` takes are `ip`, `ip6`, `arp`, `rarp`, `loopback` and those in the first table [below](#link-layer-protocols); see [Protocols](#protocols) for the backslash. `link`, `ppp`, `slip`, `fddi`, `tr` and `wlan` are other words for `ether`, as in `link host aa:bb:cc:dd:ee:ff`. As in libpcap, they do not test what kind of link it is.

`src` and `dst` apply to a MAC address only: `ether src broadcast` and `ether src proto 0x0800` are a `ParseError`, as in libpcap.

An EtherType is above 1500: a lower value in that field is the length of an 802.3 frame with an 802.2 LLC header. As in libpcap, `ether proto` looks there for some numbers:

| Number | Matches |
|--------|---------|
| up to 1500 | LLC frames with that DSAP; for 0x06, 0xf0 and 0xfe the SSAP has to be the same |
| 0xe0 (IPX) | LLC frames with that DSAP, or EtherType 0x8137, itself or in a SNAP header, or IPX directly in an 802.3 frame |
| 0x809b, 0x80f3 (AppleTalk, AARP) | that EtherType, itself or in a SNAP header |
| any other | that EtherType |

## Link-layer protocols

Each of these keywords is short for `ether proto` and a number, which may be an LLC one from the table above:

| Keyword | Number | Protocol |
|---------|--------|----------|
| `stp` | 0x42 | Spanning tree |
| `ipx` | 0xe0 | IPX |
| `netbeui` | 0xf0 | NetBEUI |
| `iso` | 0xfe | OSI protocols |
| `atalk`, `aarp` | 0x809b, 0x80f3 | AppleTalk and its ARP |
| `mopdl`, `moprc`, `decnet`, `lat`, `sca` | 0x6001, 0x6002, 0x6003, 0x6004, 0x6007 | DEC protocols |

These look further into the frame:

```
isis                      # iso proto 0x83; is-is is the same
esis                      # iso proto 0x82; es-is is the same
clnp                      # iso proto 0x81
iso proto \isis           # by name: clnp, esis or isis
isis proto 24             # IS-IS PDU type 24
csnp                      # isis proto (24 or 25)
llc                       # any frame with an 802.2 LLC header (LinkType::Ethernet only)
llc rr                    # LLC frames of one type
decnet host 10.1          # DECnet address: area 10, node 1
decnet src 10.1           # source only; dst, and "src and dst", work too
```

| Keyword | IS-IS PDU types | |
|---------|-----------------|---|
| `l1` | 15, 17, 18, 24, 26 | level 1, and point-to-point hellos |
| `l2` | 16, 17, 20, 25, 27 | level 2, and point-to-point hellos |
| `iih` | 15, 16, 17 | hellos |
| `lsp` | 18, 20 | link-state PDUs |
| `snp` | 24 to 27 | `csnp` or `psnp` |
| `csnp`, `psnp` | 24 and 25, 26 and 27 | complete and partial sequence numbers PDUs |

| `llc` type | Frames |
|------------|--------|
| `i`, `s`, `u` | any information, supervisory or unnumbered frame |
| `rr`, `rnr`, `rej` | one type of supervisory frame |
| `ui`, `ua`, `disc`, `dm`, `sabme`, `test`, `xid`, `frmr` | one type of unnumbered frame |

A DECnet address has an area up to 63 and a node up to 1023. Anything higher is a `ParseError`; libpcap matches another address instead.

These work after `vlan` and, except for `llc`, after `pppoes`. libpcap 1.10.3 never matches the OSI and IS-IS ones on `LinkType::LinuxSll`, because it reads the wrong byte; pktbaffle does match them.

## VLAN and MPLS

```
vlan                      # any VLAN-tagged frame (EtherType 0x8100, 0x88a8 or 0x9100)
vlan 100                  # VLAN ID 100 specifically
mpls                      # any MPLS-labeled packet (EtherType 0x8847)
mpls 1000                 # MPLS label 1000 specifically
pppoed                    # PPPoE Discovery (EtherType 0x8863)
pppoes                    # PPPoE Session (EtherType 0x8864)
pppoes 0x27               # PPPoE session 0x27 specifically
```

The number may be in parentheses, as in `vlan (100)`, but it has to be a single one: `vlan (100 or 200)` is an error, as in libpcap.

To match traffic inside a VLAN, an MPLS label stack or a PPPoE session, combine the primitive with another expression. Everything after it is decoded past its header:

```
vlan 100 and tcp port 443
vlan 100 and vlan 200     # VLAN 200 inside VLAN 100 (QinQ)
mpls 100 and mpls 200     # label 100, then label 200 below it
mpls and host 10.0.0.1
pppoes 0x27 and tcp port 80
vlan and pppoes and ip
```

As in libpcap, "after it" means the rest of the filter text, not only the operands of the same `and`. Put tests for the outer headers first, and beware of these:

| Filter | Matches |
|--------|---------|
| `tcp or (vlan and tcp)` | TCP with or without a tag |
| `(vlan and tcp) or tcp` | only TCP behind a tag: the second `tcp` is looked for there too |
| `vlan 100 or vlan 200` | VLAN 100, or VLAN 200 inside another VLAN; for either one write `vlan and (ether[14:2] & 0xfff = 100 or ether[14:2] & 0xfff = 200)` |
| `not vlan and ip` | nothing useful: `ip` is looked for behind a tag. Write `ip and not vlan` |

After `mpls`, only `ip` and `ip6` and what builds on them can be matched: they need the label to be the last of the stack, and are told apart by the IP version. After `pppoes`, they are the PPP protocols 0x0021 and 0x0057, and `ether[...]` starts at the PPP header. Combinations that cannot occur, such as `mpls and arp`, `mpls and vlan` and `pppoes and vlan`, are a `CodegenError`.

**Live capture on Linux.** Before a received frame reaches an `AF_PACKET` socket, Linux moves its outermost VLAN tag from the packet data to metadata. A program from `compile` looks for the tag in the data, where capture files have it, so on such a socket `vlan` misses the frame and `not vlan` accepts it. For a filter to attach with `SO_ATTACH_FILTER`, use `codegen::compile_linux_live` (Linux 3.8 or later):

```rust
use pktbaffle::{codegen::compile_linux_live, parse, LinkType};

let prog = compile_linux_live(&parse("vlan 100 and udp port 53")?, LinkType::Ethernet)?;
```

As libpcap does for a live handle, the first `vlan` of the filter then looks in both places. Use the result nowhere else: capture files, the software VM, macOS, Windows and XDP have no such metadata. [pkttap](../../pkttap/) picks the right one for filter strings.

If the tag was in the metadata, the headers after it have not moved, so raw offsets differ between the two: in `vlan and ether[12:2] = 0x800`, libpcap and pktbaffle read the EtherType of a received frame, but the TPID of one that still has its tag.

As in libpcap, `vlan` and `mpls` are a `CodegenError` for every link type but `LinkType::Ethernet`. `mpls` inside a PPPoE session (`pppoes and mpls`) works on `LinuxSll`.

## Geneve

```
geneve                    # UDP to port 6081 with a Geneve header of version 0
geneve 100                # virtual network identifier (VNI) 100 specifically
geneve 100 and host 10.1.1.1
geneve and vlan 5 and tcp port 443
udp and host 192.168.1.1 and geneve and arp
```

It works on every link type, and the number may be in parentheses, as for `vlan`. As in libpcap, everything after it in the filter is about the packet inside, so put tests for the outer headers first.

For packets that `geneve` does not match, what follows is about the packet itself: `geneve 100 or geneve 200`, `geneve or tcp port 80` and `not geneve and ip` do what they say. libpcap has no defined result for these.

If there is no Ethernet header inside, `ether host` and `ether multicast` do not match, and `ether[...]` counts from the start of the packet inside, as in libpcap.

The program holds what follows a `geneve` a second time, for the packets inside. Two scratch slots hold offsets there, which leaves one for [arithmetic with `Target::Extended`](usage.md#errors-and-limitations).

## Packet direction

`outbound` matches packets sent by this host, and `inbound` all others, as in `inbound and tcp`.

The header of `LinkType::LinuxSll` says which it is, so there these work with every target. For the other link types only a Linux `AF_PACKET` socket knows the direction, in the same metadata as [VLAN tags](#vlan-and-mpls): use `codegen::compile_linux_live`. `compile` returns a `CodegenError`, because files, macOS, Windows and XDP do not have it.

## Network interface

`ifindex 2` matches packets seen on the network interface with index 2, which `ip link` shows. That is useful on a socket that captures from every interface: `(ifindex 2 or ifindex 3) and tcp`.

The index is not in the packet, for any link type, but in the metadata of a Linux `AF_PACKET` socket. Use `codegen::compile_linux_live`; `compile` returns a `CodegenError`, also for XDP, which has the index but where `ifindex` is not supported yet. libpcap rejects `ifindex` for capture files too. Only a plain number can follow it: `ifindex (2)` and `ifindex > 2` are errors, as in libpcap.

## Broadcast and multicast

```
ip broadcast              # IPv4 broadcast destination; needs a netmask, see below
ip multicast              # IPv4 destination 224.0.0.0 or above, 255.255.255.255 included
ip6 multicast             # IPv6 multicast destination (ff00::/8)
ether broadcast           # Ethernet broadcast (ff:ff:ff:ff:ff:ff)
ether multicast           # Ethernet group address, broadcast included
```

`ip broadcast` depends on the netmask of the network the packets come from. As in libpcap, it matches a destination whose host bits are all ones or all zeros: with 255.255.255.0 that is 192.168.1.255, 192.168.1.0 and 255.255.255.255, among others. Pass the netmask to `compile_with_netmask`, which is `compile` with the `netmask` argument of `pcap_compile`:

```rust
use pktbaffle::{compile_with_netmask, LinkType, Target};

let netmask = [255, 255, 255, 0].into(); // a std::net::Ipv4Addr
let prog = compile_with_netmask("ip broadcast", LinkType::Ethernet, Target::Classic, netmask)?;
```

With `compile`, or the netmask 255.255.255.255, `ip broadcast` is a `CodegenError`. With 255.255.255.254 it matches every IPv4 packet, as in libpcap, because the one host bit is always all ones or all zeros. To match only the limited broadcast address, write `ip dst host 255.255.255.255`. For `codegen::compile_linux_live` and the other functions that take a parsed filter, call `Expr::set_netmask` on it first.

`ip multicast` includes 240.0.0.0/4, which is not multicast, because libpcap does. The `ether` ones, and `broadcast` and `multicast` alone, which mean the same, need `LinkType::Ethernet`.

## Packet length

Match on the length the packet had on the wire, as in libpcap, even if a snaplen cut the captured bytes short:

```
len < 64                  # shorter than 64 bytes
len <= 64                 # 64 bytes or fewer
len > 1500                # larger than standard Ethernet MTU
len == 40                 # exactly 40 bytes
len != 1500               # anything but 1500 bytes

less 64                   # synonym for len <= 64
greater 1400              # synonym for len >= 1400

length > 1500             # "length" is another word for "len"
length - 14 > 100
```

In the [software VM](usage.md#software-vm) that length comes from the caller. In an eBPF program it is the length of the XDP buffer.

## Raw byte access

Compare arbitrary bytes within the packet, read with the `proto[offset:size]` syntax.

**Syntax:** `value op value`

- `value` is a number, a [named constant](#named-constants), `len`, `proto[offset:size]`, or arithmetic on those with `+` `-` `*` `/` `%` `&` `|` `^` `<<` `>>`, unary `-` and parentheses.
- `op` is one of `==` (or `=`), `!=`, `<`, `<=`, `>`, `>=`. It is required: `len & 1` is an error, `len & 1 != 0` is not.
- `proto` selects where to start counting:

  | `proto` | Offset 0 | Matches only |
  |---------|----------|--------------|
  | `ether`, `link`, `ppp`, `slip`, `fddi`, `tr`, `wlan` | start of the frame | any packet |
  | `ip`, `ip6`, `arp`, `rarp`, `atalk`, `decnet`, `lat`, `mopdl`, `moprc`, `sca` | the network header | packets of that protocol |
  | `tcp`, `udp`, `icmp`, `igmp`, `igrp`, `pim`, `sctp`, `vrrp`, `carp` | the transport header | IPv4 packets of that protocol that are not later fragments |
  | `icmp6` | right after the IPv6 header | IPv6 packets with ICMPv6 directly after that header |

- `offset` is the byte offset from there. It is a `value` too, so it can depend on the packet: `ip[ip[0] & 0xf * 4]`. A packet that ends before that offset does not match, whatever `not` or `or` surrounds the comparison.
- `size` is `1` (byte, the default), `2` (16-bit halfword), or `4` (32-bit word).

```
ip[9] == 6                # IP protocol field == TCP (equivalent to "ip proto 6")
ip[8] < 5                 # IP TTL < 5 (nearly-expired)
ip[6:2] & 0x1fff != 0    # IP fragment offset non-zero (fragmented)
tcp[13] == 0x02           # TCP flags byte == SYN only
tcp[13] & 0x12 != 0       # TCP SYN or ACK flag set
ip[19] % 4 == 1           # one in four IPv4 destinations, by last address byte
tcp[0:2] == 80            # TCP source port == 80 (16-bit halfword)
udp[4:2] > 20             # UDP payload length > 20 bytes
icmp[0] == 8              # ICMP type == Echo Request (ping)
icmp6[0] == 135           # ICMPv6 type == Neighbor Solicitation
arp[6:2] == 2             # ARP reply
(tcp[12] & 0xf0) >> 2 > 20  # TCP header longer than 20 bytes (has options)
ip[2:2] < len - 14        # Ethernet padding after the IP packet
ip[(ip[0] & 0xf) * 4] == 8  # first byte after the IP header, options or not
tcp[((tcp[12] & 0xf0) >> 2):4] == 0x47455420  # TCP payload starts with "GET "
tcp and ip[2:2] - ((ip[0] & 0xf) << 2) - ((tcp[12] & 0xf0) >> 2) != 0  # has payload
```

A `-` between numbers, named constants, `len` or fields subtracts with or without spaces: `ip[10-2]`, `len-14 > 100` and `64-ip[8] = 3` work, while libpcap needs `ip[10 - 2]`, `len - 14 > 100` and `64 - ip[8] = 3`. After a field, `ip[8]-1` works in both.

Arithmetic is unsigned and 32-bit, with libpcap's operators and precedence, from the tightest: unary `-`, then `*` `/`, `+` `-`, `<<` `>>`, `&`, `|`. So `ip[0] & 0xf << 2` is `ip[0] & (0xf << 2)`; use parentheses to group. `^` and `%` have no precedence in libpcap: everything after them is their right operand, so `1 ^ 2 | 4` is `1 ^ (2 | 4)`. Dividing by zero (with `/` or `%`) and shifting a field by more than 31 bits are errors. Only the value of a divisor or shift count matters. libpcap goes by the first number in it, even the offset of a field, so it rejects `ip[8] / ip[0]` and `ip[0] >> (32 - 4)`; for a filter that works in both, write `ip[8] / (1 * ip[0])`. When a filter runs, dividing by a zero from the packet is no match, and shifting by more than 31 gives 0 (the Linux kernel instead uses the low 5 bits of the count in classic programs).

The "matches only" checks are libpcap's, which has a gap: they are left out for a field to the right of an arithmetic operator. `len - tcp[12] > 40` reads any packet as if it were TCP, so write `tcp and len - tcp[12] > 40`. Both sides of a comparison, and fields in an offset, are checked.

Use named constants for clarity (see [Named constants](#named-constants)):

```
tcp[tcpflags] & tcp-syn != 0          # SYN flag
tcp[tcpflags] & tcp-rst != 0          # RST flag
tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)  # SYN-ACK
icmp[icmptype] == icmp-echo           # ping request
icmp[icmptype] == icmp-unreach        # destination unreachable
icmp6[icmp6type] == icmp6-echo        # IPv6 ping request
tcp[tcpflags:1] == tcp-syn            # with an explicit size
```

`byte N op M` is an older way to test one byte, counted as in `ether[N]`. Only these operators and plain numbers work, as in libpcap:

```
byte 0 = 1                # ether[0] = 1
byte 14 < 0x50            # ether[14] < 0x50
byte 14 > 0x45            # ether[14] > 0x45
byte 0 & 1                # ether[0] & 1 != 0
byte 20 | 0               # ether[20] | 0 != 0
```

## Named constants

Named constants expand to their numeric equivalents, making raw byte access more readable.

**TCP header offsets:**

| Name       | Value | Meaning |
|------------|-------|---------|
| `tcpflags` | 13    | TCP flags byte offset within the TCP header |

**TCP flag bits (for use with `tcp[tcpflags] &`):**

| Name       | Value  | Flag |
|------------|--------|------|
| `tcp-fin`  | `0x01` | FIN  |
| `tcp-syn`  | `0x02` | SYN  |
| `tcp-rst`  | `0x04` | RST  |
| `tcp-push` | `0x08` | PSH  |
| `tcp-ack`  | `0x10` | ACK  |
| `tcp-urg`  | `0x20` | URG  |
| `tcp-ece`  | `0x40` | ECE  |
| `tcp-cwr`  | `0x80` | CWR  |

**ICMP header offsets:**

| Name        | Value | Meaning |
|-------------|-------|---------|
| `icmptype`  | 0     | ICMP type field offset |
| `icmpcode`  | 1     | ICMP code field offset |
| `icmp6type` | 0     | ICMPv6 type field offset |
| `icmp6code` | 1     | ICMPv6 code field offset |

**ICMP type values (for use with `icmp[icmptype] ==`):**

| Name                  | Value | Meaning |
|-----------------------|-------|---------|
| `icmp-echoreply`      | 0     | Echo Reply (ping reply) |
| `icmp-unreach`        | 3     | Destination Unreachable |
| `icmp-sourcequench`   | 4     | Source Quench |
| `icmp-redirect`       | 5     | Redirect |
| `icmp-echo`           | 8     | Echo Request (ping) |
| `icmp-routeradvert`   | 9     | Router Advertisement |
| `icmp-routersolicit`  | 10    | Router Solicitation |
| `icmp-timxceed`       | 11    | Time Exceeded |
| `icmp-paramprob`      | 12    | Parameter Problem |
| `icmp-tstamp`         | 13    | Timestamp Request |
| `icmp-tstampreply`    | 14    | Timestamp Reply |
| `icmp-maskreq`        | 17    | Address Mask Request |
| `icmp-maskreply`      | 18    | Address Mask Reply |

**ICMPv6 type values (for use with `icmp6[icmp6type] ==`):**

| Name | Value |
|------|-------|
| `icmp6-destinationunreach` | 1 |
| `icmp6-packettoobig` | 2 |
| `icmp6-timeexceeded` | 3 |
| `icmp6-parameterproblem` | 4 |
| `icmp6-echo` | 128 |
| `icmp6-echoreply` | 129 |
| `icmp6-multicastlistenerquery` | 130 |
| `icmp6-multicastlistenerreportv1` | 131 |
| `icmp6-multicastlistenerdone` | 132 |
| `icmp6-routersolicit` | 133 |
| `icmp6-routeradvert` | 134 |
| `icmp6-neighborsolicit` | 135 |
| `icmp6-neighboradvert` | 136 |
| `icmp6-redirect` | 137 |
| `icmp6-routerrenum` | 138 |
| `icmp6-nodeinformationquery` | 139 |
| `icmp6-nodeinformationresponse` | 140 |
| `icmp6-ineighbordiscoverysolicit` | 141 |
| `icmp6-ineighbordiscoveryadvert` | 142 |
| `icmp6-multicastlistenerreportv2` | 143 |
| `icmp6-homeagentdiscoveryrequest` | 144 |
| `icmp6-homeagentdiscoveryreply` | 145 |
| `icmp6-mobileprefixsolicit` | 146 |
| `icmp6-mobileprefixadvert` | 147 |
| `icmp6-certpathsolicit` | 148 |
| `icmp6-certpathadvert` | 149 |
| `icmp6-multicastrouteradvert` | 151 |
| `icmp6-multicastroutersolicit` | 152 |
| `icmp6-multicastrouterterm` | 153 |

## Combining expressions

Real-world filters combine multiple primitives:

```
# HTTPS from a specific subnet
tcp and port 443 and src net 10.0.0.0/8

# DNS or NTP (common monitoring target)
(udp port 53 or udp port 123)

# All TCP except SSH from any RFC 1918 address
tcp and not port 22 and (src net 10.0.0.0/8 or src net 172.16.0.0/12 or src net 192.168.0.0/16)

# TCP SYN-only (detect new connections)
tcp and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn

# ICMP echo requests (ping) from outside
icmp and icmp[icmptype] == icmp-echo and not src net 192.168.0.0/16

# Large packets likely carrying bulk data
tcp and len > 1200

# ARP storms
arp and ether broadcast

# Any VLAN-100 traffic
vlan 100

# VLAN-100 web traffic
vlan 100 and tcp and (port 80 or port 443)

# IPsec tunnel traffic
esp or ah

# IPv6 TCP to web ports
ip6 and tcp and (dst port 80 or dst port 443)
```
