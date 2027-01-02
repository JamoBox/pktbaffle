# Differences from libpcap

pktbaffle follows libpcap's syntax and results, and this page lists where it does not. Two rules decide what it does:

- libpcap's limitations are not copied. A filter that libpcap rejects may work here, if it can only mean one thing.
- Where a filter is ambiguous, libpcap is the guide: it means what it does there, or is an error if libpcap rejects it.

*Deliberate* differences are meant to stay. A *gap* is something pktbaffle could support but does not yet. The lists come from running filters and packets through libpcap 1.10.4; if you find a difference that is missing, please [open an issue](https://github.com/JamoBox/pktbaffle/issues).

## Accepted here, rejected by libpcap

Do not use these in filters you share with `tcpdump`.

| Filter | Meaning here | Status |
|--------|--------------|--------|
| `ip proto tcp`, `ip6 proto icmp6`, `ip protochain tcp`, `ether proto ip`, `iso proto isis` | The same as with a backslash (`ip proto \tcp`), which libpcap needs before a keyword. Not after plain `proto`, or in a parenthesised list. See [Protocols](filter-syntax.md#protocols) | Deliberate |
| `ip proto Gre` | `ip proto gre`: protocol names work in any mix of cases. libpcap knows only the spellings in `/etc/protocols` | Deliberate |
| `portrange 0x50-0x60` | `portrange 80-96`. libpcap takes only decimal numbers and names in a range. If only the second number is hex, it [matches other ports](#different-results) | Deliberate |
| `portrange 80 - 90` | `portrange 80-90`. libpcap needs a range to be one word | Deliberate |
| `ip[10-2] = 0`, `len-14 > 100`, `64-ip[8] = 3` | Subtraction. libpcap needs spaces around the `-` | Deliberate |
| `ip[8] / ip[0] = 1`, `ip[8] % ip[0] = 1`, `ip[0] / (0 + 2) = 1`, `ip[0] >> (32 - 4) = 0` | Only the value of a divisor or shift count matters. libpcap goes by the first number in it, even the offset of a field. See [Raw byte access](filter-syntax.md#raw-byte-access) | Deliberate |
| `geneve and ip protochain 6`, `geneve and ip6 protochain 58` | The header chain of the packet inside. libpcap has no `protochain` after headers of variable length | Deliberate |

## Rejected here, accepted by libpcap

| Filter | Instead | Status |
|--------|---------|--------|
| `host localhost`, `net loopback`, `ether host localhost` | Use addresses. libpcap accepts a name that it finds in DNS or, for the last two, usually `/etc/networks` and `/etc/ethers`; pktbaffle does no I/O | Deliberate |
| `port \80`, `host \10.0.0.1` | Leave out the backslash, which is only for names | Deliberate |
| `ip proto 256`, `ether proto 65536`, `isis proto 256` | A number too large for its field is an error. In libpcap such a filter compiles and matches nothing | Deliberate |
| `decnet host 64.1`, `decnet host 10.1024`, `decnet host 10.1.2` | Not an area up to 63 and a node up to 1023, so an error. libpcap drops the excess and matches another address | Deliberate |
| `decnet net 10.1/16` | An error. libpcap ignores the `/16` | Deliberate |
| `portrange 80-90-100`, `portrange 80-90x` | An error. libpcap ignores what follows the second number | Deliberate |
| `inbound`, `outbound` | On all link types but `LinuxSll` they need `codegen::compile_linux_live`, as only a live Linux socket knows the direction. libpcap compiles them for any handle on Linux. See [Packet direction](filter-syntax.md#packet-direction) | Deliberate |
| `ifindex 1` | Needs `codegen::compile_linux_live`, for every link type, as the packet does not say. libpcap compiles it for any handle on Linux except a capture file. XDP programs could read the interface too, but `Target::Extended` does not support that yet. See [Network interface](filter-syntax.md#network-interface) | Deliberate, but a gap for XDP |

Also:

- **Link types** (gap): only the four that [pktbaffle supports](usage.md#link-types), so the keywords for 802.11, ATM, SS7 and `pflog` are errors, as they are in libpcap on these link types.
- **Ethernet keywords that may follow a `geneve` that did not match** (deliberate): `geneve or vlan` and `not geneve and ether host 00:11:22:33:44:55` are errors on `RawIp`, `LinuxSll` and `BsdLoopback`, as there they test a packet without an Ethernet header. libpcap compiles them, with an undefined result.
- **`gateway`** (deliberate): needs name lookups too. libpcap builds with IPv6 support, which are the usual ones, reject it as well.
- **Long programs** (deliberate): a classic program over 4096 instructions is a `CodegenError`. libpcap's `pcap_compile` returns it, and `pcap_setfilter` then fails. See [Classic BPF](usage.md#classic-bpf-targetclassic).

## Different results

| Case | pktbaffle | libpcap | Status |
|------|-----------|---------|--------|
| Service and protocol names, as in `port http` and `ip proto gre` | Built-in copies of Debian's lists, so a filter means the same on every machine | Reads `/etc/services` and `/etc/protocols` | Deliberate |
| `protochain` with more than 8 headers to look past | Not found | No limit, but the Linux kernel refuses the loop it uses | Deliberate |
| `protochain` past an AH, or a fragment header whose reserved byte is not 0, and then another header | Finds the protocol | Reads the header after it from the wrong place. A protocol directly after the AH or fragment header is found | Deliberate |
| `portrange 80-0x5a` | `portrange 80-90` | `portrange 0-80`: it reads the second number only up to the `x` | Deliberate |
| `isis`, `esis`, `clnp`, `iso proto N`, `isis proto N` and the IS-IS types (`l1`, `l2`, `iih`, `lsp`, `snp`, `csnp`, `psnp`) on `LinkType::LinuxSll` | Match | Never match: reads the wrong byte | Deliberate |
| `byte 0 & 1`, `byte 0 \| 1` | Test byte 0 of the frame | Never reads the byte: tests whatever value the filter loaded last | Deliberate |
| `pppoes and ifindex 1` | Reads the interface index | Reads another field | Deliberate |
| `pppoes and inbound`, `pppoes and outbound` | Reads the direction | Reads another field | Deliberate |
| `geneve or ip`, `not geneve and ip`, `geneve 1 or geneve 2`, on packets that the first `geneve` does not match | What follows it tests the packet itself | Undefined: uses offsets it never stored | Deliberate |
| `geneve and vlan and ip`, with no Ethernet header inside | Finds what is behind the tag | Reads the wrong bytes | Deliberate |
| `host 10.0.0.1 or ip host (10.0.0.1 or 10.0.0.2)` | Matches packets from 10.0.0.2 | Misses them: its optimiser drops that check (`tcpdump -O` matches them) | Deliberate |
| `0 % ip[1] = 0` | Matches IPv4 packets where `ip[1]` is not 0 | Matches every packet: its optimiser drops the checks (`tcpdump -O` agrees with pktbaffle) | Deliberate |
| `ip` and `ip6` on `LinkType::BsdLoopback` (`DLT_NULL`) | Goes by the version in the IP header, so captures from any system work | Goes by the address family before it. For IPv6 it knows the values of the BSDs and macOS in files, and only that of the system it runs on otherwise | Deliberate |
| Filters that no packet can match | "expression rejects all packets" | The same error, but each finds a few that the other compiles | Not deliberate |
| Packets that end before a field the filter reads | No match if a field it reads is missing, but the fields are not always read in libpcap's order. `ether host` matches a frame cut off after a matching destination address | Reads the source address first, so no match. Its optimiser also skips reads that cannot change the result | Not deliberate |
