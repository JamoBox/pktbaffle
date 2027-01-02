# Changelog

All notable changes to **pktbaffle** are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2027-01-02

### Added

- **Documentation for every public item** (#308), with examples for the main ones.
  The docs.rs page now includes the `vm` module and `Program::matches`, and marks
  them with the feature they need.
- **`compile_with_netmask` and `ast::Expr::set_netmask`** (#159) give the IPv4
  netmask that `ip broadcast` needs, like the `netmask` argument of libpcap's
  `pcap_compile`. The first takes a filter string, the second is for the
  functions that take a parsed filter, such as `codegen::compile_linux_live`.
- **`Program::matches_with_len` and `vm::run_with_len`** (#165) take the original
  length of a packet that a snaplen cut short. `len`, `less` and `greater` use
  it, as in libpcap's `pcap_offline_filter`. `matches` and `vm::run` still use
  the length of the slice, which gave the opposite result for such packets.
- **Arithmetic on both sides of a comparison** (#169), as in libpcap: fields,
  `len`, constants, parentheses and unary `-` in any combination, such as
  `len - 14 > 100`, `0x45 = ip[0]` and `ip[8] = ip[9] + 1`.
- **`%` on packet fields and `len`** (#198), as in libpcap and for both targets:
  `ip[0] % 16 = 5`, `ip[2:2] % ip[8] = 40`. A zero divisor from the packet is no
  match. The VM and the disassembler now know the `mod` instruction, and there
  are `bpf::Insn::mod_k` and `ebpf::Insn::mod32_imm`.
- **Offsets that depend on the packet** (#152), for both targets:
  `ip[ip[0] & 0xf * 4]`, `tcp[((tcp[12] & 0xf0) >> 2):4] = 0x47455420`,
  `ether[len - 1]`. The entry for 0.2.0 claimed these, but only constant
  arithmetic worked.
- **Protocol names, and `\` before one that is a keyword** (#170), as in libpcap:
  `ip proto \tcp`, `proto \udp`, `ip protochain \tcp`, `ip proto gre`,
  `ether proto \arp`. `ip proto tcp` and `ether proto ip` without the `\` are
  still accepted, which is an extension to libpcap's syntax.
- **Service names in `port` and `portrange`** (#171): `port http`,
  `tcp port ssh`, `portrange 80-https`. They come from a built-in table and not
  the system's services file, so filters compile the same everywhere. As in
  libpcap 1.10.3, `port http` is TCP only and `udp port http` is an error.
- **Every form of a MAC address that libpcap takes** (#193): besides
  `aa:bb:cc:dd:ee:ff`, now `aa-bb-cc-dd-ee-ff`, `aa.bb.cc.dd.ee.ff`,
  `aabb.ccdd.eeff` and `aabbccddeeff`.
- **The service names `pop-3` and `x11-0` to `x11-7`** (#207).
- **`protochain N` without `ip` or `ip6`** (#189), which is
  `ip protochain N or ip6 protochain N`, as in libpcap.
- **The 29 `icmp6-*` type constants** (#175), such as `icmp6-echo` and
  `icmp6-neighborsolicit`, can be used wherever a number can.
- **Keywords for link-layer protocols** (#176), as in libpcap: `stp`, `ipx`,
  `netbeui`, `atalk`, `aarp`, `decnet`, `lat`, `sca`, `moprc`, `mopdl`, `iso`,
  `clnp`, `esis`, `isis` and `llc`. Also `iso proto`, `carp` (IP protocol 112,
  like `vrrp`), `link` as another word for `ether`, and the names
  `ether proto` lacked, such as `\ipx` and `\stp`. Unlike in libpcap 1.10.3,
  `isis`, `esis` and `clnp` also work on `LinkType::LinuxSll`. As `isis` is now a
  keyword, `proto isis` needs a backslash, as in libpcap: `proto \isis`.
- **LLC types, DECnet addresses and IS-IS PDU types** (#297), as in libpcap:
  `llc rr`, `llc u` and the like; `decnet host 10.1`, also with `src` and `dst`;
  `isis proto N`, `l1`, `l2`, `iih`, `lsp`, `snp`, `csnp` and `psnp`. Unlike in
  libpcap 1.10.3, the IS-IS ones also work on `LinkType::LinuxSll`, and a DECnet
  address out of range is an error.
- **`ppp`, `slip`, `fddi`, `tr` and `wlan`** (#197) are other words for `ether`,
  like `link`: `ppp[0] = 1`, `wlan host 00:11:22:33:44:55`.
- **`vlan (5)`, `mpls (5)`, `pppoes (5)`, `length` and `byte 0 = 1`** (#307), as
  in libpcap. `length` is another word for `len`, and `byte N op M` tests
  `ether[N]` with `=`, `<`, `>`, `&` or `|`. Unlike in libpcap 1.10.5, which
  forgets to read the byte, `&` and `|` work.
- **`ifindex N`** (#307), the index of the network interface, and
  `ast::Primitive::Ifindex`. As it is in the metadata of a Linux socket, only
  `codegen::compile_linux_live` takes it.
- **`geneve` and `geneve N`** (#196), as in libpcap, for both targets and every
  link type, and `ast::Primitive::Geneve`. What follows it in the filter is about
  the packet inside: `geneve 100 and host 10.1.1.1`. For packets that are not
  Geneve it is about the packet itself, where libpcap reads uninitialised memory.
- **`ebpf::Insn::sub64_reg`**, next to `add64_reg`.
- **`LinkType::BsdLoopback`** (#315) for `DLT_NULL` captures: loopback on macOS and
  Npcap's loopback adapter on Windows. It works for either byte order and every
  system's number for IPv6.

### Changed

- **Breaking: `LinkType` is `#[non_exhaustive]`** (#315), so that adding a link type
  is no longer a breaking change. A `match` on it in another crate needs a `_` arm.
- **Breaking: primitives side by side are an error** (#179), as in libpcap. They
  meant `and`, so `port 80 port 443` and a forgotten `or` compiled to something
  else than intended. Write `host 10.0.0.1 and port 80`, not
  `host 10.0.0.1 port 80`. `tcp port 80` and `ip host 10.0.0.1` are one primitive
  and still work.
- **Breaking: the protocol before an address or port has to go with it** (#179),
  as in libpcap. `tcp host 10.0.0.1`, `icmp net 10.0.0.0/8`, `ip port 80` and the
  like now return a parse error; write `tcp and host 10.0.0.1`.
- **Parse errors quote the filter and give a byte offset** (#211):
  `expected 'and' or 'or', got 'foo' at offset 4` instead of
  `unexpected token Some(Ident("foo")) — trailing input`.
- **Parsing makes fewer allocations** (#98): names in a filter are no longer
  copied.
- **Divisors and shift counts are checked by their value** (#198), for `/`, `%`,
  `<<` and `>>`. `ip[8] / ip[0]`, `ip[0] / (0 + 2)` and `ip[0] >> (32 - 4)` now
  compile. libpcap rejects them, as it only looks at the first number written.
- **Breaking: `ip broadcast` needs a netmask** (#159), as in libpcap, and matches
  destinations whose host bits are all ones or all zeros. It matched only
  255.255.255.255, for which you can write `ip dst host 255.255.255.255`.
  Without a netmask it is now an `Err(CodegenError)`, and
  `ast::Primitive::IpBroadcast` has a `netmask` field.
- **Breaking: `ast::Primitive::ByteAccess` is now `Primitive::Relation`** (#169),
  which compares two `ast::Arith` expressions, held in postfix order.
  `ast::ByteAccess` and `ast::CmpRhs` are gone, and `ByteLoad` is one term of an
  `Arith`. `Primitive::Len` is still what `len > 100`, `less` and `greater`
  parse to.
- **Breaking: the numbers in `portrange 010-020` are decimal** (#207), as in
  libpcap: ports 10 to 20, not 8 to 16. `port 010` and `portrange 010` are still
  port 8.
- `x & mask != 0` and `x & mask = 0` compile to one `jset`, as in libpcap,
  instead of `and` and `jeq`.
- The VM gives 0 for a shift by an X over 31, as libpcap's `bpf_filter` does,
  instead of using its low 5 bits.
- **`src` and `dst` after `ether` need a MAC address** (#180). The direction was
  dropped before anything else, so `ether src broadcast` tested the destination
  address. This is a **breaking change**: `ether src broadcast`,
  `ether dst multicast`, `ether src proto 0x800` and the like now return a parse
  error, as in libpcap. So do `ether ip`, `ether ip6`, `ether arp` and
  `ether rarp` (write `ether proto \ip`, or `ip`), and a MAC address right after
  `ether` (write `ether host 00:11:22:33:44:55`).
- **Breaking: primitives of the Ethernet header are rejected on
  `LinkType::LinuxSll`** (#181), for both targets and for `compile_linux_live`,
  as in libpcap: `ether host` / `src` / `dst`, `broadcast`, `multicast` (with or
  without `ether`), `vlan` and `mpls`. They read other fields of the cooked
  header, so they missed what they should match and `ether dst` could match
  anything. They are now an `Err(CodegenError)`; `pppoes and mpls` still works.
- **Breaking: every public `ast` enum is `#[non_exhaustive]`** (#218). `Dir`,
  `AddrType`, `Proto`, `AccessSize` and `Layer` were not, so a `match` on them
  outside the crate now needs a wildcard arm.
- **Documentation of what the kernel accepts.** Extended programs for filters on
  ports, transport-header fields or `len` need `CAP_PERFMON` to load (#216), and
  their length is not checked against the kernel's limits (#237).
  `to_le_bytes()` gives the kernel's layout on little-endian hosts only (#217).
- The entry for 0.2.0 no longer claims that `codegen` is private and that every
  `ast` type is `#[non_exhaustive]` (#218).

### Fixed

- **MAC addresses with too many digits are rejected** (#193), as in libpcap.
  `ether host aa:bb:cc:dd:ee:0ff` was read as `aa:bb:cc:dd:ee:ff`.
- **An empty or whitespace-only filter matches every packet** (#168), as in
  libpcap. It was a parse error.
- **Breaking: `len & 1` is a parse error** (#169, #206), as in libpcap. It was
  read as `len & 1 != 0`.
- **`ip protochain N` and `ip6 protochain N` follow the headers** (#163), for
  both targets. They were the same as `ip proto N` and `ip6 proto N`, so they
  missed a protocol behind an authentication header (AH) or an IPv6 hop-by-hop,
  routing or destination options header. They look past up to 8 headers. Unlike
  libpcap 1.10.3, they also find what comes later than the header after an AH,
  or after a fragment header whose reserved byte is not 0.
- **`ether[...]` compiles on `LinkType::RawIp` for classic BPF** (#177), counting
  from the start of the IP header, as in libpcap and the eBPF target.
- **A named offset can be followed directly by a size** (#166).
  `tcp[tcpflags:1]` and `icmp[icmptype:1]` were rejected because the lexer
  took the `:` as part of the name.
- **`ip multicast` matches every destination from 224.0.0.0 up** (#184), as in
  libpcap. It missed 240.0.0.0/4 and 255.255.255.255.
- **`ether proto N` looks into the 802.2 LLC header** (#160), as in libpcap. A
  number up to 1500 is the DSAP of an LLC frame, so `ether proto 0x42` matches
  spanning tree; it was compared with the type/length field, which is a length
  there. 0xe0 (IPX), 0x809b (AppleTalk) and 0x80f3 (AARP) are also looked for in
  a SNAP header.
- **Docs: the README covers the essentials**, and the details moved to
  `docs/filter-syntax.md`, `docs/usage.md` and `docs/libpcap-differences.md`.

## [0.3.0] - 2026-12-27

### Fixed

- **`Program` Display prints `ja` targets as absolute instruction indices**
  (#215). Unconditional jump targets were printed as the raw relative offset
  while conditional jumps used absolute indices, so disassembly mixed the two.
  Standalone `Insn` Display still prints the raw offset.
- **Reversed `portrange` bounds are swapped like libpcap** (#153).
  `portrange 100-50` was stored as written and compiled to a never-matching
  program; libpcap treats it as `portrange 50-100`. Bounds are now swapped
  for every `portrange` spelling and for a hand-built `PortRange`.
- **Form feed (0x0C) is no longer treated as whitespace** (#209). The lexer
  used `u8::is_ascii_whitespace()`, which includes form feed while libpcap's
  scanner skips only space, tab, CR and LF. Filters containing 0x0C now return
  `Err(LexError)` instead of compiling.
- **Constant shifts above 31 bits are rejected** (#205), in byte-access
  operations (`ip[0] << 32`) and offsets (`ip[1 << 32]`), with libpcap's
  `shift by more than 31 bits`. BPF verifiers reject such programs.
- **`mpls` matches only EtherType 0x8847** (#185). `mpls` and `mpls <label>` no
  longer match MPLS multicast (0x8848), as in libpcap 1.10.3.
- **`and` / `or` precedence now matches libpcap** (#128). The parser gave `and`
  higher precedence than `or`; libpcap (`%left OR AND`, pcap-filter(7)) gives
  `and`, `or` and juxtaposition *equal* precedence, left-associative. This is a
  **behaviour change** for unparenthesised filters where an `or` is followed
  later by an `and`: `port 22 or port 80 and host 10.0.0.1` is now
  `(port 22 or port 80) and host 10.0.0.1` (previously
  `port 22 or (port 80 and host 10.0.0.1)`), in both the cBPF and eBPF
  backends. `a and b or c` and `not` binding are unchanged. Add parentheses
  to keep the old grouping.
- **eBPF backend**: 16- and 32-bit packet fields were loaded with a plain
  `LDX MEM` and compared in host byte order against network-order constants, so
  on little-endian hosts (x86_64, arm64) nearly every filter (`tcp`, `ip`,
  `host`, `port`, `vlan`, `ip[2:2] = 40`, ...) never matched. Every multi-byte
  packet load is now followed by `BPF_END` (`be16` / `be32`), which makes the
  program correct on both endiannesses and keeps ordered comparisons and
  arithmetic working. (#129)
- **Parser no longer panics on overflowing byte-access offsets** (#134).
  `ip[(1<<63)/-1]` (`i64::MIN / -1`) aborted `compile()` / `parse()` with
  "attempt to divide with overflow", and `ip[1<<63]` was silently compiled as
  `ip[0]`. Both now return `Err(ParseError)`. Offsets fold in unsigned 32-bit
  arithmetic (#186, below).
- **Parser no longer overflows the stack on deeply nested byte-access
  offsets** (#135). `(` and unary `-` inside `[...]` (`ip[((((...1))))]`,
  `ip[-----...1]`) recursed without a limit, so a few KB of filter text
  aborted the process with an uncatchable stack overflow. Offsets are now
  parsed without recursion and may nest up to 9995 levels, about what libpcap
  accepts; past that, `Err(ParseError)`.
- **No stack overflow on long `and` / `or` / `not` chains** (#149).
  `a or b or ...`, `a and b and ...` and `!!!...x` build an AST one level
  deep per term, and dropping it, emitting cBPF or eBPF, and (for `!`)
  parsing it recursed per term: a few hundred terms aborted a debug build on
  a 1 MiB stack, a few thousand a release build. The parser, both code
  generators and `Drop for ast::Expr` are now iterative, so `compile()` and
  `parse()` return `Ok` or `Err` at any chain length (a 1000-host
  `host a or host b ...` list compiles for `Target::Extended`, as in libpcap).
  Generated code is unchanged. `ast::Expr` now implements `Drop`, so its
  fields can no longer be moved out by destructuring a value (match on a
  reference instead).
- **Up to 9995 nested parentheses are accepted, as in libpcap** (#199). The
  parser rejected 128 or more nested parentheses (with a message that said
  "max 128 levels"), and the old limit itself could overflow a 256 KiB stack
  in a debug build. Parentheses are now parsed with an explicit stack instead
  of recursion, and the limit matches libpcap 1.10.3, which accepts 9995
  around a primitive and rejects 9996; past it, `Err(ParseError)` names the
  limit.
- **Compile time is linear in the length of `and` / `or` / `not` chains**
  (#202). Several codegen steps re-walked or re-copied everything before
  them: cBPF recomputed guard sets at every `or` and rescanned for a leading
  `vlan` at every `and`, both backends copied the accumulated failure list at
  every `and`, and jump threading chased every `ja` trampoline chain to its
  end. A 32000-term `tcp or ...` took 8.6 s (release) and a 32000-term
  `tcp and ...` 2.4 s; they now take about 18 ms and 9 ms, and
  `optimizer::optimize` on 64004 chained `ja`s about 1 ms instead of 1.5 s.
  Generated code is unchanged.
- **`ast::Expr` clones, compares and debug-prints long chains without
  overflowing the stack** (#229). The derived `Clone`, `PartialEq` and `Debug`
  recursed once per tree level, so `expr.clone()`, `expr == other` or
  `{:?}` on a parsed 1,000-term `or` chain aborted a 256 KiB stack and
  100,000 terms a 2 MiB one. `Clone` and `==` now use an explicit stack and
  behave exactly as before at any depth. `Debug` output is unchanged (`{:?}`
  and `{:#?}`) for trees up to 128 levels deep; anything nested deeper is
  printed as `..`, so a million-term chain formats to a short string.
- **`ast::IpNet::from_prefix` no longer panics or wraps for a prefix length
  above 32** (#187). `from_prefix(addr, 33)` (or 64, 255, ...) panicked with
  "attempt to subtract with overflow" in debug builds and returned a wrong
  mask in release builds (33 gave `0x80000000`), which `compile()` accepted
  silently. The signature is unchanged, so out-of-range lengths are now
  **clamped to /32** (mask `0xffff_ffff`) and documented as such; 0-32 are
  unchanged. `net 10.0.0.0/33` in a filter string is still a parse error, as
  in libpcap 1.10.3.
- **`vm::run` no longer hangs on 32-bit targets for a `ja` with a huge `k`**
  (#188). The jump target was computed with `wrapping_add`, so on i686 /
  armv7 / wasm32 `ja 0xFFFFFFFF` jumped to itself and `[ld #1, ja 0xFFFFFFFE,
  ret]` looped back to the start, and the call never returned (64-bit targets
  returned `false`). A target that overflows `usize`, or lies past the end of
  the program, now makes the VM return `false` on every pointer width.
  Programs from `compile()` are unaffected.
- **The VM returns `false` for malformed cBPF opcodes instead of running them
  as valid ones** (#201). `vm::run` / `Program::matches` documented `false`
  for an invalid instruction but decoded opcodes by masking bit fields, so
  `RET|X` (`0x0e`) returned `k`, MISC `0xff` ran as `txa`, `LD|H|LEN`,
  `LD|B|IMM`, `ST` with stray bits, `NEG|X` and `LDX|H|IMM` all executed, and
  `matches` returned `true`. Only exact cBPF opcodes now run, as in libpcap's
  `bpf_filter()` (which `abort()`s on the others) and the kernel's
  `bpf_check_classic()` (`EINVAL`). `Display` for `Insn` / `Program` prints an
  unknown opcode as `.word    0x000e  ; invalid opcode` instead of an ordinary
  mnemonic. Programs from `compile()` are unaffected.
- **`compile(.., Target::Classic)` no longer returns programs over
  `BPF_MAXINSNS`** (#203). A long straight-line filter (`ip[0]+1+1+...`, 4200
  terms, 4204 instructions) compiled to `Ok`, and the kernel then rejected it
  with an opaque `EINVAL` from `setsockopt(SO_ATTACH_FILTER)`, which accepts
  at most 4096 instructions. `compile` (and `codegen::compile`) now returns
  `Err(CodegenError)` ("filter expression is too complex: ...") for a classic
  program longer than 4096 instructions; exactly 4096 still compiles.
  libpcap 1.10.3 returns the oversized program from `pcap_compile` and only
  fails at `pcap_setfilter`, so this is a deliberate, earlier failure.
  `Target::Extended` is unaffected. The limit is exported as the new
  `pktbaffle::bpf::BPF_MAXINSNS` constant and documented in the README and the
  `compile` / `Target::Classic` rustdoc.
- **eBPF programs longer than 32K instructions now compile** (#200). Every
  success/failure edge jumped straight to an epilogue at the end of the
  program, and a jump offset is an `i16`, so a `host ... or host ...` list of
  about 2000 terms failed with "filter expression is too complex: eBPF jump
  offset overflow" (as did 2000 `tcp port N` or 1000 IPv6 `host` terms, and
  the same lists inside `and` / `not`). The
  generator now adds `ja` relays where a jump does not fit, so 3000 `host`
  terms (57K instructions) or more compile and match like a 50-term list.
  (The classic-BPF 255-offset limit is separate, #151.)
- **Integer literals follow C syntax, as in libpcap** (#157). A leading `0`
  now makes a literal octal: `tcp port 010` is port 8, `ip[010]` is `ip[8]`,
  `ip proto 017` is protocol 15, `vlan 010` is VLAN 8, `ether proto 0100` is
  0x40, `len = 0100` is 64 and `net 10.0.0.0/010` is a /8 (all were read as
  decimal, so they compiled but matched different packets). A leading-zero
  literal with an 8 or 9 (`tcp port 08`, `ether proto 0800`, `vlan 08`) is now
  an error, as in libpcap ("number 08 contains non-octal digit"); write
  `0x0800`. `0` and `00` are still 0, and `/0x8` is now accepted as a prefix
  length (it was rejected). **Behaviour change** for filters that relied on
  zero-padded numbers being decimal. A literal over 32 bits is rejected at
  lex time with a `ParseError` naming it (as libpcap's "overflows 32 bits");
  a malformed number (`0x`, `12abc`) now reports the same way instead of as
  an `unexpected character` `LexError` (#210 tracks the rest of the
  diagnostics).
- **Dotted IPv4 literals accept zero-padded octets** (#191). `host 010.1.2.3`,
  `host 1.2.3.04`, `host 192.168.001.001`, `net 010.0.0.0/8` and
  `net 10.0.0.0 mask 255.255.255.000` failed with `unexpected character` at
  the start of the token (the 1-3 octet forms already worked). Each octet is
  decimal with leading zeros allowed, as in libpcap (`010` is 10, not octal),
  for any number of octets. A bad octet (`10.256.0.1`, `1.2.3.4.5`) is now a
  `ParseError` naming the literal ("invalid IPv4 address '10.256.0.1' at
  offset 5") instead of a `LexError` quoting its first digit.
- **`/` before a prefix length is an ordinary token, so spacing, hex and
  `::` networks work** (#194, #173). The lexer glued `/<decimal digits>` onto
  a preceding IPv4 or IPv6 literal, except after an address starting with
  `::`, and the parser took any number after an address as the prefix. Now
  `/` is always lexed on its own and `parse_net` reads `/` followed by an
  ordinary integer. Accepted, as in libpcap: `net 10.0.0.0 / 8`,
  `net 10.0.0.0 /8`, `net 10.0.0.0/ 8`, `net 10.0.0.0/0x8`,
  `net 2001:db8:: /32`, and every network written with a leading `::`
  (`net ::/0`, `net ::1/128`, `net ::ffff:0:0/96`, `ip6 net ::/32`,
  `src net ::1/128`; these failed with "IPv6 net requires a CIDR prefix
  length"). `host ::1/128` is accepted as a /128 (any other length after
  `host`, or an IPv4 `host x/len`, is an error, as in libpcap). **Behaviour
  change:** a number with no `/` after an address, which was read as a
  prefix length (`net 10.0.0.0 8`, `net 10 8`, `src net 192.168.1.0 24 and
  port 80`), and `net 10 mask 255.0.0.0`, are now errors (libpcap: syntax
  error). A missing or non-numeric length (`net 10.0.0.0/`) is a
  `ParseError` instead of a `LexError` with a misleading offset.
- **Errors for malformed numbers and prefix lengths point at the problem**
  (#210). `net 10.0.0.0/` and `net 10.0.0.0/abc` reported
  `unexpected character '/' at offset 13` (one past the `/`, and past the end
  of the input for a trailing `/`); `port 12abc`, `host 10.0.0.256`,
  `ip[0x]=1` and `port 99999999999999999999` reported their first digit (or a
  hard-coded `'0'`) as "unexpected". With #157, #191 and #194 these are now a
  `ParseError` naming the literal and its offset ("invalid number '12abc' at
  offset 5", "invalid IPv4 address '10.0.0.256' at offset 5", "expected a
  prefix length after '/' at offset 12"), and every remaining `LexError`
  satisfies `filter[offset..].starts_with(ch)`. A literal over 32 bits is the
  same kind of error whether it fits in 64 bits (`greater 4294967296`) or not.
  Code matching `Error::LexError` for these inputs must also match
  `Error::ParseError`; the rejected set is unchanged.
- **A bare integer is an IPv4 host or net** (#190). `host 10` and
  `net 256` were rejected, and `net 0` was a /8. Now, as in libpcap, `host N`
  (also `src host`, `dst host`, `src N`, `ip host`, `host 0x0a000001`) is the
  exact address N (`host 10` is 0.0.0.10), and `net N` shifts N and an
  all-ones mask left a byte at a time until the top byte is non-zero:
  `net 256` is 1.0.0.0/16, `net 300` 1.44.0.0/16, `net 65536` 1.0.0.0/24,
  `net 16777216` 1.0.0.0/32. `net 1` to `net 255` are still /8.
  **Behaviour change:** `net 0` is now 0.0.0.0/32 (an exact address, as in
  libpcap) instead of 0.0.0.0/8. Values above 32 bits are still rejected.
- **Dotted IPv4 `host` / `net` take their mask from the octets written, as
  libpcap** (#158). The lexer zero-padded `10.0` and `10.0.0` and forgot how
  many octets there were, so `net` guessed the prefix from trailing zero
  octets (`net 10.0.0.0` was /8, `net 192.168.1.0` /24, `net 10.0` /8) and
  `host 10.1` was the exact host 10.1.0.0. Now the mask is 8 bits per octet
  written: `net 10.0.0.0` and `net 192.168.1.0` match only that address,
  `net 10.0` is /16, `net 10.0.0` and `net 10.1.0` are /24, and `host 10.1` /
  `host 10.1.2` match the /16 / /24 they start. `net 10`, `net 192.168`,
  `net 10.0.1` and explicit `/len` or `mask` are unchanged. **Behaviour
  change:** filters that relied on `net a.b.c.0` meaning the whole /24 (or
  `a.0.0.0` the /8) now match one address; write the prefix. A bare short
  address with no `host` or `net` (`10.1`) is now an error instead of the
  host 10.1.0.0.
- **IPv6 literals that start with a digit accept an embedded IPv4 tail**
  (#192). `host 64:ff9b::192.0.2.1` (NAT64), `host 2001:db8::1.2.3.4`,
  `host 1:2:3:4:5:6:1.2.3.4` and `host 1::1.2.3.4` failed with
  `unexpected character '.'`, although the same forms starting with a letter
  or `::` (`fe80::1.2.3.4`, `::ffff:1.2.3.4`) and the hex spelling
  (`64:ff9b::c000:201`) worked. They now compile to the same program as the
  hex spelling.
- **IPv6 `net <addr>` without a prefix length is a /128** (#174). `net ::1`,
  `net 2001:db8::1`, `net 2001:db8::`, `ip6 net ::1`, `src net fe80::1` and
  `dst net fe80::1` were rejected with "IPv6 net requires a CIDR prefix
  length"; libpcap accepts them and matches exactly like `host <addr>` (and
  like IPv4 `net 10.1.2.3`, which was already accepted). `net X/len` is
  unchanged and `net ::1/129` is still an error.
- **`net` with bits set outside the prefix or mask is an error** (#208).
  `net 192.168.1.5/24`, `net 10.1.0.1/24`, `net 10.1.2/16`,
  `net 10.1.2.0 mask 255.255.0.0`, `net 10.0.0.0 mask 0.0.0.0`,
  `net 10.0.0.0/0`, `net 2001:db8::1/32`, `net fe80::1/10` and
  `net 2001:db8::/0` compiled by silently ANDing the address with the mask
  (`net 192.168.1.5/24` became the whole /24, `net 10.0.0.0/0` every IPv4
  packet); libpcap fails with `non-network bits set in "..."`, and so do we
  now. Write the network address (`net 192.168.1.0/24`) or `net 0.0.0.0/0` /
  `net ::/0` for match-all. Nets whose address fits the mask (`net 10.1/24`,
  `net 10.0.0.0 mask 255.0.255.0`, `net fe80::/10`) are unchanged.
- **eBPF relays are added only where a jump needs one** (follow-up to #200).
  Programs whose jumps all fit (including 16K-32K instruction ones, which
  used to carry relays) have none, and a single primitive of over 32767
  instructions now compiles instead of returning `CodegenError`.
- **`tcp`, `udp`, `sctp`, `esp`, `ah`, `pim` and `proto N` match IPv6 as well
  as IPv4** (#130). This is a **behaviour change**: in classic BPF they matched
  IPv4 only and `ip6 and tcp` matched nothing; in eBPF that was so for `esp`,
  `ah`, `pim` and `proto N`. Write `ip and tcp` / `ip proto N` for IPv4 only;
  `icmp`, `igmp`, `vrrp`, `igrp` and `ip proto N` are unchanged. As in libpcap,
  one IPv6 fragment header is looked through, now also by `icmp6` and
  `ip6 proto N` (#164). On `LinkType::RawIp` the IP version nibble is checked,
  in both backends: `ip` no longer matches IPv6, IPv4 filters such as
  `src host 1.2.3.4` no longer read IPv6 headers, `ip6` filters compile, and
  `port N` matches IPv6. The parser returns the new `Primitive::AnyIpProto` for
  `proto N`, `esp`, `ah` and `pim`; `Proto::Num` keeps its IPv4-only meaning.
- **Long classic BPF filters no longer fail with "too complex"** (#151). A
  conditional jump in classic BPF reaches 255 instructions, and any jump past
  that, measured before optimisation, was an error: 52 OR-ed hosts, 8 IPv6
  hosts, 49 ports or 255 repeats of `tcp or`. Far targets now go through a
  `ja`, as in libpcap 1.10.3, so the only limit left is the kernel's 4096
  instructions (`BPF_MAXINSNS`): about 1019 hosts, 1016 ports or 127 IPv6
  hosts on Ethernet. Programs that already compiled are unchanged, except that
  some with long `!` chains or `not` lists lose a few leftover `ja`s.
- **Byte accesses check that their header is there** (#131), in both backends,
  as in libpcap. This is a **behaviour change**: `tcp[13] & 2 != 0` also
  matched UDP, ARP, IPv6 and later fragments whose bytes happened to fit. `ip[...]`
  now requires IPv4 and `ip6[...]` IPv6; `tcp[...]`, `udp[...]` and `icmp[...]`
  require IPv4, that protocol and not a later fragment. They parse as those
  checks `and` the `Primitive::ByteAccess`.
- **eBPF programs match exactly what the classic ones do.** `Target::Extended`
  now translates the optimised classic program instead of generating its own
  code, which also makes programs about 30% smaller. This is a **behaviour
  change** where the eBPF backend was wrong:
  - constants of `0x80000000` and up work (`host 192.168.1.1`,
    `net 192.168.0.0/16`, `ip multicast`, `ether broadcast`; #132). Tests
    against them use `BPF_JMP32`, which needs Linux 5.1;
  - `vlan 100 and tcp port 443` looks behind the VLAN tag (#133);
  - ports are not read from later IPv4 fragments (#148);
  - a packet too short for the filter is dropped, also under `not` and `or`
    (#156), and `src port N` no longer needs the destination port to be there;
  - comparing two packet fields (`tcp[0:2] > tcp[2:2]`) compiles (#172);
  - offsets from 32768 read the right byte, and those past 65535, which the
    kernel cannot address, are a `CodegenError` (#162).
- **`mpls <label>` checks the label of unicast MPLS packets in classic BPF**
  (#147). It accepted any label for EtherType 0x8847.
- **`not` negates a whole qualified primitive** (#136). A protocol name and the
  `src`, `dst`, `host`, `net`, `port` or `portrange` after it are now one
  primitive, as in libpcap. This is a **behaviour change**:
  `not ip host 10.0.0.1` was `(not ip) and host 10.0.0.1`, which never matches,
  and `not tcp dst port 80` was `(not tcp) and dst port 80`. `tcp dst port 80`
  now parses as one `Primitive::Port` with its `proto` set, like `tcp port 80`,
  not as `Proto and Port`. This also fixes `sctp src|dst port N` and `sctp
  src|dst portrange A-B`, which never matched.
- **Protocol keywords are rejected after a direction qualifier** (#204).
  `dst tcp port 80`, `src and dst tcp port 80`, `dst udp port 53` and
  `src sctp port 80` now return `Err(ParseError)`, matching libpcap 1.10.3;
  use the `proto dir type` order (`tcp dst port 80`).
- **`dst or src` / `dst and src` direction qualifiers are accepted** (#195).
  The parser now accepts both qualifier orders like libpcap and rejects the
  dangling forms `src and host ...` and `src or port ...`, which it previously
  treated as plain `src`.
- **Out-of-range `vlan`, `mpls`, `proto` and `ether proto` numbers are rejected**
  (#161). The parser narrowed these numbers with unchecked casts, so
  `vlan 65636` became `vlan 100` and `proto 262` became `proto 6`. Values above
  the field maximum now return a parse error, for `proto N` as for `ip proto N`.
- **Long lists of ports or IPv4 hosts load each field once, not per term**
  (#265). Linux expands each packet load to 9-19 instructions and charges them
  to the socket, so `SO_ATTACH_FILTER` failed with `ENOMEM` from 25
  `not port N` terms. Repeated loads are now removed or read from scratch
  memory (`M[0]` to `M[2]`), and `not a and not b` shares its guards like
  `not (a or b)`. Lists of 250 `port`, `not port`, `tcp dst port`, `host` or
  `not host` terms attach with the default `net.core.optmem_max` of Linux 6.6.
  Verdicts are unchanged. `src and dst` terms, IPv6 addresses and lists mixing
  hosts and ports, or `tcp port` and `udp port`, still load fields per term.
- **`==` is accepted** as a spelling of `=`, as in libpcap (`len == 60`, `ip[9]
  == 6`, `tcp[13] == 2`) (#150).
- **Docs: eBPF output is XDP-only.** README and rustdoc no longer claim TC or
  cgroup support (#183).
- **Docs: `less N` is `len <= N` and `greater N` is `len >= N`** (#213).
- **`vlan`, `mpls` and `pppoes` shift everything written after them** (#138,
  #139, #142), as in libpcap 1.10.3, whether joined by `and`, `or` or `not`.
  Only a leading `vlan` did, and only for its own `and`. `mpls and ip`, `pppoes
  and tcp`, `ether src M and vlan and ip` and `port 80 or (vlan and port 80)`
  never matched the encapsulated packets; `vlan and vlan` accepted a single
  tag. Label stacks (`mpls 100 and mpls 200`), PPP protocol numbers and mixes
  such as `vlan and pppoes and ip` work on both targets. This is a **behaviour
  change** where something follows `vlan` in an `or` or after `not`: `vlan 100
  or vlan 200` looks for 200 in a second tag, and `not vlan and ip` no longer
  matches untagged IPv4 (write `ip and not vlan`). See the README's "VLAN and
  MPLS" section.
- **Impossible encapsulations are a `CodegenError`** (#142): `mpls and vlan`,
  `mpls and arp`, `pppoes and vlan`, `pppoes and ether host ...`. They compiled
  to programs that never match.
- **`vlan` also matches EtherTypes 0x88a8 (802.1ad) and 0x9100** (#155), as in
  libpcap.
- **Byte-access arithmetic follows libpcap's operator precedence** (#141)
  instead of running left to right. This is a **behaviour change**: `ip[0] &
  0xf << 2` is `ip[0] & (0xf << 2)`. As in libpcap, `^` and `%` take everything
  to their right as their operand.
- **`arp[]`, `rarp[]`, `igmp[]`, `sctp[]`, `pim[]`, `vrrp[]` and `igrp[]` read
  that protocol's header** (#145). They used to parse as `<proto> and ether[]`.
  `ah[]`, `esp[]` and `[N]` without a protocol, which did the same, are now a
  `ParseError`.
- **`icmp6[]` reads the ICMPv6 header** (#146). It used the IPv4 header length
  and never reached it.
- **Constant byte-access offsets fold in unsigned 32-bit arithmetic** (#186),
  as in libpcap: `ip[0 - 1]` is the byte before the IP header, and `ip[16 + ((0
  - 1) >> 28)]` is `ip[31]`. The interpreter fails an indirect load whose
  offset wraps past 32 bits.
- **Addresses and numbers inherit the qualifiers before them** (#137). In `src
  host A or B`, B was matched as source *or* destination, and `port 80 or 443`,
  `net 10.0.0.0/8 or 192.168.0.0/16` and `ether src A or B` were syntax errors.
  As in libpcap, an address or number after `and`, `or` or `not` now takes the
  protocol, direction and type of the primitive before it. **Behaviour
  change**: one with nothing to inherit (`10.0.0.1`, `tcp or 10.0.0.1`) is a
  `ParseError`; write `host 10.0.0.1`.
- **IPv4 `host` and `net` also match ARP and RARP** (#140, #158, #190), by
  sender (`src`) and target (`dst`) address, as in libpcap. `arp host X`, `rarp
  net N` and the like, which never matched, now work. **Behaviour change**: use
  `ip host X` for IPv4 only. `ip net` also makes long `net` lists about half as
  long.
- **`net 0.0.0.0/0` matches ARP, RARP and truncated IPv4 packets** (#208). An
  all-zero mask no longer reads the address.
- **Filters that no packet can match are an error** (#137). `src host A and B`
  or `tcp and udp` return a `CodegenError`, "expression rejects all packets",
  as in libpcap. On `RawIp`, `arp` in a larger filter is false instead of an
  error.
- **`port` and `portrange` without a protocol also match SCTP** (#154), over
  IPv4 and IPv6, as in libpcap. This is a **behaviour change**: they matched TCP
  and UDP only, and `not port 80` matched SCTP port 80. `sctp and port 80`,
  which never matched, now does. Write `(tcp or udp) and port 80` for the old
  meaning.
- **Docs: `ether multicast` works** (#212). The README said it always accepts.
- **Docs: the README's disassembly and AST samples are real output** (#214), and
  a test keeps them so.
- **Docs: `LinkType::LinuxSll` is SLL v1 only** (#182). The rustdoc claimed SLL2.

### Added

- `ebpf::Insn::be16` / `Insn::be32` constructors and the `BPF_END`, `BPF_TO_LE`
  and `BPF_TO_BE` opcode constants.
- Execution-based tests for the eBPF backend: a test-only reference interpreter
  (selectable host endianness) and a parity table checking eBPF verdicts
  against the cBPF VM. No change to the crate's dependencies. (#219)
- **Parenthesised lists after a qualifier** (#167): `host (A or B)`, `tcp dst
  port (80 or 443)`, `ip proto (6 or 17)`, `host (not A)`. `portrange` also
  accepts a single port.
- **Parentheses and constant expressions on both sides of a byte-access
  comparison** (#141): `(tcp[12] & 0xf0) >> 2 = 20`, `tcp[tcpflags] &
  (tcp-syn|tcp-ack) = tcp-syn`.
- **`codegen::compile_linux_live`**, for filters attached to a Linux
  `AF_PACKET` socket: `vlan` also finds the tag that the kernel moved to the
  packet metadata (#143), and `inbound` and `outbound` work (#178). The
  disassembly names those loads `[type]`, `[vlanp]` and `[vlan_tci]`.
- **`inbound` and `outbound` on `LinkType::LinuxSll`**, for both targets
  (#178). For other link types the error names `compile_linux_live`.

## [0.2.0] - 2026-07-30

### Changed (breaking)

- The internal modules `lexer` and `parser` are now sealed — they are no longer
  accessible from outside the crate. `codegen`, `ebpf_codegen` and `optimizer`
  are still public.
- The `ast` types `Primitive`, `Expr`, `ArithOp`, `CmpOp`, `CmpRhs` and
  `ByteAccess` are now marked `#[non_exhaustive]`. Match arms must include a
  wildcard to remain forward-compatible. The other `ast` types are not marked.

### Added

- **IPv6 network prefix filters** — `net 2001:db8::/32` and similar CIDR
  expressions now compile correctly.
- **`ip protochain` / `ip6 protochain`** — accepted, but only as `ip proto` /
  `ip6 proto`: no header chain is followed until #163.
- **Named protocol keywords after `ip proto` / `ip6 proto`** — e.g.
  `ip proto tcp` in addition to numeric values.
- **Arithmetic and bitwise operators in byte-access expressions** —
  `tcp[0] & 0xf0 = 0x60`, `ip[2:2] + 20 > 40`, etc.
- **Arithmetic expressions in byte-access offset positions** —
  `ip[ip[0]&0xf*4]` and similar computed offsets.
- **`expr`-vs-`expr` byte-access comparisons** — compare two byte-access
  sub-expressions directly.
- **Raw link-layer byte access without `ether` prefix** — `link[0:6]` as an
  alias for `ether[0:6]`.
- **Leading-`::` IPv6 addresses in the lexer** — `::1`, `::ffff:192.0.2.1`,
  and `::` now lex correctly.
- **Classful network shorthand** — `net 10` expands to `net 10.0.0.0/8` as
  libpcap does.
- **`pppoes` with optional session ID** — `pppoes 100` is now accepted.
- **`ether proto` named keywords** — e.g. `ether proto ip` in addition to hex
  literals.
- **VLAN inner-protocol filter** — `vlan and ip` correctly shifts
  ethertype/proto load offsets.

### Fixed

- Parser stack overflow triggered by deeply nested expressions (found via
  fuzzing).
- `parse_net` integer overflow on malformed CIDR input (found via fuzzing).
- Negative byte-access offsets are now rejected at parse time rather than
  panicking.
- VLAN inner-protocol codegen: ethertype and protocol load offsets are now
  shifted correctly.
- Lexer misidentifying all-zero IPv6 segments as a MAC address.
- Digit-first IPv6 address lexing regression introduced in 0.1.
- **`vm` interpreter**: out-of-range `M[]` scratch accesses now abort the
  program (drop the packet) instead of silently reading 0 / no-opping the
  store, matching the existing behavior for out-of-range packet loads.
  Sized-load offset arithmetic is now guarded with `checked_add` so a crafted
  offset can't overflow.

### Performance

- **cBPF codegen optimiser** — path-fact guard elision, OR guard hoisting,
  and peephole passes reduce average instruction count.
- **VM dispatch** — instruction dispatch (class, ALU op, JMP op, sized-load
  size) now goes through `match` statements instead of if/else-if chains,
  letting the compiler lower it to a jump table on the interpreter's hot
  path.

## [0.1.0] - initial release

First public release of `pktbaffle` (cBPF/eBPF compiler).
