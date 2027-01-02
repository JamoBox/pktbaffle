# Using pktbaffle

How to use the library. For the filters themselves, see [Filter expression language](filter-syntax.md).

- [Compilation targets](#compilation-targets)
  - [Classic BPF (`Target::Classic`)](#classic-bpf-targetclassic)
  - [Extended BPF (`Target::Extended`)](#extended-bpf-targetextended)
- [Link types](#link-types)
- [Working with the output](#working-with-the-output)
  - [Disassembly](#disassembly)
  - [Instruction count and emptiness](#instruction-count-and-emptiness)
  - [Serialising to bytes](#serialising-to-bytes)
  - [Accessing the instruction slice directly](#accessing-the-instruction-slice-directly)
  - [Building programs by hand](#building-programs-by-hand)
- [Software VM](#software-vm)
- [Parsing only](#parsing-only)
- [Error handling](#error-handling)
- [Limitations](#limitations)

## Compilation targets

### Classic BPF (`Target::Classic`)

Produces a `bpf::Program` — the original Berkeley Packet Filter format. This is the format required by:

- Linux `SO_ATTACH_FILTER` (raw sockets, `AF_PACKET`; a filter with `vlan`, `inbound`, `outbound` or `ifindex` needs [`compile_linux_live`](filter-syntax.md#vlan-and-mpls))
- macOS `/dev/bpf*` via `BIOCSETF`
- Windows Npcap via `pcap_setfilter`
- All `pcap_compile`-compatible APIs

The kernel accepts at most 4096 instructions (`BPF_MAXINSNS`, also exported as `pktbaffle::bpf::BPF_MAXINSNS`) and rejects a longer program at `SO_ATTACH_FILTER` with `EINVAL`. `compile` returns a `CodegenError` instead of a classic program over that length.

Linux also limits a filter by its size once expanded: about 1-2 instructions for most, but 9-19 for each load from the packet. Over `net.core.optmem_max`, `SO_ATTACH_FILTER` fails with `ENOMEM`, which `compile` cannot foresee. With the 20 KB default of Linux 6.6 the limit is about 2500 expanded instructions. A list of one kind of term (`port`, `tcp dst port`, `portrange`, `host` or `net`), or of its negations, loads each field once however long it is. These lists still load fields for each term, because a term can only rely on a load that every packet has gone through by then: `src and dst` terms, which read the destination only if the source matches; IPv6 addresses, for the same reason; and lists that mix hosts with ports, or `tcp port` with `udp port`, which check the protocol again for each term. Where ARP does not matter, write `ip host` or `ip net`: it halves a list, and 250 terms take about 1100 expanded instructions instead of 2100.

```rust
use pktbaffle::{compile, LinkType, Target};

let prog = compile("tcp port 443", LinkType::Ethernet, Target::Classic)?;
let cbpf = prog.as_classic().unwrap();

// Print disassembly
println!("{cbpf}");

// Get raw bytes for kernel attachment on a little-endian host
let bytes = cbpf.to_le_bytes(); // 8 bytes per instruction

// Count instructions
println!("{} instructions", cbpf.len());

// Iterate instructions
for insn in cbpf.instructions() {
    println!("code=0x{:04x} k=0x{:08x}", insn.code, insn.k);
}
```

### Extended BPF (`Target::Extended`)

Produces an `ebpf::Program` for the Linux XDP hook, and no other: it must be loaded as `BPF_PROG_TYPE_XDP`. It takes a `struct xdp_md` context (`data` at offset 0, `data_end` at offset 4) and returns `XDP_PASS` (2) for a match and `XDP_DROP` (1) otherwise, so attaching it as is drops every packet that does not match. The program is translated from the classic one for the same filter, so both targets match the same packets.

```rust
let prog = compile("tcp port 443", LinkType::Ethernet, Target::Extended)?;
let ebpf = prog.as_extended().unwrap();

// Raw bytes for loading via bpf(2) syscall or libbpf on a little-endian host
let bytes = ebpf.to_le_bytes(); // 8 bytes per instruction

for insn in ebpf.instructions() {
    println!(
        "code=0x{:02x} dst={} src={} off={} imm={}",
        insn.code, insn.dst(), insn.src(), insn.off, insn.imm
    );
}
```

**Capabilities.** Loading an XDP program takes `CAP_BPF` and `CAP_NET_ADMIN`. The verifier also wants `CAP_PERFMON` (or `CAP_SYS_ADMIN`, which root has) for filters that use the packet length or an offset known only at run time, and `bpf(2)` fails with `EACCES` without it:

| Filters | `CAP_PERFMON` | Examples |
|---------|:---:|---|
| Ports | needed | `port 80`, `tcp port 443`, `portrange 1-1024` |
| Fields after the IPv4 header, whose length varies | needed | `tcp[13] & 2 != 0`, `udp[0] = 1`, `icmp[0] = 8` |
| Packet length | needed | `len > 100`, `less 64`, `greater 64` |
| `protochain`, `geneve`, and offsets computed from the packet | needed | `ip protochain 6`, `geneve 100`, `ether[ether[0]] = 1` |
| Protocols, addresses, VLANs, and fields at a fixed offset | not needed | `tcp`, `ip`, `host 1.2.3.4`, `net 10.0.0.0/8`, `ether host aa:bb:cc:dd:ee:ff`, `vlan 100`, `ip[8] = 64`, `icmp6[0] = 128` |

**Program size.** `compile` does not check an extended program against the kernel's limits, so `bpf(2)` can still refuse a long one with `E2BIG`. The kernel takes at most 1,000,000 instructions (`ebpf.len()` gives the count), but the verifier usually gives up long before that, at 8192 branches left to follow: on Linux 6.18 it loads an `or` list of 4000 IPv4 hosts (about 16,000 instructions) and rejects one of 5000.

> **Byte order.** `LDX MEM` returns packet bytes in *host* byte order, so the generated program follows every 16- or 32-bit packet load with `BPF_END` (`be16` / `be32`) before comparing it with a network-order constant. The program therefore behaves the same on little- and big-endian hosts. Programs generated by pktbaffle 0.2.0 and earlier omitted the conversion and were non-functional on little-endian hosts (x86_64, arm64): multi-byte comparisons such as `tcp`, `ip`, `host` and `port` never matched. Regenerate them with a release that includes the fix.

**Choosing a target:**

| Use case | Target |
|----------|--------|
| Raw socket (`AF_PACKET`, `SOCK_RAW`) | `Classic` |
| `pcap` / Npcap / `/dev/bpf` | `Classic` |
| XDP (`BPF_PROG_TYPE_XDP`) | `Extended` |
| Userspace software filter | `Classic` + `vm` feature |

## Link types

The link type tells the compiler which layer-2 framing to expect. It determines the byte offsets used for IP, TCP, and other header fields.

| `LinkType`   | Framing | Layer-3 offset | When to use |
|--------------|---------|---------------|-------------|
| `Ethernet`   | Ethernet II (14-byte header) | 14 | `AF_PACKET` sockets, Ethernet NICs, most pcap files |
| `RawIp`      | No link-layer header | 0 | TUN interfaces, raw IP sockets, `DLT_RAW` captures (IPv4 and IPv6, told apart by the version nibble) |
| `LinuxSll`   | Linux cooked v1 (16-byte SLL header) | 16 | `any` pseudo-interface, captured as `DLT_LINUX_SLL` (`tcpdump -i any -y LINUX_SLL`) |
| `BsdLoopback` | BSD loopback (4-byte address family) | 4 | `DLT_NULL` captures: loopback and most tunnel interfaces on macOS, Npcap's loopback adapter on Windows (IPv4 and IPv6, told apart by the version nibble) |

```rust
// Ethernet NIC
compile("tcp port 80", LinkType::Ethernet, Target::Classic)?;

// TUN interface (no Ethernet header)
compile("tcp port 80", LinkType::RawIp, Target::Classic)?;

// "any" interface
compile("tcp port 80", LinkType::LinuxSll, Target::Classic)?;

// Loopback on macOS and Windows
compile("tcp port 80", LinkType::BsdLoopback, Target::Classic)?;
```

Not every primitive exists for every link type. These are a `CodegenError` where they are not supported, as in libpcap:

| Primitive | `Ethernet` | `RawIp` | `LinuxSll` | `BsdLoopback` |
|-----------|:---:|:---:|:---:|:---:|
| `ether host` / `src` / `dst`, `[ether] broadcast`, `[ether] multicast` | ✓ | | | |
| `vlan`, `mpls` | ✓ | | | |
| `llc`, `llc rr`, ... | ✓ | | | |
| `inbound`, `outbound` ([elsewhere live only](filter-syntax.md#packet-direction)) | | | ✓ | |
| `ifindex` ([live only](filter-syntax.md#network-interface)) | | | | |

`LinkType` is `#[non_exhaustive]`, as more may be added, so a `match` on it needs a `_` arm.

The 20-byte SLL2 header (`DLT_LINUX_SLL2`), which newer versions of `tcpdump` write for `-i any` by default, is not supported.

If the wrong link type is used, field offsets will be wrong and the filter will produce incorrect results — it will compile without error but match the wrong packets. Always match the link type to your actual capture source.

## Working with the output

### Disassembly

Classic BPF programs implement `Display`, producing a listing in the style of `tcpdump -d`. It is not identical: return values and arithmetic constants are in hexadecimal.

```rust
let prog = compile("tcp port 80", LinkType::Ethernet, Target::Classic)?;
print!("{}", prog.as_classic().unwrap());
```

The `dump_filter` example prints it from the command line; add `--ebpf` for the extended program:

```
$ cargo run --example dump_filter -- "tcp port 80"
Filter: "tcp port 80"  (18 instructions)  target=Classic
(000) ldh      [12]
(001) jeq      #0x86dd          jt 9     jf 2
(002) jeq      #0x800           jt 3     jf 17
(003) ldb      [23]
(004) jeq      #0x6             jt 5     jf 17
(005) ldh      [20]
(006) jset     #0x1fff          jt 17    jf 7
(007) ldxb     4*([14]&0xf)
(008) ja       12
(009) ldb      [20]
(010) jeq      #0x6             jt 11    jf 17
(011) ldx      #0x28
(012) ldh      [x + 14]
(013) jeq      #0x50            jt 16    jf 14
(014) ldh      [x + 16]
(015) jeq      #0x50            jt 16    jf 17
(016) ret      #0xffffffff
(017) ret      #0x0
```

### Instruction count and emptiness

```rust
let prog = compile("port 22", LinkType::Ethernet, Target::Classic)?;
println!("{} instructions", prog.len());
assert!(!prog.is_empty());
```

### Serialising to bytes

Both classic and extended programs encode to 8 bytes per instruction in little-endian format:

```rust
let bytes = prog.to_le_bytes();
assert_eq!(bytes.len(), prog.len() * 8);
```

On little-endian hosts (x86_64, arm64) these bytes are what `SO_ATTACH_FILTER` and `bpf(2)` take. The kernel reads instructions in host byte order, so on big-endian hosts (s390x) they are not a valid program. Use the [instruction slice](#accessing-the-instruction-slice-directly) there: `bpf::Insn` has the layout of `struct sock_filter` on every host, and `ebpf::Insn` that of `struct bpf_insn` once the two halves of `regs` are swapped.

### Accessing the instruction slice directly

```rust
let prog = compile("tcp", LinkType::Ethernet, Target::Classic)?;
let insns: &[pktbaffle::Insn] = prog.as_classic().unwrap().instructions();
for (pc, insn) in insns.iter().enumerate() {
    println!("{pc:03}: code=0x{:04x} jt={} jf={} k=0x{:08x}",
             insn.code, insn.jt, insn.jf, insn.k);
}
```

### Building programs by hand

The `bpf::Insn` type provides constructors for every instruction class, so you can write programs directly when the filter language is insufficient:

```rust
use pktbaffle::bpf::{Insn, Program, BPF_ACCEPT, BPF_DROP};

// Accept all packets (trivial pass-through filter)
let insns = vec![Insn::ret_k(BPF_ACCEPT)];

// Check: is the first byte of the packet == 0x45 (IPv4, IHL=5)?
let insns = vec![
    Insn::ldb_abs(0),               // A = packet[0]
    Insn::jeq_k(0x45, 0, 1),       // if A == 0x45: jt 0, jf 1
    Insn::ret_k(BPF_ACCEPT),        // accept
    Insn::ret_k(BPF_DROP),         // drop
];
```

## Software VM

Enable the `vm` feature to run a classic BPF program against a byte slice in userspace, without attaching it to a kernel socket. Useful for filtering packets read from pcap files or received via any other mechanism.

```toml
[dependencies]
pktbaffle = { version = "0.4", features = ["vm"] }
```

```rust
use pktbaffle::{compile, LinkType, Target};

let prog = compile("tcp port 443", LinkType::Ethernet, Target::Classic)?;
let cbpf = prog.as_classic().unwrap();

// Any byte slice — e.g. a raw Ethernet frame
let raw_frame: &[u8] = &[ /* ... */ ];

if cbpf.matches(raw_frame) {
    println!("packet matches the filter");
}
```

`matches` returns `true` if the program would accept the packet, `false` if it would drop it or if the program faults (e.g. out-of-bounds access). It never panics.

`matches` takes the length of the slice as the packet length. If a snaplen may have cut the packet short, pass its original length too, so that `len`, `less` and `greater` give the same result as in libpcap:

```rust
// The first 60 bytes of a 1500-byte packet: matches `greater 1000`, not `less 100`
cbpf.matches_with_len(&raw_frame[..60], 1500);
```

## Parsing only

Call `pktbaffle::parse` to turn a filter string into an AST (`ast::Expr`) without generating any bytecode. Useful for validating expressions, linting, or building your own code generator. An empty filter gives the same AST as `0 = 0`, which is always true.

```rust
let expr = pktbaffle::parse("host 10.0.0.1 and tcp port 22")?;
println!("{expr:#?}");
```

Output:

```
And(
    Primitive(
        Host {
            addr: 10.0.0.1,
            dir: SrcOrDst,
        },
    ),
    Primitive(
        Port {
            port: 22,
            dir: SrcOrDst,
            proto: Some(
                Tcp,
            ),
        },
    ),
)
```

## Error handling

All fallible operations return `Result<T, pktbaffle::Error>`:

```rust
use pktbaffle::Error;

match pktbaffle::compile("tcp port ???", LinkType::Ethernet, Target::Classic) {
    Ok(prog) => { /* use prog */ }
    Err(Error::LexError { offset, ch }) => {
        eprintln!("unexpected character {:?} at byte {offset}", ch);
    }
    Err(Error::ParseError { message }) => {
        eprintln!("parse error: {message}");
    }
    Err(Error::CodegenError { message }) => {
        // Triggered by constructs valid to parse but with no program for
        // this link type and target, such as "mpls" on LinkType::RawIp.
        eprintln!("cannot compile: {message}");
    }
}
```

`LexError` means a character the tokeniser does not recognise, at its byte `offset`. The message of a `ParseError` quotes the part of the filter that is wrong and gives its byte offset:

```
tcp foo      expected 'and' or 'or', got 'foo' at offset 4
(tcp         expected ')', 'and' or 'or', got end of filter
vlan 5000    VLAN tag 5000 greater than maximum 4095, at offset 5
```

The `Error` type implements `std::error::Error` and `Display`, so it works with `?`, `anyhow`, `thiserror`, and any other error-handling library.

## Limitations

For unsupported keywords, and other filters that libpcap treats differently, see [Differences from libpcap](libpcap-differences.md#differences-from-libpcap).

- **Repeated checks** — most repeated protocol checks and packet loads are eliminated, but generated programs are not always minimal.
- **`ENOMEM` from `SO_ATTACH_FILTER`** — Linux can refuse a filter that is under the 4096-instruction limit; see [Classic BPF](#classic-bpf-targetclassic).
- **eBPF limits** — a packet offset past 65535 is a `CodegenError`, or no match if it is computed from the packet. So is arithmetic that needs more than 3 scratch slots, which takes 16 fields in one evenly nested expression, or more than 1 behind `geneve`, where 2 are taken; classic BPF has 16 slots. Program length is not checked against the kernel's limits; see [Extended BPF](#extended-bpf-targetextended).
- **`CAP_PERFMON` (eBPF)** — filters on ports, transport-header fields or `len` need it to load; see [Extended BPF](#extended-bpf-targetextended).
- **macOS kernel limits** — `BIOCSETF` fails with `EINVAL` for a classic program of more than 512 instructions, or one that computes `%` or `^` from packet fields or `len`, as the macOS kernel's BPF has neither instruction. Run such a program in user space with the [software VM](#software-vm), as [pkttap](../../pkttap/) does.
- **IPv6 extension headers** — protocol checks (`tcp`, `proto N`, `icmp6`, ...) look through one fragment header and no other extension header; port checks look through none. Both are what libpcap does. `protochain N` looks past up to 8 headers.
- **Nesting limits** — up to 9995 nested parentheses, as libpcap 1.10.3 allows around a primitive; deeper nesting is a `ParseError`. Arithmetic may nest as deep, counting unary `-`. `and` / `or` / `not` chains have no length limit (long ones may still exceed the 4096-instruction limit of classic BPF and return a `CodegenError`).
