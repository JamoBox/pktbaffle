# pktbaffle

A pure-Rust compiler for libpcap-style packet filter expressions. It takes the filter syntax used by `tcpdump` and produces classic BPF (cBPF) or extended BPF (eBPF) bytecode, with no dependencies.

> **Note:** This codebase was written with the assistance of AI coding tools (Claude and Gemini).

## Installation

```toml
[dependencies]
pktbaffle = "0.3"
```

Add `features = ["vm"]` for the software BPF interpreter, which matches packets in userspace.

## Quick start

```rust
use pktbaffle::{compile, LinkType, Target};

// Classic BPF: attach to a raw socket with SO_ATTACH_FILTER
let prog = compile("tcp port 443", LinkType::Ethernet, Target::Classic)?;
println!("{} instructions", prog.len());
let bytes = prog.to_le_bytes(); // 8 bytes per instruction, little-endian

// eBPF: load as an XDP program
let prog = compile("tcp port 443", LinkType::Ethernet, Target::Extended)?;
let bytes = prog.to_le_bytes();
```

The link type must match the packets: with the wrong one, a filter compiles but matches the wrong packets. See [Link types](docs/usage.md#link-types).

Loading the eBPF program can need `CAP_PERFMON`, as port filters do. See [Extended BPF](docs/usage.md#extended-bpf-targetextended).

## Filters

```
host 192.168.1.1                      # to or from an address
src net 10.0.0.0/8 and not port 22    # from a network, except SSH
tcp port 80 or 443                    # web traffic
icmp or icmp6                         # all ICMP
vlan 100 and udp port 53              # DNS inside VLAN 100
tcp[tcpflags] & tcp-syn != 0          # raw header bytes, with named constants
len > 1200                            # large packets
```

## Documentation

- [Filter expression language](docs/filter-syntax.md): every primitive, operator and named constant
- [Using pktbaffle](docs/usage.md): targets, link types, program output, the software VM, errors and limitations
- [Differences from libpcap](docs/libpcap-differences.md)
- [API reference](https://docs.rs/pktbaffle) on docs.rs
- [Changelog](CHANGELOG.md)

To capture packets with these filters, see the companion crate [pkttap](../pkttap/).

## License

Licensed under the [MIT license](../LICENSE.md).
