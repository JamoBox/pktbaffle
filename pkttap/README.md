# pkttap

Cross-platform packet capture with [pktbaffle](../pktbaffle/) filter expressions. Capture live traffic, read and write `.pcap` / `.pcapng` files, and send raw frames through the same API on Linux, macOS and Windows.

## Installation

```toml
[dependencies]
pkttap = "0.6"
```

Live capture and sending packets need:

| Platform | Requirement |
|----------|-------------|
| Linux    | `CAP_NET_RAW` capability (or run as root) |
| macOS    | Read and write permission on `/dev/bpf*` (or run as root) |
| Windows  | [Npcap](https://npcap.com) installed |

## Quick start

```rust
use pkttap::{Capture, Dump};

// Live capture. The filter runs in the kernel, where the kernel supports it.
let mut cap = Capture::live("eth0")
    .promiscuous(true)
    .filter("tcp port 443")
    .open()?;

while let Some(pkt) = cap.next()? {
    // pkt borrows from the capture buffer; call pkt.to_owned() to keep it.
    println!("{} bytes", pkt.data().len());
}

// Read a capture file, and write the matches to a new one.
let mut cap = Capture::from_file("traffic.pcap")
    .filter("udp port 53")
    .open()?;
let mut dump = Dump::to_file("dns.pcap")
    .link_type(cap.link_type())
    .open()?;

while let Some(pkt) = cap.next()? {
    dump.write_packet(pkt)?;
}
```

To try it without writing code, print the packets on an interface or in a file from a clone of [the repository](https://github.com/JamoBox/pktbaffle). An interface needs the access listed under [Installation](#installation), such as root or `CAP_NET_RAW` on Linux; a file does not.

```
cargo run --example inspect -p pkttap -- eth0 "tcp port 443"
```

## Documentation

- [Capturing packets](docs/capture.md): filters, snaplen, timeouts, statistics, the Linux zero-copy ring, packet types and errors
- [Capture files](docs/files.md): reading and writing pcap and pcapng
- [Sending packets](docs/injection.md): injecting frames and replaying captures
- [Platforms](docs/platforms.md): feature support, privileges and interface names on each system
- [Examples and benchmarks](docs/examples.md)
- [Filter expression language](../pktbaffle/docs/filter-syntax.md), and its [differences from libpcap](../pktbaffle/docs/libpcap-differences.md)
- [API reference](https://docs.rs/pkttap) on docs.rs
- [Changelog](CHANGELOG.md)

## License

Licensed under the [MIT license](../LICENSE.md).
