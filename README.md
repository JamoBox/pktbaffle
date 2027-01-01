# pktbaffle

A pure-Rust ecosystem for packet filtering and capture.

| Crate | Description |
|-------|-------------|
| [pktbaffle](pktbaffle/) | Compile libpcap-style filter expressions to cBPF / eBPF bytecode |
| [pkttap](pkttap/) | Cross-platform packet capture (live + pcap/pcapng file) and injection |

---

## pktbaffle

Parses the same filter syntax used by `tcpdump` and Wireshark and produces classic BPF (cBPF) or extended BPF (eBPF) bytecode with zero C dependencies.

```toml
[dependencies]
pktbaffle = "0.3"
```

```rust
use pktbaffle::{compile, codegen::LinkType, Target};

let prog = compile("tcp port 443", LinkType::Ethernet, Target::Classic)?;
```

See the [README](pktbaffle/README.md) to get started, and the [filter expression language](pktbaffle/docs/filter-syntax.md) for the full reference.

---

## pkttap

Captures from live interfaces (Linux AF_PACKET, macOS /dev/bpf, Windows Npcap), reads and writes pcap/pcapng files, and sends raw frames, behind one API that uses pktbaffle for its filters.

```toml
[dependencies]
pkttap = "0.5"
```

```rust
use pkttap::Capture;

let mut cap = Capture::live("eth0")
    .promiscuous(true)
    .filter("tcp port 443")
    .open()?;

while let Some(pkt) = cap.next()? {
    // pkt is a borrowed PacketRef; call pkt.to_owned() to keep it.
    println!("{} bytes", pkt.data().len());
}
```

See the [README](pkttap/README.md) for more, including links to the full documentation.

---

## License

Licensed under the [MIT license](LICENSE.md).
