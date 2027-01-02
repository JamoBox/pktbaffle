# Capture files

- [File capture](#file-capture)
  - [Reading a pcap file](#reading-a-pcap-file)
  - [Reading a pcapng file](#reading-a-pcapng-file)
  - [Filtering while reading](#filtering-while-reading)
  - [Link type detection](#link-type-detection)
- [Writing pcap files](#writing-pcap-files)
  - [Streaming writes](#streaming-writes)
  - [One-shot convenience function](#one-shot-convenience-function)
  - [pcapng output](#pcapng-output)

## File capture

pkttap reads both classic pcap (`.pcap`) and next-generation pcap (`.pcapng`) files. The format is detected automatically from the file's magic bytes, not the extension.

### Reading a pcap file

```rust
use pkttap::Capture;

let mut cap = Capture::from_file("traffic.pcap").open()?;

while let Some(pkt) = cap.next()? {
    let ts = pkt.timestamp()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    println!("[{}.{:06}] {} bytes", ts.as_secs(), ts.subsec_micros(), pkt.data().len());
}
```

`next()` returns `Ok(None)` at end-of-file. Use `?` to propagate I/O or parse errors. After an error in one packet, such as an invalid timestamp, or in one pcapng block whose length is intact, the next call goes on after it. A damaged pcapng interface or section header block is different: the packets after it depend on it, so the capture ends. Before the first interface, `open()` returns the error for such a block, and ignores bad contents in other blocks that hold no packet. If the file can't be read any further, for example because it ends in the middle of a packet or a captured length in a pcap file is corrupt, `next()` returns the error once and then `Ok(None)`.

This also applies to a file that is still being written: if `next()` reaches a packet that is only half written, the capture ends, and you have to open the file again to read the rest.

A packet that the snaplen cut short, as in files from `tcpdump -s`, has `is_truncated()` set, and `orig_len()` is its length on the wire. As in libpcap, a packet with more captured bytes than the snaplen is cut to the snaplen, and a snaplen of 0 means no limit.

### Reading a pcapng file

pcapng files are handled identically from the caller's perspective. Per-interface link types (from Interface Description Blocks) are tracked automatically, so each packet reports the correct `link_type()` even in multi-interface captures. Timestamps follow the resolution (`if_tsresol`, microseconds by default) and offset (`if_tsoffset`) of the interface; `next()` returns an error for one that is before 1970 or that `SystemTime` can't hold, and the next call goes on with the next packet.

```rust
let mut cap = Capture::from_file("multi_interface.pcapng").open()?;

while let Some(pkt) = cap.next()? {
    println!("{:?}  {} bytes", pkt.link_type(), pkt.data().len());
}
```

### Filtering while reading

Filters are applied in userspace via the pktbaffle software VM when reading files. Packets that do not match are skipped transparently.

As in libpcap, `len`, `less` and `greater` use the original length of a packet, even if a snaplen cut it short. In a pcapng file, a filter string is compiled for the link type of each interface.

`open()` returns an error if the filter can't be compiled for the file's link type, for example because pkttap does not support it (see [Link type detection](#link-type-detection)). For a pcapng interface after the first, `next()` returns the error at each packet from it.

```rust
let mut cap = Capture::from_file("traffic.pcap")
    .filter("tcp port 80")
    .open()?;

while let Some(pkt) = cap.next()? {
    // Only HTTP packets arrive here
}
```

```rust
// Count SYN packets in a capture
let mut cap = Capture::from_file("traffic.pcap")
    .filter("tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0")
    .open()?;

let mut syn_count = 0u64;
while cap.next()?.is_some() {
    syn_count += 1;
}
println!("{syn_count} SYN packets");
```

### Link type detection

The link type is read from the pcap file header (classic) or from Interface Description Blocks (pcapng). `Capture::link_type()` returns the type of the first interface:

```rust
let cap = Capture::from_file("traffic.pcap").open()?;
println!("link type: {:?}", cap.link_type()); // e.g. Ethernet
```

pkttap supports the link types BSD loopback (0), Ethernet (1), raw IP (101) and Linux cooked v1 (113). It can read files with other link types, such as the cooked v2 (276) that newer versions of `tcpdump -i any` write, but not with a filter string (unless it is blank), and it reports them as `Ethernet`. To filter `tcpdump -i any` captures, write them with `-y LINUX_SLL`.

## Writing pcap files

The `Dump` type writes packets to a `.pcap` or `.pcapng` file. The format is selected automatically by file extension.

### Streaming writes

```rust
use pkttap::{Capture, Dump, LinkType};

let mut cap = Capture::live("eth0")
    .filter("tcp port 443")
    .promiscuous(true)
    .open()?;

// Write captured packets to a pcap file
let mut dump = Dump::to_file("tls.pcap")
    .link_type(cap.link_type())   // inherit from capture source
    .open()?;

let mut count = 0u32;
while count < 1000 {
    if let Some(pkt) = cap.next()? {
        dump.write_packet(pkt)?;
        count += 1;
    }
}
// The file is closed when the Dump is dropped
```

`Dump` must be told the link type before `open()` is called — it uses this to write the correct header. Use `cap.link_type()` to inherit it from a live or file capture source.

`flush()` is a no-op (the underlying `File` has no Rust-level buffer), but it is available for uniform checkpoint-style code. The file is closed when `Dump` is dropped.

### One-shot convenience function

For writing a collected set of packets in one call:

```rust
use pkttap::{dump_packets, LinkType, Packet};

let packets: Vec<Packet> = collect_packets()?;
dump_packets("output.pcap", &packets, LinkType::Ethernet)?;
```

### pcapng output

Use a `.pcapng` extension to write next-generation format. pkttap writes an Interface Description Block followed by Enhanced Packet Blocks — fully compatible with Wireshark and `tcpdump`. Timestamps are in nanoseconds, which the file declares with `if_tsresol`. pkttap 0.5.0 and earlier did not declare it, so other tools show wrong times for pcapng files from those versions. pkttap still reads them correctly, except for packets dated before March 1973, which it takes for microseconds. `write_packet()` returns an error for a timestamp that the format can't hold: after the year 2554 for pcapng, or 2106 for pcap.

```rust
let mut dump = Dump::to_file("output.pcapng")
    .link_type(LinkType::Ethernet)
    .open()?;

for pkt in &packets {
    dump.write_packet(pkt.as_ref())?;
}
```

**Choosing a format:**

| Format | Extension | Use when |
|--------|-----------|----------|
| pcap | `.pcap` | Maximum compatibility — works with every tool |
| pcapng | `.pcapng` | You need nanosecond timestamps |
