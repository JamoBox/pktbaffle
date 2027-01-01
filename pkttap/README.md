# pkttap

Cross-platform packet capture with [pktbaffle](../) filter expressions. Capture live traffic from a network interface or read packets from a `.pcap` / `.pcapng` file — through the same API, on Linux, macOS, and Windows.

---

## Contents

- [Installation](#installation)
- [Platform support](#platform-support)
- [Quick start](#quick-start)
- [Live capture](#live-capture)
  - [Listing interfaces](#listing-interfaces)
  - [Basic capture](#basic-capture)
  - [Promiscuous mode](#promiscuous-mode)
  - [Applying a filter](#applying-a-filter)
  - [Snaplen](#snaplen)
  - [Pre-compiled filters](#pre-compiled-filters)
  - [Capture statistics](#capture-statistics)
  - [Zero-copy ring buffer (Linux)](#zero-copy-ring-buffer-linux)
- [File capture](#file-capture)
  - [Reading a pcap file](#reading-a-pcap-file)
  - [Reading a pcapng file](#reading-a-pcapng-file)
  - [Filtering while reading](#filtering-while-reading)
  - [Link type detection](#link-type-detection)
- [Writing pcap files](#writing-pcap-files)
  - [Streaming writes](#streaming-writes)
  - [One-shot convenience function](#one-shot-convenience-function)
  - [pcapng output](#pcapng-output)
- [Sending packets](#sending-packets)
  - [Injecting a frame](#injecting-a-frame)
  - [Replaying a capture file](#replaying-a-capture-file)
  - [Sharing across threads](#sharing-across-threads)
  - [How each platform sends](#how-each-platform-sends)
- [The PacketRef and Packet types](#the-packetref-and-packet-types)
- [Error handling](#error-handling)
- [Platform notes](#platform-notes)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows](#windows)
- [The stats example](#the-stats-example)
- [The inspect example](#the-inspect-example)
- [The replay example](#the-replay-example)
- [Filter expression language](#filter-expression-language)

---

## Installation

```toml
[dependencies]
pkttap = "0.5"
```

**Runtime dependencies by platform:**

| Platform | Requirement |
|----------|-------------|
| Linux    | `CAP_NET_RAW` capability (or run as root) |
| macOS    | Read permission on `/dev/bpf*` (or run as root) |
| Windows  | [Npcap](https://npcap.com) installed |

---

## Platform support

| Feature | Linux | macOS | Windows |
|---------|-------|-------|---------|
| Live capture | ✓ AF_PACKET | ✓ /dev/bpf | ✓ Npcap |
| Kernel-level BPF filter | ✓ SO_ATTACH_FILTER | ✓ BIOCSETF | ✓ pcap_setfilter |
| Promiscuous mode | ✓ | ✓ | ✓ |
| Snaplen | ✓ | ✓ | ✓ |
| Buffer timeout | ✓ with the ring only | ✓ BIOCSRTIMEOUT | ✓ Npcap read timeout |
| Capture statistics | ✓ PACKET_STATISTICS | ✓ BIOCGSTATS | ✓ pcap_stats |
| Zero-copy kernel ring | ✓ TPACKET_V3 (opt-in) | — | — |
| Packet injection | ✓ AF_PACKET `send()` | ✓ /dev/bpf `write()` | ✓ pcap_sendpacket |
| pcap file read | ✓ | ✓ | ✓ |
| pcapng file read | ✓ | ✓ | ✓ |
| pcap file write | ✓ | ✓ | ✓ |
| pcapng file write | ✓ | ✓ | ✓ |

---

## Quick start

```rust
use pkttap::{Capture, Dump, LinkType};

// ── Live capture ──────────────────────────────────────────────────────────────
let mut cap = Capture::live("eth0")
    .promiscuous(true)
    .filter("tcp port 443")
    .open()?;

while let Some(pkt) = cap.next()? {
    // pkt is a borrowed PacketRef — valid until the next next() call.
    println!("{} bytes  orig={}", pkt.data().len(), pkt.orig_len());
}

// ── File capture, writing matches to a new pcap file ─────────────────────────
let mut cap = Capture::from_file("traffic.pcap")
    .filter("udp port 53")
    .open()?;

let mut dump = Dump::to_file("output.pcap")
    .link_type(cap.link_type())
    .open()?;

while let Some(pkt) = cap.next()? {
    println!("{:?}  {} bytes", pkt.timestamp(), pkt.data().len());
    // A PacketRef passes straight to write_packet; call pkt.to_owned() to keep it.
    dump.write_packet(pkt)?;
}
```

---

## Live capture

### Listing interfaces

Before starting a capture you can enumerate the available interfaces:

```rust
let interfaces = pkttap::interfaces()?;
for name in &interfaces {
    println!("{name}");
}
```

On Windows, friendly names are returned (e.g., `"Wi-Fi"`, `"Ethernet"`). On Linux and macOS, system names are returned (e.g., `"eth0"`, `"en0"`).

From the command line:

```
$ cargo run --example inspect -- -l
eth0
lo
wlan0
```

### Basic capture

```rust
use pkttap::Capture;

let mut cap = Capture::live("eth0").open()?;

loop {
    match cap.next()? {
        Some(pkt) => println!("{} bytes", pkt.data().len()),
        None => break, // live captures never return None; this arm is unreachable
    }
}
```

`next()` blocks until a packet arrives. It returns `Ok(None)` only for file captures at end-of-file; a live capture blocks indefinitely.

### Promiscuous mode

By default the interface only delivers packets addressed to the host. Enable promiscuous mode to receive all traffic on the segment:

```rust
let mut cap = Capture::live("eth0")
    .promiscuous(true)
    .open()?;
```

> Promiscuous mode requires root or `CAP_NET_RAW` on Linux and macOS, and administrator privileges on Windows.

### Applying a filter

Filters are compiled with [pktbaffle](../) and applied in the kernel (or Npcap driver on Windows), so only matching packets ever reach your process. This is far more efficient than filtering in userspace.

`filter()` accepts a `&str`, an `Option<&str>`, or `None`. Passing `None` (or an `Option` containing `None`) is a no-op — equivalent to not calling `.filter()` at all. This lets you pass an optional filter from a variable without a conditional branch. An empty or blank string also captures every packet, as in libpcap.

```rust
// Always filter — pass a &str directly
let mut cap = Capture::live("eth0").filter("tcp port 443").open()?;

// Conditionally filter — pass Option<&str> from e.g. a CLI argument
let expr: Option<&str> = args.get(2).map(String::as_str);
let mut cap = Capture::live("eth0").filter(expr).open()?;

// Explicitly no filter
let mut cap = Capture::live("eth0").filter(None::<&str>).open()?;
```

Further examples:

```rust
// HTTP or HTTPS, excluding internal traffic
let mut cap = Capture::live("eth0")
    .filter("(tcp port 80 or tcp port 443) and not src net 192.168.0.0/16")
    .open()?;

// DNS queries
let mut cap = Capture::live("eth0").filter("udp port 53").open()?;

// All ICMP
let mut cap = Capture::live("eth0").filter("icmp or icmp6").open()?;
```

`ip broadcast` needs the IPv4 netmask of the network, as in libpcap; without it, `open()` returns an error:

```rust
let mut cap = Capture::live("eth0")
    .filter("ip broadcast")
    .netmask([255, 255, 255, 0].into())
    .open()?;
```

If `filter()` is not called (or `None` is passed), all packets are captured.

See the [filter expression language](#filter-expression-language) section for the full syntax.

### Snaplen

The snapshot length limits how many bytes of each packet are captured. Bytes beyond the snaplen are truncated. The default is 65535 (capture the entire packet).

```rust
// Capture only the first 128 bytes of each packet (headers only for most traffic)
let mut cap = Capture::live("eth0")
    .snaplen(128)
    .open()?;

// Check whether a packet was truncated
if pkt.is_truncated() {
    println!("captured {} of {} bytes", pkt.data().len(), pkt.orig_len());
}
```

### Buffer timeout

The kernel can hold captured packets for a short time and deliver them in a batch. `buffer_timeout()` sets how long: raise it for fewer wakeups, lower it to get packets sooner. On macOS, leave it unset for the lowest latency: each packet is then delivered at once, and any timeout is slower.

```rust
use std::time::Duration;

let mut cap = Capture::live("eth0")
    .buffer_timeout(Duration::from_millis(10))
    .open()?;
```

| Source | If set | If not set |
|--------|--------|------------|
| Windows | Npcap's read timeout | 100 ms |
| macOS | `BIOCSRTIMEOUT`, with immediate mode off | Each packet is delivered at once |
| Linux, with `.ring()` | Replaces `RingConfig::retire_timeout` | `retire_timeout` (100 ms) |
| Linux, without `.ring()` | No effect: each packet is delivered at once | The same |
| File | No effect | The same |

Anything below 1 ms counts as 1 ms, and macOS rounds up to a multiple of 10 ms. A Linux ring holds packets for at most 65,535 ms, so longer timeouts are cut to that. The timeout does not limit how long `next()` blocks. In non-blocking mode, Windows and macOS return whatever is buffered without waiting for it; a Linux ring still waits.

### Pre-compiled filters

If you already have a compiled `pktbaffle::bpf::Program`, attach it directly:

```rust
use pktbaffle::{compile, LinkType, Target};
use pkttap::Capture;

let prog = compile("tcp port 22", LinkType::Ethernet, Target::Classic)?;
let cbpf = match prog {
    pktbaffle::Program::Classic(p) => p,
    _ => unreachable!(),
};

let mut cap = Capture::live("eth0")
    .filter_program(cbpf)
    .open()?;
```

On Linux, compile a live filter that contains `vlan`, `inbound` or `outbound` with `pktbaffle::codegen::compile_linux_live`, as `.filter()` does: the kernel keeps the direction and the VLAN tag of received frames in packet metadata, and only that program looks there.

This is useful when you want to compile the filter once and reuse it across multiple captures, or when you build the `bpf::Program` by hand. The program runs on every packet as it is, so compile it for the link type of the source. For a pcapng file with several link types, use `.filter()`.

### Capture statistics

`Capture::stats()` returns the cumulative number of packets the kernel received and dropped since the capture was opened. This is the only reliable way to detect silent packet loss — when the kernel buffer fills up, packets are dropped without any notification to your process.

```rust
use pkttap::{Capture, CaptureStats};

let mut cap = Capture::live("eth0")
    .promiscuous(true)
    .open()?;

let mut count = 0u64;
loop {
    let Some(pkt) = cap.next()? else { break };
    let _ = pkt.data();
    count += 1;

    if count % 10_000 == 0 {
        let s: CaptureStats = cap.stats()?;
        println!(
            "{count} processed — kernel received={} dropped={}",
            s.received, s.dropped,
        );
        if s.dropped > 0 {
            eprintln!("WARNING: packet loss detected! dropped={}", s.dropped);
        }
    }
}
```

`CaptureStats` fields:

| Field | Description |
|-------|-------------|
| `received` | Packets delivered to your process (after BPF filtering). Cumulative from capture start. |
| `dropped` | Packets the kernel had to discard because its buffer was full. Non-zero means you are missing data. |
| `if_dropped` | Packets dropped by the NIC driver before reaching the capture layer. Only reported on Windows (`pcap_stats`); always 0 on Linux and macOS. |

**Platform sources:**

| Platform | API used | Counter reset on read? |
|----------|----------|------------------------|
| Linux    | `getsockopt(SOL_PACKET, PACKET_STATISTICS)` | Yes — pkttap accumulates the deltas automatically |
| macOS    | `ioctl(BIOCGSTATS)` | No — counters are cumulative |
| Windows  | `pcap_stats()` via Npcap | No — counters are cumulative |
| File     | — (returns zeroed `CaptureStats`) | — |

File-based captures always return a zeroed `CaptureStats` — there is no kernel buffer involved so no drops are possible.

See the [`stats` example](#the-stats-example) for a complete runnable demonstration.

### Zero-copy ring buffer (Linux)

By default, Linux capture calls `recvmsg()` once per packet: one syscall and one kernel→userspace copy each time. `TPACKET_V3` replaces both with a ring of memory shared between the kernel and your process — the kernel writes frames straight into it and flips a status word when a block is ready. Capturing 2 000 packets on loopback issues **2 007 `recvmsg` calls on the default path and zero receive syscalls through the ring**.

Opt in with `.ring()`:

```rust
use pkttap::{Capture, RingConfig};

let mut cap = Capture::live("eth0")
    .filter("tcp port 443")
    .ring(RingConfig::new())
    .open()?;

while let Some(pkt) = cap.next()? {
    // pkt borrows directly from the mmap'd ring — nothing was copied.
    println!("{} bytes", pkt.data().len());
}
```

Everything else behaves identically: the same filter, snaplen, `stats()`, blocking/non-blocking behaviour, and the same borrowed `PacketRef`.

**Tuning the geometry.** The ring is `block_count` blocks of `block_size` bytes; the kernel fills one block at a time and hands it over when it is full or when `retire_timeout` expires:

```rust
use std::time::Duration;

let cfg = RingConfig::new()
    .block_size(1 << 20)                        // 1 MiB per block
    .block_count(64)                            // 64 MiB ring
    .retire_timeout(Duration::from_millis(5));  // bound delivery latency

let mut cap = Capture::live("eth0").ring(cfg).open()?;
```

| Setting | Default | Raise it when | Lower it when |
|---------|---------|---------------|---------------|
| `block_size` | 256 KiB | Individual blocks fill too quickly at line rate | Kernel cannot allocate contiguous pages (prefer more blocks instead) |
| `block_count` | 16 | `stats().dropped` is climbing — the kernel needs more room while your loop works | Memory is tight; the whole ring is reserved for the capture's lifetime |
| `retire_timeout` | 100 ms | Traffic is heavy enough that blocks fill on their own | You need packets promptly on a quiet link |

Sizes are rounded up where the kernel requires it (`block_size` to a page multiple, and to at least one full frame). Note the kernel sizes frames from the on-wire packet rather than the snaplen, so a small snaplen does not shrink the ring memory each packet occupies.

**Requirements and fallback.** `TPACKET_V3` needs Linux 3.2 or newer. If the kernel does not support it — or cannot allocate a ring of the requested geometry — `open()` returns an error rather than silently falling back, so you always know which path you got. Retry without `.ring()` if you want a fallback:

```rust
let mut cap = match Capture::live("eth0").filter(expr).ring(RingConfig::new()).open() {
    Ok(cap) => cap,
    Err(e) => {
        eprintln!("ring capture unavailable ({e}); falling back to recvmsg");
        Capture::live("eth0").filter(expr).open()?
    }
};
```

**With fanout.** `FanoutGroup::ring()` gives every member socket its own ring — the kernel splits traffic across the group and each worker thread reads its share with no syscall and no copy:

```rust
use pkttap::{FanoutGroup, FanoutMode, RingConfig};

let captures = FanoutGroup::new("eth0", FanoutMode::CpuAffinity)
    .ring(RingConfig::new())
    .into_captures(4)?;
```

Each member allocates a full ring, so the group's memory is `block_size × block_count × n`.

---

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

`next()` returns `Ok(None)` at end-of-file. Use `?` to propagate I/O or parse errors.

### Reading a pcapng file

pcapng files are handled identically from the caller's perspective. Per-interface link types (from Interface Description Blocks) are tracked automatically, so each packet reports the correct `link_type()` even in multi-interface captures.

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

pkttap supports the link types Ethernet (1), raw IP (101) and Linux cooked v1 (113). It can read files with other link types, such as the cooked v2 (276) that newer versions of `tcpdump -i any` write, but not with a filter string (unless it is blank), and it reports them as `Ethernet`. To filter `tcpdump -i any` captures, write them with `-y LINUX_SLL`.

---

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
// Dump flushes and closes automatically when dropped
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

Use a `.pcapng` extension to write next-generation format. pkttap writes an Interface Description Block followed by Enhanced Packet Blocks — fully compatible with Wireshark and `tcpdump`.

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
| pcapng | `.pcapng` | You need nanosecond timestamps, interface names, or multi-interface captures |

---

## Sending packets

`Capture` only receives. To put frames on the wire, open an **`Injector`**, pkttap's equivalent of libpcap's `pcap_inject()` / `pcap_sendpacket()`. It's useful for traffic replay, fuzzing and test tooling.

### Injecting a frame

```rust
use pkttap::Injector;

let inj = Injector::on_interface("eth0")?;

// A complete Ethernet frame: destination MAC, source MAC, EtherType, payload.
let frame: Vec<u8> = build_frame();
let sent = inj.send(&frame)?;
assert_eq!(sent, frame.len());
```

`send()` transmits the frame **exactly as given**. pkttap adds no link-layer header, fills in no addresses and computes no checksums, and the frame check sequence is left to the NIC. So the frame must already be in the interface's link-layer format, which `inj.link_type()` reports.

`send()` returns an error without sending anything if the frame is empty. It also returns an error when the OS refuses the frame: typically when the frame is shorter than the link-layer header, larger than the MTU plus that header, or the interface is down.

An `Injector` only transmits: it never receives, so an idle one queues no inbound traffic in the kernel. To watch what it sends, open a `Capture` on the same interface.

### Replaying a capture file

```rust
use pkttap::{Capture, Injector};

let inj = Injector::on_interface("eth0")?;
let mut cap = Capture::from_file("traffic.pcap")
    .filter("udp port 53")     // optional: only replay DNS
    .open()?;
assert_eq!(cap.link_type(), inj.link_type());

while let Some(pkt) = cap.next()? {
    if !pkt.is_truncated() {   // a snaplen-truncated frame isn't what was on the wire
        inj.send(pkt.data())?;
    }
}
```

The [`replay` example](#the-replay-example) builds on this with a packet count and real-time pacing.

### Sharing across threads

`send()` takes `&self` and `Injector` is `Send + Sync`, so one injector can be shared between threads behind an `Arc`:

```rust
use std::sync::Arc;
use pkttap::Injector;

let inj = Arc::new(Injector::on_interface("eth0")?);
for _ in 0..4 {
    let inj = Arc::clone(&inj);
    std::thread::spawn(move || {
        let _ = inj.send(&frame);
    });
}
```

### How each platform sends

| Platform | Mechanism | Notes |
|----------|-----------|-------|
| Linux | `send()` on an `AF_PACKET` / `SOCK_RAW` socket bound to the interface | The socket uses protocol `0`, so it receives nothing |
| macOS | `write()` on a `/dev/bpf*` device | `BIOCSHDRCMPLT` is set so the kernel keeps the frame's source MAC; a reject-all read filter stops inbound traffic from buffering |
| Windows | `pcap_sendpacket()` via Npcap | Each frame is copied first, because Windows may rewrite IP header fields in the send buffer on the loopback adapter; a reject-all read filter stops inbound traffic from buffering |

Injection needs the same privileges as live capture (see [Platform notes](#platform-notes)).

---

## The PacketRef and Packet types

`Capture::next()` yields a **`PacketRef<'_>`** — a *borrowed* view into the capture's internal buffer. Capturing a packet performs no per-packet heap allocation; the bytes are read straight from the kernel/driver buffer. A `PacketRef` is only valid until the next `next()` call, so it cannot be stored across iterations — the borrow checker enforces this. Call `.to_owned()` to get an owned **`Packet`** you can move, store, or send to another thread.

Both types expose the same accessors:

| Method | Returns | Description |
|--------|---------|-------------|
| `.data()` | `&[u8]` | Captured bytes (up to snaplen) |
| `.timestamp()` | `SystemTime` | Capture timestamp |
| `.orig_len()` | `u32` | On-wire length before any truncation |
| `.link_type()` | `LinkType` | Link-layer framing of this packet |
| `.is_truncated()` | `bool` | Whether snaplen truncated the packet |

```rust
while let Some(pkt) = cap.next()? {
    // Raw bytes — borrowed from the capture buffer
    let raw: &[u8] = pkt.data();

    // Timestamp as seconds + microseconds since epoch
    let ts = pkt.timestamp()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    println!("{}.{:06}", ts.as_secs(), ts.subsec_micros());

    // On-wire length (may exceed data().len() if snaplen truncated)
    println!("captured {} of {} bytes on wire", pkt.data().len(), pkt.orig_len());

    // Was the packet truncated by snaplen?
    if pkt.is_truncated() {
        println!("packet was truncated");
    }

    // Link type (Ethernet, RawIp, or LinuxSll)
    println!("{:?}", pkt.link_type());

    // To retain this packet beyond the current iteration, take ownership:
    let owned: pkttap::Packet = pkt.to_owned();
}
```

An owned `Packet` borrows back as a `PacketRef` via `.as_ref()` — for example, to hand it to `Dump::write_packet()`, which takes a `PacketRef`. `Packet::new(...)` and `Packet::into_data()` let you build one from raw parts or reclaim its byte buffer.

**`LinkType`** determines the framing of `pkt.data()`:

| `LinkType` | `pkt.data()` starts with |
|------------|--------------------------|
| `Ethernet` | 14-byte Ethernet header (dst MAC, src MAC, EtherType) |
| `RawIp`    | IP header directly (no link-layer header) |
| `LinuxSll` | 16-byte Linux SLL header |

---

## Error handling

All fallible operations return `Result<T, pkttap::Error>`:

```rust
use pkttap::Error;

match Capture::live("eth0").open() {
    Ok(cap) => { /* use cap */ }

    Err(Error::PermissionDenied) => {
        eprintln!("run as root or grant CAP_NET_RAW");
    }

    Err(Error::Filter(e)) => {
        // Filter expression did not compile — e is a pktbaffle::Error
        eprintln!("bad filter: {e}");
    }

    Err(Error::Platform(msg)) => {
        // Platform-specific failure (e.g., interface not found, Npcap missing)
        eprintln!("platform error: {msg}");
    }

    Err(Error::Io(e)) => {
        eprintln!("I/O error: {e}");
    }

    Err(Error::Pcap(e)) => {
        // pcap-file parse error (file captures only)
        eprintln!("pcap parse error: {e}");
    }
}
```

**Error variants at a glance:**

| Variant | When it occurs |
|---------|----------------|
| `Error::PermissionDenied` | Insufficient privileges for live capture |
| `Error::Filter(pktbaffle::Error)` | Filter expression is invalid |
| `Error::Platform(String)` | Interface not found, Npcap not installed, filter on a file with an unsupported link type, etc. |
| `Error::Io(std::io::Error)` | File open/read/write failure |
| `Error::Pcap(pcap_file::PcapError)` | Malformed pcap or pcapng file |

The `Error` type implements `std::error::Error` and `Display`, so it works with `?`, `anyhow`, `thiserror`, and similar libraries.

---

## Platform notes

### Linux

pkttap uses `AF_PACKET` / `SOCK_RAW` sockets with `SO_ATTACH_FILTER` for kernel-level cBPF filtering. No C libraries are required.

**Privileges:** The process needs `CAP_NET_RAW`. Either run as root or grant the capability:

```
sudo setcap cap_net_raw=ep ./your_binary
```

**Interface names:** Use the names shown by `ip link` or `ifconfig` (e.g., `eth0`, `enp3s0`, `wlan0`, `lo`).

**Link type:** Determined automatically by reading `/sys/class/net/<iface>/type`. Ethernet NICs and the loopback interface both report `Ethernet` (the kernel prepends a synthetic Ethernet header on loopback for `AF_PACKET`).

```rust
// All interfaces (including loopback)
let mut cap = Capture::live("lo").filter("icmp").open()?;
```

**Receive path:** `recvmsg()` by default, with packet arrival times taken from the kernel's `SO_TIMESTAMP` ancillary data. Opting into [`.ring()`](#zero-copy-ring-buffer-linux) switches to a `TPACKET_V3` mmap ring, which drops the per-packet syscall and copy and takes timestamps from the frame header instead (nanosecond resolution).

**VLAN tags:** the kernel moves the outermost VLAN tag of a received frame from its data to packet metadata. As libpcap does, pkttap puts it back, so `data()` holds the frame as it was on the wire, on both receive paths. The tag counts towards the snaplen and `orig_len()`. The filter runs before that, on the frame without its tag; see [Pre-compiled filters](#pre-compiled-filters).

**Multi-threaded capture:** `FanoutGroup` opens several sockets joined to one `PACKET_FANOUT` group, letting the kernel distribute packets across worker threads with no userspace fan-out layer.

### macOS

pkttap uses `/dev/bpf*` character devices with `BIOCSETF` for kernel-level cBPF filtering. No C libraries are required.

**Privileges:** `/dev/bpf*` is typically root-only. Either run as root or use Wireshark's `ChmodBPF` helper to grant access to a group.

**Interface names:** Use names shown by `ifconfig` (e.g., `en0`, `en1`, `lo0`).

**Link type:** Determined by `BIOCGDLT` after opening the device — the authoritative DLT from the kernel.

```rust
let mut cap = Capture::live("en0")
    .filter("tcp port 443")
    .promiscuous(true)
    .open()?;
```

### Windows

pkttap uses Npcap via dynamically-loaded `wpcap.dll`. The binary compiles and starts without Npcap present; `open()` and `interfaces()` return a clear error if Npcap is not installed.

**Prerequisites:** Install [Npcap](https://npcap.com) (free for personal use). Enable "WinPcap API-compatible mode" or use the Npcap SDK header path during installation.

**Privileges:** Live capture requires Administrator privileges or membership in the `NPF_Users` group (Npcap can be configured to allow non-admin access during install).

**Interface names:** pkttap exposes Npcap's friendly interface descriptions (e.g., `"Wi-Fi"`, `"Ethernet"`, `"Local Area Connection"`). You can also pass the raw `\Device\NPF_{GUID}` device path directly.

```rust
// Friendly name (preferred)
let mut cap = Capture::live("Wi-Fi").filter("tcp port 443").open()?;

// Raw device path (escape hatch)
let mut cap = Capture::live(r"\Device\NPF_{4B5B2D9C-...}").open()?;

// List available interfaces
for name in pkttap::interfaces()? {
    println!("{name}");
}
```

**Loopback injection:** Npcap's "Adapter for loopback traffic capture" accepts injected frames, but it uses BSD loopback (`DLT_NULL`) framing, not Ethernet. Each frame starts with a 4-byte address family in host byte order (`2` for IPv4), followed by the IP packet. pkttap has no `LinkType` for that framing, so `link_type()` reports `Ethernet` for this adapter.

**DLL search order:** pkttap looks for `wpcap.dll` in:
1. `%SystemRoot%\System32\Npcap\` (Npcap's default install path)
2. `%SystemRoot%\System32\` (WinPcap legacy / manually placed)
3. Directories on `%PATH%`

---

## The stats example

The `stats` example opens a live interface and prints cumulative receive / drop counts every N packets. It shows how to use `Capture::stats()` to detect packet loss.

```
$ cargo run --example stats -p pkttap -- --help

stats — live packet drop monitor

USAGE:
    stats <INTERFACE> [FILTER] [OPTIONS]
    stats -h | --help
...
```

**Common uses:**

```bash
# Monitor eth0 with default 500-packet interval
cargo run --example stats -p pkttap -- eth0

# Monitor with a filter (reduces CPU work and makes drops less likely)
cargo run --example stats -p pkttap -- eth0 "tcp port 443"

# Custom polling interval
cargo run --example stats -p pkttap -- eth0 --interval 1000
```

**Sample output:**

```
capturing on eth0  link-type: Ethernet  filter: <none>
printing stats every 500 packets  (Ctrl-C to stop)

[     500 pkts]  received=     500  dropped=     0  if_dropped=     0  (interval drop rate: 0.00%)
[    1000 pkts]  received=    1000  dropped=     0  if_dropped=     0  (interval drop rate: 0.00%)
[    1500 pkts]  received=    1498  dropped=     2  if_dropped=     0  (interval drop rate: 0.40%)
  WARNING: dropped 2 packet(s) in the last 500-packet window.  Consider reducing filter
  complexity, increasing snaplen, or processing packets faster.
```

---

## The inspect example

The `inspect` example reads from a live interface or a pcap/pcapng file and prints each packet as a hex + ASCII dump. It demonstrates all major pkttap features.

```
$ cargo run --example inspect -p pkttap -- --help

inspect — packet inspector

USAGE:
    inspect <INTERFACE|FILE> [FILTER]
    inspect -l | --list-interfaces
    inspect -h | --help
...
```

**Common uses:**

```bash
# Capture all traffic on eth0
cargo run --example inspect -p pkttap -- eth0

# Capture HTTPS traffic only
cargo run --example inspect -p pkttap -- eth0 "tcp port 443"

# Inspect a pcap file
cargo run --example inspect -p pkttap -- traffic.pcap

# Inspect a pcap file with a filter
cargo run --example inspect -p pkttap -- traffic.pcap "udp port 53"

# List available interfaces
cargo run --example inspect -p pkttap -- -l
```

**Sample output:**

```
link type: Ethernet

[     1] 1747123456.018432  Ethernet  74 bytes
0000   45 00 00 4a 1a 2b 40 00  40 06 c3 d4 c0 a8 01 0a  |E..J.+@.@.......|
0010   8b fb 45 00 c4 f2 01 bb  de ad be ef 00 00 00 00  |..E..............|
0020   a0 02 fa f0 12 34 00 00  02 04 05 b4 04 02 08 0a  |.....4..........|
0030   ...

[     2] 1747123456.019102  Ethernet  66 bytes
0000   45 00 00 28 1a 2c 40 00  40 06 c3 ed c0 a8 01 0a  |E..(.,@.@.......|
...

2 packets captured
```

Each packet shows:
- **Packet number** and **timestamp** (seconds.microseconds since epoch)
- **Link type** and **on-wire length** (with `[truncated to N]` if snaplen applies)
- **Hex dump:** 16 bytes per row — offset, two groups of 8 hex bytes, then a `|printable ASCII|` column

---

## The replay example

The `replay` example sends the packets in a pcap/pcapng file out of an interface, tcpreplay-style. It demonstrates the `Injector` API. Like live capture, it needs elevated privileges.

```bash
# Replay every packet as fast as possible
sudo cargo run --example replay -p pkttap -- traffic.pcap eth0

# Replay only DNS traffic, keeping the original spacing between packets
sudo cargo run --example replay -p pkttap -- traffic.pcap eth0 --filter "udp port 53" --realtime

# Replay the first 10 packets onto loopback for a local test
sudo cargo run --example replay -p pkttap -- traffic.pcap lo --count 10
```

```
replaying traffic.pcap onto lo  link-type: Ethernet  filter: <none>  timing: original
6 packets (324 bytes) sent in 0.404s
```

The file's link type must match the interface's, since frames are sent unmodified. Packets that were truncated by the original capture's snaplen are skipped, because they are not the frames that were on the wire.

---

## Benchmarks

pkttap ships a [Criterion](https://bheisler.github.io/criterion.rs/book/) benchmark suite covering capture throughput, write throughput, packet allocation cost, and filter compilation overhead.

```bash
cargo bench -p pkttap
```

HTML reports with per-benchmark time series and violin plots are written to `target/criterion/`. Open `target/criterion/report/index.html` in a browser after the run.

| Benchmark | What it measures |
|-----------|-----------------|
| `file_capture/throughput` | Raw read rate over a 1 000-packet synthetic pcap file |
| `file_capture/with_filter_tcp` | Same read path with a "tcp" BPF filter applied in the pktbaffle software VM |
| `dump_write/throughput` | Write rate for 1 000 packets to a temp pcap file |
| `packet_construction` | Per-packet `Packet::new` / `Vec` allocation cost for a 60-byte frame |
| `filter_compilation` | Parse + codegen cost for a representative filter expression |

---

## Filter expression language

pkttap uses [pktbaffle](../) to compile filter expressions. The same libpcap / `tcpdump` syntax applies, with [a few differences](../pktbaffle/README.md#differences-from-libpcap):

```
tcp port 443                       # HTTPS
udp port 53                        # DNS
icmp                               # all ICMP
host 192.168.1.1                   # to/from a specific host
src net 10.0.0.0/8                 # from an entire network
tcp and port 22                    # SSH
not port 22                        # everything except SSH
(port 80 or port 443) and tcp      # web traffic
vlan 100                           # VLAN 100
inbound and tcp                    # TCP not sent by this host (live on Linux, or a cooked pcap file)
tcp[tcpflags] & tcp-syn != 0       # SYN packets (new connections)
len > 1200                         # large packets
ether host aa:bb:cc:dd:ee:ff       # specific MAC address
```

See the [pktbaffle README](../pktbaffle/README.md) for the complete filter expression reference, including raw byte access, named constants, VLAN/MPLS, and all supported primitives.

---

## License

Licensed under the [MIT license](../LICENSE-MIT).
