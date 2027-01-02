# Capturing packets

- [Live capture](#live-capture)
  - [Listing interfaces](#listing-interfaces)
  - [Basic capture](#basic-capture)
  - [Promiscuous mode](#promiscuous-mode)
  - [Applying a filter](#applying-a-filter)
  - [Snaplen](#snaplen)
  - [Buffer timeout](#buffer-timeout)
  - [Pre-compiled filters](#pre-compiled-filters)
  - [Capture statistics](#capture-statistics)
  - [Zero-copy ring buffer (Linux)](#zero-copy-ring-buffer-linux)
- [The PacketRef and Packet types](#the-packetref-and-packet-types)
- [Error handling](#error-handling)

## Live capture

### Listing interfaces

Before starting a capture you can enumerate the available interfaces:

```rust
let interfaces = pkttap::interfaces()?;
for name in &interfaces {
    println!("{name}");
}
```

On Windows, adapter descriptions are returned (e.g., `"Realtek Gaming 2.5GbE Family Controller"`), not the names from the Windows settings (`"Wi-Fi"`, `"Ethernet"`). On Linux and macOS, system names are returned (e.g., `"eth0"`, `"en0"`).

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

`next()` blocks until a packet arrives. It returns `Ok(None)` only for file captures, at end-of-file or after an error that [reading can't go on from](files.md#reading-a-pcap-file); a live capture blocks indefinitely.

### Promiscuous mode

By default the interface only delivers packets addressed to the host. Enable promiscuous mode to receive all traffic on the segment:

```rust
let mut cap = Capture::live("eth0")
    .promiscuous(true)
    .open()?;
```

> Promiscuous mode requires root or `CAP_NET_RAW` on Linux and macOS, and administrator privileges on Windows.

### Applying a filter

Filters are compiled with [pktbaffle](../../pktbaffle/) and applied in the kernel (or Npcap driver on Windows), so only matching packets ever reach your process. This is far more efficient than filtering in userspace, which a live capture does only if [the macOS kernel refuses the filter](platforms.md#macos).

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

See [Filter expression language](../../pktbaffle/docs/filter-syntax.md) for the full syntax.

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

On Linux, compile a live filter that contains `vlan`, `inbound`, `outbound` or `ifindex` with `pktbaffle::codegen::compile_linux_live`, as `.filter()` does: the kernel keeps the direction, the interface and the VLAN tag of received frames in packet metadata, and only that program looks there.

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
| `received` | Packets the capture layer has seen, including those it then dropped. On Linux and Windows these are only the packets that match the filter; macOS counts the others too. Cumulative from capture start. |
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

See the [`stats` example](examples.md#the-stats-example) for a complete runnable demonstration.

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

    // Link type (Ethernet, RawIp, LinuxSll or BsdLoopback)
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
| `BsdLoopback` | 4-byte address family in the byte order of the capturing system, then the IP header |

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
        // Damaged capture file, or reading or writing an open file failed
        eprintln!("capture file error: {e}");
    }
}
```

**Error variants at a glance:**

| Variant | When it occurs |
|---------|----------------|
| `Error::PermissionDenied` | Insufficient privileges for live capture on Linux (macOS and Windows give `Error::Platform`), or for a file |
| `Error::Filter(pktbaffle::Error)` | Filter expression is invalid |
| `Error::Platform(String)` | Interface not found, Npcap not installed, filter string on a file or interface with an unsupported link type, etc. |
| `Error::Io(std::io::Error)` | A file can't be opened or created, or any other error from the operating system |
| `Error::Pcap(pcap_file::PcapError)` | Malformed pcap or pcapng file, a packet that the format can't hold, or a failure to read or write an open file, such as a full disk |

The `Error` type implements `std::error::Error` and `Display`, so it works with `?`, `anyhow`, `thiserror`, and similar libraries.
