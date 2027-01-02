# Changelog

All notable changes to **pkttap** are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2027-01-02

### Added

- **Documentation for every public item** (#308), with examples for the main ones
  and a front page that covers files, non-blocking mode, errors, privileges and
  platforms. The docs.rs page marks what is Linux only. The docs of
  `Error::WouldBlock`, `Dump`, `default_interface`, `CaptureStats::received` and
  two `FanoutMode`s no longer promise things that don't happen, and interface
  names on Windows are described as the adapter descriptions they are.
- **`CaptureBuilder::netmask` and `FanoutGroup::netmask`**
  ([#159](https://github.com/JamoBox/pktbaffle/issues/159)) give the IPv4 netmask
  that `ip broadcast` in a filter string needs, as in libpcap.
- **`ifindex N` in the filter string of a live capture on Linux**
  ([#307](https://github.com/JamoBox/pktbaffle/issues/307)), as in libpcap.
- **`LinkType::BsdLoopback`** (#315), in live captures, files and `Dump`.

### Changed

- **Breaking: `LinkType` is `#[non_exhaustive]`** (#315). A `match` on it needs a
  `_` arm.
- **Breaking: pkttap now uses pktbaffle 0.4.** Code that passes a program to
  `filter_program`, or uses pktbaffle's types next to pkttap's, has to move to
  pktbaffle 0.4 too. Filter strings follow its changes, several of which change
  what an existing filter matches or make it an error; the main ones are below,
  and its changelog has the rest.
- **Breaking: a filter string on an interface with an unsupported link type is an
  error** (#315, #325), as for files, e.g. Wi-Fi in monitor mode or netlink
  monitor. Such captures were
  filtered as Ethernet, or on Linux as raw IP. Without a filter they still work,
  and `link_type()` is now `Ethernet` for them on Linux too.
- **Breaking: some filter strings that libpcap rejects are now errors**
  ([#179](https://github.com/JamoBox/pktbaffle/issues/179)) when opening the
  capture: primitives side by side, such as `host 10.0.0.1 port 80`
  (write `and` or `or` between them), and a protocol that does not go with
  the address or port after it, such as `tcp host 10.0.0.1` or `ip port 80`
  (write `tcp and host 10.0.0.1`).
- **Errors in a filter string quote it and give a byte offset**
  ([#211](https://github.com/JamoBox/pktbaffle/issues/211)).
- **Breaking: `ip broadcast` in a filter string needs a netmask**
  ([#159](https://github.com/JamoBox/pktbaffle/issues/159)), and matches
  destinations whose host bits are all ones or all zeros. Without a netmask,
  opening the capture is now an error. It matched only 255.255.255.255, for which
  you can write `ip dst host 255.255.255.255`.

### Fixed

- **Live capture works on macOS** (#315). Reading the first packet failed with
  "Invalid argument", because the read buffer was not the size that the kernel
  requires, and packet headers were decoded with the wrong layout. The kernel
  buffer is now 512 KiB, as in libpcap, and not 4 KiB, which would have cut large
  packets short.
- **Filters work on loopback on macOS (`lo0`) and Windows** (#315). They were
  compiled for Ethernet, so they looked at the wrong bytes. `link_type()` is now
  `BsdLoopback` there and not `Ethernet`, and `Dump` labels files accordingly. On
  macOS this also fixes filters on tunnels, such as `utun0`, and on both systems
  those on raw IP interfaces.
- **Filters that the macOS kernel refuses work in live captures** (#306): those
  with `%` or `^` on packet fields or `len`, and those of more than 512
  instructions, such as a long list of hosts. Opening the capture failed. They now
  run in user space, as in libpcap.
- **`Dump` writes `.pcap` files in the byte order of the host** (#315), as it does
  `.pcapng` files, and not always big-endian. tcpdump filters such as `ip` and `udp`
  matched nothing in files of loopback packets.
- **Opening a capture on Windows lists the devices once** (#99) and opens one
  handle. It did both twice.
- **`Dump` and `dump_packets` leave the file alone if its extension is not
  supported** (#310). They returned an error, but had already emptied an existing
  file or created an empty one.
- **An empty or blank filter string captures every packet** (#168), as in
  libpcap, including from files with an unsupported link type. `open` returned a
  parse error.
- **Filters on pcapng files use the link type of each packet's interface**
  (#276). They were always compiled for Ethernet, so they gave wrong results for
  raw IP and cooked captures, and `inbound` and `outbound` were rejected. Files
  with several link types work too. `Capture::link_type()` now returns the type
  of the first interface, as documented, instead of always `Ethernet`.
- **A filter string on a file with an unsupported link type is an error** (#282)
  that names the link type, e.g. `276 (LINUX_SLL2)`. Such files were filtered as
  Ethernet. They can still be read without a filter.
- **`len`, `less` and `greater` use the original packet length in files** (#165),
  as in libpcap, not the length that the snaplen left.
- **Interface numbers start again in each section of a pcapng file**, e.g. in
  concatenated files. Packets of later sections got the link types of the first.
- **A pcapng packet from an interface that the file does not describe is an
  error**, as in libpcap. It was read as Ethernet.
- **pcap files with packets cut short by the snaplen can be read** (#313), e.g.
  from `tcpdump -s`. A packet longer than the snaplen on the wire was an error,
  and so was every read after it. As in libpcap, a packet with more captured
  bytes than the snaplen is cut to it, and a snaplen of 0 means no limit; both
  were errors. After a packet with an invalid timestamp, `next()` now goes on
  with the next packet.
- **Reading a damaged file ends** (#317). If the file ends in the middle of a
  packet, or a captured length in a pcap file is corrupt, `next()` returns the
  error once and then `Ok(None)`. After a pcapng block with bad contents but an
  intact length, it goes on with the next block, unless it is an interface or
  section header block, which later packets depend on. It returned the same error
  on every call, so a program that skips errors never finished.
- **A bad pcapng block before the first interface is ignored** (#327), as in
  libpcap, unless it is a packet, interface or section header block. It made
  `open()` fail, although the packets could be read.
- **pcapng timestamps use the resolution and offset of their interface**
  (#312). They were always taken for nanoseconds, so packets from files in
  microseconds, the default of the format, were dated January 1970. A timestamp
  that is before 1970, or that `SystemTime` can't hold, is an error.
- **pcapng files from `Dump` say that their timestamps are in nanoseconds**
  (#312). Other tools took them for microseconds and showed wrong times. pkttap
  still reads files from earlier versions, except for packets dated before March
  1973: a timestamp with no declared resolution that would be after the year 5000
  is taken for nanoseconds.
- **`Dump` returns an error for a timestamp that pcapng can't hold**, after the
  year 2554. It wrote a wrong time.
- **`CaptureBuilder::buffer_timeout` takes effect.** It was ignored. It now sets
  Npcap's read timeout on Windows, `BIOCSRTIMEOUT` on macOS and the ring's
  `retire_timeout` on Linux. Without a ring, Linux delivers each packet at once,
  so there it still has no effect. Captures that don't set it behave as before.
- **A ring's `retire_timeout` above 65,535 ms no longer wraps to a short one.**
  Many kernels store it in 16 bits, so 65,536 ms held packets for only a few
  milliseconds. Longer timeouts now count as 65,535 ms.
- **Linux live captures deliver VLAN-tagged frames with their tag** (#277), with
  and without a ring. The kernel moves the outermost tag to packet metadata, and
  it was left out of the data and of saved files. As in libpcap, it now counts
  towards the snaplen and `orig_len()`. Code that relied on received frames being
  untagged now finds the EtherType 4 bytes further on.
- **Docs: the README covers the essentials**, and the details moved to `docs/`.

## [0.5.0] - 2026-12-27

### Added

- **Non-blocking live capture on Windows.** `CaptureBuilder::nonblocking(true)`
  now calls Npcap's `pcap_setnonblock` (added to the dynamically loaded
  function table), and `Capture::next` returns `Ok(None)` when no packet is
  ready, matching Linux and macOS. Previously `open()` returned an error on
  Windows when non-blocking mode was requested.
- **`inbound` and `outbound` in filter strings**, for Linux live captures and
  cooked (`LINKTYPE_LINUX_SLL`) pcap files (#178).

### Fixed

- **`vlan` filters on Linux live captures match received tagged frames**, and
  `not vlan` rejects them (#143). The kernel moves the tag out of the packet
  data, where the filter looked for it. Callers of `filter_program` need
  `pktbaffle::codegen::compile_linux_live` for this.
- Filter strings follow the changes in pktbaffle 0.3.0, several of which change
  what an existing filter matches; see its changelog.

## [0.4.0] - 2026-10-02

### Added

- **`Injector`** — sends raw link-layer frames onto a network interface, the
  transmit counterpart to `Capture` and pkttap's equivalent of libpcap's
  `pcap_inject()` ([#93]). Use it for traffic replay, fuzzing, and test tooling.

  ```rust
  use pkttap::{Capture, Injector};

  // Replay a capture file onto an interface
  let inj = Injector::on_interface("eth0")?;
  let mut cap = Capture::from_file("traffic.pcap").open()?;
  while let Some(pkt) = cap.next()? {
      inj.send(pkt.data())?;
  }
  ```

  - Frames are sent **unmodified**: no header is added and no address is
    rewritten. `Injector::link_type()` reports the framing frames must use.
  - Transmit-only: an idle injector queues no inbound traffic in the kernel.
  - `send()` takes `&self` and `Injector` is `Send + Sync` on every platform,
    so one injector can be shared across threads behind an `Arc`.
  - Platform implementations:
    - **Linux**: `send()` on an `AF_PACKET` / `SOCK_RAW` socket bound to the
      interface. The socket uses protocol `0`, so it never receives.
    - **macOS**: `write()` on a `/dev/bpf*` device, with `BIOCSHDRCMPLT` set so
      the kernel keeps the frame's source MAC, and a reject-all read filter.
    - **Windows**: `pcap_sendpacket()` via Npcap (added to the dynamically
      loaded function table), with a reject-all read filter. Each frame is
      copied into an internal buffer first, because Windows can write into the
      send buffer: on the loopback adapter it rewrites the IP ID and checksum.

  Needs the same privileges as live capture. See
  [ADR 0006](../pktbaffle/docs/adr/0006-packet-injection.md) for the design
  rationale.

- **`replay` example** (`examples/replay.rs`) — replays a pcap/pcapng file
  out of an interface, with an optional filter, a packet count, and
  `--realtime` pacing that keeps the original spacing between packets:
  ```
  sudo cargo run --example replay -p pkttap -- traffic.pcap eth0 --realtime
  ```

- **`TimestampMode` enum** — controls the kernel timestamp source for live
  captures ([#94]). Two variants:
  - `Software` (default): `SO_TIMESTAMPNS` — kernel assigns a nanosecond
    timestamp at the socket receive queue. Replaces the previous
    `SystemTime::now()` call (see [#88]) with a value that reflects when the
    packet actually arrived rather than when userspace was scheduled.
  - `Hardware`: `SO_TIMESTAMPING` — requests a raw NIC hardware timestamp
    (Linux only). pkttap uses the raw hardware field from `scm_timestamping[2]`
    when non-zero and automatically falls back to the software field
    (`scm_timestamping[0]`) when the NIC driver does not support hardware
    timestamping. macOS and Windows silently use their platform-default
    timestamps.

  ```rust
  use pkttap::{Capture, TimestampMode};

  // Default — kernel software timestamp (nanosecond, much better than SystemTime::now())
  let mut cap = Capture::live("eth0").open()?;

  // Hardware timestamp for latency-sensitive workloads (Linux + supported NIC)
  let mut cap = Capture::live("eth0")
      .timestamp_mode(TimestampMode::Hardware)
      .open()?;
  ```

  Check NIC hardware timestamp support with `ethtool -T <iface>`.

- **`CaptureBuilder::timestamp_mode()`** — builder method to set the
  [`TimestampMode`] for a live capture ([#94]).

- **`RingConfig` / `CaptureBuilder::ring`** (Linux only) — capture through a
  `TPACKET_V3` mmap ring buffer instead of `recvmsg()` ([#90]). The default
  Linux path costs a syscall and a kernel→userspace copy per packet; the ring
  has the kernel write frames straight into memory shared with the process and
  flip a per-block status word, so reading a packet costs neither. Capturing
  2 000 packets on loopback issues 2 007 `recvmsg` calls on the default path
  and zero receive syscalls through the ring.

  ```rust
  use pkttap::{Capture, RingConfig};

  let mut cap = Capture::live("eth0")
      .filter("tcp port 443")
      .ring(RingConfig::new())
      .open()?;

  while let Some(pkt) = cap.next()? {
      // pkt borrows directly from the ring — nothing was copied.
  }
  ```

  - Opt-in per capture: without `.ring()` the `recvmsg()` path is unchanged.
  - Same filter, snaplen, `stats()`, blocking/non-blocking behaviour and
    borrowed `PacketRef` as the default path; timestamps now come from the
    frame header at nanosecond resolution.
  - `RingConfig` tunes the geometry — `block_size` (default 256 KiB),
    `block_count` (default 16, so a 4 MiB ring) and `retire_timeout`
    (default 100 ms, bounding delivery latency on quiet links). Sizes are
    rounded up where the kernel requires it.
  - Requires Linux 3.2+. If the kernel does not support `TPACKET_V3`, or
    cannot allocate the requested ring, `open()` returns an error naming the
    reason rather than silently falling back.
  - **`FanoutGroup::ring`** gives each member socket its own ring, so a worker
    thread reads its share of a fanout group with no syscall and no copy.

  See [ADR 0005](../pktbaffle/docs/adr/0005-tpacket-v3-ring.md) for the design
  rationale.

- **`FanoutGroup` / `FanoutMode`** (Linux only) — multi-consumer capture via
  `PACKET_FANOUT` ([#91]). `Capture` is single-threaded, so distributing
  packets across worker threads previously required a channel-based fan-out
  layer on top. `FanoutGroup` instead opens several raw sockets joined to the
  same kernel fanout group; the kernel splits the interface's traffic between
  them directly, and each member `Capture` can be moved to its own thread.

  ```rust
  use pkttap::{FanoutGroup, FanoutMode};

  let mut captures = FanoutGroup::new("eth0", FanoutMode::CpuAffinity)
      .into_captures(4)?;
  for mut cap in captures.drain(..) {
      std::thread::spawn(move || {
          while let Ok(Some(pkt)) = cap.next() {
              // process pkt
          }
      });
  }
  ```

- **`Capture::stats()`** — returns a [`CaptureStats`] struct with cumulative
  packet receive and drop counts from the kernel capture layer ([#87]).
  Non-zero `dropped` means the kernel silently discarded packets because its
  buffer was full; without this there was no way to detect loss.

  ```rust
  let s = cap.stats()?;
  println!("received={} dropped={}", s.received, s.dropped);
  ```

  Platform implementations:
  - **Linux**: `getsockopt(SOL_PACKET, PACKET_STATISTICS)`. The kernel resets
    its counters on each read; pkttap accumulates them so `received` and
    `dropped` are always totals from capture start.
  - **macOS**: `ioctl(BIOCGSTATS)` on the BPF device fd. Counters are
    cumulative; no accumulation needed.
  - **Windows**: `pcap_stats()` dynamically loaded from `wpcap.dll`. Counters
    are cumulative. Added `pcap_stats` to the Npcap function table.
  - **File capture**: always returns a zeroed `CaptureStats`.

- **`CaptureStats`** — public struct with fields `received: u64`,
  `dropped: u64`, `if_dropped: u64`. Implements `Debug`, `Clone`, `Copy`,
  `Default`, and `PartialEq`.

- **`stats` example** (`examples/stats.rs`) — captures live traffic and
  prints cumulative stats every N packets (default: 500), with a per-interval
  drop rate and a warning when loss is detected. Run with:
  ```
  cargo run --example stats -p pkttap -- eth0
  ```

### Fixed

- **Linux live capture could abort with a misaligned-pointer panic on every
  real packet.** `next_packet()` read timestamp ancillary data out of a
  plain `[u8; 128]` stack buffer, which only guarantees 1-byte alignment;
  `cmsghdr` requires 8-byte alignment for its `size_t` length field. On stack
  layouts that left the buffer misaligned, dereferencing the `CMSG_FIRSTHDR`
  pointer was undefined behavior, and Rust's runtime alignment check aborted
  the process. The buffer is now wrapped in an `#[repr(align(8))]` type so
  the ancillary-data pointers are always valid to dereference.

- **Linux: timestamps are now kernel-assigned, not userspace wall-clock**
  ([#88]). Previously, Linux live capture used `SystemTime::now()` immediately
  after `recvfrom()` returned, introducing 10–100 μs of jitter per packet under
  load. The Linux backend now uses `recvmsg()` with `SO_TIMESTAMPNS` so the
  timestamp reflects when the packet entered the kernel receive queue — matching
  the accuracy of the macOS BPF and Windows Npcap paths.

- **Linux: `recvfrom()` replaced by `recvmsg()`** — required to receive
  ancillary timestamp data. The receive buffer is still reused across calls
  (zero-copy, no per-packet allocation).

[#87]: https://github.com/JamoBox/pktbaffle/issues/87
[#88]: https://github.com/JamoBox/pktbaffle/issues/88
[#90]: https://github.com/JamoBox/pktbaffle/issues/90
[#91]: https://github.com/JamoBox/pktbaffle/issues/91
[#93]: https://github.com/JamoBox/pktbaffle/issues/93
[#94]: https://github.com/JamoBox/pktbaffle/issues/94


## [0.3.0] - 2026-06-17

Zero-copy capture: `Capture` no longer allocates a `Vec<u8>` per packet.

### Changed (breaking)

- **`Capture::next()` now yields a borrowed `PacketRef<'_>`** instead of an owned
  `Packet` ([#85]). The bytes are borrowed directly from the capture source's
  internal buffer, so capturing a packet performs no heap allocation. `Capture`
  is now a lending iterator: a `PacketRef` is valid only until the next `next()`
  call and cannot be stored across iterations (the borrow checker enforces this).
- **`Packet` is now the owned form**, produced by `PacketRef::to_owned()`. Its
  fields are no longer `pub`; read them through `data()`, `timestamp()`,
  `orig_len()`, `link_type()`, and `is_truncated()`. Added `Packet::new()`,
  `Packet::as_ref()`, and `Packet::into_data()`.
- **`Dump::write_packet()` now takes a `PacketRef<'_>` by value** instead of
  `&Packet`. A `Capture` yields a `PacketRef`, so capture→dump pipelines pass it
  straight through; to write an owned `Packet`, call `pkt.as_ref()`.

### Migration

| Before (0.2)                       | After (0.3)                                     |
|------------------------------------|-------------------------------------------------|
| `pkt.data` / `pkt.orig_len`        | `pkt.data()` / `pkt.orig_len()`                 |
| `pkt.timestamp` / `pkt.link_type`  | `pkt.timestamp()` / `pkt.link_type()`           |
| store / return a captured `Packet` | `let owned = pkt.to_owned();`                   |
| `dump.write_packet(&pkt)`          | `dump.write_packet(pkt)` (owned: `.as_ref()`)   |

Callers that process-and-discard each packet (counting, filtering, forwarding)
need only the accessor-method changes and get the no-allocation benefit for free.

### Performance

- Removes the per-packet `Vec<u8>` allocation on all live backends (Linux
  `recvfrom`, macOS BPF, Windows Npcap) and on the file path (reused scratch
  buffer). At line rate this was the dominant allocator cost. See
  [ADR 0002](../pktbaffle/docs/adr/0002-zero-copy-ring-buffer.md). A Linux
  TPACKET_V3 mmap ring (to also drop the per-packet syscall) remains future work.

[#85]: https://github.com/JamoBox/pktbaffle/issues/85
