# Platforms

- [Platform support](#platform-support)
- [Platform notes](#platform-notes)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows](#windows)
- [Unsupported link types](#unsupported-link-types)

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

## Platform notes

### Linux

pkttap uses `AF_PACKET` / `SOCK_RAW` sockets with `SO_ATTACH_FILTER` for kernel-level cBPF filtering. No C libraries are required.

**Privileges:** The process needs `CAP_NET_RAW`. Either run as root or grant the capability:

```
sudo setcap cap_net_raw=ep ./your_binary
```

**Interface names:** Use the names shown by `ip link` or `ifconfig` (e.g., `eth0`, `enp3s0`, `wlan0`, `lo`).

**Link type:** Determined automatically by reading `/sys/class/net/<iface>/type`. Ethernet NICs and the loopback interface both report `Ethernet` (the kernel prepends a synthetic Ethernet header on loopback for `AF_PACKET`). Interfaces whose packets start with the IP header, such as TUN, WireGuard, PPP, GRE and other IP tunnels, report `RawIp`. GRE tunnels without a fixed unicast remote address also report `RawIp`, but their packets start with the outer IP and GRE headers, so filter strings see those, not the packet inside. All others, such as Wi-Fi in monitor mode, CAN and netlink monitor, are [not supported](#unsupported-link-types).

```rust
// All interfaces (including loopback)
let mut cap = Capture::live("lo").filter("icmp").open()?;
```

**Receive path:** `recvmsg()` by default, with packet arrival times taken from the kernel's `SO_TIMESTAMP` ancillary data. Opting into [`.ring()`](capture.md#zero-copy-ring-buffer-linux) switches to a `TPACKET_V3` mmap ring, which drops the per-packet syscall and copy and takes timestamps from the frame header instead (nanosecond resolution).

**VLAN tags:** the kernel moves the outermost VLAN tag of a received frame from its data to packet metadata. As libpcap does, pkttap puts it back, so `data()` holds the frame as it was on the wire, on both receive paths. The tag counts towards the snaplen and `orig_len()`. The filter runs before that, on the frame without its tag; see [Pre-compiled filters](capture.md#pre-compiled-filters).

**Multi-threaded capture:** `FanoutGroup` opens several sockets joined to one `PACKET_FANOUT` group, letting the kernel distribute packets across worker threads with no userspace fan-out layer.

### macOS

pkttap uses `/dev/bpf*` character devices with `BIOCSETF` for kernel-level cBPF filtering. No C libraries are required.

**Receive path:** each `read()` returns a batch of packets from a 512 KiB kernel buffer, the size libpcap uses.

**Filters the kernel refuses:** the kernel takes at most 512 instructions, and has none for `%` and `^`. pkttap runs such filters in user space instead, as libpcap does, with the same results. The kernel then copies every packet to the process, which takes more CPU time and fills the buffer sooner, so watch `dropped` in the [capture statistics](capture.md#capture-statistics) on a busy interface.

**Privileges:** `/dev/bpf*` is typically root-only. Either run as root or use Wireshark's `ChmodBPF` helper to grant access to a group.

**Interface names:** Use names shown by `ifconfig` (e.g., `en0`, `en1`).

**Link type:** Determined by `BIOCGDLT` after opening the device — the authoritative DLT from the kernel. `lo0` and most tunnels (`utun0`) are `BsdLoopback`: a 4-byte address family in host byte order (`2` for IPv4, `30` for IPv6), followed by the IP packet.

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

**Interface names:** use the adapter descriptions that `interfaces()` returns (e.g., `"Realtek Gaming 2.5GbE Family Controller"`), in any case. They are the `InterfaceDescription` column of `Get-NetAdapter` in PowerShell. The names in its `Name` column and in the Windows settings (`"Wi-Fi"`, `"Ethernet"`) are not found. You can also pass the raw `\Device\NPF_{GUID}` device path directly.

```rust
// Adapter description (preferred)
let mut cap = Capture::live("Realtek Gaming 2.5GbE Family Controller").filter("tcp port 443").open()?;

// Raw device path (escape hatch)
let mut cap = Capture::live(r"\Device\NPF_{4B5B2D9C-...}").open()?;

// List available interfaces
for name in pkttap::interfaces()? {
    println!("{name}");
}
```

**Loopback:** Npcap's "Adapter for loopback traffic capture" uses BSD loopback framing (`LinkType::BsdLoopback`), not Ethernet, for captured and injected frames. Each frame starts with a 4-byte address family in host byte order (`2` for IPv4, `24` for IPv6), followed by the IP packet.

**DLL search order:** pkttap looks for `wpcap.dll` in:
1. `%SystemRoot%\System32\Npcap\` (Npcap's default install path)
2. `%SystemRoot%\System32\` (WinPcap legacy / manually placed)
3. Directories on `%PATH%`

## Unsupported link types

An interface can have a link type that `LinkType` lacks, such as Wi-Fi in monitor mode. As for [files](files.md#link-type-detection), a filter string is then an error, unless it is blank. Without one the capture works, but `link_type()` reports `Ethernet`.
