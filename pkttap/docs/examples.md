# Examples and benchmarks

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
