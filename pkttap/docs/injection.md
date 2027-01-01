# Sending packets

`Capture` only receives. To put frames on the wire, open an **`Injector`**, pkttap's equivalent of libpcap's `pcap_inject()` / `pcap_sendpacket()`. It's useful for traffic replay, fuzzing and test tooling.

## Injecting a frame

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

## Replaying a capture file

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

The [`replay` example](examples.md#the-replay-example) builds on this with a packet count and real-time pacing.

## Sharing across threads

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

## How each platform sends

| Platform | Mechanism | Notes |
|----------|-----------|-------|
| Linux | `send()` on an `AF_PACKET` / `SOCK_RAW` socket bound to the interface | The socket uses protocol `0`, so it receives nothing |
| macOS | `write()` on a `/dev/bpf*` device | `BIOCSHDRCMPLT` is set so the kernel keeps the frame's source MAC; a reject-all read filter stops inbound traffic from buffering |
| Windows | `pcap_sendpacket()` via Npcap | Each frame is copied first, because Windows may rewrite IP header fields in the send buffer on the loopback adapter; a reject-all read filter stops inbound traffic from buffering |

Injection needs the same privileges as live capture (see [Platform notes](platforms.md#platform-notes)).
