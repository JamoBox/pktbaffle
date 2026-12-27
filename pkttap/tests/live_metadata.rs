//! Filters on live Linux sockets that need packet metadata: `vlan`, `inbound`
//! and `outbound` (issues #143 and #178).
//!
//! A tagged frame sent on `lo` is captured twice: as sent, with the tag in the
//! data, and as received, after the kernel moved the tag to the metadata.
//! Needs `CAP_NET_RAW`; the tests skip themselves (with a note) without it.

#![cfg(target_os = "linux")]

use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use pkttap::{Capture, FanoutGroup, FanoutMode, Injector, RingConfig};

/// The tests share `lo`, so only one may send at a time.
static LO: Mutex<()> = Mutex::new(());

/// A UDP datagram to port 45873 in VLAN `vid`, or untagged.
fn frame(vid: Option<u8>) -> Vec<u8> {
    let mut f = vec![0; 12];
    if let Some(vid) = vid {
        f.extend([0x81, 0x00, 0x20, vid]);
    }
    f.extend([0x08, 0x00, 0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0]);
    f.extend([127, 0, 0, 1, 127, 0, 0, 1]);
    f.extend([0xb3, 0x31, 0xb3, 0x31, 0, 12, 0, 0]);
    f.extend(b"vlan");
    f
}

fn injector() -> Option<Injector> {
    Injector::on_interface("lo")
        .map_err(|e| eprintln!("skipping live metadata test: cannot inject on lo ({e})"))
        .ok()
}

fn ring() -> RingConfig {
    RingConfig::new()
        .block_size(1 << 16)
        .block_count(4)
        .retire_timeout(Duration::from_millis(5))
}

/// Copies delivered of a frame in VLAN 100, one in VLAN 200 and an untagged
/// one, as libpcap 1.10.3 delivers them for the same filter.
#[test]
fn filters_match_sent_and_received_frames() {
    let _lo = LO.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tx) = injector() else { return };
    for (filter, want) in [
        ("vlan", [2, 2, 0]),
        ("vlan 100", [2, 0, 0]),
        ("not vlan", [0, 0, 2]),
        ("ip and not vlan", [0, 0, 2]),
        ("vlan 100 and udp port 45873", [2, 0, 0]),
        ("vlan and udp[0:2] = 45873", [2, 2, 0]),
        ("vlan and ip[9] = 6", [0, 0, 0]),
        ("inbound", [1, 1, 1]),
        ("outbound and udp", [0, 0, 1]),
        ("vlan 100 and inbound", [1, 0, 0]),
        ("not (outbound or vlan)", [0, 0, 1]),
    ] {
        for ring in [None, Some(ring())] {
            let mmap = ring.is_some();
            let mut cap = Capture::live("lo")
                .filter(filter)
                .nonblocking(true)
                .ring(ring)
                .open()
                .unwrap();
            let got = [Some(100), Some(200), None].map(|vid| {
                tx.send(&frame(vid)).unwrap();
                let end = Instant::now() + Duration::from_millis(60);
                let mut n = 0;
                while Instant::now() < end {
                    match cap.next().unwrap() {
                        Some(pkt) => n += pkt.data().ends_with(b"vlan") as usize,
                        None => std::thread::sleep(Duration::from_millis(2)),
                    }
                }
                n
            });
            assert_eq!(got, want, "{filter:?}, ring: {mmap}");
        }
    }
}

#[test]
fn fanout_matches_received_vlan_frames() {
    let _lo = LO.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tx) = injector() else { return };
    let mut cap = FanoutGroup::new("lo", FanoutMode::Hash)
        .filter("vlan 100 and udp")
        .into_captures(1)
        .unwrap()
        .remove(0);
    // Reads block, so do them on a thread that a failure can leave behind.
    let (done, copies) = mpsc::channel();
    std::thread::spawn(move || {
        while let Ok(Some(pkt)) = cap.next() {
            let _ = done.send(pkt.data().len());
        }
    });
    tx.send(&frame(Some(100))).unwrap();
    let mut lens = [0; 2].map(|_| copies.recv_timeout(Duration::from_secs(5)).unwrap());
    lens.sort();
    assert_eq!(lens, [46, 50], "one copy without the tag, one with it");
}
