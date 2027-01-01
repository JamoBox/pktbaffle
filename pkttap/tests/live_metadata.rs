//! Filters on live Linux sockets that need packet metadata: `vlan`, `inbound`,
//! `outbound` and `ifindex` (issues #143, #178 and #307).
//!
//! A tagged frame sent on `lo` is captured twice: as sent, with the tag in the
//! data, and as received, after the kernel moved the tag to the metadata. Both
//! must reach the caller as sent (issue #277).
//! Needs `CAP_NET_RAW`; the tests skip themselves (with a note) without it.

#![cfg(target_os = "linux")]

use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use pkttap::{Capture, FanoutGroup, FanoutMode, Injector, RingConfig, TimestampMode};

/// The tests share `lo`, so only one may send at a time.
static LO: Mutex<()> = Mutex::new(());

/// A UDP datagram to port 45873 in VLAN `vid`, or untagged.
fn frame(vid: Option<u8>) -> Vec<u8> {
    match vid {
        Some(vid) => frame_with(&[0x81, 0x00, 0x20, vid]),
        None => frame_with(&[]),
    }
}

/// The same datagram behind the VLAN tags `tags`.
fn frame_with(tags: &[u8]) -> Vec<u8> {
    let mut f: Vec<u8> = (0..6)
        .map(|i| 2 + i)
        .chain((0..6).map(|i| 0x12 + i))
        .collect();
    f.extend(tags);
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

/// Data and original length of the packets that arrive within 60 ms.
fn delivered(cap: &mut Capture) -> Vec<(Vec<u8>, u32)> {
    let end = Instant::now() + Duration::from_millis(60);
    let mut got = Vec::new();
    while Instant::now() < end {
        match cap.next().unwrap() {
            Some(pkt) => got.push((pkt.data().to_vec(), pkt.orig_len())),
            None => std::thread::sleep(Duration::from_millis(2)),
        }
    }
    got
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
        // `lo` is always interface 1.
        ("ifindex 1", [2, 2, 2]),
        ("not ifindex 1", [0, 0, 0]),
        ("ifindex 2 or vlan 100", [2, 0, 0]),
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
                let sent = frame(vid);
                tx.send(&sent).unwrap();
                let got = delivered(&mut cap);
                assert!(
                    got.iter()
                        .all(|p| *p == (sent.clone(), 50 - 4 * vid.is_none() as u32)),
                    "{filter:?}, ring: {mmap}: not as sent: {got:02x?}"
                );
                got.len()
            });
            assert_eq!(got, want, "{filter:?}, ring: {mmap}");
        }
    }
}

/// The snaplen counts the tag, and the original length includes it.
#[test]
fn restored_tags_respect_the_snaplen() {
    let _lo = LO.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tx) = injector() else { return };
    for tags in [
        &[0x81, 0, 0, 0][..],                   // priority tag: a TCI of 0
        &[0x88, 0xa8, 0x20, 100],               // 802.1ad
        &[0x88, 0xa8, 0, 100, 0x81, 0, 0, 200], // QinQ: only the outer tag moves
    ] {
        let sent = frame_with(tags);
        for snaplen in [10, 14, 17, sent.len() - 1, sent.len(), 65535] {
            for ring in [None, Some(ring())] {
                let mmap = ring.is_some();
                let mut cap = Capture::live("lo")
                    .snaplen(snaplen as u32)
                    // Its control message is the largest.
                    .timestamp_mode(TimestampMode::Hardware)
                    .nonblocking(true)
                    .ring(ring)
                    .open()
                    .unwrap();
                tx.send(&sent).unwrap();
                let want = (sent[..snaplen.min(sent.len())].to_vec(), sent.len() as u32);
                assert_eq!(
                    delivered(&mut cap),
                    [want.clone(), want],
                    "tags {tags:02x?}, snaplen {snaplen}, ring: {mmap}"
                );
            }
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
    let lens = [0; 2].map(|_| copies.recv_timeout(Duration::from_secs(5)).unwrap());
    assert_eq!(lens, [50, 50], "both copies with the tag");
}
