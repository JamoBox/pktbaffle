//! `CaptureBuilder::buffer_timeout` on Windows, over the Npcap loopback adapter.
//! The Linux ring's test is in `ring.rs`.

#![cfg(windows)]

use std::time::{Duration, Instant};

use pkttap::{Capture, Injector};

/// Npcap holds a lone packet for about as long as `buffer_timeout` says.
/// Skips when Npcap or its loopback adapter is unavailable.
#[test]
fn windows_holds_a_packet_for_the_buffer_timeout() {
    let lo = pkttap::interfaces()
        .unwrap_or_default()
        .into_iter()
        .find(|n| n.to_lowercase().contains("loopback"));
    let Some(lo) = lo else {
        eprintln!("skipping: no Npcap loopback adapter");
        return;
    };

    // DLT_NULL header (AF_INET), then an IPv4 header and an odd payload length
    // to tell the frame by: `len` works whatever the link type.
    let mut frame = 2u32.to_le_bytes().to_vec();
    let ip_len = 1237u16;
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    // Protocol 253 is reserved for experiments.
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 253, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1]);
    let sum: u32 = frame[4..]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    let checksum = !((sum & 0xffff) + (sum >> 16)) as u16;
    frame[14..16].copy_from_slice(&checksum.to_be_bytes());
    frame.resize(4 + ip_len as usize, 0);
    let filter = format!("len = {}", frame.len());

    let held = |timeout: Duration| -> pkttap::Result<Duration> {
        let mut cap = Capture::live(&lo)
            .filter(filter.as_str())
            .buffer_timeout(timeout)
            .open()?;
        let inj = Injector::on_interface(&lo)?;
        let start = Instant::now();
        inj.send(&frame)?;
        cap.next()?.expect("a blocking capture returns a packet");
        Ok(start.elapsed())
    };

    let long = match held(Duration::from_millis(1500)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("skipping: cannot capture or inject on {lo} ({e})");
            return;
        }
    };
    assert!(long > Duration::from_millis(500), "held for only {long:?}");
    // Zero must not mean "until the buffer is full".
    let zero = held(Duration::ZERO).expect("capture with a zero timeout");
    assert!(zero < Duration::from_millis(500), "held for {zero:?}");
}
