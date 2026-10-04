//! Tests for `CaptureBuilder::nonblocking` (issue #92).
//!
//! Live-capture tests require a real network interface and elevated privileges,
//! so they cannot run in CI. This file tests:
//!   - The builder method compiles and can be chained
//!   - Opening a live capture on a non-existent interface fails regardless of
//!     the nonblocking flag (exercises the builder/open path)
//!   - File captures are unaffected by the nonblocking flag
//!   - On Windows, an idle non-blocking capture on the Npcap loopback adapter
//!     returns `Ok(None)` (skipped when Npcap is not installed)

mod common;

use pkttap::Capture;

// ── Builder API surface ───────────────────────────────────────────────────────

/// Calling `.nonblocking(true)` on a live builder and then `.open()` on a
/// non-existent interface should fail with an error (not panic), proving the
/// code path is reachable and the flag is accepted.
#[test]
fn nonblocking_builder_on_missing_interface_returns_error() {
    let result = Capture::live("__pkttap_no_such_iface__")
        .nonblocking(true)
        .open();
    assert!(
        result.is_err(),
        "expected an error opening a non-existent interface"
    );
}

/// Disabling nonblocking (the default) on a non-existent interface also fails
/// cleanly — confirms the flag path doesn't introduce panics in either state.
#[test]
fn blocking_builder_on_missing_interface_returns_error() {
    let result = Capture::live("__pkttap_no_such_iface__")
        .nonblocking(false)
        .open();
    assert!(result.is_err());
}

/// Capture must implement `Send`, `UnwindSafe`, and `RefUnwindSafe` across all
/// platforms. Interior mutability types like `Cell` would silently strip
/// `RefUnwindSafe` (a breaking change under SemVer); `AtomicBool` is used instead.
#[test]
fn capture_is_send_and_unwind_safe() {
    fn assert_traits<T: Send + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    assert_traits::<Capture>();
}

// ── File captures ─────────────────────────────────────────────────────────────

/// Setting `.nonblocking(true)` on a file-based capture is silently ignored;
/// file captures should still open and read normally.
#[test]
fn nonblocking_flag_ignored_for_file_capture() {
    let pkt = common::tcp_frame(80);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&pkt]));

    // The nonblocking flag is only meaningful for live captures; file captures
    // should open and read without error.
    let mut cap = Capture::from_file(tmp.path())
        .nonblocking(true)
        .open()
        .expect("file capture should open successfully");

    let got = cap.next().unwrap().expect("should return the packet");
    assert_eq!(got.data(), pkt.as_slice());
    assert!(cap.next().unwrap().is_none());
}

// ── Live non-blocking over the Npcap loopback adapter (Windows) ───────────────

/// A non-blocking capture on a quiet filter returns `Ok(None)` instead of
/// blocking. Skips when Npcap or its loopback adapter is unavailable.
#[cfg(windows)]
#[test]
fn nonblocking_windows_loopback_returns_none_when_idle() {
    use std::time::{Duration, Instant};

    let lo = pkttap::interfaces().ok().and_then(|names| {
        names
            .into_iter()
            .find(|n| n.to_lowercase().contains("loopback"))
    });
    let Some(lo) = lo else {
        eprintln!("skipping: no Npcap loopback adapter");
        return;
    };
    let mut cap = match Capture::live(&lo)
        .filter("udp port 9")
        .nonblocking(true)
        .open()
    {
        Ok(cap) => cap,
        Err(e) => {
            eprintln!("skipping: cannot capture on {lo} ({e})");
            return;
        }
    };

    // Background loopback traffic could still slip through, so drain until the
    // first `Ok(None)`. The blocking path never returns `None` — it loops on
    // 100 ms read timeouts — so reaching one within the deadline shows the
    // handle really is non-blocking.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match cap.next().expect("next on a non-blocking capture") {
            None => break,
            Some(_) => assert!(
                Instant::now() < deadline,
                "non-blocking capture never reported an empty queue"
            ),
        }
    }

    // Now that the queue is empty, a subsequent next() must return immediately (<< 100 ms timeout).
    let start = Instant::now();
    let res = cap.next().expect("next on non-blocking capture");
    let elapsed = start.elapsed();
    assert!(
        res.is_none(),
        "expected None from drained non-blocking capture"
    );
    assert!(
        elapsed < Duration::from_millis(50),
        "non-blocking next() took {:?}, expected < 50ms",
        elapsed
    );
}

/// Single-threaded injection and non-blocking capture round-trip on Windows.
///
/// Demonstrates that a single thread can inject a frame and immediately retrieve
/// it using a non-blocking capture without spawning reader threads or blocking.
#[cfg(windows)]
#[test]
fn nonblocking_windows_loopback_inject_and_receive_single_threaded() {
    use pkttap::Injector;
    use std::time::{Duration, Instant};

    let lo = pkttap::interfaces().ok().and_then(|names| {
        names
            .into_iter()
            .find(|n| n.to_lowercase().contains("loopback"))
    });
    let Some(lo) = lo else {
        eprintln!("skipping live injection test: no Npcap loopback adapter");
        return;
    };

    let inj = match Injector::on_interface(&lo) {
        Ok(inj) => inj,
        Err(e) => {
            eprintln!("skipping live injection test: cannot inject on {lo} ({e})");
            return;
        }
    };

    let mut cap = match Capture::live(&lo).nonblocking(true).open() {
        Ok(cap) => cap,
        Err(e) => {
            eprintln!("skipping live capture test: cannot capture on {lo} ({e})");
            return;
        }
    };

    // Construct a loopback UDP packet (DLT_NULL prefix: 2u32 LE for AF_INET)
    let marker = b"pkttap-nonblocking-windows-loopback";
    let ip_len = 20 + 8 + marker.len() as u16;
    let mut ip = vec![
        0x45,
        0x00,
        (ip_len >> 8) as u8,
        (ip_len & 0xff) as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        17,
        0x00,
        0x00,
        127,
        0,
        0,
        1,
        127,
        0,
        0,
        1,
    ];
    let mut sum = 0u32;
    for chunk in ip.chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = (!sum as u16).to_be_bytes();
    ip[10] = csum[0];
    ip[11] = csum[1];

    let mut frame = 2u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&40000u16.to_be_bytes()); // src port 40000
    frame.extend_from_slice(&45873u16.to_be_bytes()); // dst port 45873
    frame.extend_from_slice(&((8 + marker.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(marker);

    // Drain any pre-existing packets on the interface until queue is empty
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match cap.next().expect("drain initial") {
            None => break,
            Some(_) => assert!(
                Instant::now() < drain_deadline,
                "could not drain loopback queue within deadline"
            ),
        }
    }

    // Inject the packet
    inj.send(&frame).expect("send packet");

    // Poll for the packet in non-blocking mode on the same thread
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut captured = None;
    while Instant::now() < deadline {
        if let Some(pkt) = cap.next().expect("non-blocking read") {
            if pkt.data().ends_with(marker) {
                captured = Some(pkt.data().to_vec());
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    let captured = captured.expect("packet should be received via non-blocking capture");
    assert_eq!(captured, frame);

    // Drain any remaining packets
    while let Some(extra) = cap.next().expect("drain remaining") {
        let _ = extra;
    }
    // Now queue should be empty and return None immediately
    let post_read = cap.next().expect("post drain");
    assert!(post_read.is_none());
}

/// Verify non-blocking mode on the default non-loopback interface (e.g. physical NIC).
#[cfg(windows)]
#[test]
fn nonblocking_windows_default_interface() {
    use std::time::{Duration, Instant};

    let iface = match pkttap::default_interface() {
        Ok(name) => name,
        Err(e) => {
            eprintln!("skipping default interface test: {e}");
            return;
        }
    };

    let mut cap = match Capture::live(&iface)
        .filter("udp port 59999")
        .nonblocking(true)
        .open()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("skipping: cannot capture on {iface} ({e})");
            return;
        }
    };

    // Drain any queued packets until queue reports empty
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match cap.next().expect("next on a non-blocking capture") {
            None => break,
            Some(_) => assert!(
                Instant::now() < deadline,
                "non-blocking capture never reported an empty queue"
            ),
        }
    }

    let start = Instant::now();
    let res = cap.next().expect("next on non-blocking capture");
    let elapsed = start.elapsed();
    assert!(
        res.is_none(),
        "expected None for quiet filter on default interface"
    );
    assert!(
        elapsed < Duration::from_millis(50),
        "non-blocking next() took {:?}, expected < 50ms",
        elapsed
    );
}
