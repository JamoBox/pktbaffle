//! Live capture of real loopback traffic with a filter string (#315, #306).
//!
//! macOS and Windows capture it with BSD loopback framing, and Linux with an
//! Ethernet header. The tests skip themselves, with a note, where loopback can't
//! be captured. With `PKTTAP_REQUIRE_LIVE` set, as in the nightly macOS run,
//! they fail.

mod common;

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use pkttap::{Capture, Dump, LinkType, Packet};

const LINK_TYPE: LinkType = if cfg!(target_os = "linux") {
    LinkType::Ethernet
} else {
    LinkType::BsdLoopback
};

/// Open a capture on the loopback interface, or `None` to skip the test.
fn open(filter: &str) -> Option<Capture> {
    let cap = common::loopback()
        .and_then(|lo| Capture::live(&lo).filter(filter).nonblocking(true).open());
    match cap {
        Ok(cap) => Some(cap),
        Err(e) if std::env::var_os("PKTTAP_REQUIRE_LIVE").is_none() => {
            eprintln!("skipping: cannot capture on loopback ({e})");
            None
        }
        Err(e) => panic!("cannot capture on loopback: {e}"),
    }
}

/// Filter for one of two UDP ports on `ip` while both get packets. The filter is
/// `udp dst port` and `extra`, which has to match them all.
fn captures_only_the_port(ip: &str, extra: &str) {
    let (wanted, other) = match (UdpSocket::bind((ip, 0)), UdpSocket::bind((ip, 0))) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("skipping: cannot bind to {ip} ({e})");
            return;
        }
    };
    let port = wanted.local_addr().unwrap().port();
    let filter = format!("udp dst port {port}{extra}");
    let Some(mut cap) = open(&filter) else {
        return;
    };
    assert_eq!(cap.link_type(), LINK_TYPE);

    // Each packet says where it went. Repeated, as the kernel may drop some.
    let mut got: Vec<Packet> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while got.len() < 5 && Instant::now() < deadline {
        for (to, text) in [(&other, "other"), (&wanted, "wanted")] {
            let to = to.local_addr().unwrap();
            other.send_to(text.as_bytes(), to).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
        while let Some(pkt) = cap.next().unwrap() {
            got.push(pkt.to_owned());
        }
    }
    assert!(got.len() >= 5, "captured {} packets on {ip}", got.len());
    for pkt in &got {
        assert!(pkt.data().ends_with(b"wanted"), "{pkt:?}");
        assert_eq!(pkt.link_type(), LINK_TYPE);
    }

    // The same filter finds all of them in a file.
    let dir = tempfile::tempdir().unwrap();
    for name in ["lo.pcap", "lo.pcapng"] {
        let path = dir.path().join(name);
        let mut dump = Dump::to_file(&path)
            .link_type(cap.link_type())
            .open()
            .unwrap();
        for pkt in &got {
            dump.write_packet(pkt.as_ref()).unwrap();
        }
        drop(dump);
        let mut file = Capture::from_file(&path).filter(&*filter).open().unwrap();
        assert_eq!(file.link_type(), LINK_TYPE);
        for pkt in &got {
            assert_eq!(file.next().unwrap().unwrap().data(), pkt.data());
        }
        assert!(file.next().unwrap().is_none());
    }
}

#[test]
fn filter_matches_ipv4_loopback_traffic() {
    captures_only_the_port("127.0.0.1", "");
}

#[test]
fn filter_matches_ipv6_loopback_traffic() {
    captures_only_the_port("::1", "");
}

/// The macOS kernel has no `mod` instruction, so there the filter runs in user space.
#[test]
fn filter_with_an_instruction_macos_lacks() {
    captures_only_the_port("127.0.0.1", " and ip[0] % 16 = 5");
}

/// The macOS kernel takes at most 512 instructions.
#[test]
fn filter_too_long_for_macos() {
    let hosts: String = (1..255).map(|i| format!("host 10.0.0.{i} or ")).collect();
    let extra = format!(" and ({hosts}host 127.0.0.1)");
    let prog = pktbaffle::parse(&format!("udp dst port 1{extra}"))
        .and_then(|e| pktbaffle::codegen::compile(&e, LINK_TYPE))
        .unwrap();
    assert!(prog.len() > 512, "{} instructions", prog.len());
    captures_only_the_port("127.0.0.1", &extra);
}
