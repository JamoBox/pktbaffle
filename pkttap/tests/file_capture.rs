mod common;

use common::pcapng_block_le as block;

use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{Block, PcapNgWriter};
use pcap_file::{DataLink, Endianness};
use pkttap::{dump_packets, Capture, LinkType, Packet};

#[test]
fn pcap_single_packet_roundtrip() {
    let pkt = common::tcp_frame(80);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&pkt]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();

    let got = cap.next().unwrap().expect("expected a packet");
    assert_eq!(got.data(), pkt.as_slice());
}

#[test]
fn pcap_multiple_packets_all_returned() {
    let p1 = common::tcp_frame(80);
    let p2 = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&p1, &p2]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();

    assert_eq!(cap.next().unwrap().unwrap().data(), p1.as_slice());
    assert_eq!(cap.next().unwrap().unwrap().data(), p2.as_slice());
}

#[test]
fn pcap_eof_returns_none() {
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&common::tcp_frame(80)]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();
    cap.next().unwrap().expect("first packet");
    assert!(cap.next().unwrap().is_none());
}

#[test]
fn pcap_reports_ethernet_link_type() {
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&common::tcp_frame(80)]));
    let cap = Capture::from_file(tmp.path()).open().unwrap();
    assert_eq!(cap.link_type(), LinkType::Ethernet);
}

#[test]
fn pcap_reports_raw_link_type() {
    let raw_pkt = vec![
        0x45u8, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let tmp = common::temp_file(&common::pcap_bytes(101, &[&raw_pkt]));
    let cap = Capture::from_file(tmp.path()).open().unwrap();
    assert_eq!(cap.link_type(), LinkType::RawIp);
}

#[test]
fn pcap_orig_len_preserved() {
    let pkt = common::tcp_frame(80);
    let orig = pkt.len() as u32;
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&pkt]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();

    let got = cap.next().unwrap().unwrap();
    assert_eq!(got.orig_len(), orig);
    assert!(!got.is_truncated());
}

#[test]
fn pcapng_single_packet_roundtrip() {
    let pkt = common::tcp_frame(443);
    let tmp = common::temp_file(&common::pcapng_bytes(&[1], &[(0, &pkt)]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();

    let got = cap.next().unwrap().expect("expected a packet");
    assert_eq!(got.data(), pkt.as_slice());
}

#[test]
fn pcapng_eof_returns_none() {
    let tmp = common::temp_file(&common::pcapng_bytes(&[1], &[(0, &common::tcp_frame(80))]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();
    cap.next().unwrap().expect("first packet");
    assert!(cap.next().unwrap().is_none());
}

#[test]
fn pcapng_per_packet_link_type_from_idb() {
    let eth_pkt = common::tcp_frame(80);
    let raw_pkt = vec![
        0x45u8, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let bytes = common::pcapng_bytes(&[1, 101], &[(0, &eth_pkt), (1, &raw_pkt)]);
    let tmp = common::temp_file(&bytes);
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();

    // Copy each link type out before the next `next()` call — a PacketRef
    // borrows the capture and cannot be held across iterations.
    let lt0 = cap.next().unwrap().unwrap().link_type();
    let lt1 = cap.next().unwrap().unwrap().link_type();
    assert_eq!(lt0, LinkType::Ethernet);
    assert_eq!(lt1, LinkType::RawIp);
}

#[test]
fn filter_expression_accepts_matching_packet() {
    let pkt = common::tcp_frame(80);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&pkt]));
    let mut cap = Capture::from_file(tmp.path())
        .filter("tcp port 80")
        .open()
        .unwrap();
    assert!(cap.next().unwrap().is_some());
    assert!(cap.next().unwrap().is_none());
}

#[test]
fn filter_expression_rejects_non_matching_packet() {
    let pkt = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&pkt]));
    let mut cap = Capture::from_file(tmp.path())
        .filter("tcp port 80")
        .open()
        .unwrap();
    assert!(cap.next().unwrap().is_none());
}

#[test]
fn filter_skips_non_matching_and_returns_next_match() {
    let tcp = common::tcp_frame(80);
    let udp = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&udp, &udp, &tcp, &udp]));
    let mut cap = Capture::from_file(tmp.path())
        .filter("tcp port 80")
        .open()
        .unwrap();

    let got = cap.next().unwrap().expect("should skip to TCP packet");
    assert_eq!(got.data(), tcp.as_slice());
    assert!(cap.next().unwrap().is_none());
}

/// A cooked capture (LINKTYPE_LINUX_SLL) has the direction in its header. Other
/// files do not have it.
#[test]
fn direction_filter_on_a_cooked_capture() {
    let [received, sent] = [0, 4].map(|pkttype| cooked(pkttype, &common::tcp_frame(80)));
    let tmp = common::temp_file(&common::pcap_bytes(113, &[&received, &sent]));
    for (filter, want) in [("inbound and tcp", &received), ("outbound", &sent)] {
        let mut cap = Capture::from_file(tmp.path())
            .filter(filter)
            .open()
            .unwrap();
        assert_eq!(cap.next().unwrap().unwrap().data(), want.as_slice());
        assert!(cap.next().unwrap().is_none());
    }

    let tmp = common::temp_file(&common::pcap_bytes(1, &[&common::tcp_frame(80)]));
    let cap = Capture::from_file(tmp.path()).filter("inbound").open();
    assert!(cap.is_err());
}

#[test]
fn precompiled_filter_program_works() {
    use pktbaffle::{codegen::LinkType as BpfLinkType, compile, Target};

    let compiled = compile("tcp port 80", BpfLinkType::Ethernet, Target::Classic).unwrap();
    let prog = match compiled {
        pktbaffle::Program::Classic(p) => p,
        _ => unreachable!(),
    };
    let tcp = common::tcp_frame(80);
    let udp = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&udp, &tcp]));
    let mut cap = Capture::from_file(tmp.path())
        .filter_program(prog)
        .open()
        .unwrap();

    let got = cap
        .next()
        .unwrap()
        .expect("pre-compiled filter should accept TCP");
    assert_eq!(got.data(), tcp.as_slice());
    assert!(cap.next().unwrap().is_none());
}

// ── filter() accepts Option<&str> ────────────────────────────────────────────

#[test]
fn filter_none_captures_all_packets() {
    let tcp = common::tcp_frame(80);
    let udp = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&tcp, &udp]));

    // None is equivalent to no filter, and an empty one matches everything
    // (#168) — both packets should arrive
    for filter in [None, Some(""), Some("  ")] {
        let mut cap = Capture::from_file(tmp.path())
            .filter(filter)
            .open()
            .unwrap();
        assert!(cap.next().unwrap().is_some());
        assert!(cap.next().unwrap().is_some());
        assert!(cap.next().unwrap().is_none());
    }
}

#[test]
fn filter_option_some_filters_matching() {
    let tcp = common::tcp_frame(80);
    let udp = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&udp, &tcp]));

    // Option<&str> containing Some should filter exactly as a bare &str would
    let expr: Option<&str> = Some("tcp port 80");
    let mut cap = Capture::from_file(tmp.path()).filter(expr).open().unwrap();
    let got = cap.next().unwrap().expect("should return TCP packet");
    assert_eq!(got.data(), tcp.as_slice());
    assert!(cap.next().unwrap().is_none());
}

#[test]
fn filter_option_none_captures_all_packets() {
    let tcp = common::tcp_frame(80);
    let udp = common::udp_frame(53);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&tcp, &udp]));

    // Option<&str> containing None should pass all packets through
    let expr: Option<&str> = None;
    let mut cap = Capture::from_file(tmp.path()).filter(expr).open().unwrap();
    assert!(cap.next().unwrap().is_some());
    assert!(cap.next().unwrap().is_some());
    assert!(cap.next().unwrap().is_none());
}

#[test]
fn pcap_timestamp_increases_with_packets() {
    let tmp = common::temp_file(&common::pcap_bytes(
        1,
        &[&common::tcp_frame(80), &common::tcp_frame(443)],
    ));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();

    let t1 = cap.next().unwrap().unwrap().timestamp();
    let t2 = cap.next().unwrap().unwrap().timestamp();
    assert!(t2 > t1);
}

// ── Filters and link types ───────────────────────────────────────────────────

const ETHERNET: u16 = 1;
const RAW: u16 = 101;
const LINUX_SLL: u16 = 113;
const LINUX_SLL2: u16 = 276;

/// `frame` (Ethernet) as a cooked v1 packet. `pkttype` 0 is received, 4 is sent.
fn cooked(pkttype: u8, frame: &[u8]) -> Vec<u8> {
    let header = [0, pkttype, 0, 1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0];
    [&header[..], &frame[12..]].concat()
}

/// The packets of `path` that match `filter`.
fn matching(path: &Path, filter: &str) -> Vec<Vec<u8>> {
    let mut cap = Capture::from_file(path).filter(filter).open().unwrap();
    let mut got = Vec::new();
    while let Some(pkt) = cap.next().unwrap() {
        got.push(pkt.data().to_vec());
    }
    got
}

/// #276: the filter was compiled for Ethernet whatever the interface was.
#[test]
fn pcapng_filter_uses_the_interface_link_type() {
    let (tcp, udp) = (common::tcp_frame(80), common::udp_frame(53));
    let (sent, received) = (cooked(4, &tcp), cooked(0, &tcp));
    for (link, reported, packets, filter, want) in [
        (
            RAW,
            LinkType::RawIp,
            [&tcp[14..], &udp[14..]],
            "tcp port 80",
            0,
        ),
        (RAW, LinkType::RawIp, [&tcp[14..], &udp[14..]], "udp", 1),
        (
            LINUX_SLL,
            LinkType::LinuxSll,
            [&sent, &received],
            "inbound and tcp port 80",
            1,
        ),
        (
            LINUX_SLL,
            LinkType::LinuxSll,
            [&sent, &received],
            "outbound",
            0,
        ),
    ] {
        let blocks = packets.map(|p| (0, p));
        let tmp = common::temp_file(&common::pcapng_bytes(&[link], &blocks));
        assert_eq!(matching(tmp.path(), filter), [packets[want]], "{filter}");
        let cap = Capture::from_file(tmp.path()).open().unwrap();
        assert_eq!(cap.link_type(), reported);
    }
}

#[test]
fn pcapng_filter_with_mixed_link_types() {
    let (tcp, udp) = (common::tcp_frame(80), common::udp_frame(53));
    let cooked_tcp = cooked(0, &tcp);
    let bytes = common::pcapng_bytes(
        &[RAW, ETHERNET, LINUX_SLL],
        &[
            (1, &tcp),
            (0, &udp[14..]),
            (0, &tcp[14..]),
            (2, &cooked_tcp),
            (1, &udp),
            (1, &tcp),
        ],
    );
    let tmp = common::temp_file(&bytes);
    let want = [&tcp[..], &tcp[14..], &cooked_tcp, &tcp];
    assert_eq!(matching(tmp.path(), "tcp port 80"), want);
}

/// #315: BSD loopback, here as written on macOS and on a big-endian FreeBSD.
#[test]
fn filter_on_bsd_loopback_files() {
    let (tcp, udp) = (common::tcp_frame(80), common::udp_frame(53));
    let tcp = [&[2, 0, 0, 0], &tcp[14..]].concat();
    let udp = [&[0, 0, 0, 2], &udp[14..]].concat();
    for bytes in [
        common::pcap_bytes(0, &[&tcp, &udp]),
        common::pcapng_bytes(&[0], &[(0, &tcp), (0, &udp)]),
    ] {
        let tmp = common::temp_file(&bytes);
        assert_eq!(matching(tmp.path(), "tcp port 80"), [&tcp[..]]);
        assert_eq!(matching(tmp.path(), "udp port 53"), [&udp[..]]);
        let cap = Capture::from_file(tmp.path()).open().unwrap();
        assert_eq!(cap.link_type(), LinkType::BsdLoopback);
    }
}

/// A blank filter needs no program, so any link type will do, as in libpcap
/// 1.10.3 (#168).
#[test]
fn blank_filter_works_on_unsupported_link_types() {
    let pkt: &[u8] = &[0; 20];
    let pcap = common::temp_file(&common::pcap_bytes(LINUX_SLL2.into(), &[pkt]));
    let pcapng = common::temp_file(&common::pcapng_bytes(
        &[ETHERNET, LINUX_SLL2],
        &[(0, pkt), (1, pkt)],
    ));
    for filter in ["", " \t\n"] {
        assert_eq!(matching(pcap.path(), filter), [pkt], "{filter:?}");
        assert_eq!(matching(pcapng.path(), filter), [pkt, pkt], "{filter:?}");
    }
}

/// Interface numbers start again in each section, e.g. in concatenated files.
#[test]
fn pcapng_interfaces_are_per_section() {
    let tcp = common::tcp_frame(80);
    let bytes = [
        common::pcapng_bytes(&[ETHERNET], &[(0, &tcp)]),
        common::pcapng_bytes(&[RAW], &[(0, &tcp[14..])]),
    ]
    .concat();
    let tmp = common::temp_file(&bytes);
    assert_eq!(matching(tmp.path(), "tcp port 80"), [&tcp[..], &tcp[14..]]);
}

/// A filter that the first interface can't have fails on `open`; one that only
/// a later interface can't have fails at that interface's packet, once.
#[test]
fn pcapng_filter_errors() {
    let tcp = common::tcp_frame(80);
    let received = cooked(0, &tcp);
    let open = |links: &[u16], packets: &[(u32, &[u8])], filter| {
        let tmp = common::temp_file(&common::pcapng_bytes(links, packets));
        Capture::from_file(tmp.path()).filter(filter).open()
    };
    assert!(open(&[ETHERNET], &[], "inbound").is_err());
    assert!(open(&[], &[], "tcp port").is_err(), "syntax error");
    assert!(open(&[], &[], "tcp").unwrap().next().unwrap().is_none());

    let packets: [(u32, &[u8]); 3] = [(0, &received), (1, &tcp), (0, &received)];
    let mut cap = open(&[LINUX_SLL, ETHERNET], &packets, "inbound").unwrap();
    assert!(cap.next().unwrap().is_some());
    assert!(cap.next().is_err());
    assert!(cap.next().unwrap().is_some());
    assert!(cap.next().unwrap().is_none());
}

/// As in libpcap, a packet needs an Interface Description Block before it.
#[test]
fn pcapng_packet_without_an_interface_is_an_error() {
    let tcp = common::tcp_frame(80);
    let tmp = common::temp_file(&common::pcapng_bytes(&[], &[(0, &tcp)]));
    assert!(Capture::from_file(tmp.path()).open().is_err());

    let tmp = common::temp_file(&common::pcapng_bytes(&[ETHERNET], &[(1, &tcp)]));
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();
    assert!(cap.next().is_err());
}

/// #282: these were filtered as Ethernet, with no error.
#[test]
fn filter_on_an_unsupported_link_type_is_an_error() {
    let pkt = common::tcp_frame(80);
    for bytes in [
        common::pcap_bytes(LINUX_SLL2.into(), &[&pkt]),
        common::pcapng_bytes(&[LINUX_SLL2], &[(0, &pkt)]),
    ] {
        let tmp = common::temp_file(&bytes);
        let err = Capture::from_file(tmp.path()).filter("tcp").open().err();
        let err = err.expect("open must fail").to_string();
        assert!(err.contains("276 (LINUX_SLL2)"), "{err}");

        // Without a filter there are no offsets to get wrong.
        let mut cap = Capture::from_file(tmp.path()).open().unwrap();
        assert_eq!(cap.next().unwrap().unwrap().data(), pkt);
    }

    // An interface that has no packets does no harm.
    let tmp = common::temp_file(&common::pcapng_bytes(&[ETHERNET, LINUX_SLL2], &[(0, &pkt)]));
    assert_eq!(matching(tmp.path(), "tcp"), [&pkt[..]]);
}

/// #165: `len` was the captured length. The verdicts are those of libpcap 1.10.3
/// for a 1500-byte packet cut to 60 bytes.
#[test]
fn len_filters_use_the_original_length() {
    let pkt = Packet::new(vec![0; 60], UNIX_EPOCH, 1500, LinkType::Ethernet);
    let dir = tempfile::tempdir().unwrap();
    for name in ["cut.pcap", "cut.pcapng"] {
        let path = dir.path().join(name);
        dump_packets(&path, std::slice::from_ref(&pkt), LinkType::Ethernet).unwrap();
        for (filter, want) in [
            ("greater 1000", 1),
            ("len > 1000", 1),
            ("len == 1500", 1),
            ("less 100", 0),
            ("len <= 100", 0),
        ] {
            assert_eq!(matching(&path, filter).len(), want, "{name}: {filter}");
        }
    }
}

/// #313: a packet longer than the file's snaplen was an error, and so was every
/// read after it.
#[test]
fn pcap_packets_longer_than_the_snaplen() {
    let (cut, whole) = ([1u8; 40], [2u8; 20]);
    let mut bytes = common::pcap_bytes(1, &[&cut, &whole]);
    bytes[16..20].copy_from_slice(&40u32.to_le_bytes()); // snaplen
    bytes[36..40].copy_from_slice(&1500u32.to_le_bytes()); // first original length
    let tmp = common::temp_file(&bytes);
    let got = common::read_all(tmp.path());
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].data(), got[0].orig_len()), (&cut[..], 1500));
    assert!(got[0].is_truncated());
    assert_eq!((got[1].data(), got[1].orig_len()), (&whole[..], 20));
    assert_eq!(matching(tmp.path(), "greater 1000"), [&cut[..]]);

    // As in libpcap, more captured bytes than the snaplen are cut, and 0 is no limit.
    for (snaplen, len) in [(39u32, 39), (0, 40)] {
        bytes[16..20].copy_from_slice(&snaplen.to_le_bytes());
        let got = common::read_all(common::temp_file(&bytes).path());
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].data(), got[0].orig_len()), (&cut[..len], 1500));
        assert_eq!(got[1].data(), whole);
    }

    // An invalid timestamp is an error for that packet only.
    bytes[28..32].copy_from_slice(&1_000_000u32.to_le_bytes());
    let tmp = common::temp_file(&bytes);
    let mut cap = Capture::from_file(tmp.path()).open().unwrap();
    assert!(cap.next().is_err());
    assert_eq!(cap.next().unwrap().unwrap().data(), whole);
    assert!(cap.next().unwrap().is_none());
}

/// #317: these returned the same error on every call.
#[test]
fn damaged_files_end_after_one_error() {
    let pkt = common::tcp_frame(80);
    let pcap = common::pcap_bytes(1, &[&pkt, &pkt]);
    let pcapng = common::pcapng_bytes(&[ETHERNET], &[(0, &pkt), (0, &pkt)]);
    // Where the captured length of the second packet is.
    let pcap_len = 24 + (16 + pkt.len()) + 8;
    // Where the total length of the second block is.
    let pcapng_len = 48 + (pcapng.len() - 48) / 2 + 4;
    let corrupt = |bytes: &[u8], at: usize, len: usize| {
        let mut bytes = bytes.to_vec();
        assert_eq!(bytes[at..at + 4], (len as u32).to_le_bytes());
        bytes[at..at + 4].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        bytes
    };
    for (name, bytes) in [
        ("pcap, cut", pcap[..pcap.len() - 1].to_vec()),
        ("pcap, cut in a header", pcap[..pcap_len].to_vec()),
        ("pcap, captured length", corrupt(&pcap, pcap_len, pkt.len())),
        ("pcapng, cut", pcapng[..pcapng.len() - 1].to_vec()),
        (
            "pcapng, block length",
            corrupt(&pcapng, pcapng_len, (pcapng.len() - 48) / 2),
        ),
    ] {
        let tmp = common::temp_file(&bytes);
        let mut cap = Capture::from_file(tmp.path()).open().unwrap();
        assert_eq!(cap.next().unwrap().unwrap().data(), pkt, "{name}");
        assert!(cap.next().is_err(), "{name}");
        for _ in 0..2 {
            assert!(matches!(cap.next(), Ok(None)), "{name}");
        }
    }
}

/// A pcapng block with bad contents but a good length is an error once, and
/// reading goes on with the next block.
#[test]
fn bad_pcapng_blocks_are_stepped_over() {
    let (a, b) = ([1u8; 20], [2u8; 24]);
    let good = common::pcapng_bytes(&[ETHERNET], &[(0, &a), (0, &b)]);
    let second = 48 + 32 + a.len();
    let packet =
        |captured, options: &[u8]| block(6, &[0, 0, 0, captured, 20], &[&a[..], options].concat());
    for (name, bad) in [
        ("captured length", packet(0x7fff_ffff, &[])),
        // `epb_flags` with a length of 200.
        ("option", packet(20, &[2, 0, 200, 0])),
        // An IPv4 record of 2 bytes.
        ("name resolution", block(4, &[], &[1, 0, 2, 0, 9, 9, 0, 0])),
        // `pcap-file` takes the next two for blocks that it has not fully read.
        ("name resolution without an end", block(4, &[], &[])),
        // `isb_ifrecv` with a length of 4 instead of 8.
        (
            "statistics option",
            block(5, &[0, 0, 0], &[4, 0, 4, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
        ),
    ] {
        let mut bytes = good.clone();
        bytes.splice(second..second, bad);
        let tmp = common::temp_file(&bytes);
        let mut cap = Capture::from_file(tmp.path()).open().unwrap();
        assert_eq!(cap.next().unwrap().unwrap().data(), a, "{name}");
        assert!(cap.next().is_err(), "{name}");
        assert_eq!(cap.next().unwrap().unwrap().data(), b, "{name}");
        assert!(cap.next().unwrap().is_none(), "{name}");
    }
}

/// The packets after a bad interface or section header block depend on it, so
/// they can't be read.
#[test]
fn bad_interface_and_section_blocks_end_the_capture() {
    let pkt = [1u8; 20];
    let good = common::pcapng_bytes(&[ETHERNET], &[(0, &pkt)]);
    for (name, bad) in [
        // `if_tsresol` with a length of 200.
        ("interface", block(1, &[1, 0], &[9, 0, 200, 0])),
        ("section header", block(0x0A0D0D0A, &[0, 1, 0, 0], &[])),
    ] {
        // The good file after it must not be read either.
        let tmp = common::temp_file(&[&good[..], &bad, &good].concat());
        let mut cap = Capture::from_file(tmp.path()).open().unwrap();
        assert_eq!(cap.next().unwrap().unwrap().data(), pkt, "{name}");
        assert!(cap.next().is_err(), "{name}");
        assert!(cap.next().unwrap().is_none(), "{name}");
    }
}

/// Before the first interface, a bad block must not make `open` fail, unless the
/// packets depend on it.
#[test]
fn bad_pcapng_blocks_before_the_first_interface() {
    let pkt = [1u8; 20];
    let good = common::pcapng_bytes(&[RAW], &[(0, &pkt)]);
    let open = |bad: Vec<u8>| {
        let mut bytes = good.clone();
        bytes.splice(28..28, bad); // after the section header
        let tmp = common::temp_file(&bytes);
        Capture::from_file(tmp.path())
            .open()
            .map(|cap| (cap.link_type(), common::read_all(tmp.path())))
    };
    for (name, bad) in [
        ("name resolution without an end", block(4, &[], &[])),
        ("statistics", block(5, &[0], &[])),
    ] {
        let (link_type, got) = open(bad).expect(name);
        assert_eq!(link_type, LinkType::RawIp, "{name}");
        assert_eq!(got.len(), 1, "{name}");
        assert_eq!(got[0].data(), pkt, "{name}");
    }
    for (name, bad) in [
        // `if_tsresol` with a length of 200.
        ("interface", block(1, &[1, 0], &[9, 0, 200, 0])),
        ("section header", block(0x0A0D0D0A, &[0, 1, 0, 0], &[])),
        // No interface yet, so the contents don't matter.
        ("packet", block(6, &[], &[])),
    ] {
        assert!(open(bad).is_err(), "{name}");
    }
}

/// `ip broadcast` needs the netmask, whichever order the two are set in.
#[test]
fn ip_broadcast_filter_uses_the_netmask() {
    let mut pkts = [common::tcp_frame(80), common::tcp_frame(80)];
    pkts[0][30..34].copy_from_slice(&[172, 16, 9, 255]);
    pkts[1][30..34].copy_from_slice(&[172, 16, 9, 7]);
    let tmp = common::temp_file(&common::pcap_bytes(1, &[&pkts[0], &pkts[1]]));

    let open = || Capture::from_file(tmp.path());
    let err = open().filter("ip broadcast").open().err();
    assert!(err.unwrap().to_string().contains("netmask not known"));

    let mask = [255, 255, 255, 0].into();
    for cap in [
        open().filter("ip broadcast").netmask(mask),
        open().netmask(mask).filter("ip broadcast"),
    ] {
        let mut cap = cap.open().unwrap();
        assert_eq!(cap.next().unwrap().unwrap().data(), pkts[0]);
        assert!(cap.next().unwrap().is_none());
    }
}

/// A pcapng file with one interface and one packet whose timestamp field is `raw`.
fn pcapng_with_timestamp(
    endianness: Endianness,
    options: Vec<InterfaceDescriptionOption<'static>>,
    raw: u64,
) -> Vec<u8> {
    let mut w = PcapNgWriter::with_endianness(Vec::new(), endianness).unwrap();
    w.write_block(&Block::InterfaceDescription(InterfaceDescriptionBlock {
        linktype: DataLink::ETHERNET,
        snaplen: 65535,
        options,
    }))
    .unwrap();
    let data = common::tcp_frame(80);
    w.write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
        interface_id: 0,
        // `pcap-file` writes this as a count of nanoseconds.
        timestamp: Duration::from_nanos(raw),
        original_len: data.len() as u32,
        data: data.into(),
        options: Vec::new(),
    }))
    .unwrap();
    w.into_inner()
}

#[test]
fn pcapng_timestamp_resolution_and_offset() {
    use InterfaceDescriptionOption::{IfTsOffset, IfTsResol};
    const SECS: u64 = 1_700_000_000;
    for (options, raw, secs, nanos) in [
        // Microseconds by default.
        (vec![], SECS * 1_000_000 + 123_456, SECS, 123_456_000),
        // From pkttap 0.5.0 and earlier: nanoseconds, but not declared.
        (vec![], SECS * 1_000_000_000 + 500, SECS, 500),
        (vec![IfTsResol(6)], SECS * 1_000_000 + 1, SECS, 1_000),
        (
            vec![IfTsResol(9)],
            SECS * 1_000_000_000 + 123_456_789,
            SECS,
            123_456_789,
        ),
        (vec![IfTsResol(3)], SECS * 1_000 + 5, SECS, 5_000_000),
        (vec![IfTsResol(0)], SECS, SECS, 0),
        // Finer than a nanosecond: the rest is dropped.
        (vec![IfTsResol(12)], 2_000_000_001_999, 2, 1),
        (vec![IfTsResol(127)], u64::MAX, 0, 0),
        // Powers of 2.
        (vec![IfTsResol(0x80)], SECS, SECS, 0),
        (
            vec![IfTsResol(0x80 | 10)],
            SECS * 1024 + 512,
            SECS,
            500_000_000,
        ),
        (vec![IfTsResol(0xff)], u64::MAX, 0, 0),
        // The offset is signed, and in seconds whatever the resolution.
        (vec![IfTsOffset(SECS)], 1_500_000, SECS + 1, 500_000_000),
        (
            vec![IfTsResol(9), IfTsOffset(-10i64 as u64)],
            12_000_000_000,
            2,
            0,
        ),
    ] {
        for endianness in [Endianness::Little, Endianness::Big] {
            let bytes = pcapng_with_timestamp(endianness, options.clone(), raw);
            let got = common::read_all(common::temp_file(&bytes).path());
            assert_eq!(
                got[0].timestamp(),
                UNIX_EPOCH + Duration::new(secs, nanos),
                "{options:?} {endianness:?}"
            );
        }
    }
}

#[test]
fn pcapng_timestamp_out_of_range_is_an_error() {
    use InterfaceDescriptionOption::{IfTsOffset, IfTsResol};
    for (options, raw) in [
        (vec![IfTsResol(0)], u64::MAX),
        (vec![IfTsResol(0), IfTsOffset(1)], u64::MAX),
        (vec![IfTsOffset(-1i64 as u64)], 0),
    ] {
        let mut bytes = pcapng_with_timestamp(Endianness::Little, options.clone(), raw);
        // A second section, with a valid packet.
        bytes.extend(pcapng_with_timestamp(Endianness::Little, vec![], 0));
        let tmp = common::temp_file(&bytes);
        let mut cap = Capture::from_file(tmp.path()).open().unwrap();
        let err = cap.next().unwrap_err().to_string();
        assert!(err.contains("timestamp out of range"), "{options:?}: {err}");
        // Reading goes on after it.
        assert_eq!(cap.next().unwrap().unwrap().timestamp(), UNIX_EPOCH);
        assert!(cap.next().unwrap().is_none());
    }
}

/// The obsolete Packet Block also has the high half of the timestamp first.
#[test]
fn pcapng_packet_block_timestamp() {
    const TS: u64 = 1_700_000_000_123_456;
    for endianness in [Endianness::Little, Endianness::Big] {
        let mut bytes = pcapng_with_timestamp(endianness, vec![], 0);
        // Interface and drop count, timestamp, captured and original length.
        let fields = [0, (TS >> 32) as u32, TS as u32, 4, 4];
        bytes.extend(common::pcapng_block(endianness, 2, &fields, &[0; 4]));
        let got = common::read_all(common::temp_file(&bytes).path());
        assert_eq!(
            got[1].timestamp(),
            UNIX_EPOCH + Duration::from_micros(TS),
            "{endianness:?}"
        );
    }
}
