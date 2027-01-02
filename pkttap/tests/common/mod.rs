// Shared test helpers — each integration-test binary pulls in this module but
// uses only a subset, so unused-helper warnings are expected and silenced.
#![allow(dead_code)]

use std::io::Write;

use pcap_file::Endianness;
use pkttap::{Capture, Packet};

// ── Packet byte builders ──────────────────────────────────────────────────────

pub fn eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0x00,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
        (ethertype >> 8) as u8,
        ethertype as u8,
    ];
    f.extend_from_slice(payload);
    f
}

pub fn tcp_frame(dst_port: u16) -> Vec<u8> {
    let ip_tcp = vec![
        0x45,
        0x00,
        0x00,
        0x28,
        0x00,
        0x00,
        0x00,
        0x00,
        0x40,
        0x06,
        0x00,
        0x00,
        0xc0,
        0xa8,
        0x01,
        0x01,
        0x0a,
        0x00,
        0x00,
        0x01,
        0x30,
        0x39,
        (dst_port >> 8) as u8,
        dst_port as u8,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x50,
        0x02,
        0xff,
        0xff,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    eth_frame(0x0800, &ip_tcp)
}

pub fn udp_frame(dst_port: u16) -> Vec<u8> {
    let udp = vec![
        0x45,
        0x00,
        0x00,
        0x1c,
        0x00,
        0x00,
        0x00,
        0x00,
        0x40,
        0x11,
        0x00,
        0x00,
        0xc0,
        0xa8,
        0x01,
        0x01,
        0x0a,
        0x00,
        0x00,
        0x01,
        0x30,
        0x39,
        (dst_port >> 8) as u8,
        dst_port as u8,
        0x00,
        0x08,
        0x00,
        0x00,
    ];
    eth_frame(0x0800, &udp)
}

// ── File format helpers ───────────────────────────────────────────────────────

pub fn pcap_bytes(link_type: u32, packets: &[&[u8]]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&link_type.to_le_bytes());
    for (i, data) in packets.iter().enumerate() {
        buf.extend_from_slice(&(i as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
    }
    buf
}

/// A pcapng block whose body is `fields`, in this byte order, and then `rest`,
/// padded to 32 bits.
pub fn pcapng_block(endianness: Endianness, kind: u32, fields: &[u32], rest: &[u8]) -> Vec<u8> {
    let word = |w: u32| match endianness {
        Endianness::Little => w.to_le_bytes(),
        Endianness::Big => w.to_be_bytes(),
    };
    let padding = rest.len().next_multiple_of(4) - rest.len();
    let len = word((12 + 4 * fields.len() + rest.len() + padding) as u32);
    let fields: Vec<u8> = fields.iter().flat_map(|&f| word(f)).collect();
    [
        &word(kind)[..],
        &len,
        &fields,
        rest,
        &[0; 3][..padding],
        &len,
    ]
    .concat()
}

/// A little-endian [`pcapng_block`].
pub fn pcapng_block_le(kind: u32, fields: &[u32], rest: &[u8]) -> Vec<u8> {
    pcapng_block(Endianness::Little, kind, fields, rest)
}

/// A little-endian pcapng file.
pub fn pcapng_bytes(link_types: &[u16], packets: &[(u32, &[u8])]) -> Vec<u8> {
    // Version 1.0, and no section length.
    let mut buf = pcapng_block_le(0x0A0D0D0A, &[0x1A2B3C4D, 1, u32::MAX, u32::MAX], &[]);
    for &lt in link_types {
        buf.extend(pcapng_block_le(1, &[lt.into(), 65535], &[]));
    }
    for &(iface_id, data) in packets {
        let len = data.len() as u32;
        buf.extend(pcapng_block_le(6, &[iface_id, 0, 0, len, len], data));
    }
    buf
}

pub fn temp_file(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(bytes).unwrap();
    f
}

/// Read all packets from a file path into a Vec.
///
/// `cap.next()` yields borrowed `PacketRef`s, so each is promoted to an owned
/// `Packet` with `.to_owned()` before being collected.
pub fn read_all(path: &std::path::Path) -> Vec<Packet> {
    let mut cap = Capture::from_file(path).open().unwrap();
    let mut out = Vec::new();
    while let Some(pkt) = cap.next().unwrap() {
        out.push(pkt.to_owned());
    }
    out
}

/// The loopback interface: `lo` on Linux, `lo0` on macOS, and Npcap's loopback
/// adapter on Windows.
pub fn loopback() -> pkttap::Result<String> {
    pkttap::interfaces()?
        .into_iter()
        .find(|n| ["lo", "lo0"].contains(&n.as_str()) || n.to_lowercase().contains("loopback"))
        .ok_or_else(|| pkttap::Error::Platform("no loopback interface".into()))
}
