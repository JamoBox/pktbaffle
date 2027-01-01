//! pcap / pcapng file reading via the `pcap-file` crate.
//!
//! The BPF VM (pktbaffle `vm` feature) applies the filter in userspace
//! against each packet's raw bytes. A filter string is compiled for the link
//! type of the packet's interface, once for each link type.
//!
//! Each packet's bytes are copied once into a reusable `scratch` buffer and
//! yielded as a borrowed [`PacketRef`]. The buffer grows to the largest packet
//! seen and is then reused, so steady-state capture performs no per-packet heap
//! allocation. (`pcap-file` itself reads into a reused internal buffer and would
//! let us borrow directly, but the filter-skip loop here would then hit the
//! borrow checker's lending limitation; copying into our own buffer keeps the
//! code in safe Rust.)

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::Block;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::{DataLink, Endianness, PcapError};
use pktbaffle::ast::Expr;
use pktbaffle::bpf::Program;

use crate::capture::{parse_filter, FilterSpec};
use crate::codec::datalink_to_link_type;
use crate::error::{Error, Result};
use crate::packet::{LinkType, PacketRef};

/// Copy index metadata for one packet read into the scratch buffer: the number
/// of bytes written plus its timestamp, on-wire length, and link type. Returned
/// (Copy) instead of a borrow so the `PacketRef` slice is built only at the
/// caller's return point.
#[derive(Clone, Copy)]
struct PktMeta {
    len: usize,
    ts: Duration,
    orig_len: u32,
    datalink: DataLink,
}

enum Inner {
    Pcap(PcapReader<BufReader<File>>),
    PcapNg(PcapNgReader<BufReader<File>>),
}

enum Filter {
    /// Supplied by the caller; runs on every packet.
    Program(Program),
    /// Compiled for each link type on its first packet.
    Expr {
        expr: Expr,
        programs: Vec<(DataLink, Program)>,
    },
}

impl Filter {
    /// `None` for a blank string: it matches every packet, so it needs no
    /// program and works on link types we can't compile for (#168).
    fn new(spec: FilterSpec, netmask: Option<Ipv4Addr>) -> Result<Option<Self>> {
        Ok(match spec {
            FilterSpec::Program(p) => Some(Filter::Program(p)),
            FilterSpec::String(s) => {
                let expr = parse_filter(&s, netmask)?;
                (expr != pktbaffle::parse("")?).then(|| Filter::Expr {
                    expr,
                    programs: Vec::new(),
                })
            }
        })
    }

    /// The program for packets with link type `datalink`.
    fn program(&mut self, datalink: DataLink) -> Result<&Program> {
        let (expr, programs) = match self {
            Filter::Program(p) => return Ok(p),
            Filter::Expr { expr, programs } => (expr, programs),
        };
        let i = match programs.iter().position(|(dl, _)| *dl == datalink) {
            Some(i) => i,
            None => {
                let link_type = datalink_to_link_type(datalink).ok_or_else(|| {
                    Error::Platform(format!(
                        "filters do not support link type {} ({datalink:?})",
                        u32::from(datalink)
                    ))
                })?;
                programs.push((datalink, pktbaffle::codegen::compile(expr, link_type)?));
                programs.len() - 1
            }
        };
        Ok(&programs[i].1)
    }
}

pub struct FileCapture {
    inner: Inner,
    filter: Option<Filter>,
    link_type: LinkType,
    /// Reusable per-packet byte buffer that yielded `PacketRef`s borrow from.
    scratch: Vec<u8>,
    /// Set when the reader fails and can't be moved past the data it failed on.
    /// Another read would fail in the same way (#317).
    failed: bool,
}

impl FileCapture {
    pub fn open(
        path: &Path,
        filter: Option<FilterSpec>,
        netmask: Option<Ipv4Addr>,
    ) -> Result<Self> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let magic = reader.fill_buf()?;
        if magic.len() < 4 {
            return Err(Error::Platform("file too short".into()));
        }

        // `None` for a pcapng file without interfaces, and so without packets.
        let (inner, datalink) = if magic.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]) {
            let mut ng = PcapNgReader::new(reader)?;
            let datalink = first_interface(&mut ng)?;
            (Inner::PcapNg(ng), datalink)
        } else {
            let pcap = PcapReader::new(reader)?;
            let datalink = pcap.header().datalink;
            (Inner::Pcap(pcap), Some(datalink))
        };
        let mut filter = filter
            .map(|f| Filter::new(f, netmask))
            .transpose()?
            .flatten();
        if let (Some(filter), Some(datalink)) = (&mut filter, datalink) {
            // Report a filter that can't be compiled now, not at the first packet.
            filter.program(datalink)?;
        }
        Ok(Self {
            inner,
            filter,
            link_type: link_type_or_ethernet(datalink),
            scratch: Vec::new(),
            failed: false,
        })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Returns the next matching packet, or `None` at EOF and after the reader
    /// has failed.
    pub fn next_packet(&mut self) -> Result<Option<PacketRef<'_>>> {
        if self.failed {
            return Ok(None);
        }
        loop {
            // Read the next packet's bytes into `self.scratch`, returning Copy
            // metadata. `self.inner` and `self.scratch` are disjoint fields, so
            // borrowing the reader and writing the buffer at once is fine.
            let meta = match &mut self.inner {
                Inner::Pcap(r) => fetch_pcap(r, &mut self.scratch, &mut self.failed)?,
                Inner::PcapNg(r) => fetch_pcapng(r, &mut self.scratch, &mut self.failed)?,
            };
            let Some(meta) = meta else { return Ok(None) };

            // self.inner is no longer borrowed here, so we can borrow self.filter.
            // On a filter miss we `continue`, which never holds the slice below —
            // so the borrowed PacketRef is created only on the return path.
            if let Some(filter) = &mut self.filter {
                let prog = filter.program(meta.datalink)?;
                if !prog.matches_with_len(&self.scratch[..meta.len], meta.orig_len) {
                    continue;
                }
            }

            return Ok(Some(PacketRef::new(
                &self.scratch[..meta.len],
                meta.ts.as_secs(),
                meta.ts.subsec_nanos(),
                meta.orig_len,
                link_type_or_ethernet(Some(meta.datalink)),
            )));
        }
    }
}

/// The link type to report. `LinkType` has no value for one we don't support, so
/// that is `Ethernet`; filters use [`Filter::program`], which returns an error.
fn link_type_or_ethernet(datalink: Option<DataLink>) -> LinkType {
    datalink
        .and_then(datalink_to_link_type)
        .unwrap_or(LinkType::Ethernet)
}

/// Read up to the first Interface Description Block and return its link type, or
/// `None` if the file has none.
fn first_interface(r: &mut PcapNgReader<BufReader<File>>) -> Result<Option<DataLink>> {
    while let Some(block) = r.next_block().transpose()? {
        match block {
            Block::InterfaceDescription(idb) => return Ok(Some(idb.linktype)),
            Block::EnhancedPacket(_) | Block::SimplePacket(_) | Block::Packet(_) => {
                return Err(no_interface(0));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn no_interface(id: u32) -> Error {
    Error::Platform(format!(
        "pcapng packet from interface {id}, which the file does not describe"
    ))
}

/// pkttap 0.5.0 and earlier wrote nanoseconds to pcapng files without declaring
/// it. A timestamp above this with no `if_tsresol` is taken for one of those: it
/// is after the year 5000 in microseconds, but 1973 in nanoseconds.
const MAX_DEFAULT_MICROS: u64 = 100_000_000_000_000_000;

/// Convert `raw`, the timestamp field of a packet from interface `idb`, to the
/// time since the Unix epoch. Its unit is set by `if_tsresol`, by default
/// microseconds, and `if_tsoffset` is a signed number of seconds to add.
///
/// `None` if `SystemTime` can't hold the result, or it is before the epoch.
fn pcapng_timestamp(raw: u64, idb: &InterfaceDescriptionBlock<'_>) -> Option<Duration> {
    let mut resol = if raw > MAX_DEFAULT_MICROS { 9 } else { 6 };
    let mut offset = 0;
    for option in &idb.options {
        match option {
            InterfaceDescriptionOption::IfTsResol(r) => resol = *r,
            InterfaceDescriptionOption::IfTsOffset(o) => offset = *o as i64,
            _ => {}
        }
    }
    // The top bit selects a power of 2 instead of 10.
    let exponent = u32::from(resol & 0x7f);
    let units_per_sec = if resol & 0x80 != 0 {
        1u128 << exponent
    } else {
        // Powers that overflow are far above `raw`, and so is the maximum.
        10u128.saturating_pow(exponent)
    };
    let raw = u128::from(raw);
    // Neither cast can truncate: `raw` fits in 64 bits, and the rest is below 1 s.
    let secs = (raw / units_per_sec) as u64;
    let nanos = (raw % units_per_sec * 1_000_000_000 / units_per_sec) as u32;
    let ts = Duration::new(secs.checked_add_signed(offset)?, nanos);
    UNIX_EPOCH.checked_add(ts).map(|_| ts)
}

/// Copy `src` into `scratch` (reusing its capacity) and return the byte count.
fn fill_scratch(scratch: &mut Vec<u8>, src: &[u8]) -> usize {
    scratch.clear();
    scratch.extend_from_slice(src);
    scratch.len()
}

/// Unwrap what the reader returned, and set `failed` if that is an error.
fn read<T>(
    next: Option<std::result::Result<T, PcapError>>,
    failed: &mut bool,
) -> Result<Option<T>> {
    let next = next.transpose();
    *failed = next.is_err();
    Ok(next?)
}

/// Sets `failed` if the reader can't go on, but not for an error in a packet that
/// it has moved past.
fn fetch_pcap(
    r: &mut PcapReader<BufReader<File>>,
    scratch: &mut Vec<u8>,
    failed: &mut bool,
) -> Result<Option<PktMeta>> {
    let header = r.header();
    // `next_packet` rejects packets that were longer than the snaplen on the
    // wire, and does not move past a packet that it rejects (#313).
    let Some(raw) = read(r.next_raw_packet(), failed)? else {
        return Ok(None);
    };
    // `u32::MAX` turns off the crate's own snaplen checks.
    let pkt = raw.try_into_pcap_packet(header.ts_resolution, u32::MAX)?;
    // As in libpcap, more bytes than the snaplen are cut, and 0 is no limit.
    let len = match header.snaplen {
        0 => pkt.data.len(),
        snaplen => pkt.data.len().min(snaplen as usize),
    };
    Ok(Some(PktMeta {
        len: fill_scratch(scratch, &pkt.data[..len]),
        ts: pkt.timestamp,
        orig_len: pkt.orig_len,
        datalink: header.datalink,
    }))
}

/// Sets `failed` as [`fetch_pcap`] does.
fn fetch_pcapng(
    r: &mut PcapNgReader<BufReader<File>>,
    scratch: &mut Vec<u8>,
    failed: &mut bool,
) -> Result<Option<PktMeta>> {
    loop {
        let endianness = r.section().endianness;
        let block = match read(r.next_block(), failed) {
            Ok(Some(block)) => block,
            Ok(None) => return Ok(None),
            Err(e) => {
                // If only the contents of the block are bad, step over it. Not
                // after an I/O error: the block may not be damaged.
                if !matches!(e, Error::Pcap(PcapError::IoError(_))) {
                    *failed = !matches!(r.next_raw_block(), Some(Ok(_)));
                }
                return Err(e);
            }
        };
        let (data, interface, raw_ts, orig_len) = match block {
            // `pcap-file` ignores the resolution and takes the field for nanoseconds.
            Block::EnhancedPacket(b) => (
                b.data,
                b.interface_id,
                Some(b.timestamp.as_nanos() as u64),
                b.original_len,
            ),
            // Carries no timestamp, and always belongs to the first interface.
            Block::SimplePacket(b) => (b.data, 0, None, b.original_len),
            Block::Packet(b) => (
                b.data,
                b.interface_id.into(),
                // The field is two 32-bit halves, high first in either byte
                // order, but `pcap-file` reads it as one 64-bit number.
                Some(match endianness {
                    Endianness::Little => b.timestamp.rotate_left(32),
                    Endianness::Big => b.timestamp,
                }),
                b.original_len,
            ),
            _ => continue,
        };
        let len = fill_scratch(scratch, &data);
        // The reader keeps the interfaces of the current section.
        let idb = r
            .interfaces()
            .get(interface as usize)
            .ok_or_else(|| no_interface(interface))?;
        let ts = match raw_ts {
            Some(raw) => pcapng_timestamp(raw, idb).ok_or_else(|| {
                Error::Platform(format!(
                    "pcapng packet from interface {interface} has a timestamp out of range"
                ))
            })?,
            None => Duration::ZERO,
        };
        return Ok(Some(PktMeta {
            len,
            ts,
            orig_len,
            datalink: idb.linktype,
        }));
    }
}
