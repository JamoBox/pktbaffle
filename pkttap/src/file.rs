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
use std::time::Duration;

use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::Block;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::{DataLink, PcapError};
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
        })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Returns the next matching packet, or `None` at EOF.
    pub fn next_packet(&mut self) -> Result<Option<PacketRef<'_>>> {
        loop {
            // Read the next packet's bytes into `self.scratch`, returning Copy
            // metadata. `self.inner` and `self.scratch` are disjoint fields, so
            // borrowing the reader and writing the buffer at once is fine.
            let meta = match &mut self.inner {
                Inner::Pcap(r) => fetch_pcap(r, &mut self.scratch)?,
                Inner::PcapNg(r) => fetch_pcapng(r, &mut self.scratch)?,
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

/// Copy `src` into `scratch` (reusing its capacity) and return the byte count.
fn fill_scratch(scratch: &mut Vec<u8>, src: &[u8]) -> usize {
    scratch.clear();
    scratch.extend_from_slice(src);
    scratch.len()
}

fn fetch_pcap(
    r: &mut PcapReader<BufReader<File>>,
    scratch: &mut Vec<u8>,
) -> Result<Option<PktMeta>> {
    let header = r.header();
    // `next_packet` rejects packets that were longer than the snaplen on the
    // wire, and does not move past a packet that it rejects (#313).
    let Some(raw) = r.next_raw_packet().transpose()? else {
        return Ok(None);
    };
    if raw.incl_len > header.snaplen {
        return Err(PcapError::InvalidField("PacketHeader incl_len > snap_len").into());
    }
    // `u32::MAX` turns off the crate's own snaplen checks.
    let pkt = raw.try_into_pcap_packet(header.ts_resolution, u32::MAX)?;
    Ok(Some(PktMeta {
        len: fill_scratch(scratch, &pkt.data),
        ts: pkt.timestamp,
        orig_len: pkt.orig_len,
        datalink: header.datalink,
    }))
}

fn fetch_pcapng(
    r: &mut PcapNgReader<BufReader<File>>,
    scratch: &mut Vec<u8>,
) -> Result<Option<PktMeta>> {
    while let Some(block) = r.next_block().transpose()? {
        let (data, interface, ts, orig_len) = match block {
            Block::EnhancedPacket(b) => (b.data, b.interface_id, b.timestamp, b.original_len),
            // Carries no timestamp, and always belongs to the first interface.
            Block::SimplePacket(b) => (b.data, 0, Duration::ZERO, b.original_len),
            Block::Packet(b) => (
                b.data,
                b.interface_id.into(),
                Duration::from_micros(b.timestamp),
                b.original_len,
            ),
            _ => continue,
        };
        let len = fill_scratch(scratch, &data);
        // The reader keeps the interfaces of the current section.
        let idb = r.interfaces().get(interface as usize);
        return Ok(Some(PktMeta {
            len,
            ts,
            orig_len,
            datalink: idb.ok_or_else(|| no_interface(interface))?.linktype,
        }));
    }
    Ok(None)
}
