//! pcap / pcapng file writing via the `pcap-file` crate.
//!
//! Format is chosen by file extension: `.pcap` → classic pcap,
//! `.pcapng` → pcapng. The caller must supply a `LinkType` before
//! calling `open()`.

use std::borrow::Cow;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{Block, PcapNgWriter};
use pcap_file::Endianness;

use crate::codec::link_type_to_datalink;
use crate::error::{Error, Result};
use crate::packet::{LinkType, PacketRef};

enum Inner {
    Pcap(PcapWriter<File>),
    PcapNg(PcapNgWriter<File>),
}

/// A packet sink that writes to a pcap or pcapng file.
///
/// Open via [`Dump::to_file`] and its builder. Write packets one at a
/// time with [`write_packet`][Dump::write_packet]. Each goes to the operating
/// system at once, so there is nothing to flush, and dropping the `Dump` closes the
/// file.
///
/// For a list of packets, [`dump_packets`](crate::dump_packets) does it all in one
/// call.
///
/// # Example
///
/// Save the next 100 packets of a live capture:
///
/// ```no_run
/// use pkttap::{Capture, Dump};
///
/// let mut cap = Capture::live("eth0").open()?;
/// let mut dump = Dump::to_file("out.pcap")
///     .link_type(cap.link_type())
///     .open()?;
///
/// for _ in 0..100 {
///     if let Some(pkt) = cap.next()? {
///         dump.write_packet(pkt)?;
///     }
/// }
/// # Ok::<(), pkttap::Error>(())
/// ```
///
/// # Timestamps
///
/// A `.pcap` file holds microseconds, so the rest of a timestamp is lost. A
/// `.pcapng` file holds nanoseconds.
pub struct Dump {
    inner: Inner,
}

/// Builder for a [`Dump`], from [`Dump::to_file`].
///
/// # Example
///
/// ```
/// use pkttap::{Dump, LinkType};
///
/// # let dir = tempfile::tempdir()?;
/// # let path = dir.path().join("out.pcapng");
/// let dump = Dump::to_file(&path) // ends in .pcapng
///     .link_type(LinkType::Ethernet)
///     .open()?;
/// # Ok::<(), pkttap::Error>(())
/// ```
pub struct DumpBuilder {
    path: PathBuf,
    link_type: Option<LinkType>,
}

impl Dump {
    /// Begin building a file dump at `path`, which has to end in `.pcap` or
    /// `.pcapng`. Nothing happens to the file before
    /// [`open`](DumpBuilder::open).
    pub fn to_file(path: impl AsRef<Path>) -> DumpBuilder {
        DumpBuilder {
            path: path.as_ref().to_owned(),
            link_type: None,
        }
    }

    /// Write one packet to the file.
    ///
    /// Takes a borrowed [`PacketRef`] — the form a [`Capture`](crate::Capture)
    /// yields, so live/file pipelines pass it straight through. To write an
    /// owned [`Packet`](crate::Packet), borrow it with
    /// [`Packet::as_ref`](crate::Packet::as_ref).
    ///
    /// The link type of the packet is not checked against that of the file.
    ///
    /// # Errors
    ///
    /// [`Error::Pcap`] if writing fails, for example because the disk is full, or if
    /// a `.pcap` file can't hold the packet: it has over 65,535 bytes of data, or
    /// more than its [`orig_len`](PacketRef::orig_len).
    ///
    /// It is also an error if the format can't hold the timestamp: after the year
    /// 2106 for pcap, or 2554 for pcapng.
    pub fn write_packet(&mut self, pkt: PacketRef<'_>) -> Result<()> {
        let ts = pkt
            .timestamp()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        match &mut self.inner {
            Inner::Pcap(w) => w.write_packet(&PcapPacket {
                timestamp: ts,
                orig_len: pkt.orig_len(),
                data: Cow::Borrowed(pkt.data()),
            })?,
            Inner::PcapNg(w) => {
                // `pcap-file` would drop the high bits of a larger timestamp.
                if u64::try_from(ts.as_nanos()).is_err() {
                    return Err(Error::Platform(
                        "pcapng files can't hold a timestamp after the year 2554".into(),
                    ));
                }
                w.write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: ts,
                    original_len: pkt.orig_len(),
                    data: Cow::Borrowed(pkt.data()),
                    // Vec::new() is guaranteed not to heap-allocate; vec![] is
                    // semantically identical in current Rust but less explicit.
                    // This is in the per-packet hot path, so zero-allocation
                    // behaviour must be preserved.
                    options: Vec::new(),
                }))?
            }
        };
        Ok(())
    }

    /// Flush any internal buffer to the OS.
    ///
    /// `File`-backed writers have no Rust-level buffer, so this is a no-op
    /// that always returns `Ok(())`. It exists so callers can use a uniform
    /// flush-at-checkpoint pattern without conditional logic. It does not make
    /// the operating system write the data to disk.
    pub fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

impl Drop for Dump {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl DumpBuilder {
    /// Set the link-layer type recorded in the file header. Required.
    ///
    /// It has to be that of the packets. For those of a capture, pass
    /// [`Capture::link_type`](crate::Capture::link_type).
    pub fn link_type(mut self, lt: LinkType) -> Self {
        self.link_type = Some(lt);
        self
    }

    /// Open the file and write the format header.
    ///
    /// An existing file is overwritten.
    ///
    /// # Errors
    ///
    /// - [`Error::Platform`] if [`link_type`](Self::link_type) was not set, or if
    ///   the extension is not `.pcap` or `.pcapng` in any case. No file is
    ///   created or overwritten then.
    /// - [`Error::Io`] or [`Error::PermissionDenied`] if the file can't be created.
    /// - [`Error::Pcap`] if the header can't be written.
    pub fn open(self) -> Result<Dump> {
        let lt = self.link_type.ok_or_else(|| {
            Error::Platform(
                "Dump::open requires a link type — call .link_type() on the builder".into(),
            )
        })?;
        let datalink = link_type_to_datalink(lt)?;

        let ext = self
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Each arm creates the file itself, so that an unknown extension leaves an
        // existing file alone.
        let inner = match ext.as_str() {
            "pcap" => {
                let header = PcapHeader {
                    datalink,
                    // libpcap expects the address family of BSD loopback packets,
                    // which is in host byte order, in that of the file.
                    endianness: Endianness::native(),
                    ..Default::default()
                };
                let w = PcapWriter::with_header(File::create(&self.path)?, header)?;
                Inner::Pcap(w)
            }
            "pcapng" => {
                let mut w = PcapNgWriter::new(File::create(&self.path)?)?;
                w.write_block(&Block::InterfaceDescription(InterfaceDescriptionBlock {
                    linktype: datalink,
                    snaplen: 65535,
                    // `pcap-file` writes nanoseconds; the default is microseconds.
                    options: vec![InterfaceDescriptionOption::IfTsResol(9)],
                }))?;
                Inner::PcapNg(w)
            }
            other => {
                return Err(Error::Platform(format!(
                    "unknown extension '.{other}': Dump requires .pcap or .pcapng"
                )))
            }
        };

        Ok(Dump { inner })
    }
}
