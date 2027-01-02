//! Cross-platform packet capture with
//! [pktbaffle](https://docs.rs/pktbaffle) filter expressions, the filters of
//! `tcpdump`.
//!
//! - [`Capture`] reads packets, from a network interface or from a `.pcap` or
//!   `.pcapng` file.
//! - [`Dump`] writes packets to a `.pcap` or `.pcapng` file.
//! - [`Injector`] sends raw frames on a network interface.
//!
//! All three work on Linux, macOS and Windows. Capturing and sending need some
//! [privileges](#privileges-and-platforms); files do not.
//!
//! # Capturing packets
//!
//! ```no_run
//! use pkttap::Capture;
//!
//! let mut cap = Capture::live("eth0")
//!     .promiscuous(true)
//!     .filter("tcp port 443")
//!     .open()?;
//!
//! while let Some(pkt) = cap.next()? {
//!     // `pkt` is a borrowed PacketRef: valid until the next `next()` call.
//!     println!("{} bytes", pkt.data().len());
//! }
//! # Ok::<(), pkttap::Error>(())
//! ```
//!
//! [`interfaces`] lists the names that [`Capture::live`] takes, and
//! [`default_interface`] picks one. [`CaptureBuilder`] has the other options, such
//! as the snaplen, and [`Capture::stats`] says whether packets were lost. The
//! filter runs in the kernel, so packets that don't match cost little, except for
//! the few filters that the macOS kernel refuses, which run in user space. Its
//! syntax is described in the [filter reference].
//!
//! # Reading and writing files
//!
//! Copy the DNS packets of one file to another:
//!
//! ```no_run
//! use pkttap::{Capture, Dump};
//!
//! let mut cap = Capture::from_file("traffic.pcap")
//!     .filter("udp port 53")
//!     .open()?;
//! let mut dump = Dump::to_file("dns.pcap")
//!     .link_type(cap.link_type())
//!     .open()?;
//!
//! while let Some(pkt) = cap.next()? {
//!     dump.write_packet(pkt)?;
//! }
//! # Ok::<(), pkttap::Error>(())
//! ```
//!
//! A live capture is written the same way. The extension chooses the format of a
//! new file. When reading, it is detected from the contents.
//!
//! # Keeping packets
//!
//! [`Capture::next`] returns a [`PacketRef`], which borrows from the capture's
//! buffer. To keep a packet beyond the next call, or to send it to another
//! thread, copy it into a [`Packet`] with [`PacketRef::to_owned`].
//! [`dump_packets`] writes a list of those to a file.
//!
//! # Non-blocking capture
//!
//! By default, `next` waits for a packet. With [`CaptureBuilder::nonblocking`] it
//! returns `Ok(None)` if there is none yet, so a live capture can share a thread
//! with other work:
//!
//! ```no_run
//! use pkttap::Capture;
//! use std::time::{Duration, Instant};
//!
//! let mut cap = Capture::live("eth0").nonblocking(true).open()?;
//!
//! let end = Instant::now() + Duration::from_secs(10);
//! while Instant::now() < end {
//!     match cap.next()? {
//!         Some(pkt) => println!("{} bytes", pkt.data().len()),
//!         // Nothing to read: do something else, or wait a little.
//!         None => std::thread::sleep(Duration::from_millis(1)),
//!     }
//! }
//! # Ok::<(), pkttap::Error>(())
//! ```
//!
//! # Sending packets
//!
//! [`Injector`] writes complete link-layer frames onto an interface, the
//! equivalent of libpcap's `pcap_inject()`.
//!
//! ```no_run
//! use pkttap::Injector;
//!
//! let inj = Injector::on_interface("eth0")?;
//! # let frame: Vec<u8> = Vec::new();
//! inj.send(&frame)?; // `frame` includes its Ethernet header
//! # Ok::<(), pkttap::Error>(())
//! ```
//!
//! # Errors
//!
//! Everything that can fail returns an [`Error`]. Two are worth handling
//! separately: [`Error::Filter`], to show the user what is wrong with their filter,
//! and [`Error::PermissionDenied`].
//!
//! # Privileges and platforms
//!
//! Live capture and sending packets need:
//!
//! | Platform | Requirement | Interface names |
//! |----------|-------------|-----------------|
//! | Linux    | `CAP_NET_RAW`, or root: `sudo setcap cap_net_raw=ep ./your_binary` | `eth0`, `lo` |
//! | macOS    | Read and write permission on `/dev/bpf*`, or root | `en0` |
//! | Windows  | [Npcap](https://npcap.com), which may be set to admit only administrators | `Realtek Gaming 2.5GbE Family Controller` |
//!
//! On Windows these are adapter descriptions. Names from the Windows settings, such
//! as `Wi-Fi`, are not found.
//!
//! Packets start with an Ethernet header on loopback on Linux, but not on macOS
//! (`lo0`) and Windows: there the link type is [`LinkType::BsdLoopback`]. Filter
//! strings work on both.
//!
//! No C library is needed to build on any of them. On Windows, Npcap is loaded when
//! it is first used, and without it the calls that need it return an error.
//!
//! # Linux only
//!
//! These exist only when compiling for Linux:
//!
//! - [`CaptureBuilder::ring`] and [`RingConfig`] capture through a `TPACKET_V3`
//!   mmap ring buffer, so a packet costs neither a syscall nor a kernel→userspace
//!   copy.
//! - [`FanoutGroup`] and [`FanoutMode`] split one interface's traffic across
//!   several [`Capture`]s, one per worker thread, inside the kernel.
//!
//! # Guides
//!
//! - [Capturing packets][capture guide]: filters, snaplen, timeouts, statistics and the ring
//! - [Capture files]
//! - [Sending packets][injection guide]
//! - [Platforms]: what works where, privileges and interface names
//! - [Examples and benchmarks]: command-line programs to run or start from
//! - [Filter expression language][filter reference], and its [differences from libpcap]
//!
//! [filter reference]: https://github.com/JamoBox/pktbaffle/blob/main/pktbaffle/docs/filter-syntax.md
//! [differences from libpcap]: https://github.com/JamoBox/pktbaffle/blob/main/pktbaffle/docs/libpcap-differences.md
//! [capture guide]: https://github.com/JamoBox/pktbaffle/blob/main/pkttap/docs/capture.md
//! [Capture files]: https://github.com/JamoBox/pktbaffle/blob/main/pkttap/docs/files.md
//! [injection guide]: https://github.com/JamoBox/pktbaffle/blob/main/pkttap/docs/injection.md
//! [Platforms]: https://github.com/JamoBox/pktbaffle/blob/main/pkttap/docs/platforms.md
//! [Examples and benchmarks]: https://github.com/JamoBox/pktbaffle/blob/main/pkttap/docs/examples.md
// The Linux-only items don't exist in a local build for another platform.
#![cfg_attr(
    not(target_os = "linux"),
    doc = "[`CaptureBuilder::ring`]: https://docs.rs/pkttap/latest/pkttap/struct.CaptureBuilder.html#method.ring"
)]
#![cfg_attr(
    not(target_os = "linux"),
    doc = "[`RingConfig`]: https://docs.rs/pkttap/latest/pkttap/struct.RingConfig.html"
)]
#![cfg_attr(
    not(target_os = "linux"),
    doc = "[`FanoutGroup`]: https://docs.rs/pkttap/latest/pkttap/struct.FanoutGroup.html"
)]
#![cfg_attr(
    not(target_os = "linux"),
    doc = "[`FanoutMode`]: https://docs.rs/pkttap/latest/pkttap/enum.FanoutMode.html"
)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod capture;
mod codec;
mod dump;
mod error;
#[cfg(target_os = "linux")]
mod fanout;
mod file;
mod inject;
mod live;
mod packet;
#[cfg(target_os = "linux")]
mod ring;
mod stats;
mod timestamp;

pub use capture::{Capture, CaptureBuilder};
pub use dump::{Dump, DumpBuilder};
pub use error::{Error, Result};
#[cfg(target_os = "linux")]
pub use fanout::{FanoutGroup, FanoutMode};
pub use inject::Injector;
pub use packet::{LinkType, Packet, PacketRef};
#[cfg(target_os = "linux")]
pub use ring::RingConfig;
pub use stats::CaptureStats;
pub use timestamp::TimestampMode;

/// List the network interfaces, by the names that [`Capture::live`] and
/// [`Injector::on_interface`] take.
///
/// These are system names on Linux and macOS (`eth0`, `en0`) and adapter
/// descriptions on Windows (`Realtek Gaming 2.5GbE Family Controller`).
/// Interfaces that are down, and those you lack the privileges for, are listed too.
///
/// # Example
///
/// ```no_run
/// for name in pkttap::interfaces()? {
///     println!("{name}");
/// }
/// # Ok::<(), pkttap::Error>(())
/// ```
///
/// # Errors
///
/// If the system can't list them, and on Windows if Npcap is not installed
/// ([`Error::Platform`]).
pub fn interfaces() -> Result<Vec<String>> {
    live::list_interfaces()
}

/// Return the name of a network interface to capture on if the user has not
/// chosen one.
///
/// This is the first of [`interfaces`], leaving out loopback interfaces on Linux
/// and macOS. It can be one without traffic, for example because it is down, so let
/// the user choose another.
///
/// # Example
///
/// ```no_run
/// use pkttap::Capture;
///
/// let iface = match std::env::args().nth(1) {
///     Some(name) => name,
///     None => pkttap::default_interface()?,
/// };
/// let mut cap = Capture::live(&iface).open()?;
/// # Ok::<(), pkttap::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Platform`] if there is no such interface, and whatever [`interfaces`]
/// returns.
pub fn default_interface() -> Result<String> {
    live::default_interface()
}

/// Write `packets` to a pcap or pcapng file in one call.
///
/// The format is chosen by file extension (`.pcap` or `.pcapng`), and an existing
/// file is overwritten. This is a convenience wrapper around [`Dump`]; for
/// streaming use, open a `Dump` directly.
///
/// `link_type` is recorded for the whole file, so all packets need to have it.
///
/// # Example
///
/// ```
/// use pkttap::{dump_packets, Capture, LinkType, Packet};
/// use std::time::SystemTime;
///
/// # let dir = tempfile::tempdir()?;
/// # let path = dir.path().join("out.pcap");
/// let frame = vec![0u8; 60];
/// let packets = [Packet::new(frame, SystemTime::now(), 60, LinkType::Ethernet)];
/// dump_packets(&path, &packets, LinkType::Ethernet)?;
///
/// let mut cap = Capture::from_file(&path).open()?;
/// assert_eq!(cap.next()?.unwrap().data(), packets[0].data());
/// # Ok::<(), pkttap::Error>(())
/// ```
///
/// # Errors
///
/// As [`DumpBuilder::open`] and [`Dump::write_packet`]. If a packet can't be
/// written, the file holds those before it.
pub fn dump_packets(
    path: impl AsRef<std::path::Path>,
    packets: &[Packet],
    link_type: LinkType,
) -> Result<()> {
    let mut d = Dump::to_file(path).link_type(link_type).open()?;
    for pkt in packets {
        d.write_packet(pkt.as_ref())?;
    }
    Ok(())
}
