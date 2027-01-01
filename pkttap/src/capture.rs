//! `Capture` — unified live / file packet source with a builder API.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pcap_file::DataLink;
use pktbaffle::ast::Expr;
use pktbaffle::codegen::{self, LinkType};

use crate::codec::filter_link_type;
use crate::error::Result;
use crate::file::FileCapture;
use crate::live::Live;
use crate::packet::PacketRef;
#[cfg(target_os = "linux")]
use crate::ring::RingConfig;
use crate::stats::CaptureStats;
use crate::timestamp::TimestampMode;

// ── Filter specification ──────────────────────────────────────────────────────

pub(crate) enum FilterSpec {
    String(String),
    Program(pktbaffle::bpf::Program),
}

// ── Source ────────────────────────────────────────────────────────────────────

enum Source {
    Live(String),
    File(PathBuf),
}

// ── Builder ───────────────────────────────────────────────────────────────────

/// Builder for a [`Capture`], from [`Capture::live`] or [`Capture::from_file`].
///
/// Set what you need and call [`open`](Self::open). Without any options, a
/// capture yields every packet whole. For a file, only the filter options matter:
/// the others are ignored.
///
/// # Example
///
/// ```no_run
/// use pkttap::Capture;
///
/// let mut cap = Capture::live("eth0")
///     .filter("icmp or icmp6")
///     .promiscuous(true) // also packets for other hosts
///     .snaplen(128) // only the first 128 bytes of each
///     .open()?;
/// # Ok::<(), pkttap::Error>(())
/// ```
pub struct CaptureBuilder {
    source: Source,
    filter: Option<FilterSpec>,
    netmask: Option<Ipv4Addr>,
    snaplen: u32,
    promiscuous: bool,
    buffer_timeout: Option<Duration>,
    nonblocking: bool,
    timestamp_mode: TimestampMode,
    #[cfg(target_os = "linux")]
    ring: Option<RingConfig>,
}

impl CaptureBuilder {
    fn new(source: Source) -> Self {
        Self {
            source,
            filter: None,
            netmask: None,
            snaplen: 65535,
            promiscuous: false,
            buffer_timeout: None,
            nonblocking: false,
            timestamp_mode: TimestampMode::default(),
            #[cfg(target_os = "linux")]
            ring: None,
        }
    }

    /// Set a filter expression.
    ///
    /// Accepts a `&str`, an `Option<&str>`, or `None`. Passing `None` (or an
    /// `Option` that is `None`) is a no-op — all packets are captured, the
    /// same as not calling `.filter()` at all. This lets callers pass an
    /// optional filter from a variable without a separate `if let`. An empty or
    /// blank string also matches every packet, as in libpcap.
    ///
    /// ```no_run
    /// use pkttap::Capture;
    ///
    /// let expr: Option<&str> = Some("tcp port 443");
    ///
    /// // Works for all three: &str, Option<&str>, or None
    /// # fn example(expr: Option<&str>) -> pkttap::Result<()> {
    /// let _cap = Capture::from_file("traffic.pcap").filter(expr).open()?;
    /// let _cap = Capture::from_file("traffic.pcap").filter("tcp port 80").open()?;
    /// let _cap = Capture::from_file("traffic.pcap").filter(None::<&str>).open()?;
    /// # Ok(()) }
    /// ```
    ///
    /// The filter is compiled for the link type of the source, and in a pcapng
    /// file for that of each interface. [`open`](Self::open) returns an error if
    /// that can't be done, e.g. because the source has a link type that
    /// [`LinkType`] lacks. For a pcapng interface after the first,
    /// [`Capture::next`] returns the error when it gets to a packet from it.
    pub fn filter<'a>(mut self, expr: impl Into<Option<&'a str>>) -> Self {
        self.filter = expr.into().map(|s| FilterSpec::String(s.to_owned()));
        self
    }

    /// Set the IPv4 netmask of the network the packets come from, which
    /// `ip broadcast` in a [`filter`](Self::filter) string needs. Without it,
    /// [`open`](Self::open) returns an error for such a filter.
    ///
    /// It has no effect on anything else, and is not looked up for you. See
    /// [`pktbaffle::compile_with_netmask`].
    ///
    /// ```no_run
    /// # fn example() -> pkttap::Result<()> {
    /// let cap = pkttap::Capture::live("eth0")
    ///     .filter("ip broadcast")
    ///     .netmask([255, 255, 255, 0].into())
    ///     .open()?;
    /// # Ok(()) }
    /// ```
    pub fn netmask(mut self, netmask: Ipv4Addr) -> Self {
        self.netmask = Some(netmask);
        self
    }

    /// Attach a pre-compiled cBPF program.
    ///
    /// For a live capture on Linux whose filter contains `vlan`, `inbound`,
    /// `outbound` or `ifindex`, compile it with [`pktbaffle::codegen::compile_linux_live`],
    /// as [`filter`](Self::filter) does; for anything else, with
    /// [`pktbaffle::compile`].
    ///
    /// The program runs on every packet as it is, so it has to be compiled for
    /// the source's link type. In a pcapng file whose interfaces have different
    /// link types, only [`filter`](Self::filter) suits them all.
    ///
    /// This needs `pktbaffle` as a dependency of your crate.
    ///
    /// ```no_run
    /// use pktbaffle::{compile, LinkType, Program, Target};
    /// use pkttap::Capture;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let prog = compile("tcp port 22", LinkType::Ethernet, Target::Classic)?;
    /// let Program::Classic(prog) = prog else {
    ///     unreachable!("compiled for Target::Classic")
    /// };
    /// for path in ["monday.pcap", "tuesday.pcap"] {
    ///     let cap = Capture::from_file(path).filter_program(prog.clone()).open()?;
    /// }
    /// # Ok(()) }
    /// ```
    pub fn filter_program(mut self, program: pktbaffle::bpf::Program) -> Self {
        self.filter = Some(FilterSpec::Program(program));
        self
    }

    /// Maximum bytes captured per packet (default: 65535).
    ///
    /// Longer packets are cut to this, and
    /// [`PacketRef::orig_len`](crate::PacketRef::orig_len) still gives the original
    /// length. Ignored for file captures.
    pub fn snaplen(mut self, n: u32) -> Self {
        self.snaplen = n;
        self
    }

    /// Enable or disable promiscuous mode (default: off).
    ///
    /// It asks the interface for packets addressed to other hosts too. Which of
    /// those arrive depends on the network: a switch usually forwards only a few.
    /// Ignored for file captures.
    pub fn promiscuous(mut self, on: bool) -> Self {
        self.promiscuous = on;
        self
    }

    /// How long the kernel may hold captured packets to deliver them in a batch.
    ///
    /// A longer timeout means fewer wakeups, a shorter one lower latency. A
    /// buffer that fills up is delivered early. This is not a limit on how long
    /// [`Capture::next`] blocks.
    ///
    /// | Source | If set | If not set |
    /// |--------|--------|------------|
    /// | Windows | Npcap's read timeout | 100 ms |
    /// | macOS | `BIOCSRTIMEOUT`, with immediate mode off | each packet is delivered at once |
    /// | Linux, with `ring` | replaces `RingConfig::retire_timeout` | `retire_timeout` (100 ms) |
    /// | Linux, without `ring` | no effect: each packet is delivered at once | the same |
    /// | File | no effect | the same |
    ///
    /// On macOS, setting any timeout therefore makes delivery slower than not
    /// setting one.
    ///
    /// Anything below 1 ms, including zero, counts as 1 ms, and macOS rounds up
    /// to a multiple of 10 ms. A Linux ring holds packets for at most 65,535 ms,
    /// so longer timeouts are cut to that. With
    /// [`nonblocking`](Self::nonblocking), Windows and macOS return whatever is
    /// buffered without waiting for the timeout; a Linux ring still waits for it.
    pub fn buffer_timeout(mut self, d: Duration) -> Self {
        // The backends count in milliseconds, and to each of them zero means
        // something else, such as waiting until the buffer is full.
        self.buffer_timeout = Some(d.max(Duration::from_millis(1)));
        self
    }

    /// Enable non-blocking mode for live capture.
    ///
    /// When enabled, [`Capture::next`] returns `Ok(None)` immediately if no
    /// packet is available, rather than blocking until one arrives. Use this
    /// when integrating with an event loop or polling multiple sources.
    ///
    /// On Linux and macOS this sets `O_NONBLOCK` on the capture socket/fd via
    /// `fcntl`. On Windows it calls Npcap's `pcap_setnonblock`.
    ///
    /// Ignored for file-based captures (they never block).
    ///
    /// Defaults to `false` (blocking).
    pub fn nonblocking(mut self, nb: bool) -> Self {
        self.nonblocking = nb;
        self
    }

    /// Set the timestamp source for live capture (default: [`TimestampMode::Software`]).
    ///
    /// See [`TimestampMode`] for platform support details. Ignored for file
    /// captures, which always use the timestamp embedded in the pcap/pcapng record.
    pub fn timestamp_mode(mut self, mode: TimestampMode) -> Self {
        self.timestamp_mode = mode;
        self
    }

    /// Capture through a `TPACKET_V3` mmap ring buffer instead of `recvmsg()`
    /// (Linux only).
    ///
    /// The kernel writes frames straight into memory shared with this process,
    /// so reading a packet costs neither a syscall nor a kernel→userspace copy
    /// — the two per-packet costs the default path pays. Everything else is
    /// unchanged: the same filter, snaplen, statistics and non-blocking
    /// behaviour, and [`Capture::next`] still yields a borrowed
    /// [`PacketRef`](crate::PacketRef), now pointing into the ring itself.
    ///
    /// Accepts a [`RingConfig`], an `Option<RingConfig>`, or `None` — passing
    /// `None` keeps the default `recvmsg()` path.
    ///
    /// ```no_run
    /// use pkttap::{Capture, RingConfig};
    ///
    /// # fn run() -> pkttap::Result<()> {
    /// let mut cap = Capture::live("eth0")
    ///     .filter("tcp port 443")
    ///     .ring(RingConfig::new())
    ///     .open()?;
    /// # Ok(()) }
    /// ```
    ///
    /// Ignored for file captures. [`open`](Self::open) returns an error if the
    /// kernel is older than 3.2 (no `TPACKET_V3`) or cannot allocate a ring of
    /// the requested geometry; fall back to the default path by retrying
    /// without this call.
    #[cfg(target_os = "linux")]
    pub fn ring(mut self, cfg: impl Into<Option<RingConfig>>) -> Self {
        self.ring = cfg.into();
        self
    }

    /// Open the capture source.
    ///
    /// # Errors
    ///
    /// - [`Error::Filter`](crate::Error::Filter) if the filter can't be compiled for
    ///   the source.
    /// - [`Error::PermissionDenied`](crate::Error::PermissionDenied) without the
    ///   privileges to capture, on Linux, or to read the file.
    /// - [`Error::Io`](crate::Error::Io) if the file can't be read, and
    ///   [`Error::Pcap`](crate::Error::Pcap) if it is not a capture file. On macOS
    ///   also `Io` if the interface does not exist.
    /// - [`Error::Platform`](crate::Error::Platform) for the rest, such as an
    ///   interface that does not exist, on Linux and Windows, or a filter string
    ///   on a source with an unsupported link type. Also without the privileges to
    ///   capture, on macOS and Windows.
    pub fn open(self) -> Result<Capture> {
        match self.source {
            Source::Live(iface) => {
                #[cfg(target_os = "linux")]
                let ring = self.ring.map(|cfg| match self.buffer_timeout {
                    Some(d) => cfg.retire_timeout(d),
                    None => cfg,
                });
                let live = Live::open(
                    &iface,
                    |datalink| compile_live_filter(self.filter.as_ref(), self.netmask, datalink),
                    self.snaplen,
                    self.promiscuous,
                    self.timestamp_mode,
                    #[cfg(target_os = "linux")]
                    ring.as_ref(),
                    #[cfg(not(target_os = "linux"))]
                    self.buffer_timeout,
                )?;
                if self.nonblocking {
                    live.set_nonblocking(true)?;
                }
                Ok(Capture {
                    inner: Inner::Live(live),
                })
            }
            Source::File(path) => {
                // Pass the raw filter spec to FileCapture so it can compile the
                // string expression for the link types it finds in the file.
                let fc = FileCapture::open(&path, self.filter, self.netmask)?;
                Ok(Capture {
                    inner: Inner::File(Box::new(fc)),
                })
            }
        }
    }
}

// ── Capture ───────────────────────────────────────────────────────────────────

enum Inner {
    Live(Live),
    // Boxed because `FileCapture` carries large pcap-file reader + scratch-buffer
    // state; without the box every `Capture` — live ones included — would pay
    // that footprint inline.
    File(Box<FileCapture>),
}

/// A packet source: either a live network interface or a pcap/pcapng file.
///
/// Open one with [`Capture::live`] or [`Capture::from_file`], and read it with
/// [`Capture::next`] in a `while let` loop. It is not an
/// [`Iterator`], because packets borrow from it.
///
/// # Example
///
/// ```no_run
/// use pkttap::Capture;
///
/// let mut cap = Capture::from_file("traffic.pcap")
///     .filter("tcp port 80")
///     .open()?;
///
/// while let Some(pkt) = cap.next()? {
///     println!("{:?}: {} bytes", pkt.timestamp(), pkt.data().len());
/// }
/// # Ok::<(), pkttap::Error>(())
/// ```
pub struct Capture {
    inner: Inner,
}

impl Capture {
    /// Begin building a live capture on `iface`.
    ///
    /// Use a name from [`interfaces`](crate::interfaces): `eth0` or `lo` on Linux,
    /// `en0` on macOS, an adapter description in any case on Windows. Windows also
    /// takes an Npcap path, such as `\Device\NPF_{GUID}`, but not the names from
    /// its settings, such as `Wi-Fi`. Nothing is checked before
    /// [`open`](CaptureBuilder::open).
    pub fn live(iface: &str) -> CaptureBuilder {
        CaptureBuilder::new(Source::Live(iface.to_owned()))
    }

    /// Wrap an already-open [`Live`] source, e.g. one member socket of a
    /// [`crate::FanoutGroup`].
    #[cfg(target_os = "linux")]
    pub(crate) fn from_live(live: Live) -> Self {
        Self {
            inner: Inner::Live(live),
        }
    }

    /// Begin building a file capture from a pcap or pcapng file. The format is
    /// detected from the contents, not the extension.
    pub fn from_file(path: impl AsRef<Path>) -> CaptureBuilder {
        CaptureBuilder::new(Source::File(path.as_ref().to_owned()))
    }

    /// Return cumulative packet statistics from the kernel capture layer.
    ///
    /// For live captures this queries the platform's capture statistics
    /// (`PACKET_STATISTICS` on Linux, `BIOCGSTATS` on macOS, `pcap_stats`
    /// on Windows). File-based captures always return a zeroed
    /// [`CaptureStats`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// use pkttap::Capture;
    ///
    /// # fn run() -> pkttap::Result<()> {
    /// let mut cap = Capture::live("eth0").open()?;
    /// // … read packets …
    /// let s = cap.stats()?;
    /// println!("received={} dropped={}", s.received, s.dropped);
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// If the system does not return the statistics. Never for files.
    pub fn stats(&mut self) -> Result<CaptureStats> {
        match &mut self.inner {
            Inner::Live(l) => l.stats(),
            Inner::File(_) => Ok(CaptureStats::default()),
        }
    }

    /// Return the link type of the capture source; for a pcapng file, that of
    /// its first interface.
    ///
    /// For a source whose link type [`LinkType`] lacks, this is `Ethernet`.
    pub fn link_type(&self) -> LinkType {
        match &self.inner {
            Inner::Live(l) => l.link_type(),
            Inner::File(f) => f.link_type(),
        }
    }

    /// Return the next matching packet, blocking if necessary.
    ///
    /// Returns `Ok(None)` at end-of-file for file captures, and after an error
    /// that reading the file can't go on from.
    /// In blocking mode (the default), live captures block until a packet arrives.
    /// In non-blocking mode (enabled via [`CaptureBuilder::nonblocking`]),
    /// returns `Ok(None)` immediately when no packet is available.
    ///
    /// The yielded [`PacketRef`] borrows from the capture's internal buffer and
    /// is only valid until the next call to `next`. Call
    /// [`PacketRef::to_owned`] to retain a packet across iterations.
    ///
    /// Returns `Result<Option<PacketRef<'_>>>` rather than implementing
    /// `Iterator` for two reasons: I/O errors propagate via `?` without
    /// panicking, and the borrowed item makes this a lending iterator, which
    /// `std::iter::Iterator` cannot express.
    ///
    /// # Errors
    ///
    /// - Live captures: if reading fails, for example because the interface went
    ///   down.
    /// - File captures: if the file can't be read or is damaged, and for a pcapng
    ///   interface whose link type the filter can't be compiled for. The next call
    ///   goes on with the next packet, or returns `Ok(None)` if the rest of the file
    ///   can't be read.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<PacketRef<'_>>> {
        match &mut self.inner {
            Inner::Live(l) => l.next_packet(),
            Inner::File(f) => f.next_packet(),
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Parse a filter string, for a network with this netmask if it is known.
///
/// `None` for a blank string: it matches every packet, so it needs no program and
/// works on link types we can't compile for (#168).
pub(crate) fn parse_filter(filter: &str, netmask: Option<Ipv4Addr>) -> Result<Option<Expr>> {
    let mut expr = pktbaffle::parse(filter)?;
    if let Some(netmask) = netmask {
        expr.set_netmask(netmask);
    }
    Ok((expr != pktbaffle::parse("")?).then_some(expr))
}

/// The program for `spec`, to attach to a live capture of `datalink` packets.
///
/// On Linux, `vlan`, `inbound`, `outbound` and `ifindex` have to look in the
/// kernel's packet metadata, which is where the direction, the interface and a
/// received frame's outermost tag are. Other kernels have no such metadata for a filter to read,
/// and neither do files, whose filters `FileCapture` compiles.
pub(crate) fn compile_live_filter(
    spec: Option<&FilterSpec>,
    netmask: Option<Ipv4Addr>,
    datalink: DataLink,
) -> Result<Option<pktbaffle::bpf::Program>> {
    match spec {
        None => Ok(None),
        Some(FilterSpec::Program(p)) => Ok(Some(p.clone())),
        Some(FilterSpec::String(s)) => {
            let Some(expr) = parse_filter(s, netmask)? else {
                return Ok(None);
            };
            let link = filter_link_type(datalink)?;
            let prog = if cfg!(target_os = "linux") {
                codegen::compile_linux_live(&expr, link)?
            } else {
                codegen::compile(&expr, link)?
            };
            Ok(Some(prog))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #315: these were compiled for Ethernet, with no error.
    #[test]
    fn live_filter_on_an_unsupported_link_type_is_an_error() {
        let compile = |filter: &str, datalink| {
            compile_live_filter(Some(&FilterSpec::String(filter.into())), None, datalink)
        };
        let err = compile("tcp", DataLink::PPP).unwrap_err().to_string();
        assert!(err.contains("9 (PPP)"), "{err}");
        assert!(compile("tcp", DataLink::NULL).unwrap().is_some());
        // No filter to get wrong.
        assert!(compile(" ", DataLink::PPP).unwrap().is_none());
    }
}
