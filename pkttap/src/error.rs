use std::fmt;

/// Everything that can go wrong in this crate.
///
/// The [`Display`](fmt::Display) text says what happened, but for files it can
/// mislead: [`PermissionDenied`](Self::PermissionDenied) always speaks of the
/// privileges to capture, and [`Pcap`](Self::Pcap) of reading, even if writing
/// failed. Show your own text for those.
///
/// # Example
///
/// ```no_run
/// use pkttap::{Capture, Error};
///
/// match Capture::live("eth0").filter("tcp port 443").open() {
///     Ok(mut cap) => while let Ok(Some(_pkt)) = cap.next() { /* ... */ },
///     Err(Error::PermissionDenied) => eprintln!("run as root, or grant CAP_NET_RAW"),
///     Err(Error::Filter(e)) => eprintln!("bad filter: {e}"),
///     Err(e) => eprintln!("cannot capture: {e}"),
/// }
/// ```
#[derive(Debug)]
pub enum Error {
    /// The operating system reported an error: a file does not exist, for example,
    /// or an interface went down. [`kind`](std::io::Error::kind) tells them apart.
    /// Failures to write to a file, and most to read an open one, are
    /// [`Pcap`](Self::Pcap) instead.
    Io(std::io::Error),
    /// The filter can't be compiled. It is not valid, or it does not suit the
    /// [`LinkType`](crate::LinkType) of the source. The inner error says what is
    /// wrong, to whoever wrote the filter.
    Filter(pktbaffle::Error),
    /// A capture file is damaged or not a capture file, or a packet can't be
    /// stored in the format being written. Also a failure to read or write an open
    /// file, such as a full disk, as `PcapError::IoError`.
    Pcap(pcap_file::PcapError),
    /// Anything else, described by the text. For example, the interface does not
    /// exist, Npcap is not installed, no `/dev/bpf*` device can be opened on
    /// macOS, or [`Dump`](crate::Dump) does not know the file extension.
    Platform(String),
    /// The operating system refused access. On Linux, capturing and sending need
    /// root or `CAP_NET_RAW`: `sudo setcap cap_net_raw=ep ./your_binary`. On every
    /// platform this is also the error for a file that you may not read or write.
    ///
    /// Without the privileges to capture, macOS and Windows give
    /// [`Platform`](Self::Platform) instead.
    PermissionDenied,
    /// Never returned. In non-blocking mode,
    /// [`Capture::next`](crate::Capture::next) returns `Ok(None)` if no packet is
    /// available.
    WouldBlock,
}

/// [`Result`](std::result::Result) with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Filter(e) => write!(f, "filter error: {e}"),
            Error::Pcap(e) => write!(f, "pcap error: {e}"),
            Error::Platform(s) => write!(f, "platform error: {s}"),
            Error::PermissionDenied => write!(
                f,
                "permission denied — packet capture requires elevated privileges (root / CAP_NET_RAW)"
            ),
            Error::WouldBlock => write!(f, "no packet available (non-blocking capture)"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Filter(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            Error::PermissionDenied
        } else {
            Error::Io(e)
        }
    }
}

impl From<pktbaffle::Error> for Error {
    fn from(e: pktbaffle::Error) -> Self {
        Error::Filter(e)
    }
}

impl From<pcap_file::PcapError> for Error {
    fn from(e: pcap_file::PcapError) -> Self {
        Error::Pcap(e)
    }
}
