//! Linux live capture via AF_PACKET raw socket + SO_ATTACH_FILTER.
//!
//! Two receive paths share this socket setup:
//!
//! - the default `recvmsg()` path, which copies each packet from the kernel
//!   into a pre-allocated receive buffer (one syscall per packet), and
//! - the opt-in `TPACKET_V3` mmap ring in [`super::linux_ring`], which has the
//!   kernel write frames straight into shared memory (no syscall, no copy).
//!
//! Either way the kernel applies the cBPF filter before the packet is stored,
//! so only matching packets reach userspace, and neither path allocates per
//! packet.
//!
//! # Timestamps
//!
//! On the `recvmsg()` path, two modes are supported, selected by
//! [`TimestampMode`]:
//!
//! - **`Software`** (default): `SO_TIMESTAMPNS` is enabled on the socket.
//!   The kernel records a `timespec` at the moment the packet enters the
//!   receive queue — accurate to ≈1 μs and far more reliable than calling
//!   `SystemTime::now()` after `recvfrom()` returns. The timestamp is
//!   delivered as `SCM_TIMESTAMPNS` ancillary data via `recvmsg()`.
//!
//! - **`Hardware`**: `SO_TIMESTAMPING` is enabled with hardware + software
//!   fallback flags. The kernel delivers `SCM_TIMESTAMPING` ancillary data
//!   containing three `timespec` values; we use the raw hardware field
//!   (`scm_timestamping[2]`) when non-zero, otherwise fall back to the
//!   software field (`scm_timestamping[0]`). NICs that do not support
//!   hardware timestamping report a zero `timespec` for the hardware field;
//!   check `ethtool -T <iface>` to see what your NIC supports.
//!
//! The ring path carries its own per-frame timestamp in the frame header at
//! nanosecond resolution and does not consult [`TimestampMode`].
//!
//! # VLAN tags
//!
//! The kernel moves the outermost VLAN tag of a frame from its data to packet
//! metadata: the `PACKET_AUXDATA` control message, or the ring's frame header.
//! As libpcap does, [`packet_ref`] puts it back in place, for which both paths
//! keep [`VLAN_TAG_LEN`] spare bytes in front of each frame.
//!
//! # Injection
//!
//! [`LinuxInjector`] is the transmit side: a separate, receive-nothing
//! `AF_PACKET` socket that `send()`s frames out of the interface it is bound to.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use pcap_file::DataLink;
use pktbaffle::bpf::Program;

use super::linux_ring::Ring;
use crate::codec::link_type_or_ethernet;
use crate::error::{Error, Result};
use crate::packet::{LinkType, PacketRef};
use crate::ring::RingConfig;
use crate::stats::CaptureStats;
use crate::timestamp::TimestampMode;

// Linux socket constants not always exposed by std
const AF_PACKET: libc::c_int = 17;
const ETH_P_ALL: u16 = 0x0003;
const SOL_SOCKET: libc::c_int = 1;
const SO_ATTACH_FILTER: libc::c_int = 26;
/// `SO_TIMESTAMPNS` — delivers a `timespec` via `SCM_TIMESTAMPNS` ancillary data.
const SO_TIMESTAMPNS: libc::c_int = 35;
/// `SO_TIMESTAMPING` — delivers an `scm_timestamping` struct (3× `timespec`) via
/// `SCM_TIMESTAMPING` ancillary data.
const SO_TIMESTAMPING: libc::c_int = 37;
pub(super) const SOL_PACKET: libc::c_int = 263;
/// Selects the ring ABI version; the ring backend sets it to `TPACKET_V3`.
pub(super) const PACKET_VERSION: libc::c_int = 10;
const PACKET_STATISTICS: libc::c_int = 6;
/// Delivers a [`TpacketAuxdata`] with each packet as ancillary data.
const PACKET_AUXDATA: libc::c_int = 8;
const PACKET_FANOUT: libc::c_int = 18;
const SIOCGIFINDEX: libc::c_ulong = 0x8933;

// SO_TIMESTAMPING flags (linux/net_tstamp.h)
/// Request hardware Rx timestamp from the NIC.
const SOF_TIMESTAMPING_RX_HARDWARE: u32 = 1 << 2;
/// Also request a software Rx timestamp (used as fallback).
const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
/// Report the software timestamp in scm_timestamping[0].
const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
/// Report the raw (unmodified) hardware timestamp in scm_timestamping[2].
const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 1 << 6;

// SCM types returned in ancillary data (same numeric values as the SO_ options)
const SCM_TIMESTAMPNS: libc::c_int = SO_TIMESTAMPNS;
const SCM_TIMESTAMPING: libc::c_int = SO_TIMESTAMPING;

/// Kernel counter struct returned by getsockopt(SOL_PACKET, PACKET_STATISTICS).
/// Reading this resets the kernel counters to zero, so LinuxLive accumulates
/// across calls to preserve the total-since-open semantics.
#[repr(C)]
struct TpacketStats {
    tp_packets: u32,
    tp_drops: u32,
}

/// `struct tpacket_auxdata`, as returned in `PACKET_AUXDATA` ancillary data.
#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketAuxdata {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
}

/// `TP_STATUS_VLAN_VALID`: the packet has a tag in its metadata.
const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
/// Bytes of a VLAN tag: its TPID and TCI.
pub(super) const VLAN_TAG_LEN: usize = 4;
/// Offset of the outermost tag in an Ethernet frame: after both addresses.
const VLAN_OFFSET: usize = 12;

/// The tag described by a packet's metadata, as it was on the wire.
///
/// Kernels before 3.0 don't set the status flag, and those before 3.14 don't
/// report the TPID.
pub(super) fn vlan_tag(status: u32, tci: u16, tpid: u16) -> Option<[u8; VLAN_TAG_LEN]> {
    if tci == 0 && status & TP_STATUS_VLAN_VALID == 0 {
        return None;
    }
    let [a, b] = if tpid == 0 { 0x8100 } else { tpid }.to_be_bytes();
    let [c, d] = tci.to_be_bytes();
    Some([a, b, c, d])
}

/// The packet in `buf`: [`VLAN_TAG_LEN`] spare bytes, then the frame as the
/// kernel stored it, into which `vlan` is put back.
///
/// As in libpcap, the tag counts towards both `snaplen` and the original length.
pub(super) fn packet_ref(
    buf: &mut [u8],
    vlan: Option<[u8; VLAN_TAG_LEN]>,
    snaplen: usize,
    (ts_sec, ts_nsec): (u64, u32),
    mut orig_len: u32,
    link_type: LinkType,
) -> PacketRef<'_> {
    const TAG_END: usize = VLAN_OFFSET + VLAN_TAG_LEN;
    let mut start = VLAN_TAG_LEN;
    if let Some(tag) = vlan {
        if link_type == LinkType::Ethernet && buf.len() >= TAG_END {
            // Moving the two addresses is cheaper than moving all that follows.
            buf.copy_within(VLAN_TAG_LEN..TAG_END, 0);
            buf[VLAN_OFFSET..TAG_END].copy_from_slice(&tag);
            start = 0;
            orig_len += VLAN_TAG_LEN as u32;
        }
    }
    let data = &buf[start..];
    let data = &data[..data.len().min(snaplen)];
    PacketRef::new(data, ts_sec, ts_nsec, orig_len, link_type)
}

/// The link type for an `ARPHRD_*` value from linux/if_arp.h. `Unknown` holds that
/// value, not a `LINKTYPE_*` one.
fn arphrd_to_datalink(arphrd: u32) -> DataLink {
    match arphrd {
        // ARPHRD_ETHER=1, ARPHRD_LOOPBACK=772: AF_PACKET on loopback prepends a
        // fake 14-byte Ethernet header, so BPF programs compiled for Ethernet work.
        1 | 772 => DataLink::ETHERNET,
        280 => DataLink::CAN_SOCKETCAN,
        // Wi-Fi in monitor mode.
        801 => DataLink::IEEE802_11,
        802 => DataLink::IEEE802_11_PRISM,
        803 => DataLink::IEEE802_11_RADIOTAP,
        804 => DataLink::IEEE802_15_4_NOFCS,
        824 => DataLink::NETLINK,
        // Packets start with the IP header. These are the types for which the
        // kernel's dev_is_mac_header_xmit() is false, and others whose drivers
        // work the same way.
        256..=259 | 264 // SLIP, CSLIP, SLIP6, CSLIP6, ADAPT
        | 15 | 518 // DLCI, RAWHDLC
        | 512 | 519 // PPP, RAWIP
        | 768 | 769 | 776 // TUNNEL, TUNNEL6, SIT
        | 778 | 779 | 823 // IPGRE, PIMREG, IP6GRE
        | 19 | 821 | 825 // ATM (classical IP), PHONET_PIPE, 6LOWPAN
        | 0xFFFE | 0xFFFF // NONE (TUN, WireGuard), VOID
        => DataLink::RAW,
        _ => DataLink::Unknown(arphrd),
    }
}

/// Query the link type of an interface before opening a socket, by reading
/// the ARPHRD type from sysfs.
fn query_datalink(iface: &str) -> Result<DataLink> {
    let path = format!("/sys/class/net/{iface}/type");
    let s = std::fs::read_to_string(&path)
        .map_err(|_| Error::Platform(format!("cannot read link type for {iface}")))?;
    let arphrd: u32 = s
        .trim()
        .parse()
        .map_err(|_| Error::Platform(format!("invalid ARPHRD value for {iface}")))?;
    Ok(arphrd_to_datalink(arphrd))
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const pktbaffle::bpf::Insn,
}

/// A `recvmsg` ancillary-data buffer aligned to `cmsghdr`'s requirements
/// (8 bytes on 64-bit Linux, for its `size_t` length field). See the comment
/// at its use site in `recv_packet` for why a plain `[u8; N]` is unsound here.
#[repr(align(8))]
struct CmsgBuf([u8; 128]);

/// `scm_timestamping` as returned in `SCM_TIMESTAMPING` ancillary data.
/// Contains three `timespec` values (software, deprecated hw-transformed, raw hw).
#[repr(C)]
#[derive(Clone, Copy)]
struct ScmTimestamping {
    /// Software timestamp (kernel receive queue).
    ts_sw: libc::timespec,
    /// Deprecated hardware-transformed timestamp — do not use.
    ts_hw_deprecated: libc::timespec,
    /// Raw hardware timestamp from the NIC (zero if unsupported).
    ts_hw_raw: libc::timespec,
}

/// Where captured frames are read from.
///
/// Both variants own the memory a [`PacketRef`] borrows, so neither allocates
/// per packet; they differ in how the frame gets there.
enum Rx {
    /// `recvmsg()` into a reusable heap buffer: one syscall and one
    /// kernel→userspace copy per packet. Packets start at [`VLAN_TAG_LEN`].
    Recv { buf: Vec<u8> },
    /// A `TPACKET_V3` mmap ring the kernel writes frames into directly.
    Ring(Ring),
}

pub struct LinuxLive {
    fd: OwnedFd,
    rx: Rx,
    snaplen: usize,
    link_type: LinkType,
    timestamp_mode: TimestampMode,
    /// Accumulated totals across PACKET_STATISTICS reads (kernel resets on each read).
    recv_acc: u64,
    drop_acc: u64,
}

impl LinuxLive {
    /// Open a capture socket reading via `recvmsg()`, or, if `ring` is set,
    /// from a `TPACKET_V3` mmap ring, eliminating the per-packet syscall and
    /// copy. `filter` gives the program for the link type of the interface.
    ///
    /// Returns an error if the kernel does not support `TPACKET_V3` (pre-3.2)
    /// or cannot allocate a ring of the requested geometry.
    pub fn open(
        iface: &str,
        filter: impl FnOnce(DataLink) -> Result<Option<Program>>,
        snaplen: u32,
        promiscuous: bool,
        timestamp_mode: TimestampMode,
        ring: Option<&RingConfig>,
    ) -> Result<Self> {
        let snaplen = snaplen as usize;
        let datalink = query_datalink(iface)?;
        let filter = filter(datalink).map_err(|e| match (e, datalink) {
            // The number is not a `LINKTYPE_*` value, which the message implies.
            (Error::Platform(_), DataLink::Unknown(arphrd)) => Error::Platform(format!(
                "filters do not support the link type of {iface} (ARPHRD {arphrd})"
            )),
            (e, _) => e,
        })?;

        let fd = packet_socket(ETH_P_ALL)?;

        // Attach BPF filter before binding so we don't receive unfiltered frames
        if let Some(prog) = &filter {
            let insns = prog.instructions();
            let fprog = SockFprog {
                len: insns.len() as u16,
                filter: insns.as_ptr(),
            };
            setsockopt(fd.as_raw_fd(), SOL_SOCKET, SO_ATTACH_FILTER, &fprog)?;
        }

        // Set up the receive path before binding, so nothing is captured before
        // there is somewhere to put it.
        let rx = match ring {
            Some(cfg) => Rx::Ring(Ring::open(fd.as_raw_fd(), cfg, snaplen)?),
            None => {
                // Enable kernel timestamping based on requested mode. This must
                // be done before bind() so that the first received packets
                // already carry timestamps. (The ring carries its own per-frame
                // timestamp, so it needs none of this.)
                match timestamp_mode {
                    TimestampMode::Software => {
                        // SO_TIMESTAMPNS: kernel stores a timespec in SCM_TIMESTAMPNS cmsg.
                        let one: libc::c_int = 1;
                        setsockopt(fd.as_raw_fd(), SOL_SOCKET, SO_TIMESTAMPNS, &one)?;
                    }
                    TimestampMode::Hardware => {
                        // SO_TIMESTAMPING with hardware + software fallback flags.
                        // SOF_TIMESTAMPING_RX_SOFTWARE / SOF_TIMESTAMPING_SOFTWARE ensure
                        // scm_timestamping[0] is always populated even when the NIC does
                        // not support hardware timestamping, giving us a reliable fallback.
                        let flags: u32 = SOF_TIMESTAMPING_RX_HARDWARE
                            | SOF_TIMESTAMPING_RAW_HARDWARE
                            | SOF_TIMESTAMPING_RX_SOFTWARE
                            | SOF_TIMESTAMPING_SOFTWARE;
                        setsockopt(fd.as_raw_fd(), SOL_SOCKET, SO_TIMESTAMPING, &flags)?;
                    }
                }
                let one: libc::c_int = 1;
                setsockopt(fd.as_raw_fd(), SOL_PACKET, PACKET_AUXDATA, &one)?;
                Rx::Recv {
                    buf: vec![0u8; VLAN_TAG_LEN + snaplen.max(65535)],
                }
            }
        };

        // Resolve interface index
        let ifindex = iface_index(fd.as_raw_fd(), iface)?;

        // Enable promiscuous mode if requested
        if promiscuous {
            let mreq = libc::packet_mreq {
                mr_ifindex: ifindex,
                mr_type: libc::PACKET_MR_PROMISC as u16,
                mr_alen: 0,
                mr_address: [0; 8],
            };
            setsockopt(
                fd.as_raw_fd(),
                SOL_PACKET,
                libc::PACKET_ADD_MEMBERSHIP,
                &mreq,
            )?;
        }

        bind(&fd, ifindex, ETH_P_ALL)?;

        Ok(Self {
            fd,
            rx,
            snaplen,
            link_type: link_type_or_ethernet(datalink),
            timestamp_mode,
            recv_acc: 0,
            drop_acc: 0,
        })
    }

    /// Join a `PACKET_FANOUT` group, so the kernel distributes traffic between
    /// this socket and every other member of the same `group_id`, according to
    /// `mode`.
    ///
    /// `mode` is a raw `PACKET_FANOUT_*` value (see `man 7 packet`); the
    /// `pkttap::FanoutMode` enum maps to these. All members of a group must
    /// join with the same mode — the kernel rejects a mismatched join with
    /// `EINVAL`.
    pub fn join_fanout(&self, group_id: u16, mode: u16) -> Result<()> {
        // Low 16 bits: group id: high 16 bits: mode (+ optional flags).
        let arg = (group_id as libc::c_int) | ((mode as libc::c_int) << 16);
        setsockopt(self.fd.as_raw_fd(), SOL_PACKET, PACKET_FANOUT, &arg)?;
        Ok(())
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Return cumulative capture statistics.
    ///
    /// The kernel resets its `PACKET_STATISTICS` counters each time they are
    /// read; this method accumulates the deltas so callers always see totals
    /// from the start of the capture.
    ///
    /// A `TPACKET_V3` socket answers with the longer `tpacket_stats_v3`, whose
    /// first two counters are the same `tp_packets` / `tp_drops` pair; the
    /// kernel truncates its reply to the size requested here, so both receive
    /// paths read the same two fields.
    pub fn stats(&mut self) -> Result<CaptureStats> {
        let mut ts: TpacketStats = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<TpacketStats>() as libc::socklen_t;
        super::check(unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_STATISTICS,
                &mut ts as *mut _ as *mut libc::c_void,
                &mut len,
            )
        })?;
        self.recv_acc += ts.tp_packets as u64;
        self.drop_acc += ts.tp_drops as u64;
        Ok(CaptureStats {
            received: self.recv_acc,
            dropped: self.drop_acc,
            if_dropped: 0,
        })
    }

    /// Set or clear `O_NONBLOCK` on the capture socket via `fcntl`.
    ///
    /// When non-blocking mode is active, [`Self::next_packet`] returns
    /// `Ok(None)` immediately if no packet is available, rather than blocking.
    ///
    /// Ring reads are not affected by `O_NONBLOCK` — they never call `read`
    /// family syscalls — so the ring is told separately whether an empty ring
    /// should block in `poll()` or return immediately.
    pub fn set_nonblocking(&self, nb: bool) -> Result<()> {
        if let Rx::Ring(ring) = &self.rx {
            ring.set_nonblocking(nb);
        }
        super::set_nonblocking(self.fd.as_raw_fd(), nb)?;
        Ok(())
    }

    /// Return the next packet, blocking unless non-blocking mode was set via
    /// [`Self::set_nonblocking`].
    ///
    /// On the `recvmsg()` path the timestamp is read from the kernel-provided
    /// ancillary data selected by [`TimestampMode`]; see the module docs for
    /// details. Falls back to `SystemTime::now()` if no ancillary timestamp is
    /// present. On the ring path the kernel stamps each frame header
    /// directly, at nanosecond resolution.
    ///
    /// Returns `Ok(None)` when non-blocking mode is active and no packet is
    /// ready (EAGAIN / EWOULDBLOCK, or an empty ring).
    pub fn next_packet(&mut self) -> Result<Option<PacketRef<'_>>> {
        // Split the borrow: everything the receive paths need besides the
        // buffer itself is Copy, so `self.rx` can be borrowed mutably for the
        // lifetime of the returned PacketRef.
        let fd = self.fd.as_raw_fd();
        let snaplen = self.snaplen;
        let link_type = self.link_type;
        let timestamp_mode = self.timestamp_mode;
        match &mut self.rx {
            Rx::Recv { buf } => recv_packet(fd, buf, snaplen, link_type, timestamp_mode),
            Rx::Ring(ring) => ring.next_packet(fd, link_type),
        }
    }
}

/// Read one packet with `recvmsg()` into `buf`, returning a borrowed view of it.
///
/// Returns `Ok(None)` when the socket is non-blocking and nothing is ready.
fn recv_packet<'a>(
    fd: libc::c_int,
    buf: &'a mut [u8],
    snaplen: usize,
    link_type: LinkType,
    timestamp_mode: TimestampMode,
) -> Result<Option<PacketRef<'a>>> {
    let frame = &mut buf[VLAN_TAG_LEN..];
    let mut iov = libc::iovec {
        iov_base: frame.as_mut_ptr() as *mut libc::c_void,
        iov_len: frame.len(),
    };
    // 128 bytes is always enough for a cmsghdr plus either a `timespec`
    // (SCM_TIMESTAMPNS) or an `scm_timestamping` (3× `timespec`,
    // SCM_TIMESTAMPING), and another with a `TpacketAuxdata`.
    // `cmsghdr` requires 8-byte alignment (it holds a `size_t` length field); a
    // plain `[u8; 128]` only guarantees 1-byte alignment, and CMSG_FIRSTHDR/CMSG_DATA hand back
    // pointers into this buffer without re-aligning them. On an unlucky
    // stack layout that produced a misaligned `cmsghdr` read here, which
    // is undefined behavior and aborts under Rust's runtime alignment
    // checks. `CmsgBuf` forces 8-byte alignment so the pointers CMSG_*
    // returns are always valid to dereference.
    let mut cmsg_buf = CmsgBuf([0u8; 128]);
    let mut src: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    let mut mhdr = libc::msghdr {
        msg_name: &mut src as *mut libc::sockaddr_ll as *mut libc::c_void,
        msg_namelen: std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cmsg_buf.0.as_mut_ptr() as *mut libc::c_void,
        msg_controllen: cmsg_buf.0.len(),
        msg_flags: 0,
    };

    let n = match super::retry(|| unsafe { libc::recvmsg(fd, &mut mhdr, 0) }) {
        Ok(n) => n,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let n = n as usize;
    let vlan = find_cmsg::<TpacketAuxdata>(&mhdr, SOL_PACKET, PACKET_AUXDATA)
        .and_then(|aux| vlan_tag(aux.tp_status, aux.tp_vlan_tci, aux.tp_vlan_tpid));

    // Zero-copy: borrow the receive buffer rather than allocating. The
    // kernel→userspace copy recvmsg performs is what the TPACKET_V3 ring path
    // avoids.
    Ok(Some(packet_ref(
        &mut buf[..VLAN_TAG_LEN + n],
        vlan,
        snaplen,
        extract_timestamp(&mhdr, timestamp_mode),
        n as u32,
        link_type,
    )))
}

/// The payload of the first control message of type `level`/`ty`, which must
/// have the C layout `T`.
fn find_cmsg<T: Copy>(mhdr: &libc::msghdr, level: libc::c_int, ty: libc::c_int) -> Option<T> {
    // SAFETY: we only read control messages within the buffer we provided and
    // that the kernel has filled; all pointer arithmetic uses the CMSG_* macros,
    // and a payload shorter than `T` is skipped.
    unsafe {
        let min_len = libc::CMSG_LEN(std::mem::size_of::<T>() as libc::c_uint) as usize;
        let mut cmsg = libc::CMSG_FIRSTHDR(mhdr);
        while !cmsg.is_null() {
            let hdr = &*cmsg;
            if hdr.cmsg_level == level && hdr.cmsg_type == ty && hdr.cmsg_len as usize >= min_len {
                return Some(std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const T));
            }
            cmsg = libc::CMSG_NXTHDR(mhdr, cmsg);
        }
    }
    None
}

/// Extract a (seconds, nanoseconds) timestamp from `recvmsg()` ancillary data.
///
/// For `TimestampMode::Software`, we look for `SCM_TIMESTAMPNS` which contains
/// a single `timespec`. For `TimestampMode::Hardware`, we look for
/// `SCM_TIMESTAMPING` which contains `ScmTimestamping` (3× `timespec`); we
/// prefer the raw hardware field and fall back to the software field.
///
/// If no recognised cmsg is found (e.g. the kernel is very old), we fall back
/// to `SystemTime::now()` as a last resort — this matches the pre-#88 behaviour
/// and is safe even on paths that should never reach it.
fn extract_timestamp(mhdr: &libc::msghdr, mode: TimestampMode) -> (u64, u32) {
    let ts = match mode {
        TimestampMode::Software => find_cmsg(mhdr, SOL_SOCKET, SCM_TIMESTAMPNS),
        TimestampMode::Hardware => {
            find_cmsg::<ScmTimestamping>(mhdr, SOL_SOCKET, SCM_TIMESTAMPING).map(|scts| {
                // Prefer raw hardware timestamp; fall back to software.
                if scts.ts_hw_raw.tv_sec != 0 || scts.ts_hw_raw.tv_nsec != 0 {
                    scts.ts_hw_raw
                } else {
                    scts.ts_sw
                }
            })
        }
    };
    if let Some(ts) = ts {
        return timespec_to_pair(ts);
    }

    // Fallback: no matching cmsg found. This should not happen when the socket
    // option was set successfully, but guard against it defensively.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (now.as_secs(), now.subsec_nanos())
}

/// Convert a `libc::timespec` to `(seconds, nanoseconds)`.
fn timespec_to_pair(ts: libc::timespec) -> (u64, u32) {
    (ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Transmit-only `AF_PACKET` socket backing [`crate::Injector`].
///
/// The socket is created with protocol `0`, which tells the kernel to deliver
/// it no packets at all: it is bound to the interface only so that `send()`
/// knows where to transmit. Unlike a capture socket (bound to `ETH_P_ALL`), an
/// idle injector therefore never fills a receive queue.
pub struct LinuxInjector {
    fd: OwnedFd,
    link_type: LinkType,
}

impl LinuxInjector {
    pub fn open(iface: &str) -> Result<Self> {
        let fd = packet_socket(0)?;
        let ifindex = iface_index(fd.as_raw_fd(), iface)?;

        // Binding with sll_protocol 0 keeps the socket's protocol (also 0, so
        // still receive-nothing) while fixing the egress interface, letting
        // `send` omit a destination address.
        bind(&fd, ifindex, 0)?;

        let link_type = query_datalink(iface).map_or(LinkType::Ethernet, link_type_or_ethernet);
        Ok(Self { fd, link_type })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Transmit `frame` unmodified. A `SOCK_RAW` packet socket sends the whole
    /// frame or fails, so a successful return is always `frame.len()`.
    pub fn send(&self, frame: &[u8]) -> Result<usize> {
        let (buf, len) = (frame.as_ptr() as *const libc::c_void, frame.len());
        let fd = self.fd.as_raw_fd();
        Ok(super::retry(|| unsafe { libc::send(fd, buf, len, 0) })?)
    }
}

/// Open an `AF_PACKET` / `SOCK_RAW` socket receiving `protocol` (0 for nothing).
fn packet_socket(protocol: u16) -> Result<OwnedFd> {
    let protocol = protocol.to_be() as libc::c_int;
    let fd = super::check(unsafe { libc::socket(AF_PACKET, libc::SOCK_RAW, protocol) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bind(fd: &OwnedFd, ifindex: libc::c_int, protocol: u16) -> Result<()> {
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = AF_PACKET as u16;
    addr.sll_protocol = protocol.to_be();
    addr.sll_ifindex = ifindex;
    super::check(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

/// Set a socket option to `value`, which must have the C layout it expects.
pub(super) fn setsockopt<T>(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
) -> std::io::Result<()> {
    super::check(unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

fn iface_index(fd: libc::c_int, name: &str) -> Result<libc::c_int> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(Error::Platform(format!("interface name too long: {name}")));
    }
    let mut ifreq: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = name.as_bytes();
    let dst = &mut ifreq.ifr_name;
    for (i, &b) in bytes.iter().enumerate() {
        dst[i] = b as libc::c_char;
    }
    super::check(unsafe { libc::ioctl(fd, SIOCGIFINDEX, &ifreq) })?;
    Ok(unsafe { ifreq.ifr_ifru.ifru_ifindex })
}

/// List network interfaces by reading /proc/net/dev.
pub fn list_interfaces() -> Result<Vec<String>> {
    let content = std::fs::read_to_string("/proc/net/dev")?;
    let mut ifaces = Vec::new();
    for line in content.lines().skip(2) {
        let name = line.split(':').next().unwrap_or("").trim();
        if !name.is_empty() {
            ifaces.push(name.to_owned());
        }
    }
    Ok(ifaces)
}

/// Return the default interface for live capture: the first non-loopback
/// interface reported by the kernel.
pub fn default_interface() -> Result<String> {
    list_interfaces()?
        .into_iter()
        .find(|name| name != "lo")
        .ok_or_else(|| Error::Platform("no non-loopback interface found".into()))
}

#[cfg(test)]
mod tests {
    // These tests verify that the libc symbols required by the live capture
    // implementation are present. They act as compile-time guards: `ifreq` was
    // only added in libc 0.2.137, so any floor below that fails to compile here,
    // ensuring the Cargo.toml lower bound (0.2.140) stays honest.

    use super::*;

    #[test]
    fn list_interfaces_returns_bare_names() {
        let names = list_interfaces().unwrap();
        assert!(names.iter().any(|n| n == "lo"), "{names:?}");
        // No header lines and no counters.
        assert!(
            !names.iter().any(|n| n.contains([' ', '|', ':'])),
            "{names:?}"
        );
    }

    #[test]
    fn libc_packet_mreq_fields_accessible() {
        let mreq = libc::packet_mreq {
            mr_ifindex: 0,
            mr_type: 0,
            mr_alen: 0,
            mr_address: [0; 8],
        };
        assert_eq!(mreq.mr_ifindex, 0);
    }

    #[test]
    fn libc_ifreq_zeroed() {
        let ifreq: libc::ifreq = unsafe { std::mem::zeroed() };
        assert_eq!(ifreq.ifr_name[0], 0);
    }

    #[test]
    fn libc_ifnamsiz_is_sensible() {
        // IFNAMSIZ has been 16 on Linux since the kernel was first written;
        // any value in [8, 64] is acceptable for our length check.
        assert!(libc::IFNAMSIZ >= 8 && libc::IFNAMSIZ <= 64);
    }

    #[test]
    fn libc_fcntl_constants_present() {
        let _f_getfl = libc::F_GETFL;
        let _f_setfl = libc::F_SETFL;
        let _o_nonblock = libc::O_NONBLOCK;
    }

    /// `CmsgBuf` must satisfy `cmsghdr`'s alignment requirement, otherwise
    /// `CMSG_FIRSTHDR`/`CMSG_DATA` hand back pointers that are unsound to
    /// dereference (this previously crashed real captures under Rust's
    /// runtime misaligned-pointer-dereference check; see recv_packet).
    #[test]
    fn cmsg_buf_meets_cmsghdr_alignment() {
        assert!(std::mem::align_of::<CmsgBuf>() >= std::mem::align_of::<libc::cmsghdr>());
        let buf = CmsgBuf([0u8; 128]);
        assert_eq!(
            buf.0.as_ptr() as usize % std::mem::align_of::<libc::cmsghdr>(),
            0
        );
    }

    /// #325: all but a few types were taken for raw IP.
    #[test]
    fn only_raw_ip_interfaces_are_raw_ip() {
        let raw = [
            15, 19, 256, 257, 258, 259, 264, 512, 518, 519, 768, 769, 776, 778, 779, 821, 823, 825,
            0xFFFE, 0xFFFF,
        ];
        for arphrd in 0..=0xFFFF {
            let got = arphrd_to_datalink(arphrd);
            assert_eq!(got == DataLink::RAW, raw.contains(&arphrd), "{arphrd}");
            let ethernet = matches!(arphrd, 1 | 772);
            assert_eq!(got == DataLink::ETHERNET, ethernet, "{arphrd}");
            assert_eq!(
                crate::codec::filter_link_type(got).is_ok(),
                ethernet || got == DataLink::RAW
            );
        }
    }

    #[test]
    fn vlan_tag_reads_the_metadata() {
        const VALID: u32 = TP_STATUS_VLAN_VALID;
        for (status, tci, tpid, want) in [
            (0, 0, 0, None),
            (!VALID, 0, 0, None),
            (VALID, 0, 0x8100, Some([0x81, 0, 0, 0])),
            (VALID, 0x2064, 0x88a8, Some([0x88, 0xa8, 0x20, 0x64])),
            // Old kernels: no flag, no TPID.
            (0, 0x2064, 0, Some([0x81, 0, 0x20, 0x64])),
        ] {
            assert_eq!(vlan_tag(status, tci, tpid), want, "{status:#x} {tci:#x}");
        }
    }

    #[test]
    fn tag_is_only_restored_to_ethernet_with_both_addresses() {
        let tag = Some([0x81, 0, 0, 1]);
        for (len, link_type, want_len) in [
            (11, LinkType::Ethernet, 11),
            (12, LinkType::Ethernet, 16),
            (12, LinkType::RawIp, 12),
        ] {
            let mut buf = vec![7; VLAN_TAG_LEN + len];
            let pkt = packet_ref(&mut buf, tag, 65535, (0, 0), len as u32, link_type);
            assert_eq!(pkt.data().len(), want_len);
            assert_eq!(pkt.orig_len(), want_len as u32);
        }
    }

    #[test]
    fn so_timestamping_flags_have_expected_values() {
        // These constants are ABI — they must match linux/net_tstamp.h exactly.
        assert_eq!(SOF_TIMESTAMPING_RX_HARDWARE, 1 << 2);
        assert_eq!(SOF_TIMESTAMPING_RX_SOFTWARE, 1 << 3);
        assert_eq!(SOF_TIMESTAMPING_SOFTWARE, 1 << 4);
        assert_eq!(SOF_TIMESTAMPING_RAW_HARDWARE, 1 << 6);
    }

    #[test]
    fn timestamp_mode_default_is_software() {
        assert_eq!(TimestampMode::default(), TimestampMode::Software);
    }

    #[test]
    fn timespec_to_pair_converts_correctly() {
        let ts = libc::timespec {
            tv_sec: 1_700_000_000,
            tv_nsec: 123_456_789,
        };
        let (sec, ns) = timespec_to_pair(ts);
        assert_eq!(sec, 1_700_000_000u64);
        assert_eq!(ns, 123_456_789u32);
    }

    /// `extract_timestamp` must fall back to `SystemTime::now()` rather than
    /// panicking or returning a bogus value when no matching cmsg is present
    /// (e.g. `msg_controllen` is zero).
    #[test]
    fn extract_timestamp_empty_falls_back_to_now() {
        let mhdr: libc::msghdr = unsafe { std::mem::zeroed() };
        let (sec, _ns) = extract_timestamp(&mhdr, TimestampMode::Software);
        assert!(sec > 0);
    }
}
