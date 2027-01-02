//! macOS live capture via /dev/bpf* character devices + BIOCSETF.
//!
//! The kernel applies the cBPF filter via BIOCSETF before returning data,
//! so only matching packets reach userspace. If it refuses the program, we run
//! the filter on each packet here instead, as libpcap does. Each read() returns
//! one or more BPF-framed packets; we parse the bpf_hdr prefix from each.
//!
//! Injection ([`MacosInjector`]) uses the same device type in the other
//! direction: each write() transmits one complete link-layer frame.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use pcap_file::DataLink;
use pktbaffle::bpf::Program;

use crate::codec::link_type_or_ethernet;
use crate::error::{Error, Result};
use crate::packet::{LinkType, PacketRef};
use crate::stats::CaptureStats;

// BPF ioctl codes (macOS)
const BIOCSETIF: libc::c_ulong = 0x8020426c;
const BIOCSETF: libc::c_ulong = 0x80104267;
const BIOCIMMEDIATE: libc::c_ulong = 0x80044270;
const BIOCSRTIMEOUT: libc::c_ulong = 0x8010426d;
const BIOCPROMISC: libc::c_ulong = 0x20004269;
// _IOWR('B', 102, u_int)
const BIOCSBLEN: libc::c_ulong = 0xc004_4266;
const BIOCGDLT: libc::c_ulong = 0x4004426a;
// _IOR('B', 111, struct bpf_stat) — 8-byte struct, group 'B'=0x42, num=0x6f
const BIOCGSTATS: libc::c_ulong = 0x4008_426f;
// _IOW('B', 117, u_int) — "header complete": when set, write() leaves the
// frame's link-layer source address alone instead of overwriting it with the
// interface's own MAC.
const BIOCSHDRCMPLT: libc::c_ulong = 0x8004_4275;

/// bpf_stat as returned by BIOCGSTATS on macOS. Counters are cumulative
/// since the BPF device was opened; unlike Linux PACKET_STATISTICS, reading
/// does not reset them.
#[repr(C)]
struct BpfStat {
    bs_recv: u32,
    bs_drop: u32,
}

#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *const pktbaffle::bpf::Insn,
}

/// Kernel buffer size to ask for, the same as libpcap. The default of 4096
/// bytes would truncate larger packets.
const BUFFER_SIZE: libc::c_uint = 512 * 1024;

pub struct MacosLive {
    fd: OwnedFd,
    buf: Vec<u8>,
    buf_filled: usize,
    buf_pos: usize,
    snaplen: usize,
    link_type: LinkType,
    /// The filter, if the kernel refused it. It then passes every packet.
    user_filter: Option<Program>,
}

impl MacosLive {
    /// `filter` gives the program for the link type of the device.
    pub fn open(
        iface: &str,
        filter: impl FnOnce(DataLink) -> Result<Option<Program>>,
        snaplen: u32,
        promiscuous: bool,
        // macOS BPF embeds kernel timestamps in bpf_hdr; hardware timestamps
        // are not exposed through the BPF device interface.
        _timestamp_mode: crate::timestamp::TimestampMode,
        buffer_timeout: Option<Duration>,
    ) -> Result<Self> {
        let fd = open_bpf_device()?;

        match buffer_timeout {
            // read() returns when the buffer is full or the timeout expires,
            // with nothing if there was no packet; next_packet then reads again.
            Some(d) => {
                let tv = read_timeout(d);
                super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSRTIMEOUT, &tv) })?;
            }
            // Immediate mode: read() returns as soon as a packet arrives
            None => {
                let one: libc::c_uint = 1;
                super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCIMMEDIATE, &one) })?;
            }
        }

        // The size can only be set before binding. The kernel writes back the
        // size it chose, and fails any read() of a different length with EINVAL.
        let mut buf_size = BUFFER_SIZE;
        super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSBLEN, &mut buf_size) })?;

        bind_interface(&fd, iface)?;
        let datalink = device_datalink(&fd)?;

        // Enable promiscuous mode
        if promiscuous {
            super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCPROMISC) })?;
        }

        // Attach BPF filter. The kernel refuses programs of more than 512
        // instructions and those with `mod` or `xor`, which it lacks. It gives
        // EINVAL for an invalid program too, but a `Program` is always valid.
        let mut user_filter = None;
        if let Some(prog) = filter(datalink)? {
            match set_filter(&fd, prog.instructions()) {
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => user_filter = Some(prog),
                result => result?,
            }
        }

        Ok(Self {
            fd,
            buf: vec![0u8; buf_size as usize],
            buf_filled: 0,
            buf_pos: 0,
            snaplen: snaplen as usize,
            link_type: link_type_or_ethernet(datalink),
            user_filter,
        })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Return cumulative capture statistics via `BIOCGSTATS`.
    ///
    /// Unlike Linux `PACKET_STATISTICS`, the BPF counters are not reset on
    /// read, so this always reflects totals since the device was opened.
    pub fn stats(&mut self) -> Result<CaptureStats> {
        let mut stat: BpfStat = unsafe { std::mem::zeroed() };
        super::check(unsafe { libc::ioctl(self.fd.as_raw_fd(), BIOCGSTATS, &mut stat as *mut _) })?;
        Ok(CaptureStats {
            received: stat.bs_recv as u64,
            dropped: stat.bs_drop as u64,
            if_dropped: 0,
        })
    }

    /// Set or clear `O_NONBLOCK` on the BPF device fd via `fcntl`.
    ///
    /// When non-blocking mode is active, [`Self::next_packet`] returns
    /// `Ok(None)` immediately if no data is ready, rather than blocking.
    pub fn set_nonblocking(&self, nb: bool) -> Result<()> {
        super::set_nonblocking(self.fd.as_raw_fd(), nb)?;
        Ok(())
    }

    /// Return the next packet, blocking unless `O_NONBLOCK` was set via
    /// [`Self::set_nonblocking`].
    ///
    /// Returns `Ok(None)` when non-blocking mode is active and no data is
    /// ready (EAGAIN / EWOULDBLOCK).
    pub fn next_packet(&mut self) -> Result<Option<PacketRef<'_>>> {
        let link_type = self.link_type;
        loop {
            // If there's data remaining in the buffer, parse the next BPF frame.
            // parse_next_frame returns Copy index metadata (not a borrow), so the
            // PacketRef's slice is created only here on the return path — the
            // fall-through to read() below never holds it. This keeps the lending
            // iterator in safe Rust (see ADR 0002).
            if self.buf_pos < self.buf_filled {
                if let Some(meta) = self.parse_next_frame() {
                    return Ok(Some(PacketRef::new(
                        &self.buf[meta.start..meta.end],
                        meta.ts_sec,
                        meta.ts_nsec,
                        meta.orig_len,
                        link_type,
                    )));
                }
            }

            // Read a fresh batch from the BPF device
            let (buf, len) = (self.buf.as_mut_ptr() as *mut libc::c_void, self.buf.len());
            let fd = self.fd.as_raw_fd();
            self.buf_filled = match super::retry(|| unsafe { libc::read(fd, buf, len) }) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            self.buf_pos = 0;
        }
    }

    /// Parse the next BPF frame from `buf_pos` that passes `user_filter`,
    /// returning Copy index metadata and advancing `buf_pos` past the
    /// (word-aligned) frame. Returns `None` if the remaining buffer does not hold
    /// such a frame, signalling the caller to read a fresh batch. Delegates to
    /// [`parse_bpf_frame`] so it can be unit-tested without a BPF device.
    fn parse_next_frame(&mut self) -> Option<FrameMeta> {
        let frame = parse_bpf_frame(
            &self.buf,
            self.buf_pos,
            self.buf_filled,
            self.snaplen,
            self.user_filter.as_ref(),
        );
        // With none left, skip the rest, so that it is not filtered again if the
        // next read() has no data.
        self.buf_pos = frame.map_or(self.buf_filled, |(_, next_pos)| next_pos);
        frame.map(|(meta, _)| meta)
    }
}

/// Copy index metadata for a single parsed BPF frame: the buffer byte range
/// holding the packet plus its timestamp and on-wire length. Returned instead of
/// a borrow so the `PacketRef` slice is constructed only at the caller's return.
#[derive(Clone, Copy)]
struct FrameMeta {
    start: usize,
    end: usize,
    ts_sec: u64,
    ts_nsec: u32,
    orig_len: u32,
}

/// Pure parser for the BPF frames in `buf[pos..filled]`. Returns the index
/// metadata of the first one that passes `filter` and the word-aligned buffer
/// position of the next frame, or `None` when the remaining bytes do not contain
/// such a frame with a complete header + caplen payload. Side-effect-free so it
/// can be exercised by unit tests against a synthetic buffer.
fn parse_bpf_frame(
    buf: &[u8],
    mut pos: usize,
    filled: usize,
    snaplen: usize,
    filter: Option<&Program>,
) -> Option<(FrameMeta, usize)> {
    let hdr_size = std::mem::size_of::<libc::bpf_hdr>();
    while pos + hdr_size <= filled {
        let hdr =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(pos) as *const libc::bpf_hdr) };
        let start = pos + hdr.bh_hdrlen as usize;
        let cap = hdr.bh_caplen as usize;
        if start + cap > filled {
            return None;
        }

        // Advance past this frame (BPF frames are word-aligned).
        pos += word_align(hdr.bh_hdrlen as usize + cap);

        // Like the kernel, filter on all captured bytes and not only the snaplen.
        let data = &buf[start..start + cap];
        if filter.is_none_or(|f| f.matches_with_len(data, hdr.bh_datalen)) {
            return Some((
                FrameMeta {
                    start,
                    end: start + cap.min(snaplen),
                    ts_sec: hdr.bh_tstamp.tv_sec as u64,
                    ts_nsec: hdr.bh_tstamp.tv_usec as u32 * 1000,
                    orig_len: hdr.bh_datalen,
                },
                pos,
            ));
        }
    }
    None
}

/// Transmit-only BPF device backing [`crate::Injector`].
///
/// A BPF device bound to an interface buffers every packet the interface
/// sees until it is read. An injector never reads, so it installs a filter
/// that rejects everything: nothing accumulates in the kernel buffer, and the
/// write path — which the read filter does not touch — is unaffected.
pub struct MacosInjector {
    fd: OwnedFd,
    link_type: LinkType,
}

impl MacosInjector {
    pub fn open(iface: &str) -> Result<Self> {
        let fd = open_bpf_device()?;
        bind_interface(&fd, iface)?;

        // Send frames exactly as given. Without this the kernel rewrites the
        // Ethernet source address to the interface's own MAC.
        let one: libc::c_uint = 1;
        super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSHDRCMPLT, &one) })?;

        set_filter(
            &fd,
            &[pktbaffle::bpf::Insn::ret_k(pktbaffle::bpf::BPF_DROP)],
        )?;

        let link_type = link_type_or_ethernet(device_datalink(&fd)?);
        Ok(Self { fd, link_type })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Transmit `frame` unmodified with one `write()` on the BPF device.
    pub fn send(&self, frame: &[u8]) -> Result<usize> {
        let (buf, len) = (frame.as_ptr() as *const libc::c_void, frame.len());
        let fd = self.fd.as_raw_fd();
        Ok(super::retry(|| unsafe { libc::write(fd, buf, len) })?)
    }
}

/// `d` as BIOCSRTIMEOUT takes it. The kernel rejects more than 100,000,000
/// seconds (`itimerfix` in XNU), so longer timeouts are cut to that.
fn read_timeout(d: Duration) -> libc::timeval {
    let d = d.min(Duration::from_secs(100_000_000));
    libc::timeval {
        tv_sec: d.as_secs() as libc::time_t,
        tv_usec: d.subsec_micros() as libc::suseconds_t,
    }
}

/// Attach a BPF device to `iface` (BIOCSETIF).
fn bind_interface(fd: &OwnedFd, iface: &str) -> Result<()> {
    let iface_c =
        CString::new(iface).map_err(|_| Error::Platform("invalid interface name".into()))?;
    let mut ifreq: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = iface_c.as_bytes_with_nul();
    for (i, &b) in bytes.iter().enumerate().take(libc::IFNAMSIZ) {
        ifreq.ifr_name[i] = b as libc::c_char;
    }
    super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSETIF, &ifreq) })?;
    Ok(())
}

/// Query the attached interface's data link type from the kernel (BIOCGDLT).
fn device_datalink(fd: &OwnedFd) -> Result<DataLink> {
    let mut dlt: libc::c_uint = 0;
    super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCGDLT, &mut dlt) })?;
    Ok(super::dlt_to_datalink(dlt))
}

/// Install a cBPF read filter on a BPF device (BIOCSETF).
fn set_filter(fd: &OwnedFd, insns: &[pktbaffle::bpf::Insn]) -> io::Result<()> {
    let bpf_prog = BpfProgram {
        bf_len: insns.len() as u32,
        bf_insns: insns.as_ptr(),
    };
    super::check(unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSETF, &bpf_prog) })?;
    Ok(())
}

/// Open the first available /dev/bpfN device.
fn open_bpf_device() -> Result<OwnedFd> {
    for n in 0..256 {
        let path = CString::new(format!("/dev/bpf{n}")).unwrap();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let errno = unsafe { *libc::__error() };
        if errno == libc::EBUSY {
            continue;
        }
        break;
    }
    Err(Error::Platform("no available /dev/bpf device found".into()))
}

#[inline]
fn word_align(n: usize) -> usize {
    (n + 3) & !3
}

/// List network interfaces via getifaddrs.
pub fn list_interfaces() -> Result<Vec<String>> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    super::check(unsafe { libc::getifaddrs(&mut ifap) })?;
    // getifaddrs has an entry per address, so names repeat. `seen` borrows from
    // the list, so it must not be used after freeifaddrs.
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
        if seen.insert(name) {
            names.push(name.to_string_lossy().into_owned());
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    Ok(names)
}

/// Return the default interface for live capture: the first non-loopback
/// interface reported by getifaddrs. Loopback interfaces are named lo, lo0, etc.
pub fn default_interface() -> Result<String> {
    list_interfaces()?
        .into_iter()
        .find(|name| !name.starts_with("lo"))
        .ok_or_else(|| Error::Platform("no non-loopback interface found".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_interfaces_has_no_duplicates() {
        let names = list_interfaces().unwrap();
        assert!(names.iter().any(|n| n == "lo0"), "{names:?}");
        let unique: HashSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "{names:?}");
    }

    /// `bh_hdrlen` on Ethernet: the kernel leaves out the padding at the end of
    /// `bpf_hdr`, so this is less than the size of the struct.
    const HDR_LEN: usize = 18;

    /// Serialize one BPF frame (header + payload, word-aligned) the way a 64-bit
    /// kernel lays it out in the read buffer. Written field by field so that it
    /// also checks the layout of the struct.
    fn frame_bytes(sec: i32, usec: i32, datalen: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(sec.to_ne_bytes());
        out.extend(usec.to_ne_bytes());
        out.extend((payload.len() as u32).to_ne_bytes());
        out.extend(datalen.to_ne_bytes());
        out.extend((HDR_LEN as u16).to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(word_align(HDR_LEN + payload.len()), 0); // trailing alignment padding
        out
    }

    /// `_IOW('B', num, T)` as `<sys/ioccom.h>` encodes it.
    fn iow_b(num: u8, size: usize) -> libc::c_ulong {
        0x8000_0000
            | (((size as libc::c_ulong) & 0x1fff) << 16)
            | (0x42 << 8)
            | num as libc::c_ulong
    }

    /// These BPF ioctls are hand-encoded; check them against the macro so a
    /// typo cannot silently issue the wrong request.
    #[test]
    fn write_ioctl_codes_match_iow_encoding() {
        assert_eq!(BIOCSETIF, iow_b(108, std::mem::size_of::<libc::ifreq>()));
        // _IOWR also sets the "copy out" bit.
        assert_eq!(
            BIOCSBLEN,
            0x4000_0000 | iow_b(102, std::mem::size_of::<libc::c_uint>())
        );
        assert_eq!(BIOCSETF, iow_b(103, std::mem::size_of::<BpfProgram>()));
        assert_eq!(
            BIOCSRTIMEOUT,
            iow_b(109, std::mem::size_of::<libc::timeval>())
        );
        assert_eq!(
            BIOCSHDRCMPLT,
            iow_b(117, std::mem::size_of::<libc::c_uint>())
        );
    }

    #[test]
    fn read_timeout_stays_within_the_kernel_limit() {
        let tv = read_timeout(Duration::from_millis(1500));
        assert_eq!((tv.tv_sec, tv.tv_usec), (1, 500_000));
        let tv = read_timeout(Duration::MAX);
        assert_eq!((tv.tv_sec, tv.tv_usec), (100_000_000, 0));
    }

    #[test]
    fn parses_single_frame() {
        let payload = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let buf = frame_bytes(1234, 567_000, 5, &payload);

        let (meta, next_pos) = parse_bpf_frame(&buf, 0, buf.len(), 65535, None).expect("frame");
        assert_eq!(&buf[meta.start..meta.end], &payload);
        assert_eq!(meta.start, HDR_LEN);
        assert_eq!(meta.end, HDR_LEN + 5);
        assert_eq!(meta.ts_sec, 1234);
        assert_eq!(meta.ts_nsec, 567_000 * 1000);
        assert_eq!(meta.orig_len, 5);
        assert_eq!(next_pos, word_align(HDR_LEN + 5));
    }

    #[test]
    fn walks_two_frames_in_one_batch() {
        let p1 = [1u8, 2, 3];
        let p2 = [9u8, 8, 7, 6, 5];
        let mut buf = frame_bytes(10, 0, 3, &p1);
        buf.extend(frame_bytes(20, 0, 5, &p2));
        let filled = buf.len();

        let (m1, next) = parse_bpf_frame(&buf, 0, filled, 65535, None).expect("frame 1");
        assert_eq!(&buf[m1.start..m1.end], &p1);
        assert_eq!(m1.ts_sec, 10);

        let (m2, _) = parse_bpf_frame(&buf, next, filled, 65535, None).expect("frame 2");
        assert_eq!(&buf[m2.start..m2.end], &p2);
        assert_eq!(m2.ts_sec, 20);
    }

    #[test]
    fn snaplen_truncates_captured_range() {
        let payload = [0u8; 100];
        let buf = frame_bytes(0, 0, 100, &payload);
        let (meta, _) = parse_bpf_frame(&buf, 0, buf.len(), 20, None).expect("frame");
        // Captured range is clamped to snaplen; orig_len still reflects datalen.
        assert_eq!(meta.end - meta.start, 20);
        assert_eq!(meta.orig_len, 100);
    }

    #[test]
    fn user_filter_picks_the_frames() {
        // Byte 30 is past the snaplen of 20, and `len` is the original length.
        let filter = "ether[30] % 16 = 5 and len = 100";
        let prog = pktbaffle::parse(filter)
            .and_then(|e| pktbaffle::codegen::compile(&e, LinkType::Ethernet))
            .unwrap();
        let frame = |sec, byte, len| {
            let mut payload = [0u8; 40];
            payload[30] = byte;
            frame_bytes(sec, 0, len, &payload)
        };
        let buf = [
            frame(1, 0x46, 100), // byte differs
            frame(2, 0x45, 100),
            frame(3, 0x45, 40), // length differs
            frame(4, 0x15, 100),
            frame(5, 0, 100),
        ]
        .concat();

        let mut pos = 0;
        let mut got = Vec::new();
        while let Some((m, next)) = parse_bpf_frame(&buf, pos, buf.len(), 20, Some(&prog)) {
            assert_eq!((m.end - m.start, m.orig_len), (20, 100));
            got.push(m.ts_sec);
            pos = next;
        }
        assert_eq!(got, [2, 4]);
    }

    #[test]
    fn incomplete_header_returns_none() {
        let buf = frame_bytes(0, 0, 4, &[1, 2, 3, 4]);
        // Pretend the kernel only filled the first few bytes of the header.
        assert!(parse_bpf_frame(&buf, 0, 4, 65535, None).is_none());
    }

    #[test]
    fn payload_past_filled_returns_none() {
        let buf = frame_bytes(0, 0, 10, &[0u8; 10]);
        // Header is complete but the claimed caplen runs past `filled`.
        assert!(parse_bpf_frame(&buf, 0, HDR_LEN + 4, 65535, None).is_none());
    }
}
