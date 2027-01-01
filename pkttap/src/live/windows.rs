//! Windows live capture via Npcap (dynamically loaded wpcap.dll).
//!
//! wpcap.dll is loaded at first use from the Npcap install path
//! (%SystemRoot%\System32\Npcap\) with a fallback to the system directory.
//! The binary compiles and starts without Npcap present; open() and
//! list_interfaces() return a clear error if the DLL cannot be found.
//!
//! Injection ([`WindowsInjector`]) opens its own handle and transmits with
//! pcap_sendpacket.
//!
//! See ADR 0003.

use std::ffi::{CStr, CString};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use libloading::Library;
use pcap_file::DataLink;
use pktbaffle::bpf::Program;

use crate::codec::link_type_or_ethernet;
use crate::error::{Error, Result};
use crate::packet::{LinkType, PacketRef};
use crate::stats::CaptureStats;

// ── C types ──────────────────────────────────────────────────────────────────

const PCAP_ERRBUF_SIZE: usize = 256;

/// How long Npcap may hold packets back, unless the caller chooses.
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_millis(100);

// Opaque pcap session handle.
#[repr(C)]
struct PcapT {
    _opaque: u8,
}

// struct timeval on Windows: both fields are long (32-bit).
#[repr(C)]
struct Timeval {
    tv_sec: i32,
    tv_usec: i32,
}

// Packet header returned by pcap_next_ex.
#[repr(C)]
struct PcapPkthdr {
    ts: Timeval,
    caplen: u32,
    len: u32,
}

// Statistics struct returned by pcap_stats.
#[repr(C)]
struct PcapStat {
    ps_recv: u32,
    ps_drop: u32,
    ps_ifdrop: u32,
}

// Passed to pcap_setfilter — same layout as Linux sock_fprog / macOS bpf_program.
#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *const pktbaffle::bpf::Insn,
}

// Linked list of interfaces returned by pcap_findalldevs.
#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *const i8,
    description: *const i8,
    addresses: *mut u8, // pcap_addr_t* — not inspected
    flags: u32,
}

// ── Dynamic function table ────────────────────────────────────────────────────

/// Declare `NpcapLib` and its loader from the signatures of the functions used.
macro_rules! npcap_lib {
    ($(fn $name:ident($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        struct NpcapLib {
            // Kept alive so the DLL is not unloaded while the function pointers live.
            _lib: Library,
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)*
        }

        impl NpcapLib {
            fn load() -> std::result::Result<Self, String> {
                let lib = load_wpcap_dll().map_err(|e| e.to_string())?;
                $(let $name = unsafe { lib.get(stringify!($name).as_bytes()) }
                    .map(|symbol| *symbol)
                    .map_err(|e| format!("wpcap.dll missing {}: {e}", stringify!($name)))?;)*
                Ok(NpcapLib { _lib: lib, $($name,)* })
            }
        }
    };
}

npcap_lib! {
    fn pcap_open_live(*const i8, i32, i32, i32, *mut i8) -> *mut PcapT;
    fn pcap_close(*mut PcapT);
    fn pcap_setfilter(*mut PcapT, *mut BpfProgram) -> i32;
    fn pcap_datalink(*mut PcapT) -> i32;
    fn pcap_next_ex(*mut PcapT, *mut *const PcapPkthdr, *mut *const u8) -> i32;
    fn pcap_findalldevs(*mut *mut PcapIf, *mut i8) -> i32;
    fn pcap_freealldevs(*mut PcapIf);
    fn pcap_geterr(*mut PcapT) -> *const i8;
    fn pcap_stats(*mut PcapT, *mut PcapStat) -> i32;
    fn pcap_sendpacket(*mut PcapT, *const u8, i32) -> i32;
    fn pcap_setnonblock(*mut PcapT, i32, *mut i8) -> i32;
}

// SAFETY: Library and raw fn pointers are both Send+Sync on Windows.
unsafe impl Send for NpcapLib {}
unsafe impl Sync for NpcapLib {}

fn load_wpcap_dll() -> std::result::Result<Library, libloading::Error> {
    // Try Npcap's dedicated directory first, then the system directory (WinPcap
    // legacy / manually placed DLL), then bare name (PATH lookup).
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let candidates = [
        format!("{system_root}\\System32\\Npcap\\wpcap.dll"),
        format!("{system_root}\\System32\\wpcap.dll"),
        "wpcap.dll".to_owned(),
    ];
    let mut last_err = None;
    for path in &candidates {
        match unsafe { Library::new(path) } {
            Ok(lib) => return Ok(lib),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap())
}

static NPCAP: OnceLock<std::result::Result<NpcapLib, String>> = OnceLock::new();

fn npcap() -> Result<&'static NpcapLib> {
    NPCAP
        .get_or_init(NpcapLib::load)
        .as_ref()
        .map_err(|e| Error::Platform(format!("Npcap not available: {e}")))
}

// ── Interface helpers ─────────────────────────────────────────────────────────

/// Copy a C string; null is empty.
unsafe fn string(s: *const i8) -> String {
    if s.is_null() {
        return String::new();
    }
    CStr::from_ptr(s).to_string_lossy().into_owned()
}

/// The error for a failed `call` that left its reason in `msg`, a C string.
unsafe fn pcap_error(call: &str, msg: *const i8) -> Error {
    Error::Platform(format!("{call} failed: {}", string(msg)))
}

/// The internal name and the description of every device Npcap reports.
fn devices(lib: &NpcapLib) -> Result<Vec<(String, String)>> {
    let mut alldevs: *mut PcapIf = std::ptr::null_mut();
    let mut errbuf = [0i8; PCAP_ERRBUF_SIZE];
    if unsafe { (lib.pcap_findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) } < 0 {
        return Err(unsafe { pcap_error("pcap_findalldevs", errbuf.as_ptr()) });
    }
    let mut devs = Vec::new();
    let mut cur = alldevs;
    while !cur.is_null() {
        let dev = unsafe { &*cur };
        devs.push(unsafe { (string(dev.name), string(dev.description)) });
        cur = dev.next;
    }
    unsafe { (lib.pcap_freealldevs)(alldevs) };
    Ok(devs)
}

/// Whether two device names are equal in any case, without allocating. Not
/// limited to ASCII, as Windows localizes adapter names.
fn same_name(a: &str, b: &str) -> bool {
    // `str::to_lowercase` picks between the two lowercase sigmas by position.
    fn fold(s: &str) -> impl Iterator<Item = char> + '_ {
        s.chars()
            .flat_map(char::to_lowercase)
            .map(|c| if c == 'ς' { 'σ' } else { c })
    }
    fold(a).eq(fold(b))
}

/// An open pcap handle, closed on drop.
struct Handle {
    lib: &'static NpcapLib,
    // SAFETY: never aliased; the owner decides who may use it at a time.
    raw: *mut PcapT,
}

// SAFETY: a pcap_t may move between threads, just not be used by two at once.
unsafe impl Send for Handle {}

impl Handle {
    /// Open a live handle on `iface`: a device's description or name, in any
    /// case, or a raw `\Device\` path, which need not be listed.
    fn open(iface: &str, snaplen: u32, promiscuous: bool, timeout: Duration) -> Result<Self> {
        let lib = npcap()?;
        let is_path = iface.starts_with("\\Device\\") || iface.starts_with("\\\\Device\\");
        let device = if is_path {
            iface.to_owned()
        } else {
            devices(lib)?
                .into_iter()
                .find(|(name, desc)| same_name(name, iface) || same_name(desc, iface))
                .ok_or_else(|| Error::Platform(format!("interface not found: {iface}")))?
                .0
        };
        let device =
            CString::new(device).map_err(|_| Error::Platform("invalid interface name".into()))?;

        let mut errbuf = [0i8; PCAP_ERRBUF_SIZE];
        let raw = unsafe {
            (lib.pcap_open_live)(
                device.as_ptr(),
                snaplen as i32,
                promiscuous.into(),
                // next_packet loops when this read timeout expires
                timeout.as_millis().min(i32::MAX as u128) as i32,
                errbuf.as_mut_ptr(),
            )
        };
        if raw.is_null() {
            return Err(unsafe { pcap_error("pcap_open_live", errbuf.as_ptr()) });
        }
        Ok(Self { lib, raw })
    }

    fn datalink(&self) -> DataLink {
        super::dlt_to_datalink(unsafe { (self.lib.pcap_datalink)(self.raw) } as u32)
    }

    /// Install a cBPF filter.
    fn set_filter(&self, insns: &[pktbaffle::bpf::Insn]) -> Result<()> {
        let mut bpf_prog = BpfProgram {
            bf_len: insns.len() as u32,
            bf_insns: insns.as_ptr(),
        };
        if unsafe { (self.lib.pcap_setfilter)(self.raw, &mut bpf_prog) } < 0 {
            return Err(self.last_error("pcap_setfilter"));
        }
        Ok(())
    }

    /// Build an error from the handle's last error message (`pcap_geterr`).
    fn last_error(&self, call: &str) -> Error {
        unsafe { pcap_error(call, (self.lib.pcap_geterr)(self.raw)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { (self.lib.pcap_close)(self.raw) };
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

pub struct WindowsLive {
    handle: Handle,
    snaplen: usize,
    link_type: LinkType,
    // Mirrors the handle's pcap_setnonblock state so next_packet can tell
    // "nothing ready" apart from a blocking-mode read timeout: pcap_next_ex
    // returns 0 for both. AtomicBool because set_nonblocking takes &self and
    // to preserve Capture's RefUnwindSafe auto trait.
    nonblocking: AtomicBool,
}

impl WindowsLive {
    /// `filter` gives the program for the link type of the device.
    pub fn open(
        iface: &str,
        filter: impl FnOnce(DataLink) -> Result<Option<Program>>,
        snaplen: u32,
        promiscuous: bool,
        // Windows Npcap embeds timestamps in PcapPkthdr; NIC hardware timestamps
        // are not accessible through the Npcap/WinPcap API.
        _timestamp_mode: crate::timestamp::TimestampMode,
        buffer_timeout: Option<Duration>,
    ) -> Result<Self> {
        let timeout = buffer_timeout.unwrap_or(DEFAULT_READ_TIMEOUT);
        let handle = Handle::open(iface, snaplen, promiscuous, timeout)?;
        let datalink = handle.datalink();
        if let Some(prog) = filter(datalink)? {
            handle.set_filter(prog.instructions())?;
        }

        Ok(Self {
            link_type: link_type_or_ethernet(datalink),
            handle,
            snaplen: snaplen as usize,
            nonblocking: AtomicBool::new(false),
        })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Return cumulative capture statistics via `pcap_stats`.
    pub fn stats(&mut self) -> Result<CaptureStats> {
        let mut stat: PcapStat = unsafe { std::mem::zeroed() };
        if unsafe { (self.handle.lib.pcap_stats)(self.handle.raw, &mut stat) } < 0 {
            return Err(self.handle.last_error("pcap_stats"));
        }
        Ok(CaptureStats {
            received: stat.ps_recv as u64,
            dropped: stat.ps_drop as u64,
            if_dropped: stat.ps_ifdrop as u64,
        })
    }

    /// Set or clear non-blocking mode on the Npcap handle via `pcap_setnonblock`.
    ///
    /// When non-blocking mode is active, [`Self::next_packet`] returns
    /// `Ok(None)` immediately if no packet is ready, rather than blocking.
    pub fn set_nonblocking(&self, nb: bool) -> Result<()> {
        let Handle { lib, raw } = self.handle;
        let mut errbuf = [0i8; PCAP_ERRBUF_SIZE];
        if unsafe { (lib.pcap_setnonblock)(raw, nb.into(), errbuf.as_mut_ptr()) } < 0 {
            return Err(unsafe { pcap_error("pcap_setnonblock", errbuf.as_ptr()) });
        }
        self.nonblocking.store(nb, Ordering::Release);
        Ok(())
    }

    /// Return the next packet, blocking unless non-blocking mode was set via
    /// [`Self::set_nonblocking`].
    ///
    /// Returns `Ok(None)` when non-blocking mode is active and no packet is
    /// ready.
    pub fn next_packet(&mut self) -> Result<Option<PacketRef<'_>>> {
        let Handle { lib, raw } = self.handle;
        loop {
            let mut hdr_ptr: *const PcapPkthdr = std::ptr::null();
            let mut data_ptr: *const u8 = std::ptr::null();
            let rc = unsafe { (lib.pcap_next_ex)(raw, &mut hdr_ptr, &mut data_ptr) };
            match rc {
                1 => {
                    let hdr = unsafe { &*hdr_ptr };
                    let cap = (hdr.caplen as usize).min(self.snaplen);
                    // Zero-copy: pcap_next_ex hands back a pointer into Npcap's
                    // own buffer that, per its contract, stays valid until the
                    // next pcap_next_ex / pcap_close. Tying the slice lifetime to
                    // `&mut self` lets the borrow checker enforce exactly that —
                    // a PacketRef cannot outlive the next `next` call.
                    let data: &[u8] = unsafe { slice::from_raw_parts(data_ptr, cap) };
                    return Ok(Some(PacketRef::new(
                        data,
                        hdr.ts.tv_sec as u64,
                        hdr.ts.tv_usec as u32 * 1000,
                        hdr.len,
                        self.link_type,
                    )));
                }
                // No packet: "nothing ready" in non-blocking mode, otherwise
                // the read timeout expired — retry.
                0 if self.nonblocking.load(Ordering::Acquire) => return Ok(None),
                0 => continue,
                _ => return Err(self.handle.last_error("pcap_next_ex")),
            }
        }
    }
}

/// Transmit state owned by exactly one [`WindowsInjector`]: the open `pcap_t`
/// handle, plus a buffer each frame is copied into before it is sent.
///
/// The copy is required for soundness, not speed. `pcap_sendpacket` takes a
/// `const u_char *`, but Npcap hands the caller's memory to the driver and the
/// Windows network stack may write to it in place — on the loopback adapter,
/// sending an IPv4 frame rewrites its IP identification and header checksum
/// in the buffer passed in. Passing `Injector::send`'s `&[u8]` straight
/// through would mutate memory behind a shared reference, which is undefined
/// behaviour; the stack scribbles on this private copy instead.
struct Tx {
    handle: Handle,
    buf: Vec<u8>,
}

/// Transmit-only Npcap handle backing [`crate::Injector`].
///
/// An open handle buffers everything the adapter receives until it is read.
/// An injector never reads, so it installs a filter that rejects every
/// packet; `pcap_sendpacket` is unaffected by the read filter.
///
/// libpcap handles are not thread-safe, and a failed send reports its reason
/// through per-handle state (`pcap_geterr`), so sends are serialised with a
/// Mutex. That keeps `Injector` `Sync` on every platform at the cost of an
/// uncontended lock per frame.
pub struct WindowsInjector {
    tx: std::sync::Mutex<Tx>,
    link_type: LinkType,
}

impl WindowsInjector {
    pub fn open(iface: &str) -> Result<Self> {
        let handle = Handle::open(iface, 65535, false, DEFAULT_READ_TIMEOUT)?;
        handle.set_filter(&[pktbaffle::bpf::Insn::ret_k(pktbaffle::bpf::BPF_DROP)])?;
        Ok(Self {
            link_type: link_type_or_ethernet(handle.datalink()),
            tx: std::sync::Mutex::new(Tx {
                handle,
                buf: Vec::new(),
            }),
        })
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Transmit `frame` with `pcap_sendpacket`, which sends the whole frame or
    /// fails. The frame is copied first (see [`Tx`]); the copy buffer is
    /// reused, so steady-state sends do not allocate.
    pub fn send(&self, frame: &[u8]) -> Result<usize> {
        let len = i32::try_from(frame.len())
            .map_err(|_| Error::Platform(format!("frame too large: {} bytes", frame.len())))?;
        // A panic while holding the lock cannot leave `Tx` in a state a later
        // send would trip over, so recover from poisoning.
        let mut tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Tx { handle, buf } = &mut *tx;
        buf.clear();
        buf.extend_from_slice(frame);
        if unsafe { (handle.lib.pcap_sendpacket)(handle.raw, buf.as_ptr(), len) } != 0 {
            return Err(handle.last_error("pcap_sendpacket"));
        }
        Ok(frame.len())
    }
}

/// List available network interfaces by their friendly names.
pub fn list_interfaces() -> Result<Vec<String>> {
    let friendly = |(name, desc): (String, String)| if desc.is_empty() { name } else { desc };
    let names = devices(npcap()?)?.into_iter().map(friendly);
    Ok(names.filter(|name| !name.is_empty()).collect())
}

/// Return the default interface for live capture: the first device Npcap reports.
/// Npcap lists active physical adapters first, so this matches pcap_lookupdev behaviour.
pub fn default_interface() -> Result<String> {
    list_interfaces()?
        .into_iter()
        .next()
        .ok_or_else(|| Error::Platform("no interfaces found".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_name_ignores_case_beyond_ascii() {
        assert!(same_name("Intel(R) Wi-Fi 6", "intel(r) WI-FI 6"));
        assert!(same_name("Connexion Réseau", "CONNEXION RÉSEAU"));
        assert!(same_name("Беспроводная сеть", "БЕСПРОВОДНАЯ СЕТЬ"));
        assert!(same_name("Δίκτυος", "ΔΊΚΤΥΟΣ"));
    }

    #[test]
    fn same_name_needs_the_whole_name() {
        assert!(!same_name("Ethernet", "Ethernet 2"));
        assert!(!same_name("Ethernet 2", "Ethernet"));
        assert!(!same_name("", "Ethernet"));
    }
}
