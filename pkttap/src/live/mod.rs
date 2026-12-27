#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_ring;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::{
    default_interface, list_interfaces, query_link_type, LinuxInjector as PlatformInjector,
    LinuxLive as Live,
};
#[cfg(target_os = "macos")]
pub use macos::{
    default_interface, list_interfaces, query_link_type, MacosInjector as PlatformInjector,
    MacosLive as Live,
};
#[cfg(target_os = "windows")]
pub use windows::{
    default_interface, list_interfaces, query_link_type, WindowsInjector as PlatformInjector,
    WindowsLive as Live,
};

#[cfg(unix)]
use std::io;

#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::packet::LinkType;

// ── Shared helpers ────────────────────────────────────────────────────────────

/// Map a libpcap / BPF DLT value to our LinkType.
/// Used by the macOS (BIOCGDLT) and Windows (pcap_datalink) backends.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(super) fn dlt_to_link_type(dlt: u32) -> LinkType {
    match dlt {
        1 => LinkType::Ethernet,   // DLT_EN10MB
        101 => LinkType::RawIp,    // DLT_RAW
        113 => LinkType::LinuxSll, // DLT_LINUX_SLL
        _ => LinkType::Ethernet,
    }
}

/// `errno` as an error, if the syscall returning `rc` failed.
#[cfg(unix)]
fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// Repeat a read or write syscall for as long as signals interrupt it.
#[cfg(unix)]
fn retry(mut syscall: impl FnMut() -> libc::ssize_t) -> io::Result<usize> {
    loop {
        let n = syscall();
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Set or clear `O_NONBLOCK`.
#[cfg(unix)]
fn set_nonblocking(fd: std::os::fd::RawFd, nb: bool) -> io::Result<()> {
    let flags = check(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    let flags = if nb {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    check(unsafe { libc::fcntl(fd, libc::F_SETFL, flags) })?;
    Ok(())
}
