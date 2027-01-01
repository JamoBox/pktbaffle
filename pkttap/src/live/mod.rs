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
    default_interface, list_interfaces, LinuxInjector as PlatformInjector, LinuxLive as Live,
};
#[cfg(target_os = "macos")]
pub use macos::{
    default_interface, list_interfaces, MacosInjector as PlatformInjector, MacosLive as Live,
};
#[cfg(target_os = "windows")]
pub use windows::{
    default_interface, list_interfaces, WindowsInjector as PlatformInjector, WindowsLive as Live,
};

#[cfg(unix)]
use std::io;

#[cfg(any(target_os = "macos", target_os = "windows"))]
use pcap_file::DataLink;

// ── Shared helpers ────────────────────────────────────────────────────────────

/// The link type for a DLT value, from BIOCGDLT on macOS or pcap_datalink on
/// Windows. Capture files have the same numbers, except for a few such as raw IP.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn dlt_to_datalink(dlt: u32) -> DataLink {
    match dlt {
        12 => DataLink::RAW, // DLT_RAW; LINKTYPE_RAW is 101
        _ => dlt.into(),
    }
}

#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn dlt_numbers_are_mapped() {
    for (dlt, want) in [
        (0, DataLink::NULL),
        (1, DataLink::ETHERNET),
        (12, DataLink::RAW),
        (105, DataLink::IEEE802_11),
    ] {
        assert_eq!(dlt_to_datalink(dlt), want);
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
