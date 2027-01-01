//! Conversions between pcap-file's DataLink and our LinkType.
//!
//! Centralised here so that file.rs (reading), dump.rs (writing) and the live
//! backends share one mapping. Add a new arm here whenever a new LinkType variant is added.

use pcap_file::DataLink;

use crate::error::{Error, Result};
use crate::packet::LinkType;

/// `None` if we have no LinkType for `dl`.
fn datalink_to_link_type(dl: DataLink) -> Option<LinkType> {
    match dl {
        DataLink::ETHERNET => Some(LinkType::Ethernet),
        DataLink::RAW => Some(LinkType::RawIp),
        DataLink::LINUX_SLL => Some(LinkType::LinuxSll),
        DataLink::NULL => Some(LinkType::BsdLoopback),
        _ => None,
    }
}

/// The link type to compile a filter string for.
pub(crate) fn filter_link_type(dl: DataLink) -> Result<LinkType> {
    datalink_to_link_type(dl).ok_or_else(|| {
        Error::Platform(format!(
            "filters do not support link type {} ({dl:?})",
            u32::from(dl)
        ))
    })
}

/// The link type to report. `LinkType` has no value for one we don't support, so
/// that is `Ethernet`; filters use [`filter_link_type`], which returns an error.
pub(crate) fn link_type_or_ethernet(dl: DataLink) -> LinkType {
    datalink_to_link_type(dl).unwrap_or(LinkType::Ethernet)
}

pub(crate) fn link_type_to_datalink(lt: LinkType) -> Result<DataLink> {
    Ok(match lt {
        LinkType::Ethernet => DataLink::ETHERNET,
        LinkType::RawIp => DataLink::RAW,
        LinkType::LinuxSll => DataLink::LINUX_SLL,
        LinkType::BsdLoopback => DataLink::NULL,
        // One that pktbaffle has added since.
        _ => return Err(Error::Platform(format!("cannot write link type {lt:?}"))),
    })
}
