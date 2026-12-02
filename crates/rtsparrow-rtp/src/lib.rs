//! Sans-IO RTP and RTCP (RFC 3550).
//!
//! The feature `std` adds the conversions from the types of the standard
//! library, such as the wallclock time from a `SystemTime`.
#![no_std]

#[cfg(feature = "std")]
extern crate std;

mod header;
mod header_extension;
mod ntp_timestamp;
mod packet;

pub use header::{
    CsrcCountOutOfRange, CsrcList, InvalidPayloadType, PayloadType, RtpHeader, RtpTimestamp,
    SequenceNumber, SsrcIdentifier,
};
pub use header_extension::{
    ExtensionProfile, HeaderExtension, HeaderExtensionData, InvalidHeaderExtensionDataLength,
};
pub use ntp_timestamp::{CompactNtpTimestamp, NtpTimestamp};
pub use packet::{Padding, PaddingOctetCountZero, RtpPacket, RtpPayload};
