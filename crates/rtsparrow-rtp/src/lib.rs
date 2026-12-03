//! Sans-IO RTP and RTCP (RFC 3550).
//!
//! The feature `std` adds the conversions from the types of the standard
//! library, such as the wallclock time from a `SystemTime`.
#![no_std]

#[cfg(feature = "std")]
extern crate std;

mod codec;
mod header;
mod header_extension;
mod ntp_timestamp;
mod packet;

pub use codec::{BufferTooSmall, UnexpectedEnd};
pub use header::{
    CsrcCountOutOfRange, CsrcList, InvalidPayloadType, PayloadType, RtpHeader, RtpTimestamp,
    SequenceNumber, SsrcIdentifier,
};
pub use header_extension::{
    ExtensionProfile, HeaderExtension, HeaderExtensionData, InvalidHeaderExtensionDataLength,
};
pub use ntp_timestamp::{CompactNtpTimestamp, NtpTimestamp};
pub use packet::{InvalidRtpPacket, Padding, PaddingOctetCountZero, RtpPacket, RtpPayload};

/// The version of RTP that RFC 3550 defines, which the version field of every
/// RTP and RTCP packet holds.
///
/// version, RFC 3550 §5.1
#[doc(alias = "V")]
pub const VERSION: u8 = 2;
