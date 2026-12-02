//! Sans-IO RTP and RTCP (RFC 3550).
//!
//! The feature `std` adds the conversions from the types of the standard
//! library, such as the wallclock time from a `SystemTime`.
#![no_std]

#[cfg(feature = "std")]
extern crate std;

mod ntp_timestamp;
mod rtp_fixed_header;

pub use ntp_timestamp::{CompactNtpTimestamp, NtpTimestamp};
pub use rtp_fixed_header::{
    CsrcCount, CsrcCountOutOfRange, CsrcList, PayloadType, PayloadTypeOutOfRange, RtpFixedHeader,
    RtpTimestamp, SequenceNumber, SsrcIdentifier,
};
