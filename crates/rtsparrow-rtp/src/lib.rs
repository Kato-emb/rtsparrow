//! Sans-IO RTP and RTCP (RFC 3550).
//!
//! The feature `std` adds the conversions from the types of the standard
//! library, such as the wallclock time from a `SystemTime`.
#![no_std]

#[cfg(feature = "std")]
extern crate std;

mod header;
mod ntp_timestamp;

pub use header::{
    CsrcCount, CsrcCountOutOfRange, CsrcList, PayloadType, PayloadTypeOutOfRange, RtpHeader,
    RtpTimestamp, SequenceNumber, SsrcIdentifier,
};
pub use ntp_timestamp::{CompactNtpTimestamp, NtpTimestamp};
