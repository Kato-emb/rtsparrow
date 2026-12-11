//! Sans-IO RTP and RTCP (RFC 3550).
//!
//! The feature `std` adds the conversions from the types of the standard
//! library, such as the wallclock time from a `SystemTime`.
//!
//! The feature `alloc` adds the types that own octets on the heap: the source
//! description that is built chunk by chunk.
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

mod codec;
mod ntp_timestamp;
pub mod rtcp;
pub mod rtp;
mod ssrc_identifier;

pub use ntp_timestamp::{CompactNtpTimestamp, NtpTimestamp};
pub use ssrc_identifier::SsrcIdentifier;

/// The version of RTP that RFC 3550 defines, which the version field of every
/// RTP and RTCP packet holds.
///
/// version, RFC 3550 §5.1
#[doc(alias = "V")]
pub const VERSION: u8 = 2;

/// A buffer too small for what was to be written into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BufferTooSmall;

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("buffer too small")
    }
}

impl core::error::Error for BufferTooSmall {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;

    #[test]
    fn a_buffer_too_small_says_so() {
        assert_eq!(BufferTooSmall.to_string(), "buffer too small");
    }
}
