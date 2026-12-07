//! The RTCP packet and its parts: the packet type, the five bits whose meaning
//! the packet type gives, the octets after the first word, and the padding.

use core::fmt;

mod packet;
mod packet_type;

pub use packet::{Body, Count, CountOutOfRange, InvalidBodyLength, Packet, Padding};
pub use packet_type::PacketType;

/// Why a sequence of octets is not an RTCP packet.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// The octets end within the RTCP packet: before the end of its first
    /// word, or before the end that its length field gives.
    TruncatedPacket {
        /// The number of octets of the RTCP packet, or of its first word when
        /// the octets end before it.
        needed: usize,
        /// The number of octets.
        found: usize,
    },
    /// The version field does not hold [`VERSION`].
    ///
    /// [`VERSION`]: crate::VERSION
    UnsupportedVersion(u8),
    /// The padding bit is set, and no octet follows the first word.
    MissingPadding,
    /// The last octet of the padded RTCP packet gives a number of padding
    /// octets that is zero, or greater than the octets after the first word.
    InvalidPaddingOctetCount(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedPacket { needed, found } => write!(
                formatter,
                "truncated RTCP packet: {needed} octets needed, {found} found"
            ),
            Self::UnsupportedVersion(version) => write!(formatter, "unsupported version {version}"),
            Self::MissingPadding => formatter.write_str("padding bit set with no padding octet"),
            Self::InvalidPaddingOctetCount(octet_count) => {
                write!(formatter, "invalid padding octet count {octet_count}")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;
    use core::error::Error as _;

    #[test]
    fn each_reason_names_what_is_wrong_and_has_no_source() {
        let cases = [
            (
                Error::TruncatedPacket {
                    needed: 28,
                    found: 20,
                },
                "truncated RTCP packet: 28 octets needed, 20 found",
            ),
            (Error::UnsupportedVersion(1), "unsupported version 1"),
            (
                Error::MissingPadding,
                "padding bit set with no padding octet",
            ),
            (
                Error::InvalidPaddingOctetCount(9),
                "invalid padding octet count 9",
            ),
        ];
        for (error, text) in cases {
            assert_eq!(
                (error.to_string(), error.source().is_none()),
                (text.to_string(), true)
            );
        }
    }
}
