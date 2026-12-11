//! The RTCP packet and its parts: the packet type, the five bits whose meaning
//! the packet type gives, the octets after the first word, and the padding.
//!
//! The receiver report, read from an RTCP packet, and its parts: the reception
//! report blocks and the profile-specific extensions.
//!
//! The sender report, read from an RTCP packet, and its sender information.
//!
//! The source description, read from an RTCP packet or, with the feature
//! `alloc`, built chunk by chunk, and its parts: the chunks, the items, their
//! item types and texts, and the private extensions.

use core::fmt;

mod packet;
mod packet_type;
mod profile_specific_extensions;
mod receiver_report;
mod reception_report_block;
mod sender_report;
mod source_description;

pub use packet::{Body, Count, CountOutOfRange, InvalidBodyLength, Packet, Padding};
pub use packet_type::PacketType;
pub use profile_specific_extensions::{
    InvalidProfileSpecificExtensionsLength, ProfileSpecificExtensions,
};
pub use receiver_report::ReceiverReport;
pub use reception_report_block::{
    CumulativeNumberOfPacketsLost, CumulativeNumberOfPacketsLostOutOfRange, DelaySinceLastSr,
    ExtendedHighestSequenceNumberReceived, FractionLost, InterarrivalJitter, ReceptionReportBlock,
    ReceptionReportBlocks, ReceptionReportCountOutOfRange,
};
pub use sender_report::{SenderInformation, SenderReport, SendersOctetCount, SendersPacketCount};
pub use source_description::{
    Chunk, Chunks, InvalidPrivateExtension, InvalidSdesItem, Items, PrivateExtension, SdesItem,
    SdesItemType, SdesItemTypeZero, SdesText, SdesTextTooLong, SourceDescriptionRef,
};
#[cfg(feature = "alloc")]
pub use source_description::{SourceDescription, SourceDescriptionFull};

/// Why a sequence of octets is not an RTCP packet, or an RTCP packet is not
/// what it was read as.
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
    /// The packet type is not that of what the packet was read as.
    UnexpectedPacketType(PacketType),
    /// The body of the RTCP packet ends before the SSRC identifier of the
    /// sender and the reception report blocks that the count gives.
    TruncatedReceiverReport {
        /// The number of octets of the first word, the SSRC identifier and
        /// the reception report blocks.
        needed: usize,
        /// The number of octets of the first word and the body.
        found: usize,
    },
    /// The body of the RTCP packet ends before the SSRC identifier of the
    /// sender, the sender information and the reception report blocks that
    /// the count gives.
    TruncatedSenderReport {
        /// The number of octets of the first word, the SSRC identifier, the
        /// sender information and the reception report blocks.
        needed: usize,
        /// The number of octets of the first word and the body.
        found: usize,
    },
    /// The octets after the reception report blocks are not whole 32-bit
    /// words, as profile-specific extensions are.
    InvalidProfileSpecificExtensionsLength(InvalidProfileSpecificExtensionsLength),
    /// The body of the RTCP packet ends before the chunks that the source
    /// count gives: within an SSRC/CSRC identifier or an item, before the null
    /// item type that ends the items of a chunk, or within the null octets
    /// after it up to the next 32-bit boundary.
    TruncatedSourceDescription {
        /// The number of octets of the first word and the chunks up to the
        /// end of the part being read: the SSRC/CSRC identifier, the item
        /// type, the octet count or the text of an item, the null item type,
        /// or the null octets up to the next 32-bit boundary.
        needed: usize,
        /// The number of octets of the first word and the body.
        found: usize,
    },
    /// Octets follow the chunks that the source count gives. The value is the
    /// number of those octets.
    SourceDescriptionTooLong(usize),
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
            Self::UnexpectedPacketType(packet_type) => {
                write!(formatter, "unexpected packet type {}", packet_type.get())
            }
            Self::TruncatedReceiverReport { needed, found } => write!(
                formatter,
                "truncated receiver report: {needed} octets needed, {found} found"
            ),
            Self::TruncatedSenderReport { needed, found } => write!(
                formatter,
                "truncated sender report: {needed} octets needed, {found} found"
            ),
            Self::InvalidProfileSpecificExtensionsLength(length) => write!(
                formatter,
                "invalid profile-specific extensions length {}",
                length.get()
            ),
            Self::TruncatedSourceDescription { needed, found } => write!(
                formatter,
                "truncated source description: {needed} octets needed, {found} found"
            ),
            Self::SourceDescriptionTooLong(octets) => write!(
                formatter,
                "source description with {octets} octets after its chunks"
            ),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidProfileSpecificExtensionsLength(error) => Some(error),
            Self::TruncatedPacket { .. }
            | Self::UnsupportedVersion(_)
            | Self::MissingPadding
            | Self::InvalidPaddingOctetCount(_)
            | Self::UnexpectedPacketType(_)
            | Self::TruncatedReceiverReport { .. }
            | Self::TruncatedSenderReport { .. }
            | Self::TruncatedSourceDescription { .. }
            | Self::SourceDescriptionTooLong(_) => None,
        }
    }
}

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
            (
                Error::UnexpectedPacketType(PacketType::SENDER_REPORT),
                "unexpected packet type 200",
            ),
            (
                Error::TruncatedReceiverReport {
                    needed: 56,
                    found: 32,
                },
                "truncated receiver report: 56 octets needed, 32 found",
            ),
            (
                Error::TruncatedSenderReport {
                    needed: 100,
                    found: 76,
                },
                "truncated sender report: 100 octets needed, 76 found",
            ),
            (
                Error::TruncatedSourceDescription {
                    needed: 13,
                    found: 12,
                },
                "truncated source description: 13 octets needed, 12 found",
            ),
            (
                Error::SourceDescriptionTooLong(4),
                "source description with 4 octets after its chunks",
            ),
        ];
        for (error, text) in cases {
            assert_eq!(
                (error.to_string(), error.source().is_none()),
                (text.to_string(), true)
            );
        }
    }

    #[test]
    fn profile_specific_extensions_that_are_not_whole_words_have_the_length_as_their_source() {
        let source = ProfileSpecificExtensions::try_from([0; 23].as_slice()).unwrap_err();
        let error = Error::InvalidProfileSpecificExtensionsLength(source);
        assert_eq!(
            (error.to_string(), error.source().map(ToString::to_string)),
            (
                "invalid profile-specific extensions length 23".to_string(),
                Some("profile-specific extensions length 23 is not a multiple of 4".to_string())
            )
        );
    }
}
