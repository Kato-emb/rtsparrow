//! The error of the wire format.

use core::fmt;

use crate::codec::{DecodeError, EncodeError};

/// Why octets or a value were rejected as the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The CSRC list is not a whole number of 32-bit identifiers.
    IncompleteCsrcIdentifier,
    /// The CSRC list has more than 15 identifiers.
    TooManyCsrcIdentifiers,
    /// The octets end before the structure does.
    UnexpectedEnd,
    /// Octets are left after the structure.
    TrailingBytes,
    /// The buffer is shorter than the encoded length.
    BufferTooSmall,
    /// The version is not 2.
    UnsupportedVersion,
    /// The payload type is 72 or 73.
    ReservedPayloadType,
    /// The padding bit is set and the count of padding octets is zero.
    MissingPadding,
    /// The count of padding octets exceeds the octets after the header.
    TooManyPaddingOctets,
    /// The header extension is not a whole number of 32-bit words.
    IncompleteExtensionWord,
    /// The header extension has more than 65535 words.
    TooManyExtensionWords,
    /// The padding of the RTCP packet is not a whole number of 32-bit words.
    IncompletePaddingWord,
    /// The count or subtype of the RTCP packet does not fit in five bits.
    CountTooLarge,
    /// The RTCP packet is not a whole number of 32-bit words.
    IncompleteRtcpWord,
    /// The RTCP packet has more than 65536 32-bit words.
    TooManyRtcpWords,
    /// The packet type is not that of the packet being read.
    UnexpectedPacketType,
    /// The report blocks are not a whole number of 24-octet blocks.
    IncompleteReportBlock,
    /// There are more than 31 report blocks.
    TooManyReportBlocks,
    /// An octet between the end of an SDES item list and the next 32-bit
    /// boundary is not null.
    NonNullSdesPadding,
    /// There are more than 31 SDES chunks.
    TooManySdesChunks,
    /// The text of an SDES item has more than 255 octets.
    SdesTextTooLong,
    /// The SDES item type is not that of the item being read.
    UnexpectedSdesItemType,
    /// The SSRC/CSRC identifiers of a BYE packet are not a whole number of 32-bit
    /// identifiers.
    IncompleteByeSource,
    /// A BYE packet has more than 31 SSRC/CSRC identifiers.
    TooManyByeSources,
    /// An octet between the end of the reason for leaving and the next 32-bit
    /// boundary is not null.
    NonNullByePadding,
    /// The reason for leaving has more than 255 octets.
    ByeReasonTooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IncompleteCsrcIdentifier => {
                "the CSRC list is not a whole number of 32-bit identifiers"
            }
            Self::TooManyCsrcIdentifiers => "the CSRC list has more than 15 identifiers",
            Self::UnexpectedEnd => "the octets end before the structure does",
            Self::TrailingBytes => "octets are left after the structure",
            Self::BufferTooSmall => "the buffer is shorter than the encoded length",
            Self::UnsupportedVersion => "the version is not 2",
            Self::ReservedPayloadType => "the payload type is 72 or 73",
            Self::MissingPadding => {
                "the padding bit is set and the count of padding octets is zero"
            }
            Self::TooManyPaddingOctets => {
                "the count of padding octets exceeds the octets after the header"
            }
            Self::IncompleteExtensionWord => {
                "the header extension is not a whole number of 32-bit words"
            }
            Self::TooManyExtensionWords => "the header extension has more than 65535 words",
            Self::IncompletePaddingWord => {
                "the padding of the RTCP packet is not a whole number of 32-bit words"
            }
            Self::CountTooLarge => "the count or subtype of the RTCP packet does not fit in five bits",
            Self::IncompleteRtcpWord => "the RTCP packet is not a whole number of 32-bit words",
            Self::TooManyRtcpWords => "the RTCP packet has more than 65536 32-bit words",
            Self::UnexpectedPacketType => "the packet type is not that of the packet being read",
            Self::IncompleteReportBlock => {
                "the report blocks are not a whole number of 24-octet blocks"
            }
            Self::TooManyReportBlocks => "there are more than 31 report blocks",
            Self::NonNullSdesPadding => {
                "an octet between the end of an SDES item list and the next 32-bit boundary is not null"
            }
            Self::TooManySdesChunks => "there are more than 31 SDES chunks",
            Self::SdesTextTooLong => "the text of an SDES item has more than 255 octets",
            Self::UnexpectedSdesItemType => {
                "the SDES item type is not that of the item being read"
            }
            Self::IncompleteByeSource => {
                "the SSRC/CSRC identifiers of a BYE packet are not a whole number of 32-bit identifiers"
            }
            Self::TooManyByeSources => "a BYE packet has more than 31 SSRC/CSRC identifiers",
            Self::NonNullByePadding => {
                "an octet between the end of the reason for leaving and the next 32-bit boundary is not null"
            }
            Self::ByeReasonTooLong => "the reason for leaving has more than 255 octets",
        })
    }
}

impl core::error::Error for Error {}

impl From<DecodeError> for Error {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::UnexpectedEnd => Self::UnexpectedEnd,
            DecodeError::TrailingBytes => Self::TrailingBytes,
        }
    }
}

impl From<EncodeError> for Error {
    fn from(error: EncodeError) -> Self {
        match error {
            EncodeError::BufferTooSmall => Self::BufferTooSmall,
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::format;

    use super::*;

    #[test]
    fn display_names_the_broken_rule() {
        for (error, text) in [
            (
                Error::IncompleteCsrcIdentifier,
                "the CSRC list is not a whole number of 32-bit identifiers",
            ),
            (
                Error::TooManyCsrcIdentifiers,
                "the CSRC list has more than 15 identifiers",
            ),
            (
                Error::UnexpectedEnd,
                "the octets end before the structure does",
            ),
            (Error::TrailingBytes, "octets are left after the structure"),
            (
                Error::BufferTooSmall,
                "the buffer is shorter than the encoded length",
            ),
            (Error::UnsupportedVersion, "the version is not 2"),
            (Error::ReservedPayloadType, "the payload type is 72 or 73"),
            (
                Error::MissingPadding,
                "the padding bit is set and the count of padding octets is zero",
            ),
            (
                Error::TooManyPaddingOctets,
                "the count of padding octets exceeds the octets after the header",
            ),
            (
                Error::IncompleteExtensionWord,
                "the header extension is not a whole number of 32-bit words",
            ),
            (
                Error::TooManyExtensionWords,
                "the header extension has more than 65535 words",
            ),
            (
                Error::IncompletePaddingWord,
                "the padding of the RTCP packet is not a whole number of 32-bit words",
            ),
            (
                Error::CountTooLarge,
                "the count or subtype of the RTCP packet does not fit in five bits",
            ),
            (
                Error::IncompleteRtcpWord,
                "the RTCP packet is not a whole number of 32-bit words",
            ),
            (
                Error::TooManyRtcpWords,
                "the RTCP packet has more than 65536 32-bit words",
            ),
            (
                Error::UnexpectedPacketType,
                "the packet type is not that of the packet being read",
            ),
            (
                Error::IncompleteReportBlock,
                "the report blocks are not a whole number of 24-octet blocks",
            ),
            (
                Error::TooManyReportBlocks,
                "there are more than 31 report blocks",
            ),
            (
                Error::NonNullSdesPadding,
                "an octet between the end of an SDES item list and the next 32-bit boundary is not null",
            ),
            (
                Error::TooManySdesChunks,
                "there are more than 31 SDES chunks",
            ),
            (
                Error::SdesTextTooLong,
                "the text of an SDES item has more than 255 octets",
            ),
            (
                Error::UnexpectedSdesItemType,
                "the SDES item type is not that of the item being read",
            ),
            (
                Error::IncompleteByeSource,
                "the SSRC/CSRC identifiers of a BYE packet are not a whole number of 32-bit identifiers",
            ),
            (
                Error::TooManyByeSources,
                "a BYE packet has more than 31 SSRC/CSRC identifiers",
            ),
            (
                Error::NonNullByePadding,
                "an octet between the end of the reason for leaving and the next 32-bit boundary is not null",
            ),
            (
                Error::ByeReasonTooLong,
                "the reason for leaving has more than 255 octets",
            ),
        ] {
            assert_eq!(format!("{error}"), text);
        }
    }

    #[test]
    fn codec_errors_keep_their_meaning() {
        assert_eq!(
            Error::from(DecodeError::UnexpectedEnd),
            Error::UnexpectedEnd
        );
        assert_eq!(
            Error::from(DecodeError::TrailingBytes),
            Error::TrailingBytes
        );
        assert_eq!(
            Error::from(EncodeError::BufferTooSmall),
            Error::BufferTooSmall
        );
    }
}
