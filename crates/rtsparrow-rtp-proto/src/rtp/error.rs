//! The error of the wire format of RTP packets.

use core::fmt;

use crate::codec::{EncodeError, UnexpectedEof};

/// Why octets or a value were rejected as the wire format of RTP packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The CSRC list is not a whole number of 32-bit identifiers.
    IncompleteCsrcIdentifier,
    /// The CSRC list has more than 15 identifiers.
    TooManyCsrcIdentifiers,
    /// The octets end before the structure does.
    UnexpectedEof,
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
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IncompleteCsrcIdentifier => {
                "the CSRC list is not a whole number of 32-bit identifiers"
            }
            Self::TooManyCsrcIdentifiers => "the CSRC list has more than 15 identifiers",
            Self::UnexpectedEof => "the octets end before the structure does",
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
        })
    }
}

impl core::error::Error for Error {}

impl From<UnexpectedEof> for Error {
    fn from(_: UnexpectedEof) -> Self {
        Self::UnexpectedEof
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
                Error::UnexpectedEof,
                "the octets end before the structure does",
            ),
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
        ] {
            assert_eq!(format!("{error}"), text);
        }
    }

    #[test]
    fn codec_errors_keep_their_meaning() {
        assert_eq!(Error::from(UnexpectedEof), Error::UnexpectedEof);
        assert_eq!(
            Error::from(EncodeError::BufferTooSmall),
            Error::BufferTooSmall
        );
    }
}
