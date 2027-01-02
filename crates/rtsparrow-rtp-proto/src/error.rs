//! The error of the crate.

use core::fmt;

use crate::{rtcp, rtp, session};

/// An error of any part of the crate: of the wire format of RTP packets
/// ([`rtp::Error`]) or of RTCP packets ([`rtcp::Error`]), or of a participant in a
/// session ([`session::Error`]).
///
/// No function of the crate returns it: each returns the error of its part, whose
/// variants name the broken rule. An application that does not need to tell the
/// parts apart converts to this type with `?`:
///
/// ```
/// use rtsparrow_rtp_proto::{Error, ErrorKind, rtcp, rtp};
///
/// fn read(rtp_octets: &[u8], rtcp_octets: &[u8]) -> Result<(), Error> {
///     let _packet = rtp::Packet::from_bytes(rtp_octets)?;
///     let _compound = rtcp::CompoundPacket::from_bytes(rtcp_octets)?;
///     Ok(())
/// }
///
/// assert_eq!(read(&[], &[]).unwrap_err().kind(), ErrorKind::UnexpectedEof);
/// ```
///
/// [`kind`](Self::kind) gives the kind of the error, whichever part it is of.
/// [`get_ref`](Self::get_ref) gives the error of the part, to downcast to its
/// type.
/// [`source`](core::error::Error::source) gives the source of the error returned by
/// [`get_ref`](Self::get_ref).
#[derive(Debug)]
pub struct Error {
    layer: Layer,
}

#[derive(Debug)]
enum Layer {
    Rtp(rtp::Error),
    Rtcp(rtcp::Error),
    Session(session::Error),
}

impl Error {
    /// The kind of the error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        match self.layer {
            Layer::Rtp(error) => match error {
                rtp::Error::UnexpectedEof => ErrorKind::UnexpectedEof,
                rtp::Error::BufferTooSmall => ErrorKind::WriteZero,
                rtp::Error::IncompleteCsrcIdentifier
                | rtp::Error::TooManyCsrcIdentifiers
                | rtp::Error::UnsupportedVersion
                | rtp::Error::ReservedPayloadType
                | rtp::Error::MissingPadding
                | rtp::Error::TooManyPaddingOctets
                | rtp::Error::IncompleteExtensionWord
                | rtp::Error::TooManyExtensionWords => ErrorKind::InvalidData,
            },
            Layer::Rtcp(error) => match error {
                rtcp::Error::UnexpectedEof => ErrorKind::UnexpectedEof,
                rtcp::Error::BufferTooSmall => ErrorKind::WriteZero,
                rtcp::Error::TrailingBytes
                | rtcp::Error::UnsupportedVersion
                | rtcp::Error::MissingPadding
                | rtcp::Error::TooManyPaddingOctets
                | rtcp::Error::IncompletePaddingWord
                | rtcp::Error::CountTooLarge
                | rtcp::Error::IncompleteRtcpWord
                | rtcp::Error::TooManyRtcpWords
                | rtcp::Error::UnexpectedPacketType
                | rtcp::Error::IncompleteReportBlock
                | rtcp::Error::TooManyReportBlocks
                | rtcp::Error::NonNullSdesPadding
                | rtcp::Error::TooManySdesChunks
                | rtcp::Error::SdesTextTooLong
                | rtcp::Error::UnexpectedSdesItemType
                | rtcp::Error::IncompleteByeSource
                | rtcp::Error::TooManyByeSources
                | rtcp::Error::NonNullByePadding
                | rtcp::Error::ByeReasonTooLong => ErrorKind::InvalidData,
            },
            Layer::Session(error) => match error {
                session::Error::UnknownPayloadType => ErrorKind::Unsupported,
                // Not a kind of its own: `std::io::ErrorKind` has no name for it.
                session::Error::CollisionOrLoop => ErrorKind::Other,
                session::Error::UnexpectedPacketType => ErrorKind::InvalidData,
            },
        }
    }

    /// The error of the part of the crate: an [`rtp::Error`], an [`rtcp::Error`] or a
    /// [`session::Error`].
    ///
    /// ```
    /// use rtsparrow_rtp_proto::{Error, rtp};
    ///
    /// let error = Error::from(rtp::Error::UnsupportedVersion);
    /// assert_eq!(
    ///     error.get_ref().downcast_ref(),
    ///     Some(&rtp::Error::UnsupportedVersion)
    /// );
    /// ```
    #[must_use]
    pub const fn get_ref(&self) -> &(dyn core::error::Error + Send + Sync + 'static) {
        match &self.layer {
            Layer::Rtp(error) => error,
            Layer::Rtcp(error) => error,
            Layer::Session(error) => error,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.get_ref(), f)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        // Not the error of the part: its text is that of `Display` already, and would
        // appear twice where an error is shown with its sources.
        self.get_ref().source()
    }
}

impl From<rtp::Error> for Error {
    fn from(error: rtp::Error) -> Self {
        Self {
            layer: Layer::Rtp(error),
        }
    }
}

impl From<rtcp::Error> for Error {
    fn from(error: rtcp::Error) -> Self {
        Self {
            layer: Layer::Rtcp(error),
        }
    }
}

impl From<session::Error> for Error {
    fn from(error: session::Error) -> Self {
        Self {
            layer: Layer::Session(error),
        }
    }
}

/// The kind of an [`Error`], whichever part of the crate it is of.
///
/// The names are those of `std::io::ErrorKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The octets end before the structure does.
    UnexpectedEof,
    /// Octets or a value break a rule of the wire format, or a compound RTCP packet
    /// does not start with a report.
    InvalidData,
    /// The buffer is shorter than the encoded length.
    ///
    /// `write_all` of `std::io::Write` returns this kind if a `&mut [u8]` is too
    /// short.
    WriteZero,
    /// The participant does not understand the payload type of the RTP packet.
    Unsupported,
    /// Any other error: an SSRC or CSRC identifier indicates a collision or a loop.
    Other,
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::error::Error as _;
    use std::string::ToString;

    use super::*;

    #[test]
    fn keeps_the_error_of_the_layer() {
        let error = Error::from(rtp::Error::UnsupportedVersion);
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "the version is not 2");
        assert_eq!(
            error.get_ref().downcast_ref(),
            Some(&rtp::Error::UnsupportedVersion)
        );

        let error = Error::from(rtcp::Error::BufferTooSmall);
        assert_eq!(error.kind(), ErrorKind::WriteZero);
        assert_eq!(
            error.to_string(),
            "the buffer is shorter than the encoded length"
        );
        assert_eq!(
            error.get_ref().downcast_ref(),
            Some(&rtcp::Error::BufferTooSmall)
        );

        let error = Error::from(session::Error::CollisionOrLoop);
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(
            error.to_string(),
            "an SSRC or CSRC identifier indicates a collision or a loop"
        );
        assert_eq!(
            error.get_ref().downcast_ref(),
            Some(&session::Error::CollisionOrLoop)
        );
    }

    #[test]
    fn source_does_not_repeat_the_text() {
        for error in [
            Error::from(rtp::Error::UnsupportedVersion),
            rtcp::Error::BufferTooSmall.into(),
            session::Error::CollisionOrLoop.into(),
        ] {
            assert!(error.source().is_none(), "{error:?}");
        }
    }

    #[test]
    fn kind_does_not_depend_on_the_layer() {
        for (error, kind) in [
            (
                Error::from(rtp::Error::UnexpectedEof),
                ErrorKind::UnexpectedEof,
            ),
            (rtcp::Error::UnexpectedEof.into(), ErrorKind::UnexpectedEof),
            (rtp::Error::BufferTooSmall.into(), ErrorKind::WriteZero),
            (rtcp::Error::TrailingBytes.into(), ErrorKind::InvalidData),
            (rtcp::Error::SdesTextTooLong.into(), ErrorKind::InvalidData),
            (
                session::Error::UnknownPayloadType.into(),
                ErrorKind::Unsupported,
            ),
            (
                session::Error::UnexpectedPacketType.into(),
                ErrorKind::InvalidData,
            ),
        ] {
            assert_eq!(error.kind(), kind, "{error:?}");
        }
    }

    #[test]
    fn question_mark_converts_from_two_layers_in_one_function() {
        fn read(rtp_octets: &[u8], rtcp_octets: &[u8]) -> Result<(), Error> {
            rtp::Packet::from_bytes(rtp_octets)?;
            rtcp::CompoundPacket::from_bytes(rtcp_octets)?;
            Ok(())
        }

        let error = read(&[], &[]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(error.get_ref().is::<rtp::Error>());

        let error = read(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(error.get_ref().is::<rtcp::Error>());
    }
}
