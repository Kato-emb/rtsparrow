//! The error of a participant.

use core::fmt;

/// Why a participant did not accept a packet.
///
/// This is not an error of the wire format, [`rtp::Error`](crate::rtp::Error) or
/// [`rtcp::Error`](crate::rtcp::Error): the packet was decoded, and it is the
/// participant that does not accept it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The payload type of the RTP packet is not one that the participant
    /// understands.
    ///
    /// "A receiver MUST ignore packets with payload types that it does not
    /// understand" (RFC 3550 §5.1).
    UnknownPayloadType,
    /// The SSRC identifier of the RTP packet, or one of its CSRC identifiers,
    /// indicates a collision or a loop.
    ///
    /// "An identifier collision or a loop is indicated" (RFC 3550 §8.2) is one case:
    /// an RTP packet does not tell a collision of two other sources from a loop.
    CollisionOrLoop,
    /// The packet type of the first packet of the compound RTCP packet is neither
    /// that of a sender report nor that of a receiver report.
    ///
    /// "The first RTCP packet in the compound packet MUST always be a report packet to
    /// facilitate header validation" (RFC 3550 §6.1).
    UnexpectedPacketType,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownPayloadType => {
                "the payload type is not one that the participant understands"
            }
            Self::CollisionOrLoop => "an SSRC or CSRC identifier indicates a collision or a loop",
            Self::UnexpectedPacketType => {
                "the first packet of the compound RTCP packet is not a report"
            }
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::format;

    use super::*;

    #[test]
    fn display_names_the_broken_rule() {
        for (error, text) in [
            (
                Error::UnknownPayloadType,
                "the payload type is not one that the participant understands",
            ),
            (
                Error::CollisionOrLoop,
                "an SSRC or CSRC identifier indicates a collision or a loop",
            ),
            (
                Error::UnexpectedPacketType,
                "the first packet of the compound RTCP packet is not a report",
            ),
        ] {
            assert_eq!(format!("{error}"), text);
        }
    }
}
