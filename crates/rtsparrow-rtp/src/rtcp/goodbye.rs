//! Goodbyes: sources leaving the session.

use alloc::vec::Vec;

use super::header::{self, Header, WORD_LEN};
use super::{EncodeError, Error, PacketType, Text};
use crate::packet::Ssrc;

/// The octets of one SSRC or CSRC.
const SSRC_LEN: usize = 4;

/// The sources that are no longer active, with the reason they left.
///
/// BYE: goodbye RTCP packet, RFC 3550 §6.6
///
/// Reading accepts a reason for leaving that the padding of the RTCP header
/// aligns, in place of null octets after it, and does not keep that padding:
/// the goodbye encodes with null octets there. A reason that is not UTF-8 is
/// kept as found, and [`Goodbye::encode`] refuses it.
#[doc(alias("BYE", "goodbye"))]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of a goodbye, and callers build one with a struct literal"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Goodbye<'a> {
    /// The SSRC and CSRC identifiers of the sources that leave; at most 31
    /// encode.
    #[doc(alias("SSRC/CSRC", "SC", "source count"))]
    pub sources: Vec<Ssrc>,
    /// The reason the sources leave; `None` when the packet has none. At most
    /// 255 octets of UTF-8 encode.
    pub reason_for_leaving: Option<Text<'a>>,
}

impl<'a> Goodbye<'a> {
    /// Reads the contents of a goodbye: the octets after its RTCP header,
    /// without padding.
    pub(super) fn decode(source_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let (sources, rest) = usize::from(source_count)
            .checked_mul(SSRC_LEN)
            .and_then(|len| contents.split_at_checked(len))
            .ok_or(Error::GoodbyeTruncated {
                source_count,
                available: contents.len(),
            })?;
        let reason_for_leaving = match rest.split_first() {
            None => None,
            Some((&length, after_length)) => {
                let (reason, padding) = after_length.split_at_checked(usize::from(length)).ok_or(
                    Error::ReasonForLeavingOverrun {
                        length,
                        remaining: after_length.len(),
                    },
                )?;
                // The octets after the reason run to the next 32-bit boundary
                // of the contents, which start on one. None at all are accepted
                // where the reason ends off a boundary: webrtc-rs aligns it with
                // the padding of the header instead.
                let reason_end = contents.len().saturating_sub(padding.len());
                let to_boundary = reason_end
                    .next_multiple_of(WORD_LEN)
                    .saturating_sub(reason_end);
                if !padding.is_empty() && padding.len() != to_boundary {
                    return Err(Error::ReasonForLeavingMisaligned {
                        remaining: padding.len(),
                    });
                }
                if let Some(&octet) = padding.iter().find(|&&octet| octet != 0) {
                    return Err(Error::NonNullPadding { octet });
                }
                Some(Text::from(reason))
            }
        };
        let sources = sources
            .chunks_exact(SSRC_LEN)
            .map(|source| {
                // `chunks_exact(SSRC_LEN)` yields chunks of exactly
                // `SSRC_LEN` octets only, so the fallback is never taken.
                let octets = source.first_chunk::<SSRC_LEN>().unwrap_or(&[0; SSRC_LEN]);
                Ssrc::from(u32::from_be_bytes(*octets))
            })
            .collect();
        Ok(Self {
            sources,
            reason_for_leaving,
        })
    }

    /// The octets the goodbye takes when it is encoded, its RTCP header
    /// included.
    ///
    /// It is the length the encoding would have even when [`Goodbye::encode`]
    /// refuses the goodbye.
    pub fn encoded_len(&self) -> usize {
        header::LEN
            .saturating_add(self.sources.len().saturating_mul(SSRC_LEN))
            .saturating_add(self.reason_encoded_len())
    }

    /// The octets the reason for leaving takes when it is encoded: its length,
    /// its text, and the null octets up to the next 32-bit boundary.
    fn reason_encoded_len(&self) -> usize {
        self.reason_for_leaving.map_or(0, |reason| {
            reason
                .encoded_len()
                .checked_next_multiple_of(WORD_LEN)
                .unwrap_or(usize::MAX)
        })
    }

    /// Writes the goodbye, its RTCP header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// The RTCP header has version 2, the padding bit clear, and the number of
    /// sources as its source count. A reason for leaving is followed by null
    /// octets up to the next 32-bit boundary.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::TooManySources`]: there are more than 31 sources.
    /// - [`EncodeError::TextTooLong`]: the reason for leaving is longer than
    ///   255 octets.
    /// - [`EncodeError::TextNotUtf8`]: the reason for leaving is not UTF-8.
    /// - [`EncodeError::BufferTooSmall`]: `dst` is shorter than
    ///   [`Goodbye::encoded_len`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        let source_count =
            header::count(self.sources.len()).ok_or(EncodeError::TooManySources {
                count: self.sources.len(),
            })?;
        if let Some(reason) = self.reason_for_leaving {
            reason.check()?;
        }
        let nulls = self
            .reason_encoded_len()
            .saturating_sub(self.reason_for_leaving.map_or(0, Text::encoded_len));
        let contents = self
            .sources
            .iter()
            .flat_map(|source| source.get().to_be_bytes())
            .chain(self.reason_for_leaving.into_iter().flat_map(Text::octets))
            .chain(core::iter::repeat_n(0, nulls));
        let header = Header {
            packet_type: PacketType::GOODBYE,
            count: source_count,
        };
        header::encode(dst, header, self.encoded_len(), contents)
    }
}
