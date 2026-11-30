//! Goodbyes: sources leaving the session.

use super::Error;
use crate::packet::Ssrc;

/// The octets of one SSRC or CSRC.
const SSRC_LEN: usize = 4;

/// The sources that are no longer active, with the reason they left.
///
/// BYE: goodbye RTCP packet, RFC 3550 §6.6
#[doc(alias("BYE", "goodbye"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Goodbye<'a> {
    sources: &'a [u8],
    reason_for_leaving: Option<&'a [u8]>,
}

impl<'a> Goodbye<'a> {
    /// Reads the contents of a goodbye: the octets after its header, without
    /// padding.
    pub(super) fn parse(source_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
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
                    .next_multiple_of(SSRC_LEN)
                    .saturating_sub(reason_end);
                if !padding.is_empty() && padding.len() != to_boundary {
                    return Err(Error::ReasonForLeavingMisaligned {
                        remaining: padding.len(),
                    });
                }
                if let Some(&octet) = padding.iter().find(|&&octet| octet != 0) {
                    return Err(Error::NonNullPadding { octet });
                }
                Some(reason)
            }
        };
        Ok(Self {
            sources,
            reason_for_leaving,
        })
    }

    /// The SSRC and CSRC identifiers of the sources that leave, from 0 to 31.
    ///
    /// The identifiers are of fixed length, and their number, the source
    /// count, was checked against the packet when it was read, so the
    /// iteration cannot fail.
    #[doc(alias("SSRC/CSRC", "SC", "source count"))]
    pub fn sources(&self) -> impl ExactSizeIterator<Item = Ssrc> + 'a {
        self.sources.chunks_exact(SSRC_LEN).map(|source| {
            // `chunks_exact(SSRC_LEN)` yields chunks of exactly `SSRC_LEN`
            // octets only, so the fallback is never taken.
            let octets = source.first_chunk::<SSRC_LEN>().unwrap_or(&[0; SSRC_LEN]);
            Ssrc::from(u32::from_be_bytes(*octets))
        })
    }

    /// The text of the reason the sources leave, 0 to 255 octets; `None` when
    /// the packet has none. RFC 3550 has it in UTF-8, which is not checked.
    pub fn reason_for_leaving(&self) -> Option<&'a [u8]> {
        self.reason_for_leaving
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_yield_as_many_identifiers_as_their_length_says() {
        let read = Goodbye::parse(3, &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]).map(|goodbye| {
            let sources = goodbye.sources();
            (sources.len(), sources.count())
        });
        assert_eq!(read, Ok((3, 3)));
    }
}
