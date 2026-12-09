//! The layout that a sender report and a receiver report share: the SSRC
//! identifier of the sender, a section of fixed length that only one of them
//! has, the reception report blocks and the profile-specific extensions.

use core::fmt;

use super::packet::{FIRST_WORD_OCTETS, check_body_length};
use super::reception_report_block::octets_of;
use super::{
    Count, InvalidBodyLength, InvalidProfileSpecificExtensionsLength, ProfileSpecificExtensions,
    ReceptionReportBlocks,
};
use crate::SsrcIdentifier;
use crate::codec::Reader;

/// The number of octets of the SSRC identifier of the sender of a report.
const SSRC_OCTETS: usize = 4;

/// The parts of a report read from the body of an RTCP packet.
pub(super) struct ReportParts<'a, T> {
    /// The SSRC identifier of the sender of the report.
    pub(super) ssrc: SsrcIdentifier,
    /// The section between the SSRC identifier and the reception report
    /// blocks.
    pub(super) section: T,
    /// The reception report blocks.
    pub(super) reception_report_blocks: ReceptionReportBlocks,
    /// The profile-specific extensions.
    pub(super) profile_specific_extensions: ProfileSpecificExtensions<'a>,
}

/// Why the body of an RTCP packet is not that of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Error {
    /// The body ends before the SSRC identifier, the section and the
    /// reception report blocks that the count gives. Both numbers count from
    /// the start of the RTCP packet.
    Truncated { needed: usize, found: usize },
    /// The octets after the reception report blocks are not whole 32-bit
    /// words.
    InvalidProfileSpecificExtensionsLength(InvalidProfileSpecificExtensionsLength),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, found } => write!(
                formatter,
                "truncated report: {needed} octets needed, {found} found"
            ),
            Self::InvalidProfileSpecificExtensionsLength(length) => write!(
                formatter,
                "invalid profile-specific extensions length {}",
                length.get()
            ),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidProfileSpecificExtensionsLength(error) => Some(error),
            Self::Truncated { .. } => None,
        }
    }
}

/// Reads, from `body`, the SSRC identifier, the section of `section_octets`
/// octets that `read_section` reads, the `count` reception report blocks and
/// the profile-specific extensions after them.
///
/// `section_octets` is the number of octets that `read_section` reads, and is
/// small.
pub(super) fn read_report<'a, T>(
    body: &'a [u8],
    count: Count,
    section_octets: usize,
    read_section: impl FnOnce(&mut Reader<'a>) -> Option<T>,
) -> Result<ReportParts<'a, T>, Error> {
    // Why not a reader of the whole packet: the body starts one 32-bit word
    // after the first octet of the packet, so its 32-bit fields stay aligned.
    let mut reader = Reader::new(body);
    let fixed_parts = || {
        Some((
            reader.read_u32()?,
            read_section(&mut reader)?,
            ReceptionReportBlocks::read(&mut reader, count)?,
        ))
    };
    let Some((ssrc, section, reception_report_blocks)) = fixed_parts() else {
        #[expect(
            clippy::expect_used,
            reason = "the section is small, the blocks that a Count gives take few octets, and \
                      the body is a slice, of at most isize::MAX octets"
        )]
        let (needed, found) = FIRST_WORD_OCTETS
            .checked_add(SSRC_OCTETS)
            .and_then(|octets| octets.checked_add(section_octets))
            .and_then(|octets| octets.checked_add(octets_of(count)))
            .zip(FIRST_WORD_OCTETS.checked_add(body.len()))
            .expect("the octets of a report should fit a usize");
        return Err(Error::Truncated { needed, found });
    };
    let profile_specific_extensions = ProfileSpecificExtensions::try_from(reader.rest())
        .map_err(Error::InvalidProfileSpecificExtensionsLength)?;
    Ok(ReportParts {
        ssrc: SsrcIdentifier::from(ssrc),
        section,
        reception_report_blocks,
        profile_specific_extensions,
    })
}

/// Checks that the SSRC identifier, a section of `section_octets` octets,
/// `reception_report_blocks` and `profile_specific_extensions` fit the body of
/// one RTCP packet.
///
/// `section_octets` is small.
pub(super) fn check_report_body_length(
    section_octets: usize,
    reception_report_blocks: &ReceptionReportBlocks,
    profile_specific_extensions: ProfileSpecificExtensions<'_>,
) -> Result<(), InvalidBodyLength> {
    #[expect(
        clippy::expect_used,
        reason = "the section is small, the reception report blocks take few octets, and the \
                  profile-specific extensions are a slice, of at most isize::MAX octets"
    )]
    let body_length = SSRC_OCTETS
        .checked_add(section_octets)
        .and_then(|octets| octets.checked_add(reception_report_blocks.encoded_len()))
        .and_then(|octets| octets.checked_add(profile_specific_extensions.as_bytes().len()))
        .expect("the octets of the body of a report should fit a usize");
    check_body_length(body_length)
}
