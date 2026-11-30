//! Sender and receiver reports, and the reception report blocks they carry.

use super::{Error, NtpTimestamp};
use crate::packet::{Ssrc, Timestamp};

/// The octets of the SSRC of the sender of a report.
const SSRC_LEN: usize = 4;
/// The octets of the SSRC and the sender info of a sender report.
const SENDER_REPORT_HEAD_LEN: usize = 24;
/// The octets of one reception report block.
const REPORT_BLOCK_LEN: usize = 24;

/// The statistics an active sender reports: what it has sent, and what it has
/// received from other sources.
///
/// SR: sender report RTCP packet, RFC 3550 §6.4.1
#[doc(alias("SR", "sender report"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderReport<'a> {
    head: &'a [u8; SENDER_REPORT_HEAD_LEN],
    report_blocks: &'a [u8],
    profile_specific_extensions: &'a [u8],
}

impl<'a> SenderReport<'a> {
    /// Reads the contents of a sender report: the octets after its header,
    /// without padding.
    pub(super) fn parse(reception_report_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let truncated = Error::SenderReportTruncated {
            reception_report_count,
            available: contents.len(),
        };
        let (head, rest) = contents
            .split_first_chunk::<SENDER_REPORT_HEAD_LEN>()
            .ok_or(truncated)?;
        let (report_blocks, profile_specific_extensions) =
            split_report_blocks(reception_report_count, rest).ok_or(truncated)?;
        Ok(Self {
            head,
            report_blocks,
            profile_specific_extensions,
        })
    }

    /// The source that sent the report.
    #[doc(alias = "SSRC of sender")]
    pub fn ssrc(&self) -> Ssrc {
        let [first, second, third, fourth, ..] = *self.head;
        Ssrc::from(u32::from_be_bytes([first, second, third, fourth]))
    }

    /// The wallclock time when the report was sent.
    pub fn ntp_timestamp(&self) -> NtpTimestamp {
        let [_, _, _, _, octets @ .., _, _, _, _, _, _, _, _, _, _, _, _] = *self.head;
        NtpTimestamp(u64::from_be_bytes(octets))
    }

    /// The same time as [`SenderReport::ntp_timestamp`], in the clock and
    /// with the offset of the RTP timestamps of the source's data packets.
    pub fn rtp_timestamp(&self) -> Timestamp {
        let [.., first, second, third, fourth, _, _, _, _, _, _, _, _] = *self.head;
        Timestamp::from(u32::from_be_bytes([first, second, third, fourth]))
    }

    /// The RTP data packets the source has sent since it started.
    pub fn sender_packet_count(&self) -> u32 {
        let [.., first, second, third, fourth, _, _, _, _] = *self.head;
        u32::from_be_bytes([first, second, third, fourth])
    }

    /// The payload octets the source has sent in RTP data packets since it
    /// started.
    pub fn sender_octet_count(&self) -> u32 {
        let [.., first, second, third, fourth] = *self.head;
        u32::from_be_bytes([first, second, third, fourth])
    }

    /// The reception report blocks, one for each source the sender reports
    /// on, from 0 to 31.
    ///
    /// The blocks are of fixed length, and their number was checked against
    /// the packet when it was read, so the iteration cannot fail.
    #[doc(alias("RC", "reception report count"))]
    pub fn report_blocks(&self) -> impl ExactSizeIterator<Item = ReceptionReportBlock<'a>> + 'a {
        report_blocks(self.report_blocks)
    }

    /// The octets after the report blocks, whose format a profile defines; it
    /// may be empty.
    pub fn profile_specific_extensions(&self) -> &'a [u8] {
        self.profile_specific_extensions
    }
}

/// The statistics a participant that is not an active sender reports: what it
/// has received from other sources.
///
/// RR: receiver report RTCP packet, RFC 3550 §6.4.2
#[doc(alias("RR", "receiver report"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceiverReport<'a> {
    ssrc: &'a [u8; SSRC_LEN],
    report_blocks: &'a [u8],
    profile_specific_extensions: &'a [u8],
}

impl<'a> ReceiverReport<'a> {
    /// Reads the contents of a receiver report: the octets after its header,
    /// without padding.
    pub(super) fn parse(reception_report_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let truncated = Error::ReceiverReportTruncated {
            reception_report_count,
            available: contents.len(),
        };
        let (ssrc, rest) = contents.split_first_chunk::<SSRC_LEN>().ok_or(truncated)?;
        let (report_blocks, profile_specific_extensions) =
            split_report_blocks(reception_report_count, rest).ok_or(truncated)?;
        Ok(Self {
            ssrc,
            report_blocks,
            profile_specific_extensions,
        })
    }

    /// The source that sent the report.
    #[doc(alias = "SSRC of packet sender")]
    pub fn ssrc(&self) -> Ssrc {
        Ssrc::from(u32::from_be_bytes(*self.ssrc))
    }

    /// The reception report blocks, one for each source the sender reports
    /// on, from 0 to 31.
    ///
    /// The blocks are of fixed length, and their number was checked against
    /// the packet when it was read, so the iteration cannot fail.
    #[doc(alias("RC", "reception report count"))]
    pub fn report_blocks(&self) -> impl ExactSizeIterator<Item = ReceptionReportBlock<'a>> + 'a {
        report_blocks(self.report_blocks)
    }

    /// The octets after the report blocks, whose format a profile defines; it
    /// may be empty.
    pub fn profile_specific_extensions(&self) -> &'a [u8] {
        self.profile_specific_extensions
    }
}

/// The statistics of the RTP data packets received from one source.
///
/// reception report block, RFC 3550 §6.4.1
#[doc(alias("report block", "reception report"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceptionReportBlock<'a> {
    octets: &'a [u8; REPORT_BLOCK_LEN],
}

impl ReceptionReportBlock<'_> {
    /// The source the block reports on.
    #[doc(alias("SSRC_n", "source identifier"))]
    pub fn ssrc(&self) -> Ssrc {
        let [first, second, third, fourth, ..] = *self.octets;
        Ssrc::from(u32::from_be_bytes([first, second, third, fourth]))
    }

    /// The fraction of the packets expected since the previous report that
    /// were lost, as a fixed-point number with the binary point at the left
    /// edge of the field: the fraction times 256.
    pub fn fraction_lost(&self) -> u8 {
        let [_, _, _, _, fraction_lost, ..] = *self.octets;
        fraction_lost
    }

    /// The packets expected less the packets received, since reception began;
    /// negative when duplicates were received. A 24-bit signed value, from
    /// -8388608 to 8388607.
    pub fn cumulative_number_of_packets_lost(&self) -> i32 {
        let [_, _, _, _, _, high, middle, low, ..] = *self.octets;
        // Why not `i32::from_be_bytes([0, high, middle, low])`: that reads the
        // 24 bits unsigned. Placed in the upper 24 bits, the arithmetic shift
        // carries their sign bit down.
        i32::from_be_bytes([high, middle, low, 0]) >> 8
    }

    /// The highest sequence number received, in the low 16 bits, extended
    /// with the count of sequence number cycles in the high 16 bits.
    pub fn extended_highest_sequence_number_received(&self) -> u32 {
        let [_, _, _, _, _, _, _, _, first, second, third, fourth, ..] = *self.octets;
        u32::from_be_bytes([first, second, third, fourth])
    }

    /// An estimate of the statistical variance of the interarrival time of the
    /// data packets, in timestamp units.
    pub fn interarrival_jitter(&self) -> u32 {
        let [.., first, second, third, fourth, _, _, _, _, _, _, _, _] = *self.octets;
        u32::from_be_bytes([first, second, third, fourth])
    }

    /// The middle 32 bits of the NTP timestamp of the last sender report
    /// received from the source; 0 when none has been.
    #[doc(alias("LSR", "last SR timestamp"))]
    pub fn last_sr(&self) -> u32 {
        let [.., first, second, third, fourth, _, _, _, _] = *self.octets;
        u32::from_be_bytes([first, second, third, fourth])
    }

    /// The delay between receiving the last sender report from the source and
    /// sending this block, in units of 1/65536 seconds; 0 when no sender
    /// report has been received.
    #[doc(alias("DLSR", "delay since last SR"))]
    pub fn delay_since_last_sr(&self) -> u32 {
        let [.., first, second, third, fourth] = *self.octets;
        u32::from_be_bytes([first, second, third, fourth])
    }
}

/// Splits `count` reception report blocks off the start of `octets`, and
/// returns them with the octets after them.
fn split_report_blocks(count: u8, octets: &[u8]) -> Option<(&[u8], &[u8])> {
    usize::from(count)
        .checked_mul(REPORT_BLOCK_LEN)
        .and_then(|len| octets.split_at_checked(len))
}

/// Reads the reception report blocks of a report, split off by
/// [`split_report_blocks`].
fn report_blocks(octets: &[u8]) -> impl ExactSizeIterator<Item = ReceptionReportBlock<'_>> {
    octets.chunks_exact(REPORT_BLOCK_LEN).map(|block| {
        // `chunks_exact(REPORT_BLOCK_LEN)` yields chunks of exactly
        // `REPORT_BLOCK_LEN` octets only, so the fallback is never taken.
        let octets = block
            .first_chunk::<REPORT_BLOCK_LEN>()
            .unwrap_or(&[0; REPORT_BLOCK_LEN]);
        ReceptionReportBlock { octets }
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn the_cumulative_number_of_packets_lost_is_a_signed_24_bit_value() {
        let read: Vec<_> = [
            [0x00, 0x00, 0x00],
            [0x00, 0x00, 0x01],
            [0x7f, 0xff, 0xff],
            [0x80, 0x00, 0x00],
            [0xff, 0xff, 0xfe],
            [0xff, 0xff, 0xff],
        ]
        .into_iter()
        .map(|[high, middle, low]| {
            let octets = [
                0, 0, 0, 1, 0xff, high, middle, low, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            ReceptionReportBlock { octets: &octets }.cumulative_number_of_packets_lost()
        })
        .collect();
        assert_eq!(read, [0, 1, 8_388_607, -8_388_608, -2, -1]);
    }

    #[test]
    fn report_blocks_yield_as_many_blocks_as_their_length_says() {
        let blocks = [0_u8; 3 * REPORT_BLOCK_LEN];
        let report =
            ReceiverReport::parse(3, &[[0, 0, 0, 1].as_slice(), &blocks].concat()).map(|report| {
                let report_blocks = report.report_blocks();
                (report_blocks.len(), report_blocks.count())
            });
        assert_eq!(report, Ok((3, 3)));
    }
}
