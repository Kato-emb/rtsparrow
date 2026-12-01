//! Sender and receiver reports, and the reception report blocks they carry.

use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;

use super::header::{self, Header, MAX_COUNT, WORD_LEN};
use super::{EncodeError, Error, NtpTimestamp, PacketType};
use crate::packet::{Ssrc, Timestamp};

/// The octets of the SSRC of the sender of a report.
const SSRC_LEN: usize = 4;
/// The octets of the SSRC and the sender info of a sender report.
const SENDER_REPORT_HEAD_LEN: usize = 24;
/// The octets of one reception report block.
const REPORT_BLOCK_LEN: usize = 24;
/// The values of the 24-bit signed cumulative number of packets lost.
const CUMULATIVE_NUMBER_OF_PACKETS_LOST: RangeInclusive<i32> = -0x80_0000..=0x7f_ffff;

/// The statistics an active sender reports: what it has sent, and what it has
/// received from other sources.
///
/// SR: sender report RTCP packet, RFC 3550 §6.4.1
///
/// A report read with [`Packet::decode`](super::Packet::decode) may not
/// encode: padding whose length is not a multiple of four is accepted on
/// reading, and leaves profile-specific extensions whose length is not a
/// multiple of four, which [`SenderReport::encode`] refuses.
#[doc(alias("SR", "sender report"))]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of a sender report, and callers build one with a struct literal"
)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SenderReport<'a> {
    /// The source that sent the report.
    #[doc(alias = "SSRC of sender")]
    pub ssrc: Ssrc,
    /// The wallclock time when the report was sent.
    pub ntp_timestamp: NtpTimestamp,
    /// The same time as `ntp_timestamp`, in the clock and with the offset of
    /// the RTP timestamps of the source's data packets.
    pub rtp_timestamp: Timestamp,
    /// The RTP data packets the source has sent since it started.
    pub sender_packet_count: u32,
    /// The payload octets the source has sent in RTP data packets since it
    /// started.
    pub sender_octet_count: u32,
    /// The reception report blocks, one for each source the sender reports
    /// on; at most 31 encode.
    #[doc(alias("RC", "reception report count"))]
    pub report_blocks: Vec<ReceptionReportBlock>,
    /// The octets after the report blocks, whose format a profile defines; it
    /// may be empty. Only a multiple of four octets encodes.
    pub profile_specific_extensions: &'a [u8],
}

impl<'a> SenderReport<'a> {
    /// Reads the contents of a sender report: the octets after its RTCP header,
    /// without padding.
    pub(super) fn decode(reception_report_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let truncated = Error::SenderReportTruncated {
            reception_report_count,
            available: contents.len(),
        };
        let (ssrc, rest) = split_word(contents).ok_or(truncated)?;
        let (&ntp_timestamp, rest) = rest.split_first_chunk::<8>().ok_or(truncated)?;
        let (rtp_timestamp, rest) = split_word(rest).ok_or(truncated)?;
        let (sender_packet_count, rest) = split_word(rest).ok_or(truncated)?;
        let (sender_octet_count, rest) = split_word(rest).ok_or(truncated)?;
        let (report_blocks, profile_specific_extensions) =
            decode_report_blocks(reception_report_count, rest).ok_or(truncated)?;
        Ok(Self {
            ssrc: Ssrc::from(ssrc),
            ntp_timestamp: NtpTimestamp::from(u64::from_be_bytes(ntp_timestamp)),
            rtp_timestamp: Timestamp::from(rtp_timestamp),
            sender_packet_count,
            sender_octet_count,
            report_blocks,
            profile_specific_extensions,
        })
    }

    /// The octets the report takes when it is encoded, its RTCP header included.
    ///
    /// It is the length the encoding would have even when
    /// [`SenderReport::encode`] refuses the report.
    pub fn encoded_len(&self) -> usize {
        report_encoded_len(
            SENDER_REPORT_HEAD_LEN,
            &self.report_blocks,
            self.profile_specific_extensions,
        )
    }

    /// Writes the report, its RTCP header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// The RTCP header has version 2, the padding bit clear, and the number of
    /// report blocks as its reception report count.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::TooManyReportBlocks`]: there are more than 31 report
    ///   blocks.
    /// - [`EncodeError::CumulativeNumberOfPacketsLostOutOfRange`]: a report
    ///   block has a cumulative number of packets lost that is not a 24-bit
    ///   signed value.
    /// - [`EncodeError::ProfileSpecificExtensionsMisaligned`]: the report has
    ///   profile-specific extensions that are not a multiple of four octets.
    /// - [`EncodeError::PacketTooLong`]: the report is too long for the
    ///   length field.
    /// - [`EncodeError::BufferTooSmall`]: `dst` is shorter than
    ///   [`SenderReport::encoded_len`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        let head = self
            .ssrc
            .get()
            .to_be_bytes()
            .into_iter()
            .chain(self.ntp_timestamp.get().to_be_bytes())
            .chain(self.rtp_timestamp.get().to_be_bytes())
            .chain(self.sender_packet_count.to_be_bytes())
            .chain(self.sender_octet_count.to_be_bytes());
        encode_report(
            dst,
            PacketType::SENDER_REPORT,
            (SENDER_REPORT_HEAD_LEN, head),
            &self.report_blocks,
            self.profile_specific_extensions,
        )
    }
}

impl fmt::Debug for SenderReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SenderReport")
            .field("ssrc", &self.ssrc)
            .field("ntp_timestamp", &self.ntp_timestamp)
            .field("rtp_timestamp", &self.rtp_timestamp)
            .field("sender_packet_count", &self.sender_packet_count)
            .field("sender_octet_count", &self.sender_octet_count)
            .field("report_blocks", &self.report_blocks)
            .field(
                "profile_specific_extensions_len",
                &self.profile_specific_extensions.len(),
            )
            .finish()
    }
}

/// The statistics a participant that is not an active sender reports: what it
/// has received from other sources.
///
/// RR: receiver report RTCP packet, RFC 3550 §6.4.2
///
/// A report read with [`Packet::decode`](super::Packet::decode) may not
/// encode: padding whose length is not a multiple of four is accepted on
/// reading, and leaves profile-specific extensions whose length is not a
/// multiple of four, which [`ReceiverReport::encode`] refuses.
#[doc(alias("RR", "receiver report"))]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of a receiver report, and callers build one with a struct literal"
)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ReceiverReport<'a> {
    /// The source that sent the report.
    #[doc(alias = "SSRC of packet sender")]
    pub ssrc: Ssrc,
    /// The reception report blocks, one for each source the sender reports
    /// on; at most 31 encode.
    #[doc(alias("RC", "reception report count"))]
    pub report_blocks: Vec<ReceptionReportBlock>,
    /// The octets after the report blocks, whose format a profile defines; it
    /// may be empty. Only a multiple of four octets encodes.
    pub profile_specific_extensions: &'a [u8],
}

impl<'a> ReceiverReport<'a> {
    /// Reads the contents of a receiver report: the octets after its RTCP header,
    /// without padding.
    pub(super) fn decode(reception_report_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let truncated = Error::ReceiverReportTruncated {
            reception_report_count,
            available: contents.len(),
        };
        let (ssrc, rest) = split_word(contents).ok_or(truncated)?;
        let (report_blocks, profile_specific_extensions) =
            decode_report_blocks(reception_report_count, rest).ok_or(truncated)?;
        Ok(Self {
            ssrc: Ssrc::from(ssrc),
            report_blocks,
            profile_specific_extensions,
        })
    }

    /// The octets the report takes when it is encoded, its RTCP header included.
    ///
    /// It is the length the encoding would have even when
    /// [`ReceiverReport::encode`] refuses the report.
    pub fn encoded_len(&self) -> usize {
        report_encoded_len(
            SSRC_LEN,
            &self.report_blocks,
            self.profile_specific_extensions,
        )
    }

    /// Writes the report, its RTCP header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// The RTCP header has version 2, the padding bit clear, and the number of
    /// report blocks as its reception report count.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::TooManyReportBlocks`]: there are more than 31 report
    ///   blocks.
    /// - [`EncodeError::CumulativeNumberOfPacketsLostOutOfRange`]: a report
    ///   block has a cumulative number of packets lost that is not a 24-bit
    ///   signed value.
    /// - [`EncodeError::ProfileSpecificExtensionsMisaligned`]: the report has
    ///   profile-specific extensions that are not a multiple of four octets.
    /// - [`EncodeError::PacketTooLong`]: the report is too long for the
    ///   length field.
    /// - [`EncodeError::BufferTooSmall`]: `dst` is shorter than
    ///   [`ReceiverReport::encoded_len`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        encode_report(
            dst,
            PacketType::RECEIVER_REPORT,
            (SSRC_LEN, self.ssrc.get().to_be_bytes().into_iter()),
            &self.report_blocks,
            self.profile_specific_extensions,
        )
    }
}

impl fmt::Debug for ReceiverReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReceiverReport")
            .field("ssrc", &self.ssrc)
            .field("report_blocks", &self.report_blocks)
            .field(
                "profile_specific_extensions_len",
                &self.profile_specific_extensions.len(),
            )
            .finish()
    }
}

/// The statistics of the RTP data packets received from one source.
///
/// reception report block, RFC 3550 §6.4.1
#[doc(alias("report block", "reception report"))]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of a reception report block, and callers build one with a struct literal"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceptionReportBlock {
    /// The source the block reports on.
    #[doc(alias("SSRC_n", "source identifier"))]
    pub ssrc: Ssrc,
    /// The fraction of the packets expected since the previous report that
    /// were lost, as a fixed-point number with the binary point at the left
    /// edge of the field: the fraction times 256.
    pub fraction_lost: u8,
    /// The packets expected less the packets received, since reception began;
    /// negative when duplicates were received. A 24-bit signed value: only
    /// -8388608 to 8388607 encodes.
    pub cumulative_number_of_packets_lost: i32,
    /// The highest sequence number received, in the low 16 bits, extended
    /// with the count of sequence number cycles in the high 16 bits.
    pub extended_highest_sequence_number_received: u32,
    /// An estimate of the statistical variance of the interarrival time of the
    /// data packets, in timestamp units.
    pub interarrival_jitter: u32,
    /// The middle 32 bits of the NTP timestamp of the last sender report
    /// received from the source; 0 when none has been.
    #[doc(alias("LSR", "last SR"))]
    pub last_sr_timestamp: u32,
    /// The delay between receiving the last sender report from the source and
    /// sending this block, in units of 1/65536 seconds; 0 when no sender
    /// report has been received.
    #[doc(alias("DLSR", "delay since last SR"))]
    pub delay_since_last_sr: u32,
}

impl ReceptionReportBlock {
    /// Reads the block `octets` starts with, and returns it with the octets
    /// after it; `None` when `octets` is shorter than a block.
    fn decode(octets: &[u8]) -> Option<(Self, &[u8])> {
        let (ssrc, rest) = split_word(octets)?;
        let (&[fraction_lost, high, middle, low], rest) = rest.split_first_chunk::<4>()?;
        let (extended_highest_sequence_number_received, rest) = split_word(rest)?;
        let (interarrival_jitter, rest) = split_word(rest)?;
        let (last_sr_timestamp, rest) = split_word(rest)?;
        let (delay_since_last_sr, rest) = split_word(rest)?;
        let block = Self {
            ssrc: Ssrc::from(ssrc),
            fraction_lost,
            // Why not `i32::from_be_bytes([0, high, middle, low])`: that reads
            // the 24 bits unsigned. Placed in the upper 24 bits, the
            // arithmetic shift carries their sign bit down.
            cumulative_number_of_packets_lost: i32::from_be_bytes([high, middle, low, 0]) >> 8,
            extended_highest_sequence_number_received,
            interarrival_jitter,
            last_sr_timestamp,
            delay_since_last_sr,
        };
        Some((block, rest))
    }

    /// The octets of the block, its cumulative number of packets lost cut to
    /// its low 24 bits.
    fn octets(&self) -> impl Iterator<Item = u8> {
        let [_, high, middle, low] = self.cumulative_number_of_packets_lost.to_be_bytes();
        self.ssrc
            .get()
            .to_be_bytes()
            .into_iter()
            .chain([self.fraction_lost, high, middle, low])
            .chain(self.extended_highest_sequence_number_received.to_be_bytes())
            .chain(self.interarrival_jitter.to_be_bytes())
            .chain(self.last_sr_timestamp.to_be_bytes())
            .chain(self.delay_since_last_sr.to_be_bytes())
    }
}

/// Splits a 32-bit word off the start of `octets`.
fn split_word(octets: &[u8]) -> Option<(u32, &[u8])> {
    let (&word, rest) = octets.split_first_chunk::<WORD_LEN>()?;
    Some((u32::from_be_bytes(word), rest))
}

/// Reads `count` reception report blocks off the start of `octets`, and
/// returns them with the octets after them; `None` when `octets` is shorter.
fn decode_report_blocks(count: u8, octets: &[u8]) -> Option<(Vec<ReceptionReportBlock>, &[u8])> {
    let (mut remaining, rest) = usize::from(count)
        .checked_mul(REPORT_BLOCK_LEN)
        .and_then(|len| octets.split_at_checked(len))?;
    let mut blocks = Vec::with_capacity(usize::from(count));
    // `remaining` starts as `count` blocks of `REPORT_BLOCK_LEN` octets, and
    // each block read takes `REPORT_BLOCK_LEN` of them, so the loop reads
    // `count` blocks and ends where they do.
    while let Some((block, after)) = ReceptionReportBlock::decode(remaining) {
        blocks.push(block);
        remaining = after;
    }
    Some((blocks, rest))
}

/// The encoded length of a report whose SSRC, and sender info if any, take
/// `head_len` octets.
fn report_encoded_len(
    head_len: usize,
    report_blocks: &[ReceptionReportBlock],
    profile_specific_extensions: &[u8],
) -> usize {
    header::LEN
        .saturating_add(head_len)
        .saturating_add(report_blocks.len().saturating_mul(REPORT_BLOCK_LEN))
        .saturating_add(profile_specific_extensions.len())
}

/// Writes a report whose SSRC, and sender info if any, are the `head_len`
/// octets of `head`, after checking the values its RTCP header and fields cannot
/// carry.
fn encode_report(
    dst: &mut [u8],
    packet_type: PacketType,
    (head_len, head): (usize, impl Iterator<Item = u8>),
    report_blocks: &[ReceptionReportBlock],
    profile_specific_extensions: &[u8],
) -> Result<usize, EncodeError> {
    let reception_report_count = u8::try_from(report_blocks.len())
        .ok()
        .filter(|count| *count <= MAX_COUNT)
        .ok_or(EncodeError::TooManyReportBlocks {
            count: report_blocks.len(),
        })?;
    if let Some(block) = report_blocks.iter().find(|block| {
        !CUMULATIVE_NUMBER_OF_PACKETS_LOST.contains(&block.cumulative_number_of_packets_lost)
    }) {
        return Err(EncodeError::CumulativeNumberOfPacketsLostOutOfRange {
            cumulative_number_of_packets_lost: block.cumulative_number_of_packets_lost,
        });
    }
    if profile_specific_extensions.len() % WORD_LEN != 0 {
        return Err(EncodeError::ProfileSpecificExtensionsMisaligned {
            length: profile_specific_extensions.len(),
        });
    }
    let contents = head
        .chain(report_blocks.iter().flat_map(ReceptionReportBlock::octets))
        .chain(profile_specific_extensions.iter().copied());
    let header = Header {
        packet_type,
        count: reception_report_count,
    };
    header::encode(
        dst,
        header,
        report_encoded_len(head_len, report_blocks, profile_specific_extensions),
        contents,
    )
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn the_cumulative_number_of_packets_lost_is_a_signed_24_bit_value() {
        let fields = [
            [0x00, 0x00, 0x00],
            [0x00, 0x00, 0x01],
            [0x7f, 0xff, 0xff],
            [0x80, 0x00, 0x00],
            [0xff, 0xff, 0xfe],
            [0xff, 0xff, 0xff],
        ];
        let read: Vec<_> = fields
            .into_iter()
            .map(|[high, middle, low]| {
                let octets = [
                    0, 0, 0, 1, 0xff, high, middle, low, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0,
                ];
                ReceptionReportBlock::decode(&octets)
                    .unwrap()
                    .0
                    .cumulative_number_of_packets_lost
            })
            .collect();
        let written: Vec<_> = read
            .iter()
            .map(|&cumulative_number_of_packets_lost| {
                let block = ReceptionReportBlock {
                    ssrc: Ssrc::from(1),
                    fraction_lost: 0xff,
                    cumulative_number_of_packets_lost,
                    extended_highest_sequence_number_received: 0,
                    interarrival_jitter: 0,
                    last_sr_timestamp: 0,
                    delay_since_last_sr: 0,
                };
                let octets: Vec<_> = block.octets().collect();
                <[u8; 3]>::try_from(octets.get(5..8).unwrap()).unwrap()
            })
            .collect();
        assert_eq!(
            (read, written),
            (vec![0, 1, 8_388_607, -8_388_608, -2, -1], fields.to_vec())
        );
    }
}
