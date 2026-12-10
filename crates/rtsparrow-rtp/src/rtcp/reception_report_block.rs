//! The reception report block, its fields, and the reception report blocks of
//! a sender report or a receiver report.

use core::fmt;
use core::ops::RangeInclusive;

use super::Count;
use crate::codec::{Reader, Writer};
use crate::{CompactNtpTimestamp, SsrcIdentifier};

/// The most reception report blocks that a report holds: the largest value
/// of the five bits of its reception report count.
const MAX_RECEPTION_REPORT_COUNT: usize = 31;

/// The number of octets of a reception report block.
const OCTETS_PER_BLOCK: usize = 24;

/// The position of the fraction lost in the second word of a reception report
/// block: its eight most significant bits, shifted down by this many bits.
const FRACTION_LOST_SHIFT: u32 = 24;

/// The 24 least significant bits of the second word of a reception report
/// block, the cumulative number of packets lost.
const CUMULATIVE_NUMBER_OF_PACKETS_LOST_MASK: u32 = 0x00ff_ffff;

/// The values that the 24 bits of the cumulative number of packets lost hold
/// as a signed integer in two's complement.
const CUMULATIVE_NUMBER_OF_PACKETS_LOST_RANGE: RangeInclusive<i32> = -0x0080_0000..=0x007f_ffff;

/// The number of values that the 24 bits of the cumulative number of packets
/// lost hold: what a value with its sign bit set is short of its unsigned
/// reading.
const CUMULATIVE_NUMBER_OF_PACKETS_LOST_VALUES: i32 = 1 << 24;

/// The reception quality of one source, as seen by the sender of the report.
///
/// reception report block, RFC 3550 §6.4.1
///
/// Every combination of field values is a reception report block.
#[doc(alias = "report block")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the reception report block gains fields only with a new version of RTP"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceptionReportBlock {
    /// The SSRC identifier of the source to which the block pertains.
    #[doc(alias = "SSRC_n")]
    #[doc(alias = "source identifier")]
    pub ssrc: SsrcIdentifier,
    /// The fraction of the RTP data packets from the source lost since the
    /// previous report was sent.
    pub fraction_lost: FractionLost,
    /// The number of RTP data packets from the source lost since the
    /// beginning of reception.
    pub cumulative_number_of_packets_lost: CumulativeNumberOfPacketsLost,
    /// The highest sequence number received from the source, extended with
    /// the count of its cycles.
    #[doc(alias = "extended last sequence number received")]
    pub extended_highest_sequence_number_received: ExtendedHighestSequenceNumberReceived,
    /// An estimate of the variance of the interarrival time of the RTP data
    /// packets from the source.
    pub interarrival_jitter: InterarrivalJitter,
    /// The middle 32 bits of the NTP timestamp of the most recent sender
    /// report from the source, or zero if none has been received.
    #[doc(alias = "LSR")]
    pub last_sr_timestamp: CompactNtpTimestamp,
    /// The delay between receiving the most recent sender report from the
    /// source and sending the block, or zero if none has been received.
    #[doc(alias = "DLSR")]
    pub delay_since_last_sr: DelaySinceLastSr,
}

impl ReceptionReportBlock {
    /// The block whose every field is zero.
    const ZERO: Self = Self {
        ssrc: SsrcIdentifier::new(0),
        fraction_lost: FractionLost(0),
        cumulative_number_of_packets_lost: CumulativeNumberOfPacketsLost(0),
        extended_highest_sequence_number_received: ExtendedHighestSequenceNumberReceived(0),
        interarrival_jitter: InterarrivalJitter(0),
        last_sr_timestamp: CompactNtpTimestamp::new(0),
        delay_since_last_sr: DelaySinceLastSr(0),
    };

    /// Reads a reception report block, or returns `None` if fewer octets are
    /// left than it takes.
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let ssrc = reader.read_u32()?;
        let loss = reader.read_u32()?;
        let extended_highest_sequence_number_received = reader.read_u32()?;
        let interarrival_jitter = reader.read_u32()?;
        let last_sr_timestamp = reader.read_u32()?;
        let delay_since_last_sr = reader.read_u32()?;
        #[expect(
            clippy::expect_used,
            reason = "FRACTION_LOST_SHIFT leaves only the eight most significant bits of the word"
        )]
        let fraction_lost = u8::try_from(loss >> FRACTION_LOST_SHIFT)
            .expect("the fraction lost should fit eight bits");
        Some(Self {
            ssrc: SsrcIdentifier::from(ssrc),
            fraction_lost: FractionLost::from(fraction_lost),
            cumulative_number_of_packets_lost: CumulativeNumberOfPacketsLost::from_24_bits(loss),
            extended_highest_sequence_number_received: ExtendedHighestSequenceNumberReceived::from(
                extended_highest_sequence_number_received,
            ),
            interarrival_jitter: InterarrivalJitter::from(interarrival_jitter),
            last_sr_timestamp: CompactNtpTimestamp::from(last_sr_timestamp),
            delay_since_last_sr: DelaySinceLastSr::from(delay_since_last_sr),
        })
    }

    /// Writes the reception report block.
    fn write(&self, writer: &mut Writer<'_>) {
        writer.write_u32(self.ssrc.get());
        writer.write_u32(
            u32::from(self.fraction_lost.get()) << FRACTION_LOST_SHIFT
                | self.cumulative_number_of_packets_lost.to_24_bits(),
        );
        writer.write_u32(self.extended_highest_sequence_number_received.get());
        writer.write_u32(self.interarrival_jitter.get());
        writer.write_u32(self.last_sr_timestamp.get());
        writer.write_u32(self.delay_since_last_sr.get());
    }
}

/// The fraction of the RTP data packets from a source lost since the previous
/// report, as a fixed point number with the binary point at the left edge of
/// its eight bits.
///
/// fraction lost, RFC 3550 §6.4.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FractionLost(u8);

impl FractionLost {
    /// The eight bits.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for FractionLost {
    /// The fraction lost whose eight bits are `bits`.
    fn from(bits: u8) -> Self {
        Self(bits)
    }
}

/// The number of RTP data packets from a source lost since the beginning of
/// reception.
///
/// cumulative number of packets lost, RFC 3550 §6.4.1
///
/// It is the expected count less the received count, including late and
/// duplicate packets. The result can be negative.
///
/// It is a signed integer of 24 bits, from -8388608 to 8388607.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CumulativeNumberOfPacketsLost(i32);

impl CumulativeNumberOfPacketsLost {
    /// The value, from -8388608 to 8388607.
    pub fn get(self) -> i32 {
        self.0
    }

    /// The cumulative number of packets lost whose 24 bits, in two's
    /// complement, are the least significant bits of `bits`.
    fn from_24_bits(bits: u32) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "CUMULATIVE_NUMBER_OF_PACKETS_LOST_MASK keeps 24 bits, whose unsigned value \
                      fits an i32, and is the signed value plus \
                      CUMULATIVE_NUMBER_OF_PACKETS_LOST_VALUES when it is above the range"
        )]
        let value = i32::try_from(bits & CUMULATIVE_NUMBER_OF_PACKETS_LOST_MASK)
            .ok()
            .and_then(|unsigned| {
                if CUMULATIVE_NUMBER_OF_PACKETS_LOST_RANGE.contains(&unsigned) {
                    Some(unsigned)
                } else {
                    unsigned.checked_sub(CUMULATIVE_NUMBER_OF_PACKETS_LOST_VALUES)
                }
            })
            .expect("24 bits should read as a signed value of 24 bits");
        Self(value)
    }

    /// The 24 bits of the value in two's complement, as the least
    /// significant bits of a 32-bit word whose other bits are zero.
    fn to_24_bits(self) -> u32 {
        #[expect(
            clippy::expect_used,
            reason = "the value lies in CUMULATIVE_NUMBER_OF_PACKETS_LOST_RANGE, so a negative \
                      value plus CUMULATIVE_NUMBER_OF_PACKETS_LOST_VALUES, and a value that is \
                      not negative, is an unsigned value of 24 bits"
        )]
        let bits = Some(self.0)
            .and_then(|value| {
                if value < 0 {
                    value.checked_add(CUMULATIVE_NUMBER_OF_PACKETS_LOST_VALUES)
                } else {
                    Some(value)
                }
            })
            .and_then(|unsigned| u32::try_from(unsigned).ok())
            .expect("a signed value of 24 bits should be 24 bits in two's complement");
        bits
    }
}

impl TryFrom<i32> for CumulativeNumberOfPacketsLost {
    type Error = CumulativeNumberOfPacketsLostOutOfRange;

    /// The cumulative number of packets lost `value`, or an error if it does
    /// not fit 24 bits as a signed integer.
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        if !CUMULATIVE_NUMBER_OF_PACKETS_LOST_RANGE.contains(&value) {
            return Err(CumulativeNumberOfPacketsLostOutOfRange(value));
        }
        Ok(Self(value))
    }
}

/// A value that does not fit the 24 bits of the cumulative number of packets
/// lost: it is below -8388608 or above 8388607.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CumulativeNumberOfPacketsLostOutOfRange(i32);

impl CumulativeNumberOfPacketsLostOutOfRange {
    /// The value that was given.
    pub fn get(self) -> i32 {
        self.0
    }
}

impl fmt::Display for CumulativeNumberOfPacketsLostOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "out-of-range cumulative number of packets lost {}",
            self.0
        )
    }
}

impl core::error::Error for CumulativeNumberOfPacketsLostOutOfRange {}

/// The highest sequence number received from a source in its low 16 bits,
/// extended in its high 16 bits with the count of sequence number cycles.
///
/// extended highest sequence number received, RFC 3550 §6.4.1
#[doc(alias = "extended last sequence number received")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedHighestSequenceNumberReceived(u32);

impl ExtendedHighestSequenceNumberReceived {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for ExtendedHighestSequenceNumberReceived {
    /// The extended highest sequence number received whose 32 bits are
    /// `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// An estimate of the statistical variance of the interarrival time of the
/// RTP data packets from a source, in timestamp units.
///
/// interarrival jitter, RFC 3550 §6.4.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterarrivalJitter(u32);

impl InterarrivalJitter {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for InterarrivalJitter {
    /// The interarrival jitter whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// The delay between receiving the most recent sender report from a source
/// and sending a reception report block, in units of 1/65536 seconds.
///
/// delay since last SR, RFC 3550 §6.4.1
#[doc(alias = "DLSR")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DelaySinceLastSr(u32);

impl DelaySinceLastSr {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for DelaySinceLastSr {
    /// The delay since last SR whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// The reception report blocks of a sender report or a receiver report: at
/// most 31.
///
/// RFC 3550 §6.4
///
/// Two values are equal when they hold the same blocks in the same order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceptionReportBlocks {
    // Why not a hand-written `PartialEq` and `Hash` over `as_slice`: the
    // blocks after `len` stay zero, so the derived ones compare the blocks.
    blocks: [ReceptionReportBlock; MAX_RECEPTION_REPORT_COUNT],
    len: u8,
}

impl ReceptionReportBlocks {
    /// No reception report block.
    #[expect(
        clippy::new_without_default,
        reason = "RFC 3550 defines no default for the reception report blocks"
    )]
    pub const fn new() -> Self {
        Self {
            blocks: [ReceptionReportBlock::ZERO; MAX_RECEPTION_REPORT_COUNT],
            len: 0,
        }
    }

    /// The number of blocks, which is the value of the reception report
    /// count.
    #[doc(alias = "RC")]
    #[doc(alias = "reception report count")]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Whether there is no block.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The blocks, in their order.
    pub fn as_slice(&self) -> &[ReceptionReportBlock] {
        #[expect(
            clippy::indexing_slicing,
            reason = "len never exceeds MAX_RECEPTION_REPORT_COUNT, the length of blocks"
        )]
        &self.blocks[..usize::from(self.len)]
    }

    /// An iterator over the blocks, in their order.
    pub fn iter(&self) -> core::slice::Iter<'_, ReceptionReportBlock> {
        self.as_slice().iter()
    }

    /// Reads `count` reception report blocks, or returns `None` if fewer
    /// octets are left than they take.
    pub(super) fn read(reader: &mut Reader<'_>, count: Count) -> Option<Self> {
        let mut blocks = Self::new();
        for block in blocks.blocks.iter_mut().take(usize::from(count.get())) {
            *block = ReceptionReportBlock::read(reader)?;
        }
        // A Count holds no more than the five bits of the reception report
        // count, MAX_RECEPTION_REPORT_COUNT, the bound that len keeps.
        blocks.len = count.get();
        Some(blocks)
    }

    /// The number of octets of the blocks.
    pub(super) fn encoded_len(&self) -> usize {
        octets_of_blocks(self.len)
    }

    /// The reception report count of a report that holds the blocks: their
    /// number.
    pub(super) fn reception_report_count(&self) -> Count {
        #[expect(
            clippy::expect_used,
            reason = "len never exceeds MAX_RECEPTION_REPORT_COUNT, the largest value of the five \
                      bits of a Count"
        )]
        let count =
            Count::try_from(self.len).expect("the blocks should fit the five bits of a count");
        count
    }

    /// Writes the blocks, in their order.
    pub(super) fn write(&self, writer: &mut Writer<'_>) {
        for block in self {
            block.write(writer);
        }
    }
}

/// The number of octets of `count` reception report blocks.
pub(super) fn octets_of(count: Count) -> usize {
    octets_of_blocks(count.get())
}

/// The number of octets of `count` reception report blocks.
fn octets_of_blocks(count: u8) -> usize {
    #[expect(
        clippy::expect_used,
        reason = "the blocks that a u8 counts take far fewer octets than a usize counts"
    )]
    let octets = usize::from(count)
        .checked_mul(OCTETS_PER_BLOCK)
        .expect("the octets of the reception report blocks should fit a usize");
    octets
}

impl<'a> IntoIterator for &'a ReceptionReportBlocks {
    type Item = &'a ReceptionReportBlock;
    type IntoIter = core::slice::Iter<'a, ReceptionReportBlock>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl TryFrom<&[ReceptionReportBlock]> for ReceptionReportBlocks {
    type Error = ReceptionReportCountOutOfRange;

    /// The reception report blocks `blocks`, in their order, or an error if
    /// there are more than 31.
    fn try_from(blocks: &[ReceptionReportBlock]) -> Result<Self, Self::Error> {
        let out_of_range = ReceptionReportCountOutOfRange(blocks.len());
        let len = u8::try_from(blocks.len()).map_err(|_| out_of_range)?;
        let mut reports = Self::new();
        reports
            .blocks
            .get_mut(..usize::from(len))
            .ok_or(out_of_range)?
            .copy_from_slice(blocks);
        reports.len = len;
        Ok(reports)
    }
}

impl fmt::Debug for ReceptionReportBlocks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.as_slice()).finish()
    }
}

/// A number of reception report blocks that does not fit a report, whose
/// reception report count has five bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceptionReportCountOutOfRange(usize);

impl ReceptionReportCountOutOfRange {
    /// The number that was given.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for ReceptionReportCountOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "out-of-range reception report count {}", self.0)
    }
}

impl core::error::Error for ReceptionReportCountOutOfRange {}

/// The fields of a reception report block, in the order of RFC 3550 §6.4.1:
/// the SSRC identifier, the fraction lost, the cumulative number of packets
/// lost, the extended highest sequence number received, the interarrival
/// jitter, the last SR timestamp and the delay since last SR.
#[cfg(test)]
pub(super) type BlockFields = (u32, u8, i32, u32, u32, u32, u32);

/// The reception report blocks of `fields`, in their order.
#[cfg(test)]
pub(super) fn blocks(fields: &[BlockFields]) -> ReceptionReportBlocks {
    let mut buffer = [ReceptionReportBlock::ZERO; MAX_RECEPTION_REPORT_COUNT];
    for (block, &(ssrc, fraction_lost, lost, highest, jitter, last_sr, delay)) in
        buffer.iter_mut().zip(fields)
    {
        *block = ReceptionReportBlock {
            ssrc: SsrcIdentifier::from(ssrc),
            fraction_lost: FractionLost::from(fraction_lost),
            cumulative_number_of_packets_lost: CumulativeNumberOfPacketsLost::try_from(lost)
                .unwrap(),
            extended_highest_sequence_number_received: ExtendedHighestSequenceNumberReceived::from(
                highest,
            ),
            interarrival_jitter: InterarrivalJitter::from(jitter),
            last_sr_timestamp: CompactNtpTimestamp::from(last_sr),
            delay_since_last_sr: DelaySinceLastSr::from(delay),
        };
    }
    ReceptionReportBlocks::try_from(buffer.get(..fields.len()).unwrap()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec::Vec;

    #[test]
    fn a_cumulative_number_of_packets_lost_is_a_signed_value_of_24_bits() {
        assert_eq!(
            (
                CumulativeNumberOfPacketsLost::try_from(-8_388_608)
                    .map(CumulativeNumberOfPacketsLost::get),
                CumulativeNumberOfPacketsLost::try_from(8_388_607)
                    .map(CumulativeNumberOfPacketsLost::get)
            ),
            (Ok(-8_388_608), Ok(8_388_607))
        );
        for value in [i32::MIN, -8_388_609, 8_388_608, i32::MAX] {
            let error = CumulativeNumberOfPacketsLost::try_from(value).unwrap_err();
            assert_eq!(
                (error.get(), error.to_string()),
                (
                    value,
                    format!("out-of-range cumulative number of packets lost {value}")
                )
            );
        }
    }

    /// Blocks that differ in their SSRC identifiers.
    fn numbered(count: usize) -> Vec<ReceptionReportBlock> {
        (0..count)
            .map(|index| ReceptionReportBlock {
                ssrc: SsrcIdentifier::from(u32::try_from(index).unwrap()),
                ..ReceptionReportBlock::ZERO
            })
            .collect()
    }

    #[test]
    fn reception_report_blocks_hold_at_most_31_blocks_in_their_order() {
        for count in [0, 1, 31] {
            let blocks = numbered(count);
            let reports = ReceptionReportBlocks::try_from(blocks.as_slice()).unwrap();
            assert_eq!(
                (
                    reports.len(),
                    reports.is_empty(),
                    reports.as_slice(),
                    reports.iter().copied().collect::<Vec<_>>(),
                    (&reports).into_iter().copied().collect::<Vec<_>>()
                ),
                (
                    count,
                    count == 0,
                    blocks.as_slice(),
                    blocks.clone(),
                    blocks.clone()
                ),
                "{count}"
            );
        }
        for count in [32, 256] {
            let error = ReceptionReportBlocks::try_from(numbered(count).as_slice()).unwrap_err();
            assert_eq!(
                (error.get(), error.to_string()),
                (
                    count,
                    format!("out-of-range reception report count {count}")
                )
            );
        }
    }

    #[test]
    fn no_reception_report_block_is_empty() {
        assert_eq!(
            ReceptionReportBlocks::new(),
            ReceptionReportBlocks::try_from([].as_slice()).unwrap()
        );
    }

    #[test]
    fn reception_report_blocks_are_equal_when_they_hold_the_same_blocks_in_the_same_order() {
        let blocks = numbered(2);
        let reversed: Vec<ReceptionReportBlock> = blocks.iter().rev().copied().collect();
        let build =
            |blocks: &[ReceptionReportBlock]| ReceptionReportBlocks::try_from(blocks).unwrap();
        assert_eq!(build(&blocks), build(&numbered(2)));
        assert_ne!(build(&blocks), build(&reversed));
        assert_ne!(build(&blocks), build(blocks.get(..1).unwrap()));
    }

    #[test]
    fn debug_of_reception_report_blocks_prints_the_blocks_only() {
        let blocks = numbered(1);
        assert_eq!(
            format!(
                "{:?}",
                ReceptionReportBlocks::try_from(blocks.as_slice()).unwrap()
            ),
            format!("[{:?}]", ReceptionReportBlock::ZERO)
        );
    }
}
