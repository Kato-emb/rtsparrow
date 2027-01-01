//! The sender report and the receiver report (RFC 3550 §6.4).

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Deref;

use super::Error;
use super::packet::{Header, Packet, PacketType};
use crate::codec::{Decode, Encode, EncodeError, Reader, UnexpectedEof, Writer};
use crate::{SsrcIdentifier, ntp, rtp};

const BLOCK_LEN: usize = 24;
/// The octets of a sender report before its report blocks.
const SENDER_REPORT_LEN: usize = 28;
/// The octets of a receiver report before its report blocks.
const RECEIVER_REPORT_LEN: usize = 8;

/// The cumulative number of packets lost: the packets expected less the packets
/// received, since the beginning of reception (RFC 3550 §6.4.1).
///
/// It is a 24-bit signed number: "the loss may be negative if there are
/// duplicates".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CumulativeLost(i32);

impl CumulativeLost {
    /// The smallest value, -2^23.
    pub const MIN: Self = Self(-0x80_0000);
    /// The largest value, 2^23 - 1.
    pub const MAX: Self = Self(0x7f_ffff);

    /// Creates a cumulative number of packets lost, taking [`MIN`](Self::MIN)
    /// for a value below it and [`MAX`](Self::MAX) for a value above it.
    pub const fn saturating(value: i32) -> Self {
        if value < Self::MIN.0 {
            Self::MIN
        } else if value > Self::MAX.0 {
            Self::MAX
        } else {
            Self(value)
        }
    }

    /// The numeric value.
    pub const fn get(self) -> i32 {
        self.0
    }

    /// Reads the low 24 bits of `word` as two's complement.
    fn from_low_24_bits(word: u32) -> Self {
        let value = i32::try_from(word & 0x00ff_ffff).unwrap_or(0);
        if value > Self::MAX.0 {
            Self(value.saturating_sub(0x100_0000))
        } else {
            Self(value)
        }
    }

    /// The two's complement in the low 24 bits, with the high eight bits zero.
    fn to_low_24_bits(self) -> u32 {
        u32::try_from(self.0 & 0x00ff_ffff).unwrap_or(0)
    }
}

/// The extended highest sequence number received (RFC 3550 §6.4.1).
///
/// The low 16 bits are the highest sequence number received, and the high 16
/// bits are the count of sequence number cycles.
///
/// It wraps around to zero after 2^32 - 1, so extended sequence numbers have no
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedSequenceNumber(u32);

impl ExtendedSequenceNumber {
    /// Creates an extended sequence number from its numeric value.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Creates an extended sequence number from the count of sequence number
    /// cycles and the highest sequence number received.
    pub const fn from_parts(cycles: u16, highest: rtp::SequenceNumber) -> Self {
        Self(((cycles as u32) << 16) | highest.get() as u32)
    }

    /// The numeric value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A reception report block: statistics on the reception of RTP data packets
/// from one synchronization source (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReportBlock {
    /// The source that this block is about.
    pub ssrc: SsrcIdentifier,
    /// The fraction of RTP data packets lost since the previous SR or RR packet
    /// was sent, as a fixed-point number: the integer part after multiplying the
    /// loss fraction by 256.
    pub fraction_lost: u8,
    /// The cumulative number of packets lost.
    pub cumulative_lost: CumulativeLost,
    /// The extended highest sequence number received.
    pub extended_highest_sequence_number: ExtendedSequenceNumber,
    /// The interarrival jitter, in RTP timestamp units.
    pub interarrival_jitter: u32,
    /// The last SR timestamp: the middle 32 bits of the NTP timestamp in the
    /// most recent SR packet from the source.
    ///
    /// It is zero if no SR packet has been received yet. The wire format does not
    /// tell this from a timestamp of zero.
    pub last_sr: ntp::CompactTimestamp,
    /// The delay between receiving the last SR packet from the source and sending
    /// this block.
    ///
    /// It is zero if no SR packet has been received yet. The wire format does not
    /// tell this from a delay of zero.
    pub delay_since_last_sr: ntp::CompactDuration,
}

impl Decode<'_> for ReportBlock {
    type Error = UnexpectedEof;

    fn decode(r: &mut Reader<'_>) -> Result<Self, UnexpectedEof> {
        let ssrc = SsrcIdentifier::new(r.read_u32()?);
        let lost = r.read_u32()?;
        Ok(Self {
            ssrc,
            fraction_lost: u8::try_from(lost >> 24).unwrap_or(0),
            cumulative_lost: CumulativeLost::from_low_24_bits(lost),
            extended_highest_sequence_number: ExtendedSequenceNumber::new(r.read_u32()?),
            interarrival_jitter: r.read_u32()?,
            last_sr: ntp::CompactTimestamp::new(r.read_u32()?),
            delay_since_last_sr: ntp::CompactDuration::new(r.read_u32()?),
        })
    }
}

impl Encode for ReportBlock {
    type Error = EncodeError;

    fn encoded_len(&self) -> usize {
        BLOCK_LEN
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.write_u32(self.ssrc.get())?;
        w.write_u32((u32::from(self.fraction_lost) << 24) | self.cumulative_lost.to_low_24_bits())?;
        w.write_u32(self.extended_highest_sequence_number.get())?;
        w.write_u32(self.interarrival_jitter)?;
        w.write_u32(self.last_sr.get())?;
        w.write_u32(self.delay_since_last_sr.get())
    }
}

/// The report blocks of an SR or RR packet (RFC 3550 §6.4.1).
///
/// It holds the octets of the wire format, a whole number of 24-octet blocks and
/// at most [`ReportBlocks::MAX_COUNT`] of them.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ReportBlocks([u8]);

impl ReportBlocks {
    /// The largest number of blocks, which the 5-bit reception report count can
    /// hold.
    pub const MAX_COUNT: usize = 31;

    /// The report blocks of a packet that reports on no source.
    pub const EMPTY: &'static ReportBlocks = Self::from_bytes_unchecked(&[]);

    /// Checks that `bytes` is a sequence of report blocks and borrows it as one.
    ///
    /// # Errors
    ///
    /// - [`Error::IncompleteReportBlock`] if the length is not a multiple of 24
    ///   octets. This is checked first.
    /// - [`Error::TooManyReportBlocks`] if there are more than
    ///   [`ReportBlocks::MAX_COUNT`] blocks.
    pub fn from_bytes(bytes: &[u8]) -> Result<&ReportBlocks, Error> {
        if bytes.len() % BLOCK_LEN != 0 {
            return Err(Error::IncompleteReportBlock);
        }
        if bytes.len() / BLOCK_LEN > Self::MAX_COUNT {
            return Err(Error::TooManyReportBlocks);
        }
        Ok(Self::from_bytes_unchecked(bytes))
    }

    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &ReportBlocks {
        // SAFETY: `ReportBlocks` is `#[repr(transparent)]` over `[u8]`, so the
        // two references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const ReportBlocks) }
    }

    /// The octets of the wire format.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The number of blocks.
    pub const fn len(&self) -> usize {
        self.0.len() / BLOCK_LEN
    }

    /// Whether there are no blocks.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the blocks in the order of the wire format.
    pub fn iter(&self) -> ReportBlocksIter<'_> {
        ReportBlocksIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as report blocks.
impl fmt::Debug for ReportBlocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a ReportBlocks {
    type Item = ReportBlock;
    type IntoIter = ReportBlocksIter<'a>;

    fn into_iter(self) -> ReportBlocksIter<'a> {
        self.iter()
    }
}

/// An iterator over the blocks of [`ReportBlocks`].
#[derive(Debug, Clone)]
pub struct ReportBlocksIter<'a> {
    r: Reader<'a>,
}

impl Iterator for ReportBlocksIter<'_> {
    type Item = ReportBlock;

    fn next(&mut self) -> Option<ReportBlock> {
        ReportBlock::decode(&mut self.r).ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.r.remaining() / BLOCK_LEN;
        (n, Some(n))
    }
}

impl ExactSizeIterator for ReportBlocksIter<'_> {}

impl FusedIterator for ReportBlocksIter<'_> {}

/// Owned [`ReportBlocks`], stored inline, with room for `N` blocks.
#[derive(Clone, Copy)]
pub struct ReportBlocksBuf<const N: usize> {
    len: usize,
    blocks: [[u8; BLOCK_LEN]; N],
}

impl<const N: usize> ReportBlocksBuf<N> {
    /// Creates an empty buffer.
    ///
    /// It does not compile if `N` is above [`ReportBlocks::MAX_COUNT`].
    pub const fn new() -> Self {
        const { assert!(N <= ReportBlocks::MAX_COUNT) };
        Self {
            len: 0,
            blocks: [[0; BLOCK_LEN]; N],
        }
    }

    /// Appends a block.
    ///
    /// # Errors
    ///
    /// Returns `block` back, and leaves the report blocks unchanged, if there
    /// are already `N`.
    pub fn push(&mut self, block: ReportBlock) -> Result<(), ReportBlock> {
        let octets = self.blocks.get_mut(self.len).ok_or(block)?;
        block.encode_into(octets).map_err(|_| block)?;
        self.len = self.len.saturating_add(1);
        Ok(())
    }
}

impl<const N: usize> Default for ReportBlocksBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for ReportBlocksBuf<N> {
    type Target = ReportBlocks;

    fn deref(&self) -> &ReportBlocks {
        let used = self.blocks.get(..self.len).unwrap_or(&[]);
        ReportBlocks::from_bytes_unchecked(used.as_flattened())
    }
}

impl<const N: usize> fmt::Debug for ReportBlocksBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<const N: usize> PartialEq for ReportBlocksBuf<N> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl<const N: usize> Eq for ReportBlocksBuf<N> {}

/// The sender information of a sender report (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderInformation {
    /// The wallclock time when the report was sent.
    ///
    /// A sender without a notion of wallclock time may give a time relative to
    /// another clock, or zero.
    pub ntp_timestamp: ntp::Timestamp,
    /// The same time as the NTP timestamp, in the units and with the random
    /// offset of the RTP timestamps in data packets.
    pub rtp_timestamp: rtp::Timestamp,
    /// The sender's packet count: the RTP data packets transmitted since starting
    /// transmission.
    pub packet_count: u32,
    /// The sender's octet count: the payload octets, without header or padding,
    /// transmitted since starting transmission.
    pub octet_count: u32,
}

/// The sender report (RFC 3550 §6.4.1).
#[doc(alias = "SR")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderReport<'a> {
    /// The synchronization source that sends the report.
    pub ssrc: SsrcIdentifier,
    /// The sender information.
    pub sender_info: SenderInformation,
    /// The report blocks, one for each source reported on.
    pub report_blocks: &'a ReportBlocks,
    /// The profile-specific extensions (RFC 3550 §6.4.3), which this crate does
    /// not interpret.
    ///
    /// They are a whole number of 32-bit words. This is checked when encoding,
    /// and not when converting from a [`Packet`].
    pub extension: &'a [u8],
}

impl SenderReport<'_> {
    /// The number of octets the packet takes when encoded.
    pub fn encoded_len(&self) -> usize {
        <Self as Encode>::encoded_len(self)
    }

    /// Writes the packet to the start of `buf` and returns the length written.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::BufferTooSmall`] if `buf` is shorter than
    ///   [`encoded_len`](Self::encoded_len).
    /// - [`Error::IncompleteRtcpWord`] if `extension` is not a whole number of
    ///   32-bit words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::IncompleteRtcpWord`] if `extension` is not a whole number of
    ///   32-bit words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> TryFrom<Packet<'a>> for SenderReport<'a> {
    type Error = Error;

    /// Reads the packet as a sender report.
    ///
    /// The padding is discarded, so the report encodes without it. To send
    /// padding, use [`Packet`].
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::UnexpectedPacketType`] if the packet type is not
    ///   [`PacketType::SENDER_REPORT`].
    /// - [`Error::UnexpectedEof`] if `body` ends within the SSRC, the sender
    ///   information or the `count` report blocks.
    /// - [`Error::TooManyReportBlocks`] if `count` is above
    ///   [`ReportBlocks::MAX_COUNT`]. A packet of a
    ///   [`CompoundPacket`](super::CompoundPacket) never fails with this error.
    fn try_from(packet: Packet<'a>) -> Result<Self, Error> {
        if packet.packet_type != PacketType::SENDER_REPORT {
            return Err(Error::UnexpectedPacketType);
        }
        let mut r = Reader::new(packet.body);
        Ok(Self {
            ssrc: SsrcIdentifier::new(r.read_u32()?),
            sender_info: SenderInformation {
                ntp_timestamp: ntp::Timestamp::new(r.read_u32()?, r.read_u32()?),
                rtp_timestamp: rtp::Timestamp::new(r.read_u32()?),
                packet_count: r.read_u32()?,
                octet_count: r.read_u32()?,
            },
            report_blocks: ReportBlocks::from_bytes(
                r.read_slice(usize::from(packet.count).saturating_mul(BLOCK_LEN))?,
            )?,
            extension: r.as_slice(),
        })
    }
}

impl Encode for SenderReport<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        SENDER_REPORT_LEN
            .saturating_add(self.report_blocks.as_bytes().len())
            .saturating_add(self.extension.len())
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Header {
            padding: false,
            count: u8::try_from(self.report_blocks.len())
                .map_err(|_| Error::TooManyReportBlocks)?,
            packet_type: PacketType::SENDER_REPORT,
            packet_len: self.encoded_len(),
        }
        .encode(w)?;
        w.write_u32(self.ssrc.get())?;
        w.write_u32(self.sender_info.ntp_timestamp.seconds())?;
        w.write_u32(self.sender_info.ntp_timestamp.fraction())?;
        w.write_u32(self.sender_info.rtp_timestamp.get())?;
        w.write_u32(self.sender_info.packet_count)?;
        w.write_u32(self.sender_info.octet_count)?;
        w.write_slice(self.report_blocks.as_bytes())?;
        w.write_slice(self.extension)?;
        Ok(())
    }
}

/// The receiver report (RFC 3550 §6.4.2).
///
/// With nothing to report, it is sent with [`ReportBlocks::EMPTY`].
#[doc(alias = "RR")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverReport<'a> {
    /// The synchronization source that sends the report.
    pub ssrc: SsrcIdentifier,
    /// The report blocks, one for each source reported on.
    pub report_blocks: &'a ReportBlocks,
    /// The profile-specific extensions (RFC 3550 §6.4.3), which this crate does
    /// not interpret.
    ///
    /// They are a whole number of 32-bit words. This is checked when encoding,
    /// and not when converting from a [`Packet`].
    pub extension: &'a [u8],
}

impl ReceiverReport<'_> {
    /// The number of octets the packet takes when encoded.
    pub fn encoded_len(&self) -> usize {
        <Self as Encode>::encoded_len(self)
    }

    /// Writes the packet to the start of `buf` and returns the length written.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::BufferTooSmall`] if `buf` is shorter than
    ///   [`encoded_len`](Self::encoded_len).
    /// - [`Error::IncompleteRtcpWord`] if `extension` is not a whole number of
    ///   32-bit words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::IncompleteRtcpWord`] if `extension` is not a whole number of
    ///   32-bit words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> TryFrom<Packet<'a>> for ReceiverReport<'a> {
    type Error = Error;

    /// Reads the packet as a receiver report.
    ///
    /// The padding is discarded, so the report encodes without it. To send
    /// padding, use [`Packet`].
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::UnexpectedPacketType`] if the packet type is not
    ///   [`PacketType::RECEIVER_REPORT`].
    /// - [`Error::UnexpectedEof`] if `body` ends within the SSRC or the `count`
    ///   report blocks.
    /// - [`Error::TooManyReportBlocks`] if `count` is above
    ///   [`ReportBlocks::MAX_COUNT`]. A packet of a
    ///   [`CompoundPacket`](super::CompoundPacket) never fails with this error.
    fn try_from(packet: Packet<'a>) -> Result<Self, Error> {
        if packet.packet_type != PacketType::RECEIVER_REPORT {
            return Err(Error::UnexpectedPacketType);
        }
        let mut r = Reader::new(packet.body);
        Ok(Self {
            ssrc: SsrcIdentifier::new(r.read_u32()?),
            report_blocks: ReportBlocks::from_bytes(
                r.read_slice(usize::from(packet.count).saturating_mul(BLOCK_LEN))?,
            )?,
            extension: r.as_slice(),
        })
    }
}

impl Encode for ReceiverReport<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        RECEIVER_REPORT_LEN
            .saturating_add(self.report_blocks.as_bytes().len())
            .saturating_add(self.extension.len())
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Header {
            padding: false,
            count: u8::try_from(self.report_blocks.len())
                .map_err(|_| Error::TooManyReportBlocks)?,
            packet_type: PacketType::RECEIVER_REPORT,
            packet_len: self.encoded_len(),
        }
        .encode(w)?;
        w.write_u32(self.ssrc.get())?;
        w.write_slice(self.report_blocks.as_bytes())?;
        w.write_slice(self.extension)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{format, vec};

    use super::*;

    /// Two blocks. The LSR and the DLSR of the first are those of RFC 3550
    /// §6.4.1, Figure 2, and its cumulative number of packets lost is -2.
    #[rustfmt::skip]
    const TWO_BLOCKS: [u8; 48] = [
        0x11, 0x22, 0x33, 0x44,
        0x55, 0xff, 0xff, 0xfe,
        0x66, 0x77, 0x88, 0x99,
        0xaa, 0xbb, 0xcc, 0xdd,
        0xb7, 0x05, 0x20, 0x00,
        0x00, 0x05, 0x40, 0x00,

        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18,
    ];

    fn two_blocks() -> [ReportBlock; 2] {
        [
            ReportBlock {
                ssrc: SsrcIdentifier::new(0x1122_3344),
                fraction_lost: 0x55,
                cumulative_lost: CumulativeLost::saturating(-2),
                extended_highest_sequence_number: ExtendedSequenceNumber::new(0x6677_8899),
                interarrival_jitter: 0xaabb_ccdd,
                last_sr: ntp::CompactTimestamp::new(0xb705_2000),
                delay_since_last_sr: ntp::CompactDuration::new(0x0005_4000),
            },
            ReportBlock {
                ssrc: SsrcIdentifier::new(0x0102_0304),
                fraction_lost: 0x05,
                cumulative_lost: CumulativeLost::saturating(0x0006_0708),
                extended_highest_sequence_number: ExtendedSequenceNumber::new(0x090a_0b0c),
                interarrival_jitter: 0x0d0e_0f10,
                last_sr: ntp::CompactTimestamp::new(0x1112_1314),
                delay_since_last_sr: ntp::CompactDuration::new(0x1516_1718),
            },
        ]
    }

    /// The second word of a report block, with the fraction lost and the
    /// cumulative number of packets lost it holds.
    const LOST: [([u8; 4], u8, i32); 5] = [
        ([0xff, 0x00, 0x00, 0x00], 0xff, 0),
        ([0x00, 0xff, 0xff, 0xff], 0, -1),
        ([0x00, 0x80, 0x00, 0x00], 0, -8_388_608),
        ([0x00, 0x7f, 0xff, 0xff], 0, 8_388_607),
        ([0x01, 0x00, 0x00, 0x01], 1, 1),
    ];

    #[test]
    fn cumulative_lost_saturates_to_24_bits() {
        for (value, expected) in [
            (i32::MIN, -8_388_608),
            (-8_388_609, -8_388_608),
            (-8_388_608, -8_388_608),
            (-1, -1),
            (0, 0),
            (8_388_607, 8_388_607),
            (8_388_608, 8_388_607),
            (i32::MAX, 8_388_607),
        ] {
            assert_eq!(CumulativeLost::saturating(value).get(), expected);
        }
    }

    #[test]
    fn extended_sequence_number_keeps_its_value() {
        assert_eq!(ExtendedSequenceNumber::new(0).get(), 0);
        assert_eq!(ExtendedSequenceNumber::new(u32::MAX).get(), u32::MAX);
    }

    #[test]
    fn extended_sequence_number_has_the_cycles_in_the_high_16_bits() {
        for (cycles, highest, expected) in [
            (1, 2, 0x0001_0002),
            (0xffff, 0, 0xffff_0000),
            (0, 0xffff, 0x0000_ffff),
            (0xffff, 0xffff, u32::MAX),
        ] {
            assert_eq!(
                ExtendedSequenceNumber::from_parts(cycles, rtp::SequenceNumber::new(highest)),
                ExtendedSequenceNumber::new(expected)
            );
        }
    }

    #[test]
    fn report_blocks_read_every_field_in_order() {
        let blocks = ReportBlocks::from_bytes(&TWO_BLOCKS).unwrap();
        assert!(!blocks.is_empty());
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks.as_bytes(), TWO_BLOCKS);

        let mut expected = two_blocks().into_iter();
        for block in blocks {
            assert_eq!(Some(block), expected.next());
        }
        assert_eq!(expected.next(), None);
    }

    #[test]
    fn report_block_separates_the_two_loss_fields() {
        for (word, fraction_lost, cumulative_lost) in LOST {
            let mut octets = [0; 24];
            octets[4..8].copy_from_slice(&word);
            let block = ReportBlock::decode(&mut Reader::new(&octets)).unwrap();
            assert_eq!(block.fraction_lost, fraction_lost);
            assert_eq!(block.cumulative_lost.get(), cumulative_lost);
        }
    }

    #[test]
    fn report_blocks_take_up_to_31_whole_blocks() {
        for (octets, count) in [(&[0; 0][..], 0), (&[0; 24], 1), (&[0; 744], 31)] {
            assert_eq!(
                ReportBlocks::from_bytes(octets).map(ReportBlocks::len),
                Ok(count)
            );
        }
    }

    #[test]
    fn report_blocks_reject_an_incomplete_block_before_too_many() {
        for octets in [&[0; 23][..], &[0; 769]] {
            assert_eq!(
                ReportBlocks::from_bytes(octets),
                Err(Error::IncompleteReportBlock)
            );
        }
        assert_eq!(
            ReportBlocks::from_bytes(&[0; 768]),
            Err(Error::TooManyReportBlocks)
        );
    }

    #[test]
    fn empty_report_blocks_have_no_block() {
        assert!(ReportBlocks::EMPTY.is_empty());
        assert_eq!(ReportBlocks::EMPTY.len(), 0);
        assert!(ReportBlocks::EMPTY.as_bytes().is_empty());
        assert_eq!(ReportBlocks::EMPTY.iter().next(), None);
    }

    #[test]
    fn report_blocks_iter_counts_down_and_stays_exhausted() {
        let [first, second] = two_blocks();
        let mut iter = ReportBlocks::from_bytes(&TWO_BLOCKS).unwrap().iter();
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.next(), Some(first));
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.next(), Some(second));
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn report_blocks_debug_shows_blocks() {
        let blocks = ReportBlocks::from_bytes(&TWO_BLOCKS).unwrap();
        assert_eq!(format!("{blocks:?}"), format!("{:?}", two_blocks()));
    }

    #[test]
    fn new_report_blocks_buf_is_empty() {
        assert_eq!(&*ReportBlocksBuf::<2>::new(), ReportBlocks::EMPTY);
        assert_eq!(&*ReportBlocksBuf::<2>::default(), ReportBlocks::EMPTY);
    }

    #[test]
    fn report_blocks_buf_writes_every_field_and_returns_the_block_after_the_last() {
        let [first, second] = two_blocks();
        let mut buf = ReportBlocksBuf::<2>::new();
        assert_eq!(buf.push(first), Ok(()));
        assert_eq!(Some(buf.as_bytes()), TWO_BLOCKS.get(..24));
        assert_eq!(buf.push(second), Ok(()));
        assert_eq!(buf.as_bytes(), TWO_BLOCKS);

        assert_eq!(buf.push(first), Err(first));
        assert_eq!(buf.as_bytes(), TWO_BLOCKS);
    }

    #[test]
    fn report_blocks_buf_joins_the_two_loss_fields() {
        for (word, fraction_lost, cumulative_lost) in LOST {
            let [block, _] = two_blocks();
            let mut buf = ReportBlocksBuf::<1>::new();
            let block = ReportBlock {
                fraction_lost,
                cumulative_lost: CumulativeLost::saturating(cumulative_lost),
                ..block
            };
            assert_eq!(buf.push(block), Ok(()));
            assert_eq!(buf.as_bytes().get(4..8), Some(word.as_slice()));
        }
    }

    #[test]
    fn report_blocks_buf_has_room_for_none_and_for_31() {
        let [block, _] = two_blocks();
        assert_eq!(ReportBlocksBuf::<0>::new().push(block), Err(block));

        let mut buf = ReportBlocksBuf::<31>::new();
        for _ in 0..31 {
            assert_eq!(buf.push(block), Ok(()));
        }
        assert_eq!(buf.push(block), Err(block));
        assert_eq!(buf.len(), 31);
    }

    #[test]
    fn report_blocks_buf_compares_and_prints_as_its_report_blocks() {
        let [first, second] = two_blocks();
        let mut one = ReportBlocksBuf::<3>::new();
        assert_eq!(one.push(first), Ok(()));
        let mut two = one;
        assert_eq!(one, two);
        assert_eq!(two.push(second), Ok(()));
        assert_ne!(one, two);
        assert_eq!(format!("{two:?}"), format!("{:?}", two_blocks()));
    }

    fn unpadded(packet_type: PacketType, count: u8, body: &[u8]) -> Packet<'_> {
        Packet {
            packet_type,
            count,
            body,
            padding: 0,
        }
    }

    #[rustfmt::skip]
    const SR_WITHOUT_BLOCKS: [u8; 28] = [
        0x80, 0xc8, 0x00, 0x06,
        0xa1, 0xa2, 0xa3, 0xa4,
        0xb4, 0x4d, 0xb7, 0x05,
        0x20, 0x00, 0x00, 0x00,
        0xc1, 0xc2, 0xc3, 0xc4,
        0xd1, 0xd2, 0xd3, 0xd4,
        0xe1, 0xe2, 0xe3, 0xe4,
    ];

    #[rustfmt::skip]
    const SR_WITH_ONE_BLOCK: [u8; 52] = [
        0x81, 0xc8, 0x00, 0x0c,
        0xa1, 0xa2, 0xa3, 0xa4,
        0xb4, 0x4d, 0xb7, 0x05,
        0x20, 0x00, 0x00, 0x00,
        0xc1, 0xc2, 0xc3, 0xc4,
        0xd1, 0xd2, 0xd3, 0xd4,
        0xe1, 0xe2, 0xe3, 0xe4,

        0x11, 0x22, 0x33, 0x44,
        0x55, 0xff, 0xff, 0xfe,
        0x66, 0x77, 0x88, 0x99,
        0xaa, 0xbb, 0xcc, 0xdd,
        0xb7, 0x05, 0x20, 0x00,
        0x00, 0x05, 0x40, 0x00,
    ];

    #[rustfmt::skip]
    const SR_WITH_TWO_BLOCKS_AND_EXTENSION: [u8; 80] = [
        0x82, 0xc8, 0x00, 0x13,
        0xa1, 0xa2, 0xa3, 0xa4,
        0xb4, 0x4d, 0xb7, 0x05,
        0x20, 0x00, 0x00, 0x00,
        0xc1, 0xc2, 0xc3, 0xc4,
        0xd1, 0xd2, 0xd3, 0xd4,
        0xe1, 0xe2, 0xe3, 0xe4,

        0x11, 0x22, 0x33, 0x44,
        0x55, 0xff, 0xff, 0xfe,
        0x66, 0x77, 0x88, 0x99,
        0xaa, 0xbb, 0xcc, 0xdd,
        0xb7, 0x05, 0x20, 0x00,
        0x00, 0x05, 0x40, 0x00,

        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18,

        0xf1, 0xf2, 0xf3, 0xf4,
    ];

    fn sender_report<'a>(blocks: &'a [u8], extension: &'a [u8]) -> SenderReport<'a> {
        SenderReport {
            ssrc: SsrcIdentifier::new(0xa1a2_a3a4),
            sender_info: SenderInformation {
                ntp_timestamp: ntp::Timestamp::new(0xb44d_b705, 0x2000_0000),
                rtp_timestamp: rtp::Timestamp::new(0xc1c2_c3c4),
                packet_count: 0xd1d2_d3d4,
                octet_count: 0xe1e2_e3e4,
            },
            report_blocks: ReportBlocks::from_bytes(blocks).unwrap(),
            extension,
        }
    }

    /// Sender reports with zero, one and two blocks, and their octets. The NTP
    /// timestamp is that of RFC 3550 §6.4.1, Figure 2.
    fn sender_reports() -> [(SenderReport<'static>, &'static [u8]); 3] {
        let (one_block, _) = TWO_BLOCKS.split_at(24);
        [
            (sender_report(&[], &[]), &SR_WITHOUT_BLOCKS),
            (sender_report(one_block, &[]), &SR_WITH_ONE_BLOCK),
            (
                sender_report(&TWO_BLOCKS, &[0xf1, 0xf2, 0xf3, 0xf4]),
                &SR_WITH_TWO_BLOCKS_AND_EXTENSION,
            ),
        ]
    }

    #[test]
    fn sender_report_reads_every_field() {
        for (report, octets) in sender_reports() {
            assert_eq!(
                SenderReport::try_from(Packet::from_bytes(octets).unwrap()),
                Ok(report)
            );
        }
    }

    #[test]
    fn sender_report_writes_every_field_and_leaves_the_rest_of_the_buffer() {
        for (report, octets) in sender_reports() {
            let mut buf = [0x5a; 82];
            assert_eq!(report.encoded_len(), octets.len());
            assert_eq!(report.encode_into(&mut buf), Ok(octets.len()));
            let (written, rest) = buf.split_at(octets.len());
            assert_eq!(written, octets);
            assert!(rest.iter().all(|&octet| octet == 0x5a));
        }
    }

    #[test]
    fn sender_report_drops_the_padding() {
        let padded = Packet {
            padding: 4,
            ..Packet::from_bytes(&SR_WITHOUT_BLOCKS).unwrap()
        };
        let report = SenderReport::try_from(padded).unwrap();
        let mut buf = [0xff; 28];
        assert_eq!(report.encode_into(&mut buf), Ok(28));
        assert_eq!(buf, SR_WITHOUT_BLOCKS);
    }

    #[test]
    fn sender_report_rejects_another_packet_type_first() {
        for packet_type in [PacketType::RECEIVER_REPORT, PacketType::SOURCE_DESCRIPTION] {
            for body in [&[][..], &[0; 24]] {
                let packet = unpadded(packet_type, 0, body);
                assert_eq!(
                    SenderReport::try_from(packet),
                    Err(Error::UnexpectedPacketType)
                );
            }
        }
    }

    #[test]
    fn sender_report_rejects_a_short_body_before_too_many_blocks() {
        for (count, len, error) in [
            (0, 23, Error::UnexpectedEof),
            (1, 24 + 23, Error::UnexpectedEof),
            (32, 24 + 32 * 24 - 1, Error::UnexpectedEof),
            (32, 24 + 32 * 24, Error::TooManyReportBlocks),
        ] {
            let body = vec![0; len];
            let packet = unpadded(PacketType::SENDER_REPORT, count, &body);
            assert_eq!(SenderReport::try_from(packet), Err(error), "{len} octets");
        }
    }

    #[test]
    fn sender_report_checks_the_words_of_the_extension_only_when_encoding() {
        let packet = unpadded(PacketType::SENDER_REPORT, 0, &[0; 24 + 2]);
        let report = SenderReport::try_from(packet).unwrap();
        assert_eq!(report.extension, [0; 2]);
        assert_eq!(
            report.encode_into(&mut [0; 30]),
            Err(Error::IncompleteRtcpWord)
        );
    }

    #[test]
    fn sender_report_rejects_an_incomplete_word_after_a_short_buffer() {
        let report = sender_report(&[], &[0; 3]);
        assert_eq!(report.encode_into(&mut [0; 30]), Err(Error::BufferTooSmall));
        assert_eq!(
            report.encode_into(&mut [0; 31]),
            Err(Error::IncompleteRtcpWord)
        );
    }

    #[test]
    fn sender_report_encodes_up_to_65536_words() {
        let octets = vec![0; 65536 * 4];
        let mut buf = vec![0xff; 65537 * 4];
        let (longest, _) = octets.split_at(65536 * 4 - 28);
        let (too_long, _) = octets.split_at(65537 * 4 - 28);
        assert_eq!(
            sender_report(&[], longest).encode_into(&mut buf),
            Ok(65536 * 4)
        );
        assert_eq!(buf.get(..4), Some([0x80, 0xc8, 0xff, 0xff].as_slice()));
        assert_eq!(
            sender_report(&[], too_long).encode_into(&mut buf),
            Err(Error::TooManyRtcpWords)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sender_report_to_vec_holds_the_encoding() {
        for (report, octets) in sender_reports() {
            assert_eq!(report.to_vec().as_deref(), Ok(octets));
        }
        assert_eq!(
            sender_report(&[], &[0; 3]).to_vec(),
            Err(Error::IncompleteRtcpWord)
        );
    }

    #[rustfmt::skip]
    const EMPTY_RR: [u8; 8] = [
        0x80, 0xc9, 0x00, 0x01,
        0xa1, 0xa2, 0xa3, 0xa4,
    ];

    #[rustfmt::skip]
    const RR_WITH_TWO_BLOCKS_AND_EXTENSION: [u8; 60] = [
        0x82, 0xc9, 0x00, 0x0e,
        0xa1, 0xa2, 0xa3, 0xa4,

        0x11, 0x22, 0x33, 0x44,
        0x55, 0xff, 0xff, 0xfe,
        0x66, 0x77, 0x88, 0x99,
        0xaa, 0xbb, 0xcc, 0xdd,
        0xb7, 0x05, 0x20, 0x00,
        0x00, 0x05, 0x40, 0x00,

        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18,

        0xf1, 0xf2, 0xf3, 0xf4,
    ];

    fn receiver_report<'a>(blocks: &'a [u8], extension: &'a [u8]) -> ReceiverReport<'a> {
        ReceiverReport {
            ssrc: SsrcIdentifier::new(0xa1a2_a3a4),
            report_blocks: ReportBlocks::from_bytes(blocks).unwrap(),
            extension,
        }
    }

    /// Receiver reports without and with blocks, and their octets.
    fn receiver_reports() -> [(ReceiverReport<'static>, &'static [u8]); 2] {
        [
            (receiver_report(&[], &[]), &EMPTY_RR),
            (
                receiver_report(&TWO_BLOCKS, &[0xf1, 0xf2, 0xf3, 0xf4]),
                &RR_WITH_TWO_BLOCKS_AND_EXTENSION,
            ),
        ]
    }

    #[test]
    fn receiver_report_reads_every_field() {
        for (report, octets) in receiver_reports() {
            assert_eq!(
                ReceiverReport::try_from(Packet::from_bytes(octets).unwrap()),
                Ok(report)
            );
        }
    }

    #[test]
    fn receiver_report_writes_every_field_and_leaves_the_rest_of_the_buffer() {
        for (report, octets) in receiver_reports() {
            let mut buf = [0x5a; 62];
            assert_eq!(report.encoded_len(), octets.len());
            assert_eq!(report.encode_into(&mut buf), Ok(octets.len()));
            let (written, rest) = buf.split_at(octets.len());
            assert_eq!(written, octets);
            assert!(rest.iter().all(|&octet| octet == 0x5a));
        }
    }

    #[test]
    fn receiver_report_drops_the_padding() {
        let padded = Packet {
            padding: 4,
            ..Packet::from_bytes(&EMPTY_RR).unwrap()
        };
        let report = ReceiverReport::try_from(padded).unwrap();
        let mut buf = [0xff; 8];
        assert_eq!(report.encode_into(&mut buf), Ok(8));
        assert_eq!(buf, EMPTY_RR);
    }

    #[test]
    fn receiver_report_rejects_another_packet_type_first() {
        for packet_type in [PacketType::SENDER_REPORT, PacketType::SOURCE_DESCRIPTION] {
            for body in [&[][..], &[0; 4]] {
                let packet = unpadded(packet_type, 0, body);
                assert_eq!(
                    ReceiverReport::try_from(packet),
                    Err(Error::UnexpectedPacketType)
                );
            }
        }
    }

    #[test]
    fn receiver_report_rejects_a_short_body_before_too_many_blocks() {
        for (count, len, error) in [
            (0, 3, Error::UnexpectedEof),
            (1, 4 + 23, Error::UnexpectedEof),
            (32, 4 + 32 * 24 - 1, Error::UnexpectedEof),
            (32, 4 + 32 * 24, Error::TooManyReportBlocks),
        ] {
            let body = vec![0; len];
            let packet = unpadded(PacketType::RECEIVER_REPORT, count, &body);
            assert_eq!(ReceiverReport::try_from(packet), Err(error), "{len} octets");
        }
    }

    #[test]
    fn receiver_report_checks_the_words_of_the_extension_only_when_encoding() {
        let packet = unpadded(PacketType::RECEIVER_REPORT, 0, &[0; 4 + 2]);
        let report = ReceiverReport::try_from(packet).unwrap();
        assert_eq!(report.extension, [0; 2]);
        assert_eq!(
            report.encode_into(&mut [0; 10]),
            Err(Error::IncompleteRtcpWord)
        );
    }

    #[test]
    fn receiver_report_rejects_an_incomplete_word_after_a_short_buffer() {
        let report = receiver_report(&[], &[0; 3]);
        assert_eq!(report.encode_into(&mut [0; 10]), Err(Error::BufferTooSmall));
        assert_eq!(
            report.encode_into(&mut [0; 11]),
            Err(Error::IncompleteRtcpWord)
        );
    }

    #[test]
    fn receiver_report_encodes_up_to_65536_words() {
        let octets = vec![0; 65536 * 4];
        let mut buf = vec![0xff; 65537 * 4];
        let (longest, _) = octets.split_at(65536 * 4 - 8);
        let (too_long, _) = octets.split_at(65537 * 4 - 8);
        assert_eq!(
            receiver_report(&[], longest).encode_into(&mut buf),
            Ok(65536 * 4)
        );
        assert_eq!(buf.get(..4), Some([0x80, 0xc9, 0xff, 0xff].as_slice()));
        assert_eq!(
            receiver_report(&[], too_long).encode_into(&mut buf),
            Err(Error::TooManyRtcpWords)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn receiver_report_to_vec_holds_the_encoding() {
        for (report, octets) in receiver_reports() {
            assert_eq!(report.to_vec().as_deref(), Ok(octets));
        }
        assert_eq!(
            receiver_report(&[], &[0; 3]).to_vec(),
            Err(Error::IncompleteRtcpWord)
        );
    }
}
