//! RTCP: reading and writing the control packets of an RTP session.

mod application_defined;
mod error;
mod goodbye;
mod header;
mod report;
mod source_description;

use core::fmt;
use core::str::Utf8Error;

pub use application_defined::ApplicationDefined;
pub use error::{EncodeError, Error};
pub use goodbye::Goodbye;
pub use report::{ReceiverReport, ReceptionReportBlock, SenderReport};
pub use source_description::{Chunk, Item, ItemType, SourceDescription};

use header::Header;
pub(crate) use report::CUMULATIVE_NUMBER_OF_PACKETS_LOST;

/// RTCP packets sent together in one datagram, read one after another.
///
/// compound RTCP packet, RFC 3550 §6.1
///
/// Nothing is checked when it is made: each packet is checked as
/// [`CompoundPacket::iter`] reads it. Neither is the compound packet as a
/// whole: which packet comes first, and which packet may carry padding, is
/// left to the receiver.
#[doc(alias = "compound RTCP packet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompoundPacket<'a> {
    bytes: &'a [u8],
}

impl<'a> CompoundPacket<'a> {
    /// Takes the bytes of one datagram, unchecked.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Reads the RTCP packets in the order they appear, each with
    /// [`Packet::decode`].
    ///
    /// The packets are of variable length, so each is checked as it is read:
    /// a packet that is not well-formed yields its error, and the iteration
    /// ends there; every later call returns `None`. The packets yielded
    /// before the error are well-formed and stay valid. The iteration ends
    /// without an error at the end of the bytes.
    ///
    /// # Errors
    ///
    /// Each error is one that [`Packet::decode`] returns.
    pub fn iter(&self) -> impl Iterator<Item = Result<Packet<'a>, Error>> + 'a {
        let mut rest = Some(self.bytes);
        core::iter::from_fn(move || {
            let bytes = rest.take().filter(|bytes| !bytes.is_empty())?;
            match Packet::decode(bytes) {
                Ok((packet, after)) => {
                    rest = Some(after);
                    Some(Ok(packet))
                }
                Err(error) => Some(Err(error)),
            }
        })
    }
}

/// One RTCP packet of a compound packet.
///
/// RTCP packet, RFC 3550 §6.1
#[doc(alias = "RTCP packet")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Packet<'a> {
    /// A sender report.
    SenderReport(SenderReport<'a>),
    /// A receiver report.
    ReceiverReport(ReceiverReport<'a>),
    /// A source description.
    SourceDescription(SourceDescription<'a>),
    /// A goodbye.
    Goodbye(Goodbye<'a>),
    /// An application-defined packet.
    ApplicationDefined(ApplicationDefined<'a>),
    /// A packet of a type this crate has no type for, kept as its packet
    /// type, its count, and the octets after its RTCP header without padding.
    Unknown(Unknown<'a>),
}

impl<'a> Packet<'a> {
    /// Reads the packet `bytes` starts with, found by its length field, and
    /// returns it with the octets after it.
    ///
    /// # Errors
    ///
    /// - [`Error::HeaderTruncated`]: the bytes end within the four octets that
    ///   start a packet.
    /// - [`Error::UnsupportedVersion`]: the version is not 2.
    /// - [`Error::PacketOverrun`]: the packet its length gives runs past the
    ///   end.
    /// - [`Error::PaddingLength`]: the padding bit is set, and the last octet
    ///   of the packet, the padding length, is zero or exceeds the octets
    ///   after the header. A padding length that is not a multiple of four is
    ///   accepted.
    /// - [`Error::SenderReportTruncated`]: a sender report is shorter than its
    ///   SSRC, its sender info and the report blocks its count gives.
    /// - [`Error::ReceiverReportTruncated`]: a receiver report is shorter than
    ///   its SSRC and the report blocks its count gives.
    /// - [`Error::GoodbyeTruncated`]: a goodbye is shorter than the SSRC and
    ///   CSRC identifiers its source count gives.
    /// - [`Error::ReasonForLeavingOverrun`]: the reason for leaving of a
    ///   goodbye runs past the end of the packet.
    /// - [`Error::ReasonForLeavingMisaligned`]: the octets after the reason for
    ///   leaving of a goodbye do not run to the next 32-bit boundary.
    /// - [`Error::NonNullPadding`]: an octet after the reason for leaving of a
    ///   goodbye is not null.
    /// - [`Error::ApplicationDefinedTruncated`]: an application-defined packet
    ///   is shorter than its SSRC and its name.
    /// - [`Error::ChunkTruncated`]: a source description ends before a chunk
    ///   its source count gives, or within the SSRC or CSRC that starts it.
    /// - [`Error::ChunkUnterminated`]: a source description ends within a
    ///   chunk, before the item type of zero that ends its list of items.
    /// - [`Error::ItemHeaderTruncated`]: a source description ends after the
    ///   type of an item, before its length.
    /// - [`Error::ItemOverrun`]: the text an item's length gives runs past
    ///   the end of the source description.
    /// - [`Error::ChunkAlignmentTruncated`]: a source description ends after
    ///   the end of the list of items of a chunk, before the next 32-bit
    ///   boundary.
    pub fn decode(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (Header { packet_type, count }, contents, after) = header::decode(bytes)?;
        let packet = match Kind::of(packet_type) {
            Kind::SenderReport => Self::SenderReport(SenderReport::decode(count, contents)?),
            Kind::ReceiverReport => Self::ReceiverReport(ReceiverReport::decode(count, contents)?),
            Kind::SourceDescription => {
                Self::SourceDescription(SourceDescription::decode(count, contents)?)
            }
            Kind::Goodbye => Self::Goodbye(Goodbye::decode(count, contents)?),
            Kind::ApplicationDefined => {
                Self::ApplicationDefined(ApplicationDefined::decode(count, contents)?)
            }
            Kind::Unknown => Self::Unknown(Unknown {
                packet_type,
                count,
                contents,
            }),
        };
        Ok((packet, after))
    }

    /// The octets the packet takes when it is encoded, its RTCP header
    /// included.
    ///
    /// It is the length the encoding would have even when [`Packet::encode`]
    /// refuses the packet.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::SenderReport(report) => report.encoded_len(),
            Self::ReceiverReport(report) => report.encoded_len(),
            Self::SourceDescription(description) => description.encoded_len(),
            Self::Goodbye(goodbye) => goodbye.encoded_len(),
            Self::ApplicationDefined(packet) => packet.encoded_len(),
            Self::Unknown(packet) => packet.encoded_len(),
        }
    }

    /// Writes the packet, its RTCP header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// # Errors
    ///
    /// Each error is one that the `encode` of the packet's type returns, such
    /// as [`SenderReport::encode`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        match self {
            Self::SenderReport(report) => report.encode(dst),
            Self::ReceiverReport(report) => report.encode(dst),
            Self::SourceDescription(description) => description.encode(dst),
            Self::Goodbye(goodbye) => goodbye.encode(dst),
            Self::ApplicationDefined(packet) => packet.encode(dst),
            Self::Unknown(packet) => packet.encode(dst),
        }
    }
}

/// Which variant of [`Packet`] a packet type reads as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    SenderReport,
    ReceiverReport,
    SourceDescription,
    Goodbye,
    ApplicationDefined,
    Unknown,
}

impl Kind {
    fn of(packet_type: PacketType) -> Self {
        match packet_type {
            PacketType::SENDER_REPORT => Self::SenderReport,
            PacketType::RECEIVER_REPORT => Self::ReceiverReport,
            PacketType::SOURCE_DESCRIPTION => Self::SourceDescription,
            PacketType::GOODBYE => Self::Goodbye,
            PacketType::APPLICATION_DEFINED => Self::ApplicationDefined,
            _ => Self::Unknown,
        }
    }
}

/// The type of an RTCP packet, which tells how to read the rest of it.
///
/// packet type, RFC 3550 §6.4.1
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketType(u8);

impl PacketType {
    /// A sender report: 200.
    #[doc(alias = "SR")]
    pub const SENDER_REPORT: Self = Self(200);
    /// A receiver report: 201.
    #[doc(alias = "RR")]
    pub const RECEIVER_REPORT: Self = Self(201);
    /// A source description: 202.
    #[doc(alias = "SDES")]
    pub const SOURCE_DESCRIPTION: Self = Self(202);
    /// A goodbye: 203.
    #[doc(alias = "BYE")]
    pub const GOODBYE: Self = Self(203);
    /// An application-defined packet: 204.
    #[doc(alias = "APP")]
    pub const APPLICATION_DEFINED: Self = Self(204);

    /// The packet type as it is on the wire.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for PacketType {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

/// An RTCP packet of a type this crate has no type for, kept as its packet
/// type, its count, and the octets after its RTCP header without padding.
///
/// A packet of a type the crate has a type for, such as
/// [`PacketType::SENDER_REPORT`], does not encode as one. A packet read with
/// [`Packet::decode`] may not encode either: padding whose length is not a
/// multiple of four is accepted on reading, and leaves contents whose length
/// is not a multiple of four, which [`Unknown::encode`] refuses.
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 §6.1 fixes the RTCP header the fields hold, and callers build one with a struct literal"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Unknown<'a> {
    /// The packet type.
    #[doc(alias = "PT")]
    pub packet_type: PacketType,
    /// The 5 bits after the padding bit, whose meaning the packet type gives;
    /// only 0 to 31 encodes.
    pub count: u8,
    /// The octets after the RTCP header, without padding. Only a multiple
    /// of four octets encodes.
    pub contents: &'a [u8],
}

impl Unknown<'_> {
    /// The octets the packet takes when it is encoded, its RTCP header included.
    ///
    /// It is the length the encoding would have even when
    /// [`Unknown::encode`] refuses the packet.
    pub fn encoded_len(&self) -> usize {
        header::LEN.saturating_add(self.contents.len())
    }

    /// Writes the packet, its RTCP header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// The RTCP header has version 2 and the padding bit clear.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::KnownPacketType`]: the packet type is one this crate
    ///   has a type for.
    /// - [`EncodeError::CountOutOfRange`]: the count exceeds 31.
    /// - [`EncodeError::ContentsMisaligned`]: the contents are not a multiple
    ///   of four octets.
    /// - [`EncodeError::PacketTooLong`]: the packet is too long for the length
    ///   field.
    /// - [`EncodeError::BufferTooSmall`]: `dst` is shorter than
    ///   [`Unknown::encoded_len`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        if Kind::of(self.packet_type) != Kind::Unknown {
            return Err(EncodeError::KnownPacketType {
                packet_type: self.packet_type,
            });
        }
        if self.count > header::MAX_COUNT {
            return Err(EncodeError::CountOutOfRange { count: self.count });
        }
        if self.contents.len() % header::WORD_LEN != 0 {
            return Err(EncodeError::ContentsMisaligned {
                length: self.contents.len(),
            });
        }
        let header = Header {
            packet_type: self.packet_type,
            count: self.count,
        };
        header::encode(
            dst,
            header,
            self.encoded_len(),
            self.contents.iter().copied(),
        )
    }
}

impl fmt::Debug for Unknown<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Unknown")
            .field("packet_type", &self.packet_type)
            .field("count", &self.count)
            .field("contents_len", &self.contents.len())
            .finish()
    }
}

/// A wallclock time, in seconds since 1900 in the upper 32 bits and the
/// fraction of a second in the lower 32.
///
/// NTP timestamp, RFC 3550 §4
#[doc(alias = "NTP timestamp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtpTimestamp(u64);

impl NtpTimestamp {
    /// The timestamp as it is on the wire.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for NtpTimestamp {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

/// Text an RTCP packet carries, kept as the octets received.
///
/// RFC 3550 §6.5 has text in UTF-8; reading does not check that, and
/// [`Text::to_str`] does. Encoding refuses text that is not UTF-8, so text
/// that was read may not encode.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Text<'a>(&'a [u8]);

impl<'a> Text<'a> {
    /// The text as a string, when it is UTF-8.
    ///
    /// # Errors
    ///
    /// The error tells where the octets stop being UTF-8.
    pub fn to_str(self) -> Result<&'a str, Utf8Error> {
        core::str::from_utf8(self.0)
    }

    /// The octets of the text, as they were received.
    pub fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Checks the text against what its 8-bit length and RFC 3550 §6.5 allow.
    fn check(self) -> Result<(), EncodeError> {
        self.check_len()?;
        self.to_str().map_err(|error| EncodeError::TextNotUtf8 {
            valid_up_to: error.valid_up_to(),
        })?;
        Ok(())
    }

    /// Checks the text against what its 8-bit length allows.
    fn check_len(self) -> Result<(), EncodeError> {
        if self.0.len() > usize::from(u8::MAX) {
            return Err(EncodeError::TextTooLong {
                length: self.0.len(),
            });
        }
        Ok(())
    }

    /// The octets of the text when it is encoded: its length, then the text.
    fn encoded_len(self) -> usize {
        self.0.len().saturating_add(1)
    }

    /// The octets of the text after its length, when it is encoded: the
    /// length, then the text.
    fn octets(self) -> impl Iterator<Item = u8> + 'a {
        // `encode` checked the length with `check` before, so the
        // fallback is never taken.
        let length = u8::try_from(self.0.len()).unwrap_or(u8::MAX);
        core::iter::once(length).chain(self.0.iter().copied())
    }
}

impl<'a> From<&'a str> for Text<'a> {
    fn from(text: &'a str) -> Self {
        Self(text.as_bytes())
    }
}

impl<'a> From<&'a [u8]> for Text<'a> {
    fn from(octets: &'a [u8]) -> Self {
        Self(octets)
    }
}

impl fmt::Debug for Text<'_> {
    /// Prints the text as a string literal: what is UTF-8 as characters, and
    /// every other octet as `\xNN`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("\"")?;
        for chunk in self.0.utf8_chunks() {
            for character in chunk.valid().chars() {
                // Why not `escape_debug` on every character: it escapes `'`,
                // which a string literal holds as it is.
                if character == '\'' {
                    formatter.write_str("'")?;
                } else {
                    write!(formatter, "{}", character.escape_debug())?;
                }
            }
            for octet in chunk.invalid() {
                write!(formatter, "\\x{octet:02x}")?;
            }
        }
        formatter.write_str("\"")
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::packet::{Ssrc, Timestamp};

    // Sent by FFmpeg; see tests/fixtures/ffmpeg/README.md.
    const FFMPEG: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0002.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0003.bin"),
    ];
    // Written and read by aiortc; see tests/fixtures/aiortc/README.md.
    const AIORTC: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/aiortc/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0002.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0003.bin"),
    ];

    // Written and read by webrtc-rs; see tests/fixtures/webrtc-rs/README.md.
    const WEBRTC_RS: [&[u8]; 3] = [
        include_bytes!("../tests/fixtures/webrtc-rs/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/webrtc-rs/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/webrtc-rs/rtcp/0002.bin"),
    ];
    // Written and read by Pion; see tests/fixtures/pion/README.md.
    const PION: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/pion/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0002.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0003.bin"),
    ];
    // Written and read by aiortc; see tests/fixtures/aiortc/README.md.
    const AIORTC_SOURCE_DESCRIPTION: &[u8] =
        include_bytes!("../tests/fixtures/aiortc/rtcp/0004.bin");
    // Written by Pion from the values of `reports_written`; see
    // tests/fixtures/pion/README.md.
    const PION_REPORTS_WRITTEN: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/pion/rtcp/0004.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0005.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0006.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0007.bin"),
    ];
    // Written by aiortc from the first two values of `reports_written`,
    // which are all it can write; see tests/fixtures/aiortc/README.md.
    const AIORTC_REPORTS_WRITTEN: [&[u8]; 2] = [
        include_bytes!("../tests/fixtures/aiortc/rtcp/0005.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0006.bin"),
    ];
    // Written by Pion from the values webrtc-rs wrote into `WEBRTC_RS`; see
    // tests/fixtures/pion/README.md.
    const PION_AS_WEBRTC_RS: [&[u8]; 3] = [
        include_bytes!("../tests/fixtures/pion/rtcp/0008.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0009.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0010.bin"),
    ];
    // Written by Pion from the values of `values_written`; see
    // tests/fixtures/pion/README.md.
    const PION_VALUES_WRITTEN: [&[u8]; 5] = [
        include_bytes!("../tests/fixtures/pion/rtcp/0011.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0012.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0013.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0014.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0015.bin"),
    ];

    fn read(bytes: &[u8]) -> Vec<Result<Packet<'_>, Error>> {
        CompoundPacket::new(bytes).iter().collect()
    }

    /// Encodes each packet into a buffer of its encoded length, and returns
    /// that length with the octets written.
    fn encode_with_len(packet: &Packet<'_>) -> (usize, Result<Vec<u8>, EncodeError>) {
        // Why not a buffer of null octets: an octet `encode` leaves unwritten
        // would then pass for the null octets that end a chunk or pad a
        // reason for leaving.
        let mut dst = vec![0xff; packet.encoded_len()];
        let encoded_len = dst.len();
        let encoded = packet.encode(&mut dst).map(|written| {
            dst.truncate(written);
            dst
        });
        (encoded_len, encoded)
    }

    /// The octets of the packets encoded one after another.
    fn encode(packets: &[Packet<'_>]) -> Result<Vec<u8>, EncodeError> {
        let mut octets = Vec::new();
        for packet in packets {
            let (_, encoded) = encode_with_len(packet);
            octets.extend(encoded?);
        }
        Ok(octets)
    }

    /// The packets the bytes read as; the test fails on an error.
    fn packets(bytes: &[u8]) -> Vec<Packet<'_>> {
        read(bytes).into_iter().map(Result::unwrap).collect()
    }

    fn sender_report<'a>(
        ssrc: u32,
        (ntp_timestamp, rtp_timestamp, sender_packet_count, sender_octet_count): (
            u64,
            u32,
            u32,
            u32,
        ),
        report_blocks: Vec<ReceptionReportBlock>,
        profile_specific_extensions: &'a [u8],
    ) -> Packet<'a> {
        Packet::SenderReport(SenderReport {
            ssrc: Ssrc::from(ssrc),
            ntp_timestamp: NtpTimestamp::from(ntp_timestamp),
            rtp_timestamp: Timestamp::from(rtp_timestamp),
            sender_packet_count,
            sender_octet_count,
            report_blocks,
            profile_specific_extensions,
        })
    }

    fn receiver_report(
        ssrc: u32,
        report_blocks: Vec<ReceptionReportBlock>,
        profile_specific_extensions: &[u8],
    ) -> Packet<'_> {
        Packet::ReceiverReport(ReceiverReport {
            ssrc: Ssrc::from(ssrc),
            report_blocks,
            profile_specific_extensions,
        })
    }

    /// A report block of the SSRC, the fraction lost, the cumulative number of
    /// packets lost, the extended highest sequence number received, the
    /// interarrival jitter, the last SR timestamp and the delay since last SR.
    fn block(
        (ssrc, fraction_lost, cumulative_number_of_packets_lost): (u32, u8, i32),
        extended_highest_sequence_number_received: u32,
        interarrival_jitter: u32,
        last_sr_timestamp: u32,
        delay_since_last_sr: u32,
    ) -> ReceptionReportBlock {
        ReceptionReportBlock {
            ssrc: Ssrc::from(ssrc),
            fraction_lost,
            cumulative_number_of_packets_lost,
            extended_highest_sequence_number_received,
            interarrival_jitter,
            last_sr_timestamp,
            delay_since_last_sr,
        }
    }

    fn unknown(packet_type: u8, count: u8, contents: &[u8]) -> Packet<'_> {
        Packet::Unknown(Unknown {
            packet_type: PacketType::from(packet_type),
            count,
            contents,
        })
    }

    /// A chunk of the SSRC or CSRC and the items of the item types and texts.
    fn chunk<'a>(ssrc: u32, items: &[(u8, &'a [u8])]) -> Chunk<'a> {
        Chunk {
            ssrc: Ssrc::from(ssrc),
            items: items
                .iter()
                .map(|&(item_type, text)| Item {
                    item_type: ItemType::from(item_type),
                    text: Text::from(text),
                })
                .collect(),
        }
    }

    fn source_description(chunks: Vec<Chunk<'_>>) -> Packet<'_> {
        Packet::SourceDescription(SourceDescription { chunks })
    }

    fn goodbye(sources: Vec<u32>, reason_for_leaving: Option<&[u8]>) -> Packet<'_> {
        Packet::Goodbye(Goodbye {
            sources: sources.into_iter().map(Ssrc::from).collect(),
            reason_for_leaving: reason_for_leaving.map(Text::from),
        })
    }

    fn application_defined(
        subtype: u8,
        ssrc: u32,
        name: [u8; 4],
        application_dependent_data: &[u8],
    ) -> Packet<'_> {
        Packet::ApplicationDefined(ApplicationDefined {
            subtype,
            ssrc: Ssrc::from(ssrc),
            name,
            application_dependent_data,
        })
    }

    /// The packets Pion wrote into `PION_REPORTS_WRITTEN`, and aiortc the
    /// first two into `AIORTC_REPORTS_WRITTEN`, built from values without
    /// reading anything.
    fn reports_written() -> [Vec<Packet<'static>>; 4] {
        let thirty_one_blocks = (0..31_u8)
            .map(|index| {
                let index32 = u32::from(index);
                block(
                    (
                        0x0200_0000 | index32,
                        index.checked_mul(8).unwrap(),
                        i32::from(index)
                            .checked_mul(1000)
                            .and_then(|lost| lost.checked_sub(15000))
                            .unwrap(),
                    ),
                    0x0005_0000 | index32,
                    index32,
                    index32.checked_mul(0x1_0000).unwrap(),
                    index32,
                )
            })
            .collect();
        let sender_report_blocks = vec![
            block(
                (0x0a0b_0c0d, 128, -1),
                0x0003_0005,
                42,
                0x0da0_0123,
                0x0002_8000,
            ),
            block((0x8765_4321, 0, -8_388_608), 0, 0xffff_ffff, 0, 0),
            block(
                (0x1111_1111, 255, 8_388_607),
                0xffff_ffff,
                0,
                0xffff_ffff,
                0xffff_ffff,
            ),
        ];
        let sender_info = (0xeeb8_0da0_0123_4567, 0x8000_0001, 0xffff_ffff, 0x0102_0304);
        [
            vec![sender_report(
                0x1234_5678,
                sender_info,
                sender_report_blocks.clone(),
                &[],
            )],
            vec![receiver_report(0x0a0b_0c0d, thirty_one_blocks, &[])],
            vec![sender_report(
                0x1234_5678,
                sender_info,
                sender_report_blocks,
                &[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
            )],
            vec![
                receiver_report(0x0a0b_0c0d, vec![], &[]),
                unknown(210, 7, &[1, 2, 3, 4, 5, 6, 7, 8]),
            ],
        ]
    }

    /// The packets Pion wrote into `PION_VALUES_WRITTEN`, built from values
    /// without reading anything: source descriptions, goodbyes, a receiver
    /// report with profile-specific extensions, and private extensions.
    fn values_written() -> [Vec<Packet<'static>>; 5] {
        let thirty_one_chunks = (0_u32..)
            .take(31)
            .map(|index| {
                let name = format!("source-{index:02}").leak();
                chunk(0x0300_0000 | index, &[(1, name.as_bytes())])
            })
            .collect();
        let thirty_one_sources = (0..31).map(|index| 0x0400_0000 | index).collect();
        let long_prefix = [&[0x80][..], &[b'p'; 128], b"value"].concat().leak();
        [
            vec![source_description(vec![
                chunk(1, &[]),
                chunk(2, &[(1, b"")]),
                chunk(3, &[(1, b"a")]),
                chunk(4, &[(1, b"ab")]),
                chunk(5, &[(1, b"abc")]),
                chunk(
                    6,
                    &[
                        (2, "Tōkyō 東京".as_bytes()),
                        (4, b"+81 3 0000 0000"),
                        (5, b"Tokyo"),
                        (8, b"\x03abcxyz"),
                        (9, b"unregistered"),
                    ],
                ),
                chunk(7, &[(6, &[b'x'; 255])]),
            ])],
            vec![source_description(thirty_one_chunks)],
            vec![
                goodbye(vec![], None),
                goodbye(vec![1], Some(b"a")),
                goodbye(vec![2], Some(b"ab")),
                goodbye(vec![3], Some(b"abc")),
                goodbye(vec![4], Some(b"abcd")),
                goodbye(vec![5], Some("さようなら".as_bytes())),
                goodbye(thirty_one_sources, Some(&[b'y'; 255])),
            ],
            vec![receiver_report(
                0x0a0b_0c0d,
                vec![block(
                    (0x1234_5678, 64, -2),
                    0x0001_0203,
                    99,
                    0x0da0_0123,
                    0x0001_0000,
                )],
                &[
                    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb,
                ],
            )],
            vec![source_description(vec![chunk(
                8,
                &[
                    (8, long_prefix),
                    (8, b"\x00"),
                    (8, "\x03abcvalue ü".as_bytes()),
                ],
            )])],
        ]
    }

    /// The application-defined packets Pion wrote into `PION`, built from
    /// values without reading anything, whose data is a multiple of four
    /// octets.
    fn application_defined_written() -> [Vec<Packet<'static>>; 2] {
        [
            vec![application_defined(
                0,
                0x0a0b_0c0d,
                *b"name",
                &[0xde, 0xad, 0xbe, 0xef],
            )],
            vec![application_defined(31, 0x8765_4321, *b"abcd", &[])],
        ]
    }

    /// The text webrtc-rs wrote into a note: 255 octets of the alphabet over
    /// and over.
    fn long_note() -> Vec<u8> {
        (b'a'..=b'z').cycle().take(255).collect()
    }

    /// The packets webrtc-rs wrote into `WEBRTC_RS`, as it read them.
    fn webrtc_rs_values(long_note: &[u8]) -> [Vec<Packet<'_>>; 3] {
        let empty_receiver_report = || receiver_report(0x0a0b_0c0d, vec![], &[]);
        [
            vec![
                empty_receiver_report(),
                source_description(vec![
                    chunk(
                        0x0a0b_0c0d,
                        &[
                            (1, b"receiver@example.test"),
                            (2, b"Receiver"),
                            (6, b"webrtc-rs rtcp"),
                        ],
                    ),
                    chunk(0x1234_5678, &[(1, b"a")]),
                    chunk(0x8765_4321, &[(7, long_note), (3, b"")]),
                ]),
            ],
            vec![
                empty_receiver_report(),
                goodbye(vec![0x0a0b_0c0d, 0x1234_5678], Some(b"camera malfunction")),
            ],
            vec![
                empty_receiver_report(),
                goodbye(vec![0x0a0b_0c0d], Some(b"bye")),
            ],
        ]
    }

    #[test]
    fn sender_reports_from_ffmpeg_read_as_aiortc_and_tcpdump_read_them() {
        // The sender info as aiortc read it, and the CNAME given to FFmpeg.
        let sender_infos = [
            (0xeeb8_0d92_d8d4_fdf3, 0xe628_b345, 0, 0),
            (0xeeb8_0d97_d999_9999, 0xe629_4f9d, 41, 41984),
            (0xeeb8_0d9c_f851_eb85, 0xe629_ef9d, 83, 84992),
            (0xeeb8_0d9e_8189_374b, 0xe62a_1f9d, 94, 96000),
        ];
        let read: Vec<_> = FFMPEG.iter().map(|bytes| read(bytes)).collect();
        let expected: Vec<_> = FFMPEG
            .iter()
            .zip(sender_infos)
            .map(|(bytes, sender_info)| {
                let mut packets = vec![
                    Ok(sender_report(0x1234_5678, sender_info, vec![], &[])),
                    Ok(source_description(vec![chunk(
                        0x1234_5678,
                        &[(1, b"rtsparrow-test")],
                    )])),
                ];
                if bytes.len() == 64 {
                    packets.push(Ok(goodbye(vec![0x1234_5678], None)));
                }
                packets
            })
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn reports_from_aiortc_read_as_aiortc_and_tcpdump_read_them() {
        let [
            sender_report_bytes,
            receiver_report_bytes,
            empty_receiver_report,
            full_receiver_report,
        ] = AIORTC;
        let thirty_one_blocks: Vec<_> = (0..31_u8)
            .map(|index| {
                let index32 = u32::from(index);
                block(
                    (
                        0x0100_0000 | index32,
                        index,
                        i32::from(index).checked_sub(15).unwrap(),
                    ),
                    0x0002_0000 | index32,
                    index32.checked_mul(10).unwrap(),
                    index32.checked_mul(0x100).unwrap(),
                    index32.checked_mul(0x1_0000).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            [
                read(sender_report_bytes),
                read(receiver_report_bytes),
                read(empty_receiver_report),
                read(full_receiver_report),
            ],
            [
                vec![
                    Ok(sender_report(
                        0x1234_5678,
                        (0xeeb8_0d97_d999_9999, 0xe629_4f9d, 41, 41984),
                        vec![
                            block(
                                (0x0a0b_0c0d, 25, -3),
                                0x0001_ffff,
                                1234,
                                0x0d97_d999,
                                0x0001_8000
                            ),
                            block((0x8765_4321, 255, 8_388_607), 0xffff_ffff, 0, 0, 0),
                        ],
                        &[],
                    )),
                    Ok(source_description(vec![chunk(
                        0x1234_5678,
                        &[(1, b"rtsparrow-test")]
                    )])),
                    Ok(goodbye(vec![0x1234_5678], None)),
                ],
                vec![
                    Ok(receiver_report(
                        0x0a0b_0c0d,
                        vec![block(
                            (0x1234_5678, 0, -8_388_608),
                            0x0001_0064,
                            7,
                            0xb80d_97d9,
                            0x0001_0000
                        )],
                        &[],
                    )),
                    Ok(source_description(vec![chunk(
                        0x0a0b_0c0d,
                        &[(1, b"receiver")]
                    )])),
                ],
                vec![
                    Ok(receiver_report(0x0a0b_0c0d, vec![], &[])),
                    Ok(goodbye(vec![0x0a0b_0c0d], None)),
                ],
                vec![Ok(receiver_report(0x0a0b_0c0d, thirty_one_blocks, &[]))],
            ]
        );
    }

    #[test]
    fn packets_written_as_the_specification_has_them_encode_to_the_octets_they_were_read_from() {
        let [_, pion_aligned, pion_empty, _] = PION;
        let written: Vec<&[u8]> = FFMPEG
            .into_iter()
            .chain(AIORTC)
            .chain([AIORTC_SOURCE_DESCRIPTION, pion_aligned, pion_empty])
            .chain(PION_REPORTS_WRITTEN)
            .chain(PION_AS_WEBRTC_RS)
            .chain(PION_VALUES_WRITTEN)
            .collect();
        let encoded: Vec<_> = written
            .iter()
            .map(|bytes| encode(&packets(bytes)).unwrap())
            .collect();
        let found: Vec<_> = written.iter().map(|bytes| bytes.to_vec()).collect();
        assert_eq!((encoded.len(), encoded), (23, found));
    }

    #[test]
    fn non_null_octets_after_the_end_of_a_chunk_are_accepted_as_webrtc_rs_writes_them_and_encode_as_null_octets()
     {
        // webrtc-rs pads a chunk to a 32-bit boundary with the number of
        // padding octets in the last one, where RFC 3550 §6.5 asks for null
        // octets: here `00 02` after the end of the first chunk. Pion writes
        // null octets for the same values. See
        // tests/fixtures/webrtc-rs/README.md and tests/fixtures/pion/README.md.
        let long_note = long_note();
        let [several_chunks, _, goodbye_of_one] = WEBRTC_RS;
        let [pion_several_chunks, _, pion_goodbye_of_one] = PION_AS_WEBRTC_RS;
        let [expected_several_chunks, _, expected_goodbye_of_one] = webrtc_rs_values(&long_note);
        assert_eq!(
            [
                (packets(several_chunks), encode(&packets(several_chunks))),
                (packets(goodbye_of_one), encode(&packets(goodbye_of_one))),
            ],
            [
                (expected_several_chunks, Ok(pion_several_chunks.to_vec())),
                (expected_goodbye_of_one, Ok(pion_goodbye_of_one.to_vec())),
            ]
        );
    }

    #[test]
    fn a_padding_length_not_a_multiple_of_four_is_accepted_as_webrtc_rs_and_pion_write_it() {
        // webrtc-rs pads the reason for leaving of a goodbye with the padding
        // of the RTCP header: here a padding length of 1 after a reason of 18
        // octets. Pion writes null octets after the reason for the same
        // values. See tests/fixtures/webrtc-rs/README.md.
        let [_, webrtc_rs_goodbye, _] = WEBRTC_RS;
        let [_, pion_goodbye, _] = PION_AS_WEBRTC_RS;
        // Pion pads the data of an application-defined packet the same way,
        // every padding octet holding the padding length: here 2 and 3. RFC
        // 3550 §6.7 has data of a multiple of 32 bits, so the data read do not
        // encode. See tests/fixtures/pion/README.md.
        let [two_padding_octets, _, _, three_padding_octets] = PION;
        let read = [webrtc_rs_goodbye, two_padding_octets, three_padding_octets].map(packets);
        let encoded = read.clone().map(|packets| encode(&packets));
        assert_eq!(
            (read, encoded),
            (
                [
                    vec![
                        receiver_report(0x0a0b_0c0d, vec![], &[]),
                        goodbye(vec![0x0a0b_0c0d, 0x1234_5678], Some(b"camera malfunction")),
                    ],
                    vec![application_defined(5, 0x1234_5678, *b"TEST", b"hi")],
                    vec![application_defined(1, 0x0102_0304, *b"pion", b"three")],
                ],
                [
                    Ok(pion_goodbye.to_vec()),
                    Err(EncodeError::ApplicationDependentDataMisaligned { length: 2 }),
                    Err(EncodeError::ApplicationDependentDataMisaligned { length: 5 }),
                ]
            )
        );
    }

    #[test]
    fn packets_built_from_values_encode_to_the_octets_pion_and_aiortc_write_for_them() {
        let encoded = |values: &[Vec<Packet<'_>>]| -> Vec<_> {
            values.iter().map(|packets| encode(packets)).collect()
        };
        let written =
            |bytes: &[&[u8]]| -> Vec<_> { bytes.iter().map(|bytes| Ok(bytes.to_vec())).collect() };
        let reports = encoded(&reports_written());
        let (for_aiortc, _) = reports.split_at(AIORTC_REPORTS_WRITTEN.len());
        let [_, pion_aligned, pion_empty, _] = PION;
        assert_eq!(
            [
                reports.as_slice(),
                for_aiortc,
                &encoded(&values_written()),
                &encoded(&application_defined_written()),
            ],
            [
                written(&PION_REPORTS_WRITTEN).as_slice(),
                &written(&AIORTC_REPORTS_WRITTEN),
                &written(&PION_VALUES_WRITTEN),
                &written(&[pion_aligned, pion_empty]),
            ]
        );
    }

    #[test]
    fn packets_pion_wrote_read_as_the_values_it_wrote() {
        let read: Vec<_> = PION_REPORTS_WRITTEN
            .into_iter()
            .chain(PION_VALUES_WRITTEN)
            .map(packets)
            .collect();
        let expected: Vec<_> = reports_written()
            .into_iter()
            .chain(values_written())
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn encode_writes_as_many_octets_as_encoded_len_gives() {
        let long_note = long_note();
        let packets: Vec<_> = reports_written()
            .into_iter()
            .chain(values_written())
            .chain(webrtc_rs_values(&long_note))
            .chain(application_defined_written())
            .flatten()
            .collect();
        let lengths: Vec<_> = packets
            .iter()
            .map(|packet| {
                let (encoded_len, encoded) = encode_with_len(packet);
                (encoded_len, encoded.map(|octets| octets.len()))
            })
            .collect();
        let expected: Vec<_> = lengths
            .iter()
            .map(|&(encoded_len, _)| (encoded_len, Ok(encoded_len)))
            .collect();
        assert_eq!(lengths, expected);
    }

    #[test]
    fn decode_returns_the_first_packet_and_the_octets_after_it() {
        let [_, receiver_report_bytes, _, _] = AIORTC;
        let (_, source_description_bytes) = receiver_report_bytes.split_at(32);
        assert_eq!(
            Packet::decode(receiver_report_bytes),
            Ok((
                Packet::ReceiverReport(ReceiverReport {
                    ssrc: Ssrc::from(0x0a0b_0c0d),
                    report_blocks: vec![block(
                        (0x1234_5678, 0, -8_388_608),
                        0x0001_0064,
                        7,
                        0xb80d_97d9,
                        0x0001_0000
                    )],
                    profile_specific_extensions: &[],
                }),
                source_description_bytes
            ))
        );
    }

    #[test]
    fn values_a_packet_cannot_carry_do_not_encode() {
        let lost = |cumulative_number_of_packets_lost| {
            block((1, 0, cumulative_number_of_packets_lost), 0, 0, 0, 0)
        };
        let sender_info = (0, 0, 0, 0);
        let longest = vec![0_u8; 0xffff * 4];
        let too_long = vec![0_u8; 0x1_0000 * 4];
        let long_text = [b'x'; 256];
        let cases = [
            sender_report(1, sender_info, vec![lost(0); 32], &[]),
            receiver_report(1, vec![lost(0); 32], &[]),
            receiver_report(1, vec![lost(0), lost(8_388_608)], &[]),
            receiver_report(1, vec![lost(-8_388_609)], &[]),
            sender_report(1, sender_info, vec![], &[0, 0, 0, 0, 0]),
            receiver_report(1, vec![], &[0, 0, 0]),
            receiver_report(1, vec![], &too_long),
            unknown(205, 32, &[]),
            unknown(205, 0, &[0, 0]),
            unknown(205, 0, &too_long),
            source_description(vec![chunk(1, &[]); 32]),
            source_description(vec![chunk(1, &[(1, b"a")]), chunk(2, &[(0, b"")])]),
            source_description(vec![chunk(1, &[(1, &long_text)])]),
            source_description(vec![chunk(1, &[(1, b"Tok\xf6")])]),
            goodbye(vec![1; 32], None),
            goodbye(vec![1], Some(&long_text)),
            goodbye(vec![1], Some(b"\xff")),
            application_defined(32, 1, *b"name", &[]),
            application_defined(0, 1, *b"name", &[1, 2, 3]),
            application_defined(0, 1, *b"name", &too_long),
        ];
        let encoded: Vec<_> = cases
            .iter()
            .map(|packet| packet.encode(&mut vec![0; packet.encoded_len()]).err())
            .collect();
        assert_eq!(
            encoded,
            [
                EncodeError::TooManyReportBlocks { count: 32 },
                EncodeError::TooManyReportBlocks { count: 32 },
                EncodeError::CumulativeNumberOfPacketsLostOutOfRange {
                    cumulative_number_of_packets_lost: 8_388_608,
                },
                EncodeError::CumulativeNumberOfPacketsLostOutOfRange {
                    cumulative_number_of_packets_lost: -8_388_609,
                },
                EncodeError::ProfileSpecificExtensionsMisaligned { length: 5 },
                EncodeError::ProfileSpecificExtensionsMisaligned { length: 3 },
                EncodeError::PacketTooLong {
                    length: 0x1_0000 * 4 + 8,
                },
                EncodeError::CountOutOfRange { count: 32 },
                EncodeError::ContentsMisaligned { length: 2 },
                EncodeError::PacketTooLong {
                    length: 0x1_0000 * 4 + 4,
                },
                EncodeError::TooManyChunks { count: 32 },
                EncodeError::ItemTypeZero {
                    ssrc: Ssrc::from(2),
                },
                EncodeError::TextTooLong { length: 256 },
                EncodeError::TextNotUtf8 { valid_up_to: 3 },
                EncodeError::TooManySources { count: 32 },
                EncodeError::TextTooLong { length: 256 },
                EncodeError::TextNotUtf8 { valid_up_to: 0 },
                EncodeError::SubtypeOutOfRange { subtype: 32 },
                EncodeError::ApplicationDependentDataMisaligned { length: 3 },
                EncodeError::PacketTooLong {
                    length: 0x1_0000 * 4 + 12,
                },
            ]
            .map(Some)
        );
        // The longest packet the length field can give: 65535 words after the
        // header.
        let encoded = encode(&[unknown(205, 31, &longest)]).unwrap();
        assert_eq!(
            (encoded.len(), encoded.first_chunk::<4>()),
            (0x1_0000 * 4, Some(&[0x9f, 205, 0xff, 0xff]))
        );
    }

    #[test]
    fn a_private_extension_encodes_only_with_its_prefix_within_its_text_and_both_strings_utf8() {
        let private_extension = |text| source_description(vec![chunk(1, &[(8, text)])]);
        let cases: [&[u8]; 5] = [
            b"",
            &[3, b'a'],
            &[1, 0xff, b'v'],
            &[1, b'p', b'v', 0xff],
            &[0x80, 0xff],
        ];
        let encoded: Vec<_> = cases
            .map(private_extension)
            .iter()
            .map(|packet| encode(core::slice::from_ref(packet)).err())
            .collect();
        assert_eq!(
            encoded,
            [
                EncodeError::PrefixLengthMissing,
                EncodeError::PrefixOverrun {
                    prefix_length: 3,
                    remaining: 1,
                },
                EncodeError::TextNotUtf8 { valid_up_to: 1 },
                EncodeError::TextNotUtf8 { valid_up_to: 3 },
                EncodeError::PrefixOverrun {
                    prefix_length: 0x80,
                    remaining: 1,
                },
            ]
            .map(Some)
        );
    }

    #[test]
    fn a_packet_does_not_encode_into_a_buffer_shorter_than_its_encoded_len() {
        let packets = [
            receiver_report(1, vec![], &[]),
            unknown(205, 0, &[0; 4]),
            source_description(vec![chunk(1, &[])]),
            goodbye(vec![1], None),
            application_defined(0, 1, *b"name", &[]),
        ];
        let encoded: Vec<_> = packets
            .iter()
            .map(|packet| {
                let encoded_len = packet.encoded_len();
                let too_small = encoded_len.checked_sub(1).unwrap();
                (
                    packet.encode(&mut vec![0; too_small]),
                    packet.encode(&mut vec![0; encoded_len.checked_add(1).unwrap()]),
                )
            })
            .collect();
        let expected: Vec<_> = [8, 8, 12, 8, 12]
            .into_iter()
            .map(|required| {
                (
                    Err(EncodeError::BufferTooSmall {
                        required,
                        available: required.checked_sub(1).unwrap(),
                    }),
                    Ok(required),
                )
            })
            .collect();
        assert_eq!(encoded, expected);
    }

    #[test]
    fn an_unknown_packet_of_a_packet_type_this_crate_has_a_type_for_does_not_encode() {
        let encoded: Vec<_> = [200, 201, 202, 203, 204, 205]
            .into_iter()
            .map(|packet_type| encode(&[unknown(packet_type, 1, &[])]))
            .collect();
        let known = |packet_type| {
            Err(EncodeError::KnownPacketType {
                packet_type: PacketType::from(packet_type),
            })
        };
        assert_eq!(
            encoded,
            [
                known(200),
                known(201),
                known(202),
                known(203),
                known(204),
                Ok(vec![0x81, 205, 0, 0]),
            ]
        );
    }

    #[test]
    fn a_padding_length_not_a_multiple_of_four_leaves_octets_of_a_report_or_unknown_packet_that_do_not_encode()
     {
        let receiver_report_bytes = [0xa0, 201, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1];
        let unknown_bytes = [0xa5, 205, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3];
        let read = [packets(&receiver_report_bytes), packets(&unknown_bytes)];
        let encoded = read.clone().map(|packets| encode(&packets));
        assert_eq!(
            (read, encoded),
            (
                [
                    vec![receiver_report(1, vec![], &[0, 0, 0])],
                    vec![unknown(205, 5, &[0, 0, 0, 1, 0])],
                ],
                [
                    Err(EncodeError::ProfileSpecificExtensionsMisaligned { length: 3 }),
                    Err(EncodeError::ContentsMisaligned { length: 5 }),
                ]
            )
        );
    }

    #[test]
    fn padding_is_not_part_of_a_report_or_an_unknown_packet_and_is_not_encoded() {
        let receiver_report_bytes = [0xa0, 201, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4];
        let unknown_bytes = [0xa5, 205, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4];
        let read = [packets(&receiver_report_bytes), packets(&unknown_bytes)];
        let encoded = read.clone().map(|packets| encode(&packets));
        assert_eq!(
            (read, encoded),
            (
                [
                    vec![receiver_report(1, vec![], &[])],
                    vec![unknown(205, 5, &[0, 0, 0, 1])],
                ],
                [
                    Ok(vec![0x80, 201, 0, 1, 0, 0, 0, 1]),
                    Ok(vec![0x85, 205, 0, 1, 0, 0, 0, 1]),
                ]
            )
        );
    }

    #[test]
    fn a_chunk_with_no_item_from_aiortc_reads_as_a_chunk_with_no_items() {
        assert_eq!(
            read(AIORTC_SOURCE_DESCRIPTION),
            vec![
                Ok(receiver_report(0x0a0b_0c0d, vec![], &[])),
                Ok(source_description(vec![
                    chunk(
                        0x0a0b_0c0d,
                        &[
                            (1, b"aiortc@example.test"),
                            (5, b"Tokyo"),
                            (8, b"\x03abcxyz"),
                        ]
                    ),
                    chunk(0x1111_1111, &[]),
                    chunk(0x2222_2222, &[(1, b"ab")]),
                ])),
                Ok(goodbye(vec![0x0a0b_0c0d, 0x1111_1111, 0x2222_2222], None)),
            ]
        );
    }

    #[test]
    fn application_defined_packets_from_pion_read_as_pion_reads_them() {
        let [_, aligned, empty, _] = PION;
        assert_eq!(
            [read(aligned), read(empty)],
            [
                vec![Ok(application_defined(
                    0,
                    0x0a0b_0c0d,
                    *b"name",
                    &[0xde, 0xad, 0xbe, 0xef]
                ))],
                vec![Ok(application_defined(31, 0x8765_4321, *b"abcd", &[]))],
            ]
        );
    }

    #[test]
    fn a_goodbye_may_have_no_source_and_no_reason_or_an_empty_reason() {
        let no_source = [0x80, 203, 0, 0];
        let empty_reason = [0x81, 203, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(
            [read(&no_source), read(&empty_reason)],
            [
                vec![Ok(goodbye(vec![], None))],
                vec![Ok(goodbye(vec![1], Some(b"")))],
            ]
        );
    }

    #[test]
    fn an_empty_reason_for_leaving_encodes_as_its_length_of_zero_padded_with_null_octets() {
        // No independent writer on hand writes an empty reason: Pion and
        // webrtc-rs write none in its place, and aiortc writes no reason. Pion
        // and webrtc-rs read these octets as one source and an empty reason;
        // see tests/fixtures/encode/README.md.
        let packet = goodbye(vec![0x0a0b_0c0d], Some(b""));
        let encoded = encode(core::slice::from_ref(&packet)).unwrap();
        assert_eq!((packets(&encoded), encoded.len()), (vec![packet], 12));
    }

    #[test]
    fn the_octets_after_the_report_blocks_are_profile_specific_extensions() {
        let sender_report_bytes = [
            0x81, 200, 0, 13, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0,
            6, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 11, 0, 0, 0, 12, 0xe0,
            0xe1, 0xe2, 0xe3,
        ];
        let receiver_report_bytes = [
            0x80, 201, 0, 3, 0, 0, 0, 1, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        ];
        assert_eq!(
            [read(&sender_report_bytes), read(&receiver_report_bytes)],
            [
                vec![Ok(sender_report(
                    1,
                    (0x0000_0002_0000_0003, 4, 5, 6),
                    vec![block((7, 0, 8), 9, 10, 11, 12)],
                    &[0xe0, 0xe1, 0xe2, 0xe3],
                ))],
                vec![Ok(receiver_report(
                    1,
                    vec![],
                    &[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
                ))],
            ]
        );
    }

    #[test]
    fn text_that_is_not_utf8_is_read_as_found_and_does_not_encode() {
        let bytes = [
            0x81, 202, 0, 4, 0, 0, 0, 1, 1, 4, b'T', b'o', b'k', 0xf6, 2, 1, b'x', 0, 0, 0, //
            0x81, 203, 0, 2, 0, 0, 0, 1, 2, 0xff, b'!', 0,
        ];
        let read = packets(&bytes);
        let encoded: Vec<_> = read
            .iter()
            .map(|packet| encode(core::slice::from_ref(packet)))
            .collect();
        let texts: Vec<_> = [&b"Tok\xf6"[..], b"x", b"\xff!"]
            .map(|text| {
                Text::from(text)
                    .to_str()
                    .map_err(|error| error.valid_up_to())
            })
            .to_vec();
        assert_eq!(
            (read, encoded, texts),
            (
                vec![
                    source_description(vec![chunk(1, &[(1, b"Tok\xf6"), (2, b"x")])]),
                    goodbye(vec![1], Some(b"\xff!")),
                ],
                vec![
                    Err(EncodeError::TextNotUtf8 { valid_up_to: 3 }),
                    Err(EncodeError::TextNotUtf8 { valid_up_to: 0 }),
                ],
                vec![Err(3), Ok("x"), Err(0)],
            )
        );
    }

    #[test]
    fn text_debugs_as_a_string_with_octets_that_are_not_utf8_escaped() {
        let text = Text::from(&b"Tok\xc3\xb6 \"it's\"\n\xff"[..]);
        assert_eq!(format!("{text:?}"), r#""Tokö \"it's\"\n\xff""#);
    }

    #[test]
    fn an_application_defined_packet_debugs_its_name_as_text_and_the_length_of_its_data() {
        let [_, aligned, _, _] = PION;
        let [packet] = <[Packet<'_>; 1]>::try_from(packets(aligned)).unwrap();
        assert_eq!(
            format!("{packet:?}"),
            r#"ApplicationDefined(ApplicationDefined { subtype: 0, ssrc: Ssrc(168496141), name: "name", application_dependent_data_len: 4 })"#
        );
    }

    #[test]
    fn no_bytes_hold_no_packet() {
        assert_eq!(read(&[]), vec![]);
    }

    #[test]
    fn the_packets_before_a_malformed_one_come_first_then_its_error_ends_the_iteration() {
        let empty_receiver_report = [0x80, 201, 0, 1, 0, 0, 0, 1];
        let followed_by = |rest: &[u8]| [empty_receiver_report.as_slice(), rest].concat();
        let first = Ok(receiver_report(1, vec![], &[]));
        let cases = [
            followed_by(&[
                0x80, 200, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
            ]),
            followed_by(&[0x81, 201, 0, 1, 0, 0, 0, 1]),
            followed_by(&[0x82, 203, 0, 1, 0, 0, 0, 1]),
            followed_by(&[0x81, 203, 0, 2, 0, 0, 0, 1, 5, b'a', b'b', b'c']),
            followed_by(&[0x81, 203, 0, 2, 0, 0, 0, 1, 1, b'a', 0, 9]),
            followed_by(&[0x81, 203, 0, 3, 0, 0, 0, 1, 1, b'a', 0, 0, 0, 0, 0, 0]),
            followed_by(&[0xa1, 203, 0, 2, 0, 0, 0, 1, 1, b'a', 0, 1]),
            followed_by(&[0x80, 204, 0, 1, 0, 0, 0, 1]),
            followed_by(&[0x81, 202, 0, 2, 0, 0, 0, 1, 1, 2, b'a', b'b']),
        ];
        let read: Vec<_> = cases.iter().map(|bytes| read(bytes)).collect();
        let errors = [
            Error::SenderReportTruncated {
                reception_report_count: 0,
                available: 20,
            },
            Error::ReceiverReportTruncated {
                reception_report_count: 1,
                available: 4,
            },
            Error::GoodbyeTruncated {
                source_count: 2,
                available: 4,
            },
            Error::ReasonForLeavingOverrun {
                length: 5,
                remaining: 3,
            },
            Error::NonNullPadding { octet: 9 },
            Error::ReasonForLeavingMisaligned { remaining: 6 },
            Error::ReasonForLeavingMisaligned { remaining: 1 },
            Error::ApplicationDefinedTruncated { available: 4 },
            Error::ChunkUnterminated {
                ssrc: Ssrc::from(1),
            },
        ];
        let expected: Vec<_> = errors
            .into_iter()
            .map(|error| vec![first.clone(), Err(error)])
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn nothing_follows_an_error() {
        let bytes = [0x40, 201, 0, 0, 0x80, 201, 0, 1, 0, 0, 0, 1];
        let compound_packet = CompoundPacket::new(&bytes);
        let mut iter = compound_packet.iter();
        assert_eq!(
            [iter.next(), iter.next()],
            [Some(Err(Error::UnsupportedVersion { version: 1 })), None]
        );
    }
}
