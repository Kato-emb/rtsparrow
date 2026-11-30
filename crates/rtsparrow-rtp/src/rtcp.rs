//! RTCP: reading the control packets of an RTP session from one datagram.

mod application_defined;
mod goodbye;
mod report;
mod source_description;

use core::fmt;

pub use application_defined::ApplicationDefined;
pub use goodbye::Goodbye;
pub use report::{ReceiverReport, ReceptionReportBlock, SenderReport};
pub use source_description::{Item, ItemType, SourceDescription};

use crate::packet::Ssrc;

/// The octets of the header every RTCP packet starts with.
const COMMON_HEADER_LEN: usize = 4;
/// The octets in one unit of the length field.
const WORD_LEN: usize = 4;
/// The only version this crate reads.
const VERSION: u8 = 2;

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

    /// Reads the RTCP packets in the order they appear, each found by its
    /// length field.
    ///
    /// The packets are of variable length, so each is checked as it is read:
    /// a packet that is not well-formed yields its error, and the iteration
    /// ends there; every later call returns `None`. The packets yielded
    /// before the error are well-formed and stay valid. The iteration ends
    /// without an error at the end of the bytes.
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
    ///
    /// The items of a source description are checked as
    /// [`SourceDescription::items`] reads them.
    pub fn iter(&self) -> impl Iterator<Item = Result<Packet<'a>, Error>> + 'a {
        let mut rest = Some(self.bytes);
        core::iter::from_fn(move || {
            let bytes = rest.take().filter(|bytes| !bytes.is_empty())?;
            match Packet::split_first(bytes) {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    /// A packet of a type this crate has no type for, kept as it is.
    Unrecognized(Unrecognized<'a>),
}

impl<'a> Packet<'a> {
    /// Reads the packet `bytes` starts with, and returns it with the octets
    /// after it.
    fn split_first(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (&header, after_header) =
            bytes
                .split_first_chunk::<COMMON_HEADER_LEN>()
                .ok_or(Error::HeaderTruncated {
                    remaining: bytes.len(),
                })?;
        let [first_octet, packet_type, length_high, length_low] = header;
        let version = first_octet >> 6;
        if version != VERSION {
            return Err(Error::UnsupportedVersion { version });
        }
        let has_padding = first_octet & 0x20 != 0;
        let count = first_octet & 0x1f;

        // The length field is the length of the packet in 32-bit words minus
        // one: the words after the four octets of the header.
        let length = u16::from_be_bytes([length_high, length_low]);
        let (contents, after) = usize::from(length)
            .checked_mul(WORD_LEN)
            .and_then(|len| after_header.split_at_checked(len))
            .ok_or(Error::PacketOverrun {
                length,
                remaining: after_header.len(),
            })?;
        let unpadded = if has_padding {
            // Empty contents come of a length of 0, so the last octet of the
            // packet is then the 0 of its length field: reading 0 here, the
            // padding length is refused as it would be there.
            let padding_length = contents.last().copied().unwrap_or_default();
            let invalid = Error::PaddingLength {
                padding_length,
                available: contents.len(),
            };
            // Why not refuse a padding length that is not a multiple of four,
            // as RFC 3550 §6.4.1 has it ("it will be a multiple of four"):
            // webrtc-rs pads the reason for leaving of a goodbye, and Pion
            // the data of an application-defined packet, with 1 to 3 octets
            // of it.
            if padding_length == 0 {
                return Err(invalid);
            }
            contents
                .len()
                .checked_sub(usize::from(padding_length))
                .and_then(|len| contents.get(..len))
                .ok_or(invalid)?
        } else {
            contents
        };

        let packet = match PacketType(packet_type) {
            PacketType::SENDER_REPORT => Self::SenderReport(SenderReport::parse(count, unpadded)?),
            PacketType::RECEIVER_REPORT => {
                Self::ReceiverReport(ReceiverReport::parse(count, unpadded)?)
            }
            PacketType::SOURCE_DESCRIPTION => {
                Self::SourceDescription(SourceDescription::new(count, unpadded))
            }
            PacketType::GOODBYE => Self::Goodbye(Goodbye::parse(count, unpadded)?),
            PacketType::APPLICATION_DEFINED => {
                Self::ApplicationDefined(ApplicationDefined::parse(count, unpadded)?)
            }
            _ => {
                // The header and the contents lie at the start of `bytes`, so
                // the split cannot fail and the fallback is never taken.
                let packet_len = COMMON_HEADER_LEN.saturating_add(contents.len());
                let (packet_bytes, _) = bytes.split_at_checked(packet_len).unwrap_or((bytes, &[]));
                Self::Unrecognized(Unrecognized {
                    packet_type: PacketType(packet_type),
                    count,
                    bytes: packet_bytes,
                })
            }
        };
        Ok((packet, after))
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

/// An RTCP packet of a type this crate has no type for, kept whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Unrecognized<'a> {
    packet_type: PacketType,
    count: u8,
    bytes: &'a [u8],
}

impl<'a> Unrecognized<'a> {
    /// The packet type.
    #[doc(alias = "PT")]
    pub fn packet_type(&self) -> PacketType {
        self.packet_type
    }

    /// The 5 bits after the padding bit, whose meaning the packet type gives.
    pub fn count(&self) -> u8 {
        self.count
    }

    /// All the octets of the packet, its header and any padding included.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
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

/// Why the bytes of a compound packet do not hold a well-formed RTCP packet
/// where one starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The bytes end within the four octets that start a packet.
    #[non_exhaustive]
    HeaderTruncated {
        /// The octets left where the packet starts.
        remaining: usize,
    },
    /// The version is not 2.
    #[non_exhaustive]
    UnsupportedVersion {
        /// The version found.
        version: u8,
    },
    /// The packet its length gives runs past the end of the bytes.
    #[non_exhaustive]
    PacketOverrun {
        /// The length found: the length of the packet in 32-bit words minus
        /// one.
        length: u16,
        /// The octets after the four that start the packet.
        remaining: usize,
    },
    /// The padding bit is set, and the padding length is zero or exceeds the
    /// octets after the header.
    #[non_exhaustive]
    PaddingLength {
        /// The padding length found, in the last octet of the packet.
        padding_length: u8,
        /// The octets of the packet after the four that start it.
        available: usize,
    },
    /// A sender report is shorter than its SSRC, its sender info and the
    /// report blocks its count gives.
    #[non_exhaustive]
    SenderReportTruncated {
        /// The reception report count found.
        reception_report_count: u8,
        /// The octets of the packet after the four that start it, without
        /// padding.
        available: usize,
    },
    /// A receiver report is shorter than its SSRC and the report blocks its
    /// count gives.
    #[non_exhaustive]
    ReceiverReportTruncated {
        /// The reception report count found.
        reception_report_count: u8,
        /// The octets of the packet after the four that start it, without
        /// padding.
        available: usize,
    },
    /// A source description ends before a chunk its source count gives, or
    /// within the SSRC or CSRC that starts it.
    #[non_exhaustive]
    ChunkTruncated {
        /// The octets left where the chunk starts.
        remaining: usize,
    },
    /// A source description ends after the item that ends a chunk, before the
    /// next 32-bit boundary.
    #[non_exhaustive]
    ChunkAlignmentTruncated {
        /// The octets after the item that ends the chunk.
        remaining: usize,
    },
    /// A chunk of a source description ends before the item that ends it.
    #[non_exhaustive]
    ChunkUnterminated {
        /// The SSRC or CSRC of the chunk.
        ssrc: Ssrc,
    },
    /// A source description ends after the type of an item, before its
    /// length.
    #[non_exhaustive]
    ItemHeaderTruncated {
        /// The item type found.
        item_type: ItemType,
    },
    /// The text an item's length gives runs past the end of the source
    /// description.
    #[non_exhaustive]
    ItemOverrun {
        /// The item type found.
        item_type: ItemType,
        /// The length found.
        length: u8,
        /// The octets after the length.
        remaining: usize,
    },
    /// A goodbye is shorter than the SSRC and CSRC identifiers its source
    /// count gives.
    #[non_exhaustive]
    GoodbyeTruncated {
        /// The source count found.
        source_count: u8,
        /// The octets of the packet after the four that start it, without
        /// padding.
        available: usize,
    },
    /// The reason for leaving of a goodbye runs past the end of the packet.
    #[non_exhaustive]
    ReasonForLeavingOverrun {
        /// The length of the reason found.
        length: u8,
        /// The octets after the length.
        remaining: usize,
    },
    /// The octets after the reason for leaving of a goodbye are there, and do
    /// not run to the next 32-bit boundary: there are more, or fewer.
    #[non_exhaustive]
    ReasonForLeavingMisaligned {
        /// The octets after the reason.
        remaining: usize,
    },
    /// An octet that should be null, padding the reason for leaving of a
    /// goodbye to a 32-bit boundary, is not.
    #[non_exhaustive]
    NonNullPadding {
        /// The octet found.
        octet: u8,
    },
    /// An application-defined packet is shorter than its SSRC and its name.
    #[non_exhaustive]
    ApplicationDefinedTruncated {
        /// The octets of the packet after the four that start it, without
        /// padding.
        available: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::HeaderTruncated { remaining } => write!(
                formatter,
                "the {remaining} octets left end within the four that start an RTCP packet"
            ),
            Self::UnsupportedVersion { version } => {
                write!(formatter, "version {version} is not 2")
            }
            Self::PacketOverrun { length, remaining } => write!(
                formatter,
                "the RTCP packet of length {length} runs past the {remaining} octets after its header"
            ),
            Self::PaddingLength {
                padding_length,
                available,
            } => write!(
                formatter,
                "padding length {padding_length} is zero or exceeds the {available} octets after the header"
            ),
            Self::SenderReportTruncated {
                reception_report_count,
                available,
            } => write!(
                formatter,
                "the sender report of reception report count {reception_report_count} does not fit in {available} octets"
            ),
            Self::ReceiverReportTruncated {
                reception_report_count,
                available,
            } => write!(
                formatter,
                "the receiver report of reception report count {reception_report_count} does not fit in {available} octets"
            ),
            Self::ChunkTruncated { remaining } => write!(
                formatter,
                "the {remaining} octets left end where a chunk of the source description should hold its SSRC or CSRC"
            ),
            Self::ChunkUnterminated { ssrc } => write!(
                formatter,
                "the chunk of SSRC or CSRC {} ends before the item that ends it",
                ssrc.get()
            ),
            Self::ItemHeaderTruncated { item_type } => write!(
                formatter,
                "the item of type {} ends before its length",
                item_type.get()
            ),
            Self::ItemOverrun {
                item_type,
                length,
                remaining,
            } => write!(
                formatter,
                "the item of type {} and length {length} runs past the {remaining} octets after its length",
                item_type.get()
            ),
            Self::GoodbyeTruncated {
                source_count,
                available,
            } => write!(
                formatter,
                "the goodbye of source count {source_count} does not fit in {available} octets"
            ),
            Self::ReasonForLeavingOverrun { length, remaining } => write!(
                formatter,
                "the reason for leaving of length {length} runs past the {remaining} octets after its length"
            ),
            Self::ReasonForLeavingMisaligned { remaining } => write!(
                formatter,
                "the {remaining} octets after the reason for leaving do not run to the next 32-bit boundary"
            ),
            Self::ChunkAlignmentTruncated { remaining } => write!(
                formatter,
                "the {remaining} octets after the end of a chunk do not reach the next 32-bit boundary"
            ),
            Self::NonNullPadding { octet } => write!(
                formatter,
                "octet {octet} pads to a 32-bit boundary where a null octet should"
            ),
            Self::ApplicationDefinedTruncated { available } => write!(
                formatter,
                "the application-defined packet does not fit its SSRC and name in {available} octets"
            ),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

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

    /// Everything an SDES item reads as: the SSRC or CSRC, the item type and
    /// the text.
    type ReadItem<'a> = Result<(u32, u8, &'a [u8]), Error>;

    /// Everything an RTCP packet reads as.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Read<'a> {
        SenderReport {
            ssrc: u32,
            ntp_timestamp: u64,
            rtp_timestamp: u32,
            sender_packet_count: u32,
            sender_octet_count: u32,
            report_blocks: Vec<Block>,
            profile_specific_extensions: &'a [u8],
        },
        ReceiverReport {
            ssrc: u32,
            report_blocks: Vec<Block>,
            profile_specific_extensions: &'a [u8],
        },
        SourceDescription {
            items: Vec<ReadItem<'a>>,
        },
        Goodbye {
            sources: Vec<u32>,
            reason_for_leaving: Option<&'a [u8]>,
        },
        ApplicationDefined {
            subtype: u8,
            ssrc: u32,
            name: [u8; 4],
            application_dependent_data: &'a [u8],
        },
        Unrecognized {
            packet_type: u8,
            count: u8,
            bytes: &'a [u8],
        },
    }

    /// Everything a reception report block reads as.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Block {
        ssrc: u32,
        fraction_lost: u8,
        cumulative_number_of_packets_lost: i32,
        extended_highest_sequence_number_received: u32,
        interarrival_jitter: u32,
        last_sr_timestamp: u32,
        delay_since_last_sr: u32,
    }

    impl Block {
        fn of(block: &ReceptionReportBlock<'_>) -> Self {
            Self {
                ssrc: block.ssrc().get(),
                fraction_lost: block.fraction_lost(),
                cumulative_number_of_packets_lost: block.cumulative_number_of_packets_lost(),
                extended_highest_sequence_number_received: block
                    .extended_highest_sequence_number_received(),
                interarrival_jitter: block.interarrival_jitter(),
                last_sr_timestamp: block.last_sr_timestamp(),
                delay_since_last_sr: block.delay_since_last_sr(),
            }
        }
    }

    fn read(bytes: &[u8]) -> Vec<Result<Read<'_>, Error>> {
        CompoundPacket::new(bytes)
            .iter()
            .map(|packet| {
                packet.map(|packet| match packet {
                    Packet::SenderReport(report) => Read::SenderReport {
                        ssrc: report.ssrc().get(),
                        ntp_timestamp: report.ntp_timestamp().get(),
                        rtp_timestamp: report.rtp_timestamp().get(),
                        sender_packet_count: report.sender_packet_count(),
                        sender_octet_count: report.sender_octet_count(),
                        report_blocks: report
                            .report_blocks()
                            .map(|block| Block::of(&block))
                            .collect(),
                        profile_specific_extensions: report.profile_specific_extensions(),
                    },
                    Packet::ReceiverReport(report) => Read::ReceiverReport {
                        ssrc: report.ssrc().get(),
                        report_blocks: report
                            .report_blocks()
                            .map(|block| Block::of(&block))
                            .collect(),
                        profile_specific_extensions: report.profile_specific_extensions(),
                    },
                    Packet::SourceDescription(description) => Read::SourceDescription {
                        items: description
                            .items()
                            .map(|item| {
                                item.map(|item| {
                                    (item.ssrc().get(), item.item_type().get(), item.text())
                                })
                            })
                            .collect(),
                    },
                    Packet::Goodbye(goodbye) => Read::Goodbye {
                        sources: goodbye.sources().map(Ssrc::get).collect(),
                        reason_for_leaving: goodbye.reason_for_leaving(),
                    },
                    Packet::ApplicationDefined(packet) => Read::ApplicationDefined {
                        subtype: packet.subtype(),
                        ssrc: packet.ssrc().get(),
                        name: packet.name(),
                        application_dependent_data: packet.application_dependent_data(),
                    },
                    Packet::Unrecognized(packet) => Read::Unrecognized {
                        packet_type: packet.packet_type().get(),
                        count: packet.count(),
                        bytes: packet.as_bytes(),
                    },
                })
            })
            .collect()
    }

    /// A source description whose items all read well.
    fn source_description<'a>(items: Vec<(u32, u8, &'a [u8])>) -> Read<'a> {
        Read::SourceDescription {
            items: items.into_iter().map(Ok).collect(),
        }
    }

    fn goodbye<'a>(sources: Vec<u32>, reason_for_leaving: Option<&'a [u8]>) -> Read<'a> {
        Read::Goodbye {
            sources,
            reason_for_leaving,
        }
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
            .map(
                |(
                    bytes,
                    (ntp_timestamp, rtp_timestamp, sender_packet_count, sender_octet_count),
                )| {
                    let mut packets = vec![
                        Ok(Read::SenderReport {
                            ssrc: 0x1234_5678,
                            ntp_timestamp,
                            rtp_timestamp,
                            sender_packet_count,
                            sender_octet_count,
                            report_blocks: vec![],
                            profile_specific_extensions: &[],
                        }),
                        Ok(source_description(vec![
                            (0x1234_5678, 1, b"rtsparrow-test"),
                            (0x1234_5678, 0, b""),
                        ])),
                    ];
                    if bytes.len() == 64 {
                        packets.push(Ok(goodbye(vec![0x1234_5678], None)));
                    }
                    packets
                },
            )
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn reports_from_aiortc_read_as_aiortc_and_tcpdump_read_them() {
        let [
            sender_report,
            receiver_report,
            empty_receiver_report,
            full_receiver_report,
        ] = AIORTC;
        let block = |ssrc, fraction_lost, lost, extended, jitter, last_sr_timestamp, delay| Block {
            ssrc,
            fraction_lost,
            cumulative_number_of_packets_lost: lost,
            extended_highest_sequence_number_received: extended,
            interarrival_jitter: jitter,
            last_sr_timestamp,
            delay_since_last_sr: delay,
        };
        let thirty_one_blocks: Vec<_> = (0..31_u8)
            .map(|index| {
                let index32 = u32::from(index);
                block(
                    0x0100_0000 | index32,
                    index,
                    i32::from(index).checked_sub(15).unwrap(),
                    0x0002_0000 | index32,
                    index32.checked_mul(10).unwrap(),
                    index32.checked_mul(0x100).unwrap(),
                    index32.checked_mul(0x1_0000).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            [
                read(sender_report),
                read(receiver_report),
                read(empty_receiver_report),
                read(full_receiver_report),
            ],
            [
                vec![
                    Ok(Read::SenderReport {
                        ssrc: 0x1234_5678,
                        ntp_timestamp: 0xeeb8_0d97_d999_9999,
                        rtp_timestamp: 0xe629_4f9d,
                        sender_packet_count: 41,
                        sender_octet_count: 41984,
                        report_blocks: vec![
                            block(
                                0x0a0b_0c0d,
                                25,
                                -3,
                                0x0001_ffff,
                                1234,
                                0x0d97_d999,
                                0x0001_8000
                            ),
                            block(0x8765_4321, 255, 8_388_607, 0xffff_ffff, 0, 0, 0),
                        ],
                        profile_specific_extensions: &[],
                    }),
                    Ok(source_description(vec![
                        (0x1234_5678, 1, b"rtsparrow-test"),
                        (0x1234_5678, 0, b""),
                    ])),
                    Ok(goodbye(vec![0x1234_5678], None)),
                ],
                vec![
                    Ok(Read::ReceiverReport {
                        ssrc: 0x0a0b_0c0d,
                        report_blocks: vec![block(
                            0x1234_5678,
                            0,
                            -8_388_608,
                            0x0001_0064,
                            7,
                            0xb80d_97d9,
                            0x0001_0000
                        )],
                        profile_specific_extensions: &[],
                    }),
                    Ok(source_description(vec![
                        (0x0a0b_0c0d, 1, b"receiver"),
                        (0x0a0b_0c0d, 0, b""),
                    ])),
                ],
                vec![
                    Ok(Read::ReceiverReport {
                        ssrc: 0x0a0b_0c0d,
                        report_blocks: vec![],
                        profile_specific_extensions: &[],
                    }),
                    Ok(goodbye(vec![0x0a0b_0c0d], None)),
                ],
                vec![Ok(Read::ReceiverReport {
                    ssrc: 0x0a0b_0c0d,
                    report_blocks: thirty_one_blocks,
                    profile_specific_extensions: &[],
                })],
            ]
        );
    }

    #[test]
    fn non_null_octets_after_the_end_of_a_chunk_are_accepted_as_webrtc_rs_writes_them() {
        let empty_receiver_report = || {
            Ok(Read::ReceiverReport {
                ssrc: 0x0a0b_0c0d,
                report_blocks: vec![],
                profile_specific_extensions: &[],
            })
        };
        let note: Vec<u8> = (b'a'..=b'z').cycle().take(255).collect();
        // webrtc-rs pads a chunk to a 32-bit boundary with the number of
        // padding octets in the last one, where RFC 3550 §6.5 asks for null
        // octets: here `00 02` after the end of the first chunk. See
        // tests/fixtures/webrtc-rs/README.md. Its items, and its goodbye of
        // one source, read as webrtc-rs and aiortc read them.
        let [several_chunks, _, goodbye_of_one] = WEBRTC_RS;
        assert_eq!(
            [read(several_chunks), read(goodbye_of_one)],
            [
                vec![
                    empty_receiver_report(),
                    Ok(source_description(vec![
                        (0x0a0b_0c0d, 1, b"receiver@example.test"),
                        (0x0a0b_0c0d, 2, b"Receiver"),
                        (0x0a0b_0c0d, 6, b"webrtc-rs rtcp"),
                        (0x0a0b_0c0d, 0, b""),
                        (0x1234_5678, 1, b"a"),
                        (0x1234_5678, 0, b""),
                        (0x8765_4321, 7, &note),
                        (0x8765_4321, 3, b""),
                        (0x8765_4321, 0, b""),
                    ])),
                ],
                vec![
                    empty_receiver_report(),
                    Ok(goodbye(vec![0x0a0b_0c0d], Some(b"bye"))),
                ],
            ]
        );
    }

    #[test]
    fn a_padding_length_not_a_multiple_of_four_is_accepted_as_webrtc_rs_and_pion_write_it() {
        // webrtc-rs pads the reason for leaving of a goodbye with the padding
        // of the header: here a padding length of 1 after a reason of 18
        // octets. See tests/fixtures/webrtc-rs/README.md.
        let [_, webrtc_rs_goodbye, _] = WEBRTC_RS;
        // Pion pads the data of an application-defined packet the same way,
        // every padding octet holding the padding length: here 2 and 3. See
        // tests/fixtures/pion/README.md.
        let [two_padding_octets, _, _, three_padding_octets] = PION;
        let receiver_report = [0xa0, 201, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1];
        assert_eq!(
            [
                read(webrtc_rs_goodbye),
                read(two_padding_octets),
                read(three_padding_octets),
                read(&receiver_report),
            ],
            [
                vec![
                    Ok(Read::ReceiverReport {
                        ssrc: 0x0a0b_0c0d,
                        report_blocks: vec![],
                        profile_specific_extensions: &[],
                    }),
                    Ok(goodbye(
                        vec![0x0a0b_0c0d, 0x1234_5678],
                        Some(b"camera malfunction")
                    )),
                ],
                vec![Ok(Read::ApplicationDefined {
                    subtype: 5,
                    ssrc: 0x1234_5678,
                    name: *b"TEST",
                    application_dependent_data: b"hi",
                })],
                vec![Ok(Read::ApplicationDefined {
                    subtype: 1,
                    ssrc: 0x0102_0304,
                    name: *b"pion",
                    application_dependent_data: b"three",
                })],
                vec![Ok(Read::ReceiverReport {
                    ssrc: 1,
                    report_blocks: vec![],
                    profile_specific_extensions: &[0, 0, 0],
                })],
            ]
        );
    }

    #[test]
    fn a_chunk_with_no_item_from_aiortc_reads_as_its_end_alone() {
        assert_eq!(
            read(AIORTC_SOURCE_DESCRIPTION),
            vec![
                Ok(Read::ReceiverReport {
                    ssrc: 0x0a0b_0c0d,
                    report_blocks: vec![],
                    profile_specific_extensions: &[],
                }),
                Ok(source_description(vec![
                    (0x0a0b_0c0d, 1, b"aiortc@example.test"),
                    (0x0a0b_0c0d, 5, b"Tokyo"),
                    (0x0a0b_0c0d, 8, b"\x03abcxyz"),
                    (0x0a0b_0c0d, 0, b""),
                    (0x1111_1111, 0, b""),
                    (0x2222_2222, 1, b"ab"),
                    (0x2222_2222, 0, b""),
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
                vec![Ok(Read::ApplicationDefined {
                    subtype: 0,
                    ssrc: 0x0a0b_0c0d,
                    name: *b"name",
                    application_dependent_data: &[0xde, 0xad, 0xbe, 0xef],
                })],
                vec![Ok(Read::ApplicationDefined {
                    subtype: 31,
                    ssrc: 0x8765_4321,
                    name: *b"abcd",
                    application_dependent_data: &[],
                })],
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
    fn the_octets_after_the_report_blocks_are_profile_specific_extensions() {
        let sender_report = [
            0x81, 200, 0, 13, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0,
            6, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 11, 0, 0, 0, 12, 0xe0,
            0xe1, 0xe2, 0xe3,
        ];
        let receiver_report = [
            0x80, 201, 0, 3, 0, 0, 0, 1, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        ];
        assert_eq!(
            [read(&sender_report), read(&receiver_report)],
            [
                vec![Ok(Read::SenderReport {
                    ssrc: 1,
                    ntp_timestamp: 0x0000_0002_0000_0003,
                    rtp_timestamp: 4,
                    sender_packet_count: 5,
                    sender_octet_count: 6,
                    report_blocks: vec![Block {
                        ssrc: 7,
                        fraction_lost: 0,
                        cumulative_number_of_packets_lost: 8,
                        extended_highest_sequence_number_received: 9,
                        interarrival_jitter: 10,
                        last_sr_timestamp: 11,
                        delay_since_last_sr: 12,
                    }],
                    profile_specific_extensions: &[0xe0, 0xe1, 0xe2, 0xe3],
                })],
                vec![Ok(Read::ReceiverReport {
                    ssrc: 1,
                    report_blocks: vec![],
                    profile_specific_extensions: &[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
                })],
            ]
        );
    }

    #[test]
    fn padding_is_not_part_of_a_report_but_stays_in_an_unrecognized_packet() {
        let receiver_report = [0xa0, 201, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4];
        let transport_feedback = [0xa5, 205, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4];
        assert_eq!(
            [read(&receiver_report), read(&transport_feedback)],
            [
                vec![Ok(Read::ReceiverReport {
                    ssrc: 1,
                    report_blocks: vec![],
                    profile_specific_extensions: &[],
                })],
                vec![Ok(Read::Unrecognized {
                    packet_type: 205,
                    count: 5,
                    bytes: &transport_feedback,
                })],
            ]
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
        let first = Ok(Read::ReceiverReport {
            ssrc: 1,
            report_blocks: vec![],
            profile_specific_extensions: &[],
        });
        let cases = [
            followed_by(&[0x80, 201, 0]),
            followed_by(&[0x40, 201, 0, 0]),
            followed_by(&[0x80, 204, 0, 2, 0, 0, 0, 1]),
            followed_by(&[0xa0, 204, 0, 1, 0, 0, 0, 0]),
            followed_by(&[0xa0, 204, 0, 1, 0, 0, 0, 5]),
            followed_by(&[0xa0, 204, 0, 0]),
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
        ];
        let read: Vec<_> = cases.iter().map(|bytes| read(bytes)).collect();
        let errors = [
            Error::HeaderTruncated { remaining: 3 },
            Error::UnsupportedVersion { version: 1 },
            Error::PacketOverrun {
                length: 2,
                remaining: 4,
            },
            Error::PaddingLength {
                padding_length: 0,
                available: 4,
            },
            Error::PaddingLength {
                padding_length: 5,
                available: 4,
            },
            Error::PaddingLength {
                padding_length: 0,
                available: 0,
            },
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
