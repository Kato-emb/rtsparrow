//! RTCP: reading and writing the control packets of an RTP session.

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
/// The only version this crate reads and writes.
const VERSION: u8 = 2;
/// The largest value of the 5 bits after the padding bit.
const MAX_COUNT: u8 = 31;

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
    /// A packet of a type this crate has no type for, kept as it is.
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
    ///
    /// The items of a source description are checked as
    /// [`SourceDescription::items`] reads them.
    pub fn decode(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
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

        let packet_type = PacketType(packet_type);
        let packet = match Kind::of(packet_type) {
            Kind::SenderReport => Self::SenderReport(SenderReport::decode(count, unpadded)?),
            Kind::ReceiverReport => Self::ReceiverReport(ReceiverReport::decode(count, unpadded)?),
            Kind::SourceDescription => {
                Self::SourceDescription(SourceDescription::new(count, unpadded))
            }
            Kind::Goodbye => Self::Goodbye(Goodbye::parse(count, unpadded)?),
            Kind::ApplicationDefined => {
                Self::ApplicationDefined(ApplicationDefined::parse(count, unpadded)?)
            }
            Kind::Unknown => Self::Unknown(Unknown {
                packet_type,
                count,
                contents: unpadded,
            }),
        };
        Ok((packet, after))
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

/// Writes the common header of a packet of `encoded_len` octets, then
/// `contents`, to the start of `dst`, and returns `encoded_len`.
///
/// `count` is at most 31, and `encoded_len` is the four octets of the header
/// and the octets `contents` yields, a multiple of four: the caller has
/// checked both.
fn encode_packet(
    dst: &mut [u8],
    packet_type: PacketType,
    count: u8,
    encoded_len: usize,
    contents: impl Iterator<Item = u8>,
) -> Result<usize, EncodeError> {
    // The length field is the length of the packet in 32-bit words minus
    // one, so a packet of `encoded_len` octets has `encoded_len / 4 - 1`.
    let length = (encoded_len / WORD_LEN)
        .checked_sub(1)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(EncodeError::PacketTooLong {
            length: encoded_len,
        })?;
    let available = dst.len();
    let packet = dst
        .get_mut(..encoded_len)
        .ok_or(EncodeError::BufferTooSmall {
            required: encoded_len,
            available,
        })?;
    let [length_high, length_low] = length.to_be_bytes();
    let header = [
        VERSION << 6 | count,
        packet_type.get(),
        length_high,
        length_low,
    ];
    for (slot, octet) in packet.iter_mut().zip(header.into_iter().chain(contents)) {
        *slot = octet;
    }
    Ok(encoded_len)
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

/// An RTCP packet of a type this crate has no type for, kept as it is.
///
/// A packet of a type the crate has a type for, such as
/// [`PacketType::SENDER_REPORT`], does not encode as one. A packet read with
/// [`Packet::decode`] may not encode either: padding whose length is not a
/// multiple of four is accepted on reading, and leaves contents whose length
/// is not a multiple of four, which [`Unknown::encode`] refuses.
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 §6.1 fixes the common header the fields hold, and callers build one with a struct literal"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Unknown<'a> {
    /// The packet type.
    #[doc(alias = "PT")]
    pub packet_type: PacketType,
    /// The 5 bits after the padding bit, whose meaning the packet type gives;
    /// only 0 to 31 encodes.
    pub count: u8,
    /// The octets after the common header, without padding. Only a multiple
    /// of four octets encodes.
    pub contents: &'a [u8],
}

impl Unknown<'_> {
    /// The octets the packet takes when it is encoded, its header included.
    ///
    /// It is the length the encoding would have even when
    /// [`Unknown::encode`] refuses the packet.
    pub fn encoded_len(&self) -> usize {
        COMMON_HEADER_LEN.saturating_add(self.contents.len())
    }

    /// Writes the packet, its header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// The header has version 2 and the padding bit clear.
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
        if self.count > MAX_COUNT {
            return Err(EncodeError::CountOutOfRange { count: self.count });
        }
        if self.contents.len() % WORD_LEN != 0 {
            return Err(EncodeError::ContentsMisaligned {
                length: self.contents.len(),
            });
        }
        encode_packet(
            dst,
            self.packet_type,
            self.count,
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

/// Why a packet cannot be encoded: it holds a value the packet cannot carry,
/// or the buffer is too small.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncodeError {
    /// The buffer is shorter than the encoded packet.
    #[non_exhaustive]
    BufferTooSmall {
        /// The octets of the encoded packet.
        required: usize,
        /// The octets of the buffer.
        available: usize,
    },
    /// A report has more report blocks than the 5 bits of the reception
    /// report count can give, 31.
    #[non_exhaustive]
    TooManyReportBlocks {
        /// The report blocks found.
        count: usize,
    },
    /// The cumulative number of packets lost of a report block is not a
    /// 24-bit signed value, from -8388608 to 8388607.
    #[non_exhaustive]
    CumulativeNumberOfPacketsLostOutOfRange {
        /// The cumulative number of packets lost found.
        cumulative_number_of_packets_lost: i32,
    },
    /// The profile-specific extensions of a report do not end on a 32-bit
    /// boundary.
    #[non_exhaustive]
    ProfileSpecificExtensionsMisaligned {
        /// The octets of the profile-specific extensions found.
        length: usize,
    },
    /// A packet of a type this crate has no type for is given a packet type
    /// it has one for.
    #[non_exhaustive]
    KnownPacketType {
        /// The packet type found.
        packet_type: PacketType,
    },
    /// The count of a packet exceeds its 5 bits, 31.
    #[non_exhaustive]
    CountOutOfRange {
        /// The count found.
        count: u8,
    },
    /// The contents of a packet do not end on a 32-bit boundary.
    #[non_exhaustive]
    ContentsMisaligned {
        /// The octets of the contents found.
        length: usize,
    },
    /// The packet is longer than its 16-bit length field can give.
    #[non_exhaustive]
    PacketTooLong {
        /// The octets of the packet, its header included.
        length: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BufferTooSmall {
                required,
                available,
            } => write!(
                formatter,
                "the packet of {required} octets does not fit in a buffer of {available}"
            ),
            Self::TooManyReportBlocks { count } => write!(
                formatter,
                "{count} report blocks exceed the reception report count of 31"
            ),
            Self::CumulativeNumberOfPacketsLostOutOfRange {
                cumulative_number_of_packets_lost,
            } => write!(
                formatter,
                "cumulative number of packets lost {cumulative_number_of_packets_lost} is not a 24-bit signed value"
            ),
            Self::ProfileSpecificExtensionsMisaligned { length } => write!(
                formatter,
                "the profile-specific extensions of {length} octets do not end on a 32-bit boundary"
            ),
            Self::KnownPacketType { packet_type } => write!(
                formatter,
                "packet type {} has a type of its own",
                packet_type.get()
            ),
            Self::CountOutOfRange { count } => {
                write!(formatter, "count {count} exceeds 31")
            }
            Self::ContentsMisaligned { length } => write!(
                formatter,
                "the contents of {length} octets do not end on a 32-bit boundary"
            ),
            Self::PacketTooLong { length } => write!(
                formatter,
                "the packet of {length} octets is too long for its length field"
            ),
        }
    }
}

impl core::error::Error for EncodeError {}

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
    use crate::packet::Timestamp;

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
    // Written by this crate from `encoded_values`, and read by aiortc and
    // Pion; see tests/fixtures/encode/README.md.
    const ENCODED: [&[u8]; 3] = [
        include_bytes!("../tests/fixtures/encode/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/encode/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/encode/rtcp/0002.bin"),
    ];

    /// Everything an SDES item reads as: the SSRC or CSRC, the item type and
    /// the text.
    type ReadItem<'a> = Result<(u32, u8, &'a [u8]), Error>;

    /// Everything an RTCP packet reads as.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Read<'a> {
        SenderReport(SenderReport<'a>),
        ReceiverReport(ReceiverReport<'a>),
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
        Unknown(Unknown<'a>),
    }

    fn read(bytes: &[u8]) -> Vec<Result<Read<'_>, Error>> {
        CompoundPacket::new(bytes)
            .iter()
            .map(|packet| {
                packet.map(|packet| match packet {
                    Packet::SenderReport(report) => Read::SenderReport(report),
                    Packet::ReceiverReport(report) => Read::ReceiverReport(report),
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
                    Packet::Unknown(packet) => Read::Unknown(packet),
                })
            })
            .collect()
    }

    /// The encoded length of a sender report, a receiver report or an unknown
    /// packet.
    fn encoded_len(packet: &Read<'_>) -> usize {
        match packet {
            Read::SenderReport(report) => report.encoded_len(),
            Read::ReceiverReport(report) => report.encoded_len(),
            Read::Unknown(packet) => packet.encoded_len(),
            Read::SourceDescription { .. }
            | Read::Goodbye { .. }
            | Read::ApplicationDefined { .. } => 0,
        }
    }

    /// Encodes a sender report, a receiver report or an unknown packet into a
    /// buffer of its encoded length, and returns the octets written.
    fn encode(packet: &Read<'_>) -> Result<Vec<u8>, EncodeError> {
        let mut dst = vec![0; encoded_len(packet)];
        let written = match packet {
            Read::SenderReport(report) => report.encode(&mut dst),
            Read::ReceiverReport(report) => report.encode(&mut dst),
            Read::Unknown(packet) => packet.encode(&mut dst),
            Read::SourceDescription { .. }
            | Read::Goodbye { .. }
            | Read::ApplicationDefined { .. } => Ok(0),
        }?;
        dst.truncate(written);
        Ok(dst)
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
    ) -> Read<'a> {
        Read::SenderReport(SenderReport {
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
    ) -> Read<'_> {
        Read::ReceiverReport(ReceiverReport {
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

    fn unknown(packet_type: u8, count: u8, contents: &[u8]) -> Read<'_> {
        Read::Unknown(Unknown {
            packet_type: PacketType::from(packet_type),
            count,
            contents,
        })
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

    /// The packets encoded into `ENCODED`, built from values without reading
    /// anything.
    fn encoded_values() -> [Vec<Read<'static>>; 3] {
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
        [
            vec![sender_report(
                0x1234_5678,
                (0xeeb8_0da0_0123_4567, 0x8000_0001, 0xffff_ffff, 0x0102_0304),
                vec![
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
                ],
                &[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
            )],
            vec![receiver_report(0x0a0b_0c0d, thirty_one_blocks, &[])],
            vec![
                receiver_report(0x0a0b_0c0d, vec![], &[]),
                unknown(210, 7, &[1, 2, 3, 4, 5, 6, 7, 8]),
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
                    Ok(source_description(vec![
                        (0x1234_5678, 1, b"rtsparrow-test"),
                        (0x1234_5678, 0, b""),
                    ])),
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
                    Ok(source_description(vec![
                        (0x1234_5678, 1, b"rtsparrow-test"),
                        (0x1234_5678, 0, b""),
                    ])),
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
                    Ok(source_description(vec![
                        (0x0a0b_0c0d, 1, b"receiver"),
                        (0x0a0b_0c0d, 0, b""),
                    ])),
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
    fn reports_written_by_ffmpeg_aiortc_and_webrtc_rs_encode_to_the_octets_they_were_read_from() {
        let mut found = Vec::new();
        let mut encoded = Vec::new();
        for bytes in FFMPEG
            .into_iter()
            .chain(AIORTC)
            .chain([AIORTC_SOURCE_DESCRIPTION])
            .chain(WEBRTC_RS)
        {
            let mut rest = bytes;
            while !rest.is_empty() {
                let (packet, after) = Packet::decode(rest).unwrap();
                let (octets, _) = rest
                    .split_at_checked(rest.len().checked_sub(after.len()).unwrap())
                    .unwrap();
                let read = match packet {
                    Packet::SenderReport(report) => Some(Read::SenderReport(report)),
                    Packet::ReceiverReport(report) => Some(Read::ReceiverReport(report)),
                    Packet::SourceDescription(_)
                    | Packet::Goodbye(_)
                    | Packet::ApplicationDefined(_)
                    | Packet::Unknown(_) => None,
                };
                if let Some(read) = read {
                    found.push(octets.to_vec());
                    encoded.push(encode(&read).unwrap());
                }
                rest = after;
            }
        }
        assert_eq!((encoded.len(), encoded), (12, found));
    }

    #[test]
    fn reports_built_from_values_encode_to_the_octets_aiortc_and_pion_read_as_those_values() {
        let encoded: Vec<_> = encoded_values()
            .iter()
            .map(|packets| {
                packets
                    .iter()
                    .flat_map(|packet| encode(packet).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(encoded, ENCODED);
    }

    #[test]
    fn encode_writes_as_many_octets_as_encoded_len_gives() {
        let values = encoded_values();
        let packets: Vec<_> = values.iter().flatten().collect();
        let lengths: Vec<_> = packets.iter().map(|packet| encoded_len(packet)).collect();
        let written: Vec<_> = packets
            .iter()
            .map(|packet| encode(packet).map(|octets| octets.len()))
            .collect();
        assert_eq!(written, lengths.into_iter().map(Ok).collect::<Vec<_>>());
    }

    #[test]
    fn encoded_packets_read_back_as_the_values_they_were_encoded_from() {
        let read: Vec<_> = ENCODED.iter().map(|bytes| read(bytes)).collect();
        let expected: Vec<_> = encoded_values()
            .into_iter()
            .map(|packets| packets.into_iter().map(Ok).collect::<Vec<_>>())
            .collect();
        assert_eq!(read, expected);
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
        ];
        let encoded: Vec<_> = cases.iter().map(|packet| encode(packet).err()).collect();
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
            ]
            .map(Some)
        );
        // The longest packet the length field can give: 65535 words after the
        // header.
        let encoded = encode(&unknown(205, 31, &longest)).unwrap();
        assert_eq!(
            (encoded.len(), encoded.first_chunk::<4>()),
            (0x1_0000 * 4, Some(&[0x9f, 205, 0xff, 0xff]))
        );
    }

    #[test]
    fn a_packet_does_not_encode_into_a_buffer_shorter_than_its_encoded_len() {
        let report = ReceiverReport {
            ssrc: Ssrc::from(1),
            report_blocks: vec![],
            profile_specific_extensions: &[],
        };
        let packet = Unknown {
            packet_type: PacketType::from(205),
            count: 0,
            contents: &[0; 4],
        };
        assert_eq!(
            [
                report.encode(&mut [0; 7]),
                packet.encode(&mut [0; 7]),
                report.encode(&mut [0; 9]),
            ],
            [
                Err(EncodeError::BufferTooSmall {
                    required: 8,
                    available: 7,
                }),
                Err(EncodeError::BufferTooSmall {
                    required: 8,
                    available: 7,
                }),
                Ok(8),
            ]
        );
    }

    #[test]
    fn an_unknown_packet_of_a_packet_type_this_crate_has_a_type_for_does_not_encode() {
        let encoded: Vec<_> = [200, 201, 202, 203, 204, 205]
            .into_iter()
            .map(|packet_type| encode(&unknown(packet_type, 1, &[])))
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
        let read = [read(&receiver_report_bytes), read(&unknown_bytes)];
        let encoded: Vec<_> = read
            .iter()
            .flatten()
            .map(|packet| encode(packet.as_ref().unwrap()))
            .collect();
        assert_eq!(
            (read, encoded),
            (
                [
                    vec![Ok(receiver_report(1, vec![], &[0, 0, 0]))],
                    vec![Ok(unknown(205, 5, &[0, 0, 0, 1, 0]))],
                ],
                vec![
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
        let read = [read(&receiver_report_bytes), read(&unknown_bytes)];
        let encoded: Vec<_> = read
            .iter()
            .flatten()
            .map(|packet| encode(packet.as_ref().unwrap()))
            .collect();
        assert_eq!(
            (read, encoded),
            (
                [
                    vec![Ok(receiver_report(1, vec![], &[]))],
                    vec![Ok(unknown(205, 5, &[0, 0, 0, 1]))],
                ],
                vec![
                    Ok(vec![0x80, 201, 0, 1, 0, 0, 0, 1]),
                    Ok(vec![0x85, 205, 0, 1, 0, 0, 0, 1]),
                ]
            )
        );
    }

    #[test]
    fn non_null_octets_after_the_end_of_a_chunk_are_accepted_as_webrtc_rs_writes_them() {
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
                    Ok(receiver_report(0x0a0b_0c0d, vec![], &[])),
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
                    Ok(receiver_report(0x0a0b_0c0d, vec![], &[])),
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
        assert_eq!(
            [
                read(webrtc_rs_goodbye),
                read(two_padding_octets),
                read(three_padding_octets),
            ],
            [
                vec![
                    Ok(receiver_report(0x0a0b_0c0d, vec![], &[])),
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
            ]
        );
    }

    #[test]
    fn a_chunk_with_no_item_from_aiortc_reads_as_its_end_alone() {
        assert_eq!(
            read(AIORTC_SOURCE_DESCRIPTION),
            vec![
                Ok(receiver_report(0x0a0b_0c0d, vec![], &[])),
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
    fn no_bytes_hold_no_packet() {
        assert_eq!(read(&[]), vec![]);
    }

    #[test]
    fn the_packets_before_a_malformed_one_come_first_then_its_error_ends_the_iteration() {
        let empty_receiver_report = [0x80, 201, 0, 1, 0, 0, 0, 1];
        let followed_by = |rest: &[u8]| [empty_receiver_report.as_slice(), rest].concat();
        let first = Ok(receiver_report(1, vec![], &[]));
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
