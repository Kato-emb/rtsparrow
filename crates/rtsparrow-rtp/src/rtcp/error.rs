//! Why a packet cannot be read, and why a value cannot be written.

use core::fmt;

use super::{ItemType, PacketType};
use crate::packet::Ssrc;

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
        /// The octets of the packet, its RTCP header included.
        length: usize,
    },
    /// A source description has more chunks than the 5 bits of the source
    /// count can give, 31.
    #[non_exhaustive]
    TooManyChunks {
        /// The chunks found.
        count: usize,
    },
    /// An item of a source description has the item type of zero, which ends
    /// the list of items of a chunk instead.
    #[non_exhaustive]
    ItemTypeZero {
        /// The SSRC or CSRC of the chunk the item is in.
        ssrc: Ssrc,
    },
    /// The text of an item, or a reason for leaving, is longer than its
    /// 8-bit length can give, 255 octets.
    #[non_exhaustive]
    TextTooLong {
        /// The octets of the text found.
        length: usize,
    },
    /// The text of an item, or a reason for leaving, is not UTF-8. For a
    /// private extension, the prefix string or the value string is not.
    #[non_exhaustive]
    TextNotUtf8 {
        /// Where the first octet that is not UTF-8 is, counted from the start
        /// of the text; for a private extension, the prefix length octet is
        /// counted.
        valid_up_to: usize,
    },
    /// A private extension has an empty text, without the prefix length that
    /// starts it.
    #[non_exhaustive]
    PrefixLengthMissing,
    /// The prefix string of a private extension runs past the end of its
    /// text.
    #[non_exhaustive]
    PrefixOverrun {
        /// The prefix length found.
        prefix_length: u8,
        /// The octets of the text after the prefix length.
        remaining: usize,
    },
    /// A goodbye has more sources than the 5 bits of the source count can
    /// give, 31.
    #[non_exhaustive]
    TooManySources {
        /// The sources found.
        count: usize,
    },
    /// The subtype of an application-defined packet exceeds its 5 bits, 31.
    #[non_exhaustive]
    SubtypeOutOfRange {
        /// The subtype found.
        subtype: u8,
    },
    /// The application-dependent data of an application-defined packet do
    /// not end on a 32-bit boundary.
    #[non_exhaustive]
    ApplicationDependentDataMisaligned {
        /// The octets of the application-dependent data found.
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
            Self::TooManyChunks { count } => {
                write!(formatter, "{count} chunks exceed the source count of 31")
            }
            Self::ItemTypeZero { ssrc } => write!(
                formatter,
                "an item of the chunk of SSRC or CSRC {} has item type 0, which ends the list of items",
                ssrc.get()
            ),
            Self::PrefixLengthMissing => {
                write!(formatter, "the private extension has no prefix length")
            }
            Self::PrefixOverrun {
                prefix_length,
                remaining,
            } => write!(
                formatter,
                "the prefix string of prefix length {prefix_length} runs past the {remaining} octets after it"
            ),
            Self::TextTooLong { length } => {
                write!(formatter, "the text of {length} octets exceeds 255")
            }
            Self::TextNotUtf8 { valid_up_to } => write!(
                formatter,
                "the text is not UTF-8 at octet {valid_up_to} from its start"
            ),
            Self::TooManySources { count } => {
                write!(formatter, "{count} sources exceed the source count of 31")
            }
            Self::SubtypeOutOfRange { subtype } => {
                write!(formatter, "subtype {subtype} exceeds 31")
            }
            Self::ApplicationDependentDataMisaligned { length } => write!(
                formatter,
                "the application-dependent data of {length} octets do not end on a 32-bit boundary"
            ),
        }
    }
}

impl core::error::Error for EncodeError {}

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
    /// A source description ends after the item type of zero that ends the
    /// list of items of a chunk, before the next 32-bit boundary.
    #[non_exhaustive]
    ChunkAlignmentTruncated {
        /// The octets after the item type of zero.
        remaining: usize,
    },
    /// A chunk of a source description ends before the item type of zero that
    /// ends its list of items.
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
                "the chunk of SSRC or CSRC {} ends before the item type of zero that ends its list of items",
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
                "the {remaining} octets after the item type of zero that ends a chunk do not reach the next 32-bit boundary"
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
