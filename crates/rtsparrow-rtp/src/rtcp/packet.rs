use core::fmt;
use core::num::NonZeroU8;

use super::{Error, PacketType};
use crate::codec::{Reader, Writer};
use crate::{BufferTooSmall, VERSION};

/// The position of the version in the first octet of an RTCP packet: its two
/// most significant bits, shifted down by this many bits.
const VERSION_SHIFT: u32 = 6;

/// The padding bit in the first octet of an RTCP packet.
const PADDING_BIT: u8 = 0x20;

/// The five least significant bits of the first octet of an RTCP packet, the
/// reception report count, the source count or the subtype.
const COUNT_MASK: u8 = 0x1f;

/// The number of octets in a 32-bit word, the unit in which the length field
/// counts and at whose boundaries the parts of an RTCP packet end.
pub(super) const OCTETS_PER_WORD: usize = 4;

/// The number of octets of the first word of an RTCP packet, which holds the
/// version, the padding bit, the count, the packet type and the length field.
pub(super) const FIRST_WORD_OCTETS: usize = OCTETS_PER_WORD;

/// One packet of the control information that RTCP carries: its packet type,
/// and the octets that the packet type gives a structure.
///
/// RTCP packet, RFC 3550 §3
///
/// The version of every RTCP packet is [`VERSION`]. The packet gives the other
/// fields of its first word (RFC 3550 §6.4.1): [`Packet::padding_bit`] reports
/// whether it has padding, and [`Packet::length`] gives the length field. It
/// does not interpret its body, to which the packet type and the count give a
/// meaning.
///
/// A packet that [`Packet::new`] builds has a body of whole 32-bit words and
/// no padding; `new` refuses other octets as a body. A packet that
/// [`Packet::decode_prefix`] read may have padding whose number of octets is
/// not a multiple of four; its body and its padding then make whole 32-bit
/// words together.
///
/// [`VERSION`]: crate::VERSION
#[doc(alias = "individual RTCP packet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Packet<'a> {
    packet_type: PacketType,
    count: Count,
    body: Body<'a>,
    padding: Option<Padding>,
}

impl<'a> Packet<'a> {
    /// The RTCP packet of `packet_type` with `count` and the body `body`, and
    /// no padding, or an error if `body` is not a body such a packet can have.
    ///
    /// The body borrows `body`.
    ///
    /// # Errors
    ///
    /// [`InvalidBodyLength`] if the number of octets of `body` is not a
    /// multiple of four, or is more than 65535 32-bit words.
    pub fn new(
        packet_type: PacketType,
        count: Count,
        body: &'a [u8],
    ) -> Result<Self, InvalidBodyLength> {
        check_body_length(body.len())?;
        Ok(Self {
            packet_type,
            count,
            body: Body(body),
            padding: None,
        })
    }

    /// Reads the RTCP packet at the start of `input`, and returns it with the
    /// octets after it.
    ///
    /// The packet ends where its length field says; the octets after it are
    /// returned whatever they hold. The body borrows `input`. Of the padding,
    /// only the number of its octets is kept, whatever its octets before the
    /// last hold.
    ///
    /// # Errors
    ///
    /// [`Error`] if `input` does not start with an RTCP packet. The numbers of
    /// octets that [`Error::TruncatedPacket`] holds count from the start of
    /// `input`.
    pub fn decode_prefix(input: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let found = input.len();
        let mut reader = Reader::new(input);
        let mut first_word = || Some((reader.read_u8()?, reader.read_u8()?, reader.read_u16()?));
        let (first_octet, packet_type, length) = first_word().ok_or(Error::TruncatedPacket {
            needed: FIRST_WORD_OCTETS,
            found,
        })?;
        let version = first_octet >> VERSION_SHIFT;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }

        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "the words that the 16-bit length field counts, and one word more, take \
                      fewer octets than a usize counts, since usize has at least 32 bits"
        )]
        let (after_first_word_length, packet_length) = usize::from(length)
            .checked_mul(OCTETS_PER_WORD)
            .and_then(|octets| Some((octets, FIRST_WORD_OCTETS.checked_add(octets)?)))
            .expect("the octets of an RTCP packet should fit a usize");
        let Some(after_first_word) = reader.read_slice(after_first_word_length) else {
            return Err(Error::TruncatedPacket {
                needed: packet_length,
                found,
            });
        };

        let (body, padding) = if first_octet & PADDING_BIT != 0 {
            let &octet_count = after_first_word.last().ok_or(Error::MissingPadding)?;
            let invalid = Error::InvalidPaddingOctetCount(octet_count);
            let padding = NonZeroU8::new(octet_count).ok_or(invalid)?;
            let body = after_first_word
                .len()
                .checked_sub(usize::from(octet_count))
                .and_then(|body_length| after_first_word.get(..body_length))
                .ok_or(invalid)?;
            (body, Some(Padding(padding)))
        } else {
            (after_first_word, None)
        };

        let packet = Self {
            packet_type: PacketType::from(packet_type),
            // COUNT_MASK keeps the five bits that Count holds, so the value is
            // built without the check of its TryFrom.
            count: Count(first_octet & COUNT_MASK),
            // Why not the check of Packet::new: with padding whose number of
            // octets is not a multiple of four, the body is not whole words;
            // with the padding, it makes the words that the 16-bit length field
            // counts.
            body: Body(body),
            padding,
        };
        Ok((packet, reader.rest()))
    }

    /// The packet type, which gives the body and the count their meaning.
    pub fn packet_type(&self) -> PacketType {
        self.packet_type
    }

    /// The five bits of the first word whose meaning the packet type gives.
    pub fn count(&self) -> Count {
        self.count
    }

    /// The octets between the first word and the padding.
    pub fn body(&self) -> Body<'a> {
        self.body
    }

    /// The padding octets at the end, if the packet has padding.
    pub fn padding(&self) -> Option<Padding> {
        self.padding
    }

    /// Whether the packet has padding octets at the end: whether
    /// [`padding`](Packet::padding) is present.
    #[doc(alias = "P")]
    pub fn padding_bit(&self) -> bool {
        self.padding.is_some()
    }

    /// The length of the packet in 32-bit words minus one, counting the first
    /// word and the padding.
    pub fn length(&self) -> u16 {
        length_field(self.encoded_len())
    }

    /// The number of octets that [`Packet::encode`] writes.
    pub fn encoded_len(&self) -> usize {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "a Packet holds a first word, a body and padding of at most as many 32-bit \
                      words as the 16-bit length field counts, plus one, and usize has at least \
                      32 bits"
        )]
        let encoded_len = FIRST_WORD_OCTETS
            .checked_add(self.body.0.len())
            .and_then(|octets| {
                octets.checked_add(self.padding.map_or(0, |padding| usize::from(padding.get())))
            })
            .expect("the octets of an RTCP packet should fit a usize");
        encoded_len
    }

    /// Writes the packet into the first [`Packet::encoded_len`] octets of
    /// `buffer`, and leaves the octets after them as they were.
    ///
    /// The padding is written as zeros, then the octet that holds their
    /// number. A packet that [`Packet::decode_prefix`] read from some octets
    /// is written as those octets, but for the octets of its padding before
    /// the last, which are written as zeros.
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] if `buffer` is shorter than
    /// [`Packet::encoded_len`]. Nothing is then written into `buffer`.
    pub fn encode(&self, buffer: &mut [u8]) -> Result<(), BufferTooSmall> {
        // Writer needs room for the whole packet up front to avoid a partial write before a panic.
        let encoded_len = self.encoded_len();
        if buffer.len() < encoded_len {
            return Err(BufferTooSmall);
        }
        let mut writer = Writer::new(buffer);
        write_first_word(
            &mut writer,
            self.padding_bit(),
            self.count,
            self.packet_type,
            encoded_len,
        );
        writer.write_slice(self.body.0);
        if let Some(padding) = self.padding {
            padding.write(&mut writer);
        }
        Ok(())
    }
}

/// The five bits of the first word of an RTCP packet whose meaning the packet
/// type gives: a number of items in the packet, or a subtype.
///
/// reception report count, source count, subtype, RFC 3550 §6.4.1, §6.5, §6.7
#[doc(alias = "RC")]
#[doc(alias = "SC")]
#[doc(alias = "reception report count")]
#[doc(alias = "source count")]
#[doc(alias = "subtype")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Count(u8);

impl Count {
    /// The value, from 0 to 31.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Count {
    type Error = CountOutOfRange;

    /// The count `value`, or an error if it does not fit five bits.
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        // COUNT_MASK is the largest value that the five bits hold, so every
        // value up to it, and none above, fits the field.
        if value > COUNT_MASK {
            return Err(CountOutOfRange(value));
        }
        Ok(Self(value))
    }
}

/// A value that does not fit the five bits of the first word of an RTCP
/// packet: it is more than 31.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CountOutOfRange(u8);

impl CountOutOfRange {
    /// The value that was given.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for CountOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "out-of-range count {}", self.0)
    }
}

impl core::error::Error for CountOutOfRange {}

/// The octets of an RTCP packet between its first word and its padding, which
/// the packet type gives a structure.
///
/// RFC 3550 §6.1
///
/// It borrows the octets without interpreting them, and two values are equal
/// when their octets are. [`Packet::body`] gives it. Its octets are whole
/// 32-bit words, but in a packet read whose padding is a number of octets that
/// is not a multiple of four.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Body<'a>(&'a [u8]);

impl<'a> Body<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Debug for Body<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Body")
            .field("len", &self.0.len())
            .finish()
    }
}

/// The length field of an RTCP packet of `packet_length` octets: its 32-bit
/// words minus one.
///
/// `packet_length` is whole 32-bit words: at least one, the first word, and at
/// most one more than the 16-bit length field counts.
fn length_field(packet_length: usize) -> u16 {
    #[expect(
        clippy::expect_used,
        reason = "the callers pass the length of a Packet, a SenderReport, a ReceiverReport or \
                  a SourceDescriptionRef, each of which keeps its octets whole 32-bit words, its \
                  first word and at most as many more as the 16-bit length field counts, as the \
                  doc requires"
    )]
    let length = Some(packet_length)
        .filter(|&octets| is_whole_words(octets))
        .and_then(|octets| (octets / OCTETS_PER_WORD).checked_sub(1))
        .and_then(|words| u16::try_from(words).ok())
        .expect(
            "an RTCP packet should be whole 32-bit words, its first word and as many more as the \
             length field counts",
        );
    length
}

/// Writes the first word of an RTCP packet of `packet_length` octets: the
/// version, the padding bit `padding_bit`, `count`, `packet_type`, and the
/// length field that `packet_length` gives.
///
/// `writer` is at the first octet of the packet and has room for at least
/// the first word. `packet_length` is whole 32-bit words: at least one, the
/// first word, and at most one more than the 16-bit length field counts.
pub(super) fn write_first_word(
    writer: &mut Writer<'_>,
    padding_bit: bool,
    count: Count,
    packet_type: PacketType,
    packet_length: usize,
) {
    let first_octet = VERSION << VERSION_SHIFT
        | if padding_bit { PADDING_BIT } else { 0 }
        // A Count never exceeds COUNT_MASK, so it holds no bit beside the bits of COUNT_MASK.
        | count.0;
    writer.write_u8(first_octet);
    writer.write_u8(packet_type.get());
    writer.write_u16(length_field(packet_length));
}

/// Whether `octets` octets make a whole number of 32-bit words.
pub(super) fn is_whole_words(octets: usize) -> bool {
    octets % OCTETS_PER_WORD == 0
}

/// Checks that `length` octets are a body that an RTCP packet with no padding
/// can have, or returns the error that says they are not.
pub(super) fn check_body_length(length: usize) -> Result<(), InvalidBodyLength> {
    // The first word, the body and the padding of a Packet make whole 32-bit
    // words, one more than the 16-bit length field counts: with no padding,
    // the body fits when its octets are whole words, and their number fits 16
    // bits.
    if !is_whole_words(length) || u16::try_from(length / OCTETS_PER_WORD).is_err() {
        return Err(InvalidBodyLength(length));
    }
    Ok(())
}

/// A number of octets that the body of an RTCP packet cannot have: it is not a
/// multiple of four, or it is more than 65535 32-bit words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvalidBodyLength(usize);

impl InvalidBodyLength {
    /// The number of octets that was given.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for InvalidBodyLength {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every stored length is invalid, so a whole number of words
        // necessarily exceeds the range of the length field.
        if is_whole_words(self.0) {
            write!(formatter, "out-of-range body length {}", self.0)
        } else {
            write!(
                formatter,
                "body length {} is not a multiple of {OCTETS_PER_WORD}",
                self.0
            )
        }
    }
}

impl core::error::Error for InvalidBodyLength {}

/// The padding octets at the end of an RTCP packet, as their number.
///
/// padding, RFC 3550 §6.4.1
///
/// The number counts the last octet, which holds it. It is a multiple of
/// four, or the number found in a packet that was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Padding(NonZeroU8);

impl Padding {
    /// The number of padding octets, from 1 to 255.
    #[doc(alias = "octet count")]
    pub fn get(self) -> u8 {
        self.0.get()
    }

    /// Writes the padding: zeros, then the octet that holds their number.
    fn write(self, writer: &mut Writer<'_>) {
        #[expect(clippy::expect_used, reason = "a NonZeroU8 holds at least 1")]
        let before_last = self
            .0
            .get()
            .checked_sub(1)
            .expect("a padding should have at least its last octet");
        writer.write_zeros(usize::from(before_last));
        writer.write_u8(self.0.get());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    const AIORTC_0000: &[u8] = include_bytes!("../../../../fixtures/aiortc/rtcp/0000.bin");
    const PION_0000: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0000.bin");
    const PION_0001: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0001.bin");
    const PION_0002: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0002.bin");
    const PION_0003: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0003.bin");
    const PION_0007: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0007.bin");
    const WEBRTC_RS_0001: &[u8] = include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0001.bin");

    /// A packet that the octets of a file are expected to read as, with its
    /// length field.
    #[derive(Debug, Clone, Copy)]
    struct Expected {
        packet_type: PacketType,
        count: u8,
        /// Where the body starts in the octets read.
        body_start: usize,
        body_length: usize,
        /// The number of padding octets, if the packet has padding.
        padding: Option<u8>,
        length: u16,
    }

    impl Expected {
        /// The packet, whose body is the octets of `input` that `body_start`
        /// and `body_length` give. A packet with no padding is built with
        /// `Packet::new`; a padded one, which `new` cannot build, from its
        /// fields.
        fn packet(self, input: &[u8]) -> Packet<'_> {
            let body = input
                .get(self.body_start..self.body_start.checked_add(self.body_length).unwrap())
                .unwrap();
            let count = Count::try_from(self.count).unwrap();
            match self.padding {
                None => Packet::new(self.packet_type, count, body).unwrap(),
                Some(octet_count) => Packet {
                    packet_type: self.packet_type,
                    count,
                    body: Body(body),
                    padding: Some(Padding(NonZeroU8::new(octet_count).unwrap())),
                },
            }
        }
    }

    /// An empty receiver report at the start of the octets read, as the
    /// READMEs of `fixtures/` describe the first packet of many files (aiortc
    /// and webrtc-rs read no report block): its first word and the SSRC of
    /// its sender.
    const EMPTY_RECEIVER_REPORT: Expected = Expected {
        packet_type: PacketType::RECEIVER_REPORT,
        count: 0,
        body_start: 4,
        body_length: 4,
        padding: None,
        length: 1,
    };

    /// The packets that `decode_prefix` reads one after another from `input`
    /// up to its end, each with its length field and its padding bit.
    fn read_all(input: &[u8]) -> Result<Vec<(Packet<'_>, u16, bool)>, Error> {
        let mut packets = Vec::new();
        let mut rest = input;
        while !rest.is_empty() {
            let (packet, after) = Packet::decode_prefix(rest)?;
            packets.push((packet, packet.length(), packet.padding_bit()));
            rest = after;
        }
        Ok(packets)
    }

    /// Checks that `input`, which `label` names, reads as `expected`, one
    /// after another to its end.
    fn assert_reads(label: &str, input: &[u8], expected: &[Expected]) {
        let expected: Vec<(Packet<'_>, u16, bool)> = expected
            .iter()
            .map(|packet| {
                (
                    packet.packet(input),
                    packet.length,
                    packet.padding.is_some(),
                )
            })
            .collect();
        assert_eq!(read_all(input), Ok(expected), "{label}");
    }

    /// The README of `fixtures/aiortc` gives the number of report blocks that
    /// aiortc read, the chunks and the sources of 0004 that it read, and the
    /// lengths in octets that tcpdump read of the source descriptions and the
    /// goodbyes (`sdes 28`, `bye 8`); a report is the octets of the file
    /// that the others leave. aiortc does not print the chunks and the sources
    /// of 0000 to 0002: the program in that README writes one chunk with
    /// `RtcpSdesPacket.cname`, and the sources of each goodbye as
    /// `sources=[...]`. A length field is the octets over four, minus one.
    const AIORTC: [(&str, &[u8], &[Expected]); 5] = [
        (
            "0000",
            AIORTC_0000,
            &[
                Expected {
                    packet_type: PacketType::SENDER_REPORT,
                    count: 2,
                    body_start: 4,
                    body_length: 72,
                    padding: None,
                    length: 18,
                },
                Expected {
                    packet_type: PacketType::SOURCE_DESCRIPTION,
                    count: 1,
                    body_start: 80,
                    body_length: 24,
                    padding: None,
                    length: 6,
                },
                Expected {
                    packet_type: PacketType::GOODBYE,
                    count: 1,
                    body_start: 108,
                    body_length: 4,
                    padding: None,
                    length: 1,
                },
            ],
        ),
        (
            "0001",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0001.bin"),
            &[
                Expected {
                    packet_type: PacketType::RECEIVER_REPORT,
                    count: 1,
                    body_start: 4,
                    body_length: 28,
                    padding: None,
                    length: 7,
                },
                Expected {
                    packet_type: PacketType::SOURCE_DESCRIPTION,
                    count: 1,
                    body_start: 36,
                    body_length: 16,
                    padding: None,
                    length: 4,
                },
            ],
        ),
        (
            "0002",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0002.bin"),
            &[
                EMPTY_RECEIVER_REPORT,
                Expected {
                    packet_type: PacketType::GOODBYE,
                    count: 1,
                    body_start: 12,
                    body_length: 4,
                    padding: None,
                    length: 1,
                },
            ],
        ),
        (
            "0003",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0003.bin"),
            &[Expected {
                packet_type: PacketType::RECEIVER_REPORT,
                count: 31,
                body_start: 4,
                body_length: 748,
                padding: None,
                length: 187,
            }],
        ),
        (
            "0004",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0004.bin"),
            &[
                EMPTY_RECEIVER_REPORT,
                Expected {
                    packet_type: PacketType::SOURCE_DESCRIPTION,
                    count: 3,
                    body_start: 12,
                    body_length: 64,
                    padding: None,
                    length: 16,
                },
                Expected {
                    packet_type: PacketType::GOODBYE,
                    count: 3,
                    body_start: 80,
                    body_length: 12,
                    padding: None,
                    length: 3,
                },
            ],
        ),
    ];

    #[test]
    fn packets_that_aiortc_wrote_read_as_aiortc_and_tcpdump_read_them() {
        for (label, input, expected) in AIORTC {
            assert_reads(label, input, expected);
        }
    }

    /// The table of the README of `fixtures/pion` gives the subtype and the
    /// data of each application-defined packet, and tcpdump its length in
    /// octets (`type-0xcc 16`, `type-0xcc 12`): the body is the SSRC, the
    /// name and the data.
    const PION_APPLICATION_DEFINED: [(&str, &[u8], &[Expected]); 2] = [
        (
            "0001",
            PION_0001,
            &[Expected {
                packet_type: PacketType::APPLICATION_DEFINED,
                count: 0,
                body_start: 4,
                body_length: 12,
                padding: None,
                length: 3,
            }],
        ),
        (
            "0002",
            PION_0002,
            &[Expected {
                packet_type: PacketType::APPLICATION_DEFINED,
                count: 31,
                body_start: 4,
                body_length: 8,
                padding: None,
                length: 2,
            }],
        ),
    ];

    #[test]
    fn application_defined_packets_that_pion_wrote_read_as_pion_and_tcpdump_read_them() {
        for (label, input, expected) in PION_APPLICATION_DEFINED {
            assert_reads(label, input, expected);
        }
    }

    /// The README of `fixtures/webrtc-rs` gives the report blocks, the chunks
    /// and the sources that webrtc-rs read, and the lengths in octets that
    /// tcpdump read of the source description and the goodbye (`sdes 332`,
    /// `bye 12`); the receiver report is the octets of the file that they
    /// leave.
    const WEBRTC_RS: [(&str, &[u8], &[Expected]); 2] = [
        (
            "0000",
            include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0000.bin"),
            &[
                EMPTY_RECEIVER_REPORT,
                Expected {
                    packet_type: PacketType::SOURCE_DESCRIPTION,
                    count: 3,
                    body_start: 12,
                    body_length: 328,
                    padding: None,
                    length: 82,
                },
            ],
        ),
        (
            "0002",
            include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0002.bin"),
            &[
                EMPTY_RECEIVER_REPORT,
                Expected {
                    packet_type: PacketType::GOODBYE,
                    count: 1,
                    body_start: 12,
                    body_length: 8,
                    padding: None,
                    length: 2,
                },
            ],
        ),
    ];

    #[test]
    fn packets_that_webrtc_rs_wrote_read_as_webrtc_rs_and_tcpdump_read_them() {
        for (label, input, expected) in WEBRTC_RS {
            assert_reads(label, input, expected);
        }
    }

    /// The packet type of a packet, and the number of octets of its body.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PacketTypeAndBodyLength {
        packet_type: PacketType,
        body_length: usize,
    }

    /// The README of `fixtures/ffmpeg` gives the reports (none) that aiortc
    /// read of each sender report, and the lengths in octets that tcpdump read
    /// of the source description and the goodbye (`sdes 28`, `bye 8`); the
    /// sender report is the octets of the file that they leave. The README
    /// has no independent count of the chunks and the sources, so only the
    /// packet type and the length of the body of those packets are compared.
    const FFMPEG_SENDER_REPORT: Expected = Expected {
        packet_type: PacketType::SENDER_REPORT,
        count: 0,
        body_start: 4,
        body_length: 24,
        padding: None,
        length: 6,
    };

    /// The source description and the goodbye that follow the sender report
    /// in each file of `fixtures/ffmpeg/rtcp`, as the doc of
    /// [`FFMPEG_SENDER_REPORT`] says.
    const FFMPEG: [(&[u8], &[PacketTypeAndBodyLength]); 4] = {
        const SOURCE_DESCRIPTION: PacketTypeAndBodyLength = PacketTypeAndBodyLength {
            packet_type: PacketType::SOURCE_DESCRIPTION,
            body_length: 24,
        };
        const GOODBYE: PacketTypeAndBodyLength = PacketTypeAndBodyLength {
            packet_type: PacketType::GOODBYE,
            body_length: 4,
        };
        [
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0000.bin"),
                &[SOURCE_DESCRIPTION],
            ),
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0001.bin"),
                &[SOURCE_DESCRIPTION],
            ),
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0002.bin"),
                &[SOURCE_DESCRIPTION],
            ),
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0003.bin"),
                &[SOURCE_DESCRIPTION, GOODBYE],
            ),
        ]
    };

    #[test]
    fn packets_that_ffmpeg_sent_read_as_aiortc_and_tcpdump_read_them_to_the_end_of_each_file() {
        for (index, (input, after_sender_report)) in FFMPEG.into_iter().enumerate() {
            let packets = read_all(input).unwrap();
            let (first, rest) = packets.split_first().unwrap();
            let rest: Vec<PacketTypeAndBodyLength> = rest
                .iter()
                .map(|(packet, _, _)| PacketTypeAndBodyLength {
                    packet_type: packet.packet_type(),
                    body_length: packet.body().as_bytes().len(),
                })
                .collect();
            assert_eq!(
                (*first, rest.as_slice()),
                (
                    (
                        FFMPEG_SENDER_REPORT.packet(input),
                        FFMPEG_SENDER_REPORT.length,
                        false
                    ),
                    after_sender_report
                ),
                "{index:04}"
            );
        }
    }

    /// The README of `fixtures/pion` prints the packet of type 210 that
    /// follows the receiver report as the octets Pion wrote:
    /// `[135 210 0 2 1 2 3 4 5 6 7 8]`.
    #[test]
    fn a_packet_of_a_type_rfc_3550_does_not_define_keeps_its_count_and_its_octets() {
        let octets = [1, 2, 3, 4, 5, 6, 7, 8];
        let unknown = Packet::new(
            PacketType::from(210),
            Count::try_from(7).unwrap(),
            octets.as_slice(),
        )
        .unwrap();
        assert_eq!(
            read_all(PION_0007),
            Ok(vec![
                (EMPTY_RECEIVER_REPORT.packet(PION_0007), 1, false),
                (unknown, 2, false)
            ])
        );
    }

    /// RFC 3550 §6.7 has the application-dependent data a multiple of 32
    /// bits, and §6.4.1 the number of padding octets a multiple of four. The
    /// table of the README of `fixtures/pion` gives the data, `hi` and
    /// `three`, which Pion follows with 2 and 3 octets of padding, and
    /// tcpdump the lengths in octets (`type-0xcc 16`, `type-0xcc 20`).
    #[test]
    fn deviation_padding_that_pion_writes_after_application_dependent_data_is_kept_as_its_number_of_octets()
     {
        assert_reads(
            "0000",
            PION_0000,
            &[Expected {
                packet_type: PacketType::APPLICATION_DEFINED,
                count: 5,
                body_start: 4,
                body_length: 10,
                padding: Some(2),
                length: 3,
            }],
        );
        assert_reads(
            "0003",
            PION_0003,
            &[Expected {
                packet_type: PacketType::APPLICATION_DEFINED,
                count: 1,
                body_start: 4,
                body_length: 13,
                padding: Some(3),
                length: 4,
            }],
        );
    }

    /// The table of the README of `fixtures/pion` gives the data of 0000,
    /// `hi`, after the SSRC and the name: a body of 10 octets, which Pion
    /// follows with 2 octets of padding.
    #[test]
    fn deviation_body_that_pion_follows_with_padding_of_2_octets_cannot_build_a_packet_without_padding()
     {
        let (read, _) = Packet::decode_prefix(PION_0000).unwrap();
        assert_eq!(
            Packet::new(read.packet_type(), read.count(), read.body().as_bytes()),
            Err(InvalidBodyLength(10))
        );
    }

    /// RFC 3550 §6.6 pads the reason for leaving with null octets, and
    /// §6.4.1 has the number of padding octets a multiple of four. The README
    /// of `fixtures/pion` (Source descriptions and goodbyes) says that
    /// webrtc-rs sets the padding bit of this goodbye to pad the reason with
    /// one octet of padding; the README of `fixtures/webrtc-rs` gives the two
    /// sources and the reason of 18 octets that webrtc-rs read, and the
    /// length in octets that tcpdump read (`bye 32`).
    #[test]
    fn deviation_padding_that_webrtc_rs_writes_after_a_reason_for_leaving_is_kept_as_its_number_of_octets()
     {
        assert_reads(
            "0001",
            WEBRTC_RS_0001,
            &[
                EMPTY_RECEIVER_REPORT,
                Expected {
                    packet_type: PacketType::GOODBYE,
                    count: 2,
                    body_start: 12,
                    body_length: 27,
                    padding: Some(1),
                    length: 7,
                },
            ],
        );
    }

    /// The octets that `packet` writes into a buffer of its encoded length.
    fn written(packet: Packet<'_>) -> Vec<u8> {
        let mut buffer = vec![0; packet.encoded_len()];
        packet.encode(&mut buffer).unwrap();
        buffer
    }

    /// The octets that the packets of `input`, read one after another with
    /// `decode_prefix` to its end, write one after another.
    fn written_back(input: &[u8]) -> Vec<u8> {
        read_all(input)
            .unwrap()
            .into_iter()
            .flat_map(|(packet, _, _)| written(packet))
            .collect()
    }

    /// Checks that the packets of `input`, which `label` names, are written
    /// back as `input`, and that each of `expected`, built with
    /// `Packet::new`, is written as its octets of `input`.
    fn assert_writes(label: &str, input: &[u8], expected: &[Expected]) {
        let built: Vec<Vec<u8>> = expected
            .iter()
            .map(|packet| written(packet.packet(input)))
            .collect();
        let octets: Vec<Vec<u8>> = expected
            .iter()
            .map(|packet| {
                let start = packet.body_start.checked_sub(4).unwrap();
                let end = packet.body_start.checked_add(packet.body_length).unwrap();
                input.get(start..end).unwrap().to_vec()
            })
            .collect();
        assert_eq!(
            (written_back(input), built),
            (input.to_vec(), octets),
            "{label}"
        );
    }

    #[test]
    fn packets_that_aiortc_wrote_are_written_back_as_their_octets_and_built_as_aiortc_and_tcpdump_read_them()
     {
        for (label, input, expected) in AIORTC {
            assert_writes(label, input, expected);
        }
    }

    #[test]
    fn application_defined_packets_that_pion_wrote_are_written_back_as_their_octets_and_built_as_pion_and_tcpdump_read_them()
     {
        for (label, input, expected) in PION_APPLICATION_DEFINED {
            assert_writes(label, input, expected);
        }
    }

    #[test]
    fn packets_that_webrtc_rs_wrote_are_written_back_as_their_octets_and_built_as_webrtc_rs_and_tcpdump_read_them()
     {
        for (label, input, expected) in WEBRTC_RS {
            assert_writes(label, input, expected);
        }
    }

    #[test]
    fn packets_that_ffmpeg_sent_are_written_back_as_their_octets_and_a_sender_report_built_as_aiortc_and_tcpdump_read_it()
     {
        for (index, (input, _)) in FFMPEG.into_iter().enumerate() {
            assert_writes(&format!("{index:04}"), input, &[FFMPEG_SENDER_REPORT]);
        }
    }

    /// The README of `fixtures/pion` prints the packet of type 210 that
    /// follows the receiver report as the octets Pion wrote:
    /// `[135 210 0 2 1 2 3 4 5 6 7 8]`.
    #[test]
    fn a_packet_of_a_type_rfc_3550_does_not_define_is_written_back_as_its_octets() {
        assert_writes(
            "0007",
            PION_0007,
            &[
                EMPTY_RECEIVER_REPORT,
                Expected {
                    packet_type: PacketType::from(210),
                    count: 7,
                    body_start: 12,
                    body_length: 8,
                    padding: None,
                    length: 2,
                },
            ],
        );
    }

    /// 0000 of `fixtures/pion`, whose padding of 2 octets Pion fills with
    /// the number 2, with the octet of its padding before the last zero.
    const PION_0000_WITH_ZEROS_BEFORE_THE_LAST_PADDING_OCTET: [u8; 16] = [
        0xa5, 0xcc, 0x00, 0x03, 0x12, 0x34, 0x56, 0x78, 0x54, 0x45, 0x53, 0x54, 0x68, 0x69, 0x00,
        0x02,
    ];

    /// The table of the README of `fixtures/pion` gives the data, `hi` and
    /// `three`, which Pion follows with 2 and 3 octets of padding, each
    /// octet holding their number.
    #[test]
    fn deviation_padding_that_pion_writes_after_application_dependent_data_is_written_back_with_its_number_of_octets_and_zeros_before_the_last()
     {
        assert_eq!(
            (written_back(PION_0000), written_back(PION_0003)),
            (
                PION_0000_WITH_ZEROS_BEFORE_THE_LAST_PADDING_OCTET.to_vec(),
                vec![
                    0xa1, 0xcc, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04, 0x70, 0x69, 0x6f, 0x6e, 0x74,
                    0x68, 0x72, 0x65, 0x65, 0x00, 0x00, 0x03
                ]
            )
        );
    }

    /// The README of `fixtures/pion` (Source descriptions and goodbyes) says
    /// that webrtc-rs pads the reason for leaving of this goodbye with one
    /// octet of padding, which is the octet that holds the number.
    #[test]
    fn deviation_padding_that_webrtc_rs_writes_after_a_reason_for_leaving_is_written_back_with_its_number_of_octets()
     {
        assert_eq!(
            written_back(WEBRTC_RS_0001),
            vec![
                0x80, 0xc9, 0x00, 0x01, 0x0a, 0x0b, 0x0c, 0x0d, 0xa2, 0xcb, 0x00, 0x07, 0x0a, 0x0b,
                0x0c, 0x0d, 0x12, 0x34, 0x56, 0x78, 0x12, 0x63, 0x61, 0x6d, 0x65, 0x72, 0x61, 0x20,
                0x6d, 0x61, 0x6c, 0x66, 0x75, 0x6e, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x01
            ]
        );
    }

    /// 0000 of `fixtures/pion` has padding, so every part is written.
    #[test]
    fn a_buffer_shorter_than_the_packet_is_too_small_and_left_as_it_was() {
        let (packet, _) = Packet::decode_prefix(PION_0000).unwrap();
        for buffer_length in 0..PION_0000_WITH_ZEROS_BEFORE_THE_LAST_PADDING_OCTET.len() {
            let mut buffer = vec![0xee; buffer_length];
            assert_eq!(
                (packet.encode(&mut buffer), buffer),
                (Err(BufferTooSmall), vec![0xee; buffer_length]),
                "{buffer_length}"
            );
        }
    }

    /// 0000 of `fixtures/pion` has padding, so every part is written.
    #[test]
    fn a_buffer_as_long_as_the_packet_or_longer_gets_the_packet_at_its_start_and_the_rest_as_it_was()
     {
        let (packet, _) = Packet::decode_prefix(PION_0000).unwrap();
        let length = PION_0000_WITH_ZEROS_BEFORE_THE_LAST_PADDING_OCTET.len();
        for buffer_length in [length, length.checked_add(1).unwrap(), 1500] {
            let mut buffer = vec![0xee; buffer_length];
            let result = packet.encode(&mut buffer);
            let after = vec![0xee; buffer_length.checked_sub(length).unwrap()];
            assert_eq!(
                (result, buffer),
                (
                    Ok(()),
                    [
                        PION_0000_WITH_ZEROS_BEFORE_THE_LAST_PADDING_OCTET.as_slice(),
                        &after
                    ]
                    .concat()
                ),
                "{buffer_length}"
            );
        }
    }

    /// `packet` with its first `length` octets only.
    fn truncated(packet: &[u8], length: usize) -> &[u8] {
        packet.get(..length).unwrap()
    }

    /// `packet` with the octet at `index` replaced by `change` of it.
    fn changed(packet: &[u8], index: usize, change: impl Fn(u8) -> u8) -> Vec<u8> {
        let mut octets = packet.to_vec();
        let octet = octets.get_mut(index).unwrap();
        *octet = change(*octet);
        octets
    }

    #[test]
    fn fewer_than_four_octets_are_a_truncated_packet_that_needs_its_first_word_whatever_their_version()
     {
        let version_0 = changed(PION_0001, 0, |octet| octet & 0x3f);
        for length in 0..4 {
            for packet in [PION_0001, version_0.as_slice()] {
                assert_eq!(
                    Packet::decode_prefix(truncated(packet, length)),
                    Err(Error::TruncatedPacket {
                        needed: 4,
                        found: length
                    }),
                    "{length}"
                );
            }
        }
    }

    #[test]
    fn a_version_other_than_2_is_unsupported_before_the_octets_that_the_length_field_gives() {
        for version in [0, 1, 3] {
            let packet = changed(PION_0001, 0, |octet| octet & 0x3f | version << 6);
            for length in [4, packet.len()] {
                assert_eq!(
                    Packet::decode_prefix(truncated(&packet, length)),
                    Err(Error::UnsupportedVersion(version)),
                    "{version} {length}"
                );
            }
        }
    }

    /// The sender report at the start of 0000 of `fixtures/aiortc` has the
    /// length field 18: 76 octets.
    #[test]
    fn octets_that_end_before_the_length_field_says_are_a_truncated_packet_that_needs_every_word() {
        let with_padding_bit = changed(AIORTC_0000, 0, |octet| octet | 0x20);
        for length in 4..76 {
            for packet in [AIORTC_0000, with_padding_bit.as_slice()] {
                assert_eq!(
                    Packet::decode_prefix(truncated(packet, length)),
                    Err(Error::TruncatedPacket {
                        needed: 76,
                        found: length
                    }),
                    "{length}"
                );
            }
        }
    }

    /// The octets after the packet are returned whatever they hold: here,
    /// a first word that is not an RTCP packet's, and then nothing.
    #[test]
    fn the_octets_after_the_packet_are_returned_as_they_are() {
        let followed = [PION_0001, &[0xff, 0xff]].concat();
        assert_eq!(
            Packet::decode_prefix(&followed),
            Ok((
                Packet::new(
                    PacketType::APPLICATION_DEFINED,
                    Count::try_from(0).unwrap(),
                    PION_0001.get(4..).unwrap()
                )
                .unwrap(),
                [0xff, 0xff].as_slice()
            ))
        );
    }

    /// Version 2 with the padding bit set, count 31, packet type 204 and the
    /// length field 0.
    #[test]
    fn the_padding_bit_with_no_octet_after_the_first_word_is_missing_padding() {
        assert_eq!(
            Packet::decode_prefix(&[0xbf, 204, 0, 0]),
            Err(Error::MissingPadding)
        );
    }

    /// 12 octets follow the first word of 0000 of `fixtures/pion`, whose last
    /// octet holds the number of padding octets.
    #[test]
    fn a_padding_octet_count_of_zero_or_beyond_the_octets_after_the_first_word_is_invalid() {
        for octet_count in [0, 13, 255] {
            assert_eq!(
                Packet::decode_prefix(&changed(PION_0000, 15, |_| octet_count)),
                Err(Error::InvalidPaddingOctetCount(octet_count)),
                "{octet_count}"
            );
        }
    }

    #[test]
    fn padding_may_take_every_octet_after_the_first_word_and_leave_the_body_empty() {
        let only_padding = changed(PION_0000, 15, |_| 12);
        assert_reads(
            "0000 of fixtures/pion with the last octet 12",
            &only_padding,
            &[Expected {
                packet_type: PacketType::APPLICATION_DEFINED,
                count: 5,
                body_start: 4,
                body_length: 0,
                padding: Some(12),
                length: 3,
            }],
        );
    }

    /// A body of 65535 words, as many as the length field counts after the
    /// first word.
    #[test]
    fn a_packet_built_has_no_padding_and_a_length_field_that_counts_its_first_word_and_body() {
        let longest = vec![0; 262_140];
        let packet = |body: &[u8]| {
            let packet = Packet::new(
                PacketType::APPLICATION_DEFINED,
                Count::try_from(0).unwrap(),
                body,
            )
            .unwrap();
            (packet.length(), packet.padding(), packet.padding_bit())
        };
        assert_eq!(
            (packet(&[]), packet(&[0; 4]), packet(&longest)),
            ((0, None, false), (1, None, false), (65535, None, false))
        );
    }

    #[test]
    fn a_count_is_a_value_of_five_bits() {
        assert_eq!(
            (
                Count::try_from(0).map(Count::get),
                Count::try_from(31).map(Count::get)
            ),
            (Ok(0), Ok(31))
        );
        for value in [32, 255] {
            let error = Count::try_from(value).unwrap_err();
            assert_eq!(
                (error.get(), error.to_string()),
                (value, format!("out-of-range count {value}"))
            );
        }
    }

    #[test]
    fn a_packet_is_built_only_with_a_body_of_whole_32_bit_words_as_many_as_the_length_field_counts_after_the_first_word()
     {
        let octets = vec![0; 262_144];
        let build = |length: usize| {
            Packet::new(
                PacketType::APPLICATION_DEFINED,
                Count::try_from(0).unwrap(),
                truncated(&octets, length),
            )
        };
        for length in [0, 4, 262_140] {
            assert_eq!(
                build(length).map(|packet| packet.body().as_bytes().len()),
                Ok(length)
            );
        }
        for (length, text) in [
            (3, "body length 3 is not a multiple of 4"),
            (262_142, "body length 262142 is not a multiple of 4"),
            (262_144, "out-of-range body length 262144"),
        ] {
            let error = build(length).unwrap_err();
            assert_eq!((error.get(), error.to_string()), (length, text.to_string()));
        }
    }

    #[test]
    fn bodies_are_equal_when_their_octets_are_and_debug_prints_their_length() {
        fn body(octets: &[u8]) -> Body<'_> {
            Packet::new(
                PacketType::APPLICATION_DEFINED,
                Count::try_from(0).unwrap(),
                octets,
            )
            .unwrap()
            .body()
        }
        let octets = [0xaa; 8];
        let copy = octets;
        assert_eq!(body(&octets), body(&copy));
        assert_ne!(body(&octets), body(&[0xab; 8]));
        assert_eq!(format!("{:?}", body(&octets)), "Body { len: 8 }");
    }
}
