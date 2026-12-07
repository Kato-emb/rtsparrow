use core::fmt;
use core::num::NonZeroU8;

use super::{Error, PacketType};
use crate::VERSION;
use crate::codec::Reader;

/// The position of the version in the first octet of an RTCP packet: its two
/// most significant bits, shifted down by this many bits.
const VERSION_SHIFT: u32 = 6;

/// The padding bit in the first octet of an RTCP packet.
const PADDING_BIT: u8 = 0x20;

/// The five least significant bits of the first octet of an RTCP packet, the
/// reception report count, the source count or the subtype.
const COUNT_MASK: u8 = 0x1f;

/// The number of octets in a 32-bit word, the unit of the length field.
const OCTETS_PER_WORD: usize = 4;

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
/// no padding. A packet that [`Packet::decode_prefix`] read may have padding
/// whose number of octets is not a multiple of four; its body and its padding
/// then make whole 32-bit words together.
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
    /// The RTCP packet of `packet_type` with `count` and `body`, and no
    /// padding.
    pub fn new(packet_type: PacketType, count: Count, body: Body<'a>) -> Self {
        Self {
            packet_type,
            count,
            body,
            padding: None,
        }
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
            needed: OCTETS_PER_WORD,
            found,
        })?;
        let version = first_octet >> VERSION_SHIFT;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }

        let after_first_word_length = usize::from(length) * OCTETS_PER_WORD;
        let Some(after_first_word) = reader.read_slice(after_first_word_length) else {
            #[expect(
                clippy::expect_used,
                clippy::missing_panics_doc,
                reason = "the words that the 16-bit length field counts, and one word more, take \
                          fewer octets than a usize counts, since usize has at least 32 bits"
            )]
            let needed = OCTETS_PER_WORD
                .checked_add(after_first_word_length)
                .expect("the octets of an RTCP packet should fit a usize");
            return Err(Error::TruncatedPacket { needed, found });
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
            // The body is built without the check of its TryFrom: with padding
            // whose number of octets is not a multiple of four, it is not whole
            // words, and its words are as many as the 16-bit length field
            // counts at most.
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
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "a Packet holds a first word, a body and padding that make whole 32-bit \
                      words, at most one more than the 16-bit length field counts"
        )]
        let length = OCTETS_PER_WORD
            .checked_add(self.body.0.len())
            .and_then(|octets| {
                octets.checked_add(self.padding.map_or(0, |padding| usize::from(padding.get())))
            })
            .filter(|&octets| is_whole_words(octets))
            .and_then(|octets| (octets / OCTETS_PER_WORD).checked_sub(1))
            .and_then(|words| u16::try_from(words).ok())
            .expect("an RTCP packet should be whole 32-bit words, one more than the length field counts");
        length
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
/// when their octets are.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Body<'a>(&'a [u8]);

impl<'a> Body<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> TryFrom<&'a [u8]> for Body<'a> {
    type Error = InvalidBodyLength;

    /// The body `octets`, or an error if their number is not a multiple of
    /// four or is more than 65535 words.
    fn try_from(octets: &'a [u8]) -> Result<Self, Self::Error> {
        let length = octets.len();
        // The length field counts the words of the packet minus one, which
        // are the words of the body: a body fits it when its octets are whole
        // words, and their number fits 16 bits.
        if !is_whole_words(length) || u16::try_from(length / OCTETS_PER_WORD).is_err() {
            return Err(InvalidBodyLength(length));
        }
        Ok(Self(octets))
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

/// Whether `octets` octets make a whole number of 32-bit words.
fn is_whole_words(octets: usize) -> bool {
    octets % OCTETS_PER_WORD == 0
}

/// A number of octets that the body of an RTCP packet cannot have: it is not
/// a multiple of four, or it is more than 65535 32-bit words.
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

    /// The octets of `input` from `start`, `length` of them.
    fn octets(input: &[u8], start: usize, length: usize) -> &[u8] {
        input
            .get(start..start.checked_add(length).unwrap())
            .unwrap()
    }

    /// The packet of `packet_type` and `count` whose body is the
    /// `body_length` octets of `input` from `body_start`, with no padding.
    fn packet(
        input: &[u8],
        packet_type: u8,
        count: u8,
        body_start: usize,
        body_length: usize,
    ) -> Packet<'_> {
        Packet::new(
            PacketType::from(packet_type),
            Count::try_from(count).unwrap(),
            Body::try_from(octets(input, body_start, body_length)).unwrap(),
        )
    }

    /// The packet of `packet_type` and `count` whose body is the
    /// `body_length` octets of `input` from `body_start`, which need not be
    /// whole 32-bit words, with `padding_octet_count` octets of padding.
    fn padded_packet(
        input: &[u8],
        packet_type: u8,
        count: u8,
        body_start: usize,
        body_length: usize,
        padding_octet_count: u8,
    ) -> Packet<'_> {
        Packet {
            packet_type: PacketType::from(packet_type),
            count: Count::try_from(count).unwrap(),
            body: Body(octets(input, body_start, body_length)),
            padding: Some(Padding(NonZeroU8::new(padding_octet_count).unwrap())),
        }
    }

    /// The packets that `decode_prefix` reads one after another from `input`
    /// up to its end, each with its length field.
    fn read_all(input: &[u8]) -> Result<Vec<(Packet<'_>, u16)>, Error> {
        let mut packets = Vec::new();
        let mut rest = input;
        while !rest.is_empty() {
            let (packet, after) = Packet::decode_prefix(rest)?;
            packets.push((packet, packet.length()));
            rest = after;
        }
        Ok(packets)
    }

    /// A packet with no padding, as its packet type, its count, the start and
    /// the length of its body in the octets read, and its length field.
    type ReadPacket = (u8, u8, usize, usize, u16);

    /// The packet type of a packet, and the number of octets of its body.
    type TypeAndBodyLength = (PacketType, usize);

    /// Checks that `input`, which `label` names, reads as `packets`, each
    /// its packet type, its count, the start and the length of its body in
    /// `input`, and its length field, with no padding.
    fn assert_reads(label: &str, input: &[u8], packets: &[ReadPacket]) {
        let expected: Vec<(Packet<'_>, u16)> = packets
            .iter()
            .map(|&(packet_type, count, body_start, body_length, length)| {
                (
                    packet(input, packet_type, count, body_start, body_length),
                    length,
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
    #[test]
    fn packets_that_aiortc_wrote_read_as_aiortc_and_tcpdump_read_them() {
        assert_reads(
            "0000",
            AIORTC_0000,
            &[
                (200, 2, 4, 72, 18),
                (202, 1, 80, 24, 6),
                (203, 1, 108, 4, 1),
            ],
        );
        assert_reads(
            "0001",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0001.bin"),
            &[(201, 1, 4, 28, 7), (202, 1, 36, 16, 4)],
        );
        assert_reads(
            "0002",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0002.bin"),
            &[(201, 0, 4, 4, 1), (203, 1, 12, 4, 1)],
        );
        assert_reads(
            "0003",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0003.bin"),
            &[(201, 31, 4, 748, 187)],
        );
        assert_reads(
            "0004",
            include_bytes!("../../../../fixtures/aiortc/rtcp/0004.bin"),
            &[(201, 0, 4, 4, 1), (202, 3, 12, 64, 16), (203, 3, 80, 12, 3)],
        );
    }

    /// The table of the README of `fixtures/pion` gives the subtype and the
    /// data of each application-defined packet, and tcpdump its length in
    /// octets (`type-0xcc 16`, `type-0xcc 12`): the body is the SSRC, the
    /// name and the data.
    #[test]
    fn application_defined_packets_that_pion_wrote_read_as_pion_and_tcpdump_read_them() {
        assert_reads("0001", PION_0001, &[(204, 0, 4, 12, 3)]);
        assert_reads("0002", PION_0002, &[(204, 31, 4, 8, 2)]);
    }

    /// The README of `fixtures/webrtc-rs` gives the report blocks, the chunks
    /// and the sources that webrtc-rs read, and the lengths in octets that
    /// tcpdump read of the source description and the goodbye (`sdes 332`,
    /// `bye 12`); the receiver report is the octets of the file that they
    /// leave.
    #[test]
    fn packets_that_webrtc_rs_wrote_read_as_webrtc_rs_and_tcpdump_read_them() {
        assert_reads(
            "0000",
            include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0000.bin"),
            &[(201, 0, 4, 4, 1), (202, 3, 12, 328, 82)],
        );
        assert_reads(
            "0002",
            include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0002.bin"),
            &[(201, 0, 4, 4, 1), (203, 1, 12, 8, 2)],
        );
    }

    /// The README of `fixtures/ffmpeg` gives the reports (none) that aiortc
    /// read of each sender report, and the lengths in octets that tcpdump read
    /// of the source description and the goodbye (`sdes 28`, `bye 8`); the
    /// sender report is the octets of the file that they leave. The README
    /// has no independent count of the chunks and the sources, so only the
    /// packet type and the length of the body of those packets are compared.
    #[test]
    fn packets_that_ffmpeg_sent_read_as_aiortc_and_tcpdump_read_them_to_the_end_of_each_file() {
        let sdes = (PacketType::SOURCE_DESCRIPTION, 24);
        let bye = (PacketType::GOODBYE, 4);
        let cases: [(&[u8], &[TypeAndBodyLength]); 4] = [
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0000.bin"),
                &[sdes],
            ),
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0001.bin"),
                &[sdes],
            ),
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0002.bin"),
                &[sdes],
            ),
            (
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0003.bin"),
                &[sdes, bye],
            ),
        ];
        for (index, (input, after_sender_report)) in cases.into_iter().enumerate() {
            let packets = read_all(input).unwrap();
            let (first, rest) = packets.split_first().unwrap();
            let rest: Vec<TypeAndBodyLength> = rest
                .iter()
                .map(|(packet, _)| (packet.packet_type(), packet.body().as_bytes().len()))
                .collect();
            assert_eq!(
                (*first, rest.as_slice()),
                ((packet(input, 200, 0, 4, 24), 6), after_sender_report),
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
            Body::try_from(octets.as_slice()).unwrap(),
        );
        assert_eq!(
            read_all(PION_0007),
            Ok(vec![(packet(PION_0007, 201, 0, 4, 4), 1), (unknown, 2)])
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
        assert_eq!(
            read_all(PION_0000),
            Ok(vec![(padded_packet(PION_0000, 204, 5, 4, 10, 2), 3)])
        );
        assert_eq!(
            read_all(PION_0003),
            Ok(vec![(padded_packet(PION_0003, 204, 1, 4, 13, 3), 4)])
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
        let packets = read_all(WEBRTC_RS_0001).unwrap();
        let read: Vec<(Packet<'_>, u16, bool)> = packets
            .iter()
            .map(|&(packet, length)| (packet, length, packet.padding_bit()))
            .collect();
        assert_eq!(
            read,
            vec![
                (packet(WEBRTC_RS_0001, 201, 0, 4, 4), 1, false),
                (padded_packet(WEBRTC_RS_0001, 203, 2, 12, 27, 1), 7, true),
            ]
        );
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
            Ok((packet(PION_0001, 204, 0, 4, 12), [0xff, 0xff].as_slice()))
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
        assert_eq!(
            Packet::decode_prefix(&only_padding).map(|(packet, rest)| (
                packet,
                packet.length(),
                rest
            )),
            Ok((
                padded_packet(&only_padding, 204, 5, 4, 0, 12),
                3,
                [].as_slice()
            ))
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
                Body::try_from(body).unwrap(),
            );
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
    fn a_body_is_whole_32_bit_words_as_many_as_the_length_field_counts() {
        let octets = vec![0; 262_144];
        for length in [0, 4, 262_140] {
            assert_eq!(
                Body::try_from(truncated(&octets, length)).map(|body| body.as_bytes().len()),
                Ok(length)
            );
        }
        for (length, text) in [
            (3, "body length 3 is not a multiple of 4"),
            (262_142, "body length 262142 is not a multiple of 4"),
            (262_144, "out-of-range body length 262144"),
        ] {
            let error = Body::try_from(truncated(&octets, length)).unwrap_err();
            assert_eq!((error.get(), error.to_string()), (length, text.to_string()));
        }
    }

    #[test]
    fn bodies_are_equal_when_their_octets_are_and_debug_prints_their_length() {
        let octets = [0xaa; 8];
        let copy = octets;
        assert_eq!(
            Body::try_from(octets.as_slice()),
            Body::try_from(copy.as_slice())
        );
        assert_ne!(
            Body::try_from(octets.as_slice()),
            Body::try_from([0xab; 8].as_slice())
        );
        assert_eq!(
            format!("{:?}", Body::try_from(octets.as_slice()).unwrap()),
            "Body { len: 8 }"
        );
    }
}
