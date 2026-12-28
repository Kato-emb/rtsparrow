//! The part that every RTCP packet has in common (RFC 3550 §6.1 and §6.4.1).

use core::fmt;
use core::iter::FusedIterator;

use super::Error;
use crate::codec::{Decode, Encode, Reader, Writer};

const VERSION: u8 = 2;
const HEADER_LEN: usize = 4;

/// The packet type of an RTCP packet (RFC 3550 §12.1).
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketType(u8);

impl PacketType {
    /// The sender report.
    #[doc(alias = "SR")]
    pub const SENDER_REPORT: Self = Self(200);
    /// The receiver report.
    #[doc(alias = "RR")]
    pub const RECEIVER_REPORT: Self = Self(201);
    /// The source description.
    #[doc(alias = "SDES")]
    pub const SOURCE_DESCRIPTION: Self = Self(202);
    /// The goodbye.
    #[doc(alias = "BYE")]
    pub const GOODBYE: Self = Self(203);
    /// The application-defined packet.
    #[doc(alias = "APP")]
    pub const APPLICATION_DEFINED: Self = Self(204);

    /// Creates a packet type from its numeric value.
    ///
    /// Every value is accepted: "An implementation SHOULD ignore incoming RTCP
    /// packets with types unknown to it" (RFC 3550 §6.1), so an unknown type is
    /// not an error.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The first 32-bit word of an RTCP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Header {
    /// Whether the packet ends with padding.
    pub(super) padding: bool,
    /// Five bits. This is checked when encoding.
    pub(super) count: u8,
    /// The packet type.
    pub(super) packet_type: PacketType,
    /// The octets of the packet, counting this header and the padding.
    ///
    /// They are a whole number of 32-bit words, at most 65536. This is checked
    /// when encoding.
    pub(super) packet_len: usize,
}

impl Decode<'_> for Header {
    type Error = Error;

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let first = r.read_u8()?;
        if first >> 6 != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let packet_type = PacketType::new(r.read_u8()?);
        let length = usize::from(r.read_u16()?);
        Ok(Self {
            padding: first & 0x20 != 0,
            count: first & 0x1f,
            packet_type,
            packet_len: length.saturating_add(1).saturating_mul(4),
        })
    }
}

impl Encode for Header {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        HEADER_LEN
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        if self.count > 0x1f {
            return Err(Error::CountTooLarge);
        }
        if self.packet_len % 4 != 0 {
            return Err(Error::IncompleteRtcpWord);
        }
        let length = (self.packet_len / 4)
            .checked_sub(1)
            .and_then(|length| u16::try_from(length).ok())
            .ok_or(Error::TooManyRtcpWords)?;
        w.write_u8((VERSION << 6) | (u8::from(self.padding) << 5) | self.count)?;
        w.write_u8(self.packet_type.get())?;
        w.write_u16(length)?;
        Ok(())
    }
}

/// The number of null octets from `position` to the next 32-bit boundary.
///
/// `position` is counted from a 32-bit boundary.
pub(super) const fn null_octets_to_boundary(position: usize) -> usize {
    4_usize.saturating_sub(position % 4) % 4
}

/// An RTCP packet of any packet type (RFC 3550 §6.1).
///
/// A received packet comes out of a [`CompoundPacket`] as a `Packet` first,
/// because its packet type is not known before. A type for the packets of one
/// packet type converts from it with [`TryFrom`]. A packet whose packet type
/// this crate does not know stays a `Packet`, for the caller to ignore or to
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The packet type.
    pub packet_type: PacketType,
    /// The five bits after the padding bit. What they hold depends on the packet
    /// type: the reception report count (RC), the source count (SC) or the
    /// subtype.
    ///
    /// The value is at most 31. This is checked when encoding.
    pub count: u8,
    /// The octets after the four-octet header, without the padding.
    ///
    /// They are a whole number of 32-bit words. This is checked when encoding.
    pub body: &'a [u8],
    /// The number of padding octets, counting the last one, which holds this
    /// count. Zero is no padding.
    ///
    /// It is a multiple of four. This is checked when encoding.
    ///
    /// Only the number is kept. Decoding discards the content of the padding
    /// octets, and encoding writes zeros before the count, so a packet padded
    /// with other values does not encode to the octets it was decoded from.
    pub padding: u8,
}

impl Packet<'_> {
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
    /// - [`Error::IncompletePaddingWord`] if `padding` is not a multiple of four.
    /// - [`Error::CountTooLarge`] if `count` is above 31.
    /// - [`Error::IncompleteRtcpWord`] if `body` is not a whole number of 32-bit
    ///   words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header and the padding.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::IncompletePaddingWord`] if `padding` is not a multiple of four.
    /// - [`Error::CountTooLarge`] if `count` is above 31.
    /// - [`Error::IncompleteRtcpWord`] if `body` is not a whole number of 32-bit
    ///   words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header and the padding.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> Decode<'a> for Packet<'a> {
    type Error = Error;

    fn decode(r: &mut Reader<'a>) -> Result<Self, Error> {
        let header = Header::decode(r)?;
        let after_header = r.read_slice(header.packet_len.saturating_sub(HEADER_LEN))?;
        let padding = if header.padding {
            match after_header.last() {
                None => return Err(Error::UnexpectedEof),
                Some(0) => return Err(Error::MissingPadding),
                Some(count) if count % 4 != 0 => return Err(Error::IncompletePaddingWord),
                Some(&count) => count,
            }
        } else {
            0
        };
        let body = after_header
            .len()
            .checked_sub(usize::from(padding))
            .and_then(|len| after_header.get(..len))
            .ok_or(Error::TooManyPaddingOctets)?;
        Ok(Self {
            packet_type: header.packet_type,
            count: header.count,
            body,
            padding,
        })
    }
}

impl Encode for Packet<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        HEADER_LEN
            .saturating_add(self.body.len())
            .saturating_add(usize::from(self.padding))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        if self.padding % 4 != 0 {
            return Err(Error::IncompletePaddingWord);
        }
        Header {
            padding: self.padding != 0,
            count: self.count,
            packet_type: self.packet_type,
            packet_len: self.encoded_len(),
        }
        .encode(w)?;
        w.write_slice(self.body)?;
        if let Some(zeros) = self.padding.checked_sub(1) {
            w.write_zeros(usize::from(zeros))?;
            w.write_u8(self.padding)?;
        }
        Ok(())
    }
}

/// A compound RTCP packet: the RTCP packets of one datagram, one or more
/// (RFC 3550 §6.1).
///
/// It holds the octets of the wire format. Of each packet, the version, the
/// length and the count of padding octets are checked, so iterating over the
/// packets does not fail.
///
/// Not checked are the content of each packet, which depends on its type, and
/// the combination of the packets: that there are at least two, that the first
/// is a report packet, that an SDES packet with a CNAME item is included, and
/// that only the last has padding.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct CompoundPacket([u8]);

impl CompoundPacket {
    /// Checks that `bytes` is a sequence of RTCP packets and borrows it as one.
    ///
    /// # Errors
    ///
    /// The packets are checked one after another. For each, in the order of the
    /// checks:
    ///
    /// - [`Error::UnsupportedVersion`] if the version is not 2.
    /// - [`Error::UnexpectedEof`] if `bytes` ends within the header or before the
    ///   length of the packet, or if the padding bit is set and no octet follows
    ///   the header. Empty input fails with this error too: a compound packet has
    ///   at least one packet.
    /// - [`Error::MissingPadding`] if the padding bit is set and the count of
    ///   padding octets is zero.
    /// - [`Error::IncompletePaddingWord`] if that count is not a multiple of
    ///   four.
    /// - [`Error::TooManyPaddingOctets`] if that count exceeds the octets after
    ///   the header.
    pub fn from_bytes(bytes: &[u8]) -> Result<&CompoundPacket, Error> {
        let mut r = Reader::new(bytes);
        loop {
            Packet::decode(&mut r)?;
            if r.remaining() == 0 {
                return Ok(Self::from_bytes_unchecked(bytes));
            }
        }
    }

    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &CompoundPacket {
        // SAFETY: `CompoundPacket` is `#[repr(transparent)]` over `[u8]`, so the
        // two references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const CompoundPacket) }
    }

    /// The octets of the wire format.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Iterates over the packets in the order of the wire format.
    pub fn iter(&self) -> CompoundPacketIter<'_> {
        CompoundPacketIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as packets.
impl fmt::Debug for CompoundPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a CompoundPacket {
    type Item = Packet<'a>;
    type IntoIter = CompoundPacketIter<'a>;

    fn into_iter(self) -> CompoundPacketIter<'a> {
        self.iter()
    }
}

/// An iterator over the packets of a [`CompoundPacket`].
#[derive(Debug, Clone)]
pub struct CompoundPacketIter<'a> {
    r: Reader<'a>,
}

impl<'a> Iterator for CompoundPacketIter<'a> {
    type Item = Packet<'a>;

    fn next(&mut self) -> Option<Packet<'a>> {
        Packet::decode(&mut self.r).ok()
    }
}

impl FusedIterator for CompoundPacketIter<'_> {}

#[cfg(test)]
impl<'a> Packet<'a> {
    /// Reads a packet that must fill `bytes`.
    pub(crate) fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        let packet = Self::decode(&mut r)?;
        if r.remaining() == 0 {
            Ok(packet)
        } else {
            Err(Error::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{format, vec};

    use super::*;

    /// V=2, and every other field zero or empty.
    const MINIMAL: [u8; 4] = [0x80, 0x00, 0x00, 0x00];

    #[rustfmt::skip]
    const FULL: [u8; 16] = [
        0xa5, 0xcc, 0x00, 0x03,
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
        0x00, 0x00, 0x00, 0x04,
    ];

    fn minimal() -> Packet<'static> {
        Packet {
            packet_type: PacketType::new(0),
            count: 0,
            body: &[],
            padding: 0,
        }
    }

    fn full() -> Packet<'static> {
        Packet {
            packet_type: PacketType::APPLICATION_DEFINED,
            count: 5,
            body: &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            padding: 4,
        }
    }

    #[test]
    fn packet_types_have_the_values_of_the_specification() {
        for (packet_type, value) in [
            (PacketType::SENDER_REPORT, 200),
            (PacketType::RECEIVER_REPORT, 201),
            (PacketType::SOURCE_DESCRIPTION, 202),
            (PacketType::GOODBYE, 203),
            (PacketType::APPLICATION_DEFINED, 204),
        ] {
            assert_eq!(packet_type.get(), value);
            assert_eq!(PacketType::new(value), packet_type);
        }
    }

    #[test]
    fn decodes_the_header_alone() {
        assert_eq!(Packet::from_bytes(&MINIMAL), Ok(minimal()));
    }

    #[test]
    fn decodes_every_field() {
        assert_eq!(Packet::from_bytes(&FULL), Ok(full()));
    }

    #[test]
    fn decodes_the_largest_count_and_any_packet_type() {
        for value in [0, 205, 255] {
            let expected = Packet {
                packet_type: PacketType::new(value),
                count: 31,
                ..minimal()
            };
            assert_eq!(Packet::from_bytes(&[0x9f, value, 0, 0]), Ok(expected));
        }
    }

    #[test]
    fn decodes_padding_of_any_content_up_to_the_header() {
        let octets = [0xa0, 0, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0x04];
        let expected = Packet {
            padding: 4,
            ..minimal()
        };
        assert_eq!(Packet::from_bytes(&octets), Ok(expected));
    }

    #[test]
    fn rejects_a_version_other_than_two_first() {
        for first in [0x00, 0x40, 0xc0] {
            for octets in [&[first][..], &[first, 0, 0, 0]] {
                assert_eq!(Packet::from_bytes(octets), Err(Error::UnsupportedVersion));
            }
        }
    }

    #[test]
    fn rejects_input_shorter_than_the_length_field_says() {
        for len in 0..FULL.len() {
            let octets = FULL.get(..len).unwrap();
            assert_eq!(
                Packet::from_bytes(octets),
                Err(Error::UnexpectedEof),
                "{len} octets"
            );
        }
    }

    #[test]
    fn rejects_a_wrong_count_of_padding_octets() {
        assert_eq!(
            Packet::from_bytes(&[0xa0, 0, 0x00, 0x00]),
            Err(Error::UnexpectedEof)
        );
        for (count, error) in [
            (0, Error::MissingPadding),
            (6, Error::IncompletePaddingWord),
            (8, Error::TooManyPaddingOctets),
        ] {
            let octets = [0xa0, 0, 0x00, 0x01, 0, 0, 0, count];
            assert_eq!(Packet::from_bytes(&octets), Err(error), "count {count}");
        }
        assert_eq!(
            Packet::from_bytes(&[0xa0, 0, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 5]),
            Err(Error::IncompletePaddingWord)
        );
    }

    #[test]
    fn encodes_the_header_alone() {
        let mut buf = [0xff; 4];
        assert_eq!(minimal().encoded_len(), 4);
        assert_eq!(minimal().encode_into(&mut buf), Ok(4));
        assert_eq!(buf, MINIMAL);
    }

    #[test]
    fn encodes_every_field_and_leaves_the_rest_of_the_buffer() {
        let mut buf = [0x5a; 18];
        assert_eq!(full().encoded_len(), 16);
        assert_eq!(full().encode_into(&mut buf), Ok(16));
        let (written, rest) = buf.split_at(16);
        assert_eq!(written, FULL);
        assert_eq!(rest, [0x5a; 2]);
    }

    #[test]
    fn encodes_zeros_for_padding_decoded_with_other_content() {
        let octets = [0xa0, 0, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0x04];
        let mut buf = [0xff; 8];
        let packet = Packet::from_bytes(&octets).unwrap();
        assert_eq!(packet.encode_into(&mut buf), Ok(8));
        assert_eq!(buf, [0xa0, 0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04]);
    }

    #[test]
    fn rejects_a_buffer_one_octet_short() {
        let mut buf = [0xff; 15];
        assert_eq!(full().encode_into(&mut buf), Err(Error::BufferTooSmall));
        assert_eq!(buf, [0xff; 15]);
    }

    #[test]
    fn rejects_values_in_the_order_of_the_checks() {
        let packet = Packet {
            count: 32,
            body: &[0; 3],
            padding: 2,
            ..minimal()
        };
        assert_eq!(packet.encoded_len(), 9);
        assert_eq!(packet.encode_into(&mut [0; 8]), Err(Error::BufferTooSmall));
        assert_eq!(
            packet.encode_into(&mut [0; 9]),
            Err(Error::IncompletePaddingWord)
        );
        let packet = Packet {
            padding: 0,
            ..packet
        };
        assert_eq!(packet.encode_into(&mut [0; 7]), Err(Error::CountTooLarge));
        let packet = Packet {
            count: 31,
            ..packet
        };
        assert_eq!(
            packet.encode_into(&mut [0; 7]),
            Err(Error::IncompleteRtcpWord)
        );
    }

    #[test]
    fn rejects_incomplete_padding_words_that_complete_the_body() {
        let packet = Packet {
            body: &[0; 2],
            padding: 2,
            ..minimal()
        };
        assert_eq!(packet.encoded_len(), 8);
        assert_eq!(
            packet.encode_into(&mut [0; 8]),
            Err(Error::IncompletePaddingWord)
        );
    }

    #[test]
    fn encodes_up_to_65536_words() {
        let body = vec![0; 65536 * 4];
        let mut buf = vec![0xff; 65537 * 4];
        let with_body = |body| Packet { body, ..minimal() };
        assert_eq!(
            with_body(&body).encode_into(&mut buf),
            Err(Error::TooManyRtcpWords)
        );

        let longest = body.get(..65535 * 4).unwrap();
        assert_eq!(with_body(longest).encode_into(&mut buf), Ok(65536 * 4));
        assert_eq!(buf.get(..4), Some([0x80, 0, 0xff, 0xff].as_slice()));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn to_vec_holds_the_encoding() {
        assert_eq!(full().to_vec(), Ok(FULL.to_vec()));
        let packet = Packet {
            count: 32,
            ..minimal()
        };
        assert_eq!(packet.to_vec(), Err(Error::CountTooLarge));
    }

    /// An empty receiver report and a goodbye with one source.
    #[rustfmt::skip]
    const TWO_PACKETS: [u8; 16] = [
        0x80, 0xc9, 0x00, 0x01,
        0x12, 0x34, 0x56, 0x78,
        0x81, 0xcb, 0x00, 0x01,
        0x9a, 0xbc, 0xde, 0xf0,
    ];

    fn two_packets() -> [Packet<'static>; 2] {
        [
            Packet {
                packet_type: PacketType::RECEIVER_REPORT,
                count: 0,
                body: &[0x12, 0x34, 0x56, 0x78],
                padding: 0,
            },
            Packet {
                packet_type: PacketType::GOODBYE,
                count: 1,
                body: &[0x9a, 0xbc, 0xde, 0xf0],
                padding: 0,
            },
        ]
    }

    #[test]
    fn compound_packet_reads_its_packets_in_order_and_stays_exhausted() {
        let compound = CompoundPacket::from_bytes(&TWO_PACKETS).unwrap();
        assert_eq!(compound.as_bytes(), TWO_PACKETS);

        let [first, second] = two_packets();
        let mut iter = compound.iter();
        assert_eq!(iter.next(), Some(first));
        assert_eq!(iter.next(), Some(second));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn compound_packet_takes_a_single_packet() {
        let compound = CompoundPacket::from_bytes(&FULL).unwrap();
        assert!(compound.iter().eq([full()]));
    }

    #[test]
    fn compound_packet_is_iterated_by_reference() {
        let mut expected = two_packets().into_iter();
        for packet in CompoundPacket::from_bytes(&TWO_PACKETS).unwrap() {
            assert_eq!(Some(packet), expected.next());
        }
        assert_eq!(expected.next(), None);
    }

    #[test]
    fn compound_packet_debug_shows_packets() {
        let compound = CompoundPacket::from_bytes(&TWO_PACKETS).unwrap();
        assert_eq!(
            format!("{compound:?}"),
            "[Packet { packet_type: PacketType(201), count: 0, body: [18, 52, 86, 120], padding: 0 }, \
             Packet { packet_type: PacketType(203), count: 1, body: [154, 188, 222, 240], padding: 0 }]"
        );
    }

    #[test]
    fn compound_packet_rejects_every_length_but_that_of_whole_packets() {
        for len in (0..TWO_PACKETS.len()).filter(|&len| len != 8) {
            assert_eq!(
                CompoundPacket::from_bytes(TWO_PACKETS.get(..len).unwrap()),
                Err(Error::UnexpectedEof),
                "{len} octets"
            );
        }
    }

    #[test]
    fn compound_packet_checks_the_version_of_every_packet() {
        for octets in [
            &[0x40, 0, 0, 0, 0x80, 0, 0, 0][..],
            &[0x80, 0, 0, 0, 0x40, 0, 0, 0],
            &[0x80, 0, 0, 0, 0x40],
        ] {
            assert_eq!(
                CompoundPacket::from_bytes(octets),
                Err(Error::UnsupportedVersion)
            );
        }
    }
}
