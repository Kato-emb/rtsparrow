//! The RTP packet (RFC 3550 §5.1 and §5.3.1).

use super::Error;
use super::csrc::{CSRC_LEN, CsrcList};
use crate::SsrcIdentifier;
use crate::codec::{Decode, Encode, Reader, Writer};

const VERSION: u8 = 2;
const HEADER_LEN: usize = 12;

/// The payload type: the format of the RTP payload (RFC 3550 §5.1).
///
/// The value is from 0 to 127, except 72 and 73, which are reserved
/// (RFC 3550 §12).
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadType(u8);

impl PayloadType {
    /// Creates a payload type, or returns `None` above 127 and for the reserved
    /// 72 and 73.
    pub const fn new(value: u8) -> Option<Self> {
        match value {
            72 | 73 | 128.. => None,
            _ => Some(Self(value)),
        }
    }

    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The sequence number of an RTP data packet (RFC 3550 §5.1).
///
/// It wraps around to zero after 65535, so sequence numbers have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SequenceNumber(u16);

impl SequenceNumber {
    /// Creates a sequence number from its numeric value.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The sequence number `count` packets later, modulo 2^16.
    ///
    /// `count` is a number of packets to advance by, not a sequence number.
    pub const fn wrapping_add(self, count: u16) -> Self {
        Self(self.0.wrapping_add(count))
    }
}

/// The RTP timestamp: the sampling instant of the first octet in the RTP data
/// packet (RFC 3550 §5.1).
///
/// It wraps around to zero after 2^32 - 1, so RTP timestamps have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp(u32);

impl Timestamp {
    /// Creates an RTP timestamp from its numeric value.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The RTP timestamp `ticks` later, modulo 2^32.
    ///
    /// `ticks` is a number of ticks of the clock to advance by, not an RTP
    /// timestamp.
    pub const fn wrapping_add(self, ticks: u32) -> Self {
        Self(self.0.wrapping_add(ticks))
    }
}

/// The header extension of an RTP data packet (RFC 3550 §5.3.1).
///
/// This crate does not interpret it: its format is defined by the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderExtension<'a> {
    /// The first 16 bits, "left open for distinguishing identifiers or
    /// parameters".
    pub defined_by_profile: u16,
    /// The octets after the four-octet extension header.
    ///
    /// They are a whole number of 32-bit words, at most 65535. This is checked
    /// when encoding.
    pub data: &'a [u8],
}

/// An RTP data packet (RFC 3550 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The marker, whose interpretation is defined by a profile.
    pub marker: bool,
    /// The payload type.
    pub payload_type: PayloadType,
    /// The sequence number.
    pub sequence_number: SequenceNumber,
    /// The RTP timestamp.
    pub timestamp: Timestamp,
    /// The synchronization source.
    pub ssrc: SsrcIdentifier,
    /// The contributing sources for the payload.
    pub csrc_list: &'a CsrcList,
    /// The header extension, if the extension bit is set.
    pub extension: Option<HeaderExtension<'a>>,
    /// The payload, without the padding.
    pub payload: &'a [u8],
    /// The number of padding octets, counting the last one, which holds this
    /// count. Zero is no padding.
    ///
    /// Only the number is kept. Decoding discards the content of the padding
    /// octets, and encoding writes zeros before the count, so a packet padded
    /// with other values does not encode to the octets it was decoded from.
    pub padding: u8,
}

impl<'a> Packet<'a> {
    /// Reads a packet that fills `bytes`.
    ///
    /// An RTP packet has no length field: the payload and the padding extend to
    /// the end of `bytes`.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::UnsupportedVersion`] if the version is not 2.
    /// - [`Error::ReservedPayloadType`] if the payload type is 72 or 73.
    /// - [`Error::UnexpectedEof`] if `bytes` ends within the fixed header, the
    ///   CSRC list or the header extension, or if the padding bit is set and no
    ///   octet follows the header. Input too short to hold the version or the
    ///   payload type fails with this error too.
    /// - [`Error::MissingPadding`] if the padding bit is set and the count of
    ///   padding octets is zero.
    /// - [`Error::TooManyPaddingOctets`] if that count exceeds the octets after
    ///   the header.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::decode(&mut Reader::new(bytes))
    }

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
    /// - [`Error::IncompleteExtensionWord`] if the header extension is not a
    ///   whole number of 32-bit words.
    /// - [`Error::TooManyExtensionWords`] if the header extension has more than
    ///   65535 words.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::IncompleteExtensionWord`] if the header extension is not a
    ///   whole number of 32-bit words.
    /// - [`Error::TooManyExtensionWords`] if the header extension has more than
    ///   65535 words.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> Decode<'a> for Packet<'a> {
    type Error = Error;

    fn decode(r: &mut Reader<'a>) -> Result<Self, Error> {
        let first = r.read_u8()?;
        if first >> 6 != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let second = r.read_u8()?;
        let payload_type = PayloadType::new(second & 0x7f).ok_or(Error::ReservedPayloadType)?;
        let sequence_number = SequenceNumber::new(r.read_u16()?);
        let timestamp = Timestamp::new(r.read_u32()?);
        let ssrc = SsrcIdentifier::new(r.read_u32()?);
        let csrc_count = usize::from(first & 0x0f);
        let csrc_list = CsrcList::from_bytes(r.read_slice(csrc_count.saturating_mul(CSRC_LEN))?)?;
        let extension = if first & 0x10 == 0 {
            None
        } else {
            let defined_by_profile = r.read_u16()?;
            let words = usize::from(r.read_u16()?);
            Some(HeaderExtension {
                defined_by_profile,
                data: r.read_slice(words.saturating_mul(4))?,
            })
        };
        let padding = if first & 0x20 == 0 {
            0
        } else {
            match r.as_slice().last() {
                None => return Err(Error::UnexpectedEof),
                Some(0) => return Err(Error::MissingPadding),
                Some(&count) => count,
            }
        };
        let payload_len = r
            .remaining()
            .checked_sub(usize::from(padding))
            .ok_or(Error::TooManyPaddingOctets)?;
        let payload = r.read_slice(payload_len)?;
        r.read_slice(usize::from(padding))?;
        Ok(Self {
            marker: second & 0x80 != 0,
            payload_type,
            sequence_number,
            timestamp,
            ssrc,
            csrc_list,
            extension,
            payload,
            padding,
        })
    }
}

impl Encode for Packet<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        let extension_len = self
            .extension
            .map_or(0, |extension| extension.data.len().saturating_add(4));
        HEADER_LEN
            .saturating_add(self.csrc_list.as_bytes().len())
            .saturating_add(extension_len)
            .saturating_add(self.payload.len())
            .saturating_add(usize::from(self.padding))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let csrc_count =
            u8::try_from(self.csrc_list.len()).map_err(|_| Error::TooManyCsrcIdentifiers)?;
        let padding_bit = u8::from(self.padding != 0);
        let extension_bit = u8::from(self.extension.is_some());
        w.write_u8((VERSION << 6) | (padding_bit << 5) | (extension_bit << 4) | csrc_count)?;
        w.write_u8((u8::from(self.marker) << 7) | self.payload_type.get())?;
        w.write_u16(self.sequence_number.get())?;
        w.write_u32(self.timestamp.get())?;
        w.write_u32(self.ssrc.get())?;
        w.write_slice(self.csrc_list.as_bytes())?;
        if let Some(extension) = self.extension {
            if extension.data.len() % 4 != 0 {
                return Err(Error::IncompleteExtensionWord);
            }
            let words = u16::try_from(extension.data.len() / 4)
                .map_err(|_| Error::TooManyExtensionWords)?;
            w.write_u16(extension.defined_by_profile)?;
            w.write_u16(words)?;
            w.write_slice(extension.data)?;
        }
        w.write_slice(self.payload)?;
        if let Some(zeros) = self.padding.checked_sub(1) {
            w.write_zeros(usize::from(zeros))?;
            w.write_u8(self.padding)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;

    use super::*;

    /// V=2, and every other field zero or empty.
    const MINIMAL: [u8; 12] = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[rustfmt::skip]
    const FULL: [u8; 30] = [
        0xb1, 0xe0, 0x12, 0x34,
        0x56, 0x78, 0x9a, 0xbc,
        0xde, 0xf0, 0x11, 0x22,
        0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x00, 0x01,
        0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0xee, 0xff,
        0x00, 0x00, 0x03,
    ];

    fn minimal() -> Packet<'static> {
        Packet {
            marker: false,
            payload_type: PayloadType::new(0).unwrap(),
            sequence_number: SequenceNumber::new(0),
            timestamp: Timestamp::new(0),
            ssrc: SsrcIdentifier::new(0),
            csrc_list: CsrcList::EMPTY,
            extension: None,
            payload: &[],
            padding: 0,
        }
    }

    fn full() -> Packet<'static> {
        Packet {
            marker: true,
            payload_type: PayloadType::new(96).unwrap(),
            sequence_number: SequenceNumber::new(0x1234),
            timestamp: Timestamp::new(0x5678_9abc),
            ssrc: SsrcIdentifier::new(0xdef0_1122),
            csrc_list: CsrcList::from_bytes(&[0x33, 0x44, 0x55, 0x66]).unwrap(),
            extension: Some(HeaderExtension {
                defined_by_profile: 0x7788,
                data: &[0x99, 0xaa, 0xbb, 0xcc],
            }),
            payload: &[0xdd, 0xee, 0xff],
            padding: 3,
        }
    }

    #[test]
    fn payload_type_is_seven_bits_without_the_reserved_values() {
        for value in [0, 71, 74, 127] {
            assert_eq!(PayloadType::new(value).map(PayloadType::get), Some(value));
        }
        for value in [72, 73, 128, 255] {
            assert_eq!(PayloadType::new(value), None);
        }
    }

    #[test]
    fn sequence_number_wraps_around_after_65535() {
        for (value, count, expected) in [(65535, 1, 0), (65534, 3, 1), (1, 65535, 0), (7, 0, 7)] {
            assert_eq!(
                SequenceNumber::new(value).wrapping_add(count),
                SequenceNumber::new(expected)
            );
        }
    }

    #[test]
    fn timestamp_wraps_around_after_2_to_the_32_minus_1() {
        for (value, ticks, expected) in [(u32::MAX, 2, 1), (5, 0, 5)] {
            assert_eq!(
                Timestamp::new(value).wrapping_add(ticks),
                Timestamp::new(expected)
            );
        }
    }

    #[test]
    fn sequence_number_keeps_its_value() {
        assert_eq!(SequenceNumber::new(0).get(), 0);
        assert_eq!(SequenceNumber::new(u16::MAX).get(), u16::MAX);
    }

    #[test]
    fn timestamp_keeps_its_value() {
        assert_eq!(Timestamp::new(0).get(), 0);
        assert_eq!(Timestamp::new(u32::MAX).get(), u32::MAX);
    }

    #[test]
    fn decodes_the_fixed_header_alone() {
        assert_eq!(Packet::from_bytes(&MINIMAL), Ok(minimal()));
    }

    #[test]
    fn decodes_every_field() {
        assert_eq!(Packet::from_bytes(&FULL), Ok(full()));
    }

    #[test]
    fn decodes_a_header_extension_of_length_zero() {
        #[rustfmt::skip]
        let octets = [
            0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xbe, 0xde, 0x00, 0x00,
            0x01,
        ];
        let expected = Packet {
            extension: Some(HeaderExtension {
                defined_by_profile: 0xbede,
                data: &[],
            }),
            payload: &[1],
            ..minimal()
        };
        assert_eq!(Packet::from_bytes(&octets), Ok(expected));
    }

    #[test]
    fn decodes_fifteen_csrc_identifiers() {
        #[rustfmt::skip]
        let octets = [
            0x8f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 1,  0, 0, 0, 2,  0, 0, 0, 3,  0, 0, 0, 4,  0, 0, 0, 5,
            0, 0, 0, 6,  0, 0, 0, 7,  0, 0, 0, 8,  0, 0, 0, 9,  0, 0, 0, 10,
            0, 0, 0, 11, 0, 0, 0, 12, 0, 0, 0, 13, 0, 0, 0, 14, 0, 0, 0, 15,
            0xff,
        ];
        let packet = Packet::from_bytes(&octets).unwrap();
        assert!(packet.csrc_list.iter().map(SsrcIdentifier::get).eq(1..=15));
        assert_eq!(packet.payload, [0xff]);
    }

    #[test]
    fn decodes_padding_of_any_content_up_to_the_header() {
        let octets = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0xbb, 0x03];
        let expected = Packet {
            padding: 3,
            ..minimal()
        };
        assert_eq!(Packet::from_bytes(&octets), Ok(expected));
    }

    #[test]
    fn rejects_a_version_other_than_two_first() {
        for first in [0x00, 0x40, 0xc0] {
            let mut octets = MINIMAL;
            octets[0] = first;
            assert_eq!(Packet::from_bytes(&octets), Err(Error::UnsupportedVersion));
            assert_eq!(Packet::from_bytes(&[first]), Err(Error::UnsupportedVersion));
        }
    }

    #[test]
    fn rejects_the_reserved_payload_types_whatever_the_marker() {
        for second in [72, 73, 0x80 | 72, 0x80 | 73] {
            let mut octets = MINIMAL;
            octets[1] = second;
            assert_eq!(Packet::from_bytes(&octets), Err(Error::ReservedPayloadType));
        }
    }

    #[test]
    fn rejects_input_that_ends_within_the_header() {
        #[rustfmt::skip]
        let header = [
            0x91, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
            0, 0, 0, 1,
            0, 0, 0, 0,
        ];
        assert!(Packet::from_bytes(&header).is_ok());
        for len in 0..header.len() {
            let octets = header.get(..len).unwrap();
            assert_eq!(
                Packet::from_bytes(octets),
                Err(Error::UnexpectedEof),
                "{len} octets"
            );
        }
    }

    #[test]
    fn rejects_a_wrong_count_of_padding_octets() {
        let header = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(Packet::from_bytes(&header), Err(Error::UnexpectedEof));
        for (count, error) in [(0, Error::MissingPadding), (4, Error::TooManyPaddingOctets)] {
            let octets = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, count];
            assert_eq!(Packet::from_bytes(&octets), Err(error));
        }
    }

    #[test]
    fn encodes_the_fixed_header_alone() {
        let mut buf = [0xff; 12];
        assert_eq!(minimal().encoded_len(), 12);
        assert_eq!(minimal().encode_into(&mut buf), Ok(12));
        assert_eq!(buf, MINIMAL);
    }

    #[test]
    fn encodes_every_field_and_leaves_the_rest_of_the_buffer() {
        let mut buf = [0x5a; 32];
        assert_eq!(full().encoded_len(), 30);
        assert_eq!(full().encode_into(&mut buf), Ok(30));
        let (written, rest) = buf.split_at(30);
        assert_eq!(written, FULL);
        assert_eq!(rest, [0x5a; 2]);
    }

    #[test]
    fn encodes_one_padding_octet_as_the_count_alone() {
        let packet = Packet {
            padding: 1,
            ..minimal()
        };
        let mut buf = [0xff; 13];
        assert_eq!(packet.encode_into(&mut buf), Ok(13));
        assert_eq!(buf, [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);
    }

    #[test]
    fn encodes_zeros_for_padding_decoded_with_other_content() {
        let octets = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0xbb, 0x03];
        let mut buf = [0xff; 15];
        let packet = Packet::from_bytes(&octets).unwrap();
        assert_eq!(packet.encode_into(&mut buf), Ok(15));
        assert_eq!(
            buf,
            [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x03]
        );
    }

    fn with_extension_data(data: &[u8]) -> Packet<'_> {
        Packet {
            extension: Some(HeaderExtension {
                defined_by_profile: 0,
                data,
            }),
            ..minimal()
        }
    }

    #[test]
    fn rejects_a_buffer_one_octet_short() {
        let mut buf = [0xff; 29];
        assert_eq!(full().encode_into(&mut buf), Err(Error::BufferTooSmall));
        assert_eq!(buf, [0xff; 29]);
    }

    #[test]
    fn rejects_incomplete_extension_words_after_a_short_buffer() {
        let packet = with_extension_data(&[0; 3]);
        assert_eq!(packet.encoded_len(), 19);
        assert_eq!(packet.encode_into(&mut [0; 18]), Err(Error::BufferTooSmall));
        assert_eq!(
            packet.encode_into(&mut [0; 19]),
            Err(Error::IncompleteExtensionWord)
        );
    }

    #[test]
    fn encodes_up_to_65535_words_of_header_extension() {
        let data = vec![0; 65536 * 4];
        let mut buf = vec![0xff; 16 + 65536 * 4];
        assert_eq!(
            with_extension_data(&data).encode_into(&mut buf),
            Err(Error::TooManyExtensionWords)
        );

        let longest = data.get(..65535 * 4).unwrap();
        assert_eq!(
            with_extension_data(longest).encode_into(&mut buf),
            Ok(16 + 65535 * 4)
        );
        assert_eq!(buf.get(12..16), Some([0, 0, 0xff, 0xff].as_slice()));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn to_vec_holds_the_encoding() {
        assert_eq!(full().to_vec(), Ok(FULL.to_vec()));
        assert_eq!(
            with_extension_data(&[0; 3]).to_vec(),
            Err(Error::IncompleteExtensionWord)
        );
    }
}
