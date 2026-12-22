//! The RTP packet (RFC 3550 §5.1 and §5.3.1).

use super::{CSRC_LEN, CsrcList, PayloadType, SequenceNumber, Timestamp};
use crate::codec::{Decode, Reader};
use crate::{Error, SsrcIdentifier};

const VERSION: u8 = 2;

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
    /// - [`Error::UnexpectedEnd`] if `bytes` ends within the fixed header, the
    ///   CSRC list or the header extension, or if the padding bit is set and no
    ///   octet follows the header. Input too short to hold the version or the
    ///   payload type fails with this error too.
    /// - [`Error::MissingPadding`] if the padding bit is set and the count of
    ///   padding octets is zero.
    /// - [`Error::TooManyPaddingOctets`] if that count exceeds the octets after
    ///   the header.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        <Self as Decode<'a>>::from_bytes(bytes)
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
                None => return Err(Error::UnexpectedEnd),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// V=2, and every other field zero or empty.
    const MINIMAL: [u8; 12] = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[rustfmt::skip]
    const FULL: [u8; 30] = [
        0xb1, 0xe0, 0x12, 0x34, // V=2 P=1 X=1 CC=1, M=1 PT=96, sequence number
        0x56, 0x78, 0x9a, 0xbc, // timestamp
        0xde, 0xf0, 0x11, 0x22, // SSRC
        0x33, 0x44, 0x55, 0x66, // CSRC
        0x77, 0x88, 0x00, 0x01, // defined by profile, length
        0x99, 0xaa, 0xbb, 0xcc, // header extension
        0xdd, 0xee, 0xff, // payload
        0x00, 0x00, 0x03, // padding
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
            0xbe, 0xde, 0x00, 0x00, // defined by profile, length
            0x01, // payload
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
            0xff, // payload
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
            0, 0, 0, 0, // CSRC
            0, 0, 0, 1, // defined by profile, length
            0, 0, 0, 0, // header extension
        ];
        assert!(Packet::from_bytes(&header).is_ok());
        for len in 0..header.len() {
            let octets = header.get(..len).unwrap();
            assert_eq!(
                Packet::from_bytes(octets),
                Err(Error::UnexpectedEnd),
                "{len} octets"
            );
        }
    }

    #[test]
    fn rejects_a_wrong_count_of_padding_octets() {
        let header = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(Packet::from_bytes(&header), Err(Error::UnexpectedEnd));
        for (count, error) in [(0, Error::MissingPadding), (4, Error::TooManyPaddingOctets)] {
            let octets = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, count];
            assert_eq!(Packet::from_bytes(&octets), Err(error));
        }
    }
}
