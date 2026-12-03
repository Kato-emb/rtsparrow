use core::fmt;

use crate::codec::{BufferTooSmall, Reader, UnexpectedEnd, Writer};
use crate::header::MAX_CSRC_COUNT;
use crate::header_extension::OCTETS_PER_WORD;
use crate::{
    CsrcList, HeaderExtension, InvalidPayloadType, PayloadType, RtpHeader, RtpTimestamp,
    SequenceNumber, SsrcIdentifier, VERSION,
};

/// The most padding octets a packet has: as many as the last octet, which
/// holds their number, can count.
const MAX_OCTET_COUNT: u8 = u8::MAX;

/// The octets before the last of the most padding, all zero.
static ZEROS: [u8; MAX_OCTET_COUNT as usize - 1] = [0; MAX_OCTET_COUNT as usize - 1];

/// The number of octets that are present in every RTP packet, at its start.
const OCTETS_IN_EVERY_PACKET: usize = 12;

/// The position of the version in the first octet of an RTP packet: its two
/// most significant bits, shifted down by this many bits.
const VERSION_SHIFT: u32 = 6;

/// The padding bit in the first octet of an RTP packet.
const PADDING_BIT: u8 = 0x20;

/// The extension bit in the first octet of an RTP packet.
const EXTENSION_BIT: u8 = 0x10;

/// The CSRC count in the first octet of an RTP packet: its four least
/// significant bits.
const CSRC_COUNT_MASK: u8 = 0x0f;

/// The marker in the second octet of an RTP packet: its most significant bit.
const MARKER_BIT: u8 = 0x80;

/// The payload type in the second octet of an RTP packet: its seven least
/// significant bits.
const PAYLOAD_TYPE_MASK: u8 = 0x7f;

/// One packet of the data that RTP transports: a header, the payload, and the
/// parts that the header says may accompany them.
///
/// RTP packet, RFC 3550 §3
///
/// The version of every RTP packet is [`VERSION`]. The packet gives the other
/// fields of the RTP header (RFC 3550 §5.1): [`RtpPacket::padding_bit`]
/// reports whether the packet has padding, and [`RtpPacket::extension_bit`]
/// whether it has a header extension. Every
/// combination of the parts is a valid RTP packet, an empty payload among them.
#[doc(alias = "RTP data packet")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the RTP packet gains parts only with a new version of RTP"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtpPacket<'a> {
    /// The RTP header.
    pub header: RtpHeader,
    /// The header extension that follows the RTP header, if the packet has
    /// one.
    pub header_extension: Option<HeaderExtension<'a>>,
    /// The data that the packet transports.
    pub payload: RtpPayload<'a>,
    /// The padding octets at the end, if the packet has padding.
    pub padding: Option<Padding<'a>>,
}

impl<'a> RtpPacket<'a> {
    /// Reads `input` as one RTP packet, from its first octet to its last.
    ///
    /// The payload, the data of the header extension and the padding borrow
    /// `input`. Padding is kept as found, whatever its octets before the last
    /// hold.
    ///
    /// # Errors
    ///
    /// [`InvalidRtpPacket`] if `input` is not an RTP packet.
    pub fn decode(input: &'a [u8]) -> Result<Self, InvalidRtpPacket> {
        let mut reader = Reader::new(input);
        let mut fixed = || {
            Ok((
                reader.read_u8()?,
                reader.read_u8()?,
                reader.read_u16()?,
                reader.read_u32()?,
                reader.read_u32()?,
            ))
        };
        let (first_octet, second_octet, sequence_number, timestamp, ssrc) =
            fixed().map_err(InvalidRtpPacket::TruncatedHeader)?;
        let version = first_octet >> VERSION_SHIFT;
        if version != VERSION {
            return Err(InvalidRtpPacket::UnsupportedVersion(version));
        }
        let has_padding = first_octet & PADDING_BIT != 0;
        let has_header_extension = first_octet & EXTENSION_BIT != 0;
        let csrc_count = usize::from(first_octet & CSRC_COUNT_MASK);

        let mut identifiers = [SsrcIdentifier::from(0); MAX_CSRC_COUNT];
        for identifier in identifiers.iter_mut().take(csrc_count) {
            *identifier = SsrcIdentifier::from(
                reader
                    .read_u32()
                    .map_err(InvalidRtpPacket::TruncatedHeader)?,
            );
        }
        // The CSRC count has 4 bits, which count no more than MAX_CSRC_COUNT
        // identifiers, so the list always builds and the fallback is never
        // taken.
        let csrc_list = identifiers
            .get(..csrc_count)
            .and_then(|identifiers| CsrcList::try_from(identifiers).ok())
            .unwrap_or_default();

        let payload_type = PayloadType::try_from(second_octet & PAYLOAD_TYPE_MASK)
            .map_err(InvalidRtpPacket::ReservedPayloadType)?;

        let header_extension = if has_header_extension {
            Some(
                HeaderExtension::read(&mut reader)
                    .map_err(InvalidRtpPacket::TruncatedHeaderExtension)?,
            )
        } else {
            None
        };

        let rest = reader.rest();
        let (payload, padding) = if has_padding {
            let (&octet_count, before_last) =
                rest.split_last().ok_or(InvalidRtpPacket::MissingPadding)?;
            let (payload, padding) = usize::from(octet_count)
                .checked_sub(1)
                .and_then(|padding_before_last| before_last.len().checked_sub(padding_before_last))
                .and_then(|payload_length| before_last.split_at_checked(payload_length))
                .ok_or(InvalidRtpPacket::InvalidPaddingOctetCount(octet_count))?;
            (payload, Some(Padding(padding)))
        } else {
            (rest, None)
        };

        Ok(Self {
            header: RtpHeader {
                marker: second_octet & MARKER_BIT != 0,
                payload_type,
                sequence_number: SequenceNumber::from(sequence_number),
                timestamp: RtpTimestamp::from(timestamp),
                ssrc: SsrcIdentifier::from(ssrc),
                csrc_list,
            },
            header_extension,
            payload: RtpPayload(payload),
            padding,
        })
    }
}

impl RtpPacket<'_> {
    /// The number of octets that [`RtpPacket::encode`] writes.
    pub fn encoded_len(&self) -> usize {
        // The payload is one slice, of at most isize::MAX octets, and the
        // other parts are bounded by their fields far below that, so the sum
        // never saturates.
        OCTETS_IN_EVERY_PACKET
            .saturating_add(self.header.csrc_list.len().saturating_mul(OCTETS_PER_WORD))
            .saturating_add(self.header_extension.map_or(0, |extension| {
                OCTETS_PER_WORD.saturating_add(extension.data.as_bytes().len())
            }))
            .saturating_add(self.payload.0.len())
            .saturating_add(
                self.padding
                    .map_or(0, |padding| usize::from(padding.octet_count())),
            )
    }

    /// Writes the packet at the start of `buffer`, and returns the octets
    /// written.
    ///
    /// The padding is written with the octets it holds: zeros before the last
    /// for a padding that [`Padding::new`] builds, and the octets as found for
    /// a padding that [`RtpPacket::decode`] read. A packet that
    /// [`RtpPacket::decode`] read from some octets is written as those octets.
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] if `buffer` is shorter than
    /// [`RtpPacket::encoded_len`], for the first field that does not fit.
    /// What `buffer` then holds is unspecified.
    pub fn encode<'buffer>(
        &self,
        buffer: &'buffer mut [u8],
    ) -> Result<&'buffer [u8], BufferTooSmall> {
        let header = &self.header;
        // The CSRC list holds at most MAX_CSRC_COUNT identifiers, which the 4
        // bits of the CSRC count hold, so the fallback is never taken.
        let csrc_count = u8::try_from(header.csrc_list.len()).unwrap_or(CSRC_COUNT_MASK);
        let first_octet = VERSION << VERSION_SHIFT
            | if self.padding_bit() { PADDING_BIT } else { 0 }
            | if self.extension_bit() {
                EXTENSION_BIT
            } else {
                0
            }
            | csrc_count;
        let second_octet = if header.marker { MARKER_BIT } else { 0 } | header.payload_type.get();

        let mut writer = Writer::new(&mut *buffer);
        let mut write = || {
            writer.write_u8(first_octet)?;
            writer.write_u8(second_octet)?;
            writer.write_u16(header.sequence_number.get())?;
            writer.write_u32(header.timestamp.get())?;
            writer.write_u32(header.ssrc.get())?;
            for identifier in &header.csrc_list {
                writer.write_u32(identifier.get())?;
            }
            if let Some(extension) = self.header_extension {
                writer.write_u16(extension.extension_profile.get())?;
                writer.write_u16(extension.length())?;
                writer.write_slice(extension.data.as_bytes())?;
            }
            writer.write_slice(self.payload.0)?;
            if let Some(padding) = self.padding {
                writer.write_slice(padding.0)?;
                writer.write_u8(padding.octet_count())?;
            }
            Ok(())
        };
        write()?;
        let needed = self.encoded_len();
        // Every write above succeeded, so buffer holds at least the
        // encoded_len() octets written and the fallback is never taken.
        buffer.get(..needed).ok_or(BufferTooSmall {
            position: buffer.len(),
            requested: needed.saturating_sub(buffer.len()),
            available: 0,
        })
    }

    /// Whether the packet has padding octets at the end: whether
    /// [`padding`](RtpPacket::padding) is present.
    #[doc(alias = "P")]
    pub fn padding_bit(&self) -> bool {
        self.padding.is_some()
    }

    /// Whether the RTP header is followed by a header extension: whether
    /// [`header_extension`](RtpPacket::header_extension) is present.
    #[doc(alias = "X")]
    pub fn extension_bit(&self) -> bool {
        self.header_extension.is_some()
    }
}

/// The data that RTP transports in a packet, such as audio samples or
/// compressed video data.
///
/// RTP payload, RFC 3550 §3
///
/// It borrows the octets without interpreting them, and two values are equal
/// when their octets are.
#[doc(alias = "payload data")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtpPayload<'a>(&'a [u8]);

impl<'a> RtpPayload<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> From<&'a [u8]> for RtpPayload<'a> {
    /// The payload of the octets `octets`.
    fn from(octets: &'a [u8]) -> Self {
        Self(octets)
    }
}

impl fmt::Debug for RtpPayload<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RtpPayload")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Octets at the end of an RTP packet that are not part of the payload, from 1
/// to 255 of them; the last holds their number.
///
/// padding, RFC 3550 §5.1
///
/// A receiver ignores the padding octets. The octets before the last are zero
/// (RFC 3550 §4) in every padding this type builds; a padding read from a
/// packet keeps the octets it was found with. Two paddings are equal when
/// their octets are.
///
/// [`Padding::octet_count`] gives the number of padding octets, counting the
/// last.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Padding<'a>(&'a [u8]);

impl Padding<'static> {
    /// The padding of `octet_count` octets: zeros, then the octet that holds
    /// `octet_count`.
    ///
    /// # Errors
    ///
    /// [`PaddingOctetCountZero`] if `octet_count` is zero.
    pub fn new(octet_count: u8) -> Result<Self, PaddingOctetCountZero> {
        let before_last = octet_count.checked_sub(1).ok_or(PaddingOctetCountZero)?;
        // The octets before the last number fewer than MAX_OCTET_COUNT, as
        // many as ZEROS holds at most, so the fallback is never taken.
        Ok(Self(
            ZEROS
                .get(..usize::from(before_last))
                .unwrap_or(ZEROS.as_slice()),
        ))
    }
}

impl Padding<'_> {
    /// The number of padding octets, from 1 to 255, counting the last octet,
    /// which holds this number.
    pub fn octet_count(&self) -> u8 {
        // A padding holds the octets before the last, whose number fits in a
        // u8 with one to add, so the fallback is never taken.
        u8::try_from(self.0.len())
            .map_or(MAX_OCTET_COUNT, |before_last| before_last.saturating_add(1))
    }
}

impl fmt::Debug for Padding<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Padding")
            .field("octet_count", &self.octet_count())
            .finish()
    }
}

/// A number of padding octets of zero: padding is one or more octets, the last
/// of which holds their number.
#[expect(
    clippy::exhaustive_structs,
    reason = "the error states one fact and gains nothing to hold"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PaddingOctetCountZero;

impl fmt::Display for PaddingOctetCountZero {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("padding octet count 0 does not count its own octet")
    }
}

impl core::error::Error for PaddingOctetCountZero {}

/// Why a sequence of octets is not an RTP packet.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidRtpPacket {
    /// The octets end before the RTP header does: its first twelve octets,
    /// then the CSRC identifiers that the CSRC count gives.
    TruncatedHeader(UnexpectedEnd),
    /// The version field does not hold [`VERSION`].
    UnsupportedVersion(u8),
    /// The payload type is one that RFC 3550 reserves.
    ReservedPayloadType(InvalidPayloadType),
    /// The extension bit is set, and the octets end before the header
    /// extension does: its first 16 bits and its length field, then the
    /// 32-bit words that the length field gives.
    TruncatedHeaderExtension(UnexpectedEnd),
    /// The padding bit is set, and no octet follows the RTP header and the
    /// header extension to hold the number of padding octets.
    MissingPadding,
    /// The padding bit is set, and the last octet holds a number of padding
    /// octets that is zero or more than the octets that follow the RTP header
    /// and the header extension.
    InvalidPaddingOctetCount(u8),
}

impl fmt::Display for InvalidRtpPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader(_) => formatter.write_str("truncated RTP header"),
            Self::UnsupportedVersion(version) => write!(formatter, "unsupported version {version}"),
            Self::ReservedPayloadType(_) => formatter.write_str("invalid payload type"),
            Self::TruncatedHeaderExtension(_) => formatter.write_str("truncated header extension"),
            Self::MissingPadding => formatter.write_str("padding bit set with no padding octet"),
            Self::InvalidPaddingOctetCount(octet_count) => {
                write!(formatter, "invalid padding octet count {octet_count}")
            }
        }
    }
}

impl core::error::Error for InvalidRtpPacket {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReservedPayloadType(error) => Some(error),
            Self::TruncatedHeader(error) | Self::TruncatedHeaderExtension(error) => Some(error),
            Self::UnsupportedVersion(_)
            | Self::MissingPadding
            | Self::InvalidPaddingOctetCount(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExtensionProfile, HeaderExtensionData};

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    /// The packets of `fixtures/rtpdec/packets/`, built from the table of its
    /// README: payload type 0, marker clear, SSRC 0x0a0b0c0d, the sequence
    /// number, timestamp 160 times the sequence number, the CSRC count (the
    /// identifiers 1 to the count), the length of the header extension (whose
    /// first 16 bits are 0xbede), the payload and the number of padding
    /// octets, all zero but the last.
    fn rtpdec_packet<'a>(
        sequence_number: u16,
        csrc_count: u32,
        header_extension: Option<&'a [u8]>,
        payload: &'a [u8],
        padding_octet_count: Option<u8>,
    ) -> RtpPacket<'a> {
        let csrc_list: Vec<SsrcIdentifier> = (1..=csrc_count).map(SsrcIdentifier::from).collect();
        RtpPacket {
            header: RtpHeader {
                marker: false,
                payload_type: PayloadType::try_from(0).unwrap(),
                sequence_number: SequenceNumber::from(sequence_number),
                timestamp: RtpTimestamp::from(160 * u32::from(sequence_number)),
                ssrc: SsrcIdentifier::from(0x0a0b_0c0d),
                csrc_list: CsrcList::try_from(csrc_list.as_slice()).unwrap(),
            },
            header_extension: header_extension.map(|data| HeaderExtension {
                extension_profile: ExtensionProfile::from(0xbede),
                data: HeaderExtensionData::try_from(data).unwrap(),
            }),
            payload: RtpPayload::from(payload),
            padding: padding_octet_count.map(|octet_count| Padding::new(octet_count).unwrap()),
        }
    }

    #[test]
    fn padding_bit_and_extension_bit_match_the_bits_of_the_packets_that_have_the_parts() {
        let payload = |first: u8| -> Vec<u8> { (first..first + 8).collect() };
        let (payload_0, payload_1, payload_2, payload_3, payload_4, payload_5) = (
            payload(0x10),
            payload(0x20),
            payload(0x30),
            payload(0x40),
            payload(0x50),
            payload(0x60),
        );
        let extension_2 = [1, 2, 3, 4, 5, 6, 7, 8];
        let extension_5 = [9, 9, 9, 9];
        // The padding bit and the extension bit, read from the first octet of
        // each file.
        let cases = [
            (
                "0000",
                rtpdec_packet(1, 2, None, &payload_0, None),
                (false, false),
            ),
            (
                "0001",
                rtpdec_packet(2, 15, None, &payload_1, None),
                (false, false),
            ),
            (
                "0002",
                rtpdec_packet(3, 0, Some(&extension_2), &payload_2, None),
                (false, true),
            ),
            (
                "0003",
                rtpdec_packet(4, 0, Some(&[]), &payload_3, None),
                (false, true),
            ),
            (
                "0004",
                rtpdec_packet(5, 0, None, &payload_4, Some(3)),
                (true, false),
            ),
            (
                "0005",
                rtpdec_packet(6, 2, Some(&extension_5), &payload_5, Some(2)),
                (true, true),
            ),
        ];
        for (file, packet, expected) in cases {
            assert_eq!(
                (packet.padding_bit(), packet.extension_bit()),
                expected,
                "{file}"
            );
        }
    }

    #[test]
    fn padding_counts_its_octets_including_the_last() {
        for octet_count in [1, 3, 255] {
            assert_eq!(
                Padding::new(octet_count).unwrap().octet_count(),
                octet_count
            );
        }
    }

    #[test]
    fn padding_of_zero_octets_is_refused() {
        assert_eq!(Padding::new(0), Err(PaddingOctetCountZero));
        assert_eq!(
            PaddingOctetCountZero.to_string(),
            "padding octet count 0 does not count its own octet"
        );
    }

    #[test]
    fn padding_built_is_zeros_before_the_last_octet() {
        assert_eq!(Padding::new(1), Ok(Padding(&[])));
        assert_eq!(Padding::new(3), Ok(Padding(&[0, 0])));
        assert_eq!(Padding::new(255), Ok(Padding(&[0; 254])));
    }

    #[test]
    fn paddings_are_equal_when_their_octets_are() {
        assert_eq!(Padding::new(3), Padding::new(3));
        assert_ne!(Padding::new(3), Padding::new(2));
        // The octets before the last of the padding that aiortc wrote in
        // `fixtures/aiortc/packets/0001.bin`.
        let found = Padding(&[0xd8, 0x7d]);
        assert_eq!(found.octet_count(), 3);
        assert_ne!(Ok(found), Padding::new(3));
    }

    #[test]
    fn debug_of_padding_prints_its_octet_count_and_not_its_octets() {
        assert_eq!(
            format!("{:?}", Padding(&[0xd8, 0x7d])),
            "Padding { octet_count: 3 }"
        );
    }

    #[test]
    fn payloads_are_equal_when_their_octets_are_and_may_be_empty() {
        let octets = [0xaa, 0xbb];
        let copy = octets;
        assert_eq!(
            RtpPayload::from(octets.as_slice()),
            RtpPayload::from(copy.as_slice())
        );
        assert_ne!(
            RtpPayload::from(octets.as_slice()),
            RtpPayload::from([0xaa, 0xbc].as_slice())
        );
        // The payload of `fixtures/aiortc/packets/0002.bin` is empty.
        let empty: [u8; 0] = [];
        assert_eq!(
            RtpPayload::from(empty.as_slice()).as_bytes(),
            empty.as_slice()
        );
        assert_eq!(
            RtpPayload::from(octets.as_slice()).as_bytes(),
            octets.as_slice()
        );
    }

    #[test]
    fn debug_of_payload_prints_its_length_and_not_its_octets() {
        assert_eq!(
            format!("{:?}", RtpPayload::from([0xab; 160].as_slice())),
            "RtpPayload { len: 160 }"
        );
    }

    const RTPDEC_0000: &[u8] = include_bytes!("../../../fixtures/rtpdec/packets/0000.bin");
    const RTPDEC_0001: &[u8] = include_bytes!("../../../fixtures/rtpdec/packets/0001.bin");
    const RTPDEC_0002: &[u8] = include_bytes!("../../../fixtures/rtpdec/packets/0002.bin");
    const RTPDEC_0003: &[u8] = include_bytes!("../../../fixtures/rtpdec/packets/0003.bin");
    const RTPDEC_0004: &[u8] = include_bytes!("../../../fixtures/rtpdec/packets/0004.bin");
    const RTPDEC_0005: &[u8] = include_bytes!("../../../fixtures/rtpdec/packets/0005.bin");
    /// The payloads of the packets of `fixtures/rtpdec/packets/`, eight
    /// octets each, as the RTP receiver that its README names read them.
    const RTPDEC_PAYLOADS: &[u8] = include_bytes!("../../../fixtures/rtpdec/payloads.raw");

    /// The octets that `hex` spells, two hexadecimal digits each.
    fn octets(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|digits| u8::from_str_radix(core::str::from_utf8(digits).unwrap(), 16).unwrap())
            .collect()
    }

    /// Checks, for the packet in `input` that `label` names, that `input`
    /// reads as `expected`, and that `expected` has the length of `input` and
    /// writes exactly `input` into a buffer of that length.
    fn assert_reads_and_writes(label: &str, input: &[u8], expected: RtpPacket<'_>) {
        let mut output = vec![0xee; input.len()];
        assert_eq!(
            (
                RtpPacket::decode(input),
                expected.encoded_len(),
                expected.encode(&mut output)
            ),
            (Ok(expected), input.len(), Ok(input)),
            "{label}"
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

    /// `packet` with its last octet replaced by `value`.
    fn with_last_octet(packet: &[u8], value: u8) -> Vec<u8> {
        changed(packet, packet.len().checked_sub(1).unwrap(), |_| value)
    }

    /// The first twelve octets of an RTP header (RFC 3550 §5.1), as the
    /// octets before each field and the octets it takes: version, padding,
    /// extension and CSRC count; marker and payload type; sequence number;
    /// timestamp; SSRC.
    const FIRST_TWELVE_OCTETS: [(usize, usize); 5] = [(0, 1), (1, 1), (2, 2), (4, 4), (8, 4)];

    /// Of `fields`, each the octets before it and the octets it takes, in
    /// order, the first that does not end within `length` octets: the octets
    /// before it, the octets it takes, and those of it within `length`.
    fn field_at(fields: &[(usize, usize)], length: usize) -> (usize, usize, usize) {
        let &(position, width) = fields
            .iter()
            .find(|(position, width)| length < position.checked_add(*width).unwrap())
            .unwrap();
        (position, width, length.checked_sub(position).unwrap())
    }

    /// The part of an RTP packet that octets ended within.
    #[derive(Debug, PartialEq)]
    enum Truncated {
        Header,
        HeaderExtension,
    }

    /// Checks, for the octets `input` that `label` names, that they end
    /// within `part`, at the field that `expected` gives: the octets before
    /// it, the octets it takes, and those of it left.
    fn assert_ends_within(
        label: &str,
        input: &[u8],
        part: Truncated,
        expected: (usize, usize, usize),
    ) {
        let found = match RtpPacket::decode(input) {
            Err(InvalidRtpPacket::TruncatedHeader(end)) => Some((Truncated::Header, end)),
            Err(InvalidRtpPacket::TruncatedHeaderExtension(end)) => {
                Some((Truncated::HeaderExtension, end))
            }
            _ => None,
        }
        .map(|(part, end)| (part, (end.position(), end.requested(), end.available())));
        assert_eq!(found, Some((part, expected)), "{label}");
    }

    /// A packet that aiortc wrote in `fixtures/aiortc/packets/`, with the
    /// values its README gives for every packet: payload type 96, marker clear,
    /// timestamp 0x01020304 and SSRC 0x0a0b0c0d.
    fn aiortc_packet<'a>(
        sequence_number: u16,
        csrc_list: &[u32],
        extension_profile: u16,
        extension_data: &'a [u8],
        payload: &'a [u8],
        padding: Option<Padding<'a>>,
    ) -> RtpPacket<'a> {
        let csrc_list: Vec<SsrcIdentifier> = csrc_list
            .iter()
            .copied()
            .map(SsrcIdentifier::from)
            .collect();
        RtpPacket {
            header: RtpHeader {
                marker: false,
                payload_type: PayloadType::try_from(96).unwrap(),
                sequence_number: SequenceNumber::from(sequence_number),
                timestamp: RtpTimestamp::from(0x0102_0304),
                ssrc: SsrcIdentifier::from(0x0a0b_0c0d),
                csrc_list: CsrcList::try_from(csrc_list.as_slice()).unwrap(),
            },
            header_extension: Some(HeaderExtension {
                extension_profile: ExtensionProfile::from(extension_profile),
                data: HeaderExtensionData::try_from(extension_data).unwrap(),
            }),
            payload: RtpPayload::from(payload),
            padding,
        }
    }

    /// The extension data and the payloads as the README of
    /// `fixtures/aiortc` prints them.
    #[test]
    fn packets_that_aiortc_wrote_read_as_aiortc_read_them_and_are_written_as_aiortc_wrote_them() {
        let data_0000 = octets("1010ef202122232425262728292a2b2c2d2e2f7130310000");
        let data_0002 = octets("03000000");
        let data_0003 = octets("22010203");
        let payload_0000 = octets("aabb");
        let payload_0003 = octets("dd");
        let cases = [
            (
                "0000",
                include_bytes!("../../../fixtures/aiortc/packets/0000.bin").as_slice(),
                aiortc_packet(
                    0,
                    &[0x0102_0304, 0xfedc_ba98],
                    0xbede,
                    &data_0000,
                    &payload_0000,
                    None,
                ),
            ),
            (
                "0002",
                include_bytes!("../../../fixtures/aiortc/packets/0002.bin").as_slice(),
                aiortc_packet(2, &[], 0x1000, &data_0002, &[], None),
            ),
            (
                "0003",
                include_bytes!("../../../fixtures/aiortc/packets/0003.bin").as_slice(),
                aiortc_packet(3, &[], 0xbede, &data_0003, &payload_0003, None),
            ),
        ];
        for (file, input, expected) in cases {
            assert_reads_and_writes(file, input, expected);
        }
    }

    /// RFC 3550 §4 has padding octets zero; aiortc fills those before the
    /// last with random octets. The README of `fixtures/aiortc` prints what
    /// aiortc read back; the padding is the last three octets of the file
    /// as Python reads them: d8 7d 03.
    #[test]
    fn deviation_padding_that_aiortc_fills_with_nonzero_octets_is_accepted_and_written_back_as_found()
     {
        let csrc_list: Vec<u32> = (1..=15).map(|index| 0x1111_1111 * index).collect();
        let data = octets("0f00c80540414243440111505152535455565758595a5b5c5d5e5f60");
        let payload = octets("cc");
        let expected = aiortc_packet(
            1,
            &csrc_list,
            0x1000,
            &data,
            &payload,
            Some(Padding(&[0xd8, 0x7d])),
        );
        assert_reads_and_writes(
            "0001",
            include_bytes!("../../../fixtures/aiortc/packets/0001.bin"),
            expected,
        );
    }

    /// 0004 and 0005 have padding that `Padding::new` builds: zeros, then the
    /// number of padding octets.
    #[test]
    fn packets_whose_payloads_ffmpeg_read_give_the_same_payloads_and_are_written_with_zero_padding()
    {
        let payloads: Vec<&[u8]> = RTPDEC_PAYLOADS.chunks(8).collect();
        let payload = |index: usize| *payloads.get(index).unwrap();
        let cases = [
            (RTPDEC_0000, rtpdec_packet(1, 2, None, payload(0), None)),
            (RTPDEC_0001, rtpdec_packet(2, 15, None, payload(1), None)),
            (
                RTPDEC_0002,
                rtpdec_packet(3, 0, Some(&[1, 2, 3, 4, 5, 6, 7, 8]), payload(2), None),
            ),
            (
                RTPDEC_0003,
                rtpdec_packet(4, 0, Some(&[]), payload(3), None),
            ),
            (RTPDEC_0004, rtpdec_packet(5, 0, None, payload(4), Some(3))),
            (
                RTPDEC_0005,
                rtpdec_packet(6, 2, Some(&[9, 9, 9, 9]), payload(5), Some(2)),
            ),
        ];
        assert_eq!(payloads.len(), cases.len());
        for (index, (input, expected)) in cases.into_iter().enumerate() {
            assert_reads_and_writes(&format!("{index:04}"), input, expected);
        }
    }

    /// A packet in `fixtures/ffmpeg/`, with the values that tcpdump read from
    /// `input`. The README there reads, with Python, that none has a CSRC list
    /// or padding, so the payload is the `payload_length` octets after the
    /// first twelve.
    fn ffmpeg_packet(
        input: &[u8],
        payload_length: usize,
        payload_type: u8,
        marker: bool,
        sequence_number: u16,
        timestamp: u32,
        ssrc: u32,
    ) -> RtpPacket<'_> {
        RtpPacket {
            header: RtpHeader {
                marker,
                payload_type: PayloadType::try_from(payload_type).unwrap(),
                sequence_number: SequenceNumber::from(sequence_number),
                timestamp: RtpTimestamp::from(timestamp),
                ssrc: SsrcIdentifier::from(ssrc),
                csrc_list: CsrcList::new(),
            },
            header_extension: None,
            payload: RtpPayload::from(
                input
                    .get(12..)
                    .and_then(|after_header| after_header.get(..payload_length))
                    .unwrap(),
            ),
            padding: None,
        }
    }

    /// Each file with what tcpdump printed for it: the payload length, the
    /// payload type, the marker, the sequence number, the timestamp and
    /// the SSRC.
    #[test]
    fn packets_that_ffmpeg_sent_read_as_tcpdump_read_them_and_are_written_as_ffmpeg_sent_them() {
        let cases = [
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0000.bin").as_slice(),
                (625, 96, false, 1000, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0001.bin").as_slice(),
                (1460, 96, false, 1001, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0002.bin").as_slice(),
                (837, 96, false, 1002, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0003.bin").as_slice(),
                (1434, 96, false, 1003, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0004.bin").as_slice(),
                (1460, 96, false, 1004, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0005.bin").as_slice(),
                (1460, 96, false, 1005, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0006.bin").as_slice(),
                (1180, 96, true, 1006, 466_536_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0007.bin").as_slice(),
                (689, 96, true, 1007, 466_545_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/h264/0008.bin").as_slice(),
                (1017, 96, true, 1008, 466_554_297, 305_419_896),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/pcmu/0000.bin").as_slice(),
                (160, 0, false, 65534, 3_742_691_161, 2_271_560_481),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/pcmu/0001.bin").as_slice(),
                (160, 0, false, 65535, 3_742_691_321, 2_271_560_481),
            ),
            (
                include_bytes!("../../../fixtures/ffmpeg/pcmu/0002.bin").as_slice(),
                (160, 0, false, 0, 3_742_691_481, 2_271_560_481),
            ),
        ];
        for (input, (payload_length, payload_type, marker, sequence_number, timestamp, ssrc)) in
            cases
        {
            let expected = ffmpeg_packet(
                input,
                payload_length,
                payload_type,
                marker,
                sequence_number,
                timestamp,
                ssrc,
            );
            assert_reads_and_writes(&format!("{sequence_number}"), input, expected);
        }
    }

    /// A file of `fixtures/`, by its path there, with `payload_type`.
    macro_rules! report {
        ($file:literal, $payload_type:literal) => {
            (
                $file,
                include_bytes!(concat!("../../../fixtures/", $file)).as_slice(),
                $payload_type,
            )
        };
    }

    /// The RTCP sender reports and receiver reports in `fixtures/`, the
    /// second octet of which is 200 or 201, with the payload type that the
    /// low seven bits of that octet give.
    const RTCP_SENDER_AND_RECEIVER_REPORTS: [(&str, &[u8], u8); 42] = [
        report!("aiortc/rtcp/0000.bin", 72),
        report!("aiortc/rtcp/0001.bin", 73),
        report!("aiortc/rtcp/0002.bin", 73),
        report!("aiortc/rtcp/0003.bin", 73),
        report!("aiortc/rtcp/0004.bin", 73),
        report!("aiortc/rtcp/0005.bin", 72),
        report!("aiortc/rtcp/0006.bin", 73),
        report!("aiortc/rtcp/0007.bin", 73),
        report!("aiortc/rtcp/0008.bin", 73),
        report!("aiortc/rtcp/0009.bin", 73),
        report!("aiortc/rtcp/0010.bin", 73),
        report!("aiortc/rtcp/0011.bin", 73),
        report!("aiortc/rtcp/0012.bin", 73),
        report!("aiortc/rtcp/0013.bin", 73),
        report!("ffmpeg/rtcp/0000.bin", 72),
        report!("ffmpeg/rtcp/0001.bin", 72),
        report!("ffmpeg/rtcp/0002.bin", 72),
        report!("ffmpeg/rtcp/0003.bin", 72),
        report!("pion/rtcp/0004.bin", 72),
        report!("pion/rtcp/0005.bin", 73),
        report!("pion/rtcp/0006.bin", 72),
        report!("pion/rtcp/0007.bin", 73),
        report!("pion/rtcp/0008.bin", 73),
        report!("pion/rtcp/0009.bin", 73),
        report!("pion/rtcp/0010.bin", 73),
        report!("pion/rtcp/0014.bin", 73),
        report!("pion/rtcp/0016.bin", 73),
        report!("pion/rtcp/0017.bin", 73),
        report!("pion/rtcp/0018.bin", 73),
        report!("pion/rtcp/0019.bin", 73),
        report!("pion/rtcp/0020.bin", 73),
        report!("pion/rtcp/0021.bin", 73),
        report!("pion/rtcp/0022.bin", 73),
        report!("pion/rtcp/0023.bin", 73),
        report!("pion/rtcp/0024.bin", 73),
        report!("pion/rtcp/0025.bin", 73),
        report!("pion/rtcp/0026.bin", 73),
        report!("pion/rtcp/0027.bin", 73),
        report!("pion/rtcp/0028.bin", 73),
        report!("webrtc-rs/rtcp/0000.bin", 73),
        report!("webrtc-rs/rtcp/0001.bin", 73),
        report!("webrtc-rs/rtcp/0002.bin", 73),
    ];

    #[test]
    fn rtcp_sender_and_receiver_reports_are_refused_as_reserved_payload_types() {
        for (file, input, payload_type) in RTCP_SENDER_AND_RECEIVER_REPORTS {
            assert_eq!(
                RtpPacket::decode(input),
                Err(InvalidRtpPacket::ReservedPayloadType(
                    PayloadType::try_from(payload_type).unwrap_err()
                )),
                "{file}"
            );
        }
    }

    #[test]
    fn fewer_than_twelve_octets_are_a_truncated_header_at_the_field_they_end_within_whatever_their_version()
     {
        let version_0 = changed(RTPDEC_0000, 0, |octet| octet & 0x3f);
        for length in 0..12 {
            for packet in [RTPDEC_0000, version_0.as_slice()] {
                assert_ends_within(
                    &format!("{length}"),
                    truncated(packet, length),
                    Truncated::Header,
                    field_at(&FIRST_TWELVE_OCTETS, length),
                );
            }
        }
    }

    #[test]
    fn a_version_other_than_2_is_unsupported_before_the_csrc_list_is_read() {
        for version in [0, 1, 3] {
            let packet = changed(RTPDEC_0001, 0, |octet| octet & 0x3f | version << 6);
            for length in [12, packet.len()] {
                assert_eq!(
                    RtpPacket::decode(truncated(&packet, length)),
                    Err(InvalidRtpPacket::UnsupportedVersion(version)),
                    "{version} {length}"
                );
            }
        }
    }

    /// 15 CSRC identifiers of 32 bits each follow the first twelve octets
    /// of 0001.
    #[test]
    fn octets_that_end_within_the_csrc_list_are_a_truncated_header_at_the_identifier_they_end_within()
     {
        let identifiers: Vec<(usize, usize)> = (0..15)
            .map(|index: usize| (index.checked_mul(4).unwrap().checked_add(12).unwrap(), 4))
            .collect();
        let reserved = changed(RTPDEC_0001, 1, |_| 200);
        for length in 12..72 {
            for packet in [RTPDEC_0001, reserved.as_slice()] {
                assert_ends_within(
                    &format!("{length}"),
                    truncated(packet, length),
                    Truncated::Header,
                    field_at(&identifiers, length),
                );
            }
        }
        assert_eq!(
            RtpPacket::decode(truncated(RTPDEC_0001, 72)),
            Ok(rtpdec_packet(2, 15, None, &[], None))
        );
    }

    /// The header of 0000 with the extension bit set, and nothing after.
    #[test]
    fn payload_types_72_and_73_are_reserved_with_or_without_the_marker() {
        let with_extension_bit = changed(truncated(RTPDEC_0000, 20), 0, |octet| octet | 0x10);
        for (second_octet, payload_type) in [(72, 72), (73, 73), (200, 72), (201, 73)] {
            for packet in [RTPDEC_0000, with_extension_bit.as_slice()] {
                assert_eq!(
                    RtpPacket::decode(&changed(packet, 1, |_| second_octet)),
                    Err(InvalidRtpPacket::ReservedPayloadType(
                        PayloadType::try_from(payload_type).unwrap_err()
                    )),
                    "{second_octet}"
                );
            }
        }
    }

    /// The header extension of 0002 follows the first twelve octets (RFC
    /// 3550 §5.3.1): its first 16 bits, its length field, then the 2 words
    /// that the length field gives, read as one field.
    #[test]
    fn octets_that_end_within_the_header_extension_are_a_truncated_header_extension_at_the_field_they_end_within()
     {
        let header_extension = [(12, 2), (14, 2), (16, 8)];
        let with_padding_bit = changed(RTPDEC_0002, 0, |octet| octet | 0x20);
        for length in 12..24 {
            for packet in [RTPDEC_0002, with_padding_bit.as_slice()] {
                assert_ends_within(
                    &format!("{length}"),
                    truncated(packet, length),
                    Truncated::HeaderExtension,
                    field_at(&header_extension, length),
                );
            }
        }
        assert_eq!(
            RtpPacket::decode(truncated(RTPDEC_0002, 24)),
            Ok(rtpdec_packet(
                3,
                0,
                Some(&[1, 2, 3, 4, 5, 6, 7, 8]),
                &[],
                None
            ))
        );
    }

    /// 0000 up to its CSRC list, and 0002 up to its header extension.
    #[test]
    fn the_padding_bit_with_no_octet_after_the_header_is_missing_padding() {
        for packet in [truncated(RTPDEC_0000, 20), truncated(RTPDEC_0002, 24)] {
            assert_eq!(
                RtpPacket::decode(&changed(packet, 0, |octet| octet | 0x20)),
                Err(InvalidRtpPacket::MissingPadding)
            );
        }
    }

    /// 11 octets follow the RTP header of 0004, and 10 the header
    /// extension of 0005.
    #[test]
    fn a_padding_octet_count_of_zero_or_beyond_the_octets_after_the_header_is_invalid() {
        for (packet, octet_count) in [
            (RTPDEC_0004, 0),
            (RTPDEC_0004, 12),
            (RTPDEC_0004, 255),
            (RTPDEC_0005, 0),
            (RTPDEC_0005, 11),
        ] {
            assert_eq!(
                RtpPacket::decode(&with_last_octet(packet, octet_count)),
                Err(InvalidRtpPacket::InvalidPaddingOctetCount(octet_count)),
                "{octet_count}"
            );
        }
    }

    /// The payload of 0005 and the zero before its last octet become the
    /// padding.
    #[test]
    fn padding_may_take_every_octet_after_the_header_and_leave_the_payload_empty() {
        let only_padding = with_last_octet(RTPDEC_0005, 10);
        let mut expected = rtpdec_packet(6, 2, Some(&[9, 9, 9, 9]), &[], None);
        let padding = [0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x00];
        expected.padding = Some(Padding(&padding));
        assert_eq!(RtpPacket::decode(&only_padding), Ok(expected));
    }

    /// 0001 cut within its first CSRC identifier, and 0002 within the data
    /// of its header extension.
    #[test]
    fn each_reason_names_what_is_wrong_and_a_reserved_payload_type_or_an_unexpected_end_is_its_source()
     {
        use core::error::Error as _;
        let reserved = PayloadType::try_from(72).unwrap_err();
        let within_header = RtpPacket::decode(truncated(RTPDEC_0001, 14)).unwrap_err();
        let within_header_extension = RtpPacket::decode(truncated(RTPDEC_0002, 20)).unwrap_err();
        let cases = [
            (
                within_header,
                "truncated RTP header",
                Some("4 octets requested at octet 12, 2 available"),
            ),
            (
                InvalidRtpPacket::UnsupportedVersion(1),
                "unsupported version 1",
                None,
            ),
            (
                InvalidRtpPacket::ReservedPayloadType(reserved),
                "invalid payload type",
                Some("reserved payload type 72"),
            ),
            (
                within_header_extension,
                "truncated header extension",
                Some("8 octets requested at octet 16, 4 available"),
            ),
            (
                InvalidRtpPacket::MissingPadding,
                "padding bit set with no padding octet",
                None,
            ),
            (
                InvalidRtpPacket::InvalidPaddingOctetCount(9),
                "invalid padding octet count 9",
                None,
            ),
        ];
        for (error, text, source) in cases {
            assert_eq!(
                (error.to_string(), error.source().map(ToString::to_string)),
                (text.to_string(), source.map(ToString::to_string))
            );
        }
    }

    /// 0005 of `fixtures/rtpdec` has every part: CSRC identifiers, a header
    /// extension, a payload and padding. Its fields, as the octets before
    /// each and the octets it takes (RFC 3550 §5.1, §5.3.1): the first twelve
    /// octets; 2 CSRC identifiers; the first 16 bits, the length field and
    /// the 1 word of data of the header extension; the payload of 8 octets;
    /// the padding octet before the last, and the last.
    #[test]
    fn a_buffer_shorter_than_the_packet_is_too_small_at_the_field_it_ends_within_and_a_longer_one_gets_the_packet_at_its_start()
     {
        let packet = rtpdec_packet(
            6,
            2,
            Some(&[9, 9, 9, 9]),
            RTPDEC_PAYLOADS.chunks(8).nth(5).unwrap(),
            Some(2),
        );
        let fields = [
            FIRST_TWELVE_OCTETS.as_slice(),
            &[
                (12, 4),
                (16, 4),
                (20, 2),
                (22, 2),
                (24, 4),
                (28, 8),
                (36, 1),
                (37, 1),
            ],
        ]
        .concat();
        let length = RTPDEC_0005.len();
        for buffer_length in 0..length {
            let (position, requested, available) = field_at(&fields, buffer_length);
            let mut buffer = vec![0xee; buffer_length];
            assert_eq!(
                packet.encode(&mut buffer),
                Err(BufferTooSmall {
                    position,
                    requested,
                    available,
                }),
                "{buffer_length}"
            );
        }
        for buffer_length in [length, length.checked_add(1).unwrap(), 1500] {
            let mut buffer = vec![0xee; buffer_length];
            assert_eq!(
                (packet.encoded_len(), packet.encode(&mut buffer)),
                (length, Ok(RTPDEC_0005)),
                "{buffer_length}"
            );
        }
    }
}
