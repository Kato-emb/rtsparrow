use core::fmt;

use crate::{HeaderExtension, RtpHeader};

/// The most padding octets a packet has: as many as the last octet, which
/// holds their number, can count.
const MAX_OCTET_COUNT: u8 = u8::MAX;

/// The octets before the last of the most padding, all zero.
static ZEROS: [u8; MAX_OCTET_COUNT as usize - 1] = [0; MAX_OCTET_COUNT as usize - 1];

/// One packet of the data that RTP transports: a header, the payload, and the
/// parts that the header says may accompany them.
///
/// RTP packet, RFC 3550 §3
///
/// The packet gives every field of the RTP header (RFC 3550 §5.1) but the
/// version: [`RtpPacket::padding_bit`] reports whether the packet has padding,
/// and [`RtpPacket::extension_bit`] whether it has a header extension. Every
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

impl RtpPacket<'_> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CsrcList, ExtensionProfile, HeaderExtensionData, PayloadType, RtpTimestamp, SequenceNumber,
        SsrcIdentifier,
    };

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;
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
}
