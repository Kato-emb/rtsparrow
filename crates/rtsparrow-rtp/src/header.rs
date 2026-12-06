use core::fmt;
use core::ops::RangeInclusive;

use crate::VERSION;
use crate::codec::{Reader, Writer};

/// The payload types that RFC 3550 §12 reserves: the octet of the marker and
/// the payload type must avoid the values 200 and 201, which under the standard
/// definition of one marker bit are payload types 72 and 73.
const RESERVED_PAYLOAD_TYPES: RangeInclusive<u8> = 72..=73;

/// The most identifiers a CSRC list holds: "0 to 15 items", as many as the 4
/// bits of the CSRC count can give.
const MAX_CSRC_COUNT: usize = 15;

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

/// The number of octets of one identifier in the CSRC list: "32 bits each".
const OCTETS_PER_IDENTIFIER: usize = 4;

/// The header at the start of every RTP packet, up to the list of the sources
/// that contributed to its payload.
///
/// RTP header, RFC 3550 §5.1
///
/// It has the standard form that RFC 3550 shows: one marker bit and a 7-bit
/// payload type. It does not represent the forms a profile may define instead
/// (RFC 3550 §5.3): an octet of the marker and the payload type redefined, or
/// additional fixed fields after the SSRC field.
///
/// It holds the fields of RFC 3550 §5.1 but four. The version is [`VERSION`].
/// The CSRC count is the [`CsrcList::len`] of `csrc_list`. The padding bit and
/// the extension bit tell whether the packet has padding and a header
/// extension, which lie outside the header: [`RtpPacket::padding_bit`] and
/// [`RtpPacket::extension_bit`] report them. Every combination of the fields
/// is a valid RTP header.
///
/// [`VERSION`]: crate::VERSION
/// [`RtpPacket::padding_bit`]: crate::RtpPacket::padding_bit
/// [`RtpPacket::extension_bit`]: crate::RtpPacket::extension_bit
#[doc(alias = "RTP data header")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the RTP header gains fields only with a new version of RTP (RFC 3550 §5.3)"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtpHeader {
    /// The marker; a profile defines what it marks.
    #[doc(alias = "M")]
    pub marker: bool,
    /// The format of the RTP payload.
    #[doc(alias = "PT")]
    pub payload_type: PayloadType,
    /// The position of the packet in the order its source sent it.
    pub sequence_number: SequenceNumber,
    /// The sampling instant of the first octet of the payload.
    pub timestamp: RtpTimestamp,
    /// The synchronization source of the packet.
    pub ssrc: SsrcIdentifier,
    /// The contributing sources of the payload.
    pub csrc_list: CsrcList,
}

impl RtpHeader {
    /// Reads an RTP header, with the padding bit and the extension bit that
    /// its first octet holds.
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<(Self, PaddingAndExtensionBits), Error> {
        let mut fixed = || {
            Some((
                reader.read_u8()?,
                reader.read_u8()?,
                reader.read_u16()?,
                reader.read_u32()?,
                reader.read_u32()?,
            ))
        };
        let (first_octet, second_octet, sequence_number, timestamp, ssrc) =
            fixed().ok_or(Error::Truncated {
                needed: OCTETS_IN_EVERY_PACKET,
            })?;
        let version = first_octet >> VERSION_SHIFT;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }

        let csrc_count = first_octet & CSRC_COUNT_MASK;
        let mut csrc_list = CsrcList::new();
        for identifier in csrc_list
            .identifiers
            .iter_mut()
            .take(usize::from(csrc_count))
        {
            *identifier = SsrcIdentifier::from(reader.read_u32().ok_or(Error::Truncated {
                needed: octets_with_identifiers(csrc_count),
            })?);
        }
        // The bits of CSRC_COUNT_MASK count no more than MAX_CSRC_COUNT, the
        // bound that len keeps.
        csrc_list.len = csrc_count;

        let payload_type = PayloadType::try_from(second_octet & PAYLOAD_TYPE_MASK)
            .map_err(Error::ReservedPayloadType)?;

        let header = Self {
            marker: second_octet & MARKER_BIT != 0,
            payload_type,
            sequence_number: SequenceNumber::from(sequence_number),
            timestamp: RtpTimestamp::from(timestamp),
            ssrc: SsrcIdentifier::from(ssrc),
            csrc_list,
        };
        let bits = PaddingAndExtensionBits {
            padding_bit: first_octet & PADDING_BIT != 0,
            extension_bit: first_octet & EXTENSION_BIT != 0,
        };
        Ok((header, bits))
    }

    /// Writes the RTP header, with the padding bit and the extension bit that
    /// the packet gives.
    pub(crate) fn write(&self, writer: &mut Writer<'_>, bits: PaddingAndExtensionBits) {
        let first_octet = VERSION << VERSION_SHIFT
            | if bits.padding_bit { PADDING_BIT } else { 0 }
            | if bits.extension_bit { EXTENSION_BIT } else { 0 }
            // len never exceeds MAX_CSRC_COUNT, which the bits of CSRC_COUNT_MASK hold.
            | self.csrc_list.len;
        let second_octet = if self.marker { MARKER_BIT } else { 0 } | self.payload_type.get();

        writer.write_u8(first_octet);
        writer.write_u8(second_octet);
        writer.write_u16(self.sequence_number.get());
        writer.write_u32(self.timestamp.get());
        writer.write_u32(self.ssrc.get());
        for identifier in &self.csrc_list {
            writer.write_u32(identifier.get());
        }
    }

    /// The number of octets that `write` writes.
    pub(crate) fn encoded_len(&self) -> usize {
        octets_with_identifiers(self.csrc_list.len)
    }
}

/// The number of octets of an RTP header whose CSRC list holds
/// `csrc_count` identifiers.
fn octets_with_identifiers(csrc_count: u8) -> usize {
    #[expect(
        clippy::expect_used,
        reason = "the identifiers that a u8 counts take far fewer octets than a usize counts, \
                  so the octets in every packet more still fit a usize"
    )]
    let octets = OCTETS_IN_EVERY_PACKET
        .checked_add(usize::from(csrc_count) * OCTETS_PER_IDENTIFIER)
        .expect("the octets of an RTP header should fit a usize");
    octets
}

/// The bits of the first octet of the RTP header that say which parts
/// accompany the header: the padding bit and the extension bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PaddingAndExtensionBits {
    pub(crate) padding_bit: bool,
    pub(crate) extension_bit: bool,
}

/// Why octets are not an RTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Error {
    /// The octets end within the header, which takes `needed` octets: the
    /// first twelve, or those and the CSRC identifiers that the CSRC count
    /// gives.
    Truncated { needed: usize },
    /// The version is not [`VERSION`].
    UnsupportedVersion(u8),
    /// The payload type is one that `PayloadType` refuses.
    ReservedPayloadType(InvalidPayloadType),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed } => {
                write!(formatter, "truncated RTP header: {needed} octets needed")
            }
            Self::UnsupportedVersion(version) => write!(formatter, "unsupported version {version}"),
            Self::ReservedPayloadType(_) => formatter.write_str("invalid payload type"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReservedPayloadType(error) => Some(error),
            Self::Truncated { .. } | Self::UnsupportedVersion(_) => None,
        }
    }
}

/// The format of an RTP payload, as a value of 7 bits.
///
/// payload type, RFC 3550 §5.1
///
/// It does not represent payload types 72 and 73, which RFC 3550 §12 reserves
/// under the standard definition of one marker bit, so that the octet that
/// holds the marker and the payload type is never 200 or 201, the packet types
/// of the RTCP SR and RR.
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadType(u8);

impl PayloadType {
    /// The value, from 0 to 127 except 72 and 73.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PayloadType {
    type Error = InvalidPayloadType;

    /// The payload type `value`, or an error if it does not fit in 7 bits or is
    /// reserved.
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value <= 127 && !RESERVED_PAYLOAD_TYPES.contains(&value) {
            Ok(Self(value))
        } else {
            Err(InvalidPayloadType(value))
        }
    }
}

/// A value that is not a payload type: it does not fit in 7 bits, or RFC 3550
/// reserves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvalidPayloadType(u8);

impl InvalidPayloadType {
    /// The value that was given.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for InvalidPayloadType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if RESERVED_PAYLOAD_TYPES.contains(&self.0) {
            write!(formatter, "reserved payload type {}", self.0)
        } else {
            write!(formatter, "out-of-range payload type {}", self.0)
        }
    }
}

impl core::error::Error for InvalidPayloadType {}

/// The position of an RTP packet in the order its source sent it.
///
/// sequence number, RFC 3550 §5.1
///
/// It wraps around to zero after 65535, so sequence numbers have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SequenceNumber(u16);

impl SequenceNumber {
    /// The 16 bits.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl From<u16> for SequenceNumber {
    /// The sequence number whose 16 bits are `bits`.
    fn from(bits: u16) -> Self {
        Self(bits)
    }
}

/// A sampling instant, counted in ticks of the clock of the payload format.
///
/// RTP timestamp, RFC 3550 §5.1
///
/// It wraps around to zero after 2^32 - 1, so RTP timestamps have no order.
#[doc(alias = "timestamp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtpTimestamp(u32);

impl RtpTimestamp {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for RtpTimestamp {
    /// The RTP timestamp whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// The 32-bit number that identifies a synchronization source within an RTP
/// session.
///
/// SSRC identifier, RFC 3550 §3
///
/// A CSRC identifier is the SSRC identifier of a contributing source, and has
/// this type too.
#[doc(alias = "SSRC")]
#[doc(alias = "CSRC identifier")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SsrcIdentifier(u32);

impl SsrcIdentifier {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for SsrcIdentifier {
    /// The SSRC identifier whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// The SSRC identifiers of the sources that contributed to a packet, at most
/// 15.
///
/// CSRC list, RFC 3550 §5.1
///
/// Two lists are equal when they hold the same identifiers in the same order.
/// The list neither rejects duplicates nor chooses which identifiers to keep
/// when more than 15 sources contributed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CsrcList {
    // Why not a hand-written `PartialEq` and `Hash` over `as_slice`: the
    // elements after `len` stay zero, so the derived ones compare the list.
    identifiers: [SsrcIdentifier; MAX_CSRC_COUNT],
    len: u8,
}

impl CsrcList {
    /// The empty list, which a packet carries unless a mixer inserted the
    /// identifiers of contributing sources.
    pub const fn new() -> Self {
        Self {
            identifiers: [SsrcIdentifier(0); MAX_CSRC_COUNT],
            len: 0,
        }
    }

    /// The number of identifiers in the list, which is the value of the CSRC
    /// count field.
    #[doc(alias = "CC")]
    #[doc(alias = "CSRC count")]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Whether the list holds no identifier.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The identifiers, in the order of the list.
    pub fn as_slice(&self) -> &[SsrcIdentifier] {
        #[expect(
            clippy::indexing_slicing,
            reason = "len never exceeds MAX_CSRC_COUNT, the length of identifiers"
        )]
        &self.identifiers[..usize::from(self.len)]
    }

    /// An iterator over the identifiers, in the order of the list.
    pub fn iter(&self) -> core::slice::Iter<'_, SsrcIdentifier> {
        self.as_slice().iter()
    }
}

impl<'a> IntoIterator for &'a CsrcList {
    type Item = &'a SsrcIdentifier;
    type IntoIter = core::slice::Iter<'a, SsrcIdentifier>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Default for CsrcList {
    fn default() -> Self {
        Self::new()
    }
}

impl TryFrom<&[SsrcIdentifier]> for CsrcList {
    type Error = CsrcCountOutOfRange;

    /// The list of `identifiers`, in their order, or an error if there are more
    /// than 15.
    fn try_from(identifiers: &[SsrcIdentifier]) -> Result<Self, Self::Error> {
        let out_of_range = CsrcCountOutOfRange(identifiers.len());
        let len = u8::try_from(identifiers.len()).map_err(|_| out_of_range)?;
        let mut list = Self::new();
        list.identifiers
            .get_mut(..usize::from(len))
            .ok_or(out_of_range)?
            .copy_from_slice(identifiers);
        list.len = len;
        Ok(list)
    }
}

impl fmt::Debug for CsrcList {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.as_slice()).finish()
    }
}

/// A number of CSRC identifiers that does not fit in a CSRC list, whose CSRC
/// count has 4 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CsrcCountOutOfRange(usize);

impl CsrcCountOutOfRange {
    /// The number that was given.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for CsrcCountOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "out-of-range CSRC count {}", self.0)
    }
}

impl core::error::Error for CsrcCountOutOfRange {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;
    use alloc::vec;

    const SIXTEEN_IDENTIFIERS: [SsrcIdentifier; 16] = [
        SsrcIdentifier(0x1111_1111),
        SsrcIdentifier(0x2222_2222),
        SsrcIdentifier(0x3333_3333),
        SsrcIdentifier(0x4444_4444),
        SsrcIdentifier(0x5555_5555),
        SsrcIdentifier(0x6666_6666),
        SsrcIdentifier(0x7777_7777),
        SsrcIdentifier(0x8888_8888),
        SsrcIdentifier(0x9999_9999),
        SsrcIdentifier(0xaaaa_aaaa),
        SsrcIdentifier(0xbbbb_bbbb),
        SsrcIdentifier(0xcccc_cccc),
        SsrcIdentifier(0xdddd_dddd),
        SsrcIdentifier(0xeeee_eeee),
        SsrcIdentifier(0xffff_ffff),
        SsrcIdentifier(0x0000_0000),
    ];

    fn identifiers(count: u8) -> &'static [SsrcIdentifier] {
        SIXTEEN_IDENTIFIERS.get(..usize::from(count)).unwrap()
    }

    #[test]
    fn payload_type_fits_in_7_bits() {
        assert_eq!(PayloadType::try_from(127), Ok(PayloadType(127)));
        assert_eq!(PayloadType::try_from(128), Err(InvalidPayloadType(128)));
    }

    #[test]
    fn payload_types_72_and_73_are_reserved() {
        assert_eq!(PayloadType::try_from(71), Ok(PayloadType(71)));
        assert_eq!(PayloadType::try_from(72), Err(InvalidPayloadType(72)));
        assert_eq!(PayloadType::try_from(73), Err(InvalidPayloadType(73)));
        assert_eq!(PayloadType::try_from(74), Ok(PayloadType(74)));
    }

    #[test]
    fn csrc_list_holds_up_to_15_identifiers_in_their_order() {
        assert_eq!(CsrcList::new(), CsrcList::try_from(identifiers(0)).unwrap());
        for count in [0, 2, 15] {
            let list = CsrcList::try_from(identifiers(count)).unwrap();
            assert_eq!(list.as_slice(), identifiers(count));
            assert_eq!(list.len(), usize::from(count));
            assert_eq!(list.is_empty(), count == 0);
            assert!(list.iter().eq(identifiers(count)));
            assert!((&list).into_iter().eq(identifiers(count)));
        }
        assert_eq!(
            CsrcList::try_from(identifiers(16)),
            Err(CsrcCountOutOfRange(16))
        );
    }

    /// 256 and 271 identifiers: 0 and 15 when counted modulo 256, counts that
    /// a list holds.
    #[test]
    fn more_than_255_identifiers_are_refused_with_their_count() {
        for count in [256, 271] {
            let identifiers = vec![SsrcIdentifier(0x1111_1111); count];
            assert_eq!(
                CsrcList::try_from(identifiers.as_slice()),
                Err(CsrcCountOutOfRange(count)),
                "{count}"
            );
        }
    }

    #[test]
    fn csrc_lists_are_equal_when_their_identifiers_are_in_the_same_order() {
        let ordered = [SsrcIdentifier(1), SsrcIdentifier(2)];
        let reversed = [SsrcIdentifier(2), SsrcIdentifier(1)];
        assert_eq!(
            CsrcList::try_from(ordered.as_slice()),
            CsrcList::try_from(ordered.as_slice())
        );
        assert_ne!(
            CsrcList::try_from(ordered.as_slice()),
            CsrcList::try_from(reversed.as_slice())
        );
    }

    #[test]
    fn each_reason_a_header_is_refused_names_what_is_wrong_and_a_reserved_payload_type_is_its_source()
     {
        use core::error::Error as _;
        let within_csrc_list = [0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let version_1 = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let payload_type_72 = [0x80, 72, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let cases = [
            (
                within_csrc_list.as_slice(),
                "truncated RTP header: 16 octets needed",
                None,
            ),
            (version_1.as_slice(), "unsupported version 1", None),
            (
                payload_type_72.as_slice(),
                "invalid payload type",
                Some("reserved payload type 72"),
            ),
        ];
        for (octets, text, source) in cases {
            let error = RtpHeader::read(&mut Reader::new(octets)).unwrap_err();
            assert_eq!(
                (error.to_string(), error.source().map(ToString::to_string)),
                (text.to_string(), source.map(ToString::to_string))
            );
        }
    }

    #[test]
    fn errors_name_the_field_and_the_value() {
        assert_eq!(
            InvalidPayloadType(128).to_string(),
            "out-of-range payload type 128"
        );
        assert_eq!(
            InvalidPayloadType(72).to_string(),
            "reserved payload type 72"
        );
        assert_eq!(
            CsrcCountOutOfRange(16).to_string(),
            "out-of-range CSRC count 16"
        );
    }
}
