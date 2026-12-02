use core::fmt;

/// The most identifiers a CSRC list holds: "0 to 15 items", as many as the 4
/// bits of the CSRC count can give.
const MAX_CSRC_COUNT: usize = 15;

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
/// Four fields of the header are not stored, so that no value can contradict
/// another: the version is always 2, the CSRC count follows from the CSRC list
/// (see [`csrc_count`](Self::csrc_count)), and the padding bit and the
/// extension bit follow from whether the packet has padding and a header
/// extension, which lie outside the header. Every combination of the stored
/// values is a valid RTP header.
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
    /// The number of identifiers in the CSRC list.
    #[doc(alias = "CC")]
    pub fn csrc_count(&self) -> CsrcCount {
        self.csrc_list.count
    }
}

/// The format of an RTP payload, as a value of 7 bits.
///
/// payload type, RFC 3550 §5.1
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadType(u8);

impl PayloadType {
    /// The value, from 0 to 127.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PayloadType {
    type Error = PayloadTypeOutOfRange;

    /// The payload type `value`, or an error if it does not fit in 7 bits.
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value <= 127 {
            Ok(Self(value))
        } else {
            Err(PayloadTypeOutOfRange(value))
        }
    }
}

/// A payload type that does not fit in 7 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadTypeOutOfRange(u8);

impl PayloadTypeOutOfRange {
    /// The value that was given.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for PayloadTypeOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "payload type {} is out of range", self.0)
    }
}

impl core::error::Error for PayloadTypeOutOfRange {}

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
    // elements after `count` stay zero, so the derived ones compare the list.
    identifiers: [SsrcIdentifier; MAX_CSRC_COUNT],
    count: CsrcCount,
}

impl CsrcList {
    /// The empty list, which a packet carries unless a mixer inserted the
    /// identifiers of contributing sources.
    pub const fn new() -> Self {
        Self {
            identifiers: [SsrcIdentifier(0); MAX_CSRC_COUNT],
            count: CsrcCount(0),
        }
    }

    /// The number of identifiers in the list.
    pub fn len(&self) -> usize {
        usize::from(self.count.0)
    }

    /// Whether the list holds no identifier.
    pub fn is_empty(&self) -> bool {
        self.count.0 == 0
    }

    /// The identifiers, in the order of the list.
    pub fn as_slice(&self) -> &[SsrcIdentifier] {
        self.identifiers.get(..self.len()).unwrap_or_default()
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
        let count = u8::try_from(identifiers.len())
            .map_err(|_| CsrcCountOutOfRange(identifiers.len()))
            .and_then(CsrcCount::try_from)?;
        let mut list = Self::new();
        for (element, identifier) in list.identifiers.iter_mut().zip(identifiers) {
            *element = *identifier;
        }
        list.count = count;
        Ok(list)
    }
}

impl fmt::Debug for CsrcList {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.as_slice()).finish()
    }
}

/// The number of identifiers in a CSRC list, from 0 to 15.
///
/// CSRC count, RFC 3550 §5.1
#[doc(alias = "CC")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CsrcCount(u8);

impl CsrcCount {
    /// The number, from 0 to 15.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for CsrcCount {
    type Error = CsrcCountOutOfRange;

    /// The CSRC count `value`, or an error if it does not fit in 4 bits.
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if usize::from(value) <= MAX_CSRC_COUNT {
            Ok(Self(value))
        } else {
            Err(CsrcCountOutOfRange(usize::from(value)))
        }
    }
}

/// A number of CSRC identifiers that does not fit in the 4 bits of the CSRC
/// count.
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
        write!(formatter, "CSRC count {} is out of range", self.0)
    }
}

impl core::error::Error for CsrcCountOutOfRange {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;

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
        assert_eq!(PayloadType::try_from(128), Err(PayloadTypeOutOfRange(128)));
    }

    #[test]
    fn csrc_count_fits_in_4_bits() {
        assert_eq!(CsrcCount::try_from(15), Ok(CsrcCount(15)));
        assert_eq!(CsrcCount::try_from(16), Err(CsrcCountOutOfRange(16)));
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

    #[test]
    fn csrc_count_is_the_number_of_identifiers_in_the_csrc_list() {
        for count in [0, 2, 15] {
            let header = RtpHeader {
                marker: false,
                payload_type: PayloadType(0),
                sequence_number: SequenceNumber(0),
                timestamp: RtpTimestamp(0),
                ssrc: SsrcIdentifier(0),
                csrc_list: CsrcList::try_from(identifiers(count)).unwrap(),
            };
            assert_eq!(header.csrc_count(), CsrcCount(count));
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
    fn errors_name_the_field_and_the_value() {
        assert_eq!(
            PayloadTypeOutOfRange(128).to_string(),
            "payload type 128 is out of range"
        );
        assert_eq!(
            CsrcCountOutOfRange(16).to_string(),
            "CSRC count 16 is out of range"
        );
    }
}
