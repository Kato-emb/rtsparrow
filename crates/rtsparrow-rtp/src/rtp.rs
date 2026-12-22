//! The RTP data packet (RFC 3550 §5).

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Deref;

use crate::codec::{Reader, Writer};
use crate::{Error, SsrcIdentifier};

mod packet;

pub use packet::{HeaderExtension, Packet};

const CSRC_LEN: usize = 4;
const MAX_CSRC_BYTES: usize = CsrcList::MAX_COUNT * CSRC_LEN;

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
}

/// The CSRC list: the identifiers of the contributing sources for the payload
/// of an RTP data packet (RFC 3550 §5.1).
///
/// It holds the octets of the wire format, a whole number of 32-bit identifiers
/// and at most [`CsrcList::MAX_COUNT`] of them.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct CsrcList([u8]);

impl CsrcList {
    /// The largest number of identifiers, which the 4-bit CSRC count can hold.
    pub const MAX_COUNT: usize = 15;

    /// The list without identifiers.
    pub const EMPTY: &'static CsrcList = Self::from_bytes_unchecked(&[]);

    /// Checks that `bytes` is a CSRC list and borrows it as one.
    ///
    /// # Errors
    ///
    /// - [`Error::IncompleteCsrcIdentifier`] if the length is not a multiple of
    ///   four octets. This is checked first.
    /// - [`Error::TooManyCsrcIdentifiers`] if there are more than
    ///   [`CsrcList::MAX_COUNT`] identifiers.
    pub fn from_bytes(bytes: &[u8]) -> Result<&CsrcList, Error> {
        if bytes.len() % CSRC_LEN != 0 {
            return Err(Error::IncompleteCsrcIdentifier);
        }
        if bytes.len() > MAX_CSRC_BYTES {
            return Err(Error::TooManyCsrcIdentifiers);
        }
        Ok(Self::from_bytes_unchecked(bytes))
    }

    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &CsrcList {
        // SAFETY: `CsrcList` is `#[repr(transparent)]` over `[u8]`, so the two
        // references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const CsrcList) }
    }

    /// The octets of the wire format.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The number of identifiers.
    pub const fn len(&self) -> usize {
        self.0.len() / CSRC_LEN
    }

    /// Whether the list has no identifiers.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the identifiers in the order of the wire format.
    pub fn iter(&self) -> CsrcListIter<'_> {
        CsrcListIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as identifiers.
impl fmt::Debug for CsrcList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a CsrcList {
    type Item = SsrcIdentifier;
    type IntoIter = CsrcListIter<'a>;

    fn into_iter(self) -> CsrcListIter<'a> {
        self.iter()
    }
}

/// An iterator over the identifiers of a [`CsrcList`].
#[derive(Debug, Clone)]
pub struct CsrcListIter<'a> {
    r: Reader<'a>,
}

impl Iterator for CsrcListIter<'_> {
    type Item = SsrcIdentifier;

    fn next(&mut self) -> Option<Self::Item> {
        self.r.read_u32().ok().map(SsrcIdentifier::new)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.r.remaining() / CSRC_LEN;
        (n, Some(n))
    }
}

impl ExactSizeIterator for CsrcListIter<'_> {}

impl FusedIterator for CsrcListIter<'_> {}

/// An owned [`CsrcList`], stored inline.
#[derive(Clone, Copy)]
pub struct CsrcListBuf {
    len: usize,
    bytes: [u8; MAX_CSRC_BYTES],
}

impl CsrcListBuf {
    /// Creates a list without identifiers.
    pub const fn new() -> Self {
        Self {
            len: 0,
            bytes: [0; MAX_CSRC_BYTES],
        }
    }

    /// Appends an identifier.
    ///
    /// # Errors
    ///
    /// Returns `csrc` back, and leaves the list unchanged, if the list already
    /// holds [`CsrcList::MAX_COUNT`] identifiers.
    pub fn push(&mut self, csrc: SsrcIdentifier) -> Result<(), SsrcIdentifier> {
        let mut w = Writer::new(self.bytes.get_mut(self.len..).unwrap_or(&mut []));
        w.write_u32(csrc.get()).map_err(|_| csrc)?;
        self.len = self.len.saturating_add(CSRC_LEN);
        Ok(())
    }
}

impl Default for CsrcListBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for CsrcListBuf {
    type Target = CsrcList;

    fn deref(&self) -> &CsrcList {
        CsrcList::from_bytes_unchecked(self.bytes.get(..self.len).unwrap_or(&[]))
    }
}

impl From<&CsrcList> for CsrcListBuf {
    fn from(list: &CsrcList) -> Self {
        let mut buf = Self::new();
        if let Some(dst) = buf.bytes.get_mut(..list.0.len()) {
            dst.copy_from_slice(&list.0);
            buf.len = list.0.len();
        }
        buf
    }
}

impl fmt::Debug for CsrcListBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl PartialEq for CsrcListBuf {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for CsrcListBuf {}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::format;

    use super::*;

    const TWO_CSRCS: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];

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
    fn csrc_list_takes_up_to_fifteen_whole_identifiers() {
        for (octets, count) in [(&[0; 0][..], 0), (&[0; 4], 1), (&[0; 60], 15)] {
            assert_eq!(CsrcList::from_bytes(octets).map(CsrcList::len), Ok(count));
        }
    }

    #[test]
    fn csrc_list_rejects_an_incomplete_identifier_before_too_many() {
        for octets in [&[0; 1][..], &[0; 61]] {
            assert_eq!(
                CsrcList::from_bytes(octets),
                Err(Error::IncompleteCsrcIdentifier)
            );
        }
        assert_eq!(
            CsrcList::from_bytes(&[0; 64]),
            Err(Error::TooManyCsrcIdentifiers)
        );
    }

    #[test]
    fn empty_csrc_list_has_no_identifiers() {
        assert!(CsrcList::EMPTY.is_empty());
        assert_eq!(CsrcList::EMPTY.len(), 0);
        assert!(CsrcList::EMPTY.as_bytes().is_empty());
        assert_eq!(CsrcList::EMPTY.iter().next(), None);
    }

    #[test]
    fn csrc_list_reads_big_endian_identifiers_in_order() {
        let list = CsrcList::from_bytes(&TWO_CSRCS).unwrap();
        assert!(!list.is_empty());
        assert_eq!(list.len(), 2);
        assert_eq!(list.as_bytes(), TWO_CSRCS);

        let mut expected = [0x1234_5678, 0x9abc_def0].into_iter();
        for csrc in list {
            assert_eq!(Some(csrc.get()), expected.next());
        }
        assert_eq!(expected.next(), None);
    }

    #[test]
    fn csrc_list_debug_shows_identifiers() {
        let list = CsrcList::from_bytes(&[0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]).unwrap();
        assert_eq!(
            format!("{list:?}"),
            "[SsrcIdentifier(1), SsrcIdentifier(305419896)]"
        );
    }

    #[test]
    fn csrc_list_iter_counts_down_and_stays_exhausted() {
        let mut iter = CsrcList::from_bytes(&TWO_CSRCS).unwrap().iter();
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.next(), Some(SsrcIdentifier::new(0x1234_5678)));
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.next(), Some(SsrcIdentifier::new(0x9abc_def0)));
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn new_csrc_list_buf_is_empty() {
        assert_eq!(&*CsrcListBuf::new(), CsrcList::EMPTY);
        assert_eq!(&*CsrcListBuf::default(), CsrcList::EMPTY);
    }

    #[test]
    fn csrc_list_buf_holds_fifteen_identifiers_and_returns_the_next() {
        #[rustfmt::skip]
        let octets = [
            0x12, 0x34, 0x56, 0x01,  0x12, 0x34, 0x56, 0x02,  0x12, 0x34, 0x56, 0x03,
            0x12, 0x34, 0x56, 0x04,  0x12, 0x34, 0x56, 0x05,  0x12, 0x34, 0x56, 0x06,
            0x12, 0x34, 0x56, 0x07,  0x12, 0x34, 0x56, 0x08,  0x12, 0x34, 0x56, 0x09,
            0x12, 0x34, 0x56, 0x0a,  0x12, 0x34, 0x56, 0x0b,  0x12, 0x34, 0x56, 0x0c,
            0x12, 0x34, 0x56, 0x0d,  0x12, 0x34, 0x56, 0x0e,  0x12, 0x34, 0x56, 0x0f,
        ];
        let mut buf = CsrcListBuf::new();
        for value in 0x1234_5601..=0x1234_560f {
            assert_eq!(buf.push(SsrcIdentifier::new(value)), Ok(()));
        }
        assert_eq!(buf.len(), 15);
        assert_eq!(buf.as_bytes(), octets);

        let next = SsrcIdentifier::new(0x1234_5610);
        assert_eq!(buf.push(next), Err(next));
        assert_eq!(buf.as_bytes(), octets);
    }

    #[test]
    fn csrc_list_buf_copies_a_csrc_list() {
        for octets in [&[][..], &TWO_CSRCS, &[0xff; 60]] {
            let list = CsrcList::from_bytes(octets).unwrap();
            assert_eq!(CsrcListBuf::from(list).as_bytes(), octets);
        }
    }

    #[test]
    fn csrc_list_buf_compares_and_prints_as_its_csrc_list() {
        let list = CsrcList::from_bytes(&TWO_CSRCS).unwrap();
        let copied = CsrcListBuf::from(list);
        let mut pushed = CsrcListBuf::new();
        assert_eq!(pushed.push(SsrcIdentifier::new(0x1234_5678)), Ok(()));
        assert_ne!(pushed, copied);
        assert_eq!(pushed.push(SsrcIdentifier::new(0x9abc_def0)), Ok(()));
        assert_eq!(pushed, copied);
        assert_eq!(format!("{copied:?}"), format!("{list:?}"));
    }
}
