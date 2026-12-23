//! The goodbye packet (RFC 3550 §6.6).

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Deref;

use crate::codec::{Reader, Writer};
use crate::{Error, SsrcIdentifier};

const SOURCE_LEN: usize = 4;
const MAX_SOURCE_BYTES: usize = ByeSources::MAX_COUNT * SOURCE_LEN;

/// The SSRC/CSRC identifiers of a BYE packet: the sources that are no longer
/// active (RFC 3550 §6.6).
///
/// It holds the octets of the wire format, a whole number of 32-bit identifiers
/// and at most [`ByeSources::MAX_COUNT`] of them.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ByeSources([u8]);

impl ByeSources {
    /// The largest number of identifiers, which the 5-bit source count (SC) can
    /// hold.
    pub const MAX_COUNT: usize = 31;

    /// Checks that `bytes` is the SSRC/CSRC identifiers of a BYE packet and
    /// borrows it as them.
    ///
    /// Empty `bytes` are accepted: "A count value of zero is valid, but useless"
    /// (RFC 3550 §6.6).
    ///
    /// # Errors
    ///
    /// - [`Error::IncompleteByeSource`] if the length is not a multiple of four
    ///   octets. This is checked first.
    /// - [`Error::TooManyByeSources`] if there are more than
    ///   [`ByeSources::MAX_COUNT`] identifiers.
    pub fn from_bytes(bytes: &[u8]) -> Result<&ByeSources, Error> {
        if bytes.len() % SOURCE_LEN != 0 {
            return Err(Error::IncompleteByeSource);
        }
        if bytes.len() > MAX_SOURCE_BYTES {
            return Err(Error::TooManyByeSources);
        }
        Ok(Self::from_bytes_unchecked(bytes))
    }

    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &ByeSources {
        // SAFETY: `ByeSources` is `#[repr(transparent)]` over `[u8]`, so the two
        // references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const ByeSources) }
    }

    /// The octets of the wire format.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The number of identifiers.
    pub const fn len(&self) -> usize {
        self.0.len() / SOURCE_LEN
    }

    /// Whether there are no identifiers.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the identifiers in the order of the wire format.
    pub fn iter(&self) -> ByeSourcesIter<'_> {
        ByeSourcesIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as identifiers.
impl fmt::Debug for ByeSources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a ByeSources {
    type Item = SsrcIdentifier;
    type IntoIter = ByeSourcesIter<'a>;

    fn into_iter(self) -> ByeSourcesIter<'a> {
        self.iter()
    }
}

/// An iterator over the identifiers of a [`ByeSources`].
#[derive(Debug, Clone)]
pub struct ByeSourcesIter<'a> {
    r: Reader<'a>,
}

impl Iterator for ByeSourcesIter<'_> {
    type Item = SsrcIdentifier;

    fn next(&mut self) -> Option<Self::Item> {
        self.r.read_u32().ok().map(SsrcIdentifier::new)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.r.remaining() / SOURCE_LEN;
        (n, Some(n))
    }
}

impl ExactSizeIterator for ByeSourcesIter<'_> {}

impl FusedIterator for ByeSourcesIter<'_> {}

/// An owned [`ByeSources`], stored inline.
///
/// Its capacity is always [`ByeSources::MAX_COUNT`] identifiers.
#[derive(Clone, Copy)]
pub struct ByeSourcesBuf {
    len: usize,
    bytes: [u8; MAX_SOURCE_BYTES],
}

impl ByeSourcesBuf {
    /// Creates a buffer without identifiers.
    pub const fn new() -> Self {
        Self {
            len: 0,
            bytes: [0; MAX_SOURCE_BYTES],
        }
    }

    /// Appends an identifier.
    ///
    /// # Errors
    ///
    /// Returns `source` back, and leaves the buffer unchanged, if the buffer
    /// already holds [`ByeSources::MAX_COUNT`] identifiers.
    pub fn push(&mut self, source: SsrcIdentifier) -> Result<(), SsrcIdentifier> {
        let mut w = Writer::new(self.bytes.get_mut(self.len..).unwrap_or(&mut []));
        w.write_u32(source.get()).map_err(|_| source)?;
        self.len = self.len.saturating_add(SOURCE_LEN);
        Ok(())
    }
}

impl Default for ByeSourcesBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for ByeSourcesBuf {
    type Target = ByeSources;

    fn deref(&self) -> &ByeSources {
        ByeSources::from_bytes_unchecked(self.bytes.get(..self.len).unwrap_or(&[]))
    }
}

impl From<&ByeSources> for ByeSourcesBuf {
    fn from(sources: &ByeSources) -> Self {
        let mut buf = Self::new();
        if let Some(dst) = buf.bytes.get_mut(..sources.0.len()) {
            dst.copy_from_slice(&sources.0);
            buf.len = sources.0.len();
        }
        buf
    }
}

impl fmt::Debug for ByeSourcesBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl PartialEq for ByeSourcesBuf {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for ByeSourcesBuf {}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::format;

    use super::*;

    const ONE_SOURCE: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

    const TWO_SOURCES: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];

    /// The identifiers from `0x1234_5601` to `0x1234_561f`.
    #[rustfmt::skip]
    const MOST_SOURCES: [u8; 124] = [
        0x12, 0x34, 0x56, 0x01,  0x12, 0x34, 0x56, 0x02,  0x12, 0x34, 0x56, 0x03,
        0x12, 0x34, 0x56, 0x04,  0x12, 0x34, 0x56, 0x05,  0x12, 0x34, 0x56, 0x06,
        0x12, 0x34, 0x56, 0x07,  0x12, 0x34, 0x56, 0x08,  0x12, 0x34, 0x56, 0x09,
        0x12, 0x34, 0x56, 0x0a,  0x12, 0x34, 0x56, 0x0b,  0x12, 0x34, 0x56, 0x0c,
        0x12, 0x34, 0x56, 0x0d,  0x12, 0x34, 0x56, 0x0e,  0x12, 0x34, 0x56, 0x0f,
        0x12, 0x34, 0x56, 0x10,  0x12, 0x34, 0x56, 0x11,  0x12, 0x34, 0x56, 0x12,
        0x12, 0x34, 0x56, 0x13,  0x12, 0x34, 0x56, 0x14,  0x12, 0x34, 0x56, 0x15,
        0x12, 0x34, 0x56, 0x16,  0x12, 0x34, 0x56, 0x17,  0x12, 0x34, 0x56, 0x18,
        0x12, 0x34, 0x56, 0x19,  0x12, 0x34, 0x56, 0x1a,  0x12, 0x34, 0x56, 0x1b,
        0x12, 0x34, 0x56, 0x1c,  0x12, 0x34, 0x56, 0x1d,  0x12, 0x34, 0x56, 0x1e,
        0x12, 0x34, 0x56, 0x1f,
    ];

    #[test]
    fn bye_sources_takes_up_to_thirty_one_whole_identifiers() {
        for (octets, count) in [
            (&[][..], 0),
            (&ONE_SOURCE, 1),
            (&TWO_SOURCES, 2),
            (&MOST_SOURCES, 31),
        ] {
            let sources = ByeSources::from_bytes(octets).unwrap();
            assert_eq!(sources.len(), count);
            assert_eq!(sources.is_empty(), count == 0);
            assert_eq!(sources.as_bytes(), octets);
            assert_eq!(sources.iter().count(), count);
        }
    }

    #[test]
    fn bye_sources_rejects_an_incomplete_identifier_before_too_many() {
        for len in [1, 2, 3, 5, 125] {
            assert_eq!(
                ByeSources::from_bytes([0; 125].get(..len).unwrap()),
                Err(Error::IncompleteByeSource),
                "{len} octets"
            );
        }
        assert_eq!(
            ByeSources::from_bytes(&[0; 128]),
            Err(Error::TooManyByeSources)
        );
    }

    #[test]
    fn bye_sources_reads_big_endian_identifiers_in_order() {
        let two = ByeSources::from_bytes(&TWO_SOURCES).unwrap();
        let mut expected = [0x1234_5678, 0x9abc_def0].into_iter();
        for source in two {
            assert_eq!(Some(source.get()), expected.next());
        }
        assert_eq!(expected.next(), None);

        let most = ByeSources::from_bytes(&MOST_SOURCES).unwrap();
        assert!(
            most.iter()
                .map(SsrcIdentifier::get)
                .eq(0x1234_5601..=0x1234_561f)
        );
    }

    #[test]
    fn bye_sources_iter_counts_down_and_stays_exhausted() {
        let mut iter = ByeSources::from_bytes(&TWO_SOURCES).unwrap().iter();
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.next(), Some(SsrcIdentifier::new(0x1234_5678)));
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.next(), Some(SsrcIdentifier::new(0x9abc_def0)));
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn bye_sources_debug_shows_identifiers() {
        let sources = ByeSources::from_bytes(&[0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]).unwrap();
        let text = "[SsrcIdentifier(1), SsrcIdentifier(305419896)]";
        assert_eq!(format!("{sources:?}"), text);
        assert_eq!(format!("{:?}", ByeSourcesBuf::from(sources)), text);
    }

    #[test]
    fn new_bye_sources_buf_is_empty() {
        for buf in [ByeSourcesBuf::new(), ByeSourcesBuf::default()] {
            assert!(buf.is_empty());
            assert_eq!(buf.len(), 0);
            assert!(buf.as_bytes().is_empty());
            assert_eq!(buf.iter().next(), None);
        }
    }

    #[test]
    fn bye_sources_buf_holds_thirty_one_identifiers_and_returns_the_next() {
        let mut buf = ByeSourcesBuf::new();
        for value in 0x1234_5601..=0x1234_561f {
            assert_eq!(buf.push(SsrcIdentifier::new(value)), Ok(()));
        }
        assert_eq!(buf.len(), 31);
        assert_eq!(buf.as_bytes(), MOST_SOURCES);
        assert_eq!(ByeSources::from_bytes(buf.as_bytes()), Ok(&*buf));

        let next = SsrcIdentifier::new(0x1234_5620);
        assert_eq!(buf.push(next), Err(next));
        assert_eq!(buf.as_bytes(), MOST_SOURCES);
    }

    #[test]
    fn bye_sources_buf_copies_bye_sources() {
        for octets in [&[][..], &ONE_SOURCE, &MOST_SOURCES] {
            let sources = ByeSources::from_bytes(octets).unwrap();
            let buf = ByeSourcesBuf::from(sources);
            assert_eq!(&*buf, sources);
            assert_eq!(buf.as_bytes(), octets);
        }
    }

    #[test]
    fn bye_sources_buf_compares_as_its_bye_sources() {
        let copied = ByeSourcesBuf::from(ByeSources::from_bytes(&TWO_SOURCES).unwrap());
        let mut pushed = ByeSourcesBuf::new();
        assert_eq!(pushed.push(SsrcIdentifier::new(0x1234_5678)), Ok(()));
        assert_ne!(pushed, copied);
        assert_eq!(pushed.push(SsrcIdentifier::new(0x9abc_def0)), Ok(()));
        assert_eq!(pushed, copied);
    }
}
