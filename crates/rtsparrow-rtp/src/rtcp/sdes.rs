//! The source description packet (RFC 3550 §6.5).

use core::fmt;
use core::iter::FusedIterator;

use crate::codec::{Decode, Reader};
use crate::{Error, SsrcIdentifier};

/// The octet that ends the list of items.
const END: u8 = 0;

/// The type of an SDES item (RFC 3550 §12.2), from 1 to 255.
///
/// Zero is not an item type. It is END, "interpreted as an item type of zero to
/// denote the end of the list" (RFC 3550 §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItemType(u8);

impl SdesItemType {
    /// The canonical name.
    #[doc(alias = "CNAME")]
    pub const CANONICAL_NAME: Self = Self(1);
    /// The user name.
    #[doc(alias = "NAME")]
    pub const USER_NAME: Self = Self(2);
    /// The user's electronic mail address.
    #[doc(alias = "EMAIL")]
    pub const ELECTRONIC_MAIL_ADDRESS: Self = Self(3);
    /// The user's phone number.
    #[doc(alias = "PHONE")]
    pub const PHONE_NUMBER: Self = Self(4);
    /// The geographic user location.
    #[doc(alias = "LOC")]
    pub const GEOGRAPHIC_USER_LOCATION: Self = Self(5);
    /// The name of application or tool.
    pub const TOOL: Self = Self(6);
    /// The notice about the source.
    pub const NOTE: Self = Self(7);
    /// The private extensions.
    #[doc(alias = "PRIV")]
    pub const PRIVATE_EXTENSIONS: Self = Self(8);

    /// Creates an item type from its numeric value, or `None` for zero, which is
    /// END.
    ///
    /// Every other value is accepted, also one that RFC 3550 §12.2 does not list:
    /// "Additional SDES types may be registered through IANA".
    pub const fn new(value: u8) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// An SDES item: one piece of information about a source (RFC 3550 §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItem<'a> {
    /// The item type.
    pub item_type: SdesItemType,
    /// The text, which may be empty.
    ///
    /// It has at most [`MAX_TEXT_LEN`](Self::MAX_TEXT_LEN) octets. This is
    /// checked when encoding.
    ///
    /// RFC 3550 §6.5 encodes it in UTF-8. This is not checked. The text of a
    /// [`PRIVATE_EXTENSIONS`](SdesItemType::PRIVATE_EXTENSIONS) item starts with
    /// the prefix length, an octet that is not a character (RFC 3550 §6.5.8).
    pub text: &'a [u8],
}

impl SdesItem<'_> {
    /// The largest number of octets in the text, which the 8-bit length can
    /// hold.
    pub const MAX_TEXT_LEN: usize = 255;
}

impl<'a> Decode<'a> for SdesItem<'a> {
    type Error = Error;

    /// Fails with [`Error::UnexpectedEnd`] on END, which a caller looks for
    /// first.
    fn decode(r: &mut Reader<'a>) -> Result<Self, Error> {
        let item_type = SdesItemType::new(r.read_u8()?).ok_or(Error::UnexpectedEnd)?;
        let len = usize::from(r.read_u8()?);
        Ok(Self {
            item_type,
            text: r.read_slice(len)?,
        })
    }
}

/// The items of one chunk (RFC 3550 §6.5).
///
/// It holds the octets of the wire format, without END and the null octets
/// after it. It is only obtained from a received chunk, whose items have been
/// checked, so iterating over them does not fail.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SdesItems([u8]);

impl SdesItems {
    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &SdesItems {
        // SAFETY: `SdesItems` is `#[repr(transparent)]` over `[u8]`, so the two
        // references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const SdesItems) }
    }

    /// The octets of the wire format, without END and the null octets after it.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether there are no items.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the items in the order of the wire format.
    pub fn iter(&self) -> SdesItemsIter<'_> {
        SdesItemsIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as items.
impl fmt::Debug for SdesItems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a SdesItems {
    type Item = SdesItem<'a>;
    type IntoIter = SdesItemsIter<'a>;

    fn into_iter(self) -> SdesItemsIter<'a> {
        self.iter()
    }
}

/// An iterator over the items of [`SdesItems`].
#[derive(Debug, Clone)]
pub struct SdesItemsIter<'a> {
    r: Reader<'a>,
}

impl<'a> Iterator for SdesItemsIter<'a> {
    type Item = SdesItem<'a>;

    fn next(&mut self) -> Option<SdesItem<'a>> {
        SdesItem::decode(&mut self.r).ok()
    }
}

impl FusedIterator for SdesItemsIter<'_> {}

/// An SDES chunk: the items that describe one source (RFC 3550 §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesChunk<'a> {
    /// The SSRC/CSRC identifier.
    pub ssrc: SsrcIdentifier,
    /// The items, of which there may be none.
    pub items: &'a SdesItems,
}

/// The number of null octets after END, up to the next 32-bit boundary.
///
/// `position` is that after END, counted from a 32-bit boundary.
const fn null_octets_after_end(position: usize) -> usize {
    4_usize.saturating_sub(position % 4) % 4
}

impl<'a> Decode<'a> for SdesChunk<'a> {
    type Error = Error;

    /// `r` must have been created at a 32-bit boundary of the packet.
    fn decode(r: &mut Reader<'a>) -> Result<Self, Error> {
        let ssrc = SsrcIdentifier::new(r.read_u32()?);
        let after_ssrc = r.as_slice();
        let start = r.position();
        while *r.as_slice().first().ok_or(Error::UnexpectedEnd)? != END {
            SdesItem::decode(r)?;
        }
        let items = after_ssrc
            .get(..r.position().saturating_sub(start))
            .ok_or(Error::UnexpectedEnd)?;
        r.read_u8()?;
        let null_octets = r.read_slice(null_octets_after_end(r.position()))?;
        if null_octets.iter().any(|&octet| octet != 0) {
            return Err(Error::NonNullSdesPadding);
        }
        Ok(Self {
            ssrc,
            items: SdesItems::from_bytes_unchecked(items),
        })
    }
}

/// The chunks of an SDES packet (RFC 3550 §6.5).
///
/// It holds the octets of the wire format. The length of each item, the END of
/// each chunk, the null octets from there to the next 32-bit boundary, and the
/// number of chunks, at most [`SdesChunks::MAX_COUNT`], are checked, so
/// iterating over the chunks and their items does not fail.
///
/// Not checked are whether a chunk has a CNAME item, whether an item type
/// repeats within a chunk, whether two chunks have the same SSRC/CSRC
/// identifier, and whether a text is UTF-8.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SdesChunks([u8]);

impl SdesChunks {
    /// The largest number of chunks, which the 5-bit source count can hold.
    pub const MAX_COUNT: usize = 31;

    /// Checks that `bytes` is a sequence of chunks and borrows it as one.
    ///
    /// Empty input and a chunk with zero items are accepted. RFC 3550 §6.5 calls
    /// both "valid but useless".
    ///
    /// # Errors
    ///
    /// The chunks are checked one after another. For each, in the order of the
    /// checks:
    ///
    /// - [`Error::UnexpectedEnd`] if `bytes` ends within the SSRC/CSRC identifier
    ///   or an item, before END, or before the 32-bit boundary after END.
    /// - [`Error::NonNullSdesPadding`] if an octet between END and that boundary
    ///   is not null: "additional null octets MUST be included if needed to pad
    ///   until the next 32-bit boundary" (RFC 3550 §6.5).
    ///
    /// After all of them:
    ///
    /// - [`Error::TooManySdesChunks`] if there are more than
    ///   [`SdesChunks::MAX_COUNT`] chunks.
    pub fn from_bytes(bytes: &[u8]) -> Result<&SdesChunks, Error> {
        let mut r = Reader::new(bytes);
        let mut count = 0_usize;
        while r.remaining() != 0 {
            SdesChunk::decode(&mut r)?;
            count = count.saturating_add(1);
        }
        if count > Self::MAX_COUNT {
            return Err(Error::TooManySdesChunks);
        }
        Ok(Self::from_bytes_unchecked(bytes))
    }

    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &SdesChunks {
        // SAFETY: `SdesChunks` is `#[repr(transparent)]` over `[u8]`, so the two
        // references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const SdesChunks) }
    }

    /// The octets of the wire format.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether there are no chunks.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the chunks in the order of the wire format.
    pub fn iter(&self) -> SdesChunksIter<'_> {
        SdesChunksIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as chunks.
impl fmt::Debug for SdesChunks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a SdesChunks {
    type Item = SdesChunk<'a>;
    type IntoIter = SdesChunksIter<'a>;

    fn into_iter(self) -> SdesChunksIter<'a> {
        self.iter()
    }
}

/// An iterator over the chunks of [`SdesChunks`].
#[derive(Debug, Clone)]
pub struct SdesChunksIter<'a> {
    r: Reader<'a>,
}

impl<'a> Iterator for SdesChunksIter<'a> {
    type Item = SdesChunk<'a>;

    fn next(&mut self) -> Option<SdesChunk<'a>> {
        SdesChunk::decode(&mut self.r).ok()
    }
}

impl FusedIterator for SdesChunksIter<'_> {}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{format, vec};

    use super::*;

    /// A chunk with zero items.
    const NO_ITEMS: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];

    /// A chunk with CNAME "a@b" and NAME "Al", and one with NOTE "".
    #[rustfmt::skip]
    const TWO_CHUNKS: [u8; 24] = [
        0x12, 0x34, 0x56, 0x78,
        1, 3, b'a', b'@',
        b'b', 2, 2, b'A',
        b'l', 0, 0, 0,
        0x9a, 0xbc, 0xde, 0xf0,
        7, 0, 0, 0,
    ];

    const CNAME: SdesItem<'static> = SdesItem {
        item_type: SdesItemType::CANONICAL_NAME,
        text: b"a@b",
    };
    const NAME: SdesItem<'static> = SdesItem {
        item_type: SdesItemType::USER_NAME,
        text: b"Al",
    };
    const EMPTY_NOTE: SdesItem<'static> = SdesItem {
        item_type: SdesItemType::NOTE,
        text: b"",
    };

    /// Reads `bytes` as exactly one chunk.
    fn only_chunk(bytes: &[u8]) -> SdesChunk<'_> {
        let mut iter = SdesChunks::from_bytes(bytes).unwrap().iter();
        let chunk = iter.next().unwrap();
        assert_eq!(iter.next(), None);
        chunk
    }

    #[test]
    fn item_types_have_the_values_of_the_specification() {
        for (item_type, value) in [
            (SdesItemType::CANONICAL_NAME, 1),
            (SdesItemType::USER_NAME, 2),
            (SdesItemType::ELECTRONIC_MAIL_ADDRESS, 3),
            (SdesItemType::PHONE_NUMBER, 4),
            (SdesItemType::GEOGRAPHIC_USER_LOCATION, 5),
            (SdesItemType::TOOL, 6),
            (SdesItemType::NOTE, 7),
            (SdesItemType::PRIVATE_EXTENSIONS, 8),
        ] {
            assert_eq!(item_type.get(), value);
            assert_eq!(SdesItemType::new(value), Some(item_type));
        }
    }

    #[test]
    fn item_type_is_every_value_but_zero() {
        assert_eq!(SdesItemType::new(0), None);
        for value in [1, 8, 9, 255] {
            assert_eq!(SdesItemType::new(value).unwrap().get(), value);
        }
    }

    #[test]
    fn item_decodes_its_type_and_text_and_leaves_the_rest() {
        let (item, rest) = SdesItem::decode_prefix(&[1, 3, b'a', b'@', b'b', 7]).unwrap();
        assert_eq!(item.item_type, SdesItemType::CANONICAL_NAME);
        assert_eq!(item.text, b"a@b");
        assert_eq!(rest, [7]);
    }

    #[test]
    fn item_rejects_end_and_input_shorter_than_its_length() {
        for octets in [
            &[][..],
            &[0],
            &[0, 1, b'a'],
            &[1],
            &[1, 1],
            &[1, 3, b'a', b'@'],
        ] {
            assert_eq!(
                SdesItem::decode_prefix(octets),
                Err(Error::UnexpectedEnd),
                "{octets:?}"
            );
        }
    }

    #[test]
    fn chunks_take_empty_input() {
        let chunks = SdesChunks::from_bytes(&[]).unwrap();
        assert!(chunks.is_empty());
        assert_eq!(chunks.iter().next(), None);
    }

    #[test]
    fn chunk_takes_zero_items() {
        assert!(!SdesChunks::from_bytes(&NO_ITEMS).unwrap().is_empty());
        let chunk = only_chunk(&NO_ITEMS);
        assert_eq!(chunk.ssrc, SsrcIdentifier::new(0x1234_5678));
        assert!(chunk.items.is_empty());
        assert_eq!(chunk.items.iter().next(), None);
    }

    #[test]
    fn chunk_reads_up_to_the_boundary_after_end() {
        for (null_octets, octets, text) in [
            (0, &[0, 0, 0, 9, 1, 1, b'a', 0][..], &b"a"[..]),
            (
                1,
                &[0, 0, 0, 9, 1, 4, b'a', b'b', b'c', b'd', 0, 0],
                b"abcd",
            ),
            (2, &[0, 0, 0, 9, 1, 3, b'a', b'b', b'c', 0, 0, 0], b"abc"),
            (3, &[0, 0, 0, 9, 1, 2, b'a', b'b', 0, 0, 0, 0], b"ab"),
        ] {
            assert_eq!(octets.len(), 4 + 2 + text.len() + 1 + null_octets);
            let chunk = only_chunk(octets);
            assert_eq!(chunk.ssrc, SsrcIdentifier::new(9));
            assert!(chunk.items.iter().eq([SdesItem {
                item_type: SdesItemType::CANONICAL_NAME,
                text,
            }]));
            let items = octets.get(4..text.len() + 6).unwrap();
            assert_eq!(chunk.items.as_bytes(), items);

            let two = [octets, &NO_ITEMS].concat();
            let chunks = SdesChunks::from_bytes(&two).unwrap();
            assert!(chunks.iter().eq([chunk, only_chunk(&NO_ITEMS)]));
        }
    }

    #[test]
    fn chunks_read_their_items_in_order_and_stay_exhausted() {
        let chunks = SdesChunks::from_bytes(&TWO_CHUNKS).unwrap();
        assert_eq!(chunks.as_bytes(), TWO_CHUNKS);

        let mut iter = chunks.iter();
        let first = iter.next().unwrap();
        let second = iter.next().unwrap();
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);

        assert_eq!(first.ssrc, SsrcIdentifier::new(0x1234_5678));
        assert_eq!(first.items.as_bytes(), b"\x01\x03a@b\x02\x02Al");
        let mut items = first.items.iter();
        assert_eq!(items.next(), Some(CNAME));
        assert_eq!(items.next(), Some(NAME));
        assert_eq!(items.next(), None);
        assert_eq!(items.next(), None);

        assert_eq!(second.ssrc, SsrcIdentifier::new(0x9abc_def0));
        assert!(second.items.iter().eq([EMPTY_NOTE]));
    }

    #[test]
    fn chunk_takes_a_text_of_255_octets() {
        let mut octets = vec![0, 0, 0, 9, 1, 255];
        octets.extend([b'a'; 255]);
        octets.extend([0; 3]);
        let item = only_chunk(&octets).items.iter().next().unwrap();
        assert_eq!(item.text, [b'a'; 255]);
    }

    #[test]
    fn chunk_takes_item_types_without_a_constant() {
        for value in [9, 255] {
            let octets = [0, 0, 0, 9, value, 1, b'a', 0];
            let item = only_chunk(&octets).items.iter().next().unwrap();
            assert_eq!(item.item_type.get(), value);
            assert_eq!(item.text, b"a");
        }
    }

    #[test]
    fn null_octets_in_a_text_do_not_end_the_items() {
        let octets = [0, 0, 0, 9, 1, 3, 0, 0, 0, 7, 0, 0];
        assert!(only_chunk(&octets).items.iter().eq([
            SdesItem {
                item_type: SdesItemType::CANONICAL_NAME,
                text: &[0, 0, 0],
            },
            EMPTY_NOTE,
        ]));
    }

    #[test]
    fn chunks_and_items_are_iterated_by_reference() {
        let mut expected = [CNAME, NAME, EMPTY_NOTE].into_iter();
        for chunk in SdesChunks::from_bytes(&TWO_CHUNKS).unwrap() {
            for item in chunk.items {
                assert_eq!(Some(item), expected.next());
            }
        }
        assert_eq!(expected.next(), None);
    }

    #[test]
    fn debug_shows_chunks_and_items() {
        let chunks = SdesChunks::from_bytes(&TWO_CHUNKS).unwrap();
        assert_eq!(
            format!("{chunks:?}"),
            "[SdesChunk { ssrc: SsrcIdentifier(305419896), items: [\
             SdesItem { item_type: SdesItemType(1), text: [97, 64, 98] }, \
             SdesItem { item_type: SdesItemType(2), text: [65, 108] }] }, \
             SdesChunk { ssrc: SsrcIdentifier(2596069104), items: [\
             SdesItem { item_type: SdesItemType(7), text: [] }] }]"
        );
    }

    #[test]
    fn chunks_are_equal_when_their_octets_are() {
        let chunks = SdesChunks::from_bytes(&TWO_CHUNKS).unwrap();
        let copy = TWO_CHUNKS;
        assert_eq!(chunks, SdesChunks::from_bytes(&copy).unwrap());
        assert_ne!(chunks, SdesChunks::from_bytes(&NO_ITEMS).unwrap());
    }

    #[test]
    fn chunks_reject_input_that_ends_within_a_chunk() {
        for len in (1..TWO_CHUNKS.len()).filter(|&len| len != 16) {
            assert_eq!(
                SdesChunks::from_bytes(TWO_CHUNKS.get(..len).unwrap()),
                Err(Error::UnexpectedEnd),
                "{len} octets"
            );
        }
    }

    #[test]
    fn chunks_reject_a_length_that_exceeds_the_input() {
        assert_eq!(
            SdesChunks::from_bytes(&[0, 0, 0, 9, 1, 3, b'a', 0]),
            Err(Error::UnexpectedEnd)
        );
    }

    #[test]
    fn chunks_reject_items_without_end_at_a_boundary() {
        assert_eq!(
            SdesChunks::from_bytes(&[0, 0, 0, 9, 1, 2, b'a', b'b']),
            Err(Error::UnexpectedEnd)
        );
    }

    #[test]
    fn chunks_reject_an_octet_after_end_that_is_not_null() {
        for octets in [
            [0, 0, 0, 9, 0, 1, 0, 0],
            [0, 0, 0, 9, 0, 0, 1, 0],
            [0, 0, 0, 9, 0, 0, 0, 1],
        ] {
            assert_eq!(
                SdesChunks::from_bytes(&octets),
                Err(Error::NonNullSdesPadding),
                "{octets:?}"
            );
        }
    }

    #[test]
    fn chunks_reject_more_than_31_after_reading_all() {
        let octets = NO_ITEMS.repeat(32);
        let most = octets.get(..31 * 8).unwrap();
        assert_eq!(SdesChunks::from_bytes(most).unwrap().iter().count(), 31);
        assert_eq!(
            SdesChunks::from_bytes(&octets),
            Err(Error::TooManySdesChunks)
        );
        assert_eq!(
            SdesChunks::from_bytes(octets.get(..32 * 8 - 1).unwrap()),
            Err(Error::UnexpectedEnd)
        );
    }
}
