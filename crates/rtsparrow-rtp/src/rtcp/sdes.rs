//! The source description packet (RFC 3550 §6.5).

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Deref;

use super::packet::{Header, Packet, PacketType};
use crate::codec::{Decode, Encode, Reader, Writer};
use crate::{Error, SsrcIdentifier};

/// The octets of a packet before its chunks: the header.
const SOURCE_DESCRIPTION_LEN: usize = 4;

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
    /// It has at most [`MAX_TEXT_LEN`](Self::MAX_TEXT_LEN) octets: "the text can
    /// be no longer than 255 octets" (RFC 3550 §6.5). This is checked when
    /// encoding.
    ///
    /// RFC 3550 §6.5 encodes it in UTF-8. This is not checked. The text of a
    /// [`PRIVATE_EXTENSIONS`](SdesItemType::PRIVATE_EXTENSIONS) item starts with
    /// the prefix length, an octet that is not a character (RFC 3550 §6.5.8).
    /// [`SdesPrivateExtension`] reads it.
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

impl Encode for SdesItem<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        self.text.len().saturating_add(2)
    }

    /// Fails with [`Error::SdesTextTooLong`] before it writes anything.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let len = u8::try_from(self.text.len()).map_err(|_| Error::SdesTextTooLong)?;
        w.write_u8(self.item_type.get())?;
        w.write_u8(len)?;
        w.write_slice(self.text)?;
        Ok(())
    }
}

/// The items of one chunk (RFC 3550 §6.5).
///
/// It holds the octets of the wire format, without END and the null octets
/// after it. It is only obtained from a chunk of [`SdesChunks`], whose items have
/// been checked, so iterating over them does not fail.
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

/// Owned [`SdesChunks`], stored inline, with room for `N` octets.
///
/// `N` counts octets, not chunks, whose lengths vary. A chunk takes a whole
/// number of 32-bit words, so if `N` is not a multiple of four, the octets after
/// the last whole word stay unused.
#[derive(Clone, Copy)]
pub struct SdesChunksBuf<const N: usize> {
    len: usize,
    bytes: [u8; N],
}

impl<const N: usize> SdesChunksBuf<N> {
    /// Creates an empty buffer.
    pub const fn new() -> Self {
        Self {
            len: 0,
            bytes: [0; N],
        }
    }

    /// Appends a chunk: the SSRC/CSRC identifier, the items, END, and null octets
    /// up to the next 32-bit boundary.
    ///
    /// `items` may be an array of [`SdesItem`], or the [`SdesItems`] of a received
    /// chunk. A chunk with zero items is accepted.
    ///
    /// # Errors
    ///
    /// Leaves the chunks unchanged. In the order of the checks:
    ///
    /// - [`Error::TooManySdesChunks`] if there are already
    ///   [`SdesChunks::MAX_COUNT`] chunks.
    /// - [`Error::BufferTooSmall`] if the SSRC/CSRC identifier does not fit in the
    ///   octets left.
    /// - For each item in turn, [`Error::SdesTextTooLong`] if its text has more
    ///   than [`SdesItem::MAX_TEXT_LEN`] octets, then [`Error::BufferTooSmall`] if
    ///   the item does not fit.
    /// - [`Error::BufferTooSmall`] if END and the null octets do not fit.
    pub fn push<'a, I>(&mut self, ssrc: SsrcIdentifier, items: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = SdesItem<'a>>,
    {
        if self.iter().count() >= SdesChunks::MAX_COUNT {
            return Err(Error::TooManySdesChunks);
        }
        let free = self.bytes.get_mut(self.len..).unwrap_or(&mut []);
        let mut w = Writer::new(free);
        w.write_u32(ssrc.get())?;
        for item in items {
            item.encode(&mut w)?;
        }
        // Written although the array starts as zeros: a `push` that failed may
        // have left other octets here.
        w.write_u8(END)?;
        w.write_zeros(null_octets_after_end(w.position()))?;
        self.len = self.len.saturating_add(w.position());
        Ok(())
    }
}

impl<const N: usize> Default for SdesChunksBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for SdesChunksBuf<N> {
    type Target = SdesChunks;

    fn deref(&self) -> &SdesChunks {
        SdesChunks::from_bytes_unchecked(self.bytes.get(..self.len).unwrap_or(&[]))
    }
}

impl<const N: usize> fmt::Debug for SdesChunksBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<const N: usize> PartialEq for SdesChunksBuf<N> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl<const N: usize> Eq for SdesChunksBuf<N> {}

/// The source description packet (RFC 3550 §6.5).
///
/// The source count (SC) is not a field: it is the number of `chunks`.
///
/// What [`SdesChunks`] does not check is not checked here either. In particular,
/// a packet without a CNAME item is accepted: that one "MUST be included in each
/// compound RTCP packet" (RFC 3550 §6.1) is a rule for whoever builds the
/// compound packet.
#[doc(alias = "SDES")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceDescription<'a> {
    /// The chunks, one for each source described. There may be none.
    pub chunks: &'a SdesChunks,
}

impl SourceDescription<'_> {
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
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    /// words, counting the header.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> TryFrom<Packet<'a>> for SourceDescription<'a> {
    type Error = Error;

    /// Reads the packet as a source description.
    ///
    /// The padding is discarded, so the source description encodes without it. To
    /// send padding, use [`Packet`].
    ///
    /// # Errors
    ///
    /// First:
    ///
    /// - [`Error::UnexpectedPacketType`] if the packet type is not
    ///   [`PacketType::SOURCE_DESCRIPTION`].
    ///
    /// Then `count` chunks are checked one after another. For each, in the order
    /// of the checks:
    ///
    /// - [`Error::UnexpectedEnd`] if `body` ends within the chunk, or before it.
    /// - [`Error::NonNullSdesPadding`] if an octet between END and the next 32-bit
    ///   boundary is not null.
    ///
    /// After all of them:
    ///
    /// - [`Error::TrailingBytes`] if octets are left in `body`. RFC 3550 defines
    ///   none after the chunks: the profile-specific extensions of §6.4.3 are for
    ///   the sender report and the receiver report.
    /// - [`Error::TooManySdesChunks`] if `count` is above
    ///   [`SdesChunks::MAX_COUNT`]. A packet of a
    ///   [`CompoundPacket`](super::CompoundPacket) never fails with this error.
    fn try_from(packet: Packet<'a>) -> Result<Self, Error> {
        if packet.packet_type != PacketType::SOURCE_DESCRIPTION {
            return Err(Error::UnexpectedPacketType);
        }
        let mut r = Reader::new(packet.body);
        for _ in 0..packet.count {
            SdesChunk::decode(&mut r)?;
        }
        if r.remaining() != 0 {
            return Err(Error::TrailingBytes);
        }
        if usize::from(packet.count) > SdesChunks::MAX_COUNT {
            return Err(Error::TooManySdesChunks);
        }
        Ok(Self {
            chunks: SdesChunks::from_bytes_unchecked(packet.body),
        })
    }
}

impl Encode for SourceDescription<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        SOURCE_DESCRIPTION_LEN.saturating_add(self.chunks.as_bytes().len())
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Header {
            padding: false,
            count: u8::try_from(self.chunks.iter().count())
                .map_err(|_| Error::TooManySdesChunks)?,
            packet_type: PacketType::SOURCE_DESCRIPTION,
            packet_len: self.encoded_len(),
        }
        .encode(w)?;
        w.write_slice(self.chunks.as_bytes())?;
        Ok(())
    }
}

/// The text of a PRIV item: a private extension (RFC 3550 §6.5.8).
///
/// [`encode_into`](Self::encode_into) and `to_vec` write the octets of the text,
/// without the type and the length of the item. To send them, put them in an
/// [`SdesItem`] with the type
/// [`PRIVATE_EXTENSIONS`](SdesItemType::PRIVATE_EXTENSIONS).
///
/// Whether the two strings are UTF-8 is not checked.
#[doc(alias = "PRIV")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesPrivateExtension<'a> {
    /// The prefix string, a name "to be unique with respect to other PRIV items
    /// this application might receive" (RFC 3550 §6.5.8).
    ///
    /// With `value`, it has at most 254 octets: the prefix length takes one of
    /// the 255 octets of the text. This is checked when encoding, and not when
    /// converting from an [`SdesItem`].
    pub prefix: &'a [u8],
    /// The value string, "filling the remainder of the item" (RFC 3550 §6.5.8).
    pub value: &'a [u8],
}

impl SdesPrivateExtension<'_> {
    /// The number of octets the text takes when encoded.
    pub fn encoded_len(&self) -> usize {
        <Self as Encode>::encoded_len(self)
    }

    /// Writes the text to the start of `buf` and returns the length written.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::BufferTooSmall`] if `buf` is shorter than
    ///   [`encoded_len`](Self::encoded_len).
    /// - [`Error::SdesTextTooLong`] if the prefix length, the prefix string and
    ///   the value string together have more than [`SdesItem::MAX_TEXT_LEN`]
    ///   octets.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded text.
    ///
    /// # Errors
    ///
    /// [`Error::SdesTextTooLong`] if the prefix length, the prefix string and the
    /// value string together have more than [`SdesItem::MAX_TEXT_LEN`] octets.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> TryFrom<SdesItem<'a>> for SdesPrivateExtension<'a> {
    type Error = Error;

    /// Reads the text of the item as a private extension.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::UnexpectedSdesItemType`] if the item type is not
    ///   [`SdesItemType::PRIVATE_EXTENSIONS`].
    /// - [`Error::UnexpectedEnd`] if the text is empty, or if the prefix length
    ///   exceeds the octets after it.
    fn try_from(item: SdesItem<'a>) -> Result<Self, Error> {
        if item.item_type != SdesItemType::PRIVATE_EXTENSIONS {
            return Err(Error::UnexpectedSdesItemType);
        }
        let mut r = Reader::new(item.text);
        let prefix_len = usize::from(r.read_u8()?);
        Ok(Self {
            prefix: r.read_slice(prefix_len)?,
            value: r.as_slice(),
        })
    }
}

impl Encode for SdesPrivateExtension<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        self.prefix
            .len()
            .saturating_add(self.value.len())
            .saturating_add(1)
    }

    /// Fails with [`Error::SdesTextTooLong`] before it writes anything.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        if self.encoded_len() > SdesItem::MAX_TEXT_LEN {
            return Err(Error::SdesTextTooLong);
        }
        let prefix_len = u8::try_from(self.prefix.len()).map_err(|_| Error::SdesTextTooLong)?;
        w.write_u8(prefix_len)?;
        w.write_slice(self.prefix)?;
        w.write_slice(self.value)?;
        Ok(())
    }
}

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

    const TOO_LONG: SdesItem<'static> = SdesItem {
        item_type: SdesItemType::NOTE,
        text: &[b'a'; 256],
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

    #[test]
    fn item_encodes_its_type_length_and_text() {
        let mut octets = [0xff; 6];
        assert_eq!(CNAME.encoded_len(), 5);
        assert_eq!(CNAME.encode_into(&mut octets), Ok(5));
        assert_eq!(octets, [1, 3, b'a', b'@', b'b', 0xff]);
    }

    #[test]
    fn buf_starts_empty() {
        assert!(SdesChunksBuf::<8>::new().is_empty());
        assert!(SdesChunksBuf::<8>::default().is_empty());
    }

    #[test]
    fn buf_writes_end_and_null_octets_up_to_the_boundary() {
        for (text, octets) in [
            (&b"a"[..], &[0, 0, 0, 9, 1, 1, b'a', 0][..]),
            (b"abcd", &[0, 0, 0, 9, 1, 4, b'a', b'b', b'c', b'd', 0, 0]),
            (b"abc", &[0, 0, 0, 9, 1, 3, b'a', b'b', b'c', 0, 0, 0]),
            (b"ab", &[0, 0, 0, 9, 1, 2, b'a', b'b', 0, 0, 0, 0]),
        ] {
            let item = SdesItem {
                item_type: SdesItemType::CANONICAL_NAME,
                text,
            };
            let mut buf = SdesChunksBuf::<12>::new();
            assert_eq!(buf.push(SsrcIdentifier::new(9), [item]), Ok(()));
            assert_eq!(buf.as_bytes(), octets);
        }
    }

    #[test]
    fn buf_writes_a_chunk_with_zero_items() {
        let mut buf = SdesChunksBuf::<8>::new();
        assert_eq!(buf.push(SsrcIdentifier::new(0x1234_5678), []), Ok(()));
        assert_eq!(buf.as_bytes(), NO_ITEMS);
    }

    #[test]
    fn buf_writes_items_and_chunks_in_order() {
        let mut buf = SdesChunksBuf::<24>::new();
        assert_eq!(
            buf.push(SsrcIdentifier::new(0x1234_5678), [CNAME, NAME]),
            Ok(())
        );
        assert_eq!(
            buf.push(SsrcIdentifier::new(0x9abc_def0), [EMPTY_NOTE]),
            Ok(())
        );
        assert_eq!(buf.as_bytes(), TWO_CHUNKS);
        assert_eq!(SdesChunks::from_bytes(buf.as_bytes()), Ok(&*buf));
    }

    #[test]
    fn buf_takes_the_items_of_a_received_chunk() {
        let mut buf = SdesChunksBuf::<24>::new();
        for chunk in SdesChunks::from_bytes(&TWO_CHUNKS).unwrap() {
            assert_eq!(buf.push(chunk.ssrc, chunk.items), Ok(()));
        }
        assert_eq!(buf.as_bytes(), TWO_CHUNKS);
    }

    #[test]
    fn buf_takes_31_chunks() {
        let ssrc = SsrcIdentifier::new(0x1234_5678);
        let mut buf = SdesChunksBuf::<256>::new();
        for _ in 0..31 {
            assert_eq!(buf.push(ssrc, []), Ok(()));
        }
        assert_eq!(buf.as_bytes(), NO_ITEMS.repeat(31));
        assert_eq!(SdesChunks::from_bytes(buf.as_bytes()), Ok(&*buf));

        assert_eq!(buf.push(ssrc, [TOO_LONG]), Err(Error::TooManySdesChunks));
        assert_eq!(buf.as_bytes(), NO_ITEMS.repeat(31));
    }

    #[test]
    fn buf_takes_a_text_of_at_most_255_octets() {
        let ssrc = SsrcIdentifier::new(9);
        let text = [b'a'; 256];
        let item = |len| SdesItem {
            item_type: SdesItemType::CANONICAL_NAME,
            text: text.get(..len).unwrap(),
        };
        let mut octets = vec![0, 0, 0, 9, 1, 255];
        octets.extend([b'a'; 255]);
        octets.extend([0; 3]);

        let mut buf = SdesChunksBuf::<264>::new();
        assert_eq!(buf.push(ssrc, [item(256)]), Err(Error::SdesTextTooLong));
        assert!(buf.is_empty());
        assert_eq!(buf.push(ssrc, [item(255)]), Ok(()));
        assert_eq!(buf.as_bytes(), octets);
    }

    #[test]
    fn buf_rejects_a_chunk_that_does_not_fit() {
        fn check<const N: usize>(result: Result<(), Error>) {
            let mut buf = SdesChunksBuf::<N>::new();
            assert_eq!(buf.push(SsrcIdentifier::new(9), [CNAME]), result, "{N}");
            assert_eq!(buf.is_empty(), result.is_err(), "{N}");
        }
        // The identifier takes 4 octets, the item 5, END and the null octets 3.
        check::<0>(Err(Error::BufferTooSmall));
        check::<3>(Err(Error::BufferTooSmall));
        check::<4>(Err(Error::BufferTooSmall));
        check::<8>(Err(Error::BufferTooSmall));
        check::<9>(Err(Error::BufferTooSmall));
        check::<11>(Err(Error::BufferTooSmall));
        check::<12>(Ok(()));
        check::<13>(Ok(()));
    }

    #[test]
    fn buf_checks_the_items_in_order() {
        let ssrc = SsrcIdentifier::new(9);
        let mut buf = SdesChunksBuf::<8>::new();
        assert_eq!(
            buf.push(ssrc, [CNAME, TOO_LONG]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            buf.push(ssrc, [TOO_LONG, CNAME]),
            Err(Error::SdesTextTooLong)
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn failed_push_leaves_no_trace() {
        let mut buf = SdesChunksBuf::<24>::new();
        assert_eq!(
            buf.push(SsrcIdentifier::new(0x1234_5678), [CNAME, NAME]),
            Ok(())
        );
        let before = buf;

        // The first item fits, and fills the buffer.
        assert_eq!(
            buf.push(SsrcIdentifier::new(0xffff_ffff), [NAME, CNAME]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(buf.as_bytes(), before.as_bytes());
        // The octets after the chunks differ, and are not compared.
        assert_ne!(buf.bytes, before.bytes);
        assert_eq!(buf, before);

        assert_eq!(
            buf.push(SsrcIdentifier::new(0x9abc_def0), [EMPTY_NOTE]),
            Ok(())
        );
        assert_eq!(buf.as_bytes(), TWO_CHUNKS);
        assert_ne!(buf, before);
    }

    #[test]
    fn debug_of_buf_shows_the_chunks() {
        let mut buf = SdesChunksBuf::<16>::new();
        assert_eq!(format!("{buf:?}"), "[]");
        assert_eq!(buf.push(SsrcIdentifier::new(9), [NAME]), Ok(()));
        assert_eq!(
            format!("{buf:?}"),
            "[SdesChunk { ssrc: SsrcIdentifier(9), items: [\
             SdesItem { item_type: SdesItemType(2), text: [65, 108] }] }]"
        );
    }

    #[rustfmt::skip]
    const SDES_WITHOUT_CHUNKS: [u8; 4] = [
        0x80, 0xca, 0x00, 0x00,
    ];

    #[rustfmt::skip]
    const SDES_WITH_ONE_CHUNK: [u8; 12] = [
        0x81, 0xca, 0x00, 0x02,
        0x9a, 0xbc, 0xde, 0xf0,
        7, 0, 0, 0,
    ];

    /// The chunks are those of `TWO_CHUNKS`.
    #[rustfmt::skip]
    const SDES_WITH_TWO_CHUNKS: [u8; 28] = [
        0x82, 0xca, 0x00, 0x06,
        0x12, 0x34, 0x56, 0x78,
        1, 3, b'a', b'@',
        b'b', 2, 2, b'A',
        b'l', 0, 0, 0,
        0x9a, 0xbc, 0xde, 0xf0,
        7, 0, 0, 0,
    ];

    fn unpadded(packet_type: PacketType, count: u8, body: &[u8]) -> Packet<'_> {
        Packet {
            packet_type,
            count,
            body,
            padding: 0,
        }
    }

    fn source_description(chunks: &[u8]) -> SourceDescription<'_> {
        SourceDescription {
            chunks: SdesChunks::from_bytes(chunks).unwrap(),
        }
    }

    /// Source descriptions with zero, one and two chunks, and their octets.
    fn source_descriptions() -> [(SourceDescription<'static>, &'static [u8]); 3] {
        [
            (source_description(&[]), &SDES_WITHOUT_CHUNKS),
            (
                source_description(&[0x9a, 0xbc, 0xde, 0xf0, 7, 0, 0, 0]),
                &SDES_WITH_ONE_CHUNK,
            ),
            (source_description(&TWO_CHUNKS), &SDES_WITH_TWO_CHUNKS),
        ]
    }

    /// One chunk with `words` 32-bit words of empty NOTE items, between one word
    /// for the identifier and one for END and the null octets.
    fn chunk_with(words: usize) -> vec::Vec<u8> {
        let mut octets = vec![0, 0, 0, 9];
        octets.extend([7, 0, 7, 0].repeat(words));
        octets.extend([0; 4]);
        octets
    }

    #[test]
    fn source_description_reads_its_chunks_and_items() {
        let packet = Packet::from_bytes(&SDES_WITH_TWO_CHUNKS).unwrap();
        let mut chunks = SourceDescription::try_from(packet).unwrap().chunks.iter();

        let first = chunks.next().unwrap();
        assert_eq!(first.ssrc, SsrcIdentifier::new(0x1234_5678));
        assert!(first.items.iter().eq([CNAME, NAME]));
        let second = chunks.next().unwrap();
        assert_eq!(second.ssrc, SsrcIdentifier::new(0x9abc_def0));
        assert!(second.items.iter().eq([EMPTY_NOTE]));
        assert_eq!(chunks.next(), None);
    }

    #[test]
    fn source_description_reads_zero_or_more_chunks() {
        for (sdes, octets) in source_descriptions() {
            assert_eq!(
                SourceDescription::try_from(Packet::from_bytes(octets).unwrap()),
                Ok(sdes)
            );
        }
    }

    #[test]
    fn source_description_takes_31_chunks() {
        let body = NO_ITEMS.repeat(31);
        let packet = unpadded(PacketType::SOURCE_DESCRIPTION, 31, &body);
        let sdes = SourceDescription::try_from(packet).unwrap();
        assert_eq!(sdes.chunks.iter().count(), 31);

        let mut buf = [0xff; 4 + 31 * 8];
        assert_eq!(sdes.encode_into(&mut buf), Ok(4 + 31 * 8));
        let (header, chunks) = buf.split_at(4);
        assert_eq!(header, [0x9f, 0xca, 0x00, 0x3e]);
        assert_eq!(chunks, body);
    }

    #[test]
    fn source_description_drops_the_padding() {
        let padded = Packet {
            padding: 4,
            ..Packet::from_bytes(&SDES_WITH_ONE_CHUNK).unwrap()
        };
        let sdes = SourceDescription::try_from(padded).unwrap();
        let mut buf = [0xff; 12];
        assert_eq!(sdes.encode_into(&mut buf), Ok(12));
        assert_eq!(buf, SDES_WITH_ONE_CHUNK);
    }

    #[test]
    fn source_description_rejects_another_packet_type_first() {
        for packet_type in [PacketType::RECEIVER_REPORT, PacketType::GOODBYE] {
            for (count, body) in [(2, &TWO_CHUNKS[..]), (1, &[])] {
                assert_eq!(
                    SourceDescription::try_from(unpadded(packet_type, count, body)),
                    Err(Error::UnexpectedPacketType)
                );
            }
        }
    }

    #[test]
    fn source_description_rejects_a_count_that_is_not_that_of_the_chunks() {
        for (count, error) in [
            (0, Error::TrailingBytes),
            (1, Error::TrailingBytes),
            (3, Error::UnexpectedEnd),
        ] {
            let packet = unpadded(PacketType::SOURCE_DESCRIPTION, count, &TWO_CHUNKS);
            assert_eq!(SourceDescription::try_from(packet), Err(error), "{count}");
        }
    }

    #[test]
    fn source_description_rejects_a_body_that_ends_within_a_chunk() {
        for len in 0..TWO_CHUNKS.len() {
            let body = TWO_CHUNKS.get(..len).unwrap();
            assert_eq!(
                SourceDescription::try_from(unpadded(PacketType::SOURCE_DESCRIPTION, 2, body)),
                Err(Error::UnexpectedEnd),
                "{len} octets"
            );
        }
    }

    #[test]
    fn source_description_rejects_an_octet_after_end_before_the_later_checks() {
        let body = [0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0];
        for count in [1, 2, 32] {
            let packet = unpadded(PacketType::SOURCE_DESCRIPTION, count, &body);
            assert_eq!(
                SourceDescription::try_from(packet),
                Err(Error::NonNullSdesPadding),
                "{count}"
            );
        }
    }

    #[test]
    fn source_description_rejects_more_than_31_chunks_last() {
        for (chunks, error) in [
            (31, Error::UnexpectedEnd),
            (32, Error::TooManySdesChunks),
            (33, Error::TrailingBytes),
        ] {
            let body = NO_ITEMS.repeat(chunks);
            let packet = unpadded(PacketType::SOURCE_DESCRIPTION, 32, &body);
            assert_eq!(SourceDescription::try_from(packet), Err(error), "{chunks}");
        }
    }

    #[test]
    fn source_description_writes_its_chunks_and_leaves_the_rest_of_the_buffer() {
        for (sdes, octets) in source_descriptions() {
            let mut buf = [0x5a; 30];
            assert_eq!(sdes.encoded_len(), octets.len());
            assert_eq!(sdes.encode_into(&mut buf), Ok(octets.len()));
            let (written, rest) = buf.split_at(octets.len());
            assert_eq!(written, octets);
            assert!(rest.iter().all(|&octet| octet == 0x5a));
        }
    }

    #[test]
    fn source_description_rejects_a_short_buffer() {
        for (sdes, octets) in source_descriptions() {
            let mut buf = vec![0; octets.len() - 1];
            assert_eq!(sdes.encode_into(&mut buf), Err(Error::BufferTooSmall));
        }
    }

    #[test]
    fn source_description_encodes_up_to_65536_words() {
        let mut buf = vec![0xff; 65537 * 4];
        let longest = chunk_with(65533);
        assert_eq!(
            source_description(&longest).encode_into(&mut buf),
            Ok(65536 * 4)
        );
        assert_eq!(buf.get(..4), Some([0x81, 0xca, 0xff, 0xff].as_slice()));

        let too_long = chunk_with(65534);
        let sdes = source_description(&too_long);
        assert_eq!(sdes.encode_into(&mut buf), Err(Error::TooManyRtcpWords));
        assert_eq!(
            sdes.encode_into(buf.get_mut(1..).unwrap()),
            Err(Error::BufferTooSmall)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn source_description_to_vec_holds_the_encoding() {
        for (sdes, octets) in source_descriptions() {
            assert_eq!(sdes.to_vec().as_deref(), Ok(octets));
        }
        assert_eq!(
            source_description(&chunk_with(65534)).to_vec(),
            Err(Error::TooManyRtcpWords)
        );
    }

    #[test]
    fn source_description_sends_the_chunks_of_a_buf() {
        let mut chunks = SdesChunksBuf::<64>::new();
        assert_eq!(
            chunks.push(SsrcIdentifier::new(0x1234_5678), [CNAME, NAME]),
            Ok(())
        );
        assert_eq!(
            chunks.push(SsrcIdentifier::new(0x9abc_def0), [EMPTY_NOTE]),
            Ok(())
        );
        let mut buf = [0xff; 28];
        assert_eq!(
            SourceDescription { chunks: &chunks }.encode_into(&mut buf),
            Ok(28)
        );
        assert_eq!(buf, SDES_WITH_TWO_CHUNKS);
    }

    fn private_item(text: &[u8]) -> SdesItem<'_> {
        SdesItem {
            item_type: SdesItemType::PRIVATE_EXTENSIONS,
            text,
        }
    }

    /// Private extensions, and the octets of their texts.
    const PRIVATE_EXTENSIONS: [(SdesPrivateExtension<'static>, &[u8]); 4] = [
        (
            SdesPrivateExtension {
                prefix: b"app",
                value: b"xy",
            },
            &[3, b'a', b'p', b'p', b'x', b'y'],
        ),
        (
            SdesPrivateExtension {
                prefix: b"",
                value: b"xy",
            },
            &[0, b'x', b'y'],
        ),
        (
            SdesPrivateExtension {
                prefix: b"app",
                value: b"",
            },
            &[3, b'a', b'p', b'p'],
        ),
        (
            SdesPrivateExtension {
                prefix: b"",
                value: b"",
            },
            &[0],
        ),
    ];

    #[test]
    fn private_extension_reads_the_prefix_and_the_value() {
        for (extension, text) in PRIVATE_EXTENSIONS {
            assert_eq!(
                SdesPrivateExtension::try_from(private_item(text)),
                Ok(extension)
            );
        }
    }

    #[test]
    fn private_extension_takes_a_prefix_length_of_128_or_more() {
        for prefix_len in [128_u8, 253, 254] {
            let prefix = vec![b'p'; usize::from(prefix_len)];
            let value = vec![b'v'; 254 - prefix.len()];
            let text = [&[prefix_len][..], &prefix, &value].concat();
            let extension = SdesPrivateExtension {
                prefix: &prefix,
                value: &value,
            };
            assert_eq!(
                SdesPrivateExtension::try_from(private_item(&text)),
                Ok(extension)
            );
            let mut buf = [0xff; 255];
            assert_eq!(extension.encode_into(&mut buf), Ok(255));
            assert_eq!(buf.as_slice(), text);
        }
    }

    #[test]
    fn private_extension_rejects_another_item_type_first() {
        for text in [&[3, b'a', b'p', b'p'][..], &[], &[1], &[0; 256]] {
            let item = SdesItem {
                item_type: SdesItemType::CANONICAL_NAME,
                text,
            };
            assert_eq!(
                SdesPrivateExtension::try_from(item),
                Err(Error::UnexpectedSdesItemType),
                "{text:?}"
            );
        }
    }

    #[test]
    fn private_extension_reads_a_text_of_more_than_255_octets_but_does_not_write_it() {
        assert_eq!(
            SdesPrivateExtension::try_from(private_item(&[0; 255])),
            Ok(SdesPrivateExtension {
                prefix: &[],
                value: &[0; 254],
            })
        );

        let value = [b'v'; 252];
        let text = [&[3, b'a', b'p', b'p'][..], &value].concat();
        assert_eq!(text.len(), 256);
        let extension = SdesPrivateExtension {
            prefix: b"app",
            value: &value,
        };
        assert_eq!(
            SdesPrivateExtension::try_from(private_item(&text)),
            Ok(extension)
        );
        assert_eq!(
            extension.encode_into(&mut [0; 256]),
            Err(Error::SdesTextTooLong)
        );
    }

    #[test]
    fn private_extension_rejects_a_text_that_ends_within_the_prefix() {
        for text in [&[][..], &[1], &[4, b'a', b'p', b'p'], &[255, b'a']] {
            assert_eq!(
                SdesPrivateExtension::try_from(private_item(text)),
                Err(Error::UnexpectedEnd),
                "{text:?}"
            );
        }
    }

    #[test]
    fn private_extension_writes_the_text_and_leaves_the_rest_of_the_buffer() {
        for (extension, text) in PRIVATE_EXTENSIONS {
            let mut buf = [0x5a; 8];
            assert_eq!(extension.encoded_len(), text.len());
            assert_eq!(extension.encode_into(&mut buf), Ok(text.len()));
            let (written, rest) = buf.split_at(text.len());
            assert_eq!(written, text);
            assert!(rest.iter().all(|&octet| octet == 0x5a));
        }
    }

    #[test]
    fn private_extension_rejects_a_short_buffer() {
        for (extension, text) in PRIVATE_EXTENSIONS {
            let mut buf = vec![0; text.len() - 1];
            assert_eq!(extension.encode_into(&mut buf), Err(Error::BufferTooSmall));
        }
    }

    #[test]
    fn private_extension_rejects_a_text_of_more_than_255_octets() {
        let octets = [b'a'; 256];
        for (prefix_len, value_len) in [(0, 255), (3, 252), (255, 0), (256, 0)] {
            let extension = SdesPrivateExtension {
                prefix: octets.get(..prefix_len).unwrap(),
                value: octets.get(..value_len).unwrap(),
            };
            let mut buf = [0x5a; 257];
            assert_eq!(
                extension.encode_into(&mut buf),
                Err(Error::SdesTextTooLong),
                "{prefix_len} and {value_len} octets"
            );
            assert_eq!(buf, [0x5a; 257]);
            assert_eq!(
                extension.encode_into(buf.get_mut(..255).unwrap()),
                Err(Error::BufferTooSmall),
                "{prefix_len} and {value_len} octets"
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn private_extension_to_vec_holds_the_encoding() {
        for (extension, text) in PRIVATE_EXTENSIONS {
            assert_eq!(extension.to_vec().as_deref(), Ok(text));
        }
        let too_long = SdesPrivateExtension {
            prefix: b"app",
            value: &[b'v'; 252],
        };
        assert_eq!(too_long.to_vec(), Err(Error::SdesTextTooLong));
    }

    #[test]
    fn private_extension_is_sent_as_the_text_of_an_item() {
        #[rustfmt::skip]
        const CHUNK: [u8; 16] = [
            0x12, 0x34, 0x56, 0x78,
            8, 6, 3, b'a',
            b'p', b'p', b'x', b'y',
            0, 0, 0, 0,
        ];
        let [(extension, _), ..] = PRIVATE_EXTENSIONS;
        let mut text = [0xff; 6];
        assert_eq!(extension.encode_into(&mut text), Ok(6));
        let mut chunks = SdesChunksBuf::<16>::new();
        assert_eq!(
            chunks.push(SsrcIdentifier::new(0x1234_5678), [private_item(&text)]),
            Ok(())
        );
        assert_eq!(chunks.as_bytes(), CHUNK);

        let item = only_chunk(&CHUNK).items.iter().next().unwrap();
        assert_eq!(SdesPrivateExtension::try_from(item), Ok(extension));
    }
}
