//! The chunk of a source description and its items.

use core::fmt;
use core::hash::{Hash, Hasher};

use super::Error;
use super::item::{SdesItem, read_item};
use crate::SsrcIdentifier;
#[cfg(feature = "alloc")]
use crate::codec::next_32_bit_boundary;
use crate::codec::{Reader, Writer};
use crate::rtcp::sender_report::SSRC_OCTETS;

/// The items that describe one source, with the SSRC or CSRC identifier of
/// that source.
///
/// chunk, RFC 3550 §6.5
///
/// [`SourceDescriptionRef::chunks`] gives it, and with the feature `alloc`,
/// `SourceDescription::chunks`. Two values are equal when their SSRC/CSRC
/// identifiers and their items, in order, are.
///
/// [`SourceDescriptionRef::chunks`]: crate::rtcp::SourceDescriptionRef::chunks
#[derive(Clone, Copy)]
pub struct Chunk<'a> {
    ssrc: SsrcIdentifier,
    /// The octets after the SSRC/CSRC identifier up to the end of the
    /// padding: the items, the null item type, and the padding.
    items: &'a [u8],
}

impl<'a> Chunk<'a> {
    /// The chunk at the start of `octets`, which lie at a 32-bit boundary,
    /// and the octets after its padding.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `octets` end within the chunk, with the octets
    /// from the first of `octets` to the end of the part being read.
    pub(super) fn read(octets: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let mut reader = Reader::new(octets);
        let Some(ssrc) = reader.read_u32() else {
            return Err(Error::Truncated {
                needed: SSRC_OCTETS,
            });
        };
        while read_item(&mut reader)?.is_some() {}
        if reader.skip_to_32_bit_boundary().is_none() {
            return Err(Error::Truncated {
                needed: reader.next_32_bit_boundary(),
            });
        }
        #[expect(
            clippy::expect_used,
            reason = "the reader read the SSRC/CSRC identifier and the octets after it from octets"
        )]
        let items = octets
            .get(SSRC_OCTETS..reader.position())
            .expect("the octets of a chunk read should be in the octets");
        Ok((
            Self {
                ssrc: SsrcIdentifier::from(ssrc),
                items,
            },
            reader.rest(),
        ))
    }

    /// Writes the chunk as [`write_chunk`] does.
    ///
    /// `writer` is at a 32-bit boundary, and has room for the octets that the
    /// chunk was read from.
    pub(super) fn write(&self, writer: &mut Writer<'_>) {
        write_chunk(writer, self.ssrc, self.items());
    }

    /// The SSRC or CSRC identifier of the source.
    #[doc(alias = "SSRC/CSRC")]
    #[doc(alias = "CSRC")]
    pub fn ssrc(&self) -> SsrcIdentifier {
        self.ssrc
    }

    /// The items, in order.
    pub fn items(&self) -> Items<'a> {
        Items { octets: self.items }
    }
}

impl PartialEq for Chunk<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.ssrc == other.ssrc && self.items().eq(other.items())
    }
}

impl Eq for Chunk<'_> {}

impl Hash for Chunk<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ssrc.hash(state);
        for item in self.items() {
            item.hash(state);
        }
    }
}

impl fmt::Debug for Chunk<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Chunk")
            .field("ssrc", &self.ssrc)
            .field("items", &self.items())
            .finish()
    }
}

/// The number of octets that [`write_chunk`] writes of `items`, or `None` if a
/// `usize` does not hold it.
#[cfg(feature = "alloc")]
pub(super) fn chunk_encoded_len<'a>(
    mut items: impl Iterator<Item = SdesItem<'a>>,
) -> Option<usize> {
    /// The null item type.
    const END_OCTETS: usize = 1;
    items
        .try_fold(SSRC_OCTETS, |octets, item| {
            octets.checked_add(item.encoded_len())
        })?
        .checked_add(END_OCTETS)
        .and_then(next_32_bit_boundary)
}

/// Writes a chunk: the SSRC/CSRC identifier `ssrc`, `items`, the null item
/// type, and null octets up to the next 32-bit boundary.
///
/// `writer` is at a 32-bit boundary, and has room for the chunk.
pub(super) fn write_chunk<'a>(
    writer: &mut Writer<'_>,
    ssrc: SsrcIdentifier,
    items: impl Iterator<Item = SdesItem<'a>>,
) {
    writer.write_u32(ssrc.get());
    for item in items {
        item.write(writer);
    }
    writer.write_u8(0);
    writer.write_zeros_to_32_bit_boundary();
}

/// The items of a chunk, in order.
///
/// [`Chunk::items`] gives it.
#[derive(Clone)]
pub struct Items<'a> {
    /// The octets from the next item up to the end of the padding of the
    /// chunk.
    octets: &'a [u8],
}

impl<'a> Iterator for Items<'a> {
    type Item = SdesItem<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut reader = Reader::new(self.octets);
        #[expect(
            clippy::expect_used,
            reason = "Chunk::read read every item of the chunk before the null item type"
        )]
        let item = read_item(&mut reader).expect("the items of a chunk should have been read")?;
        self.octets = reader.rest();
        Some(item)
    }
}

impl core::iter::FusedIterator for Items<'_> {}

impl fmt::Debug for Items<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.clone()).finish()
    }
}

/// The chunks of a source description, in order.
///
/// [`SourceDescriptionRef::chunks`] gives it, and with the feature `alloc`,
/// `SourceDescription::chunks`.
///
/// [`SourceDescriptionRef::chunks`]: crate::rtcp::SourceDescriptionRef::chunks
#[derive(Clone)]
pub struct Chunks<'a> {
    /// The octets from the next chunk up to the end of the last.
    octets: &'a [u8],
}

impl<'a> Chunks<'a> {
    /// The chunks of `octets`, which are chunks that [`Chunk::read`] reads
    /// one after another to their end.
    pub(super) fn new(octets: &'a [u8]) -> Self {
        Self { octets }
    }
}

impl<'a> Iterator for Chunks<'a> {
    type Item = Chunk<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.octets.is_empty() {
            return None;
        }
        #[expect(
            clippy::expect_used,
            reason = "the caller of Chunks::new gives octets that are chunks Chunk::read reads"
        )]
        let (chunk, after) = Chunk::read(self.octets).expect("the chunks should have been read");
        self.octets = after;
        Some(chunk)
    }
}

impl core::iter::FusedIterator for Chunks<'_> {}

impl fmt::Debug for Chunks<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.clone()).finish()
    }
}
