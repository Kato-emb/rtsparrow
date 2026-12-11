//! The source description and its parts: the chunks, the items, their item
//! types and texts, and the private extensions.

use core::fmt;
use core::hash::{Hash, Hasher};

use super::sender_report::SSRC_OCTETS;
use crate::SsrcIdentifier;
#[cfg(feature = "alloc")]
use crate::codec::next_32_bit_boundary;
use crate::codec::{Reader, Writer};

mod item;
#[cfg(feature = "alloc")]
mod owned;
mod reference;

use item::read_item;
pub use item::{
    InvalidPrivateExtension, InvalidSdesItem, PrivateExtension, SdesItem, SdesItemType,
    SdesItemTypeZero, SdesText, SdesTextTooLong,
};
#[cfg(feature = "alloc")]
pub use owned::{SourceDescription, SourceDescriptionFull};
pub use reference::SourceDescriptionRef;

/// Why the octets of a chunk end before the chunk does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Error {
    /// The octets end within the SSRC/CSRC identifier, an item, the null
    /// item type or the padding up to the next 32-bit boundary.
    Truncated {
        /// The number of octets up to the end of that part.
        needed: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed } => {
                write!(formatter, "truncated chunk: {needed} octets needed")
            }
        }
    }
}

impl core::error::Error for Error {}

/// The items that describe one source, with the SSRC or CSRC identifier of
/// that source.
///
/// chunk, RFC 3550 §6.5
///
/// [`SourceDescriptionRef::chunks`] gives it, and with the feature `alloc`,
/// `SourceDescription::chunks`. Two values are equal when their SSRC/CSRC
/// identifiers and their items, in order, are.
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
    fn read(octets: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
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
    fn write(&self, writer: &mut Writer<'_>) {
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
fn chunk_encoded_len<'a>(mut items: impl Iterator<Item = SdesItem<'a>>) -> Option<usize> {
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
fn write_chunk<'a>(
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
#[derive(Clone)]
pub struct Chunks<'a> {
    /// The octets from the next chunk up to the end of the last.
    octets: &'a [u8],
}

impl<'a> Chunks<'a> {
    /// The chunks of `octets`, which are chunks that [`Chunk::read`] reads
    /// one after another to their end.
    fn new(octets: &'a [u8]) -> Self {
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

/// What independent implementations read of the source descriptions in
/// `fixtures`, for the tests of the child modules.
#[cfg(test)]
mod tests {
    use super::{SdesItem, SdesItemType, SdesText};
    use crate::SsrcIdentifier;

    extern crate alloc;
    use alloc::vec::Vec;
    use core::mem;

    pub(super) const AIORTC_0000: &[u8] =
        include_bytes!("../../../../fixtures/aiortc/rtcp/0000.bin");
    pub(super) const AIORTC_0001: &[u8] =
        include_bytes!("../../../../fixtures/aiortc/rtcp/0001.bin");
    pub(super) const AIORTC_0004: &[u8] =
        include_bytes!("../../../../fixtures/aiortc/rtcp/0004.bin");
    pub(super) const AIORTC_0007: &[u8] =
        include_bytes!("../../../../fixtures/aiortc/rtcp/0007.bin");
    pub(super) const AIORTC_0011: &[u8] =
        include_bytes!("../../../../fixtures/aiortc/rtcp/0011.bin");
    pub(super) const AIORTC_0012: &[u8] =
        include_bytes!("../../../../fixtures/aiortc/rtcp/0012.bin");
    pub(super) const FFMPEG_0000: &[u8] =
        include_bytes!("../../../../fixtures/ffmpeg/rtcp/0000.bin");
    pub(super) const PION_0008: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0008.bin");
    pub(super) const PION_0011: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0011.bin");
    pub(super) const PION_0012: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0012.bin");
    pub(super) const PION_0015: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0015.bin");
    pub(super) const PION_0016: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0016.bin");
    pub(super) const PION_0029: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0029.bin");
    pub(super) const PION_0030: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0030.bin");
    pub(super) const PION_0031: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0031.bin");
    pub(super) const PION_0032: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0032.bin");
    pub(super) const WEBRTC_RS_0000: &[u8] =
        include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0000.bin");

    /// The source description of `0001` of `fixtures/aiortc`, with the first
    /// octet of its CNAME, the octet at index 42 of the file, changed from 0x72
    /// to 0xff, which no UTF-8 text has; and `0015` of `fixtures/pion`, with the
    /// prefix length of its first PRIV item, the octet at index 10, changed
    /// from 0x80 to 0xff, more than the octets after it in the text.
    pub(super) fn descriptions_with_texts_that_deviate() -> [Vec<u8>; 2] {
        [(AIORTC_0001, 32, 42, 0x72), (PION_0015, 0, 10, 0x80)].map(
            |(file, start, index, found)| {
                let mut octets = file.to_vec();
                assert_eq!(
                    octets.get_mut(index).map(|octet| mem::replace(octet, 0xff)),
                    Some(found)
                );
                octets.split_off(start)
            },
        )
    }

    /// The chunks of a source description, each the SSRC/CSRC identifier and the
    /// items that a `Chunk` gives.
    pub(super) type ReadChunks<'a> = Vec<(SsrcIdentifier, Vec<SdesItem<'a>>)>;

    /// The items of a chunk, each its item type and its text.
    pub(super) type ItemLiterals<'a> = &'a [(u8, &'a [u8])];

    /// The chunks of a source description as integers and octets, each its
    /// SSRC/CSRC identifier and its items.
    pub(super) type ChunkLiterals<'a> = &'a [(u32, ItemLiterals<'a>)];

    /// `chunks` as the values that the `Chunk`s of a source description give.
    pub(super) fn expected<'a>(chunks: ChunkLiterals<'a>) -> ReadChunks<'a> {
        chunks
            .iter()
            .map(|&(ssrc, items)| {
                let items = items
                    .iter()
                    .map(|&(item_type, text)| {
                        SdesItem::new(
                            SdesItemType::try_from(item_type).unwrap(),
                            SdesText::try_from(text).unwrap(),
                        )
                        .unwrap()
                    })
                    .collect();
                (SsrcIdentifier::from(ssrc), items)
            })
            .collect()
    }

    /// The text of 255 octets of the NOTE item that webrtc-rs wrote, as
    /// webrtc-rs, aiortc and Pion read it.
    const NOTE_OF_255_OCTETS: &[u8] = b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu";

    /// What webrtc-rs and aiortc read of `0000` in the README of
    /// `fixtures/webrtc-rs`, and Pion of `0008` in the README of
    /// `fixtures/pion`: the same values.
    pub(super) const WEBRTC_RS_0000_CHUNKS: ChunkLiterals<'_> = &[
        (
            0x0a0b0c0d,
            &[
                (1, b"receiver@example.test"),
                (2, b"Receiver"),
                (6, b"webrtc-rs rtcp"),
            ],
        ),
        (0x12345678, &[(1, b"a")]),
        (0x87654321, &[(7, NOTE_OF_255_OCTETS), (3, b"")]),
    ];

    /// What Pion read of `0000` in the README of `fixtures/aiortc`.
    pub(super) const AIORTC_0000_CHUNKS: ChunkLiterals<'_> =
        &[(0x12345678, &[(1, b"rtsparrow-test")])];

    /// What aiortc read of `0004` in the README of `fixtures/aiortc`.
    pub(super) const AIORTC_0004_CHUNKS: ChunkLiterals<'_> = &[
        (
            0x0a0b0c0d,
            &[
                (1, b"aiortc@example.test"),
                (5, b"Tokyo"),
                (8, b"\x03abcxyz"),
            ],
        ),
        (0x11111111, &[]),
        (0x22222222, &[(1, b"ab")]),
    ];

    /// What aiortc read of `0007` in the README of `fixtures/aiortc`.
    pub(super) const AIORTC_0007_CHUNKS: ChunkLiterals<'_> = &[
        (0x0a0b0c0d, &[(1, b"aiortc@example.test")]),
        (0x11111111, &[]),
        (0x22222222, &[(1, b"ab")]),
    ];

    /// What aiortc read of the first source description of `0011` in the
    /// README of `fixtures/aiortc`.
    pub(super) const AIORTC_0011_FIRST_CHUNKS: ChunkLiterals<'_> = &[
        (0x03000000, &[(1, b"member-03000000")]),
        (0x03000001, &[(1, b"member-03000001")]),
        (0x03000002, &[(1, b"member-03000002")]),
        (0x03000003, &[(1, b"member-03000003")]),
        (0x03000004, &[(1, b"member-03000004")]),
        (0x03000005, &[(1, b"member-03000005")]),
        (0x03000006, &[(1, b"member-03000006")]),
        (0x03000007, &[(1, b"member-03000007")]),
        (0x03000008, &[(1, b"member-03000008")]),
        (0x03000009, &[(1, b"member-03000009")]),
        (0x0300000a, &[(1, b"member-0300000a")]),
        (0x0300000b, &[(1, b"member-0300000b")]),
        (0x0300000c, &[(1, b"member-0300000c")]),
        (0x0300000d, &[(1, b"member-0300000d")]),
        (0x0300000e, &[(1, b"member-0300000e")]),
        (0x0300000f, &[(1, b"member-0300000f")]),
        (0x03000010, &[(1, b"member-03000010")]),
        (0x03000011, &[(1, b"member-03000011")]),
        (0x03000012, &[(1, b"member-03000012")]),
        (0x03000013, &[(1, b"member-03000013")]),
        (0x03000014, &[(1, b"member-03000014")]),
        (0x03000015, &[(1, b"member-03000015")]),
        (0x03000016, &[(1, b"member-03000016")]),
        (0x03000017, &[(1, b"member-03000017")]),
        (0x03000018, &[(1, b"member-03000018")]),
        (0x03000019, &[(1, b"member-03000019")]),
        (0x0300001a, &[(1, b"member-0300001a")]),
        (0x0300001b, &[(1, b"member-0300001b")]),
        (0x0300001c, &[(1, b"member-0300001c")]),
        (0x0300001d, &[(1, b"member-0300001d")]),
        (0x0300001e, &[(1, b"member-0300001e")]),
    ];

    /// What aiortc read of the second source description of `0011` in the
    /// README of `fixtures/aiortc`.
    pub(super) const AIORTC_0011_SECOND_CHUNKS: ChunkLiterals<'_> = &[
        (0x0300001f, &[(1, b"member-0300001f")]),
        (0x03000020, &[(1, b"member-03000020")]),
        (0x03000021, &[(1, b"member-03000021")]),
        (0x03000022, &[(1, b"member-03000022")]),
        (0x03000023, &[(1, b"member-03000023")]),
        (0x03000024, &[(1, b"member-03000024")]),
        (0x03000025, &[(1, b"member-03000025")]),
        (0x03000026, &[(1, b"member-03000026")]),
        (0x03000027, &[(1, b"member-03000027")]),
        (0x03000028, &[(1, b"member-03000028")]),
        (0x03000029, &[(1, b"member-03000029")]),
        (0x0300002a, &[(1, b"member-0300002a")]),
        (0x0300002b, &[(1, b"member-0300002b")]),
        (0x0300002c, &[(1, b"member-0300002c")]),
        (0x0300002d, &[(1, b"member-0300002d")]),
        (0x0300002e, &[(1, b"member-0300002e")]),
        (0x0300002f, &[(1, b"member-0300002f")]),
    ];

    /// What aiortc read of `0012` in the README of `fixtures/aiortc`.
    pub(super) const AIORTC_0012_CHUNKS: ChunkLiterals<'_> =
        &[(0x03000030, &[(1, b"member-03000030")])];

    /// What aiortc and Pion read of `0000` in the README of `fixtures/ffmpeg`.
    pub(super) const FFMPEG_0000_CHUNKS: ChunkLiterals<'_> =
        &[(0x12345678, &[(1, b"rtsparrow-test")])];

    /// What Pion read of `0011` in the README of `fixtures/pion`.
    pub(super) const PION_0011_CHUNKS: ChunkLiterals<'_> = &[
        (0x00000001, &[]),
        (0x00000002, &[(1, b"")]),
        (0x00000003, &[(1, b"a")]),
        (0x00000004, &[(1, b"ab")]),
        (0x00000005, &[(1, b"abc")]),
        (
            0x00000006,
            &[
                (2, "Tōkyō 東京".as_bytes()),
                (4, b"+81 3 0000 0000"),
                (5, b"Tokyo"),
                (8, b"\x03abcxyz"),
                (9, b"unregistered"),
            ],
        ),
        (0x00000007, &[(6, &[b'x'; 255])]),
    ];

    /// What Pion read of `0012` in the README of `fixtures/pion`.
    pub(super) const PION_0012_CHUNKS: ChunkLiterals<'_> = &[
        (0x03000000, &[(1, b"source-00")]),
        (0x03000001, &[(1, b"source-01")]),
        (0x03000002, &[(1, b"source-02")]),
        (0x03000003, &[(1, b"source-03")]),
        (0x03000004, &[(1, b"source-04")]),
        (0x03000005, &[(1, b"source-05")]),
        (0x03000006, &[(1, b"source-06")]),
        (0x03000007, &[(1, b"source-07")]),
        (0x03000008, &[(1, b"source-08")]),
        (0x03000009, &[(1, b"source-09")]),
        (0x0300000a, &[(1, b"source-10")]),
        (0x0300000b, &[(1, b"source-11")]),
        (0x0300000c, &[(1, b"source-12")]),
        (0x0300000d, &[(1, b"source-13")]),
        (0x0300000e, &[(1, b"source-14")]),
        (0x0300000f, &[(1, b"source-15")]),
        (0x03000010, &[(1, b"source-16")]),
        (0x03000011, &[(1, b"source-17")]),
        (0x03000012, &[(1, b"source-18")]),
        (0x03000013, &[(1, b"source-19")]),
        (0x03000014, &[(1, b"source-20")]),
        (0x03000015, &[(1, b"source-21")]),
        (0x03000016, &[(1, b"source-22")]),
        (0x03000017, &[(1, b"source-23")]),
        (0x03000018, &[(1, b"source-24")]),
        (0x03000019, &[(1, b"source-25")]),
        (0x0300001a, &[(1, b"source-26")]),
        (0x0300001b, &[(1, b"source-27")]),
        (0x0300001c, &[(1, b"source-28")]),
        (0x0300001d, &[(1, b"source-29")]),
        (0x0300001e, &[(1, b"source-30")]),
    ];

    /// What aiortc read of `0016` in the README of `fixtures/pion`.
    pub(super) const PION_0016_CHUNKS: ChunkLiterals<'_> =
        &[(0x11131517, &[(1, b"receiver@example.com")])];
}
