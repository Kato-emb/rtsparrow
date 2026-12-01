//! Source descriptions: the SDES items that describe the sources of a session.

use alloc::vec::Vec;

use super::header::{self, Header, WORD_LEN};
use super::{EncodeError, Error, PacketType, Text};
use crate::packet::Ssrc;

/// The octets of the SSRC or CSRC that starts a chunk.
const SSRC_LEN: usize = 4;
/// The octets of the shortest chunk: its SSRC or CSRC, and the null octets
/// that end its list of items, up to the next 32-bit boundary.
const MIN_CHUNK_LEN: usize = SSRC_LEN + WORD_LEN;
/// The octet of an item's type, before its length and its text.
const ITEM_TYPE_LEN: usize = 1;
/// The item type that ends the list of items of a chunk.
const END_OF_LIST: u8 = 0;
/// The octet of the prefix length that starts the text of a private
/// extension.
const PREFIX_LENGTH_LEN: usize = 1;

/// Descriptions of one or more sources: for each, a list of items such as its
/// canonical name.
///
/// SDES: source description RTCP packet, RFC 3550 §6.5
///
/// Reading accepts octets that are not null after the end of the list of
/// items of a chunk, and does not keep them: the source description encodes
/// with null octets there. Reading does not read the octets after the chunks
/// the source count gives, and does not keep them either. Text that is not
/// UTF-8 is kept as found, and [`SourceDescription::encode`] refuses it.
#[doc(alias("SDES", "source description"))]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of a source description, and callers build one with a struct literal"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceDescription<'a> {
    /// The chunks, one for each source described; at most 31 encode.
    #[doc(alias("SC", "source count"))]
    pub chunks: Vec<Chunk<'a>>,
}

impl<'a> SourceDescription<'a> {
    /// Reads the contents of a source description: the octets after its RTCP
    /// header, without padding.
    pub(super) fn decode(source_count: u8, contents: &'a [u8]) -> Result<Self, Error> {
        // Why not `Vec::with_capacity(source_count)`: the count is read from
        // the input, and a chunk takes at least `MIN_CHUNK_LEN` octets, so no
        // more chunks than that fit in the contents.
        let mut chunks =
            Vec::with_capacity(usize::from(source_count).min(contents.len() / MIN_CHUNK_LEN));
        let mut rest = contents;
        for _ in 0..source_count {
            let (chunk, after) = Chunk::decode(rest)?;
            chunks.push(chunk);
            rest = after;
        }
        Ok(Self { chunks })
    }

    /// The octets the source description takes when it is encoded, its RTCP
    /// header included.
    ///
    /// It is the length the encoding would have even when
    /// [`SourceDescription::encode`] refuses the source description.
    pub fn encoded_len(&self) -> usize {
        self.chunks.iter().fold(header::LEN, |len, chunk| {
            len.saturating_add(chunk.encoded_len())
        })
    }

    /// Writes the source description, its RTCP header first, to the start of
    /// `dst`, and returns the octets written.
    ///
    /// The RTCP header has version 2, the padding bit clear, and the number of
    /// chunks as its source count. The list of items of each chunk ends with
    /// one to four null octets, up to the next 32-bit boundary.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::TooManyChunks`]: there are more than 31 chunks.
    /// - [`EncodeError::ItemTypeZero`]: an item has the item type of zero.
    /// - [`EncodeError::TextTooLong`]: the text of an item is longer than 255
    ///   octets.
    /// - [`EncodeError::TextNotUtf8`]: the text of an item is not UTF-8;
    ///   for a private extension, its prefix string or its value string.
    /// - [`EncodeError::PrefixLengthMissing`]: a private extension has an
    ///   empty text, without its prefix length.
    /// - [`EncodeError::PrefixOverrun`]: the prefix string of a private
    ///   extension runs past the end of its text.
    /// - [`EncodeError::PacketTooLong`]: the source description is too long
    ///   for the length field.
    /// - [`EncodeError::BufferTooSmall`]: `dst` is shorter than
    ///   [`SourceDescription::encoded_len`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        let source_count = header::count(self.chunks.len()).ok_or(EncodeError::TooManyChunks {
            count: self.chunks.len(),
        })?;
        for chunk in &self.chunks {
            for item in &chunk.items {
                if item.item_type.get() == END_OF_LIST {
                    return Err(EncodeError::ItemTypeZero { ssrc: chunk.ssrc });
                }
                item.check()?;
            }
        }
        let header = Header {
            packet_type: PacketType::SOURCE_DESCRIPTION,
            count: source_count,
        };
        header::encode(
            dst,
            header,
            self.encoded_len(),
            self.chunks.iter().flat_map(Chunk::octets),
        )
    }
}

/// The items that describe one source.
///
/// chunk, RFC 3550 §6.5
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of a chunk, and callers build one with a struct literal"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Chunk<'a> {
    /// The source the items describe.
    #[doc(alias = "SSRC/CSRC")]
    pub ssrc: Ssrc,
    /// The items, in the order they appear; it may be empty.
    pub items: Vec<Item<'a>>,
}

impl<'a> Chunk<'a> {
    /// Reads the chunk `octets` starts with, and returns it with the octets
    /// after it, from the next 32-bit boundary.
    fn decode(octets: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (&ssrc, mut rest) =
            octets
                .split_first_chunk::<SSRC_LEN>()
                .ok_or(Error::ChunkTruncated {
                    remaining: octets.len(),
                })?;
        let ssrc = Ssrc::from(u32::from_be_bytes(ssrc));
        let mut items = Vec::new();
        loop {
            let (&item_type, after_type) = rest
                .split_first()
                .ok_or(Error::ChunkUnterminated { ssrc })?;
            if item_type == END_OF_LIST {
                // The chunk starts on a 32-bit boundary, so the next one
                // starts at the first multiple of four octets from its start
                // after the item type of zero.
                let consumed = octets.len().saturating_sub(after_type.len());
                // Why not refuse octets up to the boundary that are not null,
                // as RFC 3550 §6.5 has them ("additional null octets MUST be
                // included"): webrtc-rs writes the number of them in the last
                // one.
                let next_chunk = octets.get(consumed.next_multiple_of(WORD_LEN)..).ok_or(
                    Error::ChunkAlignmentTruncated {
                        remaining: after_type.len(),
                    },
                )?;
                return Ok((Self { ssrc, items }, next_chunk));
            }
            let item_type = ItemType(item_type);
            let (&length, after_length) = after_type
                .split_first()
                .ok_or(Error::ItemHeaderTruncated { item_type })?;
            let (text, after_text) =
                after_length
                    .split_at_checked(usize::from(length))
                    .ok_or(Error::ItemOverrun {
                        item_type,
                        length,
                        remaining: after_length.len(),
                    })?;
            items.push(Item {
                item_type,
                text: Text::from(text),
            });
            rest = after_text;
        }
    }

    /// The octets of the chunk before the null octets that end its list of
    /// items: the SSRC or CSRC, and the items.
    fn len_before_terminator(&self) -> usize {
        self.items.iter().fold(SSRC_LEN, |len, item| {
            len.saturating_add(ITEM_TYPE_LEN)
                .saturating_add(item.text.encoded_len())
        })
    }

    /// The octets the chunk takes when it is encoded.
    fn encoded_len(&self) -> usize {
        let len_before_terminator = self.len_before_terminator();
        len_before_terminator.saturating_add(end_of_list_len(len_before_terminator))
    }

    /// The octets of the chunk, its text unchecked.
    fn octets(&self) -> impl Iterator<Item = u8> + '_ {
        let nulls = end_of_list_len(self.len_before_terminator());
        self.ssrc
            .get()
            .to_be_bytes()
            .into_iter()
            .chain(
                self.items.iter().flat_map(|item| {
                    core::iter::once(item.item_type.get()).chain(item.text.octets())
                }),
            )
            .chain(core::iter::repeat_n(0, nulls))
    }
}

/// The null octets that end a list of items after `len_before_terminator`
/// octets of a chunk: at least one, and more up to the next 32-bit boundary,
/// so four when the items end on one.
fn end_of_list_len(len_before_terminator: usize) -> usize {
    WORD_LEN.saturating_sub(len_before_terminator % WORD_LEN)
}

/// One piece of information about a source, such as its canonical name.
///
/// SDES item, RFC 3550 §6.5
#[doc(alias = "SDES item")]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of an SDES item, and callers build one with a struct literal"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Item<'a> {
    /// What the item holds. The item type of zero ends the list of items of
    /// a chunk, and is not an item: an item of it does not encode.
    #[doc(alias = "type")]
    pub item_type: ItemType,
    /// The text; at most 255 octets of UTF-8 encode.
    ///
    /// The text of a private extension ([`ItemType::PRIV`], RFC 3550 §6.5.8)
    /// holds, in this order, the prefix length octet, the prefix string and
    /// the value string: [`Text::to_str`] of it includes the prefix length.
    /// It encodes when the prefix string fits in the text and both strings
    /// are UTF-8, whatever the prefix length octet holds.
    pub text: Text<'a>,
}

impl Item<'_> {
    /// Checks the text against what RFC 3550 §6.5 allows and, for a private
    /// extension, §6.5.8.
    fn check(&self) -> Result<(), EncodeError> {
        if self.item_type != ItemType::PRIV {
            return self.text.check();
        }
        self.text.check_len()?;
        let (&prefix_length, after_length) = self
            .text
            .as_bytes()
            .split_first()
            .ok_or(EncodeError::PrefixLengthMissing)?;
        let (prefix_string, value_string) = after_length
            .split_at_checked(usize::from(prefix_length))
            .ok_or(EncodeError::PrefixOverrun {
                prefix_length,
                remaining: after_length.len(),
            })?;
        let mut start = PREFIX_LENGTH_LEN;
        for string in [prefix_string, value_string] {
            core::str::from_utf8(string).map_err(|error| EncodeError::TextNotUtf8 {
                valid_up_to: start.saturating_add(error.valid_up_to()),
            })?;
            start = start.saturating_add(string.len());
        }
        Ok(())
    }
}

/// The type of an SDES item, which tells what its text holds.
///
/// SDES item type, RFC 3550 §6.5 and §12.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemType(u8);

impl ItemType {
    /// The canonical end-point identifier: 1.
    #[doc(alias = "canonical name")]
    pub const CNAME: Self = Self(1);
    /// The user name: 2.
    #[doc(alias = "user name")]
    pub const NAME: Self = Self(2);
    /// The user's electronic mail address: 3.
    #[doc(alias = "electronic mail address")]
    pub const EMAIL: Self = Self(3);
    /// The user's phone number: 4.
    #[doc(alias = "phone number")]
    pub const PHONE: Self = Self(4);
    /// The geographic user location: 5.
    #[doc(alias = "geographic user location")]
    pub const LOC: Self = Self(5);
    /// The name of the application or tool: 6.
    #[doc(alias = "application or tool name")]
    pub const TOOL: Self = Self(6);
    /// A notice about the source: 7.
    #[doc(alias = "notice/status")]
    pub const NOTE: Self = Self(7);
    /// A private extension: 8.
    #[doc(alias = "private extensions")]
    pub const PRIV: Self = Self(8);

    /// The item type as it is on the wire.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for ItemType {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// A chunk of the SSRC or CSRC and the items of the item types and texts.
    fn chunk<'a>(ssrc: u32, items: &[(u8, &'a [u8])]) -> Chunk<'a> {
        Chunk {
            ssrc: Ssrc::from(ssrc),
            items: items
                .iter()
                .map(|&(item_type, text)| Item {
                    item_type: ItemType::from(item_type),
                    text: Text::from(text),
                })
                .collect(),
        }
    }

    fn chunks(chunks: Vec<Chunk<'_>>) -> Result<SourceDescription<'_>, Error> {
        Ok(SourceDescription { chunks })
    }

    #[test]
    fn a_chunk_with_no_item_reads_as_a_chunk_with_no_items() {
        assert_eq!(
            SourceDescription::decode(1, &[0, 0, 0, 1, 0, 0, 0, 0]),
            chunks(vec![chunk(1, &[])])
        );
    }

    #[test]
    fn a_chunk_ends_with_zero_to_three_octets_after_its_end_before_the_next_chunk() {
        let cases = [
            [0, 0, 0, 1, 1, 1, b'a', 0, 0, 0, 0, 2, 0, 0, 0, 0].as_slice(),
            &[0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0],
            &[
                0, 0, 0, 1, 1, 3, b'a', b'b', b'c', 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
            ],
            &[
                0, 0, 0, 1, 1, 2, b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
            ],
        ];
        let read: Vec<_> = cases
            .iter()
            .map(|contents| SourceDescription::decode(2, contents))
            .collect();
        assert_eq!(
            read,
            [&b"a"[..], b"", b"abc", b"ab"]
                .map(|text| chunks(vec![chunk(1, &[(1, text)]), chunk(2, &[]),]))
        );
    }

    #[test]
    fn an_item_may_hold_255_octets() {
        let text = [b'x'; 255];
        let contents: Vec<u8> = [0, 0, 0, 1, 7, 255]
            .into_iter()
            .chain(text)
            .chain([0, 0, 0])
            .collect();
        assert_eq!(
            SourceDescription::decode(1, &contents),
            chunks(vec![chunk(1, &[(7, &text)])])
        );
    }

    #[test]
    fn chunks_past_the_source_count_are_not_read() {
        let contents = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        assert_eq!(
            [
                SourceDescription::decode(0, &contents),
                SourceDescription::decode(1, &contents),
            ],
            [chunks(vec![]), chunks(vec![chunk(1, &[])])]
        );
    }

    #[test]
    fn a_source_description_that_is_not_well_formed_is_refused() {
        let cases: [(u8, &[u8]); 6] = [
            (2, &[0, 0, 0, 1, 0, 0, 0, 0]),
            (1, &[0, 0]),
            (1, &[0, 0, 0, 1, 1, 2, b'a', b'b']),
            (1, &[0, 0, 0, 1, 1, 1, b'a', 7]),
            (1, &[0, 0, 0, 1, 1, 5, b'a', b'b']),
            (1, &[0, 0, 0, 1, 1, 0, 0]),
        ];
        let read: Vec<_> = cases
            .iter()
            .map(|&(source_count, contents)| SourceDescription::decode(source_count, contents))
            .collect();
        assert_eq!(
            read,
            [
                Error::ChunkTruncated { remaining: 0 },
                Error::ChunkTruncated { remaining: 2 },
                Error::ChunkUnterminated {
                    ssrc: Ssrc::from(1),
                },
                Error::ItemHeaderTruncated {
                    item_type: ItemType(7),
                },
                Error::ItemOverrun {
                    item_type: ItemType::CNAME,
                    length: 5,
                    remaining: 2,
                },
                Error::ChunkAlignmentTruncated { remaining: 0 },
            ]
            .map(Err)
        );
    }
}
