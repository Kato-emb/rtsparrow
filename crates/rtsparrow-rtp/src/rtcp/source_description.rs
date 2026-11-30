//! Source descriptions: the SDES items that describe the sources of a session.

use super::Error;
use crate::packet::Ssrc;

/// The octets of the SSRC or CSRC that starts a chunk.
const SSRC_LEN: usize = 4;
/// The alignment of a chunk within the packet: a 32-bit boundary.
const CHUNK_ALIGNMENT: usize = 4;

/// Descriptions of one or more sources: for each, a list of items such as its
/// canonical name.
///
/// SDES: source description RTCP packet, RFC 3550 §6.5
#[doc(alias("SDES", "source description"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceDescription<'a> {
    source_count: u8,
    contents: &'a [u8],
}

impl<'a> SourceDescription<'a> {
    /// Takes the contents of a source description, the octets after its
    /// header without padding, and its source count, unchecked.
    pub(super) fn new(source_count: u8, contents: &'a [u8]) -> Self {
        Self {
            source_count,
            contents,
        }
    }

    /// Reads the SDES items of every chunk, in the order they appear, each
    /// with the SSRC or CSRC of its chunk.
    ///
    /// Every chunk ends with an item of type [`ItemType::END`], with empty
    /// text, which the iteration yields as well: a chunk with no other item
    /// yields that one. The octets after it up to the next 32-bit boundary are
    /// skipped, whatever they hold. The iteration ends without an error after the chunks
    /// the source count gives; octets after them are not read.
    ///
    /// The items are of variable length, so each is checked as it is read: an
    /// item that is not well-formed yields its error, and the iteration ends
    /// there; every later call returns `None`. The items yielded before the
    /// error are well-formed and stay valid.
    ///
    /// # Errors
    ///
    /// - [`Error::ChunkTruncated`]: the contents end before a chunk the
    ///   source count gives, or within its SSRC or CSRC.
    /// - [`Error::ChunkUnterminated`]: the contents end within a chunk,
    ///   before the item that ends it.
    /// - [`Error::ItemHeaderTruncated`]: the contents end after the type of an
    ///   item, before its length.
    /// - [`Error::ItemOverrun`]: the text an item's length gives runs past the
    ///   end of the contents.
    /// - [`Error::ChunkAlignmentTruncated`]: the contents end after the item
    ///   that ends a chunk, before the next 32-bit boundary.
    pub fn items(&self) -> impl Iterator<Item = Result<Item<'a>, Error>> + 'a {
        let mut position = Some(Position::ChunkStart {
            chunks_left: self.source_count,
            rest: self.contents,
        });
        core::iter::from_fn(move || match next_item(position.take()?) {
            Ok(Some((item, next))) => {
                position = Some(next);
                Some(Ok(item))
            }
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
    }
}

/// Where the next item is read.
#[derive(Debug, Clone, Copy)]
enum Position<'a> {
    /// Where a chunk starts, with the chunks still to read, this one included.
    ChunkStart { chunks_left: u8, rest: &'a [u8] },
    /// Within a chunk: its SSRC or CSRC, the chunks to read after it, its
    /// octets from its start, and its octets from the next item.
    InChunk {
        ssrc: Ssrc,
        chunks_after: u8,
        chunk: &'a [u8],
        rest: &'a [u8],
    },
}

/// Reads the item at `position`, and returns it with the position after it;
/// `None` after the last chunk.
fn next_item(position: Position<'_>) -> Result<Option<(Item<'_>, Position<'_>)>, Error> {
    let (ssrc, chunks_after, chunk, rest) = match position {
        Position::ChunkStart { chunks_left: 0, .. } => return Ok(None),
        Position::ChunkStart { chunks_left, rest } => {
            let (&ssrc, items) =
                rest.split_first_chunk::<SSRC_LEN>()
                    .ok_or(Error::ChunkTruncated {
                        remaining: rest.len(),
                    })?;
            // `chunks_left` is not 0 here, so the subtraction never saturates.
            let chunks_after = chunks_left.saturating_sub(1);
            (
                Ssrc::from(u32::from_be_bytes(ssrc)),
                chunks_after,
                rest,
                items,
            )
        }
        Position::InChunk {
            ssrc,
            chunks_after,
            chunk,
            rest,
        } => (ssrc, chunks_after, chunk, rest),
    };

    let (&item_type, after_type) = rest
        .split_first()
        .ok_or(Error::ChunkUnterminated { ssrc })?;
    let item_type = ItemType(item_type);
    if item_type == ItemType::END {
        let consumed = chunk.len().saturating_sub(after_type.len());
        // Why not refuse octets up to the boundary that are not null, as RFC
        // 3550 §6.5 has them ("additional null octets MUST be included"):
        // webrtc-rs writes the number of them in the last one.
        let next_chunk = chunk
            .get(consumed.next_multiple_of(CHUNK_ALIGNMENT)..)
            .ok_or(Error::ChunkAlignmentTruncated {
                remaining: after_type.len(),
            })?;
        let end = Item {
            ssrc,
            item_type,
            text: &[],
        };
        let next = Position::ChunkStart {
            chunks_left: chunks_after,
            rest: next_chunk,
        };
        return Ok(Some((end, next)));
    }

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
    let item = Item {
        ssrc,
        item_type,
        text,
    };
    let next = Position::InChunk {
        ssrc,
        chunks_after,
        chunk,
        rest: after_text,
    };
    Ok(Some((item, next)))
}

/// One piece of information about a source, with the SSRC or CSRC of the
/// chunk it is in.
///
/// SDES item, RFC 3550 §6.5
#[doc(alias = "SDES item")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Item<'a> {
    ssrc: Ssrc,
    item_type: ItemType,
    text: &'a [u8],
}

impl<'a> Item<'a> {
    /// The source the item describes: the SSRC or CSRC of its chunk.
    #[doc(alias = "SSRC/CSRC")]
    pub fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    /// What the item holds.
    #[doc(alias = "type")]
    pub fn item_type(&self) -> ItemType {
        self.item_type
    }

    /// The text: 0 to 255 octets, empty for [`ItemType::END`]. RFC 3550 has
    /// it in UTF-8, which is not checked.
    pub fn text(&self) -> &'a [u8] {
        self.text
    }
}

/// The type of an SDES item, which tells what its text holds.
///
/// SDES item type, RFC 3550 §6.5 and §12.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemType(u8);

impl ItemType {
    /// The end of the items of a chunk: 0.
    #[doc(alias = "end of SDES list")]
    pub const END: Self = Self(0);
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

    /// Everything an item reads as: the SSRC or CSRC, the item type and the
    /// text.
    type ReadItem<'a> = Result<(u32, u8, &'a [u8]), Error>;

    fn items(source_count: u8, contents: &[u8]) -> Vec<ReadItem<'_>> {
        SourceDescription::new(source_count, contents)
            .items()
            .map(|item| item.map(|item| (item.ssrc().get(), item.item_type().get(), item.text())))
            .collect()
    }

    #[test]
    fn a_chunk_with_no_item_yields_its_end_alone() {
        assert_eq!(
            items(1, &[0, 0, 0, 1, 0, 0, 0, 0]),
            vec![Ok((1, 0, &[][..]))]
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
        let read: Vec<_> = cases.iter().map(|contents| items(2, contents)).collect();
        assert_eq!(
            read,
            [&b"a"[..], b"", b"abc", b"ab"].map(|text| vec![
                Ok((1, 1, text)),
                Ok((1, 0, &[][..])),
                Ok((2, 0, &[][..])),
            ])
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
            items(1, &contents),
            vec![Ok((1, 7, &text[..])), Ok((1, 0, &[][..]))]
        );
    }

    #[test]
    fn chunks_past_the_source_count_are_not_read() {
        let contents = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        assert_eq!(
            [items(0, &contents), items(1, &contents)],
            [vec![], vec![Ok((1, 0, &[][..]))]]
        );
    }

    #[test]
    fn the_items_before_a_malformed_one_come_first_then_its_error_ends_the_iteration() {
        assert_eq!(
            [
                items(2, &[0, 0, 0, 1, 0, 0, 0, 0]),
                items(1, &[0, 0]),
                items(1, &[0, 0, 0, 1, 1, 2, b'a', b'b']),
                items(1, &[0, 0, 0, 1, 1, 1, b'a', 7]),
                items(1, &[0, 0, 0, 1, 1, 5, b'a', b'b']),
                items(1, &[0, 0, 0, 1, 1, 0, 0]),
            ],
            [
                vec![
                    Ok((1, 0, &[][..])),
                    Err(Error::ChunkTruncated { remaining: 0 })
                ],
                vec![Err(Error::ChunkTruncated { remaining: 2 })],
                vec![
                    Ok((1, 1, &b"ab"[..])),
                    Err(Error::ChunkUnterminated {
                        ssrc: Ssrc::from(1)
                    })
                ],
                vec![
                    Ok((1, 1, &b"a"[..])),
                    Err(Error::ItemHeaderTruncated {
                        item_type: ItemType(7)
                    })
                ],
                vec![Err(Error::ItemOverrun {
                    item_type: ItemType::CNAME,
                    length: 5,
                    remaining: 2
                })],
                vec![
                    Ok((1, 1, &[][..])),
                    Err(Error::ChunkAlignmentTruncated { remaining: 0 })
                ],
            ]
        );
    }

    #[test]
    fn nothing_follows_an_error() {
        let description = SourceDescription::new(1, &[0, 0]);
        let mut iter = description.items();
        assert_eq!(
            [iter.next(), iter.next()],
            [Some(Err(Error::ChunkTruncated { remaining: 2 })), None]
        );
    }
}
