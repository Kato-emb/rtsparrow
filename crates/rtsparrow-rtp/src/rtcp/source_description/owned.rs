//! The source description, in octets that it owns.

use alloc::vec::Vec;
use core::fmt;

use super::chunk::{Chunk, Chunks, chunk_encoded_len, write_chunk};
use super::{SdesItem, SourceDescriptionRef};
use crate::SsrcIdentifier;
use crate::codec::Writer;
use crate::rtcp::Count;
use crate::rtcp::packet::check_body_length;

/// The descriptions of sources, as items in one chunk for each source.
///
/// source description, RFC 3550 §6.5
///
/// It is built by adding chunks, and is written through
/// [`SourceDescription::as_source_description_ref`]. Two values are equal when
/// their chunks, in order, are.
#[doc(alias = "SDES")]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SourceDescription {
    /// The body of the RTCP packet: the chunks as `write_chunk` writes them.
    /// They are at most as many as a `Count` gives, and at most as many 32-bit
    /// words as the length field counts after the first word. The octets after
    /// the null item type of a chunk are zero, so two bodies have the same
    /// octets exactly when their chunks are equal.
    body: Vec<u8>,
}

impl SourceDescription {
    /// A source description of no chunk.
    #[expect(
        clippy::new_without_default,
        reason = "RFC 3550 defines no default source description"
    )]
    pub fn new() -> Self {
        Self { body: Vec::new() }
    }

    /// The source description whose body is `body`.
    ///
    /// `body` is chunks that [`write_chunk`] wrote one after another. They are
    /// at most as many as a [`Count`] gives, and at most as many 32-bit words
    /// as the length field counts after the first word.
    pub(super) fn from_body(body: Vec<u8>) -> Self {
        Self { body }
    }

    /// Adds a chunk of `items` that describe the source `ssrc` after the
    /// chunks already in the source description, or leaves it as it was and
    /// returns an error if it does not take the chunk.
    ///
    /// An item is one that [`SdesItem::new`] made or one that was read, and is
    /// written as it is: an item read that deviates from RFC 3550 is written as
    /// found.
    ///
    /// # Errors
    ///
    /// [`SourceDescriptionFull::SourceCount`] if there are 31 chunks already;
    /// then [`SourceDescriptionFull::BodyLength`] if the chunks would take more
    /// than 65535 32-bit words, the most the length field counts after the
    /// first word.
    pub fn push(
        &mut self,
        ssrc: SsrcIdentifier,
        items: &[SdesItem<'_>],
    ) -> Result<(), SourceDescriptionFull> {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "the body holds at most as many chunks as a Count gives, as new, from_body \
                      and push keep it, and push adds one at a time"
        )]
        let source_count = self
            .chunks()
            .count()
            .checked_add(1)
            .and_then(|count| u8::try_from(count).ok())
            .expect("the chunks with one more should fit an octet");
        // The source count is five bits, so a chunk is taken only when the
        // number of the chunks with it fits a Count.
        if Count::try_from(source_count).is_err() {
            return Err(SourceDescriptionFull::SourceCount);
        }
        let start = self.body.len();
        let body_length = chunk_encoded_len(items.iter().copied())
            .and_then(|octets| start.checked_add(octets))
            .unwrap_or(usize::MAX);
        check_body_length(body_length)
            .map_err(|error| SourceDescriptionFull::BodyLength(error.get()))?;
        self.body.resize(body_length, 0);
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "the body is as long as it was, or longer, after the resize"
        )]
        let chunk = self
            .body
            .get_mut(start..)
            .expect("the body should hold the octets it held");
        write_chunk(&mut Writer::new(chunk), ssrc, items.iter().copied());
        Ok(())
    }

    /// Whether there is no chunk.
    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }

    /// Removes every chunk.
    pub fn clear(&mut self) {
        self.body.clear();
    }

    /// The chunks, in order.
    pub fn chunks(&self) -> Chunks<'_> {
        Chunks::new(&self.body)
    }

    /// The same source description, borrowed from this one.
    pub fn as_source_description_ref(&self) -> SourceDescriptionRef<'_> {
        SourceDescriptionRef::from_body(&self.body)
    }
}

impl<'a> IntoIterator for &'a SourceDescription {
    type Item = Chunk<'a>;
    type IntoIter = Chunks<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.chunks()
    }
}

impl fmt::Debug for SourceDescription {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SourceDescription")
            .field("chunks", &self.chunks())
            .finish()
    }
}

/// Why a source description does not take a chunk.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceDescriptionFull {
    /// There are 31 chunks already, the most that the source count gives.
    SourceCount,
    /// The chunks would take more than 65535 32-bit words, the most that the
    /// length field counts after the first word. The value is the number of
    /// octets they would take, or `usize::MAX` if a `usize` does not hold it.
    BodyLength(usize),
}

impl fmt::Display for SourceDescriptionFull {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceCount => formatter.write_str("out-of-range source count 32"),
            Self::BodyLength(length) => write!(formatter, "out-of-range body length {length}"),
        }
    }
}

impl core::error::Error for SourceDescriptionFull {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtcp::source_description::tests::*;
    use crate::rtcp::{Packet, SdesItemType, SdesText};

    use alloc::string::ToString;
    use alloc::vec;

    /// What Pion read of `0015` in the README of `fixtures/pion`.
    const PION_0015_CHUNKS: ChunkLiterals<'_> = &[(
        0x00000008,
        &[
            (
                8,
                b"\x80pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp\
                  ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppvalue",
            ),
            (8, b"\x00"),
            (8, "\x03abcvalue ü".as_bytes()),
        ],
    )];

    /// What aiortc read of `0029` in the README of `fixtures/pion`.
    const PION_0029_CHUNKS: ChunkLiterals<'_> = &[(0x0a0b0c0d, &[(1, b"rtsparrow-test")])];

    /// What aiortc read of `0030` in the README of `fixtures/pion`.
    const PION_0030_CHUNKS: ChunkLiterals<'_> = &[(0x12345678, &[(2, b"rtsparrow-test")])];

    /// What aiortc read of `0031` in the README of `fixtures/pion`.
    const PION_0031_CHUNKS: ChunkLiterals<'_> = &[
        (0x12345678, &[(1, b"rtsparrow-test")]),
        (0x0a0b0c0d, &[(1, b"rtsparrow-test")]),
    ];

    /// The source description built by adding each of `chunks`.
    fn built(chunks: ChunkLiterals<'_>) -> SourceDescription {
        let mut description = SourceDescription::new();
        for (ssrc, items) in expected(chunks) {
            description.push(ssrc, &items).unwrap();
        }
        description
    }

    /// What `description` is written as.
    fn written(description: &SourceDescription) -> Vec<u8> {
        let description = description.as_source_description_ref();
        let mut buffer = vec![0xee; description.encoded_len()];
        description.encode(&mut buffer).unwrap();
        buffer
    }

    /// The source description that `input`, one RTCP packet, is.
    fn read(input: &[u8]) -> SourceDescriptionRef<'_> {
        let (packet, _) = Packet::decode_prefix(input).unwrap();
        SourceDescriptionRef::try_from(packet).unwrap()
    }

    /// The source descriptions that aiortc, ffmpeg and Pion wrote and whose
    /// items a README lists, each built of what is listed there.
    #[test]
    fn a_source_description_built_of_what_was_read_is_written_as_the_octets_it_was_read_from() {
        let cases = [
            (AIORTC_0000_CHUNKS, AIORTC_0000.get(76..104)),
            (AIORTC_0004_CHUNKS, AIORTC_0004.get(8..76)),
            (AIORTC_0007_CHUNKS, AIORTC_0007.get(8..60)),
            (AIORTC_0011_FIRST_CHUNKS, AIORTC_0011.get(8..756)),
            (AIORTC_0011_SECOND_CHUNKS, AIORTC_0011.get(756..1168)),
            (AIORTC_0012_CHUNKS, AIORTC_0012.get(8..36)),
            (FFMPEG_0000_CHUNKS, FFMPEG_0000.get(28..56)),
            (WEBRTC_RS_0000_CHUNKS, PION_0008.get(8..340)),
            (PION_0011_CHUNKS, Some(PION_0011)),
            (PION_0012_CHUNKS, Some(PION_0012)),
            (PION_0015_CHUNKS, Some(PION_0015)),
            (PION_0016_CHUNKS, PION_0016.get(8..40)),
            (PION_0029_CHUNKS, Some(PION_0029)),
            (PION_0030_CHUNKS, Some(PION_0030)),
            (PION_0031_CHUNKS, Some(PION_0031)),
            (&[], Some(PION_0032)),
        ];
        assert_eq!(
            cases.map(|(chunks, _)| written(&built(chunks))),
            cases.map(|(_, octets)| octets.unwrap())
        );
    }

    #[test]
    fn a_source_description_made_into_one_that_owns_its_octets_and_borrowed_again_is_equal() {
        let descriptions = [
            AIORTC_0004.get(8..76).unwrap(),
            AIORTC_0011.get(8..756).unwrap(),
            WEBRTC_RS_0000.get(8..340).unwrap(),
            PION_0011,
            PION_0015,
            PION_0032,
        ]
        .map(read);
        assert_eq!(
            descriptions
                .map(SourceDescriptionRef::into_owned)
                .each_ref()
                .map(SourceDescription::as_source_description_ref),
            descriptions
        );
    }

    /// `0000` of `fixtures/webrtc-rs`, whose first chunk ends in `00 00 02`,
    /// and `0008` of `fixtures/pion`, where Pion wrote the same values with
    /// null octets.
    #[test]
    fn deviation_padding_after_the_null_item_type_that_is_not_zero_is_not_owned() {
        let webrtc_rs = read(WEBRTC_RS_0000.get(8..).unwrap()).into_owned();
        let pion = read(PION_0008.get(8..).unwrap()).into_owned();
        assert_eq!(webrtc_rs, pion);
    }

    #[test]
    fn deviation_items_not_in_utf_8_or_without_their_prefix_are_added_as_found() {
        let inputs = descriptions_with_texts_that_deviate();
        let added = inputs.each_ref().map(|input| {
            let mut description = SourceDescription::new();
            for chunk in &read(input) {
                let items: Vec<_> = chunk.items().collect();
                description.push(chunk.ssrc(), &items).unwrap();
            }
            written(&description)
        });
        assert_eq!(added, inputs);
    }

    #[test]
    fn a_chunk_after_31_chunks_is_refused_and_leaves_the_source_description_as_it_was() {
        let mut description = built(PION_0012_CHUNKS);
        let result = description.push(SsrcIdentifier::from(1), &[]);
        assert_eq!(
            (result, description),
            (
                Err(SourceDescriptionFull::SourceCount),
                built(PION_0012_CHUNKS)
            )
        );
    }

    /// One chunk of 1019 items of 255 octets and one item of `last_text_length`
    /// octets. With 250 octets in the last, the body is 4 + 1019 * 257 + 252 + 1
    /// octets: 65535 words.
    #[test]
    fn a_chunk_that_passes_the_length_field_is_refused_and_leaves_the_source_description_as_it_was()
    {
        let pushed = |last_text_length| {
            let note = |text| SdesItem::new(SdesItemType::NOTE, text).unwrap();
            let mut items = vec![note(SdesText::try_from([b'x'; 255].as_slice()).unwrap()); 1019];
            let text = vec![b'x'; last_text_length];
            items.push(note(SdesText::try_from(text.as_slice()).unwrap()));
            let mut description = SourceDescription::new();
            let result = description.push(SsrcIdentifier::from(1), &items);
            (result, written(&description).len(), description)
        };
        let (result, length, longest) = pushed(250);
        assert_eq!(
            (result, length, read(&written(&longest))),
            (Ok(()), 262_144, longest.as_source_description_ref())
        );
        assert_eq!(
            pushed(251),
            (
                Err(SourceDescriptionFull::BodyLength(262_144)),
                4,
                SourceDescription::new()
            )
        );
        let mut after_one = longest.clone();
        assert_eq!(
            (after_one.push(SsrcIdentifier::from(2), &[]), after_one),
            (Err(SourceDescriptionFull::BodyLength(262_148)), longest)
        );
    }

    #[test]
    fn a_source_description_is_empty_until_a_chunk_is_added_and_once_cleared() {
        let mut description = built(AIORTC_0012_CHUNKS);
        let with_a_chunk = description.is_empty();
        description.clear();
        assert_eq!(
            (
                SourceDescription::new().is_empty(),
                with_a_chunk,
                description.is_empty(),
                description
            ),
            (true, false, true, SourceDescription::new())
        );
    }

    #[test]
    fn the_chunks_of_a_source_description_are_those_added_in_order() {
        let description = built(PION_0011_CHUNKS);
        assert_eq!(
            (&description).into_iter().collect::<Vec<_>>(),
            read(PION_0011).chunks().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_source_description_is_debug_printed_as_its_chunks_and_their_items() {
        assert_eq!(
            alloc::format!("{:?}", built(AIORTC_0012_CHUNKS)),
            "SourceDescription { chunks: [Chunk { ssrc: SsrcIdentifier(50331696), items: \
             [SdesItem { item_type: SdesItemType(1), text: SdesText(\"member-03000030\") }] }] }"
        );
    }

    #[test]
    fn each_reason_a_chunk_is_not_taken_names_the_value_found() {
        assert_eq!(
            [
                SourceDescriptionFull::SourceCount.to_string(),
                SourceDescriptionFull::BodyLength(262_144).to_string()
            ],
            [
                "out-of-range source count 32",
                "out-of-range body length 262144"
            ]
        );
    }
}
