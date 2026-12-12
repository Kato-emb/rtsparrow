//! The source description, borrowed from the octets that hold it.

#[cfg(feature = "alloc")]
use alloc::vec;
use core::fmt;
use core::hash::{Hash, Hasher};

#[cfg(feature = "alloc")]
use super::SourceDescription;
use super::chunk::{Chunk, Chunks};
use crate::BufferTooSmall;
use crate::codec::Writer;
use crate::rtcp::packet::{FIRST_WORD_OCTETS, write_first_word};
use crate::rtcp::{Count, Error, Packet, PacketType};

/// The descriptions of sources, as items in one chunk for each source,
/// borrowed from the octets that hold them.
///
/// source description, RFC 3550 §6.5
///
/// It holds the chunks, which determine the packet type, the source count and
/// the unpadded packet length. Conversion from an RTCP packet discards its
/// padding and the values of the null octets after the null item type of
/// each chunk. Two values are equal when their chunks, in order, are.
#[doc(alias = "SDES")]
#[derive(Clone, Copy)]
pub struct SourceDescriptionRef<'a> {
    /// The body of the RTCP packet: chunks that `Chunk::read` reads one
    /// after another to its end. They are at most as many as a `Count` gives,
    /// and at most as many 32-bit words as the length field counts after the
    /// first word: `TryFrom` takes both from a `Packet`, and `from_body` from a
    /// `SourceDescription`.
    body: &'a [u8],
}

impl<'a> SourceDescriptionRef<'a> {
    /// The source description whose body is `body`.
    ///
    /// `body` is chunks that [`Chunk::read`] reads one after another to its
    /// end. They are at most as many as a [`Count`] gives, and at most as many
    /// 32-bit words as the length field counts after the first word.
    #[cfg(feature = "alloc")]
    pub(super) fn from_body(body: &'a [u8]) -> Self {
        Self { body }
    }

    /// The chunks, in order.
    pub fn chunks(&self) -> Chunks<'a> {
        Chunks::new(self.body)
    }

    /// The number of octets that [`SourceDescriptionRef::encode`] writes.
    pub fn encoded_len(&self) -> usize {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "the body is a slice, of at most isize::MAX octets"
        )]
        let encoded_len = FIRST_WORD_OCTETS
            .checked_add(self.body.len())
            .expect("the octets of a source description should fit a usize");
        encoded_len
    }

    /// Writes the source description as one RTCP packet with no padding into
    /// the first [`SourceDescriptionRef::encoded_len`] octets of `buffer`, and
    /// leaves the octets after them as they were.
    ///
    /// The packet type is [`PacketType::SOURCE_DESCRIPTION`], the source count
    /// is the number of the chunks, and the length field counts the 32-bit
    /// words of the packet, minus one. The items of each chunk are followed by
    /// null octets up to the next 32-bit boundary, at least one, whatever
    /// octets were read there. A text is written as it was found.
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] if `buffer` is shorter than
    /// [`SourceDescriptionRef::encoded_len`]. Nothing is then written into
    /// `buffer`.
    pub fn encode(&self, buffer: &mut [u8]) -> Result<(), BufferTooSmall> {
        let encoded_len = self.encoded_len();
        // Writer needs room for the whole packet up front to avoid a partial write before a panic.
        if buffer.len() < encoded_len {
            return Err(BufferTooSmall);
        }
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "TryFrom reads as many chunks as the five bits of a Count give, and \
                      from_body requires at most as many"
        )]
        let source_count = u8::try_from(self.chunks().count())
            .ok()
            .and_then(|count| Count::try_from(count).ok())
            .expect("the chunks should fit the five bits of a count");
        let mut writer = Writer::new(buffer);
        write_first_word(
            &mut writer,
            false,
            source_count,
            PacketType::SOURCE_DESCRIPTION,
            encoded_len,
        );
        for chunk in self {
            chunk.write(&mut writer);
        }
        Ok(())
    }

    /// The same source description, in octets that it owns.
    ///
    /// The two are equal: [`SourceDescription::as_source_description_ref`]
    /// gives back the value.
    #[cfg(feature = "alloc")]
    pub fn into_owned(self) -> SourceDescription {
        let mut body = vec![0; self.body.len()];
        let mut writer = Writer::new(&mut body);
        for chunk in self.chunks() {
            chunk.write(&mut writer);
        }
        SourceDescription::from_body(body)
    }
}

impl<'a> TryFrom<Packet<'a>> for SourceDescriptionRef<'a> {
    type Error = Error;

    /// The source description that `packet` is, or an error if it is not
    /// one.
    ///
    /// The chunks borrow the body of `packet`. The padding of `packet` is not
    /// kept.
    ///
    /// Three deviations from RFC 3550 §6.5 are accepted. The octets after the
    /// null item type of a chunk, up to the next 32-bit boundary, may be other
    /// than zero, and their values are not kept. The prefix string or the value
    /// string of a [`SdesItemType::PRIV`] item, or the text of any other item,
    /// may be other than UTF-8, and is kept as found. The text of a
    /// [`SdesItemType::PRIV`] item may end before the prefix that §6.5.8 gives
    /// it, and is kept as found; its conversion to a [`PrivateExtension`] fails.
    /// [`SdesItem::new`] makes no item with either of the last two.
    ///
    /// [`SdesItemType::PRIV`]: crate::rtcp::SdesItemType::PRIV
    /// [`PrivateExtension`]: crate::rtcp::PrivateExtension
    /// [`SdesItem::new`]: crate::rtcp::SdesItem::new
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedPacketType`] if the packet type is not
    /// [`PacketType::SOURCE_DESCRIPTION`]; [`Error::TruncatedSourceDescription`]
    /// if the body ends before the chunks that the source count gives: within
    /// an SSRC/CSRC identifier or an item, before the null item type that ends
    /// the items of a chunk, or within the null octets after it up to the next
    /// 32-bit boundary; [`Error::SourceDescriptionTooLong`] if octets follow
    /// those chunks.
    fn try_from(packet: Packet<'a>) -> Result<Self, Self::Error> {
        let packet_type = packet.packet_type();
        if packet_type != PacketType::SOURCE_DESCRIPTION {
            return Err(Error::UnexpectedPacketType(packet_type));
        }
        let body = packet.body().as_bytes();
        let mut rest = body;
        for _ in 0..packet.count().get() {
            let (_, after) = Chunk::read(rest).map_err(|super::Error::Truncated { needed }| {
                #[expect(
                    clippy::expect_used,
                    reason = "the body is a slice, of at most isize::MAX octets, rest is a part \
                              of its end, and the octets needed of a chunk pass the end of \
                              rest by at most the longest text"
                )]
                let (needed, found) = body
                    .len()
                    .checked_sub(rest.len())
                    .and_then(|read| read.checked_add(needed))
                    .and_then(|octets| octets.checked_add(FIRST_WORD_OCTETS))
                    .zip(FIRST_WORD_OCTETS.checked_add(body.len()))
                    .expect("the octets of a source description should fit a usize");
                Error::TruncatedSourceDescription { needed, found }
            })?;
            rest = after;
        }
        if !rest.is_empty() {
            return Err(Error::SourceDescriptionTooLong(rest.len()));
        }
        Ok(Self { body })
    }
}

impl<'a> IntoIterator for &SourceDescriptionRef<'a> {
    type Item = Chunk<'a>;
    type IntoIter = Chunks<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.chunks()
    }
}

impl PartialEq for SourceDescriptionRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.chunks().eq(other.chunks())
    }
}

impl Eq for SourceDescriptionRef<'_> {}

impl Hash for SourceDescriptionRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for chunk in self.chunks() {
            chunk.hash(state);
        }
    }
}

impl fmt::Debug for SourceDescriptionRef<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SourceDescriptionRef")
            .field("chunks", &self.chunks())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtcp::source_description::tests::*;

    extern crate alloc;
    extern crate std;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::mem;
    use std::hash::{BuildHasher, RandomState};

    /// The chunks of `description`.
    fn chunks_of<'a>(description: &SourceDescriptionRef<'a>) -> ReadChunks<'a> {
        description
            .chunks()
            .map(|chunk| (chunk.ssrc(), chunk.items().collect()))
            .collect()
    }

    /// The source descriptions that the RTCP packets of `input` are, read in
    /// turn up to the end of `input`.
    fn source_descriptions(input: &[u8]) -> Result<Vec<SourceDescriptionRef<'_>>, Error> {
        let mut descriptions = Vec::new();
        let mut rest = input;
        while !rest.is_empty() {
            let (packet, after) = Packet::decode_prefix(rest).unwrap();
            if packet.packet_type() == PacketType::SOURCE_DESCRIPTION {
                descriptions.push(SourceDescriptionRef::try_from(packet)?);
            }
            rest = after;
        }
        Ok(descriptions)
    }

    /// The chunks of each source description in `input`.
    fn chunks_in(input: &[u8]) -> Vec<ReadChunks<'_>> {
        source_descriptions(input)
            .unwrap()
            .iter()
            .map(chunks_of)
            .collect()
    }

    /// What Pion read of `0000` in the README of `fixtures/aiortc`, aiortc
    /// and Pion of `0000` in the README of `fixtures/ffmpeg`, and aiortc of
    /// `0016` in the README of `fixtures/pion`.
    #[test]
    fn a_source_description_of_one_chunk_with_a_cname_is_read_from_each_writer() {
        assert_eq!(
            (
                chunks_in(AIORTC_0000),
                chunks_in(FFMPEG_0000),
                chunks_in(PION_0016)
            ),
            (
                Vec::from([expected(AIORTC_0000_CHUNKS)]),
                Vec::from([expected(FFMPEG_0000_CHUNKS)]),
                Vec::from([expected(PION_0016_CHUNKS)]),
            )
        );
    }

    #[test]
    fn a_source_description_is_debug_printed_as_its_chunks_and_their_items() {
        let description = *source_descriptions(AIORTC_0012).unwrap().first().unwrap();
        assert_eq!(
            alloc::format!("{description:?}"),
            "SourceDescriptionRef { chunks: [Chunk { ssrc: SsrcIdentifier(50331696), items: \
             [SdesItem { item_type: SdesItemType(1), text: SdesText(\"member-03000030\") }] }] }"
        );
    }

    /// What aiortc read of `0004` and `0007` in the README of
    /// `fixtures/aiortc`.
    #[test]
    fn a_source_description_of_aiortc_has_its_chunks_one_with_no_item() {
        assert_eq!(
            (chunks_in(AIORTC_0004), chunks_in(AIORTC_0007)),
            (
                Vec::from([expected(AIORTC_0004_CHUNKS)]),
                Vec::from([expected(AIORTC_0007_CHUNKS)])
            )
        );
    }

    /// What aiortc read of `0011` and `0012` in the README of
    /// `fixtures/aiortc`: two source descriptions of 31 and 17 chunks, then
    /// one of 1 chunk.
    #[test]
    fn source_descriptions_of_aiortc_have_up_to_31_chunks_each_with_a_cname() {
        assert_eq!(
            (chunks_in(AIORTC_0011), chunks_in(AIORTC_0012)),
            (
                Vec::from([
                    expected(AIORTC_0011_FIRST_CHUNKS),
                    expected(AIORTC_0011_SECOND_CHUNKS)
                ]),
                Vec::from([expected(AIORTC_0012_CHUNKS)])
            )
        );
    }

    /// What Pion read of `0011` and `0012` in the README of `fixtures/pion`.
    #[test]
    fn a_source_description_of_pion_carries_items_of_any_type_and_texts_of_0_to_255_octets() {
        assert_eq!(
            (chunks_in(PION_0011), chunks_in(PION_0012)),
            (
                Vec::from([expected(PION_0011_CHUNKS)]),
                Vec::from([expected(PION_0012_CHUNKS)])
            )
        );
    }

    /// What webrtc-rs and aiortc read of `0000` in the README of
    /// `fixtures/webrtc-rs`. webrtc-rs writes the number of null octets
    /// after the null item type as the last of them: `00 00 02` in the first
    /// chunk, where RFC 3550 §6.5 has null octets.
    #[test]
    fn deviation_padding_after_the_null_item_type_that_is_not_zero_as_webrtc_rs_writes_is_read_and_not_kept()
     {
        let webrtc_rs = source_descriptions(WEBRTC_RS_0000).unwrap();
        let pion = source_descriptions(PION_0008).unwrap();
        let hasher = RandomState::new();
        assert_eq!(
            (
                webrtc_rs.iter().map(chunks_of).collect::<Vec<_>>(),
                webrtc_rs == pion,
                webrtc_rs
                    .iter()
                    .map(|description| hasher.hash_one(description))
                    .collect::<Vec<_>>(),
            ),
            (
                Vec::from([expected(WEBRTC_RS_0000_CHUNKS)]),
                true,
                pion.iter()
                    .map(|description| hasher.hash_one(description))
                    .collect::<Vec<_>>(),
            )
        );
    }

    #[test]
    fn chunks_and_items_stay_ended_once_they_end() {
        let description = *source_descriptions(AIORTC_0012).unwrap().first().unwrap();
        let mut chunks = (&description).into_iter();
        let chunk = chunks.next().unwrap();
        let mut items = chunk.items();
        items.next();
        assert_eq!(
            (chunks.next(), chunks.next(), items.next(), items.next()),
            (None, None, None, None)
        );
    }

    /// The source description that `octets`, one RTCP packet, are.
    fn read(octets: &[u8]) -> Result<ReadChunks<'_>, Error> {
        let (packet, _) = Packet::decode_prefix(octets).unwrap();
        SourceDescriptionRef::try_from(packet).map(|description| chunks_of(&description))
    }

    /// `0029` to `0031` of `fixtures/pion` differ from `0000` of
    /// `fixtures/aiortc` in the SSRC, in the item type, and in a second chunk;
    /// the first of `0011` of `fixtures/aiortc` and `0012` of `fixtures/pion`
    /// differ in the texts; and `0004` and `0007` of `fixtures/aiortc` in the
    /// number of items. Their READMEs list what other implementations read of
    /// each.
    #[test]
    fn source_descriptions_that_differ_in_one_part_are_not_equal() {
        let pairs = [
            (AIORTC_0000, PION_0029),
            (AIORTC_0000, PION_0030),
            (AIORTC_0000, PION_0031),
            (AIORTC_0011, PION_0012),
            (AIORTC_0004, AIORTC_0007),
        ];
        assert_eq!(
            pairs.map(|(one, other)| {
                source_descriptions(one).unwrap().first()
                    == source_descriptions(other).unwrap().first()
            }),
            [false; 5]
        );
    }

    /// What aiortc read of `0032` in the README of `fixtures/pion`.
    #[test]
    fn a_source_count_of_zero_is_a_source_description_of_no_chunk() {
        assert_eq!(chunks_in(PION_0032), Vec::from([Vec::new()]));
    }

    #[test]
    fn a_packet_of_another_packet_type_is_no_source_description() {
        let (receiver_report, _) = Packet::decode_prefix(AIORTC_0001).unwrap();
        assert_eq!(
            SourceDescriptionRef::try_from(receiver_report),
            Err(Error::UnexpectedPacketType(PacketType::RECEIVER_REPORT))
        );
    }

    /// One chunk with no SSRC/CSRC identifier; with an item and no null item
    /// type after it; with an item type and no octet count; with an octet
    /// count beyond the body; and with the null item type in a body that ends
    /// before the next 32-bit boundary, before padding of 3 octets. Then two
    /// chunks, the second with no SSRC/CSRC identifier.
    #[test]
    fn a_body_that_ends_before_the_chunks_of_the_source_count_is_truncated_at_the_part_being_read()
    {
        let cases: [(&[u8], usize, usize); 6] = [
            (&[0x81, 202, 0, 0], 8, 4),
            (&[0x81, 202, 0, 2, 0, 0, 0, 1, 1, 2, b'a', b'b'], 13, 12),
            (&[0x81, 202, 0, 2, 0, 0, 0, 1, 1, 1, b'a', 1], 13, 12),
            (&[0x81, 202, 0, 2, 0, 0, 0, 1, 1, 5, b'a', b'b'], 15, 12),
            (&[0xa1, 202, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3], 12, 9),
            (&[0x82, 202, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0], 16, 12),
        ];
        for (octets, needed, found) in cases {
            assert_eq!(
                read(octets),
                Err(Error::TruncatedSourceDescription { needed, found })
            );
        }
    }

    #[test]
    fn octets_after_the_chunks_of_the_source_count_are_refused_with_their_number() {
        assert_eq!(
            read(&[0x81, 202, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::SourceDescriptionTooLong(4))
        );
    }

    /// What `input`, one source description, is written as.
    fn written(input: &[u8]) -> Vec<u8> {
        let (packet, _) = Packet::decode_prefix(input).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        let mut buffer = vec![0xee; description.encoded_len()];
        description.encode(&mut buffer).unwrap();
        buffer
    }

    /// The source descriptions that aiortc, ffmpeg and Pion wrote. One that
    /// follows a sender report or a receiver report starts where that report
    /// ends, and one before a goodbye ends where the goodbye starts. The first
    /// of `0011` of `fixtures/aiortc` is its first word and 31 chunks of 24
    /// octets.
    #[test]
    fn source_descriptions_are_written_as_the_octets_that_other_implementations_wrote() {
        let descriptions = [
            AIORTC_0000.get(76..104),
            AIORTC_0001.get(32..52),
            AIORTC_0004.get(8..76),
            AIORTC_0007.get(8..60),
            AIORTC_0011.get(8..756),
            AIORTC_0011.get(756..1168),
            AIORTC_0012.get(8..36),
            FFMPEG_0000.get(28..56),
            PION_0008.get(8..340),
            Some(PION_0011),
            Some(PION_0012),
            Some(PION_0015),
            PION_0016.get(8..40),
            Some(PION_0029),
            Some(PION_0030),
            Some(PION_0031),
            Some(PION_0032),
        ]
        .map(Option::unwrap);
        assert_eq!(descriptions.map(written), descriptions);
    }

    /// webrtc-rs wrote in `0000` of `fixtures/webrtc-rs` the values that Pion
    /// wrote in `0008` of `fixtures/pion`. The files differ in one octet: the
    /// last octet of the padding of the first chunk is 2 in the former, and
    /// zero in the latter.
    #[test]
    fn deviation_padding_after_the_null_item_type_that_is_not_zero_is_written_as_the_zeros_pion_wrote()
     {
        assert_eq!(
            written(WEBRTC_RS_0000.get(8..).unwrap()),
            PION_0008.get(8..).unwrap()
        );
    }

    #[test]
    fn deviation_texts_not_in_utf_8_or_without_their_prefix_are_written_as_found() {
        let descriptions = descriptions_with_texts_that_deviate();
        assert_eq!(
            descriptions.each_ref().map(|octets| written(octets)),
            descriptions
        );
    }

    /// `0029` of `fixtures/pion`, with the padding bit set in its first octet,
    /// its length field raised from 6 to 7, and four octets of padding added,
    /// the last of which holds their number.
    #[test]
    fn a_source_description_read_from_a_padded_packet_is_written_with_no_padding() {
        let mut octets = PION_0029.to_vec();
        assert_eq!(
            (
                octets.get_mut(0).map(|octet| mem::replace(octet, 0xa1)),
                octets.get_mut(3).map(|octet| mem::replace(octet, 7))
            ),
            (Some(0x81), Some(6))
        );
        octets.extend([0, 0, 0, 4]);
        assert_eq!(written(&octets), PION_0029);
    }

    #[test]
    fn a_buffer_shorter_than_the_source_description_is_too_small_and_left_as_it_was() {
        let description = *source_descriptions(PION_0029).unwrap().first().unwrap();
        for buffer_length in 0..28 {
            let mut buffer = vec![0xee; buffer_length];
            assert_eq!(
                (description.encode(&mut buffer), buffer),
                (Err(BufferTooSmall), vec![0xee; buffer_length]),
                "{buffer_length}"
            );
        }
    }

    #[test]
    fn a_buffer_longer_than_the_source_description_gets_it_at_its_start_and_the_rest_as_it_was() {
        let description = *source_descriptions(PION_0029).unwrap().first().unwrap();
        for after_length in [1, 1472] {
            let after = vec![0xee; after_length];
            let mut buffer = vec![0xee; after_length.checked_add(28).unwrap()];
            assert_eq!(
                (description.encode(&mut buffer), buffer),
                (Ok(()), [PION_0029, after.as_slice()].concat()),
                "{after_length}"
            );
        }
    }
}
