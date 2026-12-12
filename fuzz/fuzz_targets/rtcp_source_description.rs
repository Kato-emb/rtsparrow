//! Reads each RTCP packet of any octets in turn and reads it as a source
//! description. Checks that it is one exactly when its packet type is 202 and
//! its body is, from its first octet, as many chunks as its source count gives
//! and nothing after them, where a chunk is a 32-bit SSRC/CSRC identifier,
//! items each of a non-zero item type, an octet count and that many octets of
//! text, a null octet, and the octets up to the next 32-bit boundary from the
//! first octet of the body, whatever their values (RFC 3550 §6.5); and that a
//! source description read has those chunks, in order, each with its
//! SSRC/CSRC identifier and the item type and text of each item. Checks that
//! an item is a private extension exactly when its item type is 8 and its text
//! holds a prefix length octet and that many octets after it, with those
//! octets as its prefix string and the rest of the text as its value string
//! (RFC 3550 §6.5.8).
//!
//! Checks that an item type and a text read make an item when it is built
//! exactly when, for an item type other than 8, the text is UTF-8 (RFC 3550
//! §6.5), and for item type 8, the text holds its prefix (RFC 3550 §6.5.8) and
//! its prefix string and value string are each UTF-8 (RFC 3550 §6.5); and that
//! the item built is the one read.
//!
//! Checks with `check_packet_written` that a source description read, the same
//! made into one that owns its octets, and one built from the chunks and items
//! read, are each written as one RTCP packet with no padding, whose body is the
//! chunks of the body read, each with every octet after its null item type up
//! to the next 32-bit boundary zero (RFC 3550 §6.5).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_fuzz::check_packet_written;
use rtsparrow_rtp::rtcp;

/// The number of octets of a 32-bit word.
const OCTETS_PER_WORD: usize = 4;

/// What an item is when read as a private extension.
#[derive(Debug, PartialEq, Eq)]
enum Private<'a> {
    /// A private extension, with its prefix string and its value string.
    PrivateExtension {
        prefix_string: &'a [u8],
        value_string: &'a [u8],
    },
    /// Not a private extension.
    NotPrivateExtension,
}

/// An item.
#[derive(Debug, PartialEq, Eq)]
struct Item<'a> {
    item_type: u8,
    text: &'a [u8],
    private: Private<'a>,
    /// Whether the item type and the text make an item when it is built.
    is_built: bool,
}

/// What an RTCP packet is when read as a source description.
#[derive(Debug, PartialEq, Eq)]
enum Reading<'a> {
    /// A source description, with its chunks, each its SSRC/CSRC identifier
    /// and its items.
    SourceDescription(Vec<Chunk<'a>>),
    /// Not a source description.
    NotSourceDescription,
}

/// A chunk: its SSRC/CSRC identifier and its items.
type Chunk<'a> = (u32, Vec<Item<'a>>);

/// The chunks of `body` when it is `count` chunks and nothing after them, and
/// those chunks as they are to be written: the octets of `body`, with zeros
/// after the null item type of each chunk up to the next 32-bit boundary.
fn chunks(body: &[u8], count: u8) -> Option<(Vec<Chunk<'_>>, Vec<u8>)> {
    let mut chunks = Vec::new();
    let mut written = body.to_vec();
    let mut rest = body;
    for _ in 0..count {
        let (ssrc, after) = rest.split_first_chunk::<OCTETS_PER_WORD>()?;
        rest = after;
        let mut items = Vec::new();
        loop {
            let (&item_type, after) = rest.split_first()?;
            rest = after;
            if item_type == 0 {
                break;
            }
            let (&octet_count, after) = rest.split_first()?;
            let (text, after) = after.split_at_checked(usize::from(octet_count))?;
            rest = after;
            let prefix = text.split_first().and_then(|(&prefix_length, after)| {
                after.split_at_checked(usize::from(prefix_length))
            });
            let private = match prefix {
                Some((prefix_string, value_string)) if item_type == 8 => {
                    Private::PrivateExtension {
                        prefix_string,
                        value_string,
                    }
                }
                _ => Private::NotPrivateExtension,
            };
            let is_utf_8 = |octets| std::str::from_utf8(octets).is_ok();
            let is_built = match private {
                Private::PrivateExtension {
                    prefix_string,
                    value_string,
                } => is_utf_8(prefix_string) && is_utf_8(value_string),
                Private::NotPrivateExtension => item_type != 8 && is_utf_8(text),
            };
            items.push(Item {
                item_type,
                text,
                private,
                is_built,
            });
        }
        let read = body
            .len()
            .checked_sub(rest.len())
            .expect("the octets left should be a part of the body");
        let boundary = read
            .checked_next_multiple_of(OCTETS_PER_WORD)
            .expect("the next 32-bit boundary should fit a usize");
        written.get_mut(read..boundary)?.fill(0);
        rest = body.get(boundary..)?;
        chunks.push((u32::from_be_bytes(*ssrc), items));
    }
    rest.is_empty().then_some((chunks, written))
}

fuzz_target!(|input: &[u8]| {
    let mut rest = input;
    while let Ok((packet, after_packet)) = rtcp::Packet::decode_prefix(rest) {
        let (expected, body) = match chunks(packet.body().as_bytes(), packet.count().get()) {
            Some((chunks, body)) if packet.packet_type() == rtcp::PacketType::from(202) => {
                (Reading::SourceDescription(chunks), Some(body))
            }
            _ => (Reading::NotSourceDescription, None),
        };

        let description = rtcp::SourceDescriptionRef::try_from(packet);
        let read = match description {
            Ok(description) => Reading::SourceDescription(
                description
                    .chunks()
                    .map(|chunk| {
                        let items = chunk
                            .items()
                            .map(|item| {
                                let private = match rtcp::PrivateExtension::try_from(item) {
                                    Ok(extension) => Private::PrivateExtension {
                                        prefix_string: extension.prefix_string().as_bytes(),
                                        value_string: extension.value_string().as_bytes(),
                                    },
                                    Err(_) => Private::NotPrivateExtension,
                                };
                                let built = rtcp::SdesItem::new(item.item_type(), item.text());
                                if let Ok(built) = built {
                                    assert_eq!(built, item);
                                }
                                Item {
                                    item_type: item.item_type().get(),
                                    text: item.text().as_bytes(),
                                    private,
                                    is_built: built.is_ok(),
                                }
                            })
                            .collect();
                        (chunk.ssrc().get(), items)
                    })
                    .collect(),
            ),
            Err(_) => Reading::NotSourceDescription,
        };
        assert_eq!(read, expected);

        if let (Ok(description), Some(body)) = (description, body) {
            let mut built = rtcp::SourceDescription::new();
            for chunk in &description {
                let items: Vec<_> = chunk.items().collect();
                built
                    .push(chunk.ssrc(), &items)
                    .expect("the chunks of a source description read should fit one");
            }
            let owned = description.into_owned();
            for description in [
                description,
                owned.as_source_description_ref(),
                built.as_source_description_ref(),
            ] {
                check_packet_written(
                    rest,
                    after_packet,
                    packet,
                    &body,
                    description.encoded_len(),
                    |buffer| description.encode(buffer),
                );
            }
        }
        rest = after_packet;
    }
});
