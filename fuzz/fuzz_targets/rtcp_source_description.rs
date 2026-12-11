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
#![no_main]

use libfuzzer_sys::fuzz_target;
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

/// An item: its item type, its text, and what it is as a private extension.
type Item<'a> = (u8, &'a [u8], Private<'a>);

/// What an RTCP packet is when read as a source description.
#[derive(Debug, PartialEq, Eq)]
enum Reading<'a> {
    /// A source description, with its chunks, each its SSRC/CSRC identifier
    /// and its items.
    SourceDescription(Vec<(u32, Vec<Item<'a>>)>),
    /// Not a source description.
    NotSourceDescription,
}

/// The chunks of `body` when it is `count` chunks and nothing after them.
fn chunks(body: &[u8], count: u8) -> Option<Vec<(u32, Vec<Item<'_>>)>> {
    let mut chunks = Vec::new();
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
            items.push((item_type, text, private));
        }
        let read = body
            .len()
            .checked_sub(rest.len())
            .expect("the octets left should be a part of the body");
        let padding = read
            .checked_next_multiple_of(OCTETS_PER_WORD)
            .and_then(|boundary| boundary.checked_sub(read))
            .expect("the next 32-bit boundary should fit a usize");
        (_, rest) = rest.split_at_checked(padding)?;
        chunks.push((u32::from_be_bytes(*ssrc), items));
    }
    rest.is_empty().then_some(chunks)
}

fuzz_target!(|input: &[u8]| {
    let mut rest = input;
    while let Ok((packet, after_packet)) = rtcp::Packet::decode_prefix(rest) {
        let expected = match chunks(packet.body().as_bytes(), packet.count().get()) {
            Some(chunks) if packet.packet_type() == rtcp::PacketType::from(202) => {
                Reading::SourceDescription(chunks)
            }
            _ => Reading::NotSourceDescription,
        };

        let read = match rtcp::SourceDescriptionRef::try_from(packet) {
            Ok(description) => Reading::SourceDescription(
                description
                    .chunks()
                    .map(|chunk| {
                        let items = chunk
                            .items()
                            .map(|item| {
                                let private = match rtcp::PrivateExtension::try_from(item) {
                                    Ok(extension) => Private::PrivateExtension {
                                        prefix_string: extension.prefix_string.as_bytes(),
                                        value_string: extension.value_string.as_bytes(),
                                    },
                                    Err(_) => Private::NotPrivateExtension,
                                };
                                (item.item_type.get(), item.text.as_bytes(), private)
                            })
                            .collect();
                        (chunk.ssrc().get(), items)
                    })
                    .collect(),
            ),
            Err(_) => Reading::NotSourceDescription,
        };
        assert_eq!(read, expected);
        rest = after_packet;
    }
});
