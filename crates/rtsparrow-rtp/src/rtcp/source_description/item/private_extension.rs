//! The private extensions, read from an item.

use core::fmt;

use super::{SdesItem, SdesItemType, SdesText};
use crate::codec::Reader;

/// An experimental or application-specific description of a source: a prefix
/// that names it, and its value.
///
/// private extensions, RFC 3550 §6.5.8
///
/// Every combination of field values whose prefix string, value string and
/// the prefix length octet before them take at most 255 octets is a private
/// extension. The prefix length is the length of the prefix string.
#[doc(alias = "PRIV")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the private extensions gain fields only with a new version of RTP"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrivateExtension<'a> {
    /// The name that tells this private extension from others.
    pub prefix_string: SdesText<'a>,
    /// The information.
    pub value_string: SdesText<'a>,
}

impl<'a> TryFrom<SdesItem<'a>> for PrivateExtension<'a> {
    type Error = InvalidPrivateExtension;

    /// The private extension that `item` carries, or an error if it carries
    /// none.
    ///
    /// The prefix string and the value string borrow the text of `item`.
    ///
    /// # Errors
    ///
    /// [`InvalidPrivateExtension::ItemType`] if the item type is not
    /// [`SdesItemType::PRIV`]; [`InvalidPrivateExtension::TruncatedPrefix`] if
    /// the text ends before the prefix length octet or the prefix string it
    /// gives.
    fn try_from(item: SdesItem<'a>) -> Result<Self, Self::Error> {
        if item.item_type != SdesItemType::PRIV {
            return Err(InvalidPrivateExtension::ItemType(item.item_type));
        }
        let text = item.text.as_bytes();
        let mut reader = Reader::new(text);
        let Some(prefix_length) = reader.read_u8() else {
            return Err(InvalidPrivateExtension::TruncatedPrefix {
                needed: 1,
                found: 0,
            });
        };
        let prefix_length = usize::from(prefix_length);
        let Some(prefix_string) = reader.read_slice(prefix_length) else {
            #[expect(
                clippy::expect_used,
                reason = "a prefix length is 8 bits, so it and its octet are at most 256 octets"
            )]
            let needed = prefix_length
                .checked_add(1)
                .expect("the octets of a prefix should fit a usize");
            return Err(InvalidPrivateExtension::TruncatedPrefix {
                needed,
                found: text.len(),
            });
        };
        Ok(Self {
            prefix_string: SdesText(prefix_string),
            value_string: SdesText(reader.rest()),
        })
    }
}

/// Why an item does not carry a private extension.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidPrivateExtension {
    /// The item type is not [`SdesItemType::PRIV`].
    ItemType(SdesItemType),
    /// The text ends before the prefix length octet or the prefix string
    /// that it gives.
    TruncatedPrefix {
        /// The number of octets of the prefix length octet and the prefix
        /// string, or of the prefix length octet when the text is empty.
        needed: usize,
        /// The number of octets of the text.
        found: usize,
    },
}

impl fmt::Display for InvalidPrivateExtension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ItemType(item_type) => {
                write!(formatter, "unexpected item type {}", item_type.get())
            }
            Self::TruncatedPrefix { needed, found } => write!(
                formatter,
                "truncated private extension prefix: {needed} octets needed, {found} found"
            ),
        }
    }
}

impl core::error::Error for InvalidPrivateExtension {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtcp::{Packet, SourceDescriptionRef};

    extern crate alloc;
    use alloc::string::ToString;
    use alloc::vec::Vec;
    use core::mem;

    const AIORTC_0004: &[u8] = include_bytes!("../../../../../../fixtures/aiortc/rtcp/0004.bin");
    const PION_0015: &[u8] = include_bytes!("../../../../../../fixtures/pion/rtcp/0015.bin");

    /// The private extension of `prefix_string` and `value_string`.
    fn private_extension<'a>(
        prefix_string: &'a [u8],
        value_string: &'a [u8],
    ) -> PrivateExtension<'a> {
        PrivateExtension {
            prefix_string: SdesText::try_from(prefix_string).unwrap(),
            value_string: SdesText::try_from(value_string).unwrap(),
        }
    }

    /// The texts are what Pion read of `0015` in the README of
    /// `fixtures/pion`: "\x80" and 128 "p" then "value", "\x00", and
    /// "\x03abcvalue ü". The prefix strings and value strings are those texts
    /// split as RFC 3550 §6.5.8 gives: a prefix length octet, that many
    /// octets of prefix string, and the rest as value string.
    #[test]
    fn a_priv_item_of_pion_carries_its_prefix_string_and_its_value_string() {
        let (packet, _) = Packet::decode_prefix(PION_0015).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        let read: Vec<_> = description
            .chunks()
            .flat_map(|chunk| chunk.items())
            .map(PrivateExtension::try_from)
            .collect();
        assert_eq!(
            read,
            [
                Ok(private_extension(&[b'p'; 128], b"value")),
                Ok(private_extension(b"", b"")),
                Ok(private_extension(b"abc", "value ü".as_bytes())),
            ]
        );
    }

    /// The text "\x03abcxyz" is what aiortc read of `0004` in the README of
    /// `fixtures/aiortc`, split as RFC 3550 §6.5.8 gives.
    #[test]
    fn only_the_priv_item_of_aiortc_carries_a_private_extension() {
        let (_, rest) = Packet::decode_prefix(AIORTC_0004).unwrap();
        let (packet, _) = Packet::decode_prefix(rest).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        let read: Vec<_> = description
            .chunks()
            .next()
            .unwrap()
            .items()
            .map(PrivateExtension::try_from)
            .collect();
        assert_eq!(
            read,
            [
                Err(InvalidPrivateExtension::ItemType(SdesItemType::CNAME)),
                Err(InvalidPrivateExtension::ItemType(SdesItemType::LOC)),
                Ok(private_extension(b"abc", b"xyz")),
            ]
        );
    }

    /// The first PRIV item that Pion wrote in `0015` of `fixtures/pion`, with
    /// its prefix length, the octet at index 10 of the file, changed from 0x80
    /// to 0xff, more than the 133 octets after it in the text. RFC 3550 §6.5.8
    /// has a PRIV item contain the prefix string that its prefix length gives.
    #[test]
    fn deviation_priv_item_whose_text_does_not_hold_its_prefix_is_read_and_kept_as_found() {
        let mut octets = PION_0015.to_vec();
        assert_eq!(
            octets.get_mut(10).map(|octet| mem::replace(octet, 0xff)),
            Some(0x80)
        );
        let (packet, _) = Packet::decode_prefix(&octets).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        let item = description
            .chunks()
            .flat_map(|chunk| chunk.items())
            .next()
            .unwrap();
        let text = [[0xff].as_slice(), &[b'p'; 128], b"value"].concat();
        assert_eq!(
            (
                item.item_type,
                item.text.as_bytes(),
                PrivateExtension::try_from(item)
            ),
            (
                SdesItemType::PRIV,
                text.as_slice(),
                Err(InvalidPrivateExtension::TruncatedPrefix {
                    needed: 256,
                    found: 134
                })
            )
        );
    }

    #[test]
    fn a_priv_item_whose_text_ends_before_its_prefix_string_carries_none() {
        let item = |text: &'static [u8]| SdesItem {
            item_type: SdesItemType::PRIV,
            text: SdesText::try_from(text).unwrap(),
        };
        assert_eq!(
            (
                PrivateExtension::try_from(item(b"")),
                PrivateExtension::try_from(item(b"\x05ab")),
            ),
            (
                Err(InvalidPrivateExtension::TruncatedPrefix {
                    needed: 1,
                    found: 0
                }),
                Err(InvalidPrivateExtension::TruncatedPrefix {
                    needed: 6,
                    found: 3
                }),
            )
        );
    }

    #[test]
    fn each_reason_names_what_is_wrong() {
        assert_eq!(
            (
                InvalidPrivateExtension::ItemType(SdesItemType::NOTE).to_string(),
                InvalidPrivateExtension::TruncatedPrefix {
                    needed: 6,
                    found: 3
                }
                .to_string(),
            ),
            (
                "unexpected item type 7".to_string(),
                "truncated private extension prefix: 6 octets needed, 3 found".to_string()
            )
        );
    }
}
