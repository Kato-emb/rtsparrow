//! The private extensions, read from an item.

use core::fmt;

use super::{SdesItem, SdesItemType, SdesText};
use crate::codec::Reader;

/// An experimental or application-specific description of a source: a prefix
/// that names it, and its value.
///
/// private extensions, RFC 3550 §6.5.8
///
/// Only its conversion from a [`SdesItem`] makes one. RFC 3550 §6.5 has its
/// prefix string and its value string in UTF-8, but those of an item read may
/// be other than UTF-8, and are kept as found. The prefix length is the length
/// of the prefix string.
#[doc(alias = "PRIV")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrivateExtension<'a> {
    prefix_string: SdesText<'a>,
    value_string: SdesText<'a>,
}

impl<'a> PrivateExtension<'a> {
    /// The private extension that `text`, the text of a [`SdesItemType::PRIV`]
    /// item, holds.
    ///
    /// Whether the prefix string and the value string are UTF-8 is not checked.
    ///
    /// # Errors
    ///
    /// [`TruncatedPrefix`] if the text ends before the prefix length octet or
    /// the prefix string it gives.
    pub(super) fn read(text: SdesText<'a>) -> Result<Self, TruncatedPrefix> {
        let mut reader = Reader::new(text.as_bytes());
        let Some(prefix_length) = reader.read_u8() else {
            return Err(TruncatedPrefix {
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
            return Err(TruncatedPrefix {
                needed,
                found: text.len(),
            });
        };
        Ok(Self {
            prefix_string: SdesText(prefix_string),
            value_string: SdesText(reader.rest()),
        })
    }

    /// The prefix string: the name that tells this private extension from
    /// others.
    pub fn prefix_string(&self) -> SdesText<'a> {
        self.prefix_string
    }

    /// The value string: the information.
    pub fn value_string(&self) -> SdesText<'a> {
        self.value_string
    }
}

/// A text that ends before the prefix length octet or the prefix string that
/// it gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct TruncatedPrefix {
    /// The number of octets of the prefix length octet and the prefix string,
    /// or of the prefix length octet when the text is empty.
    pub(super) needed: usize,
    /// The number of octets of the text.
    pub(super) found: usize,
}

impl fmt::Display for TruncatedPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { needed, found } = self;
        write!(
            formatter,
            "truncated private extension prefix: {needed} octets needed, {found} found"
        )
    }
}

impl core::error::Error for TruncatedPrefix {}

impl<'a> TryFrom<SdesItem<'a>> for PrivateExtension<'a> {
    type Error = InvalidPrivateExtension;

    /// The private extension that `item` carries, or an error if it carries
    /// none.
    ///
    /// The prefix string and the value string borrow the text of `item`. Those
    /// of an item read may be other than UTF-8.
    ///
    /// # Errors
    ///
    /// [`InvalidPrivateExtension::ItemType`] if the item type is not
    /// [`SdesItemType::PRIV`]; [`InvalidPrivateExtension::TruncatedPrefix`] if
    /// the text ends before the prefix length octet or the prefix string it
    /// gives, as that of an item read may.
    fn try_from(item: SdesItem<'a>) -> Result<Self, Self::Error> {
        if item.item_type() != SdesItemType::PRIV {
            return Err(InvalidPrivateExtension::ItemType(item.item_type()));
        }
        Self::read(item.text()).map_err(|TruncatedPrefix { needed, found }| {
            InvalidPrivateExtension::TruncatedPrefix { needed, found }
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
            Self::TruncatedPrefix { needed, found } => TruncatedPrefix {
                needed: *needed,
                found: *found,
            }
            .fmt(formatter),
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
                item.item_type(),
                item.text().as_bytes(),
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

    /// The first PRIV item that Pion wrote in `0015` of `fixtures/pion`, with
    /// the first octet of its prefix string, the octet at index 11 of the
    /// file, changed from 0x70 to 0xff, and that of its value string, at index
    /// 139, from 0x76 to 0xff, which no UTF-8 string has. RFC 3550 §6.5 has a
    /// text in UTF-8.
    #[test]
    fn deviation_priv_item_whose_strings_are_not_utf_8_is_read_and_kept_as_found() {
        let mut octets = PION_0015.to_vec();
        assert_eq!(
            [11, 139].map(|index| {
                octets
                    .get_mut(index)
                    .map(|octet: &mut u8| mem::replace(octet, 0xff))
            }),
            [Some(b'p'), Some(b'v')]
        );
        let (packet, _) = Packet::decode_prefix(&octets).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        let item = description
            .chunks()
            .flat_map(|chunk| chunk.items())
            .next()
            .unwrap();
        let prefix_string = [[0xff].as_slice(), &[b'p'; 127]].concat();
        let value_string = b"\xffalue";
        assert_eq!(
            (
                item.item_type(),
                item.text().as_bytes(),
                PrivateExtension::try_from(item),
                PrivateExtension::try_from(item).map(|extension| {
                    [extension.prefix_string(), extension.value_string()]
                        .map(|string| string.to_str().ok())
                })
            ),
            (
                SdesItemType::PRIV,
                [[0x80].as_slice(), &prefix_string, value_string]
                    .concat()
                    .as_slice(),
                Ok(private_extension(&prefix_string, value_string)),
                Ok([None, None])
            )
        );
    }

    /// One PRIV item, of an octet count of zero. RFC 3550 §6.5.8 has a PRIV
    /// item contain a prefix length.
    #[test]
    fn deviation_priv_item_with_no_text_is_read_and_kept_as_found() {
        let (packet, _) =
            Packet::decode_prefix(&[0x81, 202, 0, 2, 0, 0, 0, 1, 8, 0, 0, 0]).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        let read: Vec<_> = description
            .chunks()
            .flat_map(|chunk| chunk.items())
            .map(|item| {
                (
                    item.item_type(),
                    item.text().as_bytes(),
                    PrivateExtension::try_from(item),
                )
            })
            .collect();
        assert_eq!(
            read,
            [(
                SdesItemType::PRIV,
                [].as_slice(),
                Err(InvalidPrivateExtension::TruncatedPrefix {
                    needed: 1,
                    found: 0
                })
            )]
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
