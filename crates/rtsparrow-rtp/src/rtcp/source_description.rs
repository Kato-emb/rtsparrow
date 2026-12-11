//! The source description and its parts: the chunks, the items, their item
//! types and texts, and the private extensions.

use core::fmt;
use core::hash::{Hash, Hasher};
use core::num::NonZeroU8;

use super::sender_report::SSRC_OCTETS;
use crate::SsrcIdentifier;
use crate::codec::{Reader, Writer};

mod private_extension;
mod reference;

pub use private_extension::{InvalidPrivateExtension, PrivateExtension};
pub use reference::SourceDescriptionRef;

/// What a source description item describes: its type field.
///
/// SDES item type, RFC 3550 §6.5
///
/// RFC 3550 §12.2 lists the item types it defines, which are the associated
/// constants. Others are registered with IANA (RFC 3550 §15), so every value
/// of 8 bits but zero is an item type. Zero ends the list of items of a chunk
/// and is not an item type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItemType(NonZeroU8);

impl SdesItemType {
    /// The item type of the identifier of a source that stays the same when
    /// its SSRC identifier changes.
    ///
    /// canonical name (CNAME), RFC 3550 §6.5.1, §12.2
    #[doc(alias = "canonical name")]
    pub const CNAME: Self = Self::from_value(1);

    /// The item type of the real name of the source.
    ///
    /// user name (NAME), RFC 3550 §6.5.2, §12.2
    #[doc(alias = "user name")]
    pub const NAME: Self = Self::from_value(2);

    /// The item type of the email address of the source.
    ///
    /// user's electronic mail address (EMAIL), RFC 3550 §6.5.3, §12.2
    #[doc(alias = "electronic mail address")]
    pub const EMAIL: Self = Self::from_value(3);

    /// The item type of the phone number of the source.
    ///
    /// user's phone number (PHONE), RFC 3550 §6.5.4, §12.2
    #[doc(alias = "phone number")]
    pub const PHONE: Self = Self::from_value(4);

    /// The item type of the location of the source.
    ///
    /// geographic user location (LOC), RFC 3550 §6.5.5, §12.2
    #[doc(alias = "geographic user location")]
    pub const LOC: Self = Self::from_value(5);

    /// The item type of the name and version of the application that
    /// generates the stream.
    ///
    /// name of application or tool (TOOL), RFC 3550 §6.5.6, §12.2
    #[doc(alias = "name of application or tool")]
    pub const TOOL: Self = Self::from_value(6);

    /// The item type of a transient message about the state of the source.
    ///
    /// notice about the source (NOTE), RFC 3550 §6.5.7, §12.2
    #[doc(alias = "notice about the source")]
    pub const NOTE: Self = Self::from_value(7);

    /// The item type of an experimental or application-specific description,
    /// read with [`PrivateExtension`].
    ///
    /// private extensions (PRIV), RFC 3550 §6.5.8, §12.2
    #[doc(alias = "private extensions")]
    pub const PRIV: Self = Self::from_value(8);

    /// The item type `value`, for the associated constants only.
    ///
    /// A `value` of zero stops the evaluation of the constant.
    const fn from_value(value: u8) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "every associated constant is a value of RFC 3550 §12.2 other than 0"
        )]
        let value = NonZeroU8::new(value).expect("an SDES item type constant should not be zero");
        Self(value)
    }

    /// The value.
    pub fn get(self) -> u8 {
        self.0.get()
    }
}

impl TryFrom<u8> for SdesItemType {
    type Error = SdesItemTypeZero;

    /// The item type whose value is `value`, or an error if `value` is zero.
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        NonZeroU8::new(value).map(Self).ok_or(SdesItemTypeZero)
    }
}

/// The value zero, which ends a list of items and is no item type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SdesItemTypeZero;

impl fmt::Display for SdesItemTypeZero {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid SDES item type 0")
    }
}

impl core::error::Error for SdesItemTypeZero {}

/// The text of a source description item: at most 255 octets.
///
/// RFC 3550 §6.5
///
/// RFC 3550 has a text in UTF-8, but the octets may be others: those of a text
/// read that deviates from it are kept as found, and the text of a
/// [`SdesItemType::PRIV`] item starts with its prefix length.
/// [`SdesText::as_bytes`] gives the octets as they are, and
/// [`SdesText::to_str`] reads them as UTF-8. Two values are equal when their
/// octets are.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesText<'a>(&'a [u8]);

impl<'a> SdesText<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The octets as a string.
    ///
    /// # Errors
    ///
    /// [`Utf8Error`](core::str::Utf8Error) if the octets are not UTF-8.
    pub fn to_str(self) -> Result<&'a str, core::str::Utf8Error> {
        core::str::from_utf8(self.0)
    }

    /// The number of octets.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is no octet.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The octet count that precedes the text in an item.
    fn octet_count(&self) -> u8 {
        #[expect(
            clippy::expect_used,
            reason = "a SdesText holds at most 255 octets: TryFrom checks it, read_item reads as \
                      many as an 8-bit octet count gives, and the strings of a PrivateExtension \
                      are parts of a text"
        )]
        let octet_count =
            u8::try_from(self.0.len()).expect("the octets of a text should fit an octet count");
        octet_count
    }
}

impl<'a> TryFrom<&'a [u8]> for SdesText<'a> {
    type Error = SdesTextTooLong;

    /// The text of `octets`, or an error if they are more than 255.
    fn try_from(octets: &'a [u8]) -> Result<Self, Self::Error> {
        // The octet count that precedes a text is 8 bits, so a text is at most
        // as long as a u8 counts.
        if u8::try_from(octets.len()).is_err() {
            return Err(SdesTextTooLong(octets.len()));
        }
        Ok(Self(octets))
    }
}

impl<'a> TryFrom<&'a str> for SdesText<'a> {
    type Error = SdesTextTooLong;

    /// The text of the UTF-8 octets of `text`, or an error if they are more
    /// than 255.
    fn try_from(text: &'a str) -> Result<Self, Self::Error> {
        Self::try_from(text.as_bytes())
    }
}

impl fmt::Debug for SdesText<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_str() {
            Ok(text) => formatter.debug_tuple("SdesText").field(&text).finish(),
            Err(_) => formatter
                .debug_struct("SdesText")
                .field("len", &self.len())
                .finish(),
        }
    }
}

/// A number of octets that the text of a source description item cannot
/// have: more than 255.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesTextTooLong(usize);

impl SdesTextTooLong {
    /// The number of octets.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for SdesTextTooLong {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "out-of-range SDES item text length {}", self.0)
    }
}

impl core::error::Error for SdesTextTooLong {}

/// One piece of information about a source: its type and its text.
///
/// SDES item, RFC 3550 §6.5
///
/// Any item type goes with any text. The text of a [`SdesItemType::PRIV`] item
/// read may then end before its prefix, and only its conversion to a
/// [`PrivateExtension`] checks that. The octet count that precedes the text is
/// the length of the text.
#[doc(alias = "source description item")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the SDES item gains fields only with a new version of RTP"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItem<'a> {
    /// What the item describes.
    pub item_type: SdesItemType,
    /// The information.
    pub text: SdesText<'a>,
}

impl SdesItem<'_> {
    /// Writes the item: its item type, the octet count of its text, and the
    /// text.
    fn write(&self, writer: &mut Writer<'_>) {
        writer.write_u8(self.item_type.get());
        writer.write_u8(self.text.octet_count());
        writer.write_slice(self.text.as_bytes());
    }
}

/// The next item of a list of items at `reader`, or `None` at the null item
/// type that ends the list.
///
/// # Errors
///
/// [`Error::Truncated`] if the octets end within the item type, the octet
/// count or the text, with the octets from the first octet of `reader` to the
/// end of that part.
fn read_item<'a>(reader: &mut Reader<'a>) -> Result<Option<SdesItem<'a>>, Error> {
    let truncated = |position: usize, octets: usize| {
        #[expect(
            clippy::expect_used,
            reason = "a position is at most the length of a slice, of at most isize::MAX octets, \
                      and no part of an item is longer than the 8-bit octet count gives"
        )]
        let needed = position
            .checked_add(octets)
            .expect("the octets up to the end of an item should fit a usize");
        Error::Truncated { needed }
    };
    let Some(item_type) = reader.read_u8() else {
        return Err(truncated(reader.position(), 1));
    };
    let Ok(item_type) = SdesItemType::try_from(item_type) else {
        return Ok(None);
    };
    let Some(octet_count) = reader.read_u8() else {
        return Err(truncated(reader.position(), 1));
    };
    let octet_count = usize::from(octet_count);
    let Some(text) = reader.read_slice(octet_count) else {
        return Err(truncated(reader.position(), octet_count));
    };
    Ok(Some(SdesItem {
        item_type,
        text: SdesText(text),
    }))
}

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
/// [`SourceDescriptionRef::chunks`] gives it. Two values are equal when their
/// SSRC/CSRC identifiers and their items, in order, are.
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

    /// Writes the chunk: its SSRC/CSRC identifier, its items, the null item
    /// type, and null octets up to the next 32-bit boundary.
    ///
    /// `writer` is at a 32-bit boundary.
    fn write(&self, writer: &mut Writer<'_>) {
        writer.write_u32(self.ssrc.get());
        for item in self.items() {
            item.write(writer);
        }
        writer.write_u8(0);
        writer.write_zeros_to_32_bit_boundary();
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
/// [`SourceDescriptionRef::chunks`] gives it.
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

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;

    #[test]
    fn zero_is_no_item_type_and_every_other_value_is() {
        assert_eq!(
            (
                SdesItemType::try_from(0),
                SdesItemType::try_from(9).map(SdesItemType::get),
                SdesItemType::try_from(255).map(SdesItemType::get),
            ),
            (Err(SdesItemTypeZero), Ok(9), Ok(255))
        );
    }

    #[test]
    fn a_text_of_more_than_255_octets_is_refused_with_its_length() {
        let octets = [b'x'; 256];
        let text = core::str::from_utf8(&octets).unwrap();
        assert_eq!(
            (
                SdesText::try_from(octets.as_slice()),
                SdesText::try_from(text),
                SdesText::try_from([b'x'; 255].as_slice()).map(|text| text.len()),
            ),
            (
                Err(SdesTextTooLong(256)),
                Err(SdesTextTooLong(256)),
                Ok(255)
            )
        );
    }

    #[test]
    fn a_text_is_debug_printed_as_a_string_when_it_is_utf_8_and_as_its_length_otherwise() {
        assert_eq!(
            (
                format!("{:?}", SdesText::try_from("Tōkyō").unwrap()),
                format!("{:?}", SdesText::try_from([0x80, 0x70].as_slice()).unwrap()),
            ),
            (
                "SdesText(\"Tōkyō\")".to_string(),
                "SdesText { len: 2 }".to_string()
            )
        );
    }

    #[test]
    fn each_error_names_the_value_found() {
        assert_eq!(
            (
                SdesItemTypeZero.to_string(),
                SdesTextTooLong(300).to_string()
            ),
            (
                "invalid SDES item type 0".to_string(),
                "out-of-range SDES item text length 300".to_string()
            )
        );
    }
}
