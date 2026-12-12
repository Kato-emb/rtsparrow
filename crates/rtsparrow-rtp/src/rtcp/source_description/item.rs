//! The item of a source description, its item type and its text, and the
//! private extensions.

use core::fmt;
use core::num::NonZeroU8;

use super::Error;
use crate::codec::{Reader, Writer};

mod private_extension;

use private_extension::TruncatedPrefix;
pub use private_extension::{InvalidPrivateExtension, PrivateExtension};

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
/// [`SdesItemType::PRIV`] item starts with its prefix length. [`SdesItem::new`]
/// checks the text of an item for UTF-8.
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

    /// The text of the first `mid` octets and the text of the rest, or `None`
    /// if there are fewer than `mid` octets.
    ///
    /// Each part is a part of this text, so it is at most as long.
    fn split_at_checked(self, mid: usize) -> Option<(Self, Self)> {
        let (first, rest) = self.0.split_at_checked(mid)?;
        Some((Self(first), Self(rest)))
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
/// [`SdesItem::new`] checks the text for UTF-8 and checks that a
/// [`SdesItemType::PRIV`] item contains its declared prefix. For PRIV it
/// checks the prefix string and value string separately for UTF-8. Reading
/// keeps deviations as found. The octet count gives the length of the text.
#[doc(alias = "source description item")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItem<'a> {
    item_type: SdesItemType,
    text: SdesText<'a>,
}

impl<'a> SdesItem<'a> {
    /// The item of `item_type` with `text`, or an error if the text is not
    /// UTF-8 or does not contain the prefix of a [`SdesItemType::PRIV`] item.
    ///
    /// The text of a [`SdesItemType::PRIV`] item holds a prefix length, the
    /// prefix string of that length, and a value string, and the two strings
    /// are each UTF-8. The text of any other item is UTF-8. Nothing else is
    /// checked, such as the format that RFC 3550 §6.5.3 gives the address of a
    /// [`SdesItemType::EMAIL`] item.
    ///
    /// # Errors
    ///
    /// [`InvalidSdesItem::TruncatedPrefix`] if the item type is
    /// [`SdesItemType::PRIV`] and the text ends before its prefix length or
    /// the prefix string that it gives; then [`InvalidSdesItem::TextNotUtf8`]
    /// if the prefix string or the value string of a [`SdesItemType::PRIV`]
    /// item, or the text of any other item, is not UTF-8.
    pub fn new(item_type: SdesItemType, text: SdesText<'a>) -> Result<Self, InvalidSdesItem> {
        if item_type == SdesItemType::PRIV {
            let private_extension =
                PrivateExtension::read(text).map_err(|TruncatedPrefix { needed, found }| {
                    InvalidSdesItem::TruncatedPrefix { needed, found }
                })?;
            private_extension
                .prefix_string()
                .to_str()
                .map_err(InvalidSdesItem::TextNotUtf8)?;
            private_extension
                .value_string()
                .to_str()
                .map_err(InvalidSdesItem::TextNotUtf8)?;
        } else {
            text.to_str().map_err(InvalidSdesItem::TextNotUtf8)?;
        }
        Ok(Self { item_type, text })
    }

    /// What the item describes.
    pub fn item_type(&self) -> SdesItemType {
        self.item_type
    }

    /// The information.
    pub fn text(&self) -> SdesText<'a> {
        self.text
    }
}

impl SdesItem<'_> {
    /// The number of octets that [`SdesItem::write`] writes.
    #[cfg(feature = "alloc")]
    pub(super) fn encoded_len(&self) -> usize {
        /// The item type and the octet count.
        const HEADER_OCTETS: usize = 2;
        #[expect(
            clippy::expect_used,
            reason = "a SdesText holds at most 255 octets, as many as octet_count counts"
        )]
        let encoded_len = HEADER_OCTETS
            .checked_add(self.text.len())
            .expect("the octets of an item should fit a usize");
        encoded_len
    }

    /// Writes the item: its item type, the octet count of its text, and the
    /// text.
    pub(super) fn write(&self, writer: &mut Writer<'_>) {
        writer.write_u8(self.item_type.get());
        writer.write_u8(self.text.octet_count());
        writer.write_slice(self.text.as_bytes());
    }
}

/// Why [`SdesItem::new`] makes no item of an item type and a text.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidSdesItem {
    /// The text of an item other than a [`SdesItemType::PRIV`] item is not
    /// UTF-8, or the prefix string or the value string of a
    /// [`SdesItemType::PRIV`] item is not. The error is then that of the prefix
    /// string or, when that is UTF-8, of the value string, and counts octets
    /// from the first of that string.
    TextNotUtf8(core::str::Utf8Error),
    /// The text of a [`SdesItemType::PRIV`] item ends before the prefix length
    /// octet or the prefix string that it gives.
    TruncatedPrefix {
        /// The number of octets of the prefix length octet and the prefix
        /// string, or of the prefix length octet when the text is empty.
        needed: usize,
        /// The number of octets of the text.
        found: usize,
    },
}

impl fmt::Display for InvalidSdesItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextNotUtf8(_) => formatter.write_str("text of an SDES item not in UTF-8"),
            Self::TruncatedPrefix { needed, found } => TruncatedPrefix {
                needed: *needed,
                found: *found,
            }
            .fmt(formatter),
        }
    }
}

impl core::error::Error for InvalidSdesItem {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::TextNotUtf8(error) => Some(error),
            Self::TruncatedPrefix { .. } => None,
        }
    }
}

/// The next item of a list of items at `reader`, or `None` at the null item
/// type that ends the list.
///
/// The text is not checked as [`SdesItem::new`] does: an item that deviates
/// from RFC 3550 is kept as found.
///
/// # Errors
///
/// [`Error::Truncated`] if the octets end within the item type, the octet
/// count or the text, with the octets from the first octet of `reader` to the
/// end of that part.
pub(super) fn read_item<'a>(reader: &mut Reader<'a>) -> Result<Option<SdesItem<'a>>, Error> {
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::rtcp::{Packet, SourceDescriptionRef};

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec::Vec;
    use core::error::Error as _;
    use core::mem;

    const AIORTC_0001: &[u8] = include_bytes!("../../../../../fixtures/aiortc/rtcp/0001.bin");
    const PION_0011: &[u8] = include_bytes!("../../../../../fixtures/pion/rtcp/0011.bin");
    const PION_0015: &[u8] = include_bytes!("../../../../../fixtures/pion/rtcp/0015.bin");

    /// What [`SdesItem::new`] makes of the item type `item_type` and `text`.
    fn new_item(item_type: u8, text: &[u8]) -> Result<SdesItem<'_>, InvalidSdesItem> {
        SdesItem::new(
            SdesItemType::try_from(item_type).unwrap(),
            SdesText::try_from(text).unwrap(),
        )
    }

    /// The items of every chunk of the source description at the start of
    /// `input`.
    fn items_read(input: &[u8]) -> Vec<SdesItem<'_>> {
        let (packet, _) = Packet::decode_prefix(input).unwrap();
        let description = SourceDescriptionRef::try_from(packet).unwrap();
        description
            .chunks()
            .flat_map(|chunk| chunk.items())
            .collect()
    }

    /// The CNAME that aiortc wrote in `0001` of `fixtures/aiortc`, "receiver",
    /// with its first octet, the octet at index 42 of the file, changed from
    /// 0x72 to 0xff, which no UTF-8 text has. RFC 3550 §6.5 has a text in
    /// UTF-8.
    #[test]
    fn deviation_text_that_is_not_utf_8_is_read_and_kept_as_found() {
        let mut octets = AIORTC_0001.to_vec();
        assert_eq!(
            octets.get_mut(42).map(|octet| mem::replace(octet, 0xff)),
            Some(b'r')
        );
        let (_, rest) = Packet::decode_prefix(&octets).unwrap();
        let read: Vec<_> = items_read(rest)
            .into_iter()
            .map(|item| (item, item.text().to_str().ok()))
            .collect();
        let item = SdesItem {
            item_type: SdesItemType::CNAME,
            text: SdesText(b"\xffeceiver"),
        };
        assert_eq!(read, [(item, None)]);
    }

    /// The user name that Pion read of `0011` in the README of
    /// `fixtures/pion`.
    #[test]
    fn a_text_beyond_ascii_reads_as_a_string() {
        let name = items_read(PION_0011)
            .into_iter()
            .find(|item| item.item_type() == SdesItemType::NAME);
        assert_eq!(name.unwrap().text().to_str(), Ok("Tōkyō 東京"));
    }

    /// The item types and texts are what Pion read of `0011` and `0015` in the
    /// README of `fixtures/pion`.
    #[test]
    fn an_item_made_of_an_item_type_and_a_text_is_the_item_read_of_them() {
        let mut long_prefix = Vec::from([0x80]);
        long_prefix.extend([b'p'; 128]);
        long_prefix.extend(b"value");
        assert_eq!(
            (
                [
                    new_item(1, b""),
                    new_item(1, b"a"),
                    new_item(1, b"ab"),
                    new_item(1, b"abc"),
                    new_item(2, "Tōkyō 東京".as_bytes()),
                    new_item(4, b"+81 3 0000 0000"),
                    new_item(5, b"Tokyo"),
                    new_item(8, b"\x03abcxyz"),
                    new_item(9, b"unregistered"),
                    new_item(6, &[b'x'; 255]),
                ]
                .map(Result::unwrap)
                .to_vec(),
                [
                    new_item(8, &long_prefix),
                    new_item(8, b"\x00"),
                    new_item(8, "\x03abcvalue ü".as_bytes()),
                ]
                .map(Result::unwrap)
                .to_vec(),
            ),
            (items_read(PION_0011), items_read(PION_0015))
        );
    }

    #[test]
    fn an_item_is_not_made_of_a_text_that_is_not_utf_8() {
        let not_utf_8 =
            |octets| InvalidSdesItem::TextNotUtf8(core::str::from_utf8(octets).unwrap_err());
        assert_eq!(
            (
                new_item(1, b"a\xff"),
                new_item(9, b"\xff"),
                new_item(8, b"\x02p\xffvalue"),
                new_item(8, b"\x01pval\xff"),
            ),
            (
                Err(not_utf_8(b"a\xff")),
                Err(not_utf_8(b"\xff")),
                Err(not_utf_8(b"p\xff")),
                Err(not_utf_8(b"val\xff")),
            )
        );
    }

    #[test]
    fn a_priv_item_is_not_made_of_a_text_that_ends_before_its_prefix_string() {
        let truncated = |needed, found| Err(InvalidSdesItem::TruncatedPrefix { needed, found });
        assert_eq!(
            (
                new_item(8, b""),
                new_item(8, b"\x05ab"),
                new_item(8, b"\x05\xff"),
            ),
            (truncated(1, 0), truncated(6, 3), truncated(6, 2))
        );
    }

    #[test]
    fn each_reason_an_item_is_not_made_names_what_is_wrong_and_the_utf_8_error_is_a_source() {
        let text = SdesText::try_from([0xff].as_slice()).unwrap();
        let reasons = [
            new_item(1, b"\xff").unwrap_err(),
            new_item(8, b"\x05ab").unwrap_err(),
        ];
        assert_eq!(
            reasons.map(|reason| (reason.to_string(), reason.source().map(ToString::to_string))),
            [
                (
                    "text of an SDES item not in UTF-8".to_string(),
                    Some(text.to_str().unwrap_err().to_string())
                ),
                (
                    "truncated private extension prefix: 6 octets needed, 3 found".to_string(),
                    None
                ),
            ]
        );
    }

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
