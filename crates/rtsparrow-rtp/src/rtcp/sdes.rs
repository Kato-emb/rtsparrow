//! The source description packet (RFC 3550 §6.5).

use crate::Error;
use crate::codec::{Decode, Reader};

/// The type of an SDES item (RFC 3550 §12.2), from 1 to 255.
///
/// Zero is not an item type. It is END, "interpreted as an item type of zero to
/// denote the end of the list" (RFC 3550 §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItemType(u8);

impl SdesItemType {
    /// The canonical name.
    #[doc(alias = "CNAME")]
    pub const CANONICAL_NAME: Self = Self(1);
    /// The user name.
    #[doc(alias = "NAME")]
    pub const USER_NAME: Self = Self(2);
    /// The user's electronic mail address.
    #[doc(alias = "EMAIL")]
    pub const ELECTRONIC_MAIL_ADDRESS: Self = Self(3);
    /// The user's phone number.
    #[doc(alias = "PHONE")]
    pub const PHONE_NUMBER: Self = Self(4);
    /// The geographic user location.
    #[doc(alias = "LOC")]
    pub const GEOGRAPHIC_USER_LOCATION: Self = Self(5);
    /// The name of application or tool.
    pub const TOOL: Self = Self(6);
    /// The notice about the source.
    pub const NOTE: Self = Self(7);
    /// The private extensions.
    #[doc(alias = "PRIV")]
    pub const PRIVATE_EXTENSIONS: Self = Self(8);

    /// Creates an item type from its numeric value, or `None` for zero, which is
    /// END.
    ///
    /// Every other value is accepted, also one that RFC 3550 §12.2 does not list:
    /// "Additional SDES types may be registered through IANA".
    pub const fn new(value: u8) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// An SDES item: one piece of information about a source (RFC 3550 §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SdesItem<'a> {
    /// The item type.
    pub item_type: SdesItemType,
    /// The text, which may be empty.
    ///
    /// It has at most [`MAX_TEXT_LEN`](Self::MAX_TEXT_LEN) octets. This is
    /// checked when encoding.
    ///
    /// RFC 3550 §6.5 encodes it in UTF-8. This is not checked. The text of a
    /// [`PRIVATE_EXTENSIONS`](SdesItemType::PRIVATE_EXTENSIONS) item starts with
    /// the prefix length, an octet that is not a character (RFC 3550 §6.5.8).
    pub text: &'a [u8],
}

impl SdesItem<'_> {
    /// The largest number of octets in the text, which the 8-bit length can
    /// hold.
    pub const MAX_TEXT_LEN: usize = 255;
}

impl<'a> Decode<'a> for SdesItem<'a> {
    type Error = Error;

    /// Fails with [`Error::UnexpectedEnd`] on END, which a caller looks for
    /// first.
    fn decode(r: &mut Reader<'a>) -> Result<Self, Error> {
        let item_type = SdesItemType::new(r.read_u8()?).ok_or(Error::UnexpectedEnd)?;
        let len = usize::from(r.read_u8()?);
        Ok(Self {
            item_type,
            text: r.read_slice(len)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_types_have_the_values_of_the_specification() {
        for (item_type, value) in [
            (SdesItemType::CANONICAL_NAME, 1),
            (SdesItemType::USER_NAME, 2),
            (SdesItemType::ELECTRONIC_MAIL_ADDRESS, 3),
            (SdesItemType::PHONE_NUMBER, 4),
            (SdesItemType::GEOGRAPHIC_USER_LOCATION, 5),
            (SdesItemType::TOOL, 6),
            (SdesItemType::NOTE, 7),
            (SdesItemType::PRIVATE_EXTENSIONS, 8),
        ] {
            assert_eq!(item_type.get(), value);
            assert_eq!(SdesItemType::new(value), Some(item_type));
        }
    }

    #[test]
    fn item_type_is_every_value_but_zero() {
        assert_eq!(SdesItemType::new(0), None);
        for value in [1, 8, 9, 255] {
            assert_eq!(SdesItemType::new(value).unwrap().get(), value);
        }
    }

    #[test]
    fn item_decodes_its_type_and_text_and_leaves_the_rest() {
        let (item, rest) = SdesItem::decode_prefix(&[1, 3, b'a', b'@', b'b', 7]).unwrap();
        assert_eq!(item.item_type, SdesItemType::CANONICAL_NAME);
        assert_eq!(item.text, b"a@b");
        assert_eq!(rest, [7]);
    }

    #[test]
    fn item_rejects_end_and_input_shorter_than_its_length() {
        for octets in [
            &[][..],
            &[0],
            &[0, 1, b'a'],
            &[1],
            &[1, 1],
            &[1, 3, b'a', b'@'],
        ] {
            assert_eq!(
                SdesItem::decode_prefix(octets),
                Err(Error::UnexpectedEnd),
                "{octets:?}"
            );
        }
    }
}
