use core::fmt;
use core::num::NonZeroU8;

/// The number that names an extension element within a stream: 1 to 255.
///
/// local identifier, RFC 8285 §4.1.2
#[doc(alias = "ID")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalIdentifier(NonZeroU8);

impl LocalIdentifier {
    /// The number.
    pub fn get(self) -> u8 {
        self.0.get()
    }
}

impl TryFrom<u8> for LocalIdentifier {
    type Error = LocalIdentifierZero;

    /// The local identifier `number`, or an error if it is 0.
    fn try_from(number: u8) -> Result<Self, Self::Error> {
        NonZeroU8::new(number).map(Self).ok_or(LocalIdentifierZero)
    }
}

/// The number 0, which is reserved for padding and names no extension
/// element.
#[expect(
    clippy::exhaustive_structs,
    reason = "the error states one fact and gains nothing to hold"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalIdentifierZero;

impl fmt::Display for LocalIdentifierZero {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("local identifier 0 is reserved for padding")
    }
}

impl core::error::Error for LocalIdentifierZero {}

/// One piece of information in the header extension of an RTP packet, named
/// by a local identifier.
///
/// extension element, RFC 8285 §4.1
///
/// Any local identifier and data can be combined in this value.
/// The selected header form determines which identifiers and lengths fit.
#[doc(alias = "header extension element")]
#[expect(
    clippy::exhaustive_structs,
    reason = "an extension element gains fields only with a revision of RFC 8285"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionElement<'a> {
    /// The local identifier of the element.
    #[doc(alias = "ID")]
    pub local_identifier: LocalIdentifier,
    /// The data of the element.
    pub data: ExtensionElementData<'a>,
}

/// The data of an extension element: at most 255 octets.
///
/// extension data, RFC 8285 §4.3
///
/// It borrows the octets, and two values are equal when their octets are.
#[doc(alias = "element data")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionElementData<'a>(&'a [u8]);

impl<'a> ExtensionElementData<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The number of octets.
    #[cfg(feature = "alloc")]
    pub(crate) fn length(&self) -> u8 {
        #[expect(
            clippy::expect_used,
            reason = "the data is at most as long as the largest u8"
        )]
        u8::try_from(self.0.len()).expect("the length of the data should fit an octet")
    }

    /// The data of the first `length` octets of `octets`, or `None` if there
    /// are fewer octets.
    pub(crate) fn from_prefix(octets: &'a [u8], length: u8) -> Option<Self> {
        // Every u8 length is at most the largest length that the data holds,
        // so it is built without the check of its TryFrom.
        octets.get(..usize::from(length)).map(Self)
    }
}

impl<'a> TryFrom<&'a [u8]> for ExtensionElementData<'a> {
    type Error = ExtensionElementDataLengthOutOfRange;

    /// The data `octets`, or an error if there are more than 255 of them.
    fn try_from(octets: &'a [u8]) -> Result<Self, Self::Error> {
        // The length field of the two-byte header is a u8 whose every value,
        // the largest included, is a valid length, so data fits it exactly
        // while its length is at most u8::MAX.
        if octets.len() > usize::from(u8::MAX) {
            return Err(ExtensionElementDataLengthOutOfRange(octets.len()));
        }
        Ok(Self(octets))
    }
}

impl fmt::Debug for ExtensionElementData<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtensionElementData")
            .field("len", &self.0.len())
            .finish()
    }
}

/// A number of octets that the data of an extension element cannot have:
/// more than 255.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionElementDataLengthOutOfRange(usize);

impl ExtensionElementDataLengthOutOfRange {
    /// The number of octets that was given.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for ExtensionElementDataLengthOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "out-of-range extension element data length {}",
            self.0
        )
    }
}

impl core::error::Error for ExtensionElementDataLengthOutOfRange {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;

    /// RFC 8285 §4.1.2: "The ID value 0 is reserved for padding and MUST NOT
    /// be used as a local identifier"; §4.3: "The 8-bit ID is the local
    /// identifier of this element in the range 1-255 inclusive."
    #[test]
    fn local_identifier_is_1_to_255_and_0_is_reserved_for_padding() {
        assert_eq!(
            [0, 1, 255].map(|number| LocalIdentifier::try_from(number).map(LocalIdentifier::get)),
            [Err(LocalIdentifierZero), Ok(1), Ok(255)]
        );
    }

    /// RFC 8285 §4.1.2: "the length field signals data lengths between 0 and
    /// 255 bytes"; §4.3: "The value zero (0) indicates that there is no
    /// subsequent data."
    #[test]
    fn data_is_0_to_255_octets() {
        let empty: [u8; 0] = [];
        let most = [0xab; 255];
        let too_many = [0xab; 256];
        assert_eq!(
            [empty.as_slice(), most.as_slice(), too_many.as_slice()]
                .map(ExtensionElementData::try_from),
            [
                Ok(ExtensionElementData(&empty)),
                Ok(ExtensionElementData(&most)),
                Err(ExtensionElementDataLengthOutOfRange(256)),
            ]
        );
    }

    #[test]
    fn debug_of_data_prints_its_length_and_not_its_octets() {
        let data = ExtensionElementData::try_from([0xab; 3].as_slice()).unwrap();
        assert_eq!(format!("{data:?}"), "ExtensionElementData { len: 3 }");
    }

    #[test]
    fn errors_name_the_field_and_the_value() {
        assert_eq!(
            [
                LocalIdentifierZero.to_string(),
                ExtensionElementDataLengthOutOfRange(256).to_string(),
            ],
            [
                "local identifier 0 is reserved for padding",
                "out-of-range extension element data length 256",
            ]
        );
    }
}
