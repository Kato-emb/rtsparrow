use core::fmt;
use core::iter::FusedIterator;

use crate::extension_element::{
    ExtensionElement, ExtensionElementData, LocalIdentifier, LocalIdentifierZero,
};
use crate::header_form::HeaderForm;

#[cfg(feature = "alloc")]
mod owned;
mod reference;

#[cfg(feature = "alloc")]
pub use owned::ExtensionElementSequence;
pub use reference::{ExtensionElementSequenceRef, InvalidExtensionElementSequence};

/// The number of bits in the length field of a one-byte header, which are the
/// low bits of its octet; the local identifier is the bits above them.
const ONE_BYTE_HEADER_LENGTH_WIDTH: u32 = 4;

/// The local identifier that the one-byte header form reserves for a future
/// extension, at which reading ends, and below which a one-byte header takes
/// local identifiers.
const ONE_BYTE_HEADER_RESERVED_LOCAL_IDENTIFIER: u8 = 15;

/// An iterator over the extension elements of a sequence, in the order they
/// are in.
///
/// It skips padding bytes.
#[derive(Clone)]
pub struct ExtensionElements<'a> {
    cursor: Cursor<'a>,
}

impl<'a> ExtensionElements<'a> {
    /// The extension elements of `octets` in the header form `header_form`,
    /// from the start.
    fn new(header_form: HeaderForm, octets: &'a [u8]) -> Self {
        Self {
            cursor: Cursor::new(header_form, octets),
        }
    }
}

impl<'a> Iterator for ExtensionElements<'a> {
    type Item = ExtensionElement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        #[expect(
            clippy::expect_used,
            reason = "the iterator is made only from octets whose every extension element is \
                      whole: read whole when a reference sequence was made, or written whole by \
                      push"
        )]
        let element = self
            .cursor
            .next_element()?
            .expect("every extension element of a sequence should be whole");
        Some(element)
    }
}

impl FusedIterator for ExtensionElements<'_> {}

impl fmt::Debug for ExtensionElements<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtensionElements")
            .field("header_form", &self.cursor.header_form)
            .field("position", &self.cursor.position)
            .field("remaining", &self.cursor.remaining().len())
            .finish()
    }
}

/// The position in the octets at which the next extension element is looked
/// for.
#[derive(Clone)]
struct Cursor<'a> {
    header_form: HeaderForm,
    octets: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    /// The position at the start of `octets` in the header form `header_form`.
    fn new(header_form: HeaderForm, octets: &'a [u8]) -> Self {
        Self {
            header_form,
            octets,
            position: 0,
        }
    }

    /// The octets before the position.
    fn taken(&self) -> &'a [u8] {
        #[expect(
            clippy::indexing_slicing,
            reason = "the position only moves past octets taken from what is left, so it never \
                      passes the end"
        )]
        &self.octets[..self.position]
    }

    /// The octets after the position.
    fn remaining(&self) -> &'a [u8] {
        #[expect(
            clippy::indexing_slicing,
            reason = "the position only moves past octets taken from what is left, so it never \
                      passes the end"
        )]
        &self.octets[self.position..]
    }

    /// Moves the position past `count` octets taken from what is left.
    fn advance(&mut self, count: usize) {
        #[expect(
            clippy::expect_used,
            reason = "count is a number of octets taken from what is left, so the position plus \
                      count is at most the length of the octets and the sum does not overflow"
        )]
        let position = self
            .position
            .checked_add(count)
            .expect("the position should not pass the end of the octets");
        self.position = position;
    }

    /// Reads the next extension element, skipping padding bytes, or returns
    /// `None` where reading ends, or an error if the octets end within the
    /// element.
    ///
    /// Reading ends at the end of the octets, and, in the one-byte header
    /// form, at a local identifier of 15 or at a local identifier of 0 with a
    /// length field greater than 0, before which the position stays. After an
    /// error, the position is not one to read on from.
    fn next_element(&mut self) -> Option<Result<ExtensionElement<'a>, TruncatedExtensionElement>> {
        // Every pass takes an octet from what is left, or returns, so the loop
        // ends by the time nothing is left.
        loop {
            let octet = *self.remaining().first()?;
            let (local_identifier, length) = match self.header_form {
                HeaderForm::OneByte => {
                    let length_field = octet & !(u8::MAX << ONE_BYTE_HEADER_LENGTH_WIDTH);
                    match LocalIdentifier::try_from(octet >> ONE_BYTE_HEADER_LENGTH_WIDTH) {
                        Err(LocalIdentifierZero) if length_field == 0 => {
                            self.advance(size_of::<u8>());
                            continue;
                        }
                        Err(LocalIdentifierZero) => return None,
                        Ok(local_identifier)
                            if local_identifier.get()
                                == ONE_BYTE_HEADER_RESERVED_LOCAL_IDENTIFIER =>
                        {
                            return None;
                        }
                        Ok(local_identifier) => {
                            self.advance(size_of::<u8>());
                            #[expect(
                                clippy::expect_used,
                                reason = "the length field of a one-byte header is narrower \
                                          than an octet, so one more still fits an octet"
                            )]
                            let length = length_field
                                .checked_add(1)
                                .expect("one more than the length field should fit an octet");
                            (local_identifier, length)
                        }
                    }
                }
                HeaderForm::TwoByte { .. } => {
                    self.advance(size_of::<u8>());
                    let Ok(local_identifier) = LocalIdentifier::try_from(octet) else {
                        continue;
                    };
                    let Some(&length) = self.remaining().first() else {
                        return Some(Err(TruncatedExtensionElement {
                            position: self.position,
                            requested: size_of::<u8>(),
                            available: self.remaining().len(),
                        }));
                    };
                    self.advance(size_of::<u8>());
                    (local_identifier, length)
                }
            };
            let Some(data) = ExtensionElementData::from_prefix(self.remaining(), length) else {
                return Some(Err(TruncatedExtensionElement {
                    position: self.position,
                    requested: usize::from(length),
                    available: self.remaining().len(),
                }));
            };
            self.advance(data.as_bytes().len());
            return Some(Ok(ExtensionElement {
                local_identifier,
                data,
            }));
        }
    }
}

/// The header that an extension element starts with: a one-byte header or a
/// two-byte header.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ElementHeader {
    /// one-byte header, RFC 8285 §4.2
    OneByte([u8; 1]),
    /// two-byte header, RFC 8285 §4.3
    TwoByte([u8; 2]),
}

#[cfg(feature = "alloc")]
impl ElementHeader {
    /// The header of `element` in the header form `header_form`, or an error
    /// if the one-byte header form does not take the element.
    fn new(
        header_form: HeaderForm,
        element: &ExtensionElement<'_>,
    ) -> Result<Self, ExtensionElementDoesNotFit> {
        let local_identifier = element.local_identifier.get();
        let length = element.data.length();
        match header_form {
            HeaderForm::OneByte => {
                // A local identifier fits the one-byte header only below the one
                // that form reserves, the largest that fits the bits above the
                // length field.
                if local_identifier >= ONE_BYTE_HEADER_RESERVED_LOCAL_IDENTIFIER {
                    return Err(ExtensionElementDoesNotFit::LocalIdentifier(
                        element.local_identifier,
                    ));
                }
                // The length field holds one less than the number of octets of
                // data, so data fits only when that number is at least one and
                // one less fits the bits of the field.
                let length_field = length
                    .checked_sub(1)
                    .filter(|length_field| length_field >> ONE_BYTE_HEADER_LENGTH_WIDTH == 0)
                    .ok_or(ExtensionElementDoesNotFit::DataLength(length))?;
                Ok(Self::OneByte([local_identifier
                    << ONE_BYTE_HEADER_LENGTH_WIDTH
                    | length_field]))
            }
            HeaderForm::TwoByte { .. } => Ok(Self::TwoByte([local_identifier, length])),
        }
    }

    /// The octets of the header.
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::OneByte(octets) => octets,
            Self::TwoByte(octets) => octets,
        }
    }
}

/// Why an extension element cannot be added to a sequence.
#[cfg(feature = "alloc")]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtensionElementDoesNotFit {
    /// The one-byte header form takes local identifiers of 1 to 14.
    LocalIdentifier(LocalIdentifier),
    /// The one-byte header form takes data of 1 to 16 octets. The value is
    /// the number of octets of the data that was given.
    DataLength(u8),
    /// With the extension element, the data of the header extension would be
    /// longer than the 65535 32-bit words that its length field counts. The
    /// value is the number of octets that the data would have.
    HeaderExtensionLength(usize),
}

#[cfg(feature = "alloc")]
impl fmt::Display for ExtensionElementDoesNotFit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalIdentifier(local_identifier) => write!(
                formatter,
                "local identifier {} does not fit the one-byte header form",
                local_identifier.get()
            ),
            Self::DataLength(length) => write!(
                formatter,
                "extension element data length {length} does not fit the one-byte header form"
            ),
            Self::HeaderExtensionLength(length) => {
                write!(
                    formatter,
                    "out-of-range header extension data length {length}"
                )
            }
        }
    }
}

#[cfg(feature = "alloc")]
impl core::error::Error for ExtensionElementDoesNotFit {}

/// An extension element that the header extension ends within.
///
/// Either, in the two-byte header form, the length field is missing after the
/// local identifier, or, in either form, the length field gives more octets of
/// data than are left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TruncatedExtensionElement {
    position: usize,
    requested: usize,
    available: usize,
}

impl TruncatedExtensionElement {
    /// The number of octets of the header extension data before the field
    /// that does not fit.
    pub fn position(&self) -> usize {
        self.position
    }

    /// The number of octets that the field takes.
    pub fn requested(&self) -> usize {
        self.requested
    }

    /// The number of octets left at the position.
    pub fn available(&self) -> usize {
        self.available
    }
}

impl fmt::Display for TruncatedExtensionElement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "truncated extension element at octet {}, requested {}, available {}",
            self.position, self.requested, self.available
        )
    }
}

impl core::error::Error for TruncatedExtensionElement {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;

    #[test]
    fn error_names_the_position_and_the_numbers_of_octets() {
        let error = TruncatedExtensionElement {
            position: 5,
            requested: 17,
            available: 3,
        };
        assert_eq!(
            error.to_string(),
            "truncated extension element at octet 5, requested 17, available 3"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn error_names_what_does_not_fit() {
        assert_eq!(
            [
                ExtensionElementDoesNotFit::LocalIdentifier(LocalIdentifier::try_from(15).unwrap())
                    .to_string(),
                ExtensionElementDoesNotFit::DataLength(17).to_string(),
                ExtensionElementDoesNotFit::HeaderExtensionLength(262144).to_string(),
            ],
            [
                "local identifier 15 does not fit the one-byte header form",
                "extension element data length 17 does not fit the one-byte header form",
                "out-of-range header extension data length 262144",
            ]
        );
    }
}
