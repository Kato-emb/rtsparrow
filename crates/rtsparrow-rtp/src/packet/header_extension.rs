//! The header extension of an RTP packet, and the extension elements it may
//! hold.

use core::fmt;

use crate::List;

/// The octets that start the header extension: "defined by profile" and the
/// length.
const EXTENSION_HEADER_LEN: usize = 4;
/// The octets in one unit of the length field.
const EXTENSION_WORD_LEN: usize = 4;
/// The value of "defined by profile" that marks one-byte headers.
const ONE_BYTE_PROFILE: u16 = 0xbede;
/// The upper 12 bits of "defined by profile" that mark two-byte headers; the
/// lower 4 are the appbits.
const TWO_BYTE_PROFILE: u16 = 0x1000;
/// The ID of a one-byte header that ends the elements.
const ONE_BYTE_TERMINATOR: u8 = 15;

/// Data a packet carries after its fixed header and CSRC list, in a format the
/// profile defines.
///
/// header extension, RFC 3550 §5.3.1
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderExtension<'a> {
    defined_by_profile: u16,
    data: &'a [u8],
}

impl<'a> HeaderExtension<'a> {
    /// Reads the header extension `bytes` starts with, the octets after the
    /// CSRC list of a packet whose extension bit is set, and returns it with
    /// the octets after it.
    pub(super) fn split_first(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), super::Error> {
        let (&[profile_high, profile_low, length_high, length_low], after_extension_header) = bytes
            .split_first_chunk::<EXTENSION_HEADER_LEN>()
            .ok_or(super::Error::HeaderExtensionTruncated {
                remaining: bytes.len(),
            })?;
        let length = u16::from_be_bytes([length_high, length_low]);
        let (data, rest) = usize::from(length)
            .checked_mul(EXTENSION_WORD_LEN)
            .and_then(|len| after_extension_header.split_at_checked(len))
            .ok_or(super::Error::HeaderExtensionOverrun {
                length,
                remaining: after_extension_header.len(),
            })?;
        let header_extension = Self {
            defined_by_profile: u16::from_be_bytes([profile_high, profile_low]),
            data,
        };
        Ok((header_extension, rest))
    }

    /// The first 16 bits, which tell what the data holds.
    pub fn defined_by_profile(&self) -> u16 {
        self.defined_by_profile
    }

    /// The data, after the four octets that start the header extension. Its
    /// length is a multiple of four octets.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The data as extension elements, when "defined by profile" marks one of
    /// the two forms of RFC 8285: `0xBEDE` for one-byte headers, or `0x100` in
    /// its upper 12 bits for two-byte headers; `None` for any other value.
    ///
    /// Only "defined by profile" is read here. The elements are read, and
    /// checked, as [`Elements::iter`] yields them.
    pub fn elements(&self) -> Option<Elements<'a>> {
        let [_, low] = self.defined_by_profile.to_be_bytes();
        let (form, appbits) = if self.defined_by_profile == ONE_BYTE_PROFILE {
            (Form::OneByte, None)
        } else if self.defined_by_profile & 0xfff0 == TWO_BYTE_PROFILE {
            (Form::TwoByte, Some(low & 0x0f))
        } else {
            return None;
        };
        Some(Elements {
            form,
            appbits,
            data: self.data,
        })
    }
}

impl fmt::Debug for HeaderExtension<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderExtension")
            .field(
                "defined_by_profile",
                &format_args!("{:#06x}", self.defined_by_profile()),
            )
            .field("data_len", &self.data().len())
            .field("elements", &self.elements())
            .finish()
    }
}

/// The extension elements of a header extension, in one of the two forms of
/// RFC 8285.
///
/// extension elements, RFC 8285 §4.1.2
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Elements<'a> {
    form: Form,
    appbits: Option<u8>,
    data: &'a [u8],
}

impl<'a> Elements<'a> {
    /// Whether the elements have one-byte or two-byte headers.
    pub fn form(&self) -> Form {
        self.form
    }

    /// The lower 4 bits of "defined by profile" with two-byte headers, whose
    /// meaning the application defines; `None` with one-byte headers.
    pub fn appbits(&self) -> Option<u8> {
        self.appbits
    }

    /// Reads the elements in the order they appear, skipping padding.
    ///
    /// The elements end at the end of the data, or, with one-byte headers, at
    /// an element of ID 15, or of ID 0 and a nonzero length; what follows is
    /// ignored, and is no error.
    ///
    /// An element that is not well-formed yields its error, and the
    /// iteration ends there: every later call returns `None`. The elements
    /// yielded before the error are well-formed and stay valid.
    ///
    /// # Errors
    ///
    /// - [`Error::ElementOverrun`]: the data of an element runs past the end
    ///   of the header extension.
    /// - [`Error::ElementLengthTruncated`]: with two-byte headers, the header
    ///   extension ends after the ID of an element, before its length.
    pub fn iter(&self) -> impl Iterator<Item = Result<Element<'a>, Error>> + 'a {
        let form = self.form;
        let mut rest = Some(self.data);
        core::iter::from_fn(move || match next_element(form, rest.take()?) {
            Ok(Some((element, after))) => {
                rest = Some(after);
                Some(Ok(element))
            }
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
    }
}

impl fmt::Debug for Elements<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Elements")
            .field("form", &self.form())
            .field("appbits", &self.appbits())
            .field("elements", &List(|| self.iter()))
            .finish()
    }
}

/// One item of the header extension: a local identifier and its data.
///
/// extension element, RFC 8285 §4.1.2
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Element<'a> {
    id: u8,
    data: &'a [u8],
}

impl<'a> Element<'a> {
    /// The local identifier: 1 to 14 with one-byte headers, 1 to 255 with
    /// two-byte headers.
    #[doc(alias = "ID")]
    pub fn id(&self) -> u8 {
        self.id
    }

    /// The data: 1 to 16 octets with one-byte headers, 0 to 255 with two-byte
    /// headers.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
}

impl fmt::Debug for Element<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Element")
            .field("id", &self.id())
            .field("data_len", &self.data().len())
            .finish()
    }
}

/// The form of the headers of extension elements, which "defined by profile"
/// gives for the whole header extension.
///
/// RFC 8285 §4.2 and §4.3
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Form {
    /// One octet: a 4-bit ID and a 4-bit length.
    ///
    /// one-byte header, RFC 8285 §4.2
    OneByte,
    /// Two octets: an 8-bit ID and an 8-bit length.
    ///
    /// two-byte header, RFC 8285 §4.3
    TwoByte,
}

/// Why the data of a header extension is not well-formed extension elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The data of an element runs past the end of the header extension.
    #[non_exhaustive]
    ElementOverrun {
        /// The ID of the element.
        id: u8,
        /// The octets of data its length declares.
        data_len: usize,
        /// The octets after its header.
        remaining: usize,
    },
    /// With two-byte headers, the header extension ends after the ID of an
    /// element, before its length.
    #[non_exhaustive]
    ElementLengthTruncated {
        /// The ID of the element.
        id: u8,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ElementOverrun {
                id,
                data_len,
                remaining,
            } => write!(
                formatter,
                "extension element {id} of {data_len} data octets runs past the {remaining} octets after its header"
            ),
            Self::ElementLengthTruncated { id } => write!(
                formatter,
                "the header extension ends after the ID {id} of an extension element, before its length"
            ),
        }
    }
}

impl core::error::Error for Error {}

/// Reads the element `data` starts with, after any padding, and returns it
/// with the octets after it; `None` where the elements end.
fn next_element(form: Form, data: &[u8]) -> Result<Option<(Element<'_>, &[u8])>, Error> {
    let mut data = data;
    while let Some((&0, after_padding)) = data.split_first() {
        data = after_padding;
    }
    let Some((&first, after_first)) = data.split_first() else {
        return Ok(None);
    };
    let (id, data_len, after_header) = match form {
        Form::OneByte => {
            let id = first >> 4;
            // An element of ID 0 is padding only when its length is also 0:
            // with a nonzero length, it ends the elements (RFC 8285 §4.1.2).
            if id == ONE_BYTE_TERMINATOR || id == 0 {
                return Ok(None);
            }
            // The length field is the number of data octets minus one, from 0
            // to 15, so the sum is 1 to 16 and never saturates.
            let data_len = usize::from(first & 0x0f).saturating_add(1);
            (id, data_len, after_first)
        }
        Form::TwoByte => {
            let (&length, after_length) = after_first
                .split_first()
                .ok_or(Error::ElementLengthTruncated { id: first })?;
            (first, usize::from(length), after_length)
        }
    };
    let (element_data, after) =
        after_header
            .split_at_checked(data_len)
            .ok_or(Error::ElementOverrun {
                id,
                data_len,
                remaining: after_header.len(),
            })?;
    Ok(Some((
        Element {
            id,
            data: element_data,
        },
        after,
    )))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// What `elements` reads from a header extension: the form, the appbits
    /// and everything the iteration yields.
    type Read<'a> = Option<(Form, Option<u8>, Vec<Result<Element<'a>, Error>>)>;

    fn read(defined_by_profile: u16, data: &[u8]) -> Read<'_> {
        HeaderExtension {
            defined_by_profile,
            data,
        }
        .elements()
        .map(|elements| {
            (
                elements.form(),
                elements.appbits(),
                elements.iter().collect(),
            )
        })
    }

    fn element(id: u8, data: &[u8]) -> Result<Element<'_>, Error> {
        Ok(Element { id, data })
    }

    #[test]
    fn the_one_byte_example_of_rfc_8285_reads_as_three_elements() {
        // RFC 8285 §4.2: L=0, L=1, two padding octets, L=3. The figure leaves
        // the IDs and the data open; these are chosen.
        let data = [
            0x10, 0xa0, 0x21, 0xb0, 0xb1, 0x00, 0x00, 0x33, 0xc0, 0xc1, 0xc2, 0xc3,
        ];
        assert_eq!(
            read(0xbede, &data),
            Some((
                Form::OneByte,
                None,
                vec![
                    element(1, &[0xa0]),
                    element(2, &[0xb0, 0xb1]),
                    element(3, &[0xc0, 0xc1, 0xc2, 0xc3]),
                ]
            ))
        );
    }

    #[test]
    fn the_two_byte_example_of_rfc_8285_reads_as_three_elements() {
        // RFC 8285 §4.3: L=0, L=1, one padding octet, L=4. The figure leaves
        // the IDs and the data open; these are chosen.
        let data = [
            0x01, 0x00, 0x02, 0x01, 0xb0, 0x00, 0x03, 0x04, 0xc0, 0xc1, 0xc2, 0xc3,
        ];
        assert_eq!(
            read(0x1000, &data),
            Some((
                Form::TwoByte,
                Some(0),
                vec![
                    element(1, &[]),
                    element(2, &[0xb0]),
                    element(3, &[0xc0, 0xc1, 0xc2, 0xc3]),
                ]
            ))
        );
    }

    #[test]
    fn the_appbits_are_the_low_four_bits_of_a_two_byte_header_extension() {
        assert_eq!(
            read(0x100f, &[0x01, 0x00, 0x00, 0x00]),
            Some((Form::TwoByte, Some(0x0f), vec![element(1, &[])]))
        );
    }

    #[test]
    fn a_header_extension_of_another_profile_has_no_elements() {
        assert_eq!(
            [
                read(0xabac, &[0x10, 0xa0, 0x00, 0x00]),
                read(0x1010, &[0x01, 0x00, 0x00, 0x00]),
                read(0xbedf, &[0x10, 0xa0, 0x00, 0x00]),
            ],
            [None, None, None]
        );
    }

    #[test]
    fn padding_may_lead_separate_and_trail_the_elements() {
        assert_eq!(
            [
                read(0xbede, &[0x00, 0x10, 0xa0, 0x00, 0x00, 0x20, 0xb0, 0x00]),
                read(0x1000, &[0x00, 0x01, 0x00, 0x00, 0x02, 0x01, 0xb0, 0x00]),
                read(0xbede, &[0x00, 0x00, 0x00, 0x00]),
            ],
            [
                Some((
                    Form::OneByte,
                    None,
                    vec![element(1, &[0xa0]), element(2, &[0xb0])]
                )),
                Some((
                    Form::TwoByte,
                    Some(0),
                    vec![element(1, &[]), element(2, &[0xb0])]
                )),
                Some((Form::OneByte, None, vec![])),
            ]
        );
    }

    #[test]
    fn a_one_byte_element_of_id_15_ends_the_elements_without_an_error() {
        assert_eq!(
            read(0xbede, &[0x10, 0xa0, 0xff, 0x20, 0xb0, 0x00, 0x00, 0x00]),
            Some((Form::OneByte, None, vec![element(1, &[0xa0])]))
        );
    }

    #[test]
    fn a_one_byte_element_of_id_0_and_a_nonzero_length_ends_the_elements_without_an_error() {
        assert_eq!(
            read(0xbede, &[0x10, 0xa0, 0x05, 0x20, 0xb0, 0x00, 0x00, 0x00]),
            Some((Form::OneByte, None, vec![element(1, &[0xa0])]))
        );
    }

    #[test]
    fn sixteen_octets_is_the_longest_one_byte_element() {
        let data: Vec<u8> = [0x1f]
            .into_iter()
            .chain(0..16)
            .chain([0x00, 0x00, 0x00])
            .collect();
        let expected: Vec<u8> = (0..16).collect();
        assert_eq!(
            read(0xbede, &data),
            Some((Form::OneByte, None, vec![element(1, &expected)]))
        );
    }

    #[test]
    fn the_elements_before_one_past_the_end_come_first_then_its_error_ends_the_iteration() {
        assert_eq!(
            [
                read(0xbede, &[0x10, 0xa0, 0x23, 0xb0]),
                read(0x1000, &[0x01, 0x00, 0x02, 0x03, 0xb0]),
            ],
            [
                Some((
                    Form::OneByte,
                    None,
                    vec![
                        element(1, &[0xa0]),
                        Err(Error::ElementOverrun {
                            id: 2,
                            data_len: 4,
                            remaining: 1
                        }),
                    ]
                )),
                Some((
                    Form::TwoByte,
                    Some(0),
                    vec![
                        element(1, &[]),
                        Err(Error::ElementOverrun {
                            id: 2,
                            data_len: 3,
                            remaining: 1
                        }),
                    ]
                )),
            ]
        );
    }

    #[test]
    fn the_elements_before_a_two_byte_element_without_its_length_come_first_then_its_error_ends_the_iteration()
     {
        assert_eq!(
            read(0x1000, &[0x01, 0x00, 0x00, 0x07]),
            Some((
                Form::TwoByte,
                Some(0),
                vec![
                    element(1, &[]),
                    Err(Error::ElementLengthTruncated { id: 7 }),
                ]
            ))
        );
    }

    #[test]
    fn nothing_follows_an_error() {
        let header_extension = HeaderExtension {
            defined_by_profile: 0xbede,
            data: &[0x23, 0xb0, 0x10, 0xa0],
        };
        let mut iter = header_extension.elements().unwrap().iter();
        assert_eq!(
            [iter.next(), iter.next(), iter.next()],
            [
                Some(Err(Error::ElementOverrun {
                    id: 2,
                    data_len: 4,
                    remaining: 3
                })),
                None,
                None,
            ]
        );
    }
}
