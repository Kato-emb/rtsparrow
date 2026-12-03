use core::fmt;
use core::iter::FusedIterator;

use rtsparrow_rtp::HeaderExtension;

use crate::extension_element::{
    ExtensionElement, ExtensionElementData, LocalIdentifier, LocalIdentifierZero,
};
use crate::header_form::{HeaderForm, UnsupportedHeaderForm};

/// The number of bits in the length field of a one-byte header, which are the
/// low bits of its octet; the local identifier is the bits above them.
const ONE_BYTE_HEADER_LENGTH_WIDTH: u32 = 4;

/// The local identifier that the one-byte header form reserves for a future
/// extension, at which reading ends.
const ONE_BYTE_HEADER_RESERVED_LOCAL_IDENTIFIER: u8 = 15;

/// The extension elements of a header extension, read one at a time in the
/// order they are in.
///
/// sequence of extension elements, RFC 8285 §4.1.2
///
/// The iterator skips padding bytes. In the one-byte header form it ends at a
/// local identifier of 15, and at a local identifier of 0 with a length field
/// greater than 0, as it does at the end of the header extension. An element
/// is an error when the header extension ends within it: in the two-byte
/// header form, after its local identifier where its length field would be,
/// or, in either form, before the end of the data its length field gives.
/// After an error, and after it has ended, it yields nothing more.
///
/// ```
/// use rtsparrow_rtp::RtpPacket;
/// use rtsparrow_rtp_header_ext::ExtensionElements;
///
/// # fn read(octets: &[u8]) -> Result<(), Box<dyn core::error::Error>> {
/// let packet = RtpPacket::decode(octets)?;
/// if let Some(header_extension) = packet.header_extension {
///     let elements = ExtensionElements::try_from(header_extension)?;
///     println!("{:?}", elements.header_form());
///     for element in elements {
///         let element = element?;
///         println!("{:?}", element.local_identifier);
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ExtensionElements<'a> {
    header_form: HeaderForm,
    data: &'a [u8],
    position: usize,
}

impl<'a> ExtensionElements<'a> {
    /// The header form of the header extension.
    pub fn header_form(&self) -> HeaderForm {
        self.header_form
    }

    /// The octets of the header extension data after the position.
    fn remaining(&self) -> &'a [u8] {
        #[expect(
            clippy::indexing_slicing,
            reason = "the position only moves past octets taken from what is left, or to the end \
                      of the data, so it never passes the end"
        )]
        &self.data[self.position..]
    }

    /// Moves the position past `count` octets taken from what is left.
    fn advance(&mut self, count: usize) {
        #[expect(
            clippy::expect_used,
            reason = "count is a number of octets taken from what is left, so the position stays \
                      within the length of the data"
        )]
        let position = self
            .position
            .checked_add(count)
            .expect("the position should not pass the end of the header extension data");
        self.position = position;
    }

    /// Takes the next octet of what is left, or `None` if nothing is left.
    fn split_octet(&mut self) -> Option<u8> {
        let &octet = self.remaining().first()?;
        self.advance(size_of::<u8>());
        Some(octet)
    }
}

impl<'a> TryFrom<HeaderExtension<'a>> for ExtensionElements<'a> {
    type Error = UnsupportedHeaderForm;

    /// The extension elements of `header_extension`, or an error if its
    /// first 16 bits indicate neither header form.
    fn try_from(header_extension: HeaderExtension<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            header_form: HeaderForm::try_from(header_extension.extension_profile)?,
            data: header_extension.data.as_bytes(),
            position: 0,
        })
    }
}

impl<'a> Iterator for ExtensionElements<'a> {
    type Item = Result<ExtensionElement<'a>, TruncatedExtensionElement>;

    fn next(&mut self) -> Option<Self::Item> {
        // Every pass takes an octet from what is left, so the loop ends by the
        // time nothing is left.
        loop {
            let octet = self.split_octet()?;
            let (local_identifier, length) = match self.header_form {
                HeaderForm::OneByte => {
                    let length_field = octet & !(u8::MAX << ONE_BYTE_HEADER_LENGTH_WIDTH);
                    match LocalIdentifier::try_from(octet >> ONE_BYTE_HEADER_LENGTH_WIDTH) {
                        Err(LocalIdentifierZero) if length_field == 0 => continue,
                        Err(LocalIdentifierZero) => {
                            self.position = self.data.len();
                            return None;
                        }
                        Ok(local_identifier)
                            if local_identifier.get()
                                == ONE_BYTE_HEADER_RESERVED_LOCAL_IDENTIFIER =>
                        {
                            self.position = self.data.len();
                            return None;
                        }
                        Ok(local_identifier) => {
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
                    let Ok(local_identifier) = LocalIdentifier::try_from(octet) else {
                        continue;
                    };
                    let Some(length) = self.split_octet() else {
                        return Some(Err(TruncatedExtensionElement {
                            position: self.position,
                            requested: size_of::<u8>(),
                            available: self.remaining().len(),
                        }));
                    };
                    (local_identifier, length)
                }
            };
            let Some((data, _)) = ExtensionElementData::split_from(self.remaining(), length) else {
                let error = TruncatedExtensionElement {
                    position: self.position,
                    requested: usize::from(length),
                    available: self.remaining().len(),
                };
                self.position = self.data.len();
                return Some(Err(error));
            };
            self.advance(data.as_bytes().len());
            return Some(Ok(ExtensionElement {
                local_identifier,
                data,
            }));
        }
    }
}

impl FusedIterator for ExtensionElements<'_> {}

impl fmt::Debug for ExtensionElements<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtensionElements")
            .field("header_form", &self.header_form)
            .field("position", &self.position)
            .field("remaining", &self.remaining().len())
            .finish()
    }
}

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
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use rtsparrow_rtp::{ExtensionProfile, HeaderExtensionData, RtpPacket};

    use crate::header_form::Appbits;

    /// The first 16 bits of the one-byte header form, RFC 8285 §4.2.
    const ONE_BYTE: u16 = 0xBEDE;
    /// The first 16 bits of the two-byte header form with appbits of 0,
    /// RFC 8285 §4.3.
    const TWO_BYTE: u16 = 0x1000;

    type Item<'a> = Result<ExtensionElement<'a>, TruncatedExtensionElement>;

    /// The extension element of `local_identifier` and `data`.
    fn element(local_identifier: u8, data: &[u8]) -> Item<'_> {
        Ok(ExtensionElement {
            local_identifier: LocalIdentifier::try_from(local_identifier).unwrap(),
            data: ExtensionElementData::try_from(data).unwrap(),
        })
    }

    /// The header form and every item of the header extension of `packet`.
    fn read_packet(packet: &[u8]) -> (HeaderForm, Vec<Item<'_>>) {
        let header_extension = RtpPacket::decode(packet).unwrap().header_extension.unwrap();
        let elements = ExtensionElements::try_from(header_extension).unwrap();
        (elements.header_form(), elements.collect())
    }

    /// The extension elements of a header extension of the first 16 bits
    /// `bits` and the data `data`.
    fn elements(bits: u16, data: &[u8]) -> Result<ExtensionElements<'_>, UnsupportedHeaderForm> {
        ExtensionElements::try_from(HeaderExtension {
            extension_profile: ExtensionProfile::from(bits),
            data: HeaderExtensionData::try_from(data).unwrap(),
        })
    }

    /// The header form and every item of a header extension of the first 16
    /// bits `bits` and the data `data`.
    fn read(bits: u16, data: &[u8]) -> Result<(HeaderForm, Vec<Item<'_>>), UnsupportedHeaderForm> {
        let elements = elements(bits, data)?;
        Ok((elements.header_form(), elements.collect()))
    }

    /// The two-byte header form with appbits of 0.
    fn two_byte_form() -> HeaderForm {
        HeaderForm::TwoByte {
            appbits: Appbits::default(),
        }
    }

    /// aiortc wrote and read back these packets (`fixtures/aiortc/README.md`):
    /// an element of 1 octet, one of 16 (a length field of 15), one of 2, and
    /// padding after the last; and one element of 3 octets that ends at the
    /// end of the header extension.
    #[test]
    fn reads_the_elements_aiortc_wrote_in_the_one_byte_header_form() {
        let packets = [
            include_bytes!("../../../fixtures/aiortc/packets/0000.bin").as_slice(),
            include_bytes!("../../../fixtures/aiortc/packets/0003.bin").as_slice(),
        ];
        assert_eq!(
            packets.map(read_packet),
            [
                (
                    HeaderForm::OneByte,
                    vec![
                        element(1, &[0x10]),
                        element(
                            14,
                            &[
                                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a,
                                0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
                            ]
                        ),
                        element(7, &[0x30, 0x31]),
                    ]
                ),
                (HeaderForm::OneByte, vec![element(2, &[0x01, 0x02, 0x03])]),
            ]
        );
    }

    /// aiortc wrote and read back these packets (`fixtures/aiortc/README.md`):
    /// a local identifier of 15 with data of length 0, a local identifier of
    /// 200, and data of 17 octets; and one element of length 0 with padding
    /// after it.
    #[test]
    fn reads_the_elements_aiortc_wrote_in_the_two_byte_header_form() {
        let packets = [
            include_bytes!("../../../fixtures/aiortc/packets/0001.bin").as_slice(),
            include_bytes!("../../../fixtures/aiortc/packets/0002.bin").as_slice(),
        ];
        assert_eq!(
            packets.map(read_packet),
            [
                (
                    two_byte_form(),
                    vec![
                        element(15, &[]),
                        element(200, &[0x40, 0x41, 0x42, 0x43, 0x44]),
                        element(
                            1,
                            &[
                                0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a,
                                0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60,
                            ]
                        ),
                    ]
                ),
                (two_byte_form(), vec![element(3, &[])]),
            ]
        );
    }

    #[test]
    fn header_extension_of_neither_header_form_is_an_error() {
        assert_eq!(
            read(0xC0DE, &[0x10, 0xaa, 0x00, 0x00]).map_err(UnsupportedHeaderForm::get),
            Err(ExtensionProfile::from(0xC0DE))
        );
    }

    #[test]
    fn empty_data_has_no_elements_in_either_header_form() {
        assert_eq!(
            [read(ONE_BYTE, &[]), read(TWO_BYTE, &[])],
            [
                Ok((HeaderForm::OneByte, vec![])),
                Ok((two_byte_form(), vec![])),
            ]
        );
    }

    /// RFC 8285 §4.1.2: padding bytes "MAY be placed between extension
    /// elements"; "When a padding byte is found, it is ignored".
    #[test]
    fn one_byte_header_form_skips_padding_between_elements() {
        let data = [0x10, 0xaa, 0x00, 0x00, 0x20, 0xbb, 0x00, 0x00];
        assert_eq!(
            read(ONE_BYTE, &data),
            Ok((
                HeaderForm::OneByte,
                vec![element(1, &[0xaa]), element(2, &[0xbb])]
            ))
        );
    }

    /// RFC 8285 §4.1.2: at an ID of 0 with a length field greater than 0,
    /// "processing of the entire extension MUST terminate at that point".
    /// What follows it would read as an element.
    #[test]
    fn one_byte_header_form_ends_at_local_identifier_0_with_a_length_field_greater_than_0() {
        let data = [0x10, 0xaa, 0x03, 0x20, 0xbb, 0x00, 0x00, 0x00];
        assert_eq!(
            read(ONE_BYTE, &data),
            Ok((HeaderForm::OneByte, vec![element(1, &[0xaa])]))
        );
    }

    /// RFC 8285 §4.2: "If the ID value 15 is encountered, its length field MUST
    /// be ignored, processing of the entire extension MUST terminate at that
    /// point". What follows it would read as an element.
    #[test]
    fn one_byte_header_form_ends_at_local_identifier_15_whatever_its_length_field() {
        let length_0 = [0x10, 0xaa, 0xF0, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let length_3 = [0x10, 0xaa, 0xF3, 0x20, 0xbb, 0x00, 0x00, 0x00];
        assert_eq!(
            [read(ONE_BYTE, &length_0), read(ONE_BYTE, &length_3)],
            [
                Ok((HeaderForm::OneByte, vec![element(1, &[0xaa])])),
                Ok((HeaderForm::OneByte, vec![element(1, &[0xaa])])),
            ]
        );
    }

    /// A length field of 3 gives 4 octets of data, and 1 is left after the
    /// header at octet 2.
    #[test]
    fn one_byte_header_form_reports_data_longer_than_what_is_left_and_ends() {
        let data = [0x10, 0xaa, 0x23, 0xbb];
        assert_eq!(
            read(ONE_BYTE, &data),
            Ok((
                HeaderForm::OneByte,
                vec![
                    element(1, &[0xaa]),
                    Err(TruncatedExtensionElement {
                        position: 3,
                        requested: 4,
                        available: 1,
                    }),
                ]
            ))
        );
    }

    /// RFC 8285 §4.1.2: "A padding byte does not supply the ID of an element,
    /// nor does it supply the length field." The octet after the padding byte
    /// is a local identifier, not a length.
    #[test]
    fn two_byte_header_form_skips_padding_without_reading_a_length_field() {
        let data = [0x00, 0x01, 0x01, 0xaa];
        assert_eq!(
            read(TWO_BYTE, &data),
            Ok((two_byte_form(), vec![element(1, &[0xaa])]))
        );
    }

    /// The local identifier is the last octet, so its length field is
    /// missing.
    #[test]
    fn two_byte_header_form_reports_a_missing_length_field() {
        let data = [0x00, 0x00, 0x00, 0x07];
        assert_eq!(
            read(TWO_BYTE, &data),
            Ok((
                two_byte_form(),
                vec![Err(TruncatedExtensionElement {
                    position: 4,
                    requested: 1,
                    available: 0,
                })]
            ))
        );
    }

    /// A length of 7, and 6 octets left after the header.
    #[test]
    fn two_byte_header_form_reports_data_longer_than_what_is_left_and_ends() {
        let data = [0x01, 0x07, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert_eq!(
            read(TWO_BYTE, &data),
            Ok((
                two_byte_form(),
                vec![Err(TruncatedExtensionElement {
                    position: 2,
                    requested: 7,
                    available: 6,
                })]
            ))
        );
    }

    /// After the end at a local identifier of 15, and at a local identifier of
    /// 0 with a length field greater than 0, the octets after the terminating
    /// octet would read as an element.
    #[test]
    fn yields_nothing_after_an_error_or_after_it_has_ended() {
        let truncated = [0x10, 0xaa, 0x23, 0xbb];
        let reserved = [0x10, 0xaa, 0xF0, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let zero_with_length = [0x10, 0xaa, 0x03, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let after = [
            truncated.as_slice(),
            reserved.as_slice(),
            zero_with_length.as_slice(),
        ]
        .map(|data| {
            let mut elements = elements(ONE_BYTE, data).unwrap();
            elements.by_ref().take(2).for_each(drop);
            [elements.next(), elements.next()]
        });
        assert_eq!(after, [[None, None], [None, None], [None, None]]);
    }

    #[test]
    fn debug_prints_the_number_of_octets_left_and_not_the_octets() {
        let data = [
            0x12, 0x01, 0x02, 0x03, 0x10, 0xaa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut elements = elements(ONE_BYTE, &data).unwrap();
        elements.next();
        assert_eq!(
            format!("{elements:?}"),
            "ExtensionElements { header_form: OneByte, position: 4, remaining: 8 }"
        );
    }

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
}
