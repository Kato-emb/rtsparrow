use core::fmt;
use core::iter::FusedIterator;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use rtsparrow_rtp::HeaderExtension;
#[cfg(feature = "alloc")]
use rtsparrow_rtp::{ExtensionProfile, HeaderExtensionData};

use crate::extension_element::{
    ExtensionElement, ExtensionElementData, LocalIdentifier, LocalIdentifierZero,
};
use crate::header_form::{HeaderForm, UnsupportedHeaderForm};

/// The number of bits in the length field of a one-byte header, which are the
/// low bits of its octet; the local identifier is the bits above them.
const ONE_BYTE_HEADER_LENGTH_WIDTH: u32 = 4;

/// The local identifier that the one-byte header form reserves for a future
/// extension, at which reading ends, and below which push takes local
/// identifiers.
const ONE_BYTE_HEADER_RESERVED_LOCAL_IDENTIFIER: u8 = 15;

/// The extension elements that the header extension of an RTP packet is
/// formed of, with the header form they are in.
///
/// sequence of extension elements, RFC 8285 §4.1.2
///
/// It borrows the octets of the header extension up to where reading ends:
/// the end of the header extension, or, in the one-byte header form, a local
/// identifier of 15, or a local identifier of 0 with a length field greater
/// than 0. Every extension element in those octets is whole. Two values are
/// equal when their header forms and those octets are.
///
/// ```
/// use rtsparrow_rtp::RtpPacket;
/// use rtsparrow_rtp_header_ext::ExtensionElementSequenceRef;
///
/// # fn read(octets: &[u8]) -> Result<(), Box<dyn core::error::Error>> {
/// let packet = RtpPacket::decode(octets)?;
/// if let Some(header_extension) = packet.header_extension {
///     let sequence = ExtensionElementSequenceRef::try_from(header_extension)?;
///     println!("{:?}", sequence.header_form());
///     for element in &sequence {
///         println!("{:?}", element.local_identifier);
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionElementSequenceRef<'a> {
    header_form: HeaderForm,
    octets: &'a [u8],
}

impl<'a> ExtensionElementSequenceRef<'a> {
    /// The header form of the extension elements.
    pub fn header_form(&self) -> HeaderForm {
        self.header_form
    }

    /// The extension elements, in the order they are in.
    pub fn extension_elements(&self) -> ExtensionElements<'a> {
        ExtensionElements {
            cursor: Cursor::new(self.header_form, self.octets),
        }
    }
}

impl<'a> TryFrom<HeaderExtension<'a>> for ExtensionElementSequenceRef<'a> {
    type Error = InvalidExtensionElementSequence;

    /// The sequence of extension elements that `header_extension` is formed
    /// of, or an error if its first 16 bits indicate neither header form, or
    /// if it ends within an extension element.
    fn try_from(header_extension: HeaderExtension<'a>) -> Result<Self, Self::Error> {
        let mut cursor = Cursor::new(
            HeaderForm::try_from(header_extension.extension_profile)?,
            header_extension.data.as_bytes(),
        );
        while let Some(element) = cursor.next_element() {
            element?;
        }
        Ok(Self {
            header_form: cursor.header_form,
            octets: cursor.taken(),
        })
    }
}

impl<'a> IntoIterator for &ExtensionElementSequenceRef<'a> {
    type Item = ExtensionElement<'a>;
    type IntoIter = ExtensionElements<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.extension_elements()
    }
}

impl fmt::Debug for ExtensionElementSequenceRef<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtensionElementSequenceRef")
            .field("header_form", &self.header_form)
            .field("octets", &self.octets.len())
            .finish()
    }
}

/// An iterator over the extension elements of a sequence, in the order they
/// are in.
///
/// It skips padding bytes.
#[derive(Clone)]
pub struct ExtensionElements<'a> {
    cursor: Cursor<'a>,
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

/// The number of octets in a 32-bit word, the unit that the length field of a
/// header extension counts.
#[cfg(feature = "alloc")]
const OCTETS_PER_WORD: usize = 4;

/// The extension elements that the header extension of an RTP packet is
/// formed of, with the header form they are in, in octets that it owns.
///
/// sequence of extension elements, RFC 8285 §4.1.2
///
/// It holds the octets of the header extension as they are written: the
/// extension elements in the order they were added, then padding bytes up to
/// a 32-bit boundary. Two values are equal when their header forms and
/// octets are.
#[cfg(feature = "alloc")]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExtensionElementSequence {
    header_form: HeaderForm,
    octets: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl ExtensionElementSequence {
    /// A sequence of no extension elements in the header form `header_form`.
    pub fn new(header_form: HeaderForm) -> Self {
        Self {
            header_form,
            octets: Vec::new(),
        }
    }

    /// The header form of the extension elements.
    pub fn header_form(&self) -> HeaderForm {
        self.header_form
    }

    /// Whether the sequence has no extension elements.
    pub fn is_empty(&self) -> bool {
        self.octets.is_empty()
    }

    /// Adds `element` after the extension elements already in the sequence,
    /// or leaves the sequence as it was and returns an error if the header
    /// form does not take the element, or if the header extension would be
    /// longer than its length field counts.
    ///
    /// # Errors
    ///
    /// In the one-byte header form, [`ExtensionElementDoesNotFit::LocalIdentifier`]
    /// for a local identifier of 15 or more, then
    /// [`ExtensionElementDoesNotFit::DataLength`] for data of 0 or more than 16
    /// octets. In either form, [`ExtensionElementDoesNotFit::HeaderExtensionLength`]
    /// if the header extension would be longer than its length field counts.
    pub fn push(
        &mut self,
        element: ExtensionElement<'_>,
    ) -> Result<(), ExtensionElementDoesNotFit> {
        let local_identifier = element.local_identifier.get();
        let length = element.data.length();
        let header: &[u8] = match self.header_form {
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
                &[local_identifier << ONE_BYTE_HEADER_LENGTH_WIDTH | length_field]
            }
            HeaderForm::TwoByte { .. } => &[local_identifier, length],
        };
        let mut cursor = Cursor::new(self.header_form, &self.octets);
        let mut end = 0;
        while let Some(written) = cursor.next_element() {
            #[expect(
                clippy::expect_used,
                clippy::missing_panics_doc,
                reason = "the octets hold only extension elements and padding that push wrote"
            )]
            written.expect("every extension element that push wrote should be whole");
            end = cursor.position;
        }
        // The length field counts 32-bit words in 16 bits, so the header
        // extension fits only when its octets, padded to a word, are a number
        // of words that fits 16 bits.
        let padded = end
            .checked_add(header.len())
            .and_then(|octets| octets.checked_add(usize::from(length)))
            .and_then(|octets| octets.checked_next_multiple_of(OCTETS_PER_WORD))
            .filter(|padded| u16::try_from(padded / OCTETS_PER_WORD).is_ok())
            .ok_or(ExtensionElementDoesNotFit::HeaderExtensionLength)?;
        self.octets.truncate(end);
        self.octets.extend_from_slice(header);
        self.octets.extend_from_slice(element.data.as_bytes());
        self.octets.resize(padded, 0);
        Ok(())
    }

    /// Removes every extension element, keeping the header form.
    pub fn clear(&mut self) {
        self.octets.clear();
    }

    /// The extension elements, in the order they are in.
    pub fn extension_elements(&self) -> ExtensionElements<'_> {
        ExtensionElements {
            cursor: Cursor::new(self.header_form, &self.octets),
        }
    }

    /// The header extension that the sequence forms.
    pub fn as_header_extension(&self) -> HeaderExtension<'_> {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "push pads the octets to a 32-bit word and refuses more words than the \
                      length field counts"
        )]
        let data = HeaderExtensionData::try_from(self.octets.as_slice())
            .expect("the octets should be a whole number of words that the length field counts");
        HeaderExtension {
            extension_profile: ExtensionProfile::from(self.header_form),
            data,
        }
    }
}

#[cfg(feature = "alloc")]
impl<'a> IntoIterator for &'a ExtensionElementSequence {
    type Item = ExtensionElement<'a>;
    type IntoIter = ExtensionElements<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.extension_elements()
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for ExtensionElementSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtensionElementSequence")
            .field("header_form", &self.header_form)
            .field("octets", &self.octets.len())
            .finish()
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
    /// With the extension element, the header extension would be longer than
    /// the 65535 32-bit words that its length field counts.
    HeaderExtensionLength,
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
            Self::HeaderExtensionLength => {
                formatter.write_str("header extension length out of range")
            }
        }
    }
}

#[cfg(feature = "alloc")]
impl core::error::Error for ExtensionElementDoesNotFit {}

/// Why a header extension is not a sequence of extension elements.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidExtensionElementSequence {
    /// The first 16 bits of the header extension indicate neither the
    /// one-byte header form nor the two-byte header form.
    UnsupportedHeaderForm(UnsupportedHeaderForm),
    /// The header extension ends within an extension element.
    TruncatedExtensionElement(TruncatedExtensionElement),
}

impl fmt::Display for InvalidExtensionElementSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedHeaderForm(_) => "header extension in neither header form",
            Self::TruncatedExtensionElement(_) => {
                "header extension ends within an extension element"
            }
        })
    }
}

impl core::error::Error for InvalidExtensionElementSequence {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::UnsupportedHeaderForm(error) => Some(error),
            Self::TruncatedExtensionElement(error) => Some(error),
        }
    }
}

impl From<UnsupportedHeaderForm> for InvalidExtensionElementSequence {
    fn from(error: UnsupportedHeaderForm) -> Self {
        Self::UnsupportedHeaderForm(error)
    }
}

impl From<TruncatedExtensionElement> for InvalidExtensionElementSequence {
    fn from(error: TruncatedExtensionElement) -> Self {
        Self::TruncatedExtensionElement(error)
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
    use core::error::Error;

    use rtsparrow_rtp::{ExtensionProfile, HeaderExtensionData, RtpPacket};

    use crate::header_form::Appbits;

    /// The first 16 bits of the one-byte header form, RFC 8285 §4.2.
    const ONE_BYTE: u16 = 0xBEDE;
    /// The first 16 bits of the two-byte header form with appbits of 0,
    /// RFC 8285 §4.3.
    const TWO_BYTE: u16 = 0x1000;

    /// The extension element of `local_identifier` and `data`.
    fn element(local_identifier: u8, data: &[u8]) -> ExtensionElement<'_> {
        ExtensionElement {
            local_identifier: LocalIdentifier::try_from(local_identifier).unwrap(),
            data: ExtensionElementData::try_from(data).unwrap(),
        }
    }

    /// The header form and every extension element of the header extension of
    /// `packet`.
    fn read_packet(packet: &[u8]) -> (HeaderForm, Vec<ExtensionElement<'_>>) {
        let header_extension = RtpPacket::decode(packet).unwrap().header_extension.unwrap();
        let sequence = ExtensionElementSequenceRef::try_from(header_extension).unwrap();
        (
            sequence.header_form(),
            sequence.extension_elements().collect(),
        )
    }

    /// The sequence of extension elements of a header extension of the first
    /// 16 bits `bits` and the data `data`.
    fn sequence(
        bits: u16,
        data: &[u8],
    ) -> Result<ExtensionElementSequenceRef<'_>, InvalidExtensionElementSequence> {
        ExtensionElementSequenceRef::try_from(HeaderExtension {
            extension_profile: ExtensionProfile::from(bits),
            data: HeaderExtensionData::try_from(data).unwrap(),
        })
    }

    /// The header form and every extension element of a header extension of
    /// the first 16 bits `bits` and the data `data`.
    fn read(
        bits: u16,
        data: &[u8],
    ) -> Result<(HeaderForm, Vec<ExtensionElement<'_>>), InvalidExtensionElementSequence> {
        let sequence = sequence(bits, data)?;
        Ok((
            sequence.header_form(),
            sequence.extension_elements().collect(),
        ))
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
            read(0xC0DE, &[0x10, 0xaa, 0x00, 0x00]),
            Err(InvalidExtensionElementSequence::UnsupportedHeaderForm(
                HeaderForm::try_from(ExtensionProfile::from(0xC0DE)).unwrap_err()
            ))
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

    /// The octets after where reading ends differ: an element, padding, and,
    /// at the terminating octet, a local identifier of 15 or a local
    /// identifier of 0 with a length field greater than 0.
    #[test]
    fn sequences_that_differ_only_after_where_reading_ends_are_equal() {
        let reserved_then_element = [0x10, 0xaa, 0xF0, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let reserved_then_padding = [0x10, 0xaa, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00];
        let zero_with_length = [0x10, 0xaa, 0x03, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let expected = sequence(ONE_BYTE, &reserved_then_element).unwrap();
        assert_eq!(
            sequence(ONE_BYTE, &reserved_then_padding).unwrap(),
            expected
        );
        assert_eq!(sequence(ONE_BYTE, &zero_with_length).unwrap(), expected);
    }

    /// After a local identifier of 15, a length field of 7 gives 8 octets of
    /// data, and 4 are left: it would be an error if it were read.
    #[test]
    fn element_cut_short_after_where_reading_ends_is_not_an_error() {
        let data = [0x10, 0xaa, 0xF0, 0x27, 0xbb, 0x00, 0x00, 0x00];
        assert_eq!(
            read(ONE_BYTE, &data),
            Ok((HeaderForm::OneByte, vec![element(1, &[0xaa])]))
        );
    }

    /// A length field of 3 gives 4 octets of data, and 1 is left after the
    /// header at octet 2.
    #[test]
    fn one_byte_header_form_with_data_longer_than_what_is_left_is_an_error() {
        let data = [0x10, 0xaa, 0x23, 0xbb];
        assert_eq!(
            read(ONE_BYTE, &data),
            Err(InvalidExtensionElementSequence::TruncatedExtensionElement(
                TruncatedExtensionElement {
                    position: 3,
                    requested: 4,
                    available: 1,
                }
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
    fn two_byte_header_form_with_a_missing_length_field_is_an_error() {
        let data = [0x00, 0x00, 0x00, 0x07];
        assert_eq!(
            read(TWO_BYTE, &data),
            Err(InvalidExtensionElementSequence::TruncatedExtensionElement(
                TruncatedExtensionElement {
                    position: 4,
                    requested: 1,
                    available: 0,
                }
            ))
        );
    }

    /// A length of 7, and 6 octets left after the header.
    #[test]
    fn two_byte_header_form_with_data_longer_than_what_is_left_is_an_error() {
        let data = [0x01, 0x07, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert_eq!(
            read(TWO_BYTE, &data),
            Err(InvalidExtensionElementSequence::TruncatedExtensionElement(
                TruncatedExtensionElement {
                    position: 2,
                    requested: 7,
                    available: 6,
                }
            ))
        );
    }

    /// After the end of the header extension, the end at a local identifier
    /// of 15, and the end at a local identifier of 0 with a length field
    /// greater than 0; after the last two, the octets after the terminating
    /// octet would read as an element.
    #[test]
    fn yields_nothing_after_it_has_ended() {
        let end = [0x10, 0xaa, 0x00, 0x00];
        let reserved = [0x10, 0xaa, 0xF0, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let zero_with_length = [0x10, 0xaa, 0x03, 0x20, 0xbb, 0x00, 0x00, 0x00];
        let after = [
            end.as_slice(),
            reserved.as_slice(),
            zero_with_length.as_slice(),
        ]
        .map(|data| {
            let mut elements = sequence(ONE_BYTE, data).unwrap().extension_elements();
            elements.by_ref().take(2).for_each(drop);
            [elements.next(), elements.next()]
        });
        assert_eq!(after, [[None, None], [None, None], [None, None]]);
    }

    /// Reading ends at the local identifier of 15 at octet 8.
    #[test]
    fn debug_of_a_sequence_prints_the_header_form_and_the_number_of_octets() {
        let data = [
            0x12, 0x01, 0x02, 0x03, 0x10, 0xaa, 0x00, 0x00, 0xF0, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            format!("{:?}", sequence(ONE_BYTE, &data).unwrap()),
            "ExtensionElementSequenceRef { header_form: OneByte, octets: 8 }"
        );
    }

    #[test]
    fn debug_prints_the_number_of_octets_left_and_not_the_octets() {
        let data = [
            0x12, 0x01, 0x02, 0x03, 0x10, 0xaa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut elements = sequence(ONE_BYTE, &data).unwrap().extension_elements();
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

    #[test]
    fn error_names_why_the_header_extension_is_not_a_sequence() {
        let unsupported = HeaderForm::try_from(ExtensionProfile::from(0xC0DE)).unwrap_err();
        let truncated = TruncatedExtensionElement {
            position: 5,
            requested: 17,
            available: 3,
        };
        assert_eq!(
            [
                InvalidExtensionElementSequence::from(unsupported).to_string(),
                InvalidExtensionElementSequence::from(truncated).to_string(),
            ],
            [
                "header extension in neither header form",
                "header extension ends within an extension element",
            ]
        );
    }

    #[test]
    fn error_has_the_reason_as_its_source() {
        let unsupported = HeaderForm::try_from(ExtensionProfile::from(0xC0DE)).unwrap_err();
        let truncated = TruncatedExtensionElement {
            position: 5,
            requested: 17,
            available: 3,
        };
        let (unsupported_error, truncated_error) = (
            InvalidExtensionElementSequence::from(unsupported),
            InvalidExtensionElementSequence::from(truncated),
        );
        assert_eq!(
            (
                unsupported_error
                    .source()
                    .and_then(|source| source.downcast_ref::<UnsupportedHeaderForm>()),
                truncated_error
                    .source()
                    .and_then(|source| source.downcast_ref::<TruncatedExtensionElement>()),
            ),
            (Some(&unsupported), Some(&truncated))
        );
    }

    /// The sequence in the header form `header_form` of `elements`, added in
    /// order.
    #[cfg(feature = "alloc")]
    fn written(
        header_form: HeaderForm,
        elements: &[ExtensionElement<'_>],
    ) -> ExtensionElementSequence {
        let mut sequence = ExtensionElementSequence::new(header_form);
        for element in elements {
            sequence.push(*element).unwrap();
        }
        sequence
    }

    /// aiortc wrote these header extensions from the same extension elements
    /// (`fixtures/aiortc/README.md`, `defined_by_profile` and
    /// `extension_data` of `0000.bin` to `0003.bin`): in the one-byte header
    /// form, elements of 1, 16 and 2 octets with padding after the last, and
    /// one element of 3 octets; in the two-byte header form, a local
    /// identifier of 15 with data of length 0, a local identifier of 200, and
    /// data of 17 octets, and one element of length 0 with padding after it.
    #[cfg(feature = "alloc")]
    #[test]
    fn writes_the_octets_aiortc_wrote_from_the_same_elements() {
        let sixteen = [
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
            0x2e, 0x2f,
        ];
        let seventeen = [
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d,
            0x5e, 0x5f, 0x60,
        ];
        let cases = [
            (
                HeaderForm::OneByte,
                vec![
                    element(1, &[0x10]),
                    element(14, &sixteen),
                    element(7, &[0x30, 0x31]),
                ],
            ),
            (
                two_byte_form(),
                vec![
                    element(15, &[]),
                    element(200, &[0x40, 0x41, 0x42, 0x43, 0x44]),
                    element(1, &seventeen),
                ],
            ),
            (two_byte_form(), vec![element(3, &[])]),
            (HeaderForm::OneByte, vec![element(2, &[0x01, 0x02, 0x03])]),
        ];
        let sequences = cases
            .clone()
            .map(|(header_form, elements)| written(header_form, &elements));
        let header_extensions = sequences.each_ref().map(|sequence| {
            let header_extension = sequence.as_header_extension();
            (
                header_extension.extension_profile.get(),
                header_extension.data.as_bytes().to_vec(),
            )
        });
        assert_eq!(
            header_extensions,
            [
                (
                    ONE_BYTE,
                    [
                        [0x10, 0x10, 0xef].as_slice(),
                        &sixteen,
                        &[0x71, 0x30, 0x31, 0x00, 0x00],
                    ]
                    .concat()
                ),
                (
                    TWO_BYTE,
                    [
                        [
                            0x0f, 0x00, 0xc8, 0x05, 0x40, 0x41, 0x42, 0x43, 0x44, 0x01, 0x11
                        ]
                        .as_slice(),
                        &seventeen,
                    ]
                    .concat()
                ),
                (TWO_BYTE, vec![0x03, 0x00, 0x00, 0x00]),
                (ONE_BYTE, vec![0x22, 0x01, 0x02, 0x03]),
            ]
        );
        assert_eq!(
            sequences.each_ref().map(|sequence| (
                sequence.header_form(),
                sequence.extension_elements().collect::<Vec<_>>(),
                sequence.into_iter().collect::<Vec<_>>(),
            )),
            cases.map(|(header_form, elements)| (header_form, elements.clone(), elements))
        );
    }

    /// aiortc wrote the packet `0000.bin` (`fixtures/aiortc/README.md`); its
    /// header, CSRC list, and payload are taken from it as read.
    #[cfg(feature = "alloc")]
    #[test]
    fn rtp_packet_with_the_written_header_extension_encodes_to_the_packet_aiortc_wrote() {
        let octets = include_bytes!("../../../fixtures/aiortc/packets/0000.bin");
        let decoded = RtpPacket::decode(octets).unwrap();
        let sequence = written(
            HeaderForm::OneByte,
            &[
                element(1, &[0x10]),
                element(
                    14,
                    &[
                        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
                        0x2c, 0x2d, 0x2e, 0x2f,
                    ],
                ),
                element(7, &[0x30, 0x31]),
            ],
        );
        let packet = RtpPacket {
            header_extension: Some(sequence.as_header_extension()),
            ..decoded
        };
        let mut buffer = vec![0; packet.encoded_len()];
        packet.encode(&mut buffer).unwrap();
        assert_eq!(buffer, octets);
    }

    /// RFC 8285 §4.2: "The local identifier value 15 is reserved for a future
    /// extension and MUST NOT be used as an identifier", and the length field
    /// signals 1 to 16 octets. A local identifier of 16 shifted into the
    /// octet loses its bits; with both out of range, the local identifier is
    /// named.
    #[cfg(feature = "alloc")]
    #[test]
    fn one_byte_header_form_refuses_a_local_identifier_of_15_or_more_and_data_of_0_or_more_than_16_octets()
     {
        let mut sequence = written(HeaderForm::OneByte, &[element(1, &[0xaa])]);
        let before = sequence.clone();
        let results = [
            element(15, &[0xaa]),
            element(16, &[0xaa]),
            element(255, &[0xaa]),
            element(15, &[0xab; 17]),
            element(14, &[]),
            element(14, &[0xab; 17]),
        ]
        .map(|element| sequence.push(element));
        let local_identifier = |number| LocalIdentifier::try_from(number).unwrap();
        assert_eq!(
            (results, sequence),
            (
                [
                    Err(ExtensionElementDoesNotFit::LocalIdentifier(
                        local_identifier(15)
                    )),
                    Err(ExtensionElementDoesNotFit::LocalIdentifier(
                        local_identifier(16)
                    )),
                    Err(ExtensionElementDoesNotFit::LocalIdentifier(
                        local_identifier(255)
                    )),
                    Err(ExtensionElementDoesNotFit::LocalIdentifier(
                        local_identifier(15)
                    )),
                    Err(ExtensionElementDoesNotFit::DataLength(0)),
                    Err(ExtensionElementDoesNotFit::DataLength(17)),
                ],
                before
            )
        );
    }

    /// RFC 3550 §5.3.1: the length field counts 32-bit words in 16 bits. An
    /// element of 255 octets of data in the two-byte header form takes 257
    /// octets, and 1020 of them are 65535 words.
    #[cfg(feature = "alloc")]
    #[test]
    fn header_extension_takes_65535_words_and_refuses_an_element_after_them() {
        let data = [0xab; 255];
        let mut sequence = ExtensionElementSequence::new(two_byte_form());
        for _ in 0..1020 {
            sequence.push(element(1, &data)).unwrap();
        }
        let full = sequence.clone();
        assert_eq!(
            (
                full.as_header_extension().length(),
                sequence.push(element(2, &[])),
                sequence
            ),
            (
                u16::MAX,
                Err(ExtensionElementDoesNotFit::HeaderExtensionLength),
                full
            )
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn clear_removes_every_element_and_keeps_the_header_form() {
        let mut sequence = written(two_byte_form(), &[element(1, &[0xaa])]);
        let had_elements = !sequence.is_empty();
        sequence.clear();
        assert_eq!(
            (had_elements, sequence),
            (true, ExtensionElementSequence::new(two_byte_form()))
        );
    }

    /// RFC 8285 §4.1.1: whether a header extension of no extension elements
    /// is sent is left to the caller.
    #[cfg(feature = "alloc")]
    #[test]
    fn empty_sequence_forms_a_header_extension_of_no_data() {
        let sequence = ExtensionElementSequence::new(HeaderForm::OneByte);
        assert_eq!(
            (sequence.is_empty(), sequence.as_header_extension()),
            (
                true,
                HeaderExtension {
                    extension_profile: ExtensionProfile::from(ONE_BYTE),
                    data: HeaderExtensionData::try_from([].as_slice()).unwrap(),
                }
            )
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn debug_of_an_owned_sequence_prints_the_header_form_and_the_number_of_octets() {
        let sequence = written(HeaderForm::OneByte, &[element(1, &[0xaa])]);
        assert_eq!(
            format!("{sequence:?}"),
            "ExtensionElementSequence { header_form: OneByte, octets: 4 }"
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
                ExtensionElementDoesNotFit::HeaderExtensionLength.to_string(),
            ],
            [
                "local identifier 15 does not fit the one-byte header form",
                "extension element data length 17 does not fit the one-byte header form",
                "header extension length out of range",
            ]
        );
    }
}
