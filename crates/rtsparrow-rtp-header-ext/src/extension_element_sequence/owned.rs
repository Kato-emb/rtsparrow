use alloc::vec::Vec;
use core::fmt;

use rtsparrow_rtp::rtp::{ExtensionProfile, HeaderExtension, HeaderExtensionData};

use super::{Cursor, ElementHeader, ExtensionElementDoesNotFit, ExtensionElements};
use crate::extension_element::ExtensionElement;
use crate::header_form::HeaderForm;

/// The number of octets in a 32-bit word, the unit that the length field of a
/// header extension counts.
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
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExtensionElementSequence {
    header_form: HeaderForm,
    octets: Vec<u8>,
}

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
    /// with the number of octets that the data of the header extension would
    /// have, if it would be longer than its length field counts.
    pub fn push(
        &mut self,
        element: ExtensionElement<'_>,
    ) -> Result<(), ExtensionElementDoesNotFit> {
        let header = ElementHeader::new(self.header_form, &element)?;
        let mut cursor = Cursor::new(self.header_form, &self.octets);
        let mut end = 0;
        while let Some(written) = cursor.next_element() {
            #[expect(
                clippy::expect_used,
                clippy::missing_panics_doc,
                reason = "the octets hold only extension elements and padding that push wrote"
            )]
            written.expect("every extension element that push wrote should be whole");
            end = cursor.taken().len();
        }
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "push keeps the octets within the 32-bit words that the length field \
                      counts, and adds to them at most a two-byte header, the largest data, and \
                      the padding up to a word, which together fit a usize of at least 32 bits"
        )]
        let padded = end
            .checked_add(header.as_bytes().len())
            .and_then(|octets| octets.checked_add(element.data.as_bytes().len()))
            .and_then(|octets| octets.checked_next_multiple_of(OCTETS_PER_WORD))
            .expect("the octets with the element, padded to a word, should fit a usize");
        // The length field counts 32-bit words in 16 bits, so the header
        // extension fits only when its octets, padded to a word, are a number
        // of words that fits 16 bits.
        if u16::try_from(padded / OCTETS_PER_WORD).is_err() {
            return Err(ExtensionElementDoesNotFit::HeaderExtensionLength(padded));
        }
        self.octets.truncate(end);
        self.octets.extend_from_slice(header.as_bytes());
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
        ExtensionElements::new(self.header_form, &self.octets)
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

impl<'a> IntoIterator for &'a ExtensionElementSequence {
    type Item = ExtensionElement<'a>;
    type IntoIter = ExtensionElements<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.extension_elements()
    }
}

impl fmt::Debug for ExtensionElementSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtensionElementSequence")
            .field("header_form", &self.header_form)
            .field("octets", &self.octets.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::format;
    use alloc::vec;

    use rtsparrow_rtp::rtp;

    use crate::extension_element::{ExtensionElementData, LocalIdentifier};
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

    /// The two-byte header form with appbits of 0.
    fn two_byte_form() -> HeaderForm {
        HeaderForm::TwoByte {
            appbits: Appbits::default(),
        }
    }

    /// The sequence in the header form `header_form` of `elements`, added in
    /// order.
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

    /// The data of 16 octets of the second extension element of `0000.bin`
    /// (`fixtures/aiortc/README.md`).
    const DATA_OF_16_OCTETS: [u8; 16] = [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f,
    ];

    /// The data of 17 octets of the third extension element of `0001.bin`
    /// (`fixtures/aiortc/README.md`).
    const DATA_OF_17_OCTETS: [u8; 17] = [
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x5f, 0x60,
    ];

    /// The header form and the extension elements that aiortc wrote into the
    /// packets `0000.bin` to `0003.bin`, in that order
    /// (`fixtures/aiortc/README.md`, `elements`).
    fn elements_aiortc_wrote() -> [(HeaderForm, Vec<ExtensionElement<'static>>); 4] {
        [
            (
                HeaderForm::OneByte,
                vec![
                    element(1, &[0x10]),
                    element(14, &DATA_OF_16_OCTETS),
                    element(7, &[0x30, 0x31]),
                ],
            ),
            (
                two_byte_form(),
                vec![
                    element(15, &[]),
                    element(200, &[0x40, 0x41, 0x42, 0x43, 0x44]),
                    element(1, &DATA_OF_17_OCTETS),
                ],
            ),
            (two_byte_form(), vec![element(3, &[])]),
            (HeaderForm::OneByte, vec![element(2, &[0x01, 0x02, 0x03])]),
        ]
    }

    /// aiortc wrote these header extensions from the same extension elements
    /// (`fixtures/aiortc/README.md`, `defined_by_profile` and
    /// `extension_data` of `0000.bin` to `0003.bin`): in the one-byte header
    /// form, elements of 1, 16 and 2 octets with padding after the last, and
    /// one element of 3 octets; in the two-byte header form, a local
    /// identifier of 15 with data of length 0, a local identifier of 200, and
    /// data of 17 octets, and one element of length 0 with padding after it.
    #[test]
    fn writes_the_octets_aiortc_wrote_from_the_same_elements() {
        let cases = elements_aiortc_wrote();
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
                    vec![
                        0x10, 0x10, 0xef, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                        0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x71, 0x30, 0x31, 0x00, 0x00,
                    ]
                ),
                (
                    TWO_BYTE,
                    vec![
                        0x0f, 0x00, 0xc8, 0x05, 0x40, 0x41, 0x42, 0x43, 0x44, 0x01, 0x11, 0x50,
                        0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c,
                        0x5d, 0x5e, 0x5f, 0x60,
                    ]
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
    #[test]
    fn rtp_packet_with_the_written_header_extension_encodes_to_the_packet_aiortc_wrote() {
        let octets = include_bytes!("../../../../fixtures/aiortc/packets/0000.bin");
        let decoded = rtp::Packet::decode(octets).unwrap();
        let [(header_form, elements), ..] = elements_aiortc_wrote();
        let sequence = written(header_form, &elements);
        let packet = rtp::Packet {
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
                Err(ExtensionElementDoesNotFit::HeaderExtensionLength(262144)),
                full
            )
        );
    }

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

    #[test]
    fn debug_of_an_owned_sequence_prints_the_header_form_and_the_number_of_octets() {
        let sequence = written(HeaderForm::OneByte, &[element(1, &[0xaa])]);
        assert_eq!(
            format!("{sequence:?}"),
            "ExtensionElementSequence { header_form: OneByte, octets: 4 }"
        );
    }
}
