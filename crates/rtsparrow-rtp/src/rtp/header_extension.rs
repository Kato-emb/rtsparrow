use core::fmt;

use crate::codec::{Reader, Writer};

/// The number of octets in a 32-bit word, the unit of the length field.
const OCTETS_PER_WORD: usize = 4;

/// Additional information appended to the RTP header of a packet, in a format
/// that a profile defines.
///
/// header extension, RFC 3550 §5.3.1
///
/// RFC 3550 defines the format of neither the first 16 bits nor the data, so
/// this type holds both without interpreting them. Any first 16 bits with any
/// data make a valid header extension.
///
/// [`HeaderExtension::length`] gives the value of the length field.
#[doc(alias = "RTP header extension")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the header extension gains fields only with a new version of RTP"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderExtension<'a> {
    /// The first 16 bits of the header extension, left open for
    /// distinguishing identifiers or parameters.
    #[doc(alias = "defined by profile")]
    pub extension_profile: ExtensionProfile,
    /// The data that follows the first 16 bits and the length field.
    pub data: HeaderExtensionData<'a>,
}

impl<'a> HeaderExtension<'a> {
    /// Reads the header extension that `reader` is at: its first 16 bits, its
    /// length field, then the 32-bit words that the length field gives.
    pub(crate) fn read(reader: &mut Reader<'a>) -> Result<Self, Error> {
        let mut fields = || Some((reader.read_u16()?, reader.read_u16()?));
        let (extension_profile, length) = fields().ok_or(Error::Truncated {
            needed: OCTETS_PER_WORD,
        })?;
        let data = reader
            .read_slice(octets_of_data(length))
            .ok_or(Error::Truncated {
                needed: octets_with_words(length),
            })?;
        Ok(Self {
            extension_profile: ExtensionProfile::from(extension_profile),
            // The data is as many whole 32-bit words as the 16-bit length
            // field counts, which are the octets that HeaderExtensionData
            // holds, so it is built without the check of its TryFrom.
            data: HeaderExtensionData(data),
        })
    }

    /// The value of the length field: the number of 32-bit words in the data.
    pub fn length(&self) -> u16 {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "HeaderExtensionData holds only octets whose words the length field counts"
        )]
        let length = words(self.data.0.len())
            .expect("the words of header extension data should fit the length field");
        length
    }

    /// Writes the header extension: the 16 bits a profile defines, the
    /// length, and the data.
    pub(crate) fn write(&self, writer: &mut Writer<'_>) {
        writer.write_u16(self.extension_profile.get());
        writer.write_u16(self.length());
        writer.write_slice(self.data.as_bytes());
    }

    /// The number of octets that `write` writes.
    pub(crate) fn encoded_len(&self) -> usize {
        octets_with_words(self.length())
    }
}

/// The number of octets of a header extension whose length field holds
/// `length`.
fn octets_with_words(length: u16) -> usize {
    #[expect(
        clippy::expect_used,
        reason = "the words that the 16-bit length field counts, and one word more, take \
                  fewer octets than a usize counts, since usize has at least 32 bits"
    )]
    let octets = OCTETS_PER_WORD
        .checked_add(octets_of_data(length))
        .expect("the octets of a header extension should fit a usize");
    octets
}

/// The number of octets of the data of a header extension whose length field
/// holds `length`: that many 32-bit words.
fn octets_of_data(length: u16) -> usize {
    #[expect(
        clippy::expect_used,
        reason = "the words that the 16-bit length field counts take fewer octets than a usize \
                  counts, since usize has at least 32 bits"
    )]
    let octets = usize::from(length)
        .checked_mul(OCTETS_PER_WORD)
        .expect("the octets of header extension data should fit a usize");
    octets
}

/// Why octets are not a header extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Error {
    /// The octets end within the header extension, which takes `needed`
    /// octets: its first 16 bits and its length field, or those and the
    /// 32-bit words that the length field gives.
    Truncated { needed: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed } => {
                write!(
                    formatter,
                    "truncated header extension: {needed} octets needed"
                )
            }
        }
    }
}

impl core::error::Error for Error {}

/// The first 16 bits of a header extension, whose format the profile under
/// which the implementations are operating defines.
///
/// the first 16 bits of the header extension, RFC 3550 §5.3.1
#[doc(alias = "defined by profile")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionProfile(u16);

impl ExtensionProfile {
    /// The 16 bits.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl From<u16> for ExtensionProfile {
    fn from(bits: u16) -> Self {
        Self(bits)
    }
}

/// The octets of a header extension after its first 16 bits and its length
/// field: a whole number of 32-bit words, at most 65535 of them.
///
/// RFC 3550 §5.3.1
///
/// It borrows the octets, and two values are equal when their octets are.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderExtensionData<'a>(&'a [u8]);

impl<'a> HeaderExtensionData<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> TryFrom<&'a [u8]> for HeaderExtensionData<'a> {
    type Error = InvalidHeaderExtensionDataLength;

    /// The data `octets`, or an error if their number is not a multiple of
    /// four or is more than 65535 words.
    fn try_from(octets: &'a [u8]) -> Result<Self, Self::Error> {
        let length = octets.len();
        if !is_whole_words(length) || words(length).is_none() {
            return Err(InvalidHeaderExtensionDataLength(length));
        }
        Ok(Self(octets))
    }
}

impl fmt::Debug for HeaderExtensionData<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderExtensionData")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Whether `octets` octets make a whole number of 32-bit words.
fn is_whole_words(octets: usize) -> bool {
    octets % OCTETS_PER_WORD == 0
}

/// The number of whole 32-bit words in `octets` octets, or `None` if the
/// 16-bit length field cannot count them.
fn words(octets: usize) -> Option<u16> {
    u16::try_from(octets / OCTETS_PER_WORD).ok()
}

/// A number of octets that the data of a header extension cannot have: it is
/// not a multiple of four, or it is more than 65535 32-bit words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvalidHeaderExtensionDataLength(usize);

impl InvalidHeaderExtensionDataLength {
    /// The number of octets that was given.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for InvalidHeaderExtensionDataLength {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every stored length is invalid, so a whole number of words
        // necessarily exceeds the range of the length field.
        if is_whole_words(self.0) {
            write!(
                formatter,
                "out-of-range header extension data length {}",
                self.0
            )
        } else {
            write!(
                formatter,
                "header extension data length {} is not a multiple of {OCTETS_PER_WORD}",
                self.0
            )
        }
    }
}

impl core::error::Error for InvalidHeaderExtensionDataLength {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;

    /// Octets enough for one more than the most 32-bit words the length field
    /// counts.
    static ZEROS: [u8; 262_144] = [0; 262_144];

    fn zeros(count: usize) -> &'static [u8] {
        ZEROS.get(..count).unwrap()
    }

    fn header_extension(extension_profile: u16, data: &[u8]) -> HeaderExtension<'_> {
        HeaderExtension {
            extension_profile: ExtensionProfile::from(extension_profile),
            data: HeaderExtensionData::try_from(data).unwrap(),
        }
    }

    #[test]
    fn length_counts_the_32_bit_words_of_the_data_as_independent_writers_did() {
        // The first 16 bits, the length field and the data of the header
        // extension in the packets of `fixtures/`.
        let cases: [(&str, u16, u16, &[u8]); 7] = [
            (
                "aiortc 0000",
                0xbede,
                6,
                &[
                    0x10, 0x10, 0xef, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
                    0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x71, 0x30, 0x31, 0x00, 0x00,
                ],
            ),
            (
                "aiortc 0001",
                0x1000,
                7,
                &[
                    0x0f, 0x00, 0xc8, 0x05, 0x40, 0x41, 0x42, 0x43, 0x44, 0x01, 0x11, 0x50, 0x51,
                    0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
                    0x5f, 0x60,
                ],
            ),
            ("aiortc 0002", 0x1000, 1, &[0x03, 0x00, 0x00, 0x00]),
            ("aiortc 0003", 0xbede, 1, &[0x22, 0x01, 0x02, 0x03]),
            (
                "rtpdec 0002",
                0xbede,
                2,
                &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            ),
            ("rtpdec 0003", 0xbede, 0, &[]),
            ("rtpdec 0005", 0xbede, 1, &[0x09, 0x09, 0x09, 0x09]),
        ];
        for (packet, extension_profile, length, data) in cases {
            assert_eq!(
                header_extension(extension_profile, data).length(),
                length,
                "{packet}"
            );
        }
    }

    #[test]
    fn header_extension_gives_back_its_first_16_bits_and_data_as_given() {
        let octets = [0x22, 0x01, 0x02, 0x03];
        let extension = header_extension(0xbede, &octets);
        assert_eq!(
            (extension.extension_profile.get(), extension.data.as_bytes()),
            (0xbede, octets.as_slice())
        );
    }

    #[test]
    fn data_is_a_whole_number_of_32_bit_words_and_zero_is_a_valid_length() {
        assert_eq!(
            HeaderExtensionData::try_from(zeros(0)),
            Ok(HeaderExtensionData(&[]))
        );
        for length in [1, 2, 3, 5] {
            assert_eq!(
                HeaderExtensionData::try_from(zeros(length)),
                Err(InvalidHeaderExtensionDataLength(length))
            );
        }
        assert_eq!(
            HeaderExtensionData::try_from(zeros(4)),
            Ok(HeaderExtensionData(zeros(4)))
        );
    }

    #[test]
    fn data_holds_at_most_the_65535_words_the_length_field_counts() {
        assert_eq!(header_extension(0, zeros(262_140)).length(), 65535);
        assert_eq!(
            HeaderExtensionData::try_from(zeros(262_144)),
            Err(InvalidHeaderExtensionDataLength(262_144))
        );
    }

    #[test]
    fn data_are_equal_when_their_octets_are() {
        let octets = [1, 2, 3, 4];
        let copy = octets;
        let other = [1, 2, 3, 5];
        assert_eq!(
            HeaderExtensionData::try_from(octets.as_slice()),
            HeaderExtensionData::try_from(copy.as_slice())
        );
        assert_ne!(
            HeaderExtensionData::try_from(octets.as_slice()),
            HeaderExtensionData::try_from(other.as_slice())
        );
    }

    #[test]
    fn debug_of_data_prints_its_length_and_not_its_octets() {
        let data = HeaderExtensionData::try_from([0xab; 8].as_slice()).unwrap();
        assert_eq!(format!("{data:?}"), "HeaderExtensionData { len: 8 }");
    }

    #[test]
    fn errors_name_the_field_and_the_value() {
        assert_eq!(InvalidHeaderExtensionDataLength(5).get(), 5);
        assert_eq!(
            InvalidHeaderExtensionDataLength(5).to_string(),
            "header extension data length 5 is not a multiple of 4"
        );
        assert_eq!(
            InvalidHeaderExtensionDataLength(262_144).to_string(),
            "out-of-range header extension data length 262144"
        );
        assert_eq!(
            InvalidHeaderExtensionDataLength(262_145).to_string(),
            "header extension data length 262145 is not a multiple of 4"
        );
    }
}
