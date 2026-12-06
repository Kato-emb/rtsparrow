use core::fmt;

use rtsparrow_rtp::rtp::ExtensionProfile;

/// The number of bits in the appbits field.
const APPBITS_WIDTH: u32 = 4;

/// The first 16 bits of a header extension in the one-byte header form.
const ONE_BYTE_HEADER_FORM: u16 = 0xBEDE;

/// The first 12 bits of a header extension in the two-byte header form.
const TWO_BYTE_HEADER_FORM: u16 = 0x100;

/// Which of the two headers every extension element of a header extension
/// starts with.
///
/// one-byte header form and two-byte header form, RFC 8285 §4.1.2
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderForm {
    /// Each extension element starts with one byte: a local identifier of 1
    /// to 14 and the length of 1 to 16 octets of data.
    ///
    /// one-byte header form, RFC 8285 §4.2
    OneByte,
    /// Each extension element starts with two bytes: a local identifier of 1
    /// to 255 and the length of 0 to 255 octets of data.
    ///
    /// two-byte header form, RFC 8285 §4.3
    TwoByte {
        /// The appbits field of the header extension.
        appbits: Appbits,
    },
}

impl TryFrom<ExtensionProfile> for HeaderForm {
    type Error = UnsupportedHeaderForm;

    /// The header form that the first 16 bits of a header extension indicate,
    /// or an error if they indicate neither.
    ///
    /// The two-byte header form takes any appbits.
    fn try_from(extension_profile: ExtensionProfile) -> Result<Self, Self::Error> {
        let bits = extension_profile.get();
        if bits == ONE_BYTE_HEADER_FORM {
            return Ok(Self::OneByte);
        }
        // The first 16 bits are in the two-byte header form only when they are
        // at least the first 12 bits of that form shifted past the appbits
        // field, and differ from it by a number that fits the appbits field.
        bits.checked_sub(TWO_BYTE_HEADER_FORM << APPBITS_WIDTH)
            .and_then(|difference| u8::try_from(difference).ok())
            .and_then(|difference| Appbits::try_from(difference).ok())
            .map(|appbits| Self::TwoByte { appbits })
            .ok_or(UnsupportedHeaderForm(extension_profile))
    }
}

impl From<HeaderForm> for ExtensionProfile {
    /// The first 16 bits of a header extension in the header form
    /// `header_form`.
    fn from(header_form: HeaderForm) -> Self {
        Self::from(match header_form {
            HeaderForm::OneByte => ONE_BYTE_HEADER_FORM,
            HeaderForm::TwoByte { appbits } => {
                TWO_BYTE_HEADER_FORM << APPBITS_WIDTH | u16::from(appbits.get())
            }
        })
    }
}

/// The first 16 bits of a header extension that is in neither the one-byte
/// header form nor the two-byte header form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnsupportedHeaderForm(ExtensionProfile);

impl UnsupportedHeaderForm {
    /// The first 16 bits that were given.
    pub fn get(self) -> ExtensionProfile {
        self.0
    }
}

impl fmt::Display for UnsupportedHeaderForm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unsupported header form {:#06x}", self.0.get())
    }
}

impl core::error::Error for UnsupportedHeaderForm {}

/// Four bits of a header extension in the two-byte header form, whose meaning
/// an application defines.
///
/// appbits, RFC 8285 §4.3
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Appbits(u8);

impl Appbits {
    /// The four bits, as a number from 0 to 15.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Appbits {
    type Error = AppbitsOutOfRange;

    /// The appbits `bits`, or an error if they do not fit four bits.
    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        // A number fits the appbits field only when every bit above the
        // width of the field is zero.
        if bits >> APPBITS_WIDTH != 0 {
            return Err(AppbitsOutOfRange(bits));
        }
        Ok(Self(bits))
    }
}

/// A number that does not fit the four bits of the appbits field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppbitsOutOfRange(u8);

impl AppbitsOutOfRange {
    /// The number that was given.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for AppbitsOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "out-of-range appbits {}", self.0)
    }
}

impl core::error::Error for AppbitsOutOfRange {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;

    /// RFC 8285 §4.3: "The appbits field is 4 bits that are application
    /// dependent and MAY be defined to be any value or meaning".
    #[test]
    fn appbits_are_0_to_15() {
        assert_eq!(
            [0, 15, 16, 255].map(Appbits::try_from),
            [
                Ok(Appbits(0)),
                Ok(Appbits(15)),
                Err(AppbitsOutOfRange(16)),
                Err(AppbitsOutOfRange(255)),
            ]
        );
    }

    /// RFC 8285 §4.2: the first 16 bits "MUST have the fixed bit pattern
    /// 0xBEDE".
    #[test]
    fn first_16_bits_0xbede_are_the_one_byte_header_form() {
        assert_eq!(
            HeaderForm::try_from(ExtensionProfile::from(0xBEDE)),
            Ok(HeaderForm::OneByte)
        );
    }

    /// RFC 8285 §4.3: the first 12 bits are 0x100 and the last 4 the appbits,
    /// which "MUST be ignored by the receiver" when nothing is signaled for
    /// them, so any appbits are read as they are.
    #[test]
    fn first_12_bits_0x100_are_the_two_byte_header_form_with_any_appbits() {
        assert_eq!(
            [0x1000, 0x1005, 0x100F].map(|bits| HeaderForm::try_from(ExtensionProfile::from(bits))),
            [
                Ok(HeaderForm::TwoByte {
                    appbits: Appbits(0)
                }),
                Ok(HeaderForm::TwoByte {
                    appbits: Appbits(5)
                }),
                Ok(HeaderForm::TwoByte {
                    appbits: Appbits(15)
                }),
            ]
        );
    }

    /// RFC 8285 §4.2 and §4.3: 0xBEDE, and 0x100 followed by the appbits.
    #[test]
    fn header_form_gives_the_first_16_bits_that_indicate_it() {
        let header_forms = [
            HeaderForm::OneByte,
            HeaderForm::TwoByte {
                appbits: Appbits(0),
            },
            HeaderForm::TwoByte {
                appbits: Appbits(5),
            },
            HeaderForm::TwoByte {
                appbits: Appbits(15),
            },
        ];
        assert_eq!(
            header_forms.map(|header_form| {
                let extension_profile = ExtensionProfile::from(header_form);
                (
                    extension_profile.get(),
                    HeaderForm::try_from(extension_profile).unwrap(),
                )
            }),
            [
                (0xBEDE, header_forms[0]),
                (0x1000, header_forms[1]),
                (0x1005, header_forms[2]),
                (0x100F, header_forms[3]),
            ]
        );
    }

    #[test]
    fn other_first_16_bits_are_neither_header_form() {
        let others = [
            0x0000, 0x0FFF, 0x1010, 0x1100, 0xBEDD, 0xBEDF, 0xC0DE, 0xFFFF,
        ];
        assert_eq!(
            others.map(|bits| HeaderForm::try_from(ExtensionProfile::from(bits))),
            others.map(|bits| Err(UnsupportedHeaderForm(ExtensionProfile::from(bits))))
        );
    }

    #[test]
    fn errors_name_the_field_and_the_value() {
        assert_eq!(
            [
                AppbitsOutOfRange(16).to_string(),
                UnsupportedHeaderForm(ExtensionProfile::from(0xC0DE)).to_string(),
                UnsupportedHeaderForm(ExtensionProfile::from(0x0001)).to_string(),
            ],
            [
                "out-of-range appbits 16",
                "unsupported header form 0xc0de",
                "unsupported header form 0x0001",
            ]
        );
    }
}
