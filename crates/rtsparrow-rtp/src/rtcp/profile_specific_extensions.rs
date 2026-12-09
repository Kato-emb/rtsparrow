//! The octets that a profile adds to a sender report or a receiver report.

use core::fmt;

/// The number of octets in a 32-bit word, the unit of profile-specific
/// extensions.
const OCTETS_PER_WORD: usize = 4;

/// The octets that a profile adds after the reception report blocks of a
/// sender report or a receiver report: a whole number of 32-bit words.
///
/// profile-specific extensions, RFC 3550 §6.4.3
///
/// It borrows the octets without interpreting them, and two values are equal
/// when their octets are. A report without profile-specific extensions has
/// none: no octets.
#[doc(alias = "extension section")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProfileSpecificExtensions<'a>(&'a [u8]);

impl<'a> ProfileSpecificExtensions<'a> {
    /// The octets.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Whether there are no octets.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> TryFrom<&'a [u8]> for ProfileSpecificExtensions<'a> {
    type Error = InvalidProfileSpecificExtensionsLength;

    /// The profile-specific extensions `octets`, or an error if their number
    /// is not a multiple of four.
    fn try_from(octets: &'a [u8]) -> Result<Self, Self::Error> {
        let length = octets.len();
        if length % OCTETS_PER_WORD != 0 {
            return Err(InvalidProfileSpecificExtensionsLength(length));
        }
        Ok(Self(octets))
    }
}

impl fmt::Debug for ProfileSpecificExtensions<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileSpecificExtensions")
            .field("len", &self.0.len())
            .finish()
    }
}

/// A number of octets that profile-specific extensions cannot have: it is not
/// a multiple of four.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvalidProfileSpecificExtensionsLength(usize);

impl InvalidProfileSpecificExtensionsLength {
    /// The number of octets that was given.
    pub fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for InvalidProfileSpecificExtensionsLength {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "profile-specific extensions length {} is not a multiple of {OCTETS_PER_WORD}",
            self.0
        )
    }
}

impl core::error::Error for InvalidProfileSpecificExtensionsLength {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::format;
    use alloc::string::ToString;

    #[test]
    fn profile_specific_extensions_are_whole_32_bit_words() {
        let octets = [0xe0; 8];
        for length in [0, 4, 8] {
            let extensions = ProfileSpecificExtensions::try_from(octets.get(..length).unwrap());
            assert_eq!(
                extensions.map(|extensions| (extensions.as_bytes(), extensions.is_empty())),
                Ok((octets.get(..length).unwrap(), length == 0)),
                "{length}"
            );
        }
        for length in [1, 2, 3, 5] {
            let error =
                ProfileSpecificExtensions::try_from(octets.get(..length).unwrap()).unwrap_err();
            assert_eq!(
                (error.get(), error.to_string()),
                (
                    length,
                    format!("profile-specific extensions length {length} is not a multiple of 4")
                )
            );
        }
    }

    #[test]
    fn profile_specific_extensions_are_equal_when_their_octets_are_and_debug_prints_their_length() {
        fn extensions(octets: &[u8]) -> ProfileSpecificExtensions<'_> {
            ProfileSpecificExtensions::try_from(octets).unwrap()
        }
        let octets = [0xe0; 8];
        let copy = octets;
        assert_eq!(extensions(&octets), extensions(&copy));
        assert_ne!(extensions(&octets), extensions(&[0xe1; 8]));
        assert_eq!(
            format!("{:?}", extensions(&octets)),
            "ProfileSpecificExtensions { len: 8 }"
        );
    }
}
