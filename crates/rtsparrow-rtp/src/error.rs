//! The error of the wire format.

use core::fmt;

/// Why octets or a value were rejected as the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The CSRC list is not a whole number of 32-bit identifiers.
    IncompleteCsrcIdentifier,
    /// The CSRC list has more than 15 identifiers.
    TooManyCsrcIdentifiers,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IncompleteCsrcIdentifier => {
                "the CSRC list is not a whole number of 32-bit identifiers"
            }
            Self::TooManyCsrcIdentifiers => "the CSRC list has more than 15 identifiers",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::format;

    use super::*;

    #[test]
    fn display_names_the_broken_rule() {
        assert_eq!(
            format!("{}", Error::IncompleteCsrcIdentifier),
            "the CSRC list is not a whole number of 32-bit identifiers"
        );
        assert_eq!(
            format!("{}", Error::TooManyCsrcIdentifiers),
            "the CSRC list has more than 15 identifiers"
        );
    }
}
