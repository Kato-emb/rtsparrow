//! The synchronization source (SSRC) identifier.

/// The identifier of a synchronization source, or of a contributing source in
/// the CSRC list (RFC 3550 §5.1).
///
/// The order is that of the numeric values and has no meaning in the protocol.
#[doc(alias = "SSRC")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SsrcIdentifier(u32);

impl SsrcIdentifier {
    /// Creates an identifier from its numeric value.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "alloc")]
    #[test]
    fn fails_on_purpose() {
        assert_eq!(SsrcIdentifier::new(0).get(), 1);
    }

    #[test]
    fn ssrc_identifier_keeps_its_value() {
        assert_eq!(SsrcIdentifier::new(0).get(), 0);
        assert_eq!(SsrcIdentifier::new(u32::MAX).get(), u32::MAX);
    }
}
