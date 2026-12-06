/// The 32-bit number that identifies a synchronization source within an RTP
/// session.
///
/// SSRC identifier, RFC 3550 §3
///
/// A CSRC identifier is the SSRC identifier of a contributing source, and has
/// this type too.
#[doc(alias = "SSRC")]
#[doc(alias = "CSRC identifier")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SsrcIdentifier(u32);

impl SsrcIdentifier {
    /// The SSRC identifier whose 32 bits are `bits`.
    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for SsrcIdentifier {
    /// The SSRC identifier whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self::new(bits)
    }
}
