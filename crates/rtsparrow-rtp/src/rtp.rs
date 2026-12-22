//! The RTP data packet (RFC 3550 §5).

/// The payload type: the format of the RTP payload (RFC 3550 §5.1).
///
/// The value is from 0 to 127, except 72 and 73, which are reserved
/// (RFC 3550 §12).
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadType(u8);

impl PayloadType {
    /// Creates a payload type, or returns `None` above 127 and for the reserved
    /// 72 and 73.
    pub const fn new(value: u8) -> Option<Self> {
        match value {
            72 | 73 | 128.. => None,
            _ => Some(Self(value)),
        }
    }

    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The sequence number of an RTP data packet (RFC 3550 §5.1).
///
/// It wraps around to zero after 65535, so sequence numbers have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SequenceNumber(u16);

impl SequenceNumber {
    /// Creates a sequence number from its numeric value.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// The RTP timestamp: the sampling instant of the first octet in the RTP data
/// packet (RFC 3550 §5.1).
///
/// It wraps around to zero after 2^32 - 1, so RTP timestamps have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp(u32);

impl Timestamp {
    /// Creates an RTP timestamp from its numeric value.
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

    #[test]
    fn payload_type_is_seven_bits_without_the_reserved_values() {
        for value in [0, 71, 74, 127] {
            assert_eq!(PayloadType::new(value).map(PayloadType::get), Some(value));
        }
        for value in [72, 73, 128, 255] {
            assert_eq!(PayloadType::new(value), None);
        }
    }

    #[test]
    fn sequence_number_keeps_its_value() {
        assert_eq!(SequenceNumber::new(0).get(), 0);
        assert_eq!(SequenceNumber::new(u16::MAX).get(), u16::MAX);
    }

    #[test]
    fn timestamp_keeps_its_value() {
        assert_eq!(Timestamp::new(0).get(), 0);
        assert_eq!(Timestamp::new(u32::MAX).get(), u32::MAX);
    }
}
