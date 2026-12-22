//! Wallclock time in the format of the Network Time Protocol (RFC 3550 §4).
//!
//! An NTP timestamp counts seconds from a fixed origin. An RTP timestamp
//! ([`rtp::Timestamp`](crate::rtp::Timestamp)) counts the ticks of a clock from
//! a random offset, at a rate the timestamp does not tell.

/// The NTP timestamp: wallclock time in seconds relative to 0h UTC on
/// 1 January 1900 (RFC 3550 §4).
///
/// It is a 64-bit unsigned fixed-point number, with the integer part in the
/// first 32 bits and the fractional part in the last 32 bits.
///
/// It wraps around to zero in the year 2036, so NTP timestamps have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Creates an NTP timestamp from its integer part, in seconds, and its
    /// fractional part, in units of 1/2^32 seconds.
    pub const fn new(seconds: u32, fraction: u32) -> Self {
        Self(((seconds as u64) << 32) | fraction as u64)
    }

    /// The integer part, in seconds.
    pub const fn seconds(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// The fractional part, in units of 1/2^32 seconds.
    pub const fn fraction(self) -> u32 {
        (self.0 & 0xffff_ffff) as u32
    }

    /// The middle 32 bits.
    pub const fn compact(self) -> CompactTimestamp {
        CompactTimestamp(((self.0 >> 16) & 0xffff_ffff) as u32)
    }
}

/// The middle 32 bits of an NTP timestamp: the low 16 bits of the integer part
/// and the high 16 bits of the fractional part (RFC 3550 §4).
///
/// It is in units of 1/65536 seconds and wraps around to zero after 65536
/// seconds, so compact timestamps have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompactTimestamp(u32);

impl CompactTimestamp {
    /// Creates a compact timestamp from its numeric value.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A length of time in units of 1/65536 seconds, the unit of
/// [`CompactTimestamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompactDuration(u32);

impl CompactDuration {
    /// Creates a length of time from its numeric value.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The numeric value, in units of 1/65536 seconds.
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_keeps_its_seconds_and_fraction() {
        for (seconds, fraction) in [
            (0, 0),
            (u32::MAX, u32::MAX),
            (u32::MAX, 0),
            (0, u32::MAX),
            (0x0123_4567, 0x89ab_cdef),
        ] {
            let timestamp = Timestamp::new(seconds, fraction);
            assert_eq!(timestamp.seconds(), seconds);
            assert_eq!(timestamp.fraction(), fraction);
        }
    }

    #[test]
    fn compact_is_the_middle_32_bits() {
        for (seconds, fraction, compact) in [
            // Use RFC 3550 §6.4.1, Figure 2 to avoid repeating a shift error in
            // the expected value.
            (0xb44d_b705, 0x2000_0000, 0xb705_2000),
            (0x0001_0000, 0x0000_ffff, 0),
            (0x0000_ffff, 0xffff_0000, 0xffff_ffff),
        ] {
            assert_eq!(
                Timestamp::new(seconds, fraction).compact(),
                CompactTimestamp::new(compact)
            );
        }
    }

    #[test]
    fn compact_timestamp_keeps_its_value() {
        assert_eq!(CompactTimestamp::new(0).get(), 0);
        assert_eq!(CompactTimestamp::new(u32::MAX).get(), u32::MAX);
    }

    #[test]
    fn compact_duration_keeps_its_value() {
        assert_eq!(CompactDuration::new(0).get(), 0);
        assert_eq!(CompactDuration::new(u32::MAX).get(), u32::MAX);
    }
}
