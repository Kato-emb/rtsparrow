//! Wallclock time in the format of the Network Time Protocol (RFC 3550 §4).
//!
//! An NTP timestamp counts seconds from a fixed origin. An RTP timestamp
//! ([`rtp::Timestamp`](crate::rtp::Timestamp)) counts the ticks of a clock from
//! a random offset, at a rate the timestamp does not tell.

use core::time::Duration;

const NANOS_PER_SEC: u64 = 1_000_000_000;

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

    /// The NTP timestamp later by `duration`, which is rounded down to a
    /// multiple of 1/2^32 seconds.
    ///
    /// The result is modulo 2^32 seconds: it wraps around to zero in the year
    /// 2036.
    pub const fn wrapping_add(self, duration: Duration) -> Self {
        let seconds = duration.as_secs() << 32;
        let fraction = ((duration.subsec_nanos() as u64) << 32) / NANOS_PER_SEC;
        Self(self.0.wrapping_add(seconds).wrapping_add(fraction))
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

    /// Creates a length of time from `duration`, rounded down to a multiple of
    /// 1/65536 seconds, or `None` if `duration` is 65536 seconds or more.
    pub const fn from_duration(duration: Duration) -> Option<Self> {
        let seconds = duration.as_secs();
        if seconds > 0xffff {
            return None;
        }
        let fraction = ((duration.subsec_nanos() as u64) << 16) / NANOS_PER_SEC;
        Some(Self((((seconds << 16) | fraction) & 0xffff_ffff) as u32))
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

    #[test]
    fn timestamp_advances_by_a_duration_rounded_down() {
        for ((seconds, fraction), duration, expected) in [
            (
                (0xb44d_b705, 0x2000_0000),
                Duration::from_millis(500),
                (0xb44d_b705, 0xa000_0000),
            ),
            // Adding the seconds and the fractions apart would lose this carry.
            (
                (0xb44d_b705, 0x2000_0000),
                Duration::from_millis(875),
                (0xb44d_b706, 0),
            ),
            ((0xffff_ffff, 0), Duration::from_secs(1), (0, 0)),
            ((0, 0), Duration::from_millis(12_500), (12, 0x8000_0000)),
            ((0, 0), Duration::from_nanos(1), (0, 4)),
            // Rounding to the nearest would give 4,294,967,292.
            (
                (0, 0),
                Duration::from_nanos(999_999_999),
                (0, 4_294_967_291),
            ),
            ((5, 7), Duration::from_secs(1 << 32), (5, 7)),
        ] {
            assert_eq!(
                Timestamp::new(seconds, fraction).wrapping_add(duration),
                Timestamp::new(expected.0, expected.1),
                "({seconds:#x}, {fraction:#x}) + {duration:?}"
            );
        }
    }

    #[test]
    fn compact_duration_is_rounded_down_and_less_than_65536_seconds() {
        for (duration, expected) in [
            // Use RFC 3550 §6.4.1, Figure 2 to avoid repeating a shift error in
            // the expected value.
            (Duration::from_millis(5_250), Some(0x0005_4000)),
            (Duration::ZERO, Some(0)),
            // Rounding to the nearest would give 1.
            (Duration::from_nanos(15_258), Some(0)),
            (Duration::from_nanos(15_259), Some(1)),
            (Duration::new(65_535, 999_999_999), Some(0xffff_ffff)),
            (Duration::from_secs(65_536), None),
            (Duration::MAX, None),
        ] {
            assert_eq!(
                CompactDuration::from_duration(duration),
                expected.map(CompactDuration::new),
                "{duration:?}"
            );
        }
    }
}
