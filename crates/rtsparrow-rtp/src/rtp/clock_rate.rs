use core::time::Duration;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// The clock rate of an RTP timestamp, in ticks per second (RFC 3550 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClockRate(u32);

impl ClockRate {
    /// Creates a clock rate from its value in hertz.
    pub const fn new(hertz: u32) -> Self {
        Self(hertz)
    }

    /// The value in hertz.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The number of ticks in `duration`, rounded down, modulo 2^32.
    ///
    /// It is zero if the clock rate is zero.
    pub const fn ticks(self, duration: Duration) -> u32 {
        let rate = self.0 as u64;
        // Not the whole seconds: their product with the clock rate can overflow
        // a `u64`. The high bits do not change the result modulo 2^32.
        let from_secs = (duration.as_secs() & 0xffff_ffff).wrapping_mul(rate);
        let from_nanos = (duration.subsec_nanos() as u64).wrapping_mul(rate) / NANOS_PER_SEC;
        (from_secs.wrapping_add(from_nanos) & 0xffff_ffff) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_rate_keeps_its_value() {
        for hertz in [0, 90_000, u32::MAX] {
            assert_eq!(ClockRate::new(hertz).get(), hertz);
        }
    }

    #[test]
    fn ticks_are_rounded_down_modulo_2_to_the_32() {
        for (hertz, duration, expected) in [
            (90_000, Duration::from_secs(1), 90_000),
            (90_000, Duration::from_millis(1), 90),
            // Just under one tick: rounding to the nearest would give 1.
            (90_000, Duration::from_nanos(11_111), 0),
            (90_000, Duration::from_nanos(11_112), 1),
            // More than 2^32 ticks: saturating would give `u32::MAX`.
            (90_000, Duration::from_secs(47_722), 12_704),
            (90_000, Duration::ZERO, 0),
            (8_000, Duration::from_nanos(124_999), 0),
            (8_000, Duration::from_micros(125), 1),
            (0, Duration::MAX, 0),
            // The whole seconds times the clock rate overflow a `u64`: a
            // saturating product would give wrong low 32 bits.
            (u32::MAX, Duration::MAX, 4_294_967_291),
        ] {
            assert_eq!(
                ClockRate::new(hertz).ticks(duration),
                expected,
                "{hertz} Hz, {duration:?}"
            );
        }
    }
}
