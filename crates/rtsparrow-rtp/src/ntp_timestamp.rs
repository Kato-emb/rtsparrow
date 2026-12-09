use core::time::Duration;

/// The 64 bits of the NTP timestamp of 0h UTC on 1 January 1970.
///
/// RFC 5905 §6, Figure 4
const UNIX_EPOCH: u64 = 2_208_988_800 << 32;

const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

/// A wallclock time: seconds since 0h UTC on 1 January 1900, as a 64-bit
/// unsigned fixed-point number.
///
/// NTP timestamp, RFC 3550 §4
///
/// The integer part wraps around to zero in 2036: only the difference between
/// two timestamps has a meaning, and timestamps have no order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtpTimestamp(u64);

impl NtpTimestamp {
    /// The 64 bits of the timestamp, the integer part in the first 32 and the
    /// fractional part in the last 32.
    pub fn get(self) -> u64 {
        self.0
    }

    /// The whole seconds, in the first 32 bits.
    pub fn integer_part(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// The fraction of a second, in units of 2^-32 seconds, in the last 32
    /// bits.
    pub fn fractional_part(self) -> u32 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the last 32 bits are the fractional part"
        )]
        let fractional_part = self.0 as u32;
        fractional_part
    }

    /// The NTP timestamp of the integer part `integer_part` and the fractional
    /// part `fractional_part`.
    pub fn from_parts(integer_part: u32, fractional_part: u32) -> Self {
        Self((u64::from(integer_part) << 32) | u64::from(fractional_part))
    }

    /// The middle 32 bits: the low 16 bits of the integer part and the high 16
    /// bits of the fractional part.
    pub fn to_compact(self) -> CompactNtpTimestamp {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the middle 32 bits are kept, the high 16 dropped"
        )]
        let middle = (self.0 >> 16) as u32;
        CompactNtpTimestamp(middle)
    }

    /// The wallclock time `since_unix_epoch` after 0h UTC on 1 January 1970.
    ///
    /// The integer part wraps around modulo 2^32 seconds, so a time from 2036
    /// on maps to a small integer part. The fractional part is rounded down to
    /// a multiple of 2^-32 seconds.
    pub fn from_unix(since_unix_epoch: Duration) -> Self {
        Self(Self::relative(since_unix_epoch).0.wrapping_add(UNIX_EPOCH))
    }

    /// A relative NTP timestamp: `since_reference` after the instant from
    /// which a system-specific clock, such as the system uptime, counts.
    ///
    /// relative NTP timestamp, RFC 3550 §6.4.1
    ///
    /// The integer part is the seconds of `since_reference` modulo 2^32. The
    /// fractional part is rounded down to a multiple of 2^-32 seconds.
    pub fn relative(since_reference: Duration) -> Self {
        let integer_part = since_reference.as_secs() << 32;
        let fractional_part =
            (u64::from(since_reference.subsec_nanos()) << 32) / NANOSECONDS_PER_SECOND;
        Self(integer_part | fractional_part)
    }
}

impl From<u64> for NtpTimestamp {
    /// The timestamp whose 64 bits are `bits`.
    fn from(bits: u64) -> Self {
        Self(bits)
    }
}

#[cfg(feature = "std")]
impl From<std::time::SystemTime> for NtpTimestamp {
    /// The wallclock time `time`, before 1970 too.
    ///
    /// The integer part wraps around modulo 2^32 seconds, so a time before 1900
    /// or from 2036 on maps to it as well. The fractional part is rounded down
    /// to a multiple of 2^-32 seconds, toward the earlier time.
    fn from(time: std::time::SystemTime) -> Self {
        match time.duration_since(std::time::SystemTime::UNIX_EPOCH) {
            Ok(since_unix_epoch) => Self::from_unix(since_unix_epoch),
            Err(error) => {
                let before_unix_epoch = error.duration();
                let fractional_part = (u64::from(before_unix_epoch.subsec_nanos()) << 32)
                    .div_ceil(NANOSECONDS_PER_SECOND);
                let distance = (before_unix_epoch.as_secs() << 32).wrapping_add(fractional_part);
                Self(UNIX_EPOCH.wrapping_sub(distance))
            }
        }
    }
}

/// The middle 32 bits of an NTP timestamp: the low 16 bits of its integer
/// part and the high 16 bits of its fractional part.
///
/// RFC 3550 §4
///
/// It does not hold the high 16 bits of the integer part, and does not convert
/// back to an [`NtpTimestamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompactNtpTimestamp(u32);

impl CompactNtpTimestamp {
    /// The middle 32 bits that are `bits`.
    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for CompactNtpTimestamp {
    /// The middle 32 bits that are `bits`.
    fn from(bits: u32) -> Self {
        Self::new(bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rows of RFC 5905 §6, Figure 4: the date, its Modified Julian Day, and
    /// the seconds of its NTP timestamp. The table gives the date by its MJD,
    /// from which the seconds since 1 January 1970 (MJD 40,587) follow.
    const FIGURE_4: [(&str, i64, u32); 6] = [
        ("31 Dec 1899", 15_019, 4_294_880_896),
        ("1 Jan 1900", 15_020, 0),
        ("1 Jan 1970", 40_587, 2_208_988_800),
        ("1 Jan 1972", 41_317, 2_272_060_800),
        ("31 Dec 1999", 51_543, 3_155_587_200),
        ("8 Feb 2036", 64_731, 63_104),
    ];

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the days of Figure 4 are far from overflowing an i64 of seconds"
    )]
    fn seconds_since_unix_epoch(modified_julian_day: i64) -> i64 {
        (modified_julian_day - 40_587) * 86_400
    }

    fn whole_seconds(integer_part: u32) -> NtpTimestamp {
        NtpTimestamp::from(u64::from(integer_part) << 32)
    }

    #[test]
    fn from_unix_maps_dates_to_the_seconds_of_rfc_5905() {
        for (date, modified_julian_day, seconds) in FIGURE_4 {
            let Ok(since_unix_epoch) = u64::try_from(seconds_since_unix_epoch(modified_julian_day))
            else {
                continue;
            };
            assert_eq!(
                NtpTimestamp::from_unix(Duration::from_secs(since_unix_epoch)),
                whole_seconds(seconds),
                "{date}"
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn a_system_time_maps_to_the_seconds_of_rfc_5905_before_1970_and_after_2036() {
        use std::time::SystemTime;

        for (date, modified_julian_day, seconds) in FIGURE_4 {
            let since_unix_epoch = seconds_since_unix_epoch(modified_julian_day);
            let distance = Duration::from_secs(since_unix_epoch.unsigned_abs());
            let time = if since_unix_epoch < 0 {
                SystemTime::UNIX_EPOCH.checked_sub(distance)
            } else {
                SystemTime::UNIX_EPOCH.checked_add(distance)
            };
            assert_eq!(
                NtpTimestamp::from(time.unwrap()),
                whole_seconds(seconds),
                "{date}"
            );
        }
    }

    // A fractional part counts 2^-32 seconds: half a second is 2^31 of them, a
    // quarter 2^30, and 1 ns is 4.294967296 of them, rounded down to 4.
    #[test]
    fn the_fractional_part_counts_units_of_2_to_the_minus_32_seconds_rounded_down() {
        let cases = [
            (500_000_000, 1 << 31),
            (250_000_000, 1 << 30),
            (1, 4),
            (0, 0),
        ];
        for (nanoseconds, fractional_part) in cases {
            let since_unix_epoch = Duration::new(0, nanoseconds);
            assert_eq!(
                NtpTimestamp::from_unix(since_unix_epoch),
                NtpTimestamp::from((2_208_988_800 << 32) | fractional_part),
                "{nanoseconds} ns",
            );
            assert_eq!(
                NtpTimestamp::relative(since_unix_epoch),
                NtpTimestamp::from(fractional_part),
                "{nanoseconds} ns"
            );
        }
    }

    // 100 ns before 1970 is 2,208,988,799 s and 999,999,900 ns after 1900:
    // 4,294,966,866.50... units of 2^-32 seconds, rounded down. A step of
    // 100 ns is the finest a `SystemTime` on Windows holds.
    #[cfg(feature = "std")]
    #[test]
    fn a_system_time_before_1970_rounds_its_fraction_down_to_the_earlier_time() {
        let time = std::time::SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_nanos(100))
            .unwrap();
        assert_eq!(
            NtpTimestamp::from(time),
            NtpTimestamp::from((2_208_988_799 << 32) | 4_294_966_866)
        );
    }

    #[test]
    fn a_relative_timestamp_counts_the_seconds_from_the_reference_modulo_2_to_the_32() {
        assert_eq!(
            NtpTimestamp::relative(Duration::from_secs(5)),
            whole_seconds(5)
        );
        assert_eq!(
            NtpTimestamp::relative(Duration::new((1 << 32) + 5, 500_000_000)),
            NtpTimestamp::from((5 << 32) | (1 << 31))
        );
    }

    // The NTP timestamps of the sender reports FFmpeg wrote, in
    // fixtures/ffmpeg/rtcp; the README there tells how the two parts were
    // read.
    #[test]
    fn the_parts_are_the_first_and_last_32_bits_and_build_the_timestamp() {
        let cases = [
            (0xeeb8_0d92_d8d4_fdf3, 4_005_039_506, 3_637_837_299),
            (0xeeb8_0d97_d999_9999, 4_005_039_511, 3_650_722_201),
            (0xeeb8_0d9c_f851_eb85, 4_005_039_516, 4_166_118_277),
            (0xeeb8_0d9e_8189_374b, 4_005_039_518, 2_173_253_451),
        ];
        for (bits, integer_part, fractional_part) in cases {
            let timestamp = NtpTimestamp::from(bits);
            assert_eq!(
                (
                    timestamp.integer_part(),
                    timestamp.fractional_part(),
                    NtpTimestamp::from_parts(integer_part, fractional_part)
                ),
                (integer_part, fractional_part, timestamp)
            );
        }
    }

    // The last SR timestamp aiortc keeps for the same NTP timestamps; the
    // README in fixtures/aiortc tells how it was taken.
    #[test]
    fn to_compact_keeps_the_middle_32_bits() {
        let cases = [
            (0xeeb8_0d92_d8d4_fdf3, 0x0d92_d8d4),
            (0xeeb8_0d97_d999_9999, 0x0d97_d999),
            (0xeeb8_0d9c_f851_eb85, 0x0d9c_f851),
            (0xeeb8_0d9e_8189_374b, 0x0d9e_8189),
            (0x0123_4567_89ab_cdef, 0x4567_89ab),
            (0xffff_0000_0000_ffff, 0x0000_0000),
            (0x0000_ffff_ffff_0000, 0xffff_ffff),
        ];
        for (bits, middle) in cases {
            assert_eq!(
                NtpTimestamp::from(bits).to_compact(),
                CompactNtpTimestamp::from(middle),
                "{bits:#018x}"
            );
        }
    }
}
