//! The RTCP transmission interval (RFC 3550 §6.3.1).

use core::time::Duration;

use super::RtcpBandwidth;

const NANOS_PER_SEC: u128 = 1_000_000_000;

const BITS_PER_OCTET: u128 = 8;

/// The constant Tmin of a participant that has not yet sent an RTCP packet.
const INITIAL_MINIMUM_INTERVAL: Duration = Duration::from_millis(2_500);

/// The constant Tmin of a participant that has sent an RTCP packet.
const MINIMUM_INTERVAL: Duration = Duration::from_secs(5);

/// The random number is a fraction in units of 2^-32.
const RANDOM_FRACTION_BITS: u32 = 32;

/// 0.5 in units of 2^-32.
const ONE_HALF: u128 = 1 << 31;

/// e-3/2 in units of 10^-9.
///
/// RFC 3550 §6.3.1 writes "e-3/2=1.21828". The further digits match the
/// nanoseconds of a [`Duration`].
const COMPENSATION: u128 = 1_218_281_828;

/// The deterministic calculated interval Td (RFC 3550 §6.3.1, steps 1 to 3).
///
/// `members` and `senders` include the participant itself. `avg_rtcp_size` is in
/// octets and includes the headers of the lower-layer protocols (RFC 3550 §6.3).
/// `we_sent` is true if the participant is a sender. `initial` is true if the
/// participant has not yet sent an RTCP packet.
///
/// The result is at least the constant Tmin: 2.5 seconds if `initial` is true,
/// else 5 seconds.
///
/// The result is rounded down to a nanosecond, and is [`Duration::MAX`] if it
/// does not fit in a [`Duration`].
pub(crate) fn deterministic_calculated_interval(
    members: u32,
    senders: u32,
    rtcp_bw: RtcpBandwidth,
    we_sent: bool,
    avg_rtcp_size: u32,
    initial: bool,
) -> Duration {
    let s = u128::from(rtcp_bw.senders);
    let r = u128::from(rtcp_bw.receivers);
    let total = s.saturating_add(r);
    // Not a division to get the fraction S/(S+R): it would be rounded, and both can be zero.
    let senders_exceed_share =
        u128::from(senders).saturating_mul(total) > u128::from(members).saturating_mul(s);
    // Not an infinite interval for a receiver without bandwidth: no member would ever time out,
    // and a source that comes back from another address would be taken for a collision forever.
    let (n, bandwidth) = if senders_exceed_share || !rtcp_bw.has_share(we_sent) {
        (members, total)
    } else if we_sent {
        (senders, s)
    } else {
        (members.saturating_sub(senders), r)
    };

    let nanos = u128::from(n)
        .saturating_mul(u128::from(avg_rtcp_size))
        .saturating_mul(BITS_PER_OCTET.saturating_mul(NANOS_PER_SEC))
        .checked_div(bandwidth)
        // Not `Duration::MAX`: members still have to time out when nobody has bandwidth.
        .unwrap_or(0);

    let minimum = if initial {
        INITIAL_MINIMUM_INTERVAL
    } else {
        MINIMUM_INTERVAL
    };
    minimum.max(duration_from_nanos(nanos))
}

/// The calculated interval T for the deterministic calculated interval
/// `deterministic` (RFC 3550 §6.3.1, steps 4 and 5).
///
/// `random` is assumed to be uniformly distributed over all the values of
/// `u32`.
///
/// Steps 4 and 5 each round down to a nanosecond, so the result can be
/// 1 nanosecond less than the exact value rounded down once. It is
/// [`Duration::MAX`] if it does not fit in a [`Duration`].
pub(crate) fn calculated_interval(deterministic: Duration, random: u32) -> Duration {
    let factor = ONE_HALF.saturating_add(u128::from(random));
    // Not a multiplication by 10^9 before the shift: that would overflow `u128`
    // for a long interval.
    let randomized = deterministic.as_nanos().saturating_mul(factor) >> RANDOM_FRACTION_BITS;
    duration_from_nanos(randomized.saturating_mul(NANOS_PER_SEC) / COMPENSATION)
}

/// The duration of `nanos` nanoseconds, or [`Duration::MAX`] if it does not
/// fit.
///
/// The inputs are counted from received packets, so a value out of range must
/// not panic.
fn duration_from_nanos(nanos: u128) -> Duration {
    // Not `Duration::from_nanos_u128`: Rust 1.85 does not have it, and it panics
    // on a value that does not fit.
    let (Ok(seconds), Ok(subsec_nanos)) = (
        u64::try_from(nanos / NANOS_PER_SEC),
        u32::try_from(nanos % NANOS_PER_SEC),
    ) else {
        return Duration::MAX;
    };
    Duration::new(seconds, subsec_nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_calculated_interval_shares_the_bandwidth() {
        let rtcp_bw = RtcpBandwidth {
            senders: 8_000,
            receivers: 24_000,
        };
        for (members, senders, we_sent, initial, expected) in [
            (1, 0, false, true, Duration::from_millis(2_500)),
            (1, 0, false, false, Duration::from_secs(5)),
            // 990 * 100 / 3,000.
            (1_000, 10, false, false, Duration::from_secs(33)),
            // 10 * 100 / 1,000 is 1 second, less than Tmin.
            (1_000, 10, true, false, Duration::from_secs(5)),
            // Treating senders and receivers together would give 25 seconds.
            (1_000, 249, true, false, Duration::from_millis(24_900)),
            (1_000, 249, false, false, Duration::new(25, 33_333_333)),
            (1_000, 250, true, false, Duration::from_secs(25)),
            (1_000, 250, false, false, Duration::from_secs(25)),
            // Treating them apart would give 25.1 and 24.966666666 seconds.
            (1_000, 251, true, false, Duration::from_secs(25)),
            (1_000, 251, false, false, Duration::from_secs(25)),
        ] {
            assert_eq!(
                deterministic_calculated_interval(members, senders, rtcp_bw, we_sent, 100, initial),
                expected,
                "members {members}, senders {senders}, we_sent {we_sent}, initial {initial}"
            );
        }
    }

    /// The senders have a tenth of the bandwidth, so the limit is 10 of 100 members.
    #[test]
    fn senders_share_their_bandwidth_up_to_their_proportion_of_the_sum() {
        let rtcp_bw = RtcpBandwidth {
            senders: 1_000,
            receivers: 9_000,
        };
        for (senders, we_sent, expected) in [
            // 9 * 800 / 1,000 and 91 * 800 / 9,000.
            (9, true, Duration::from_millis(7_200)),
            (9, false, Duration::new(8, 88_888_888)),
            (10, true, Duration::from_secs(8)),
            (10, false, Duration::from_secs(8)),
            // Treating them apart would give 8.8 and 7.911111111 seconds.
            (11, true, Duration::from_secs(8)),
            (11, false, Duration::from_secs(8)),
        ] {
            assert_eq!(
                deterministic_calculated_interval(100, senders, rtcp_bw, we_sent, 100, false),
                expected,
                "senders {senders}, we_sent {we_sent}"
            );
        }
    }

    #[test]
    fn a_bandwidth_can_be_zero() {
        let shared = Duration::from_secs(80);
        for (in_senders, in_receivers, senders, we_sent, expected) in [
            // 10 * 800 / 1,000.
            (1_000, 0, 10, true, Duration::from_secs(8)),
            (1_000, 0, 100, true, shared),
            // All 100 members share the 1,000.
            (1_000, 0, 0, false, shared),
            (1_000, 0, 10, false, shared),
            (0, 1_000, 0, false, shared),
            (0, 1_000, 1, true, shared),
            (0, 1_000, 1, false, shared),
            (0, 0, 0, false, Duration::from_secs(5)),
            (0, 0, 1, true, Duration::from_secs(5)),
        ] {
            let rtcp_bw = RtcpBandwidth {
                senders: in_senders,
                receivers: in_receivers,
            };
            assert_eq!(
                deterministic_calculated_interval(100, senders, rtcp_bw, we_sent, 100, false),
                expected,
                "{rtcp_bw:?}, senders {senders}, we_sent {we_sent}"
            );
        }
    }

    /// With 2^32 - 1 members and as many octets, (2^32 - 1)^2 * 8 bits are 2^67 but for one part
    /// in 2^31.
    #[test]
    fn the_largest_bandwidths_do_not_overflow() {
        for (in_senders, in_receivers, senders, we_sent, expected) in [
            // 2^67 / 2^64, which is the sum: all members are senders.
            (u64::MAX, 1, u32::MAX, false, Duration::new(7, 999_999_996)),
            // 2^67 / 2^65 is less than Tmin.
            (u64::MAX, u64::MAX, u32::MAX, true, Duration::from_secs(5)),
        ] {
            let rtcp_bw = RtcpBandwidth {
                senders: in_senders,
                receivers: in_receivers,
            };
            let interval = deterministic_calculated_interval(
                u32::MAX,
                senders,
                rtcp_bw,
                we_sent,
                u32::MAX,
                false,
            );
            assert_eq!(interval, expected, "{rtcp_bw:?}, senders {senders}");
        }
    }

    #[test]
    fn deterministic_calculated_interval_is_rounded_down() {
        // 100 * 100 * 4 / (3 * 7).
        assert_eq!(
            deterministic_calculated_interval(
                107,
                7,
                RtcpBandwidth {
                    senders: 14,
                    receivers: 42,
                },
                false,
                100,
                false
            ),
            Duration::new(1_904, 761_904_761)
        );
    }

    #[test]
    fn deterministic_calculated_interval_saturates() {
        let rtcp_bw = RtcpBandwidth {
            senders: 2,
            receivers: 6,
        };
        assert_eq!(
            deterministic_calculated_interval(u32::MAX, 0, rtcp_bw, false, u32::MAX, false),
            Duration::MAX
        );
    }

    #[test]
    fn deterministic_calculated_interval_is_never_below_the_minimum() {
        let rtcp_bw = RtcpBandwidth {
            senders: 8_000,
            receivers: 24_000,
        };
        for (members, senders, we_sent) in [(0, 0, true), (1, 2, false)] {
            assert_eq!(
                deterministic_calculated_interval(members, senders, rtcp_bw, we_sent, 100, false),
                Duration::from_secs(5),
                "members {members}, senders {senders}, we_sent {we_sent}"
            );
        }
    }

    #[test]
    fn calculated_interval_is_randomized_and_compensated() {
        for (deterministic, random, expected) in [
            (Duration::from_secs(5), 0, Duration::new(2, 52_070_335)),
            // Rounding down only once would give 2.052070341 seconds.
            (Duration::from_secs(5), 6, Duration::new(2, 52_070_340)),
            (
                Duration::from_secs(5),
                1 << 31,
                Duration::new(4, 104_140_671),
            ),
            (
                Duration::from_secs(5),
                u32::MAX,
                Duration::new(6, 156_211_006),
            ),
            (
                Duration::from_secs(33),
                0x1234_5678,
                Duration::new(15, 469_874_235),
            ),
            (Duration::ZERO, u32::MAX, Duration::ZERO),
            (Duration::MAX, u32::MAX, Duration::MAX),
        ] {
            assert_eq!(
                calculated_interval(deterministic, random),
                expected,
                "{deterministic:?}, {random:#x}"
            );
        }
    }

    /// Appendix A.7 of RFC 3550 calculated these. The README next to the file
    /// describes a line.
    const APPENDIX_A7: &str = include_str!("../../tests/fixtures/appendix_a/interval.txt");

    /// The two results differ for two reasons:
    ///
    /// - The constant e-3/2 is 2.71828 - 1.5 in Appendix A.7 and 1.218281828 in
    ///   this crate, which makes the intervals of this crate shorter by 1.5 parts
    ///   in 10^6. Both are the "e-3/2=1.21828" of RFC 3550 §6.3.1, with more or
    ///   fewer digits. The test converts the result of Appendix A.7 to the
    ///   constant of this crate. A wider tolerance would hide other mistakes.
    /// - This crate rounds down to a nanosecond three times: Td, its product with
    ///   the random number, and the quotient. The first two are then divided by
    ///   e-3/2, and the first is multiplied by up to 1.5, so the result is less by
    ///   up to 1.23 + 0.82 + 1 = 3.05 nanoseconds. Appendix A.7 calculates in
    ///   `double`, whose error grows with the interval. The tolerance is
    ///   4 nanoseconds, or 10^-12 of the interval if that is more.
    ///
    /// The intervals of Appendix A.7 have 12 decimals, so without the point they are in
    /// picoseconds.
    #[test]
    fn calculated_interval_agrees_with_appendix_a7() {
        const PICOS_PER_NANO: u128 = 1_000;

        for line in APPENDIX_A7.lines() {
            let mut fields = line.split(' ');
            let mut next = || fields.next().unwrap();
            let members = next().parse().unwrap();
            let senders = next().parse().unwrap();
            let octets_per_second: u64 = next().parse().unwrap();
            let rtcp_bw = RtcpBandwidth {
                senders: octets_per_second.saturating_mul(2),
                receivers: octets_per_second.saturating_mul(6),
            };
            let we_sent = next() == "1";
            let avg_rtcp_size = next().parse().unwrap();
            let initial = next() == "1";
            let random = next().parse().unwrap();
            // Not an `f64`, whose arithmetic a lint denies.
            let appendix_a7: u128 = next().replace('.', "").parse().unwrap();

            let deterministic = deterministic_calculated_interval(
                members,
                senders,
                rtcp_bw,
                we_sent,
                avg_rtcp_size,
                initial,
            );
            let interval = calculated_interval(deterministic, random);

            // Not `COMPENSATION`: a mistake in it would then change both sides.
            let expected = appendix_a7.saturating_mul(1_218_280_000) / 1_218_281_828;
            let tolerance = (4 * PICOS_PER_NANO).max(expected / 1_000_000_000_000);
            let difference = interval
                .as_nanos()
                .saturating_mul(PICOS_PER_NANO)
                .abs_diff(expected);
            assert!(
                difference <= tolerance,
                "{line}: {interval:?} differs by {difference} ps, more than {tolerance} ps"
            );
        }
        assert_eq!(APPENDIX_A7.lines().count(), 1_020);
    }
}
