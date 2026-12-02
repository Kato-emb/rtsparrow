//! When a participant transmits its compound RTCP packets: the calculated
//! interval, the transmission timer and its timer reconsideration, and the
//! state they keep (RFC 3550 §6.3).

use core::time::Duration;

use super::config::{LowerLayerHeadersLen, RtcpBandwidth};
use super::random::Xoshiro256PlusPlus;

/// Nanoseconds in a second.
const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;
/// The members from which a participant that leaves holds back its BYE packet
/// by the BYE backoff algorithm (RFC 3550 §6.3.7).
const BYE_BACKOFF_MEMBERS: usize = 50;
/// The minimum interval before the first compound RTCP packet is
/// transmitted, in nanoseconds: 2.5 seconds (RFC 3550 §6.3.1).
const INITIAL_MINIMUM_INTERVAL: u128 = 2_500_000_000;
/// The minimum interval after it, in nanoseconds: 5 seconds.
const MINIMUM_INTERVAL: u128 = 5_000_000_000;
/// What the average compound RTCP packet size is scaled by.
const AVERAGE_SCALE: u64 = 16;
/// The compensation the calculated interval is divided by, e - 3/2 =
/// 1.21828 as RFC 3550 §6.3.1 gives it, as a fraction.
const COMPENSATION_NUMERATOR: u128 = 121_828;
const COMPENSATION_DENOMINATOR: u128 = 100_000;
/// The randomization takes a 32-bit number `r` as the factor
/// `(r + 2^31) / 2^32`, from 0.5 up to 1.5.
const RANDOMIZATION_OFFSET: u128 = 1 << 31;
const RANDOMIZATION_DENOMINATOR: u128 = 1 << 32;
/// The denominators of the randomization and of the compensation, times
/// each other.
const RANDOMIZATION_TIMES_COMPENSATION: u128 = RANDOMIZATION_DENOMINATOR * COMPENSATION_NUMERATOR;

/// The state a participant keeps to transmit its compound RTCP packets while
/// it is a member of the session.
#[derive(Debug, Clone)]
pub(super) struct TransmissionTimer {
    /// The last time an RTCP packet was transmitted: `tp`; the time of
    /// joining before the first.
    last_transmitted: Duration,
    /// The next scheduled transmission time of an RTCP packet: `tn`.
    next_scheduled: Duration,
    /// The average compound RTCP packet size, in octets with the lower-layer
    /// headers, scaled by `AVERAGE_SCALE`: `avg_rtcp_size`.
    scaled_average_compound_rtcp_packet_size: u64,
    /// The estimated number of session members at the time the next
    /// scheduled transmission time was last recomputed: `pmembers`.
    members_at_last_schedule: usize,
    sent: Sent,
    due: Due,
}

/// Whether the participant has sent an RTCP packet: `initial` of RFC 3550
/// §6.3 while it has not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    NotYet,
    AtLeastOnce,
}

/// Whether the transmission timer has found a compound RTCP packet to be
/// transmitted that is not yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    Nothing,
    CompoundRtcpPacket,
}

/// The estimates of the number of participants of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Membership {
    /// The session members, the participant itself counted: `members`.
    pub(super) members: usize,
    /// The senders: `senders`.
    pub(super) senders: usize,
}

impl TransmissionTimer {
    /// The state of a participant that joins at `now`, drawing from `random`,
    /// whose first compound RTCP packet has a packet size of
    /// `first_packet_size` octets (RFC 3550 §6.3.2): the participant is the
    /// only member, and there is no sender.
    pub(super) fn join(
        now: Duration,
        random: &mut Xoshiro256PlusPlus,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        first_packet_size: u64,
    ) -> Self {
        let membership = Membership {
            members: 1,
            senders: 0,
        };
        let scaled_average_compound_rtcp_packet_size =
            first_packet_size.saturating_mul(AVERAGE_SCALE);
        let interval = draw_interval(
            random,
            membership,
            rtcp_bandwidth,
            scaled_average_compound_rtcp_packet_size,
            Sent::NotYet,
        );
        Self {
            last_transmitted: now,
            next_scheduled: now.saturating_add(interval),
            scaled_average_compound_rtcp_packet_size,
            members_at_last_schedule: membership.members,
            sent: Sent::NotYet,
            due: Due::Nothing,
        }
    }

    /// The next scheduled transmission time.
    pub(super) fn next_scheduled(&self) -> Duration {
        self.next_scheduled
    }

    /// The deterministic calculated interval Td, without the randomization
    /// and the compensation (RFC 3550 §6.3.1, step 3).
    pub(super) fn deterministic_interval(
        &self,
        membership: Membership,
        rtcp_bandwidth: Option<RtcpBandwidth>,
    ) -> Duration {
        nanoseconds(deterministic_interval(
            membership,
            rtcp_bandwidth,
            self.scaled_average_compound_rtcp_packet_size,
            self.sent,
        ))
    }

    /// Takes the expiry of the transmission timer at `now`, with
    /// `membership` counted at `now`, and returns the calculated interval T
    /// it draws first from `random` (RFC 3550 §6.3.6).
    ///
    /// A compound RTCP packet becomes due where that interval has passed
    /// since the last transmission; the next transmission is scheduled, with
    /// a second interval drawn where a packet becomes due; and the members
    /// are kept as `pmembers`.
    pub(super) fn expire(
        &mut self,
        now: Duration,
        membership: Membership,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        random: &mut Xoshiro256PlusPlus,
    ) -> Duration {
        let mut draw = |sent| {
            draw_interval(
                random,
                membership,
                rtcp_bandwidth,
                self.scaled_average_compound_rtcp_packet_size,
                sent,
            )
        };
        let interval = draw(self.sent);
        if self.last_transmitted.saturating_add(interval) <= now {
            self.due = Due::CompoundRtcpPacket;
            self.last_transmitted = now;
            let next = draw(self.sent);
            self.next_scheduled = now.saturating_add(next);
        } else {
            self.next_scheduled = self.last_transmitted.saturating_add(interval);
        }
        self.members_at_last_schedule = membership.members;
        interval
    }

    /// Performs reverse reconsideration at `now`, where `members` is below
    /// `pmembers` (RFC 3550 §6.3.4, §6.3.5).
    ///
    /// The next scheduled transmission time and the last transmission time
    /// move toward `now`, their distance from it scaled by `members /
    /// pmembers`, the fraction of a nanosecond dropped; and `members` is
    /// kept as `pmembers`. Where `members` is not below `pmembers`, nothing
    /// changes.
    pub(super) fn perform_reverse_reconsideration(&mut self, now: Duration, members: usize) {
        let previous = self.members_at_last_schedule;
        if members >= previous {
            return;
        }
        self.next_scheduled = scaled_from(now, self.next_scheduled, members, previous);
        self.last_transmitted = scaled_from(now, self.last_transmitted, members, previous);
        self.members_at_last_schedule = members;
    }

    /// Whether a compound RTCP packet is to be transmitted.
    pub(super) fn is_due(&self) -> bool {
        self.due == Due::CompoundRtcpPacket
    }

    /// Whether a compound RTCP packet has been transmitted.
    pub(super) fn has_transmitted(&self) -> bool {
        self.sent == Sent::AtLeastOnce
    }

    /// Takes the compound RTCP packet with a packet size of `packet_size`
    /// octets transmitted (RFC 3550 §6.3.6).
    pub(super) fn transmitted(&mut self, packet_size: u64) {
        self.due = Due::Nothing;
        self.sent = Sent::AtLeastOnce;
        average_in(
            &mut self.scaled_average_compound_rtcp_packet_size,
            packet_size,
        );
    }

    /// Takes a compound RTCP packet with a packet size of `packet_size`
    /// octets received (RFC 3550 §6.3.3).
    pub(super) fn received(&mut self, packet_size: u64) {
        average_in(
            &mut self.scaled_average_compound_rtcp_packet_size,
            packet_size,
        );
    }
}

/// When the BYE packet of a participant that leaves is to be transmitted.
#[derive(Debug, Clone)]
pub(super) enum ByeSchedule {
    /// Now, and since `since`.
    Due { since: Duration },
    /// Once the BYE backoff algorithm lets it.
    BackingOff(ByeBackoff),
}

impl ByeSchedule {
    /// The schedule of the BYE packet of a participant that decides at `now`
    /// to leave a session of `members` members, the participant counted,
    /// with a compound BYE packet that has a packet size of `packet_size`
    /// octets (RFC 3550 §6.3.7).
    ///
    /// With fewer than 50 members, the BYE packet is due at once, and no
    /// random number is drawn. With 50 or more, it is held back by the BYE
    /// backoff algorithm, which draws its first interval from `random`.
    pub(super) fn start(
        now: Duration,
        members: usize,
        random: &mut Xoshiro256PlusPlus,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        packet_size: u64,
    ) -> Self {
        // §6.3.7 leaves 50 members to either rule, and allows the BYE backoff
        // algorithm with any number.
        if members < BYE_BACKOFF_MEMBERS {
            Self::Due { since: now }
        } else {
            Self::BackingOff(ByeBackoff::start(now, random, rtcp_bandwidth, packet_size))
        }
    }

    /// The time the BYE packet is scheduled for; once it is due, the time
    /// from which it is.
    pub(super) fn next_scheduled(&self) -> Duration {
        match self {
            Self::Due { since } => *since,
            Self::BackingOff(backoff) => backoff.next_scheduled,
        }
    }

    /// Whether the BYE packet is to be transmitted.
    pub(super) fn is_due(&self) -> bool {
        matches!(self, Self::Due { .. })
    }

    /// Takes the expiry of the timer at `now`, drawing from `random` where
    /// the BYE packet is held back (RFC 3550 §6.3.6, §6.3.7).
    ///
    /// The BYE packet becomes due where the interval drawn has passed since
    /// the participant decided to leave; otherwise it is scheduled for that
    /// interval after it. Once it is due, nothing changes.
    pub(super) fn expire(
        &mut self,
        now: Duration,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        random: &mut Xoshiro256PlusPlus,
    ) {
        let Self::BackingOff(backoff) = self else {
            return;
        };
        match backoff.expire(now, rtcp_bandwidth, random) {
            ByeExpiry::Due => *self = Self::Due { since: now },
            ByeExpiry::Rescheduled => {}
        }
    }

    /// Takes a compound RTCP packet with a packet size of `packet_size`
    /// octets received, that holds `bye_packets` BYE packets: where the BYE
    /// packet is held back, each counts as a member, and the packet counts in
    /// the average compound RTCP packet size where it holds any. Once the BYE
    /// packet is due, nothing changes.
    pub(super) fn received(&mut self, bye_packets: usize, packet_size: u64) {
        match self {
            Self::Due { .. } => {}
            Self::BackingOff(backoff) => backoff.received(bye_packets, packet_size),
        }
    }
}

/// The state a participant keeps while it holds back its BYE packet so that
/// many participants leaving at once do not flood the session with BYE
/// packets.
///
/// BYE backoff algorithm, RFC 3550 §6.3.7
#[derive(Debug, Clone)]
pub(super) struct ByeBackoff {
    /// The time the participant decided to leave: `tp`.
    last_transmitted: Duration,
    /// The time the BYE packet is scheduled for: `tn`.
    next_scheduled: Duration,
    /// The average compound RTCP packet size of the compound BYE packet and
    /// the BYE packets received, scaled as that of [`TransmissionTimer`]:
    /// `avg_rtcp_size`.
    scaled_average_compound_rtcp_packet_size: u64,
    /// `members` of RFC 3550 §6.3.7, which counts BYE packets instead: the
    /// participant's own, and each received since it decided to leave.
    bye_packets: usize,
}

/// What an expiry of the timer of a BYE packet held back finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ByeExpiry {
    /// The BYE packet is to be transmitted.
    Due,
    /// The BYE packet is scheduled for a later time.
    Rescheduled,
}

impl ByeBackoff {
    /// The state of a participant that decides at `now` to leave, with a
    /// compound BYE packet that has a packet size of `packet_size` octets,
    /// drawing from `random` the interval its BYE packet is scheduled after.
    ///
    /// The participant counts itself as the only member, with no sender, and
    /// as having sent no RTCP packet.
    fn start(
        now: Duration,
        random: &mut Xoshiro256PlusPlus,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        packet_size: u64,
    ) -> Self {
        let bye_packets = 1;
        let scaled_average_compound_rtcp_packet_size = packet_size.saturating_mul(AVERAGE_SCALE);
        let interval = Self::draw_interval(
            random,
            rtcp_bandwidth,
            bye_packets,
            scaled_average_compound_rtcp_packet_size,
        );
        Self {
            last_transmitted: now,
            next_scheduled: now.saturating_add(interval),
            scaled_average_compound_rtcp_packet_size,
            bye_packets,
        }
    }

    /// Takes the expiry of the timer at `now`, drawing the calculated
    /// interval T from `random` (RFC 3550 §6.3.6, §6.3.7).
    ///
    /// The BYE packet becomes due where that interval has passed since the
    /// participant decided to leave; otherwise it is scheduled for that
    /// interval after it.
    fn expire(
        &mut self,
        now: Duration,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        random: &mut Xoshiro256PlusPlus,
    ) -> ByeExpiry {
        let interval = Self::draw_interval(
            random,
            rtcp_bandwidth,
            self.bye_packets,
            self.scaled_average_compound_rtcp_packet_size,
        );
        let next = self.last_transmitted.saturating_add(interval);
        // Due where `next` equals `now` too (§6.3.6, "less than or equal
        // to"): rescheduled instead, the BYE packet would wait for a time
        // that has already come, and the next expiry would draw again.
        if next <= now {
            ByeExpiry::Due
        } else {
            self.next_scheduled = next;
            ByeExpiry::Rescheduled
        }
    }

    /// Takes a compound RTCP packet with a packet size of `packet_size`
    /// octets received, that holds `bye_packets` BYE packets: each counts as
    /// a member, and the packet counts in the average compound RTCP packet
    /// size where it holds any. Nothing changes where it holds none.
    fn received(&mut self, bye_packets: usize, packet_size: u64) {
        if bye_packets == 0 {
            return;
        }
        self.bye_packets = self.bye_packets.saturating_add(bye_packets);
        average_in(
            &mut self.scaled_average_compound_rtcp_packet_size,
            packet_size,
        );
    }

    /// Draws from `random` the calculated interval T of the BYE backoff
    /// algorithm: `bye_packets` counted as the members, no sender, no RTCP
    /// packet sent, and the average compound RTCP packet size
    /// `scaled_average_compound_rtcp_packet_size`, scaled by `AVERAGE_SCALE`.
    fn draw_interval(
        random: &mut Xoshiro256PlusPlus,
        rtcp_bandwidth: Option<RtcpBandwidth>,
        bye_packets: usize,
        scaled_average_compound_rtcp_packet_size: u64,
    ) -> Duration {
        draw_interval(
            random,
            Membership {
                members: bye_packets,
                senders: 0,
            },
            rtcp_bandwidth,
            scaled_average_compound_rtcp_packet_size,
            Sent::NotYet,
        )
    }
}

/// Draws a random sample from `random`, and returns the calculated interval T
/// randomized with it (RFC 3550 §6.3.1).
fn draw_interval(
    random: &mut Xoshiro256PlusPlus,
    membership: Membership,
    rtcp_bandwidth: Option<RtcpBandwidth>,
    scaled_average_compound_rtcp_packet_size: u64,
    sent: Sent,
) -> Duration {
    let random_sample = random.next_u32();
    calculated_interval(
        membership,
        rtcp_bandwidth,
        scaled_average_compound_rtcp_packet_size,
        sent,
        random_sample,
    )
}

/// Updates the average compound RTCP packet size `scaled`, scaled by
/// `AVERAGE_SCALE`, with a packet of `packet_size` octets, as `(1/16) *
/// packet_size + (15/16) * avg_rtcp_size`.
fn average_in(scaled: &mut u64, packet_size: u64) {
    // Scaled by 16, (1/16) * packet_size is packet_size itself. Below
    // 2^59 octets, neither term saturates.
    *scaled = packet_size.saturating_add(scaled.saturating_mul(15) / AVERAGE_SCALE);
}

/// The time whose distance from `now` is that of `time` times `members /
/// previous`, on the same side of `now`, the fraction of a nanosecond dropped.
fn scaled_from(now: Duration, time: Duration, members: usize, previous: usize) -> Duration {
    let scaled = |distance: Duration| {
        // Multiplied before it is divided, so that only the last fraction of
        // a nanosecond is dropped. `previous` is above `members`, so above 0.
        nanoseconds(
            distance
                .as_nanos()
                .saturating_mul(u128::try_from(members).unwrap_or(u128::MAX))
                .checked_div(u128::try_from(previous).unwrap_or(u128::MAX))
                .unwrap_or_default(),
        )
    };
    if time >= now {
        now.saturating_add(scaled(time.saturating_sub(now)))
    } else {
        now.saturating_sub(scaled(now.saturating_sub(time)))
    }
}

/// The duration of `nanoseconds`, saturating where it does not fit.
fn nanoseconds(nanoseconds: u128) -> Duration {
    let seconds = u64::try_from(nanoseconds / NANOSECONDS_PER_SECOND).unwrap_or(u64::MAX);
    let subsecond = u32::try_from(nanoseconds % NANOSECONDS_PER_SECOND).unwrap_or_default();
    Duration::new(seconds, subsecond)
}

/// The size of a compound RTCP packet of `len` octets under lower-layer
/// headers of `lower_layer_headers_len` (RFC 3550 §6.3).
pub(super) fn packet_size(len: usize, lower_layer_headers_len: LowerLayerHeadersLen) -> u64 {
    u64::try_from(len)
        .unwrap_or(u64::MAX)
        .saturating_add(u64::from(lower_layer_headers_len.get()))
}

/// The calculated interval T of RFC 3550 §6.3.1, randomized by the factor
/// `(random + 2^31) / 2^32`, with each fraction of a nanosecond dropped.
fn calculated_interval(
    membership: Membership,
    rtcp_bandwidth: Option<RtcpBandwidth>,
    scaled_average_compound_rtcp_packet_size: u64,
    sent: Sent,
    random: u32,
) -> Duration {
    let deterministic = deterministic_interval(
        membership,
        rtcp_bandwidth,
        scaled_average_compound_rtcp_packet_size,
        sent,
    );
    // Capped at 2^64 nanoseconds, the deterministic interval times the
    // randomization (below 2^33) and the denominator of the compensation
    // (below 2^17) stays below 2^128.
    let deterministic = deterministic.min(u128::from(u64::MAX));
    let interval = deterministic
        .saturating_mul(u128::from(random).saturating_add(RANDOMIZATION_OFFSET))
        .saturating_mul(COMPENSATION_DENOMINATOR)
        / RANDOMIZATION_TIMES_COMPENSATION;
    nanoseconds(interval)
}

/// The deterministic calculated interval Td of RFC 3550 §6.3.1, in
/// nanoseconds, with the fraction of a nanosecond dropped.
fn deterministic_interval(
    membership: Membership,
    rtcp_bandwidth: Option<RtcpBandwidth>,
    scaled_average_compound_rtcp_packet_size: u64,
    sent: Sent,
) -> u128 {
    let minimum = match sent {
        Sent::NotYet => INITIAL_MINIMUM_INTERVAL,
        Sent::AtLeastOnce => MINIMUM_INTERVAL,
    };
    match rtcp_bandwidth {
        None => minimum,
        Some(rtcp_bandwidth) => {
            let Membership { members, senders } = membership;
            // The members counted (`n`) and the fraction of the RTCP
            // bandwidth: 75 % to the receivers while the senders are at most
            // 25 % of the members, the participant not being a sender; the
            // whole otherwise.
            let (counted, numerator, denominator) = if senders.saturating_mul(4) <= members {
                (members.saturating_sub(senders), 4, 3)
            } else {
                (members, 1, 1)
            };
            // n * C, C = avg_rtcp_size / (fraction * rtcp_bw), in
            // nanoseconds. Each factor of the product is below 2^64 and the
            // product below 2^128 while n * avg_rtcp_size is below 2^61, far
            // above a session table and a datagram; past that it saturates,
            // and so does the interval.
            let n_times_c = u128::try_from(counted)
                .unwrap_or(u128::MAX)
                .saturating_mul(u128::from(scaled_average_compound_rtcp_packet_size))
                .saturating_mul(NANOSECONDS_PER_SECOND)
                .saturating_mul(numerator)
                // The RTCP bandwidth is above 0, so the divisor is.
                .checked_div(
                    u128::from(rtcp_bandwidth.get())
                        .saturating_mul(denominator)
                        .saturating_mul(u128::from(AVERAGE_SCALE)),
                )
                .unwrap_or_default();
            minimum.max(n_times_c)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// The inputs of a calculated interval, and the interval the code of
    /// RFC 3550 Appendix A.7 computed from them, in picoseconds, rounded; see
    /// tests/fixtures/rfc3550-appendix-a/README.md.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct A7Interval {
        members: usize,
        senders: usize,
        rtcp_bandwidth: u32,
        scaled_average_compound_rtcp_packet_size: u64,
        sent: Sent,
        random: u32,
        picoseconds: u128,
    }

    const A7_INTERVALS: [A7Interval; 8] = [
        A7Interval::new(1, 0, 500, 1216, Sent::NotYet, 0, 1_026_036_707_489),
        A7Interval::new(
            2,
            1,
            500,
            1216,
            Sent::AtLeastOnce,
            4_294_967_295,
            6_156_220_243_980,
        ),
        A7Interval::new(
            100,
            2,
            500,
            1607,
            Sent::AtLeastOnce,
            2_147_483_648,
            21_544_855_588_754,
        ),
        A7Interval::new(100, 30, 1000, 1300, Sent::NotYet, 12345, 3_334_638_468_695),
        A7Interval::new(
            4,
            1,
            50,
            1600,
            Sent::AtLeastOnce,
            3_735_928_559,
            8_995_230_331_529,
        ),
        A7Interval::new(5, 2, 50, 1600, Sent::AtLeastOnce, 1, 4_104_146_831_868),
        A7Interval::new(
            64,
            64,
            u32::MAX,
            1_049_328,
            Sent::AtLeastOnce,
            2_147_483_647,
            4_104_146_829_001,
        ),
        A7Interval::new(
            1,
            0,
            u32::MAX,
            1216,
            Sent::NotYet,
            u32::MAX,
            3_078_110_121_990,
        ),
    ];

    impl A7Interval {
        const fn new(
            members: usize,
            senders: usize,
            rtcp_bandwidth: u32,
            scaled_average_compound_rtcp_packet_size: u64,
            sent: Sent,
            random: u32,
            picoseconds: u128,
        ) -> Self {
            Self {
                members,
                senders,
                rtcp_bandwidth,
                scaled_average_compound_rtcp_packet_size,
                sent,
                random,
                picoseconds,
            }
        }

        /// The calculated interval from the same inputs, with an RTCP
        /// bandwidth where `with_rtcp_bandwidth`, in picoseconds.
        fn calculated(&self, with_rtcp_bandwidth: bool) -> u128 {
            let interval = calculated_interval(
                Membership {
                    members: self.members,
                    senders: self.senders,
                },
                with_rtcp_bandwidth.then(|| RtcpBandwidth::try_from(self.rtcp_bandwidth).unwrap()),
                self.scaled_average_compound_rtcp_packet_size,
                self.sent,
                self.random,
            );
            interval.as_nanos().checked_mul(1000).unwrap()
        }
    }

    /// Whether `calculated` is what an exact computation gives of the
    /// `rounded` value the code computed in `double`, with the fractions of a
    /// nanosecond dropped: the deterministic interval loses less than a
    /// nanosecond, which the randomization and the compensation scale by less
    /// than 1.5 / 1.21828, and the interval less than one more, so less than
    /// 2232 picoseconds in all; the rounding of the code to a picosecond
    /// adds one each way.
    fn drops_only_fractions(calculated: u128, rounded: u128) -> bool {
        calculated <= rounded.checked_add(1).unwrap()
            && rounded < calculated.checked_add(2233).unwrap()
    }

    #[test]
    fn the_calculated_interval_is_that_of_the_code_of_appendix_a7_less_the_fractions_dropped() {
        let not_matching: Vec<_> = A7_INTERVALS
            .iter()
            .filter(|interval| {
                !drops_only_fractions(interval.calculated(true), interval.picoseconds)
            })
            .collect();
        assert_eq!(not_matching, Vec::<&A7Interval>::new());
    }

    #[test]
    fn without_an_rtcp_bandwidth_the_interval_is_that_of_a_bandwidth_too_large_to_matter() {
        // The last two intervals have an n * C far below the minimum interval.
        let [.., first, second] = A7_INTERVALS;
        assert_eq!(
            [first, second].map(|interval| interval.calculated(false)),
            [first, second].map(|interval| interval.calculated(true))
        );
    }

    #[test]
    fn the_average_compound_rtcp_packet_size_takes_a_sixteenth_of_each_packet_sent_or_received() {
        // RFC 3550 §6.3.3 and §6.3.6 from 68 octets: 108 received gives
        // 108/16 + 15 * 68/16 = 70.5; 68 sent then gives 68/16 + 15 *
        // 70.5/16 = 70.34375, 1125.5 sixteenths, of which 1125 are kept.
        // Octets of compound RTCP packets under UDP over IPv4, 28 more each.
        let packet_size = |len| packet_size(len, LowerLayerHeadersLen::UDP_IPV4);
        let mut timer = TransmissionTimer::join(
            Duration::ZERO,
            &mut Xoshiro256PlusPlus::from_seed([1; 32]),
            None,
            packet_size(40),
        );
        let mut averages = vec![timer.scaled_average_compound_rtcp_packet_size];
        timer.received(packet_size(80));
        averages.push(timer.scaled_average_compound_rtcp_packet_size);
        timer.transmitted(packet_size(40));
        averages.push(timer.scaled_average_compound_rtcp_packet_size);
        assert_eq!(averages, [1088, 1128, 1125]);
    }

    /// The state before a BYE of a member that is not a sender, at the
    /// current time `tc`, and the members after it, pmembers, the next
    /// scheduled transmission time `tn` and the last transmission time `tp`
    /// that `OnReceive` of the code of RFC 3550 Appendix A.7 left; see
    /// tests/fixtures/rfc3550-appendix-a/README.md. The times before are in
    /// nanoseconds, and those the code left in picoseconds, rounded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct A7Goodbye {
        /// The members, the one that leaves counted.
        members: usize,
        /// `pmembers`.
        members_at_last_schedule: usize,
        current_time: u64,
        next_scheduled: u64,
        last_transmitted: u64,
        expected_members_at_last_schedule: usize,
        expected_next_scheduled: u128,
        expected_last_transmitted: u128,
    }

    const A7_GOODBYES: [A7Goodbye; 6] = [
        A7Goodbye::new(
            [3, 3],
            [10_000_000_000, 13_000_000_000, 7_000_000_000],
            2,
            [12_000_000_000_000, 8_000_000_000_000],
        ),
        A7Goodbye::new(
            [5, 7],
            [10_000_000_001, 12_345_678_901, 4_444_444_443],
            4,
            [11_340_387_943_857, 6_825_396_825_000],
        ),
        A7Goodbye::new(
            [2, 2],
            [1_000_000_000, 1_000_000_000, 0],
            1,
            [1_000_000_000_000, 500_000_000_000],
        ),
        A7Goodbye::new(
            [4, 3],
            [10_000_000_000, 13_000_000_000, 7_000_000_000],
            3,
            [13_000_000_000_000, 7_000_000_000_000],
        ),
        A7Goodbye::new(
            [3, 3],
            [20_000_000_000, 19_000_000_000, 15_000_000_000],
            2,
            [19_333_333_333_333, 16_666_666_666_667],
        ),
        A7Goodbye::new(
            [100, 150],
            [1_000_000_000_000, 1_500_000_000_007, 900_000_000_003],
            99,
            [1_330_000_000_004_620, 934_000_000_001_980],
        ),
    ];

    impl A7Goodbye {
        const fn new(
            [members, members_at_last_schedule]: [usize; 2],
            [current_time, next_scheduled, last_transmitted]: [u64; 3],
            expected_members_at_last_schedule: usize,
            [expected_next_scheduled, expected_last_transmitted]: [u128; 2],
        ) -> Self {
            Self {
                members,
                members_at_last_schedule,
                current_time,
                next_scheduled,
                last_transmitted,
                expected_members_at_last_schedule,
                expected_next_scheduled,
                expected_last_transmitted,
            }
        }

        /// Whether the session, from the same state, with the member gone,
        /// leaves the same pmembers, and times that the code computed in
        /// `double` with only a fraction of a nanosecond dropped toward the
        /// current time: on the same side of it, or at it; at most as far from
        /// it, and less than a nanosecond nearer; the rounding of the code to
        /// a picosecond adds one each way.
        fn matches(&self) -> bool {
            let mut transmission = TransmissionTimer::join(
                Duration::ZERO,
                &mut Xoshiro256PlusPlus::from_seed([1; 32]),
                None,
                packet_size(40, LowerLayerHeadersLen::UDP_IPV4),
            );
            transmission.next_scheduled = Duration::from_nanos(self.next_scheduled);
            transmission.last_transmitted = Duration::from_nanos(self.last_transmitted);
            transmission.members_at_last_schedule = self.members_at_last_schedule;
            let current_time = Duration::from_nanos(self.current_time);
            transmission.perform_reverse_reconsideration(
                current_time,
                self.members.checked_sub(1).unwrap(),
            );
            let picoseconds =
                |nanoseconds: u128| i128::try_from(nanoseconds.checked_mul(1000).unwrap()).unwrap();
            let current_time = picoseconds(current_time.as_nanos());
            let offset = |picoseconds: i128| picoseconds.checked_sub(current_time).unwrap();
            let drops_a_fraction = |time: Duration, expected: u128| {
                let found = offset(picoseconds(time.as_nanos()));
                let expected = offset(i128::try_from(expected).unwrap());
                (found == 0 || found.signum() == expected.signum())
                    && found.unsigned_abs() <= expected.unsigned_abs().checked_add(1).unwrap()
                    && expected.unsigned_abs() < found.unsigned_abs().checked_add(1001).unwrap()
            };
            transmission.members_at_last_schedule == self.expected_members_at_last_schedule
                && drops_a_fraction(transmission.next_scheduled, self.expected_next_scheduled)
                && drops_a_fraction(
                    transmission.last_transmitted,
                    self.expected_last_transmitted,
                )
        }
    }

    /// A participant that decides to leave, with the BYE backoff algorithm,
    /// and what the code of RFC 3550 Appendix A.7 computed of it: the
    /// interval its BYE packet is first scheduled after, the members and the
    /// average compound RTCP packet size, scaled by 16, after `OnReceive` has
    /// taken a BYE packet of each size received, and what `OnExpire` found at
    /// `late` after that schedule; see tests/fixtures/rfc3550-appendix-a/README.md.
    /// The intervals and times the code computed are in picoseconds, rounded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct A7Bye {
        rtcp_bandwidth: u32,
        packet_size: u64,
        current_time: Duration,
        /// The octet the 32 octets of the seed of the random numbers repeat.
        seed: u8,
        late: Duration,
        received: &'static [u64],
        expected_interval: u128,
        expected_bye_packets: usize,
        expected_scaled_average_compound_rtcp_packet_size: u64,
        /// The time the BYE packet is rescheduled for; `None` where it is due.
        expected_rescheduled: Option<u128>,
    }

    const SIXTY_BYE_PACKETS: [u64; 60] = [104; 60];

    const A7_BYES: [A7Bye; 7] = [
        A7Bye {
            rtcp_bandwidth: 500,
            packet_size: 104,
            current_time: Duration::from_secs(10),
            seed: 1,
            late: Duration::from_secs(0),
            received: &[],
            expected_interval: 1_042_131_400_936,
            expected_bye_packets: 1,
            expected_scaled_average_compound_rtcp_packet_size: 1664,
            expected_rescheduled: Some(12_064_144_434_825),
        },
        A7Bye {
            rtcp_bandwidth: 500,
            packet_size: 104,
            current_time: Duration::from_secs(10),
            seed: 2,
            late: Duration::from_secs(0),
            received: &[],
            expected_interval: 1_058_226_094_383,
            expected_bye_packets: 1,
            expected_scaled_average_compound_rtcp_packet_size: 1664,
            expected_rescheduled: None,
        },
        A7Bye {
            rtcp_bandwidth: 50,
            packet_size: 104,
            current_time: Duration::from_secs(10),
            seed: 1,
            late: Duration::from_secs(0),
            received: &[120, 137],
            expected_interval: 1_156_071_100_772,
            expected_bye_packets: 3,
            expected_scaled_average_compound_rtcp_packet_size: 1712,
            expected_rescheduled: Some(17_067_630_544_840),
        },
        A7Bye {
            rtcp_bandwidth: 50,
            packet_size: 104,
            current_time: Duration::from_secs(10),
            seed: 2,
            late: Duration::from_secs(0),
            received: &SIXTY_BYE_PACKETS,
            expected_interval: 1_173_925_480_703,
            expected_bye_packets: 61,
            expected_scaled_average_compound_rtcp_packet_size: 1664,
            expected_rescheduled: Some(81_064_895_734_977),
        },
        A7Bye {
            rtcp_bandwidth: 50,
            packet_size: 104,
            current_time: Duration::from_secs(10),
            seed: 2,
            late: Duration::from_secs(200),
            received: &SIXTY_BYE_PACKETS,
            expected_interval: 1_173_925_480_703,
            expected_bye_packets: 61,
            expected_scaled_average_compound_rtcp_packet_size: 1664,
            expected_rescheduled: None,
        },
        A7Bye {
            rtcp_bandwidth: u32::MAX,
            packet_size: 104,
            current_time: Duration::from_secs(10),
            seed: 1,
            late: Duration::from_secs(0),
            received: &[104; 5],
            expected_interval: 1_042_131_400_936,
            expected_bye_packets: 6,
            expected_scaled_average_compound_rtcp_packet_size: 1664,
            expected_rescheduled: Some(12_064_144_434_825),
        },
        A7Bye {
            rtcp_bandwidth: 1000,
            packet_size: 360,
            current_time: Duration::from_secs(100),
            seed: 3,
            late: Duration::from_secs(3),
            received: &[360; 10],
            expected_interval: 1_074_320_787_830,
            expected_bye_packets: 11,
            expected_scaled_average_compound_rtcp_packet_size: 5760,
            expected_rescheduled: Some(104_410_461_035_190),
        },
    ];

    impl A7Bye {
        /// Whether the session, from the same decision to leave and the same
        /// BYE packets, each received in a compound packet of its own, draws
        /// the same intervals less the fractions dropped, counts the same
        /// members and the same average, and finds the BYE packet due or
        /// rescheduled for the same time.
        fn matches(&self) -> bool {
            let mut random = Xoshiro256PlusPlus::from_seed([self.seed; 32]);
            let rtcp_bandwidth = Some(RtcpBandwidth::try_from(self.rtcp_bandwidth).unwrap());
            let mut backoff = ByeBackoff::start(
                self.current_time,
                &mut random,
                rtcp_bandwidth,
                self.packet_size,
            );
            let picoseconds = |time: Duration| time.as_nanos().checked_mul(1000).unwrap();
            let first = picoseconds(
                backoff
                    .next_scheduled
                    .checked_sub(self.current_time)
                    .unwrap(),
            );
            for &packet_size in self.received {
                backoff.received(1, packet_size);
            }
            let counted = (
                backoff.bye_packets,
                backoff.scaled_average_compound_rtcp_packet_size,
            );
            let expiry = backoff.next_scheduled.checked_add(self.late).unwrap();
            let outcome = backoff.expire(expiry, rtcp_bandwidth, &mut random);
            let rescheduled = match (outcome, self.expected_rescheduled) {
                (ByeExpiry::Due, None) => true,
                (ByeExpiry::Rescheduled, Some(expected)) => {
                    let decided = picoseconds(self.current_time);
                    drops_only_fractions(
                        picoseconds(backoff.next_scheduled)
                            .checked_sub(decided)
                            .unwrap(),
                        expected.checked_sub(decided).unwrap(),
                    )
                }
                (ByeExpiry::Due, Some(_)) | (ByeExpiry::Rescheduled, None) => false,
            };
            drops_only_fractions(first, self.expected_interval)
                && counted
                    == (
                        self.expected_bye_packets,
                        self.expected_scaled_average_compound_rtcp_packet_size,
                    )
                && rescheduled
        }
    }

    #[test]
    fn a_bye_packet_whose_interval_ends_at_the_expiry_is_due() {
        // RFC 3550 §6.3.6: "If tp + T is less than or equal to tc". The
        // expiry draws the next number of the generator, which a copy of it
        // draws first.
        let decided = Duration::from_secs(10);
        let mut random = Xoshiro256PlusPlus::from_seed([1; 32]);
        let mut backoff = ByeBackoff::start(decided, &mut random, None, 104);
        let interval = ByeBackoff::draw_interval(
            &mut random.clone(),
            None,
            backoff.bye_packets,
            backoff.scaled_average_compound_rtcp_packet_size,
        );
        let expiry = decided.checked_add(interval).unwrap();
        assert_eq!(backoff.expire(expiry, None, &mut random), ByeExpiry::Due);
    }

    #[test]
    fn the_bye_backoff_algorithm_schedules_the_bye_packet_as_the_code_of_appendix_a7_less_the_fractions_dropped()
     {
        let not_matching: Vec<_> = A7_BYES.iter().filter(|bye| !bye.matches()).collect();
        assert_eq!(not_matching, Vec::<&A7Bye>::new());
    }

    #[test]
    fn reverse_reconsideration_moves_the_times_as_the_code_of_appendix_a7_less_the_fractions_dropped()
     {
        let not_matching: Vec<_> = A7_GOODBYES
            .iter()
            .filter(|goodbye| !goodbye.matches())
            .collect();
        assert_eq!(not_matching, Vec::<&A7Goodbye>::new());
    }
}
