//! The tests of RFC 3158 §2.4 and §5: an instrument drives one participant from the outside,
//! and looks only at the RTCP packets that it transmits and at their times.
//!
//! RFC 3158 is Informational. It gives a way to test and limits to test against, not
//! requirements.
//!
//! The parameters of its formulas:
//!
//! - S, the size of each RTCP packet: 128 octets with the headers of UDP and IPv4, its 1,024
//!   bits.
//! - B, the RTCP bandwidth: in octets per second here, in bits per second there.
//! - Fr = 3/4 and Fs = 1/4, the shares of the receivers and of the senders.
//! - e - 1.5, which makes up for timer reconsideration.
//!
//! §2.4.7 is not here, because this crate has no reduced minimum interval, and neither is §6,
//! because the application chooses the SSRC identifier.

use super::*;

/// For limits that an interval cannot pass, whatever the random numbers are.
const SEEDS: u64 = 20;

/// For limits on many intervals together.
const SEEDS_FOR_STATISTICS: u64 = 4;

/// `numerator` / `denominator` seconds.
pub(super) fn seconds(numerator: u64, denominator: u32) -> Duration {
    Duration::from_secs(numerator)
        .checked_div(denominator)
        .unwrap()
}

pub(super) fn times(duration: Duration, factor: u32) -> Duration {
    duration.checked_mul(factor).unwrap()
}

/// `deterministic` / (2 (e - 1.5)): the shortest interval with that deterministic interval.
/// The longest is 3 times as long.
pub(super) fn shortest(deterministic: Duration) -> Duration {
    // Not 1.21828, the constant of RFC 3550 §6.3.1: with fewer digits than the participant
    // uses, the limit would be about 80 microseconds too high for an interval of 51 seconds.
    let nanos = deterministic.as_nanos().saturating_mul(1_000_000_000) / (2 * 1_218_281_828);
    Duration::from_nanos(nanos.try_into().unwrap())
}

#[track_caller]
pub(super) fn assert_within(seed: u64, value: Duration, least: Duration, most: Duration) {
    assert!(
        (least..=most).contains(&value),
        "seed {seed}: {value:?} is not from {least:?} to {most:?}"
    );
}

/// Whether `octets` are a receiver report without blocks and the CNAME of the participant,
/// both with `ssrc`, and then, if `goodbye`, a BYE packet with `ssrc`.
pub(super) fn is_report(octets: &[u8], ssrc: SsrcIdentifier, goodbye: bool) -> bool {
    let compound = rtcp::CompoundPacket::from_bytes(octets).unwrap();
    let mut packets = compound.iter();
    let report = rtcp::ReceiverReport::try_from(packets.next().unwrap()).unwrap();
    let description = rtcp::SourceDescription::try_from(packets.next().unwrap()).unwrap();
    let mut chunks = description.chunks.iter();
    let chunk = chunks.next().unwrap();
    let cname = rtcp::SdesItem {
        item_type: rtcp::SdesItemType::CANONICAL_NAME,
        text: &OWN_CNAME,
    };
    let left = packets.next().map(|packet| {
        let goodbye = rtcp::Goodbye::try_from(packet).unwrap();
        goodbye.sources.iter().eq([ssrc])
    });
    report.ssrc == ssrc
        && report.report_blocks.iter().next().is_none()
        && chunk.ssrc == ssrc
        && chunk.items.iter().eq([cname])
        && chunks.next().is_none()
        && left == goodbye.then_some(true)
        && packets.next().is_none()
}

/// RFC 3158 §2.4.1. A receiver alone with B = 6,250, 5% of 1 Mbit/s, so that the minimum
/// interval of 5 seconds applies. Of its intervals,
///
/// - the shortest is 2 to 2.5 seconds,
/// - the longest is 5.5 to 7 seconds,
/// - the average is 4.5 to 5.5 seconds, and
/// - fewer are from x to x + 0.5 seconds than from x + 0.5 to x + 1 second.
///
/// Two things differ from RFC 3158:
///
/// - It has at least 20 minutes, which is 240 intervals. That is too few: the shortest of
///   them is more than 2.5 seconds for one seed in five. Here there are 2,000.
/// - It has any x. No interval is longer than 1.5 * 5 / (e - 1.5) = 6.16 seconds, so the
///   second range is cut short from x = 5.16 on. Here x is 1.5, 2, 2.5 and so on up to 5.
///   The test counts the intervals in each half second from 1.5 to 6 seconds.
#[test]
fn intervals_of_a_receiver_alone() {
    const COUNT: u32 = 2_000;

    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut instrument = Instrument::new(seed, 6_250);
        instrument.next_rtcp().unwrap();
        let intervals: Vec<_> = (0..COUNT).map(|_| instrument.interval()).collect();

        let shortest = *intervals.iter().min().unwrap();
        let longest = *intervals.iter().max().unwrap();
        let average = intervals.iter().sum::<Duration>().checked_div(COUNT);
        let millis = Duration::from_millis;
        assert_within(seed, shortest, millis(2_000), millis(2_500));
        assert_within(seed, longest, millis(5_500), millis(7_000));
        assert_within(seed, average.unwrap(), millis(4_500), millis(5_500));

        let counts: Vec<_> = (3..12)
            .map(|half_seconds| {
                let within = |interval: &&Duration| interval.as_millis() / 500 == half_seconds;
                intervals.iter().filter(within).count()
            })
            .collect();
        assert!(counts.is_sorted_by(|a, b| a < b), "seed {seed}: {counts:?}");
    }
}

/// The time from the first RTCP packet of the participant to the second, with 100 receiver
/// reports of other sources right after the first.
fn interval_after_a_step_join(mut instrument: Instrument) -> Duration {
    instrument.next_rtcp().unwrap();
    instrument.send_rtcp(receiver_report);
    instrument.interval()
}

/// RFC 3158 §2.4.2. 100 receivers join right after the first RTCP packet of a receiver, with
/// B = 119 (950 bit/s). The second one comes after T to 3 T, where T is
/// 101 S / (B Fr (e - 1.5) 2) = 59.4 seconds.
#[test]
fn step_join_of_a_receiver() {
    let least = shortest(seconds(101 * 128 * 4, 119 * 3));
    for seed in 0..SEEDS {
        let interval = interval_after_a_step_join(Instrument::new(seed, 119));
        assert_within(seed, interval, least, times(least, 3));
    }
}

/// RFC 3158 §2.4.2, for a participant that sends an RTP packet every second. The second RTCP
/// packet comes after at least T = S / (B Fs (e - 1.5) 2).
///
/// With B = 119, as RFC 3158 has it, T is 1.77 seconds. That is less than the shortest
/// interval that the minimum of 5 seconds allows, 2.05 seconds, so the share of the senders
/// makes no difference. This adds B = 21, for which T is 10.0 seconds, and the limit of 3 T,
/// which RFC 3158 has only for a receiver.
#[test]
fn step_join_of_a_sender() {
    for seed in 0..SEEDS {
        let interval = interval_after_a_step_join(Instrument::with_sender(seed, 119));
        let least = shortest(seconds(128 * 4, 119));
        assert_within(seed, interval, least, Duration::MAX);

        let interval = interval_after_a_step_join(Instrument::with_sender(seed, 21));
        let least = shortest(seconds(128 * 4, 21));
        assert_within(seed, interval, least, times(least, 3));
    }
}

/// Checks that the average interval of the participant is within 5% of `expected`, while 100
/// other sources, the first `senders` of them senders, send their packets again after each of
/// its RTCP packets.
///
/// RFC 3158 has at least 100 intervals. Their average is outside the 5% for one seed in a
/// hundred, so here there are 200.
#[track_caller]
fn assert_steady_state(seed: u64, mut instrument: Instrument, senders: u8, expected: Duration) {
    const COUNT: u16 = 200;

    instrument.next_rtcp().unwrap();
    let start = instrument.now;
    for sequence_number in 0..COUNT {
        instrument.send_rtcp(|ssrc| {
            if ssrc.get() <= senders.into() {
                sender_report(ssrc)
            } else {
                receiver_report(ssrc)
            }
        });
        instrument.send_rtp(senders, sequence_number);
        instrument.next_rtcp().unwrap();
    }
    let average = instrument
        .now
        .saturating_duration_since(start)
        .checked_div(COUNT.into())
        .unwrap();
    let twentieth = expected.checked_div(20).unwrap();
    assert_within(seed, average, times(twentieth, 19), times(twentieth, 21));
}

/// RFC 3158 §2.4.3. A receiver among 50 senders and 50 receivers, with B = 425 (3.4 kb/s).
/// The senders are more than a quarter, so all share B: the average interval is within 5% of
/// 101 S / B = 30.4 seconds.
#[test]
fn steady_state_with_many_senders() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let instrument = Instrument::new(seed, 425);
        assert_steady_state(seed, instrument, 50, seconds(101 * 128, 425));
    }
}

/// RFC 3158 §2.4.3. A sender among 10 senders and 90 receivers, with B = 188 (1.5 kb/s). The
/// 11 senders have a quarter of B for themselves: the average interval is within 5% of
/// 11 S / (B Fs) = 30.0 seconds.
#[test]
fn steady_state_of_a_sender_among_few() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let instrument = Instrument::with_sender(seed, 188);
        assert_steady_state(seed, instrument, 10, seconds(11 * 128 * 4, 188));
    }
}

/// RFC 3158 §2.4.4, the first test. 100 receivers join after the first RTCP packet of a
/// receiver and leave after the second, with B = 21 (168 bit/s). The third comes at most
/// 3 S / (B Fr (e - 1.5) 2) = 10.0 seconds after the second. Without reverse reconsideration,
/// it would be about 100 times as long.
#[test]
fn reverse_reconsideration_when_all_others_leave() {
    let most = times(shortest(seconds(128 * 4, 21 * 3)), 3);
    for seed in 0..SEEDS {
        let mut instrument = Instrument::new(seed, 21);
        instrument.next_rtcp().unwrap();
        instrument.send_rtcp(receiver_report);
        instrument.next_rtcp().unwrap();
        instrument.send_rtcp(goodbye);
        assert_within(seed, instrument.interval(), Duration::ZERO, most);
    }
}

/// RFC 3158 §2.4.4, the second test. 100 receivers join and leave right after the first RTCP
/// packet of a receiver, with B = 125,000 (1 Mb/s). The second comes after
/// 2.5 / (e - 1.5) = 2.05 to 7.5 / (e - 1.5) = 6.16 seconds.
///
/// RFC 3158 means this for pmembers: a participant that brings the next packet forward for
/// every BYE packet, not only when members is less than pmembers, would transmit at once.
/// It does not show that here. Timer reconsideration calculates the interval again when the
/// early time comes, and the packet is within the limits after all.
#[test]
fn interval_when_others_join_and_leave_at_once() {
    let least = shortest(Duration::from_secs(5));
    for seed in 0..SEEDS {
        let mut instrument = Instrument::new(seed, 125_000);
        instrument.next_rtcp().unwrap();
        instrument.send_rtcp(receiver_report);
        instrument.send_rtcp(goodbye);
        assert_within(seed, instrument.interval(), least, times(least, 3));
    }
}

/// RFC 3158 §2.4.5. 100 receivers join after the first RTCP packet of a receiver, which leaves
/// after the second, with B = 138 (1.1 kb/s). They then send a BYE packet each, and a receiver
/// report each, which does not count any more. The BYE packet of the participant comes T to
/// 3 T after it left, where T is 101 S / (B Fr (e - 1.5) 2) = 51.3 seconds.
///
/// RFC 3158 has 100 S / (2 (e - 1.5) B) = 38.1 seconds. Two things differ:
///
/// - Its formula leaves out Fr, though the text after it says what Fr is. RFC 3550 §6.3.7
///   sets senders to 0 and `we_sent` to false for the BYE packet, so the share is that of the
///   receivers (RFC 3550 §6.3.1).
/// - members starts at 1 and counts the 100 BYE packets (RFC 3550 §6.3.7), which is 101.
///
/// RFC 3158 also allows that the BYE packet never comes, but this crate always transmits it.
#[test]
fn bye_reconsideration() {
    let least = shortest(seconds(101 * 128 * 4, 138 * 3));
    for seed in 0..SEEDS {
        let mut instrument = Instrument::new(seed, 138);
        instrument.next_rtcp().unwrap();
        instrument.send_rtcp(receiver_report);
        instrument.next_rtcp().unwrap();
        instrument.participant.leave(instrument.now);
        instrument.send_rtcp(goodbye);
        instrument.send_rtcp(receiver_report);

        let (interval, octets) = instrument.next_rtcp().unwrap();
        assert_within(seed, interval, least, times(least, 3));
        assert!(is_report(&octets, OWN_SSRC, true), "seed {seed}");
        assert_eq!(instrument.next_rtcp(), None, "seed {seed}");
    }
}

/// RFC 3158 §2.4.6. 100 receivers send one receiver report each after the first RTCP packet
/// of a receiver, with B = 238 (1.9 kbps), and nothing after that.
///
/// - The intervals are at first at least 101 S / (2 (e - 1.5) B Fr) = 29.7 seconds.
/// - That ends at most 7 * 101 S / (B Fr) = 507 seconds after the reports.
/// - The intervals are then at least 2.5 / (e - 1.5) = 2.05 seconds.
///
/// This adds two limits. The long intervals end at least 5 * 101 S / (B Fr) = 362 seconds
/// after the reports, because a member times out after 5 intervals (RFC 3550 §6.3.5):
/// RFC 3158 has no limit against timing out too early. The intervals after that are at most
/// 7.5 / (e - 1.5) = 6.16 seconds, which is how the test tells them from the long ones.
#[test]
fn silent_members_time_out() {
    let deterministic = seconds(101 * 128 * 4, 238 * 3);
    let least_after = shortest(Duration::from_secs(5));
    let most_after = times(least_after, 3);
    for seed in 0..SEEDS {
        let mut instrument = Instrument::new(seed, 238);
        instrument.next_rtcp().unwrap();
        instrument.send_rtcp(receiver_report);

        let reports = instrument.now;
        let mut end = Duration::ZERO;
        let mut interval = instrument.interval();
        while interval > most_after {
            assert_within(seed, interval, shortest(deterministic), Duration::MAX);
            end = instrument.now.saturating_duration_since(reports);
            assert_within(seed, end, Duration::ZERO, times(deterministic, 7));
            interval = instrument.interval();
        }
        assert_within(seed, end, times(deterministic, 5), times(deterministic, 7));
        for _ in 0..100 {
            assert_within(seed, interval, least_after, most_after);
            interval = instrument.interval();
        }
    }
}

/// RFC 3158 §5. After the first RTCP packet of a receiver, another source sends a receiver
/// report with the same SSRC identifier and another CNAME. Within a minute, the participant
/// transmits a BYE packet with the old identifier and its CNAME, and then a receiver report
/// with a new identifier and the same CNAME.
///
/// B is 6,250, as for §2.4.1: RFC 3158 has no value here. This crate does not compare the
/// CNAME. It takes the packet for a collision because of its source transport address.
#[test]
fn collision_of_the_ssrc_identifier() {
    let new_ssrc = SsrcIdentifier::new(2_000);
    for seed in 0..SEEDS {
        let mut instrument = Instrument::new(seed, 6_250);
        let (_, octets) = instrument.next_rtcp().unwrap();
        assert!(is_report(&octets, OWN_SSRC, false), "seed {seed}");
        instrument.send_rtcp_from(address(1), &receiver_report(OWN_SSRC));

        let (until_bye, octets) = instrument.next_rtcp().unwrap();
        assert!(is_report(&octets, OWN_SSRC, true), "seed {seed}");
        assert!(instrument.participant.poll_ssrc(), "seed {seed}");
        instrument.participant.handle_ssrc(new_ssrc);

        let (after_bye, octets) = instrument.next_rtcp().unwrap();
        assert!(is_report(&octets, new_ssrc, false), "seed {seed}");
        let total = until_bye.checked_add(after_bye).unwrap();
        assert_within(seed, total, Duration::ZERO, Duration::from_secs(60));
    }
}
