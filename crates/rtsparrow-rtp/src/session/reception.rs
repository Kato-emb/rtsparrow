use super::Instant;
use crate::rtcp::{CumulativeLost, ExtendedSequenceNumber};
use crate::rtp::{ClockRate, SequenceNumber, Timestamp};

/// A sequence number this far ahead of the highest sequence number received,
/// or further, is a jump.
///
/// This crate's choice: one minute of loss at 50 packets per second. It is a
/// small part of the 16-bit space, so that the numbers of a restarted source
/// seldom fall inside the window by chance.
const MAX_DROPOUT: u16 = 3000;

/// A sequence number this far behind the highest sequence number received, or
/// further, is a jump.
///
/// This crate's choice: two seconds of misordering at 50 packets per second,
/// kept small for the same reason as [`MAX_DROPOUT`].
const MAX_MISORDER: u16 = 100;

/// Statistics on the reception of RTP data packets from one synchronization
/// source (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReceptionStatistics {
    /// The initial sequence number received.
    initial: SequenceNumber,
    /// The highest sequence number received.
    highest: SequenceNumber,
    /// The count of sequence number cycles.
    cycles: u16,
    /// The number of packets received, late and duplicate ones included.
    received: u32,
    /// The number of packets expected less the number of packets received. The
    /// difference of the two counts modulo 2^32 would lose its sign.
    lost: i32,
    /// The number of packets expected when the reporting interval started.
    expected_prior: u32,
    /// The number of packets received when the reporting interval started.
    received_prior: u32,
    /// The relative transit time of the previous packet, in timestamp units of its clock
    /// rate.
    transit: u32,
    /// The clock rate of the previous packet.
    clock_rate: ClockRate,
    /// The interarrival jitter, scaled by 16: an unscaled integer would lose
    /// small differences in the division by 16.
    jitter: u64,
    /// The sequence number that follows a jump.
    after_jump: Option<SequenceNumber>,
}

impl ReceptionStatistics {
    /// The statistics after the first RTP data packet.
    pub(crate) const fn new(
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        arrival: Instant,
        clock_rate: ClockRate,
    ) -> Self {
        Self {
            initial: sequence_number,
            highest: sequence_number,
            cycles: 0,
            received: 1,
            lost: 0,
            expected_prior: 0,
            received_prior: 0,
            transit: transit(timestamp, arrival, clock_rate),
            clock_rate,
            jitter: 0,
            after_jump: None,
        }
    }

    /// Updates the statistics with the next RTP data packet in order of
    /// arrival, and returns whether the packet was counted.
    ///
    /// A packet whose sequence number jumps is not counted. If the packet with
    /// the following sequence number arrives next, the source has restarted:
    /// the statistics start over from that packet.
    pub(crate) fn update(
        &mut self,
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        arrival: Instant,
        clock_rate: ClockRate,
    ) -> bool {
        if self.after_jump == Some(sequence_number) {
            // Not keeping the jitter: the RTP timestamps of a restarted source
            // have a new origin, so the difference from the previous relative
            // transit time means nothing.
            *self = Self::new(sequence_number, timestamp, arrival, clock_rate);
            return true;
        }

        let ahead = sequence_number.get().wrapping_sub(self.highest.get());
        if ahead < MAX_DROPOUT {
            if sequence_number.get() < self.highest.get() {
                self.cycles = self.cycles.wrapping_add(1);
            }
            self.highest = sequence_number;
            self.lost = self.lost.saturating_add(i32::from(ahead));
        } else if ahead <= 0_u16.wrapping_sub(MAX_MISORDER) {
            // Not counted yet: one packet cannot tell a restarted source from a
            // stray packet.
            self.after_jump = Some(sequence_number.wrapping_add(1));
            return false;
        }

        // Not kept past a counted packet: a single later packet that happened
        // to match it would start the statistics over.
        self.after_jump = None;
        self.received = self.received.wrapping_add(1);
        self.lost = self.lost.saturating_sub(1);

        // Not for each packet its own clock rate: both transit times have that of the
        // previous packet (RFC 7160 §4.3). With two clock rates, the difference would grow
        // with the time since the epoch of the arrival times.
        let difference = transit(timestamp, arrival, self.clock_rate).wrapping_sub(self.transit);
        self.transit = transit(timestamp, arrival, clock_rate);
        self.clock_rate = clock_rate;
        self.jitter = self
            .jitter
            .saturating_sub(self.jitter.saturating_add(8) >> 4)
            .saturating_add(u64::from(difference.min(difference.wrapping_neg())));
        true
    }

    /// Starts the next reporting interval, from which
    /// [`fraction_lost`](Self::fraction_lost) is computed.
    ///
    /// Call it once the report is written. Reading the statistics does not
    /// start an interval, so a report that could not be written loses nothing.
    pub(crate) fn start_reporting_interval(&mut self) {
        self.expected_prior = self.expected();
        self.received_prior = self.received;
    }

    /// Whether a packet was counted during the reporting interval: whether the
    /// source is one "from which this receiver has received RTP data packets since
    /// the last report" (RFC 3550 §6.4).
    pub(crate) const fn has_received_in_interval(&self) -> bool {
        self.received != self.received_prior
    }

    /// The fraction lost: the fraction of packets lost during the reporting
    /// interval, multiplied by 256 and rounded down. It is zero if the loss is
    /// negative due to duplicates.
    pub(crate) fn fraction_lost(&self) -> u8 {
        let expected = self.expected().wrapping_sub(self.expected_prior);
        let received = self.received.wrapping_sub(self.received_prior);
        let lost = u64::from(expected.saturating_sub(received));
        let fraction = (lost << 8).checked_div(u64::from(expected)).unwrap_or(0);
        u8::try_from(fraction).unwrap_or(u8::MAX)
    }

    /// The cumulative number of packets lost: the number of packets expected
    /// less the number of packets received. Duplicates can make it negative.
    pub(crate) fn cumulative_lost(&self) -> CumulativeLost {
        CumulativeLost::saturating(self.lost)
    }

    /// The highest sequence number received, extended with the count of
    /// sequence number cycles.
    pub(crate) const fn extended_highest_sequence_number(&self) -> ExtendedSequenceNumber {
        ExtendedSequenceNumber::from_parts(self.cycles, self.highest)
    }

    /// The interarrival jitter, in timestamp units.
    pub(crate) fn interarrival_jitter(&self) -> u32 {
        u32::try_from(self.jitter >> 4).unwrap_or(u32::MAX)
    }

    /// The number of packets expected, modulo 2^32.
    fn expected(&self) -> u32 {
        self.extended_highest_sequence_number()
            .get()
            .wrapping_sub(u32::from(self.initial.get()))
            .wrapping_add(1)
    }
}

/// The relative transit time: the difference between the arrival time and the
/// RTP timestamp of a packet, in timestamp units, modulo 2^32.
const fn transit(timestamp: Timestamp, arrival: Instant, clock_rate: ClockRate) -> u32 {
    clock_rate
        .ticks(arrival.duration_since_epoch())
        .wrapping_sub(timestamp.get())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::time::Duration;
    use std::format;

    use super::*;

    const CLOCK_RATE: ClockRate = ClockRate::new(8_000);
    const WIDEBAND: ClockRate = ClockRate::new(16_000);

    fn first(sequence_number: u16) -> ReceptionStatistics {
        first_at(sequence_number, 0, 0)
    }

    fn first_at(sequence_number: u16, timestamp: u32, arrival_ms: u64) -> ReceptionStatistics {
        ReceptionStatistics::new(
            SequenceNumber::new(sequence_number),
            Timestamp::new(timestamp),
            Instant::new(Duration::from_millis(arrival_ms)),
            CLOCK_RATE,
        )
    }

    fn receive(statistics: &mut ReceptionStatistics, sequence_number: u16) -> bool {
        receive_at(statistics, sequence_number, 0, 0)
    }

    fn receive_at(
        statistics: &mut ReceptionStatistics,
        sequence_number: u16,
        timestamp: u32,
        arrival_ms: u64,
    ) -> bool {
        receive_with(
            CLOCK_RATE,
            statistics,
            sequence_number,
            timestamp,
            arrival_ms,
        )
    }

    fn receive_with(
        clock_rate: ClockRate,
        statistics: &mut ReceptionStatistics,
        sequence_number: u16,
        timestamp: u32,
        arrival_ms: u64,
    ) -> bool {
        statistics.update(
            SequenceNumber::new(sequence_number),
            Timestamp::new(timestamp),
            Instant::new(Duration::from_millis(arrival_ms)),
            clock_rate,
        )
    }

    fn extended(statistics: &ReceptionStatistics) -> u32 {
        statistics.extended_highest_sequence_number().get()
    }

    fn cumulative_lost(statistics: &ReceptionStatistics) -> i32 {
        statistics.cumulative_lost().get()
    }

    #[test]
    fn packets_in_order_advance_the_highest() {
        let mut statistics = first(100);
        assert!(receive(&mut statistics, 101));
        assert!(receive(&mut statistics, 102));
        assert_eq!(extended(&statistics), 102);
        assert_eq!(cumulative_lost(&statistics), 0);
        assert_eq!(statistics.fraction_lost(), 0);
    }

    #[test]
    fn a_gap_is_lost_and_reading_it_changes_nothing() {
        let mut statistics = first(100);
        assert!(receive(&mut statistics, 101));
        assert!(receive(&mut statistics, 105));
        for _ in 0..2 {
            assert_eq!(cumulative_lost(&statistics), 3);
            assert_eq!(statistics.fraction_lost(), 128);
        }
    }

    #[test]
    fn a_reporting_interval_restarts_only_the_fraction_lost() {
        let mut statistics = first(100);
        assert!(receive(&mut statistics, 101));
        assert!(receive(&mut statistics, 105));
        statistics.start_reporting_interval();
        assert_eq!(statistics.fraction_lost(), 0);
        assert_eq!(cumulative_lost(&statistics), 3);

        assert!(receive(&mut statistics, 106));
        assert!(receive(&mut statistics, 108));
        assert_eq!(statistics.fraction_lost(), 85);
        assert_eq!(cumulative_lost(&statistics), 4);
        assert_eq!(extended(&statistics), 108);
    }

    #[test]
    fn a_reporting_interval_has_received_once_a_packet_is_counted() {
        let mut statistics = first(100);
        assert!(statistics.has_received_in_interval());

        statistics.start_reporting_interval();
        assert!(!statistics.has_received_in_interval());
        assert!(!receive(&mut statistics, 5000));
        assert!(!statistics.has_received_in_interval());
        assert!(receive(&mut statistics, 101));
        assert!(statistics.has_received_in_interval());
        assert!(!receive(&mut statistics, 5000));
        assert!(statistics.has_received_in_interval());
    }

    #[test]
    fn duplicates_make_the_loss_negative() {
        let mut statistics = first(100);
        assert!(receive(&mut statistics, 100));
        assert!(receive(&mut statistics, 100));
        assert_eq!(cumulative_lost(&statistics), -2);
        assert_eq!(statistics.fraction_lost(), 0);
    }

    #[test]
    fn a_loss_beyond_24_bits_saturates() {
        let mut statistics = first(100);
        let mut sequence_number = SequenceNumber::new(100);
        for _ in 0..2800 {
            sequence_number = sequence_number.wrapping_add(2999);
            assert!(receive(&mut statistics, sequence_number.get()));
        }
        assert_eq!(extended(&statistics), 0x0080_21f4);
        assert_eq!(statistics.cumulative_lost(), CumulativeLost::MAX);
        assert_eq!(statistics.fraction_lost(), 255);
    }

    #[test]
    fn a_loss_beyond_31_bits_stays_positive() {
        let mut statistics = first(0);
        let mut sequence_number = SequenceNumber::new(0);
        for _ in 0..720_000 {
            sequence_number = sequence_number.wrapping_add(2999);
            assert!(receive(&mut statistics, sequence_number.get()));
        }
        assert_eq!(statistics.cumulative_lost(), CumulativeLost::MAX);
    }

    #[test]
    fn a_late_packet_is_counted_and_keeps_the_highest() {
        let mut statistics = first(100);
        assert!(receive(&mut statistics, 102));
        assert!(receive(&mut statistics, 101));
        assert_eq!(extended(&statistics), 102);
        assert_eq!(cumulative_lost(&statistics), 0);
    }

    #[test]
    fn a_wrap_around_adds_a_cycle() {
        let mut statistics = first(65534);
        for sequence_number in [65535, 0, 1] {
            assert!(receive(&mut statistics, sequence_number));
        }
        assert_eq!(extended(&statistics), 0x0001_0001);
        assert_eq!(cumulative_lost(&statistics), 0);
    }

    #[test]
    fn two_consecutive_packets_after_a_jump_start_over() {
        let mut statistics = first(100);
        assert!(!receive(&mut statistics, 5000));
        assert_eq!(extended(&statistics), 100);
        assert!(receive(&mut statistics, 5001));
        assert_eq!(extended(&statistics), 5001);
        assert_eq!(cumulative_lost(&statistics), 0);
    }

    #[test]
    fn a_restart_just_behind_the_window_starts_over() {
        let mut statistics = first(1000);
        assert!(!receive(&mut statistics, 900));
        assert!(receive(&mut statistics, 901));
        assert_eq!(extended(&statistics), 901);
        assert_eq!(cumulative_lost(&statistics), 0);
    }

    #[test]
    fn a_counted_packet_makes_a_jump_forgotten() {
        let mut statistics = first(100);
        assert!(!receive(&mut statistics, 5000));
        assert!(receive(&mut statistics, 101));
        assert!(!receive(&mut statistics, 5001));
        assert_eq!(extended(&statistics), 101);
    }

    #[test]
    fn a_jump_starts_at_the_window_boundaries() {
        let mut statistics = first(1000);
        for (sequence_number, counted, highest) in [
            (901, true, 1000),
            (900, false, 1000),
            (4000, false, 1000),
            (3999, true, 3999),
        ] {
            assert_eq!(receive(&mut statistics, sequence_number), counted);
            assert_eq!(extended(&statistics), highest);
        }
    }

    #[test]
    fn jitter_follows_the_relative_transit_time() {
        let mut statistics = first_at(0, 1000, 0);
        assert_eq!(statistics.interarrival_jitter(), 0);
        for (sequence_number, timestamp, arrival_ms, jitter) in [
            (1, 1160, 20, 0),
            (2, 1320, 40, 0),
            (3, 1480, 65, 2),
            (4, 1640, 80, 4),
            (5, 1800, 100, 4),
        ] {
            assert!(receive_at(
                &mut statistics,
                sequence_number,
                timestamp,
                arrival_ms
            ));
            assert_eq!(statistics.interarrival_jitter(), jitter);
        }
    }

    #[test]
    fn jitter_is_rounded_when_divided_by_16() {
        // Two differences of 8 ticks give 0.5 and 0.97. Without the rounding,
        // the second would be reported as 1.
        let mut statistics = first_at(0, 1000, 0);
        assert!(receive_at(&mut statistics, 1, 1160, 21));
        assert_eq!(statistics.interarrival_jitter(), 0);
        assert!(receive_at(&mut statistics, 2, 1320, 40));
        assert_eq!(statistics.interarrival_jitter(), 0);
    }

    #[test]
    fn a_jump_keeps_the_jitter_and_a_restart_clears_it() {
        let mut statistics = first_at(0, 1000, 0);
        assert!(receive_at(&mut statistics, 1, 1160, 25));
        assert_eq!(statistics.interarrival_jitter(), 2);
        assert!(!receive_at(&mut statistics, 5000, 77, 9000));
        assert_eq!(statistics.interarrival_jitter(), 2);
        assert!(receive_at(&mut statistics, 5001, 237, 9020));
        assert_eq!(statistics.interarrival_jitter(), 0);
        assert_eq!(cumulative_lost(&statistics), 0);
    }

    /// The interarrival jitter after each packet of a table in RFC 7160 Appendix A but the
    /// first. All tables have the same clock rates and arrival times. `timestamps` is the
    /// column "RTP timestamp".
    ///
    /// The first packet arrives 100 ms after `epoch_ms`, which is when the source starts,
    /// counted from the epoch of the arrival times.
    fn jitters(epoch_ms: u64, timestamps: [u32; 9]) -> [u32; 8] {
        let [first_timestamp, timestamps @ ..] = timestamps;
        let mut statistics = first_at(0, first_timestamp, epoch_ms.saturating_add(100));
        let mut arrivals = (1..).zip((epoch_ms.saturating_add(120)..).step_by(20));
        timestamps.map(|timestamp| {
            let (sequence_number, arrival_ms) = arrivals.next().unwrap();
            let clock_rate = match sequence_number {
                4..=6 => WIDEBAND,
                _ => CLOCK_RATE,
            };
            assert!(receive_with(
                clock_rate,
                &mut statistics,
                sequence_number,
                timestamp,
                arrival_ms
            ));
            statistics.interarrival_jitter()
        })
    }

    const EPOCHS_MS: [u64; 4] = [
        0,
        3_600_000,
        86_400_000,
        // Not 2^33 seconds: the ticks since then are zero modulo 2^32 for both clock rates,
        // so a wrong clock rate would not show.
        ((1 << 33) + 86_399) * 1_000,
    ];

    /// The expected values are the columns "Jitter" and "Average jitter" of Table 4 in
    /// RFC 7160 Appendix A, which are zero in every row.
    #[test]
    fn jitter_agrees_with_table_4_of_rfc_7160() {
        let timestamps = [0, 160, 320, 480, 640, 960, 1_280, 1_600, 1_760];
        for epoch_ms in EPOCHS_MS {
            assert_eq!(jitters(epoch_ms, timestamps), [0; 8]);
        }
    }

    /// The input is that of Tables 2 and 3 in RFC 7160 Appendix A, where the sender
    /// calculates its RTP timestamps in other ways than RFC 7160 §4.2.
    ///
    /// The expected values are not those of the tables. They were calculated by hand with
    /// the formula of RFC 7160 §4.3. |D| is not zero only for the two packets that change
    /// the clock rate: 160 and 160 for Table 2, 640 and 1,120 for Table 3.
    #[test]
    fn jitter_has_the_clock_rate_of_the_previous_packet_on_both_sides() {
        let table_2 = [0, 160, 320, 480, 800, 1_120, 1_440, 1_600, 1_760];
        let table_3 = [0, 160, 320, 480, 1_280, 1_600, 1_920, 1_120, 1_280];
        for epoch_ms in EPOCHS_MS {
            assert_eq!(jitters(epoch_ms, table_2), [0, 0, 0, 10, 9, 8, 18, 17]);
            assert_eq!(jitters(epoch_ms, table_3), [0, 0, 0, 40, 37, 35, 102, 96]);
        }
    }

    /// RFC 7160 does not say what a packet after a jump does. It is not a previous packet
    /// here, since it is not counted: its RTP timestamp is not in the jitter, so its clock
    /// rate is not either.
    ///
    /// The first packet after a restart has no previous packet, like the first packet of
    /// all. A clock rate from before the restart is not used.
    ///
    /// Packet 1 is 5 ms late, so |D| is 40 for it and for packet 2, which is on time again:
    /// J is 40 and then 40 - 3 + 40 = 77 sixteenths. Packet 9,002 is 4 ms late: |D| is 32.
    #[test]
    fn jitter_has_the_clock_rate_of_the_last_packet_that_was_counted() {
        let mut statistics = first_at(0, 1_000, 86_400_000);
        for (clock_rate, sequence_number, timestamp, arrival_ms, counted, jitter) in [
            (CLOCK_RATE, 1, 1_160, 86_400_025, true, 2),
            (WIDEBAND, 5_000, 77, 86_400_030, false, 2),
            (WIDEBAND, 2, 1_320, 86_400_040, true, 4),
            (WIDEBAND, 9_000, 500, 86_400_060, false, 4),
            (CLOCK_RATE, 9_001, 660, 86_400_080, true, 0),
            (WIDEBAND, 9_002, 820, 86_400_104, true, 2),
        ] {
            assert_eq!(
                receive_with(
                    clock_rate,
                    &mut statistics,
                    sequence_number,
                    timestamp,
                    arrival_ms
                ),
                counted
            );
            assert_eq!(statistics.interarrival_jitter(), jitter);
        }
    }

    /// 2^32 ticks of 8,000 Hz are 536,870.912 seconds. The arrival time and the RTP
    /// timestamp both wrap around at the packet that changes the clock rate, which is
    /// 4 ms late: |D| is 32. The next one, 20 ms after it, has a |D| of 0.
    #[test]
    fn jitter_with_another_clock_rate_wraps_around() {
        let mut statistics = first_at(0, 0xffff_ffa0, 536_870_900);
        assert!(receive_with(
            WIDEBAND,
            &mut statistics,
            1,
            0x40,
            536_870_924
        ));
        assert_eq!(statistics.interarrival_jitter(), 2);
        assert!(receive_with(
            WIDEBAND,
            &mut statistics,
            2,
            0x180,
            536_870_944
        ));
        assert_eq!(statistics.interarrival_jitter(), 1);
    }

    /// The code in Appendix A.1, A.3 and A.8 of RFC 3550 calculated the reports
    /// in these. The README next to the file describes a line.
    const APPENDIX_A: &str = include_str!("../../tests/fixtures/appendix_a/reception.txt");

    /// The sequence number, the RTP timestamp and the arrival time of a packet in
    /// [`APPENDIX_A`].
    fn appendix_a_packet(item: &str) -> (SequenceNumber, Timestamp, Instant) {
        const NANOS_PER_TICK: u64 = 125_000;

        let mut fields = item.split(':');
        let mut next = || fields.next().unwrap();
        let sequence_number = SequenceNumber::new(next().parse().unwrap());
        let timestamp = Timestamp::new(next().parse().unwrap());
        let ticks: u64 = next().parse().unwrap();
        let arrival = Duration::from_nanos(ticks.saturating_mul(NANOS_PER_TICK));
        (sequence_number, timestamp, Instant::new(arrival))
    }

    #[test]
    fn reception_statistics_agree_with_appendix_a() {
        for line in APPENDIX_A.lines() {
            let mut items = line.split(' ');
            let (sequence_number, timestamp, arrival) = appendix_a_packet(items.next().unwrap());
            let mut statistics =
                ReceptionStatistics::new(sequence_number, timestamp, arrival, CLOCK_RATE);
            for item in items {
                if item.starts_with('=') {
                    let report = format!(
                        "={},{},{},{}",
                        extended(&statistics),
                        cumulative_lost(&statistics),
                        statistics.fraction_lost(),
                        statistics.interarrival_jitter()
                    );
                    assert_eq!(report, item, "{line}");
                    statistics.start_reporting_interval();
                } else {
                    let (sequence_number, timestamp, arrival) = appendix_a_packet(item);
                    assert!(
                        statistics.update(sequence_number, timestamp, arrival, CLOCK_RATE),
                        "{item}: {line}"
                    );
                }
            }
        }
        assert_eq!(APPENDIX_A.lines().count(), 1_002);
    }
}
