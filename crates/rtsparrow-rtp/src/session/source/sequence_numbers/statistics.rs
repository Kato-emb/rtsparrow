//! The reception statistics of a source whose sequence numbers are valid:
//! the packets expected and lost, and the interarrival jitter.

use core::time::Duration;

use super::super::Arrival;
use super::ExtendedSequenceNumber;
use crate::rtcp::CUMULATIVE_NUMBER_OF_PACKETS_LOST;
use crate::session::ClockRate;

/// The bits of an extended sequence number above the sequence number.
const CYCLES_MASK: u64 = !0xffff;
/// Nanoseconds in a second.
const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

/// The reception statistics of a valid source (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Statistics {
    /// The extended sequence number of the initial sequence number received.
    initial_sequence_number_received: ExtendedSequenceNumber,
    /// The packets received from the initial sequence number received on,
    /// late and duplicate ones included.
    number_of_packets_received: u64,
    interarrival_jitter: InterarrivalJitter,
    /// The packets expected and received when the last reception report was
    /// sent.
    at_last_report: Counts,
}

/// Packets expected and received, counted from the initial sequence number
/// received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counts {
    expected: u64,
    received: u64,
}

impl Counts {
    /// Before any packet.
    const NONE: Self = Self {
        expected: 0,
        received: 0,
    };
}

impl Statistics {
    /// The statistics of a source made valid by the packet of `extended`,
    /// which arrived as `arrival` tells.
    pub(super) fn new(extended: ExtendedSequenceNumber, arrival: Arrival) -> Self {
        Self {
            initial_sequence_number_received: extended,
            number_of_packets_received: 1,
            interarrival_jitter: InterarrivalJitter::new(arrival),
            at_last_report: Counts::NONE,
        }
    }

    /// Counts a packet accepted.
    pub(super) fn count(&mut self, arrival: Arrival) {
        self.number_of_packets_received = self.number_of_packets_received.saturating_add(1);
        self.interarrival_jitter.update(arrival);
    }

    /// Starts the packet loss statistics over from the packet of `extended`,
    /// the start of a new packet sequence (RFC 3550 Appendix A.1), and
    /// updates the interarrival jitter with it.
    pub(super) fn start_over(&mut self, extended: ExtendedSequenceNumber, arrival: Arrival) {
        self.initial_sequence_number_received = extended;
        self.number_of_packets_received = 1;
        self.at_last_report = Counts::NONE;
        self.interarrival_jitter.update(arrival);
    }

    /// Whether a packet has been received since the last reception report
    /// was sent.
    pub(super) fn has_received_since_last_report(&self) -> bool {
        self.number_of_packets_received > self.at_last_report.received
    }

    /// The fraction of the packets expected since the last reception report
    /// that were lost, times 256, with the highest sequence number received
    /// at `highest`; 0 where none were expected, or duplicates outnumber the
    /// losses.
    pub(super) fn fraction_lost(&self, highest: ExtendedSequenceNumber) -> u8 {
        let now = self.counts(highest);
        // Both counts only grow from the last report on, as the restart of
        // the counts (`start_over`) restarts the last report too.
        let expected = now.expected.saturating_sub(self.at_last_report.expected);
        let received = now.received.saturating_sub(self.at_last_report.received);
        // Duplicates outnumbering the losses leave `lost` at 0. While a
        // packet was received since the last report, `lost` is below
        // `expected`, and the fraction below 256; with none expected, it is 0.
        let lost = expected.saturating_sub(received);
        u8::try_from(
            u128::from(lost)
                .saturating_mul(256)
                .checked_div(u128::from(expected))
                .unwrap_or_default(),
        )
        .unwrap_or(u8::MAX)
    }

    /// Takes a reception report sent with the highest sequence number
    /// received at `highest`.
    pub(super) fn reported(&mut self, highest: ExtendedSequenceNumber) {
        self.at_last_report = self.counts(highest);
    }

    /// The packets expected and received, with the highest sequence number
    /// received at `highest`.
    fn counts(&self, highest: ExtendedSequenceNumber) -> Counts {
        Counts {
            expected: self.expected(highest),
            received: self.number_of_packets_received,
        }
    }

    /// The packets expected, with the highest sequence number received at
    /// `highest`.
    fn expected(&self, highest: ExtendedSequenceNumber) -> u64 {
        // The highest sequence number received only moves ahead from the
        // initial one, so the difference does not saturate.
        highest
            .0
            .saturating_sub(self.initial_sequence_number_received.0)
            .saturating_add(1)
    }

    /// The cumulative number of packets lost, with the highest sequence
    /// number received at `highest`.
    pub(super) fn cumulative_number_of_packets_lost(&self, highest: ExtendedSequenceNumber) -> i32 {
        let lost = i128::from(self.expected(highest))
            .saturating_sub(i128::from(self.number_of_packets_received))
            .clamp(
                i128::from(*CUMULATIVE_NUMBER_OF_PACKETS_LOST.start()),
                i128::from(*CUMULATIVE_NUMBER_OF_PACKETS_LOST.end()),
            );
        // Clamped to 24 bits, `lost` always fits.
        i32::try_from(lost).unwrap_or_default()
    }

    /// The interarrival jitter, in RTP timestamp units.
    pub(super) fn interarrival_jitter(&self) -> u32 {
        self.interarrival_jitter.get()
    }

    /// The extended highest sequence number received, with the highest
    /// sequence number received at `highest`.
    pub(super) fn extended_highest_sequence_number_received(
        &self,
        highest: ExtendedSequenceNumber,
    ) -> u32 {
        // The cycles of `highest` less those of the initial sequence number
        // received; the count of cycles wraps in its 16 bits.
        low_32_bits(
            highest
                .0
                .wrapping_sub(self.initial_sequence_number_received.0 & CYCLES_MASK),
        )
    }
}

/// The interarrival jitter of a source (RFC 3550 §6.4.1), and what it takes
/// of the packet before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InterarrivalJitter {
    /// The estimate, scaled by 16.
    scaled_estimate: u64,
    /// The relative transit time of the packet before, in RTP timestamp
    /// units of `clock_rate`.
    relative_transit_time: u32,
    /// The clock rate of the payload type of the packet before.
    clock_rate: ClockRate,
}

impl InterarrivalJitter {
    /// The jitter of a source whose first packet counted arrived as
    /// `arrival` tells: 0, as it has no packet before it.
    fn new(arrival: Arrival) -> Self {
        Self {
            scaled_estimate: 0,
            relative_transit_time: relative_transit_time(arrival, arrival.clock_rate),
            clock_rate: arrival.clock_rate,
        }
    }

    /// Updates the estimate with a packet that arrived as `arrival` tells,
    /// the next in order of arrival.
    fn update(&mut self, arrival: Arrival) {
        // Why not the clock rate of this packet: RFC 7160 §4.3 takes both
        // relative transit times of D in the clock rate of the packet before.
        let in_clock_rate_before = relative_transit_time(arrival, self.clock_rate);
        let difference = in_clock_rate_before.wrapping_sub(self.relative_transit_time);
        // The difference of two values that wrap at 32 bits: its magnitude is
        // the shorter way round.
        let magnitude = u64::from(difference.min(difference.wrapping_neg()));
        // Why not `+= magnitude - ((estimate + 8) >> 4)` in that order: the
        // subtraction goes below 0 unsigned, and saturating it keeps the
        // estimate from falling. With a magnitude of at most 2^31, the
        // estimate stays below 16 * (2^31 + 1), far from saturating.
        self.scaled_estimate = self
            .scaled_estimate
            .saturating_sub(self.scaled_estimate.saturating_add(8) >> 4)
            .saturating_add(magnitude);
        self.relative_transit_time = relative_transit_time(arrival, arrival.clock_rate);
        self.clock_rate = arrival.clock_rate;
    }

    /// The interarrival jitter, in RTP timestamp units.
    fn get(&self) -> u32 {
        // The scaled estimate stays below 16 * (2^31 + 1), so unscaled it
        // fits in 32 bits.
        u32::try_from(self.scaled_estimate >> 4).unwrap_or(u32::MAX)
    }
}

/// `now` in units of `clock_rate`, wrapping at 32 bits as RTP timestamps do.
fn timestamp_units(now: Duration, clock_rate: ClockRate) -> u32 {
    let clock_rate = u64::from(clock_rate.get());
    // Why not multiply `now` in nanoseconds: that takes a 128-bit product and
    // division for each packet. The whole seconds times the clock rate are
    // whole units, and wrap with the units; the nanoseconds below a second
    // times a 32-bit clock rate stay below 2^62.
    let seconds = now.as_secs().wrapping_mul(clock_rate);
    let below_a_second =
        u64::from(now.subsec_nanos()).saturating_mul(clock_rate) / NANOSECONDS_PER_SECOND;
    low_32_bits(seconds.wrapping_add(below_a_second))
}

/// The lower 32 bits of `value`.
fn low_32_bits(value: u64) -> u32 {
    let [.., first, second, third, fourth] = value.to_be_bytes();
    u32::from_be_bytes([first, second, third, fourth])
}

/// The relative transit time of the packet that arrived as `arrival` tells,
/// in RTP timestamp units of `clock_rate`: the time of arrival less the RTP
/// timestamp.
fn relative_transit_time(arrival: Arrival, clock_rate: ClockRate) -> u32 {
    timestamp_units(arrival.now, clock_rate).wrapping_sub(arrival.timestamp.get())
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::time::Duration;

    use super::*;
    use crate::packet::Packet;
    use crate::packet::Ssrc;
    use crate::session::tests::{
        SSRC, config, next_compound_rtcp_packet, next_compound_rtcp_packet_within, report_blocks,
    };
    use crate::session::{Session, Source};

    /// What a session returned for a packet, and what it reads of the source
    /// after it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Reading {
        returned: bool,
        is_valid: bool,
        cumulative_number_of_packets_lost: i32,
        extended_highest_sequence_number_received: u32,
        interarrival_jitter: u32,
    }

    impl Reading {
        fn of(returned: bool, source: &Source) -> Self {
            Self {
                returned,
                is_valid: source.is_valid(),
                cumulative_number_of_packets_lost: source.cumulative_number_of_packets_lost(),
                extended_highest_sequence_number_received: source
                    .extended_highest_sequence_number_received(),
                interarrival_jitter: source.interarrival_jitter(),
            }
        }
    }

    /// A packet of payload type 0, and one line of what the code of RFC 3550
    /// Appendix A.1, A.3 and A.8 did with it; see
    /// tests/fixtures/rfc3550-appendix-a/README.md.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct AppendixAStep {
        sequence_number: u16,
        timestamp: u32,
        /// The time of arrival, in RTP timestamp units of 8000 Hz.
        arrival: u32,
        /// What `update_seq` returned.
        result: u8,
        probation: u32,
        /// Not read: kept, with `expected`, so that each line holds every
        /// column of the output.
        received: u32,
        extended_max: u32,
        expected: u32,
        /// `lost`, clamped to 24 bits.
        lost: i32,
        /// The jitter sampled for a reception report.
        jitter: u32,
    }

    impl AppendixAStep {
        #[expect(
            clippy::too_many_arguments,
            reason = "one argument per column of the output"
        )]
        const fn new(
            sequence_number: u16,
            timestamp: u32,
            arrival: u32,
            result: u8,
            probation: u32,
            received: u32,
            extended_max: u32,
            expected: u32,
            lost: i32,
            jitter: u32,
        ) -> Self {
            Self {
                sequence_number,
                timestamp,
                arrival,
                result,
                probation,
                received,
                extended_max,
                expected,
                lost,
                jitter,
            }
        }

        /// What a session returns and reads for the packet, from what the code
        /// did with it.
        ///
        /// The packet is returned where `update_seq` returned 1, or where the
        /// source is not valid yet (`probation` above 0). Until the source is
        /// valid, the reception statistics read 0; from then on, `lost`,
        /// `extended_max` and the jitter.
        fn reading(&self) -> Reading {
            let is_valid = self.probation == 0;
            Reading {
                returned: self.result == 1 || !is_valid,
                is_valid,
                cumulative_number_of_packets_lost: if is_valid { self.lost } else { 0 },
                extended_highest_sequence_number_received: if is_valid {
                    self.extended_max
                } else {
                    0
                },
                interarrival_jitter: if is_valid { self.jitter } else { 0 },
            }
        }
    }

    // Output of the code of RFC 3550 Appendix A.1, A.3 and A.8; see
    // tests/fixtures/rfc3550-appendix-a/README.md.
    const LOST: [AppendixAStep; 7] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 160, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1002, 320, 320, 1, 0, 2, 1002, 2, 0, 0),
        AppendixAStep::new(1004, 640, 640, 1, 0, 3, 1004, 4, 1, 0),
        AppendixAStep::new(1005, 800, 800, 1, 0, 4, 1005, 5, 1, 0),
        AppendixAStep::new(1008, 1280, 1280, 1, 0, 5, 1008, 8, 3, 0),
        AppendixAStep::new(1009, 1440, 1440, 1, 0, 6, 1009, 9, 3, 0),
    ];
    const DUPLICATED: [AppendixAStep; 6] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 160, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1002, 320, 320, 1, 0, 2, 1002, 2, 0, 0),
        AppendixAStep::new(1002, 320, 330, 1, 0, 3, 1002, 2, -1, 0),
        AppendixAStep::new(1002, 320, 340, 1, 0, 4, 1002, 2, -2, 1),
        AppendixAStep::new(1003, 480, 480, 1, 0, 5, 1003, 3, -2, 2),
    ];
    const REORDERED: [AppendixAStep; 5] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 160, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1003, 480, 470, 1, 0, 2, 1003, 3, 1, 0),
        AppendixAStep::new(1002, 320, 490, 1, 0, 3, 1003, 3, 0, 11),
        AppendixAStep::new(1004, 640, 640, 1, 0, 4, 1004, 4, 0, 21),
    ];
    const WRAPPED: [AppendixAStep; 6] = [
        AppendixAStep::new(65533, 0, 0, 0, 1, 0, 65533, 1, 1, 0),
        AppendixAStep::new(65534, 160, 160, 1, 0, 1, 65534, 1, 0, 0),
        AppendixAStep::new(65535, 320, 320, 1, 0, 2, 65535, 2, 0, 0),
        AppendixAStep::new(0, 480, 480, 1, 0, 3, 65536, 3, 0, 0),
        AppendixAStep::new(1, 640, 640, 1, 0, 4, 65537, 4, 0, 0),
        AppendixAStep::new(3, 960, 960, 1, 0, 5, 65539, 6, 1, 0),
    ];
    const BEFORE_VALID: [AppendixAStep; 5] = [
        AppendixAStep::new(1000, 0, 50, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1002, 320, 400, 0, 1, 0, 1002, 3, 3, 0),
        AppendixAStep::new(1003, 480, 480, 1, 0, 1, 1003, 1, 0, 0),
        AppendixAStep::new(1004, 640, 700, 1, 0, 2, 1004, 2, 0, 3),
        AppendixAStep::new(1005, 800, 800, 1, 0, 3, 1005, 3, 0, 7),
    ];
    const RESTARTED: [AppendixAStep; 7] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 160, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1002, 320, 320, 1, 0, 2, 1002, 2, 0, 0),
        AppendixAStep::new(20000, 9000, 480, 0, 0, 2, 1002, 2, 0, 0),
        AppendixAStep::new(20001, 50000, 640, 1, 0, 1, 20001, 1, 0, 3085),
        AppendixAStep::new(20002, 50160, 800, 1, 0, 2, 20002, 2, 0, 2892),
        AppendixAStep::new(20003, 50320, 960, 1, 0, 3, 20003, 3, 0, 2711),
    ];
    const RESTARTED_AFTER_A_PACKET_IN_RANGE: [AppendixAStep; 6] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 160, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(20000, 9000, 320, 0, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1002, 320, 330, 1, 0, 2, 1002, 2, 0, 0),
        AppendixAStep::new(20001, 50000, 640, 1, 0, 1, 20001, 1, 0, 3086),
        AppendixAStep::new(20002, 50160, 800, 1, 0, 2, 20002, 2, 0, 2893),
    ];
    const JITTER_RISING_THEN_FALLING: [AppendixAStep; 10] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 200, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1002, 320, 300, 1, 0, 2, 1002, 2, 0, 3),
        AppendixAStep::new(1003, 480, 520, 1, 0, 3, 1003, 3, 0, 7),
        AppendixAStep::new(1004, 640, 900, 1, 0, 4, 1004, 4, 0, 20),
        AppendixAStep::new(1005, 800, 1060, 1, 0, 5, 1005, 5, 0, 19),
        AppendixAStep::new(1006, 960, 1220, 1, 0, 6, 1006, 6, 0, 18),
        AppendixAStep::new(1007, 1120, 1380, 1, 0, 7, 1007, 7, 0, 16),
        AppendixAStep::new(1008, 1280, 1540, 1, 0, 8, 1008, 8, 0, 15),
        AppendixAStep::new(1009, 1440, 1700, 1, 0, 9, 1009, 9, 0, 14),
    ];
    const LATE_BEFORE_INITIAL: [AppendixAStep; 5] = [
        AppendixAStep::new(1000, 0, 0, 0, 1, 0, 1000, 1, 1, 0),
        AppendixAStep::new(1001, 160, 160, 1, 0, 1, 1001, 1, 0, 0),
        AppendixAStep::new(1000, 0, 170, 1, 0, 2, 1001, 1, -1, 10),
        AppendixAStep::new(999, 4294967136, 180, 1, 0, 3, 1001, 1, -2, 20),
        AppendixAStep::new(1002, 320, 320, 1, 0, 4, 1002, 2, -2, 40),
    ];

    /// What a session returns and reads for packets of one source, each
    /// arriving at `now` of its time of arrival, in RTP timestamp units of
    /// 8000 Hz.
    fn readings<'a>(packets: impl IntoIterator<Item = (&'a [u8], u32)>) -> Vec<Reading> {
        let mut session = Session::join(Duration::ZERO, config());
        packets
            .into_iter()
            .map(|(bytes, arrival)| {
                let now = Duration::from_micros(u64::from(arrival).checked_mul(125).unwrap());
                let returned = session.handle_rtp_packet(now, bytes).is_ok();
                Reading::of(returned, session.source(Ssrc::from(SSRC)).unwrap())
            })
            .collect()
    }

    /// The packets aiortc wrote for a series, each a fixed header of 12
    /// octets; see tests/fixtures/rfc3550-appendix-a/README.md.
    fn packets(bytes: &[u8]) -> Vec<&[u8]> {
        bytes.chunks_exact(12).collect()
    }

    /// The sequence number and RTP timestamp of each packet.
    fn numbers(packets: &[&[u8]]) -> Vec<(u16, u32)> {
        packets
            .iter()
            .map(|bytes| {
                let packet = Packet::decode(bytes).unwrap();
                (packet.sequence_number(), packet.timestamp().get())
            })
            .collect()
    }

    /// Asserts that `bytes` holds the packets of `steps`, and that a session
    /// reads their source as the code of Appendix A does.
    fn assert_reads_as_appendix_a(bytes: &[u8], steps: &[AppendixAStep]) {
        let packets = packets(bytes);
        let arrivals = steps.iter().map(|step| step.arrival);
        assert_eq!(
            (
                numbers(&packets),
                readings(packets.iter().copied().zip(arrivals))
            ),
            (
                steps
                    .iter()
                    .map(|step| (step.sequence_number, step.timestamp))
                    .collect::<Vec<_>>(),
                steps.iter().map(AppendixAStep::reading).collect::<Vec<_>>()
            )
        );
    }

    /// What the code of RFC 3550 Appendix A.3 computed at a reception
    /// report; see tests/fixtures/rfc3550-appendix-a/README.md.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct A3Report {
        fraction: u8,
        expected_interval: u32,
        received_interval: u32,
    }

    impl A3Report {
        const fn new(fraction: u8, expected_interval: u32, received_interval: u32) -> Self {
            Self {
                fraction,
                expected_interval,
                received_interval,
            }
        }

        /// The fraction lost of the report block of the source, where a
        /// packet has been received since the last report: the code computes
        /// a fraction for every report, the session writes a block only then.
        fn fraction_lost(&self) -> Option<u8> {
            (self.received_interval > 0).then_some(self.fraction)
        }
    }

    /// The fraction lost a session reports for packets of one source, with a
    /// compound RTCP packet written after each packet whose index
    /// `reported_after` holds, once for each time it holds it; `None` where
    /// the compound packet has no block.
    fn fractions_lost(packets: &[&[u8]], reported_after: &[usize]) -> Vec<Option<u8>> {
        let mut session = Session::join(Duration::ZERO, config());
        let mut fractions = vec![];
        for (index, bytes) in packets.iter().enumerate() {
            let _ = session.handle_rtp_packet(Duration::ZERO, bytes);
            for _ in reported_after.iter().filter(|&&after| after == index) {
                let (_, compound) = next_compound_rtcp_packet(&mut session);
                let blocks = report_blocks(&compound);
                fractions.push(blocks.first().map(|block| block.fraction_lost));
            }
        }
        fractions
    }

    #[test]
    fn the_fraction_lost_counts_the_packets_expected_and_received_since_the_last_report() {
        // Output of the code of RFC 3550 Appendix A.3, with reports between
        // the packets of four series; see
        // tests/fixtures/rfc3550-appendix-a/README.md.
        let series: [(&[u8], &[usize], &[A3Report]); 4] = [
            (
                include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/lost.bin"),
                &[2, 4, 6, 6],
                &[
                    A3Report::new(0, 2, 2),
                    A3Report::new(85, 3, 2),
                    A3Report::new(128, 4, 2),
                    A3Report::new(0, 0, 0),
                ],
            ),
            (
                include_bytes!(
                    "../../../../tests/fixtures/rfc3550-appendix-a/packets/duplicated.bin"
                ),
                &[2, 4, 5],
                &[
                    A3Report::new(0, 2, 2),
                    A3Report::new(0, 0, 2),
                    A3Report::new(0, 1, 1),
                ],
            ),
            (
                include_bytes!(
                    "../../../../tests/fixtures/rfc3550-appendix-a/packets/restarted.bin"
                ),
                &[2, 4, 6],
                &[
                    A3Report::new(0, 2, 2),
                    A3Report::new(0, 1, 1),
                    A3Report::new(0, 2, 2),
                ],
            ),
            (
                include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/wrapped.bin"),
                &[2, 5],
                &[A3Report::new(0, 2, 2), A3Report::new(64, 4, 3)],
            ),
        ];
        for (bytes, reported_after, reports) in series {
            assert_eq!(
                fractions_lost(&packets(bytes), reported_after),
                reports
                    .iter()
                    .map(A3Report::fraction_lost)
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn a_source_left_out_of_a_report_counts_its_fraction_lost_from_the_last_block_written_for_it() {
        // Output of the code of RFC 3550 Appendix A.3, with the packets of the
        // series `lost` and reports after the third and the seventh: the
        // compound RTCP packet after the fifth has room for no report block,
        // and the source is not reported there; see
        // tests/fixtures/rfc3550-appendix-a/README.md.
        let reports = [A3Report::new(0, 2, 2), A3Report::new(109, 7, 4)];
        let packets = packets(include_bytes!(
            "../../../../tests/fixtures/rfc3550-appendix-a/packets/lost.bin"
        ));
        let mut session = Session::join(Duration::ZERO, config());
        let mut fractions = vec![];
        for (index, bytes) in packets.iter().enumerate() {
            let _ = session.handle_rtp_packet(Duration::ZERO, bytes);
            let room = match index {
                2 | 6 => 1500,
                4 => 40,
                _ => continue,
            };
            let (_, compound) = next_compound_rtcp_packet_within(&mut session, room);
            fractions.push(
                report_blocks(&compound)
                    .first()
                    .map(|block| block.fraction_lost),
            );
        }
        assert_eq!(
            fractions,
            [
                reports.first().and_then(A3Report::fraction_lost),
                None,
                reports.get(1).and_then(A3Report::fraction_lost),
            ]
        );
    }

    #[test]
    fn packets_missing_are_counted_lost() {
        assert_reads_as_appendix_a(
            include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/lost.bin"),
            &LOST,
        );
    }

    #[test]
    fn duplicate_packets_make_the_number_lost_negative() {
        assert_reads_as_appendix_a(
            include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/duplicated.bin"),
            &DUPLICATED,
        );
    }

    #[test]
    fn a_packet_that_arrives_late_is_not_lost_and_updates_the_jitter_in_order_of_arrival() {
        assert_reads_as_appendix_a(
            include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/reordered.bin"),
            &REORDERED,
        );
        assert_reads_as_appendix_a(
            include_bytes!(
                "../../../../tests/fixtures/rfc3550-appendix-a/packets/late_before_initial.bin"
            ),
            &LATE_BEFORE_INITIAL,
        );
    }

    #[test]
    fn a_wrap_of_the_sequence_number_counts_a_cycle_of_the_extended_highest_sequence_number_received()
     {
        assert_reads_as_appendix_a(
            include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/wrapped.bin"),
            &WRAPPED,
        );
    }

    #[test]
    fn packets_before_the_source_is_valid_are_not_counted() {
        assert_reads_as_appendix_a(
            include_bytes!(
                "../../../../tests/fixtures/rfc3550-appendix-a/packets/before_valid.bin"
            ),
            &BEFORE_VALID,
        );
    }

    #[test]
    fn a_new_packet_sequence_starts_the_packet_loss_statistics_over_and_keeps_the_jitter() {
        assert_reads_as_appendix_a(
            include_bytes!("../../../../tests/fixtures/rfc3550-appendix-a/packets/restarted.bin"),
            &RESTARTED,
        );
        assert_reads_as_appendix_a(
            include_bytes!(
                "../../../../tests/fixtures/rfc3550-appendix-a/packets/restarted_after_a_packet_in_range.bin"
            ),
            &RESTARTED_AFTER_A_PACKET_IN_RANGE,
        );
    }

    #[test]
    fn the_jitter_rises_with_the_variation_of_the_transit_time_and_falls_when_it_is_steady() {
        assert_reads_as_appendix_a(
            include_bytes!(
                "../../../../tests/fixtures/rfc3550-appendix-a/packets/jitter_rising_then_falling.bin"
            ),
            &JITTER_RISING_THEN_FALLING,
        );
    }

    #[test]
    fn the_cumulative_number_of_packets_lost_is_clamped_at_the_largest_positive_24_bit_value() {
        // 1000, 1001, then 2800 packets each 2999 ahead of the one before:
        // the series and the output of the code are in
        // tests/fixtures/rfc3550-appendix-a/README.md.
        let packets = packets(include_bytes!(
            "../../../../tests/fixtures/rfc3550-appendix-a/packets/clamped_positive.bin"
        ));
        let readings = readings(packets.iter().map(|&bytes| (bytes, 0)));
        let last_three = [
            AppendixAStep::new(3595, 0, 0, 1, 0, 2799, 8_392_203, 8_391_203, 8_388_404, 0),
            AppendixAStep::new(6594, 0, 0, 1, 0, 2800, 8_395_202, 8_394_202, 8_388_607, 0),
            AppendixAStep::new(9593, 0, 0, 1, 0, 2801, 8_398_201, 8_397_201, 8_388_607, 0),
        ];
        assert_eq!(
            (readings.len(), readings.get(2799..)),
            (2802, Some(last_three.map(|step| step.reading()).as_slice()))
        );
    }

    #[test]
    fn the_cumulative_number_of_packets_lost_is_clamped_at_the_smallest_negative_24_bit_value() {
        // 1000, then 8388610 duplicates of 1001, the packet that makes the
        // source valid: the series and the output of the code are in
        // tests/fixtures/rfc3550-appendix-a/README.md.
        let [first, duplicated]: [&[u8]; 2] = packets(include_bytes!(
            "../../../../tests/fixtures/rfc3550-appendix-a/packets/clamped_negative.bin"
        ))
        .try_into()
        .unwrap();
        let series = core::iter::once(first).chain(core::iter::repeat_n(duplicated, 8_388_610));
        let readings = readings(series.map(|bytes| (bytes, 0)));
        let last_three = [
            AppendixAStep::new(1001, 0, 0, 1, 0, 8_388_608, 1001, 1, -8_388_607, 0),
            AppendixAStep::new(1001, 0, 0, 1, 0, 8_388_609, 1001, 1, -8_388_608, 0),
            AppendixAStep::new(1001, 0, 0, 1, 0, 8_388_610, 1001, 1, -8_388_608, 0),
        ];
        assert_eq!(
            (readings.len(), readings.get(8_388_608..)),
            (
                8_388_611,
                Some(last_three.map(|step| step.reading()).as_slice())
            )
        );
    }

    #[test]
    fn the_jitter_takes_the_relative_transit_time_of_the_packet_before_in_its_clock_rate() {
        // RFC 7160 §4.3, by hand, in the integer version of RFC 3550
        // Appendix A.8 (J scaled by 16, sampled as J >> 4). The packets are of
        // payload type 0 (8000 Hz) and 96 (90000 Hz); `transit` is the
        // relative transit time of a packet in the clock rate of its own
        // payload type, and D takes the arrival of the packet in the clock
        // rate of the packet before:
        //
        // seq   PT  RTP ts  now     D                                 J (scaled)                 jitter
        // 1000   0       0    0 ms  -- (not valid)                    --                            0
        // 1001   0     160   20 ms  -- (valid; transit 160-160 = 0)   0                             0
        // 1002  96    5000   40 ms  (320-5000) - 0 = -4680            0 - 0 + 4680 = 4680         292
        //                           transit 3600-5000 = -1400
        // 1003  96    6800   60 ms  (5400-6800) - (-1400) = 0         4680 - 293 + 0 = 4387       274
        // 1004   0     480   80 ms  (7200-480) - (-1400) = 8120       4387 - 274 + 8120 = 12233   764
        //                           transit 640-480 = 160
        // 1005   0     640  100 ms  (800-640) - 160 = 0               12233 - 765 + 0 = 11468     716
        // The packets are those aiortc wrote; see
        // tests/fixtures/rfc3550-appendix-a/README.md.
        let packets = packets(include_bytes!(
            "../../../../tests/fixtures/rfc3550-appendix-a/packets/clock_rate_change.bin"
        ));
        let mut session = Session::join(Duration::ZERO, config());
        let jitter: Vec<u32> = packets
            .iter()
            .zip([0, 20, 40, 60, 80, 100])
            .map(|(bytes, milliseconds)| {
                session
                    .handle_rtp_packet(Duration::from_millis(milliseconds), bytes)
                    .unwrap();
                session
                    .source(Ssrc::from(SSRC))
                    .unwrap()
                    .interarrival_jitter()
            })
            .collect();
        let payload_types: Vec<u8> = packets
            .iter()
            .map(|bytes| Packet::decode(bytes).unwrap().payload_type().get())
            .collect();
        assert_eq!(
            (numbers(&packets), payload_types, jitter),
            (
                vec![
                    (1000, 0),
                    (1001, 160),
                    (1002, 5000),
                    (1003, 6800),
                    (1004, 480),
                    (1005, 640)
                ],
                vec![0, 0, 96, 96, 0, 0],
                vec![0, 0, 292, 274, 764, 716]
            )
        );
    }

    #[test]
    fn a_time_converts_to_rtp_timestamp_units_rounded_down_and_wrapped_at_32_bits() {
        let times = [
            Duration::ZERO,
            Duration::new(0, 124_999),
            Duration::new(1, 999_999_999),
            Duration::new(536_871, 125_000_000),
            Duration::new(u64::MAX, 999_999_999),
        ];
        let clock_rates = [1, 8000, 90_000, u32::MAX];
        for clock_rate in clock_rates {
            let expected: Vec<u32> = times
                .iter()
                .map(|time| {
                    let units = time.as_nanos() * u128::from(clock_rate) / 1_000_000_000;
                    u32::try_from(units % (1 << 32)).unwrap()
                })
                .collect();
            let clock_rate = ClockRate::try_from(clock_rate).unwrap();
            assert_eq!(
                times
                    .iter()
                    .map(|&time| timestamp_units(time, clock_rate))
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }
}
