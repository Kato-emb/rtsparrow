//! The sequence numbers of the RTP packets of one source, checked as RFC 3550
//! Appendix A.1 describes, and the reception statistics of the source once
//! they are valid.

mod statistics;

use super::Arrival;
use statistics::Statistics;

/// Packets in sequence that make a new source valid: `MIN_SEQUENTIAL` of
/// RFC 3550 Appendix A.1.
const MIN_SEQUENTIAL: u8 = 2;
/// How far ahead of the highest sequence number a packet may be, exclusive:
/// `MAX_DROPOUT` of RFC 3550 Appendix A.1.
const MAX_DROPOUT: u16 = 3000;
/// How far behind the highest sequence number a packet may be, exclusive:
/// `MAX_MISORDER` of RFC 3550 Appendix A.1.
const MAX_MISORDER: u16 = 100;
/// One cycle of the 16-bit sequence number.
const SEQUENCE_NUMBER_CYCLE: u64 = 1 << 16;
/// The cycles of a source at its first packet, shifted left by 16 bits: far
/// above 0, because packets before the source is valid can cross a wrap
/// backward, each crossing a cycle down, with nothing moving the count back up
/// in between.
const FIRST_CYCLES: u64 = SEQUENCE_NUMBER_CYCLE << 32;
/// The state of a source that is not valid after a packet that starts the
/// count of packets in sequence, and counts as the first of them.
const NOT_VALID_AFTER_ONE_IN_SEQUENCE: State = State::NotValid {
    remaining: MIN_SEQUENTIAL.saturating_sub(1),
};

/// The sequence numbers of the RTP packets of one source.
#[derive(Debug, Clone)]
pub(in crate::session) struct SequenceNumbers {
    /// The cycles of the sequence number counted so far, shifted left by 16
    /// bits, from [`FIRST_CYCLES`].
    cycles: u64,
    /// The highest sequence number received; before the source is valid, the
    /// last one.
    highest_sequence_number: u16,
    state: State,
}

/// Whether the sequence numbers of a source are valid, with what exists only
/// in that state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Not valid yet.
    NotValid {
        /// The packets in sequence still needed, at least one.
        remaining: u8,
    },
    /// Valid.
    Valid { statistics: Statistics },
    /// Valid, and the last packet rejected carried a bad sequence number.
    ValidAfterBadSequenceNumber {
        /// The sequence number after the bad one.
        next_higher: u16,
        statistics: Statistics,
    },
}

/// How a sequence number relates to the highest one of a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Observation {
    /// The sequence number after the highest one.
    Next,
    /// Less than `MAX_DROPOUT` ahead of the highest one, other than the next,
    /// or equal to it.
    Ahead,
    /// Less than `MAX_MISORDER` behind the highest one.
    Behind,
    /// Out of the acceptable range: neither ahead nor behind.
    OutOfRange,
    /// Out of the acceptable range, and the sequence number after the last bad
    /// one: the start of a new packet sequence.
    NewPacketSequence,
}

/// What a source made of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::session) enum Outcome {
    Accepted(ExtendedSequenceNumber),
    InvalidSequenceNumber,
}

impl SequenceNumbers {
    /// The sequence numbers of a source whose first packet carries
    /// `sequence_number`, and what they made of that packet.
    pub(in crate::session) fn new(sequence_number: u16) -> (Self, Outcome) {
        let sequence_numbers = Self {
            cycles: FIRST_CYCLES,
            highest_sequence_number: sequence_number,
            state: NOT_VALID_AFTER_ONE_IN_SEQUENCE,
        };
        let outcome = Outcome::Accepted(extend(sequence_numbers.cycles, sequence_number));
        (sequence_numbers, outcome)
    }

    /// Takes the sequence number of a later packet, which arrived as
    /// `arrival` tells.
    pub(in crate::session) fn handle(&mut self, sequence_number: u16, arrival: Arrival) -> Outcome {
        let next_higher = match self.state {
            State::ValidAfterBadSequenceNumber { next_higher, .. } => Some(next_higher),
            State::NotValid { .. } | State::Valid { .. } => None,
        };
        let observation = classify(self.highest_sequence_number, next_higher, sequence_number);
        match (&mut self.state, observation) {
            (&mut State::NotValid { remaining }, Observation::Next) => {
                let extended = self.advance(sequence_number);
                self.state = match remaining.saturating_sub(1) {
                    0 => State::Valid {
                        statistics: Statistics::new(extended, arrival),
                    },
                    remaining => State::NotValid { remaining },
                };
                Outcome::Accepted(extended)
            }
            (State::NotValid { .. }, Observation::Ahead) => {
                let extended = self.advance(sequence_number);
                self.state = NOT_VALID_AFTER_ONE_IN_SEQUENCE;
                Outcome::Accepted(extended)
            }
            (State::NotValid { .. }, Observation::Behind) => {
                self.cycles = self.cycles_behind(sequence_number);
                self.highest_sequence_number = sequence_number;
                self.state = NOT_VALID_AFTER_ONE_IN_SEQUENCE;
                Outcome::Accepted(extend(self.cycles, sequence_number))
            }
            (State::NotValid { .. }, Observation::OutOfRange | Observation::NewPacketSequence) => {
                let extended = self.start_new_packet_sequence(sequence_number);
                self.state = NOT_VALID_AFTER_ONE_IN_SEQUENCE;
                Outcome::Accepted(extended)
            }
            (
                State::Valid { statistics } | State::ValidAfterBadSequenceNumber { statistics, .. },
                Observation::Next | Observation::Ahead,
            ) => {
                statistics.count(arrival);
                Outcome::Accepted(self.advance(sequence_number))
            }
            (
                State::Valid { statistics } | State::ValidAfterBadSequenceNumber { statistics, .. },
                Observation::Behind,
            ) => {
                statistics.count(arrival);
                Outcome::Accepted(extend(self.cycles_behind(sequence_number), sequence_number))
            }
            (
                &mut (State::Valid { mut statistics }
                | State::ValidAfterBadSequenceNumber { mut statistics, .. }),
                Observation::NewPacketSequence,
            ) => {
                let extended = self.start_new_packet_sequence(sequence_number);
                statistics.start_over(extended, arrival);
                self.state = State::Valid { statistics };
                Outcome::Accepted(extended)
            }
            (
                &mut (State::Valid { statistics }
                | State::ValidAfterBadSequenceNumber { statistics, .. }),
                Observation::OutOfRange,
            ) => {
                self.state = State::ValidAfterBadSequenceNumber {
                    next_higher: sequence_number.wrapping_add(1),
                    statistics,
                };
                Outcome::InvalidSequenceNumber
            }
        }
    }

    /// Whether the sequence numbers are valid.
    pub(super) fn is_valid(&self) -> bool {
        self.statistics().is_some()
    }

    /// The cumulative number of packets lost; 0 before the sequence numbers
    /// are valid.
    pub(super) fn cumulative_number_of_packets_lost(&self) -> i32 {
        self.statistics().map_or(0, |(statistics, highest)| {
            statistics.cumulative_number_of_packets_lost(highest)
        })
    }

    /// The extended highest sequence number received; 0 before the sequence
    /// numbers are valid.
    pub(super) fn extended_highest_sequence_number_received(&self) -> u32 {
        self.statistics().map_or(0, |(statistics, highest)| {
            statistics.extended_highest_sequence_number_received(highest)
        })
    }

    /// The interarrival jitter; 0 before the sequence numbers are valid.
    pub(super) fn interarrival_jitter(&self) -> u32 {
        self.statistics()
            .map_or(0, |(statistics, _)| statistics.interarrival_jitter())
    }

    /// Whether a packet has been counted since the last reception report was
    /// sent; never before the sequence numbers are valid.
    pub(super) fn has_received_since_last_report(&self) -> bool {
        self.statistics()
            .is_some_and(|(statistics, _)| statistics.has_received_since_last_report())
    }

    /// The fraction lost since the last reception report; 0 before the
    /// sequence numbers are valid.
    pub(super) fn fraction_lost(&self) -> u8 {
        self.statistics()
            .map_or(0, |(statistics, highest)| statistics.fraction_lost(highest))
    }

    /// Takes a reception report sent; nothing before the sequence numbers
    /// are valid.
    pub(super) fn reported(&mut self) {
        let highest = extend(self.cycles, self.highest_sequence_number);
        match &mut self.state {
            State::NotValid { .. } => {}
            State::Valid { statistics } | State::ValidAfterBadSequenceNumber { statistics, .. } => {
                statistics.reported(highest);
            }
        }
    }

    /// The reception statistics, with the extended sequence number of the
    /// highest sequence number received, once the sequence numbers are valid.
    fn statistics(&self) -> Option<(&Statistics, ExtendedSequenceNumber)> {
        match &self.state {
            State::NotValid { .. } => None,
            State::Valid { statistics } | State::ValidAfterBadSequenceNumber { statistics, .. } => {
                Some((
                    statistics,
                    extend(self.cycles, self.highest_sequence_number),
                ))
            }
        }
    }

    /// The cycle of `sequence_number`, behind the highest one: the cycle before
    /// where it is from before a wrap.
    fn cycles_behind(&self, sequence_number: u16) -> u64 {
        if sequence_number > self.highest_sequence_number {
            // `cycles` falls a cycle only here, where a packet before the
            // source is valid crosses a wrap backward. Should it reach 0,
            // extended sequence numbers stop ordering those packets, and keep
            // the sequence number in their lower 16 bits.
            self.cycles.saturating_sub(SEQUENCE_NUMBER_CYCLE)
        } else {
            self.cycles
        }
    }

    /// Makes `sequence_number`, out of the acceptable range, the highest one,
    /// in the next cycle, and returns its extended sequence number.
    fn start_new_packet_sequence(&mut self, sequence_number: u16) -> ExtendedSequenceNumber {
        self.cycles = self.cycles.saturating_add(SEQUENCE_NUMBER_CYCLE);
        self.highest_sequence_number = sequence_number;
        extend(self.cycles, sequence_number)
    }

    /// Makes `sequence_number`, ahead of the highest one, the highest one,
    /// counting a cycle where it wrapped, and returns its extended sequence
    /// number.
    fn advance(&mut self, sequence_number: u16) -> ExtendedSequenceNumber {
        // `classify` found `sequence_number` less than `MAX_DROPOUT` ahead of
        // the highest one, so a smaller value means it wrapped.
        if sequence_number < self.highest_sequence_number {
            self.cycles = self.cycles.saturating_add(SEQUENCE_NUMBER_CYCLE);
        }
        self.highest_sequence_number = sequence_number;
        extend(self.cycles, sequence_number)
    }
}

/// The extended sequence number of `sequence_number` in the cycle `cycles`.
fn extend(cycles: u64, sequence_number: u16) -> ExtendedSequenceNumber {
    // `cycles` is a multiple of one cycle, so its lower 16 bits are clear.
    ExtendedSequenceNumber(cycles | u64::from(sequence_number))
}

/// How `sequence_number` relates to the highest sequence number `highest` of
/// a source, and to the sequence number `next_higher` after the last bad one.
fn classify(highest: u16, next_higher: Option<u16>, sequence_number: u16) -> Observation {
    let ahead = sequence_number.wrapping_sub(highest);
    if ahead == 1 {
        Observation::Next
    } else if ahead < MAX_DROPOUT {
        Observation::Ahead
    } else if ahead.wrapping_neg() < MAX_MISORDER {
        Observation::Behind
    } else if next_higher == Some(sequence_number) {
        Observation::NewPacketSequence
    } else {
        Observation::OutOfRange
    }
}

/// The sequence number of a packet with the cycles of the 16-bit sequence
/// number counted, which orders the packets of one source.
///
/// Only comparisons and differences of the value mean anything. Its lower 16
/// bits are the sequence number. A packet that comes late across a wrap of
/// the sequence number counts in the cycle before. When a new packet sequence
/// starts, the value moves into the next cycle.
///
/// So its bits above the lower 16 are not the count of sequence number cycles
/// of the extended highest sequence number received of a reception report
/// (RFC 3550 §6.4.1), which [`Source`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtendedSequenceNumber(u64);

impl ExtendedSequenceNumber {
    /// The value.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for ExtendedSequenceNumber {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::time::Duration;

    use super::*;
    use crate::packet::{Packet, Ssrc};
    use crate::session::tests::{SSRC, config, handle_all, packet, received};
    use crate::session::{Received, Rejected, Session};

    // Output of the code of RFC 3550 Appendix A.1; see
    // tests/fixtures/rfc3550-appendix-a/README.md.
    const CONSECUTIVE: [A1Step; 5] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(1002, 1, 1002, 0, 0, 0),
        A1Step::new(1003, 1, 1003, 0, 0, 0),
        A1Step::new(1004, 1, 1004, 0, 0, 0),
    ];
    const OUT_OF_SEQUENCE_BEFORE_VALID: [A1Step; 4] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1002, 0, 1002, 0, 1, 0),
        A1Step::new(1003, 1, 1003, 0, 0, 0),
        A1Step::new(1004, 1, 1004, 0, 0, 0),
    ];
    const OUT_OF_SEQUENCE_IN_RANGE_BEFORE_VALID: [A1Step; 5] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1002, 0, 1002, 0, 1, 0),
        A1Step::new(5002, 0, 5002, 0, 1, 0),
        A1Step::new(5003, 1, 5003, 0, 0, 0),
        A1Step::new(9000, 0, 5003, 0, 0, 0),
    ];
    const OUT_OF_RANGE_BEFORE_VALID: [A1Step; 4] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(20000, 0, 20000, 0, 1, 0),
        A1Step::new(20001, 1, 20001, 0, 0, 0),
        A1Step::new(40000, 0, 20001, 0, 0, 0),
    ];
    const REORDERED: [A1Step; 5] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(1003, 1, 1003, 0, 0, 0),
        A1Step::new(1002, 1, 1003, 0, 0, 0),
        A1Step::new(1004, 1, 1004, 0, 0, 0),
    ];
    const DUPLICATED: [A1Step; 6] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(1002, 1, 1002, 0, 0, 0),
        A1Step::new(1002, 1, 1002, 0, 0, 0),
        A1Step::new(1001, 1, 1002, 0, 0, 0),
        A1Step::new(1003, 1, 1003, 0, 0, 0),
    ];
    const WRAPPED: [A1Step; 5] = [
        A1Step::new(65533, 0, 65533, 0, 1, 0),
        A1Step::new(65534, 1, 65534, 0, 0, 0),
        A1Step::new(65535, 1, 65535, 0, 0, 0),
        A1Step::new(0, 1, 0, 65536, 0, 0),
        A1Step::new(1, 1, 1, 65536, 0, 0),
    ];
    const LATE_ACROSS_THE_WRAP: [A1Step; 5] = [
        A1Step::new(65533, 0, 65533, 0, 1, 0),
        A1Step::new(65534, 1, 65534, 0, 0, 0),
        A1Step::new(0, 1, 0, 65536, 0, 0),
        A1Step::new(65535, 1, 0, 65536, 0, 0),
        A1Step::new(1, 1, 1, 65536, 0, 0),
    ];
    const SMALL_GAP: [A1Step; 4] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(1005, 1, 1005, 0, 0, 0),
        A1Step::new(1010, 1, 1010, 0, 0, 0),
    ];
    const AHEAD_BY_MAX_DROPOUT: [A1Step; 4] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(4000, 1, 4000, 0, 0, 0),
        A1Step::new(7000, 0, 4000, 0, 0, 0),
    ];
    const BEHIND_BY_MAX_MISORDER: [A1Step; 4] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(902, 1, 1001, 0, 0, 0),
        A1Step::new(901, 0, 1001, 0, 0, 0),
    ];
    const RESTARTED: [A1Step; 6] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(20000, 0, 1001, 0, 0, 0),
        A1Step::new(20001, 1, 20001, 0, 0, 1),
        A1Step::new(20002, 1, 20002, 0, 0, 0),
        A1Step::new(1002, 0, 20002, 0, 0, 0),
    ];
    const RESTARTED_AFTER_A_PACKET_IN_RANGE: [A1Step; 6] = [
        A1Step::new(1000, 0, 1000, 0, 1, 0),
        A1Step::new(1001, 1, 1001, 0, 0, 0),
        A1Step::new(20000, 0, 1001, 0, 0, 0),
        A1Step::new(1002, 1, 1002, 0, 0, 0),
        A1Step::new(20001, 1, 20001, 0, 0, 1),
        A1Step::new(20002, 1, 20002, 0, 0, 0),
    ];
    const FIRST_SEQUENCE_NUMBER_ZERO: [A1Step; 3] = [
        A1Step::new(0, 0, 0, 0, 1, 0),
        A1Step::new(1, 1, 1, 0, 0, 0),
        A1Step::new(2, 1, 2, 0, 0, 0),
    ];
    const FFMPEG_PCMU_IN_ORDER: [A1Step; 3] = [
        A1Step::new(65534, 0, 65534, 0, 1, 0),
        A1Step::new(65535, 1, 65535, 0, 0, 0),
        A1Step::new(0, 1, 0, 65536, 0, 0),
    ];
    const FFMPEG_PCMU_FIRST_TWO_SWAPPED: [A1Step; 3] = [
        A1Step::new(65535, 0, 65535, 0, 1, 0),
        A1Step::new(65534, 0, 65534, 0, 1, 0),
        A1Step::new(0, 0, 0, 0, 1, 0),
    ];
    const FFMPEG_PCMU_LAST_TWO_SWAPPED: [A1Step; 3] = [
        A1Step::new(65534, 0, 65534, 0, 1, 0),
        A1Step::new(0, 0, 0, 0, 1, 0),
        A1Step::new(65535, 0, 65535, 0, 1, 0),
    ];

    /// One line of what the code of RFC 3550 Appendix A.1 did with a
    /// sequence number; see tests/fixtures/rfc3550-appendix-a/README.md.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct A1Step {
        sequence_number: u16,
        /// Whether `update_seq` returned 1.
        accepted: bool,
        max_seq: u16,
        cycles: u32,
        probation: u32,
        /// Whether `update_seq` took the sequence number as the restart of a
        /// valid source, and called `init_seq`.
        restart: bool,
    }

    impl A1Step {
        const fn new(
            sequence_number: u16,
            result: u8,
            max_seq: u16,
            cycles: u32,
            probation: u32,
            restart: u8,
        ) -> Self {
            Self {
                sequence_number,
                accepted: result == 1,
                max_seq,
                cycles,
                probation,
                restart: restart == 1,
            }
        }
    }

    /// The extended sequence number of `sequence_number` in the cycle `cycle`,
    /// counted from that of the first packet of a source.
    pub(in crate::session) fn extended(cycle: i32, sequence_number: u16) -> u64 {
        let cycles = FIRST_CYCLES
            .checked_add_signed(i64::from(cycle).checked_mul(1 << 16).unwrap())
            .unwrap();
        cycles | u64::from(sequence_number)
    }

    /// What a session returns for `packets`, from what the code of RFC 3550
    /// Appendix A.1 did with their sequence numbers.
    ///
    /// Where `update_seq` returned 0 for a valid source, the packet is rejected
    /// for an invalid sequence number. Every other packet is returned: where
    /// `update_seq` returned 1, and where it returned 0 with `probation` left
    /// above 0, before the source is valid.
    ///
    /// The extended sequence number is `cycles` plus the sequence number, one
    /// cycle less for a packet behind `max_seq` from before it wrapped. It
    /// starts at `FIRST_CYCLES`; and where A.1 sets `cycles` back to 0 at a
    /// restart, it moves on to the cycle after the one it was in.
    ///
    /// Before the source is valid, where A.1 keeps `cycles` at 0, each packet
    /// takes its cycle from the packet before: the next cycle where it is less
    /// than 3000 ahead and wrapped, the cycle before where it is less than 100
    /// behind from before a wrap, the next cycle where it is neither, and the
    /// same cycle otherwise.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the cycles of a few test packets are far from overflowing"
    )]
    fn expected_from_a1<'a, B: AsRef<[u8]>>(
        packets: &'a [B],
        steps: &[A1Step],
    ) -> Vec<Result<Received<'a>, Rejected>> {
        let mut offset = FIRST_CYCLES;
        let mut cycles_before = 0;
        let mut step_before: Option<&A1Step> = None;
        packets
            .iter()
            .zip(steps)
            .map(|(bytes, step)| {
                let bytes = bytes.as_ref();
                if let Some(before) = step_before.filter(|before| before.probation > 0) {
                    let (from, to) = (before.sequence_number, step.sequence_number);
                    let ahead = to.wrapping_sub(from);
                    if ahead < 3000 {
                        if to < from {
                            offset += SEQUENCE_NUMBER_CYCLE;
                        }
                    } else if ahead.wrapping_neg() < 100 {
                        if to > from {
                            offset -= SEQUENCE_NUMBER_CYCLE;
                        }
                    } else {
                        offset += SEQUENCE_NUMBER_CYCLE;
                    }
                }
                step_before = Some(step);
                if step.restart {
                    offset += cycles_before + SEQUENCE_NUMBER_CYCLE;
                }
                cycles_before = u64::from(step.cycles);
                let mut extended =
                    offset + u64::from(step.cycles) + u64::from(step.sequence_number);
                if step.sequence_number > step.max_seq {
                    extended -= SEQUENCE_NUMBER_CYCLE;
                }
                if step.accepted || step.probation > 0 {
                    Ok(received(bytes, extended))
                } else {
                    Err(Rejected::InvalidSequenceNumber {
                        ssrc: Packet::decode(bytes).unwrap().ssrc(),
                        sequence_number: step.sequence_number,
                    })
                }
            })
            .collect()
    }

    /// Asserts that a session returns for packets of one source with the
    /// sequence numbers of `steps` what A.1 makes of them.
    fn assert_reads_as_a1(steps: &[A1Step]) {
        let packets: Vec<Vec<u8>> = steps
            .iter()
            .map(|step| packet(SSRC, step.sequence_number))
            .collect();
        assert_eq!(
            handle_all(&mut Session::join(Duration::ZERO, config()), &packets),
            expected_from_a1(&packets, steps)
        );
    }

    #[test]
    fn the_packets_of_a_new_source_are_returned_from_the_first() {
        assert_reads_as_a1(&CONSECUTIVE);
        assert_reads_as_a1(&FIRST_SEQUENCE_NUMBER_ZERO);
    }

    #[test]
    fn a_packet_out_of_sequence_before_the_source_is_valid_starts_the_count_over() {
        assert_reads_as_a1(&OUT_OF_SEQUENCE_BEFORE_VALID);
        assert_reads_as_a1(&OUT_OF_SEQUENCE_IN_RANGE_BEFORE_VALID);
    }

    #[test]
    fn a_sequence_number_is_checked_against_the_acceptable_range_once_the_source_is_valid() {
        assert_reads_as_a1(&OUT_OF_RANGE_BEFORE_VALID);
    }

    #[test]
    fn a_packet_less_than_max_dropout_ahead_is_accepted() {
        assert_reads_as_a1(&SMALL_GAP);
        assert_reads_as_a1(&AHEAD_BY_MAX_DROPOUT);
    }

    #[test]
    fn a_wrap_of_the_sequence_number_counts_a_cycle() {
        assert_reads_as_a1(&WRAPPED);
    }

    #[test]
    fn a_packet_less_than_max_misorder_behind_is_accepted_as_reordered_or_duplicated() {
        assert_reads_as_a1(&REORDERED);
        assert_reads_as_a1(&DUPLICATED);
        assert_reads_as_a1(&LATE_ACROSS_THE_WRAP);
        assert_reads_as_a1(&BEHIND_BY_MAX_MISORDER);
    }

    #[test]
    fn a_sequence_number_out_of_range_is_rejected_and_the_next_higher_one_starts_a_new_packet_sequence()
     {
        assert_reads_as_a1(&RESTARTED);
        assert_reads_as_a1(&RESTARTED_AFTER_A_PACKET_IN_RANGE);
    }

    #[test]
    fn packets_ffmpeg_sent_read_as_a1_reads_them_in_any_order() {
        // Sent by FFmpeg; see tests/fixtures/ffmpeg/README.md.
        let [first, second, third]: [&[u8]; 3] = [
            include_bytes!("../../../tests/fixtures/ffmpeg/pcmu/0000.bin"),
            include_bytes!("../../../tests/fixtures/ffmpeg/pcmu/0001.bin"),
            include_bytes!("../../../tests/fixtures/ffmpeg/pcmu/0002.bin"),
        ];
        let orders = [
            ([first, second, third], FFMPEG_PCMU_IN_ORDER),
            ([second, first, third], FFMPEG_PCMU_FIRST_TWO_SWAPPED),
            ([first, third, second], FFMPEG_PCMU_LAST_TWO_SWAPPED),
        ];
        for (packets, steps) in orders {
            assert_eq!(
                handle_all(&mut Session::join(Duration::ZERO, config()), &packets),
                expected_from_a1(&packets, &steps)
            );
        }
    }

    #[test]
    fn a_sequence_number_that_wraps_before_the_source_is_valid_is_in_sequence() {
        let [first, second, third] =
            [65535, 0, 20000].map(|sequence_number| packet(SSRC, sequence_number));
        assert_eq!(
            handle_all(
                &mut Session::join(Duration::ZERO, config()),
                &[&first, &second, &third]
            ),
            [
                Ok(received(&first, extended(0, 0xffff))),
                Ok(received(&second, extended(1, 0x0000))),
                Err(Rejected::InvalidSequenceNumber {
                    ssrc: Ssrc::from(SSRC),
                    sequence_number: 20000
                }),
            ]
        );
    }

    #[test]
    fn packets_before_the_source_is_valid_take_their_cycle_from_the_packet_before() {
        let series = [[65535, 1, 2], [0, 65535, 0], [1000, 20000, 20001]].map(|sequence_numbers| {
            sequence_numbers.map(|sequence_number| packet(SSRC, sequence_number))
        });
        let [ahead_across_the_wrap, behind_across_the_wrap, out_of_range] = &series;
        let expected = [
            (
                ahead_across_the_wrap,
                [
                    extended(0, 0xffff),
                    extended(1, 0x0001),
                    extended(1, 0x0002),
                ],
            ),
            (
                behind_across_the_wrap,
                [
                    extended(0, 0x0000),
                    extended(-1, 0xffff),
                    extended(0, 0x0000),
                ],
            ),
            (
                out_of_range,
                [
                    extended(0, 0x03e8),
                    extended(1, 0x4e20),
                    extended(1, 0x4e21),
                ],
            ),
        ]
        .map(|(packets, extended)| {
            let [first, second, third] = packets;
            let [first_extended, second_extended, third_extended] = extended;
            [
                Ok(received(first, first_extended)),
                Ok(received(second, second_extended)),
                Ok(received(third, third_extended)),
            ]
        });
        assert_eq!(
            series
                .each_ref()
                .map(|packets| handle_all(&mut Session::join(Duration::ZERO, config()), packets)),
            expected.map(Vec::from)
        );
    }

    #[test]
    fn each_crossing_back_over_the_wrap_before_the_source_is_valid_is_a_cycle_down() {
        let mut sequence_numbers = vec![(0, 5), (-1, 65500)];
        while let Some(next) = sequence_numbers
            .last()
            .and_then(|&(_, sequence_number): &(i32, u16)| sequence_number.checked_sub(98))
        {
            sequence_numbers.push((-1, next));
        }
        sequence_numbers.push((-2, 36_u16.wrapping_sub(50)));
        let packets: Vec<_> = sequence_numbers
            .iter()
            .map(|&(_, sequence_number)| packet(SSRC, sequence_number))
            .collect();
        let expected: Vec<_> = packets
            .iter()
            .zip(&sequence_numbers)
            .map(|(bytes, &(cycle, sequence_number))| {
                Ok(received(bytes, extended(cycle, sequence_number)))
            })
            .collect();
        assert_eq!(
            (
                sequence_numbers.last(),
                handle_all(&mut Session::join(Duration::ZERO, config()), &packets)
            ),
            (Some(&(-2, 65522)), expected)
        );
    }

    #[test]
    fn a_restart_orders_its_packets_after_every_packet_before_it() {
        let packets = [50000, 50001, 10000, 10001, 10002]
            .map(|sequence_number| packet(SSRC, sequence_number));
        let [first, second, _, fourth, fifth] = &packets;
        assert_eq!(
            handle_all(&mut Session::join(Duration::ZERO, config()), &packets),
            [
                Ok(received(first, extended(0, 0xc350))),
                Ok(received(second, extended(0, 0xc351))),
                Err(Rejected::InvalidSequenceNumber {
                    ssrc: Ssrc::from(SSRC),
                    sequence_number: 10000
                }),
                Ok(received(fourth, extended(1, 0x2711))),
                Ok(received(fifth, extended(1, 0x2712))),
            ]
        );
    }
}
