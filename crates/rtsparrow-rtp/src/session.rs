//! The receiving side of an RTP session: the sources heard, and the sequence
//! numbers of their packets.

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use core::fmt;

use crate::packet::{self, Packet, Ssrc};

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
/// The default of [`Config::with_max_sources`].
const DEFAULT_MAX_SOURCES: usize = 64;

/// The state of the receiving side of one RTP session: the sources it has
/// heard, each with the sequence numbers of its packets.
///
/// RTP session, RFC 3550 §3; source identifier table, RFC 3550 §8.2
///
/// Each datagram is passed to [`handle_rtp`](Self::handle_rtp), which returns
/// one result for it and keeps nothing of it. A rejected packet changes
/// nothing but the state of its source, and the session can take the next
/// datagram after any result.
///
/// A source is created by its first packet, which is returned as any other.
/// Following the procedure of RFC 3550 Appendix A.1, the source is not valid
/// until its sequence numbers have been consecutive; until then, every packet
/// of it is returned, whatever its sequence number. The session tracks at most
/// [`Config::with_max_sources`] sources; when that many are tracked, a packet
/// of a new source is rejected with [`Rejected::SourceIdentifierTableFull`], and the
/// sources already tracked are kept.
#[derive(Debug, Clone)]
pub struct Session {
    max_sources: usize,
    sources: BTreeMap<u32, Source>,
}

impl Session {
    /// Starts a session that has heard no source.
    pub fn new(config: Config) -> Self {
        Self {
            max_sources: config.max_sources,
            sources: BTreeMap::new(),
        }
    }

    /// Takes one datagram as an RTP packet, and returns it with what the
    /// session knows of it, or why it is rejected.
    ///
    /// Following RFC 3550 Appendix A.1, a new source becomes valid with its
    /// second packet in sequence. Until then, its packets are returned from the
    /// first, and their sequence numbers are not checked against a range; a
    /// packet out of sequence starts the count over. Once the source is valid,
    /// a sequence number is valid if it is less than 3000 ahead of the highest
    /// one received, or less than 100 behind it: the acceptable range. A packet behind is a duplicate or a
    /// packet reordered; both are accepted, and duplicates are not detected.
    ///
    /// # Errors
    ///
    /// - [`Rejected::InvalidHeader`]: the datagram fails the validity check of
    ///   the RTP header that [`Packet::decode`] makes.
    /// - [`Rejected::SourceIdentifierTableFull`]: the packet is of a new source, and the
    ///   session tracks as many sources as it may.
    /// - [`Rejected::InvalidSequenceNumber`]: the source is valid, and the
    ///   sequence number is out of the acceptable range. If the next packet of
    ///   the source carries the next higher sequence number, and that is out of
    ///   the acceptable range too, it is taken as the valid start of a new
    ///   packet sequence, after an extended dropout or a restart of the source:
    ///   that packet is accepted, and the source is tracked from it.
    pub fn handle_rtp<'a>(&mut self, bytes: &'a [u8]) -> Result<Received<'a>, Rejected> {
        let packet = Packet::decode(bytes).map_err(Rejected::InvalidHeader)?;
        let ssrc = packet.ssrc();
        let sequence_number = packet.sequence_number();
        let is_full = self.sources.len() >= self.max_sources;
        let outcome = match self.sources.entry(ssrc.get()) {
            Entry::Occupied(entry) => entry.into_mut().handle(sequence_number),
            Entry::Vacant(_) if is_full => {
                return Err(Rejected::SourceIdentifierTableFull { ssrc });
            }
            Entry::Vacant(entry) => {
                let (source, outcome) = Source::new(sequence_number);
                entry.insert(source);
                outcome
            }
        };
        match outcome {
            Outcome::Accepted(extended_sequence_number) => Ok(Received {
                packet,
                extended_sequence_number,
            }),
            Outcome::InvalidSequenceNumber => Err(Rejected::InvalidSequenceNumber {
                ssrc,
                sequence_number,
            }),
        }
    }
}

/// The settings of a [`Session`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Config {
    max_sources: usize,
}

impl Config {
    /// The default settings.
    pub fn new() -> Self {
        Self {
            max_sources: DEFAULT_MAX_SOURCES,
        }
    }

    /// Sets how many sources the session tracks at once; 64 by default.
    ///
    /// A packet of a new source is rejected while that many are tracked. With
    /// 0, every packet is rejected.
    #[must_use]
    pub fn with_max_sources(mut self, max_sources: usize) -> Self {
        self.max_sources = max_sources;
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// A packet the session accepted, with what the session knows of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Received<'a> {
    packet: Packet<'a>,
    extended_sequence_number: ExtendedSequenceNumber,
}

impl<'a> Received<'a> {
    /// The packet, as [`Packet::decode`] read it.
    pub fn packet(&self) -> Packet<'a> {
        self.packet
    }

    /// The sequence number of the packet, with the cycles of its source
    /// counted.
    pub fn extended_sequence_number(&self) -> ExtendedSequenceNumber {
        self.extended_sequence_number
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
/// (RFC 3550 §6.4.1).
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

/// Why a session did not accept a packet: a mistake of the sender, or a limit
/// of the session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Rejected {
    /// The datagram fails the validity check of the RTP header that
    /// [`Packet::decode`] makes.
    InvalidHeader(packet::Error),
    /// The source identifier table holds as many sources as the session
    /// tracks, and the packet is of a new one.
    #[non_exhaustive]
    SourceIdentifierTableFull {
        /// The SSRC of the packet.
        ssrc: Ssrc,
    },
    /// The source is valid, and the sequence number is out of the acceptable
    /// range. If the next packet of the source carries the next higher
    /// sequence number, that packet is accepted.
    #[non_exhaustive]
    InvalidSequenceNumber {
        /// The SSRC of the packet.
        ssrc: Ssrc,
        /// The sequence number of the packet.
        sequence_number: u16,
    },
}

impl fmt::Display for Rejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidHeader(_) => write!(
                formatter,
                "the datagram fails the validity check of the RTP header"
            ),
            Self::SourceIdentifierTableFull { ssrc } => write!(
                formatter,
                "new SSRC {:#010x} was rejected because the source identifier table is full",
                ssrc.get()
            ),
            Self::InvalidSequenceNumber {
                ssrc,
                sequence_number,
            } => write!(
                formatter,
                "sequence number {sequence_number} of SSRC {:#010x} is out of the acceptable range",
                ssrc.get()
            ),
        }
    }
}

impl core::error::Error for Rejected {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidHeader(error) => Some(error),
            Self::SourceIdentifierTableFull { .. } | Self::InvalidSequenceNumber { .. } => None,
        }
    }
}

/// What the session keeps of one source.
#[derive(Debug, Clone)]
struct Source {
    /// The cycles of the sequence number counted so far, shifted left by 16
    /// bits, from [`FIRST_CYCLES`].
    cycles: u64,
    /// The highest sequence number received; before the source is valid, the
    /// last one.
    highest_sequence_number: u16,
    state: State,
}

/// Whether a source is valid, with what exists only in that state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Not valid yet.
    NotValid {
        /// The packets in sequence still needed, at least one.
        remaining: u8,
    },
    /// Valid.
    Valid,
    /// Valid, and the last packet rejected carried a bad sequence number.
    ValidAfterBadSequenceNumber {
        /// The sequence number after the bad one.
        next_higher: u16,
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
enum Outcome {
    Accepted(ExtendedSequenceNumber),
    InvalidSequenceNumber,
}

impl Source {
    /// A source whose first packet carries `sequence_number`, and what it made
    /// of that packet.
    fn new(sequence_number: u16) -> (Self, Outcome) {
        let source = Self {
            cycles: FIRST_CYCLES,
            highest_sequence_number: sequence_number,
            state: NOT_VALID_AFTER_ONE_IN_SEQUENCE,
        };
        let outcome = Outcome::Accepted(extend(source.cycles, sequence_number));
        (source, outcome)
    }

    /// Takes the sequence number of a later packet.
    fn handle(&mut self, sequence_number: u16) -> Outcome {
        let next_higher = match self.state {
            State::ValidAfterBadSequenceNumber { next_higher } => Some(next_higher),
            State::NotValid { .. } | State::Valid => None,
        };
        let observation = classify(self.highest_sequence_number, next_higher, sequence_number);
        match (self.state, observation) {
            (State::NotValid { remaining }, Observation::Next) => {
                let extended = self.advance(sequence_number);
                self.state = match remaining.saturating_sub(1) {
                    0 => State::Valid,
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
            (_, Observation::Next | Observation::Ahead) => {
                Outcome::Accepted(self.advance(sequence_number))
            }
            (_, Observation::Behind) => {
                Outcome::Accepted(extend(self.cycles_behind(sequence_number), sequence_number))
            }
            (_, Observation::NewPacketSequence) => {
                let extended = self.start_new_packet_sequence(sequence_number);
                self.state = State::Valid;
                Outcome::Accepted(extended)
            }
            (_, Observation::OutOfRange) => {
                self.state = State::ValidAfterBadSequenceNumber {
                    next_higher: sequence_number.wrapping_add(1),
                };
                Outcome::InvalidSequenceNumber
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

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    const SSRC: u32 = 0x1234_5678;

    /// One line of what the code of RFC 3550 Appendix A.1 did with a
    /// sequence number; see tests/fixtures/rfc3550-a1/README.md.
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

    // Output of the code of RFC 3550 Appendix A.1; see
    // tests/fixtures/rfc3550-a1/README.md.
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

    /// A version 2 packet of payload type 96 from `ssrc`, with no CSRC list,
    /// header extension, padding or payload.
    fn packet(ssrc: u32, sequence_number: u16) -> Vec<u8> {
        let [sequence_high, sequence_low] = sequence_number.to_be_bytes();
        let mut bytes = vec![0x80, 96, sequence_high, sequence_low, 0, 0, 0, 0];
        bytes.extend_from_slice(&ssrc.to_be_bytes());
        bytes
    }

    /// The extended sequence number of `sequence_number` in the cycle `cycle`,
    /// counted from that of the first packet of a source.
    fn extended(cycle: i32, sequence_number: u16) -> u64 {
        let cycles = FIRST_CYCLES
            .checked_add_signed(i64::from(cycle).checked_mul(1 << 16).unwrap())
            .unwrap();
        cycles | u64::from(sequence_number)
    }

    fn received(bytes: &[u8], extended_sequence_number: u64) -> Received<'_> {
        Received {
            packet: Packet::decode(bytes).unwrap(),
            extended_sequence_number: ExtendedSequenceNumber(extended_sequence_number),
        }
    }

    fn handle_all<'a, B: AsRef<[u8]>>(
        session: &mut Session,
        packets: &'a [B],
    ) -> Vec<Result<Received<'a>, Rejected>> {
        packets
            .iter()
            .map(|bytes| session.handle_rtp(bytes.as_ref()))
            .collect()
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
            handle_all(&mut Session::new(Config::new()), &packets),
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
            include_bytes!("../tests/fixtures/ffmpeg/pcmu/0000.bin"),
            include_bytes!("../tests/fixtures/ffmpeg/pcmu/0001.bin"),
            include_bytes!("../tests/fixtures/ffmpeg/pcmu/0002.bin"),
        ];
        let orders = [
            ([first, second, third], FFMPEG_PCMU_IN_ORDER),
            ([second, first, third], FFMPEG_PCMU_FIRST_TWO_SWAPPED),
            ([first, third, second], FFMPEG_PCMU_LAST_TWO_SWAPPED),
        ];
        for (packets, steps) in orders {
            assert_eq!(
                handle_all(&mut Session::new(Config::new()), &packets),
                expected_from_a1(&packets, &steps)
            );
        }
    }

    /// The number of sources and the datagrams of a series of the
    /// `rtp_session` fuzz target; see tests/fixtures/session/README.md.
    fn split_series(bytes: &[u8]) -> (usize, Vec<&[u8]>) {
        let (&max_sources, mut rest) = bytes.split_first().unwrap();
        let mut datagrams = vec![];
        while let Some((&[high, low], after_length)) = rest.split_first_chunk::<2>() {
            let (datagram, after) = after_length
                .split_at_checked(usize::from(u16::from_be_bytes([high, low])))
                .unwrap();
            datagrams.push(datagram);
            rest = after;
        }
        (usize::from(max_sources), datagrams)
    }

    #[test]
    fn series_of_the_packets_ffmpeg_sent_are_tracked_by_source() {
        // Framed from the packets FFmpeg sent; see
        // tests/fixtures/session/README.md.
        const SERIES: [&[u8]; 5] = [
            include_bytes!("../tests/fixtures/session/streams/0000.bin"),
            include_bytes!("../tests/fixtures/session/streams/0001.bin"),
            include_bytes!("../tests/fixtures/session/streams/0002.bin"),
            include_bytes!("../tests/fixtures/session/streams/0003.bin"),
            include_bytes!("../tests/fixtures/session/streams/0004.bin"),
        ];
        let h264 = (0x03e8..=0x03f0).map(|sequence_number| Ok(extended(0, sequence_number)));
        let pcmu = vec![
            Ok(extended(0, 0xfffe)),
            Ok(extended(0, 0xffff)),
            Ok(extended(1, 0x0000)),
        ];
        let pcmu_rejected = vec![
            Err(Rejected::SourceIdentifierTableFull {
                ssrc: Ssrc::from(0x8765_4321),
            });
            3
        ];
        let taking_turns = |second: Vec<Result<u64, Rejected>>| -> Vec<Result<u64, Rejected>> {
            let mut h264 = h264.clone();
            let mut turns: Vec<_> = second
                .into_iter()
                .flat_map(|result| [h264.next().unwrap(), result])
                .collect();
            turns.extend(h264);
            turns
        };
        let expected: [(usize, Vec<Result<u64, Rejected>>); 5] = [
            (64, pcmu.clone()),
            (64, h264.clone().collect()),
            (
                64,
                vec![
                    Ok(extended(0, 0xffff)),
                    Ok(extended(0, 0xfffe)),
                    Ok(extended(1, 0x0000)),
                ],
            ),
            (64, taking_turns(pcmu)),
            (1, taking_turns(pcmu_rejected)),
        ];
        for (bytes, (expected_max_sources, expected)) in SERIES.into_iter().zip(expected) {
            let (max_sources, datagrams) = split_series(bytes);
            let read = handle_all(
                &mut Session::new(Config::new().with_max_sources(max_sources)),
                &datagrams,
            );
            let expected_len = expected.len();
            let expected: Vec<_> = datagrams
                .iter()
                .zip(&expected)
                .map(|(datagram, result)| {
                    result.clone().map(|extended| received(datagram, extended))
                })
                .collect();
            assert_eq!(
                (max_sources, datagrams.len(), read),
                (expected_max_sources, expected_len, expected)
            );
        }
    }

    #[test]
    fn a_sequence_number_that_wraps_before_the_source_is_valid_is_in_sequence() {
        let [first, second, third] =
            [65535, 0, 20000].map(|sequence_number| packet(SSRC, sequence_number));
        assert_eq!(
            handle_all(&mut Session::new(Config::new()), &[&first, &second, &third]),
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
                .map(|packets| handle_all(&mut Session::new(Config::new()), packets)),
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
                handle_all(&mut Session::new(Config::new()), &packets)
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
            handle_all(&mut Session::new(Config::new()), &packets),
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

    #[test]
    fn sources_that_take_turns_are_tracked_apart() {
        let packets = [(1, 1000), (2, 5000), (1, 1001), (2, 5001), (1, 1002)]
            .map(|(ssrc, sequence_number)| packet(ssrc, sequence_number));
        let [first, second, third, fourth, fifth] = &packets;
        assert_eq!(
            handle_all(&mut Session::new(Config::new()), &packets),
            [
                Ok(received(first, extended(0, 0x03e8))),
                Ok(received(second, extended(0, 0x1388))),
                Ok(received(third, extended(0, 0x03e9))),
                Ok(received(fourth, extended(0, 0x1389))),
                Ok(received(fifth, extended(0, 0x03ea))),
            ]
        );
    }

    #[test]
    fn a_full_source_identifier_table_rejects_a_new_source_and_keeps_the_others() {
        let packets = [
            (1, 1000),
            (2, 5000),
            (3, 9000),
            (1, 1001),
            (2, 5001),
            (3, 9001),
        ]
        .map(|(ssrc, sequence_number)| packet(ssrc, sequence_number));
        let [first, second, _, fourth, fifth, _] = &packets;
        assert_eq!(
            handle_all(
                &mut Session::new(Config::new().with_max_sources(2)),
                &packets
            ),
            [
                Ok(received(first, extended(0, 0x03e8))),
                Ok(received(second, extended(0, 0x1388))),
                Err(Rejected::SourceIdentifierTableFull {
                    ssrc: Ssrc::from(3)
                }),
                Ok(received(fourth, extended(0, 0x03e9))),
                Ok(received(fifth, extended(0, 0x1389))),
                Err(Rejected::SourceIdentifierTableFull {
                    ssrc: Ssrc::from(3)
                }),
            ]
        );
    }

    #[test]
    fn a_session_that_tracks_no_source_rejects_every_packet() {
        let bytes = packet(SSRC, 1000);
        assert_eq!(
            Session::new(Config::new().with_max_sources(0)).handle_rtp(&bytes),
            Err(Rejected::SourceIdentifierTableFull {
                ssrc: Ssrc::from(SSRC)
            })
        );
    }

    #[test]
    fn a_datagram_that_fails_the_header_validity_check_is_rejected_and_changes_nothing() {
        let [first, second] = [1000, 1001].map(|sequence_number| packet(SSRC, sequence_number));
        assert_eq!(
            handle_all(
                &mut Session::new(Config::new()),
                &[first.as_slice(), &[0x80], &second]
            ),
            [
                Ok(received(&first, extended(0, 0x03e8))),
                Err(Rejected::InvalidHeader(
                    packet::Error::FixedHeaderTruncated { length: 1 }
                )),
                Ok(received(&second, extended(0, 0x03e9))),
            ]
        );
    }

    #[test]
    fn the_default_config_tracks_64_sources() {
        let packets: Vec<Vec<u8>> = (0..=64).map(|ssrc| packet(ssrc, 1000)).collect();
        let mut expected: Vec<_> = packets
            .iter()
            .take(64)
            .map(|bytes| Ok(received(bytes, extended(0, 0x03e8))))
            .collect();
        expected.push(Err(Rejected::SourceIdentifierTableFull {
            ssrc: Ssrc::from(64),
        }));
        assert_eq!(
            handle_all(&mut Session::new(Config::default()), &packets),
            expected
        );
    }
}
