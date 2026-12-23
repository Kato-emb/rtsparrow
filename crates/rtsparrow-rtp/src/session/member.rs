use core::time::Duration;

use super::Instant;
use super::reception::ReceptionStatistics;
use crate::SsrcIdentifier;
use crate::rtp::{ClockRate, SequenceNumber, Timestamp};

/// How long a member is kept after its BYE packet, so that packets arriving
/// late do not make it a new member (RFC 3550 §6.2.1).
///
/// This crate's choice: two seconds, the misordering that the reception
/// statistics allow at 50 packets per second.
const BYE_DELAY: Duration = Duration::from_secs(2);

/// An entry of the member table (RFC 3550 §6.2.1).
///
/// It is what this participant has recorded about the member, not the member
/// itself, so its states are named after what this participant has validated
/// and received. Whether the member is a sender is not for a state to say: a
/// contributing source sends through a mixer, and the packets of a sender may
/// not have arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Member {
    context: Context,
    state: State,
}

/// What is kept across the states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Context {
    ssrc: SsrcIdentifier,
    /// When the last RTP or RTCP packet from the member arrived, not counting
    /// the BYE packet and the packets after it.
    last_heard: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The member is not yet valid.
    NotYetValid(NotYetValid),
    /// The member is valid, and no RTP data packet has been received from it
    /// since.
    NoDataReceived,
    /// The member is valid, and RTP data packets have been received from it.
    DataReceived(DataReceived),
    /// A BYE packet has been received from the member.
    Left(Left),
}

/// A member that is not yet valid.
///
/// Two RTP data packets with consecutive sequence numbers make it valid: one
/// packet cannot be told from a stray packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NotYetValid {
    /// The sequence number that follows the last RTP data packet, or `None` if
    /// no RTP data packet has been received, which leaves no number to wait
    /// for.
    next: Option<SequenceNumber>,
}

/// A valid member from which RTP data packets have been received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DataReceived {
    statistics: ReceptionStatistics,
    /// When the last RTP data packet arrived.
    last_data: Instant,
}

/// A member from which a BYE packet has been received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Left {
    /// When the BYE packet arrived.
    since: Instant,
}

impl Member {
    /// Creates an entry, not yet valid, for an SSRC or CSRC identifier that
    /// appeared for the first time in a packet that arrived at `arrival`.
    pub(crate) const fn new(ssrc: SsrcIdentifier, arrival: Instant) -> Self {
        Self {
            context: Context {
                ssrc,
                last_heard: arrival,
            },
            state: State::NotYetValid(NotYetValid { next: None }),
        }
    }

    /// Handles an RTP data packet from the member, and returns whether the
    /// packet was counted in the reception statistics.
    pub(crate) fn handle_data(
        &mut self,
        arrival: Instant,
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        clock_rate: ClockRate,
    ) -> bool {
        let (state, counted) = self.state.handle_data(
            &mut self.context,
            arrival,
            sequence_number,
            timestamp,
            clock_rate,
        );
        self.state = state;
        counted
    }

    /// Handles the appearance of the member in the CSRC list of a validated RTP
    /// packet (RFC 3550 §6.3.3).
    ///
    /// A member that is not yet valid becomes valid: this is another packet that
    /// carries its identifier, whether the earlier one carried it as the SSRC or
    /// as a CSRC (RFC 3550 §6.2.1). Do not call it for the packet that created
    /// the entry; [`new`](Self::new) is enough there.
    pub(crate) fn handle_csrc(&mut self, arrival: Instant) {
        self.state = self.state.validate(&mut self.context, arrival);
    }

    /// Handles an SDES chunk that contains the CNAME of the member
    /// (RFC 3550 §6.2.1).
    pub(crate) fn handle_cname(&mut self, arrival: Instant) {
        self.state = self.state.validate(&mut self.context, arrival);
    }

    /// Handles a BYE packet from the member (RFC 3550 §6.2.1).
    pub(crate) fn handle_bye(&mut self, arrival: Instant) {
        self.state = self.state.handle_bye(arrival);
    }

    /// The SSRC identifier of the member.
    pub(crate) const fn ssrc(&self) -> SsrcIdentifier {
        self.context.ssrc
    }

    /// Whether the member is valid and has not left, and so counts as a member
    /// (RFC 3550 §6.3.3).
    pub(crate) const fn is_valid(&self) -> bool {
        match self.state {
            State::NoDataReceived | State::DataReceived(_) => true,
            State::NotYetValid(_) | State::Left(_) => false,
        }
    }

    /// Whether the member is a sender: valid, with an RTP data packet received
    /// within `timeout` before `now` (RFC 3550 §6.3.5).
    ///
    /// A member that is no longer a sender keeps its reception statistics,
    /// which are cumulative since the beginning of reception.
    pub(crate) fn is_active_sender(&self, now: Instant, timeout: Duration) -> bool {
        match self.state {
            State::DataReceived(state) => now.saturating_duration_since(state.last_data) <= timeout,
            State::NotYetValid(_) | State::NoDataReceived | State::Left(_) => false,
        }
    }

    /// Whether the entry is due for deletion: no RTP or RTCP packet has been
    /// received for longer than `timeout` (RFC 3550 §6.3.5), or the delay after
    /// the BYE packet is over, whatever `timeout` is (RFC 3550 §6.2.1).
    ///
    /// The entry itself does not change on a timeout; the member table deletes
    /// it. `timeout` follows from the RTCP transmission interval, which the
    /// entry does not know.
    pub(crate) fn is_timed_out(&self, now: Instant, timeout: Duration) -> bool {
        match self.state {
            State::Left(state) => now.saturating_duration_since(state.since) >= BYE_DELAY,
            State::NotYetValid(_) | State::NoDataReceived | State::DataReceived(_) => {
                now.saturating_duration_since(self.context.last_heard) > timeout
            }
        }
    }
}

impl State {
    fn handle_data(
        self,
        context: &mut Context,
        arrival: Instant,
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        clock_rate: ClockRate,
    ) -> (Self, bool) {
        match self {
            Self::NotYetValid(state) => {
                context.last_heard = arrival;
                state.handle_data(arrival, sequence_number, timestamp, clock_rate)
            }
            Self::NoDataReceived => {
                context.last_heard = arrival;
                let state = DataReceived::new(arrival, sequence_number, timestamp, clock_rate);
                (Self::DataReceived(state), true)
            }
            Self::DataReceived(state) => {
                context.last_heard = arrival;
                state.handle_data(arrival, sequence_number, timestamp, clock_rate)
            }
            // Changing nothing, here and for the other inputs: the entry is timed
            // from its BYE packet, and a packet that arrives late must not move that.
            Self::Left(_) => (self, false),
        }
    }

    fn handle_bye(self, arrival: Instant) -> Self {
        match self {
            Self::NotYetValid(_) | Self::NoDataReceived | Self::DataReceived(_) => {
                Self::Left(Left { since: arrival })
            }
            Self::Left(_) => self,
        }
    }

    /// Makes a member that is not yet valid a valid one.
    fn validate(self, context: &mut Context, arrival: Instant) -> Self {
        match self {
            Self::NotYetValid(_) => {
                context.last_heard = arrival;
                Self::NoDataReceived
            }
            Self::NoDataReceived | Self::DataReceived(_) => {
                context.last_heard = arrival;
                self
            }
            Self::Left(_) => self,
        }
    }
}

impl NotYetValid {
    fn handle_data(
        self,
        arrival: Instant,
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        clock_rate: ClockRate,
    ) -> (State, bool) {
        if self.next == Some(sequence_number) {
            let state = DataReceived::new(arrival, sequence_number, timestamp, clock_rate);
            return (State::DataReceived(state), true);
        }
        let next = Some(sequence_number.wrapping_add(1));
        (State::NotYetValid(Self { next }), false)
    }
}

impl DataReceived {
    /// The state after the first RTP data packet that is counted.
    const fn new(
        arrival: Instant,
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        clock_rate: ClockRate,
    ) -> Self {
        Self {
            statistics: ReceptionStatistics::new(sequence_number, timestamp, arrival, clock_rate),
            last_data: arrival,
        }
    }

    fn handle_data(
        mut self,
        arrival: Instant,
        sequence_number: SequenceNumber,
        timestamp: Timestamp,
        clock_rate: ClockRate,
    ) -> (State, bool) {
        let counted = self
            .statistics
            .update(sequence_number, timestamp, arrival, clock_rate);
        self.last_data = arrival;
        (State::DataReceived(self), counted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSRC: SsrcIdentifier = SsrcIdentifier::new(0x1234_5678);
    const SENDER_TIMEOUT: Duration = Duration::from_secs(10);
    const MEMBER_TIMEOUT: Duration = Duration::from_secs(25);

    const fn at(ms: u64) -> Instant {
        Instant::new(Duration::from_millis(ms))
    }

    fn receive(member: &mut Member, arrival_ms: u64, sequence_number: u16) -> bool {
        member.handle_data(
            at(arrival_ms),
            SequenceNumber::new(sequence_number),
            Timestamp::new(0),
            ClockRate::new(8_000),
        )
    }

    /// A valid member from which no RTP data packet has been received.
    fn without_data() -> Member {
        let mut member = Member::new(SSRC, at(0));
        member.handle_cname(at(0));
        member
    }

    /// A valid member from which the RTP data packet 100 arrived at 0 ms.
    fn with_data() -> Member {
        let mut member = without_data();
        assert!(receive(&mut member, 0, 100));
        member
    }

    /// `member` with nothing but `last_heard` changed.
    fn heard_at(mut member: Member, ms: u64) -> Member {
        member.context.last_heard = at(ms);
        member
    }

    #[test]
    fn a_new_member_is_not_yet_valid() {
        let member = Member::new(SSRC, at(0));
        assert_eq!(member.ssrc(), SSRC);
        assert!(!member.is_valid());
        assert!(!member.is_active_sender(at(0), SENDER_TIMEOUT));
    }

    #[test]
    fn two_consecutive_sequence_numbers_make_a_member_valid() {
        let mut member = Member::new(SSRC, at(0));
        for (arrival_ms, sequence_number, valid) in
            [(0, 10, false), (20, 12, false), (40, 13, true)]
        {
            assert_eq!(receive(&mut member, arrival_ms, sequence_number), valid);
            assert_eq!(member.is_valid(), valid);
            assert_eq!(
                member.is_active_sender(at(arrival_ms), SENDER_TIMEOUT),
                valid
            );
        }
    }

    #[test]
    fn a_cname_makes_a_member_valid() {
        let mut member = Member::new(SSRC, at(0));
        member.handle_cname(at(0));
        assert!(member.is_valid());
        assert!(!member.is_active_sender(at(0), SENDER_TIMEOUT));

        assert!(receive(&mut member, 20, 77));
        assert!(member.is_valid());
        assert!(member.is_active_sender(at(20), SENDER_TIMEOUT));
        assert!(!member.is_timed_out(at(25_020), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(25_021), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_member_made_valid_by_a_cname_does_not_wait_for_the_next_sequence_number() {
        let mut member = Member::new(SSRC, at(0));
        assert!(!receive(&mut member, 0, 10));
        member.handle_cname(at(20));
        assert!(member.is_valid());
        assert!(receive(&mut member, 40, 50));
    }

    #[test]
    fn a_second_appearance_as_a_csrc_makes_a_member_valid() {
        let mut member = Member::new(SSRC, at(0));
        assert!(!member.is_valid());
        member.handle_csrc(at(20));
        assert!(member.is_valid());
        assert!(!member.is_active_sender(at(20), SENDER_TIMEOUT));
        assert!(!member.is_timed_out(at(25_020), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(25_021), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_first_appearance_as_a_csrc_after_an_rtp_packet_makes_a_member_valid() {
        let mut member = Member::new(SSRC, at(0));
        assert!(!receive(&mut member, 0, 10));
        assert!(!member.is_valid());
        member.handle_csrc(at(20));
        assert!(member.is_valid());
        assert!(!member.is_active_sender(at(20), SENDER_TIMEOUT));
    }

    #[test]
    fn a_csrc_or_a_cname_of_a_valid_member_only_shows_it_is_there() {
        for before in [without_data(), with_data()] {
            for handle in [Member::handle_csrc, Member::handle_cname] {
                let mut member = before;
                handle(&mut member, at(500));
                assert_eq!(member, heard_at(before, 500));
            }
        }
    }

    #[test]
    fn a_packet_that_is_not_counted_still_arrived() {
        let mut member = with_data();
        assert!(!receive(&mut member, 20_000, 5100));
        assert!(member.is_active_sender(at(30_000), SENDER_TIMEOUT));
        assert!(!member.is_timed_out(at(45_000), MEMBER_TIMEOUT));
        assert!(receive(&mut member, 20_020, 5101));
    }

    #[test]
    fn a_member_stops_being_a_sender_and_then_times_out() {
        let mut member = with_data();
        member.handle_cname(at(15_000));
        assert!(member.is_active_sender(at(10_000), SENDER_TIMEOUT));
        assert!(!member.is_active_sender(at(10_001), SENDER_TIMEOUT));
        assert!(member.is_valid());

        assert!(!member.is_timed_out(at(40_000), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(40_001), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_member_not_yet_valid_times_out_after_its_last_packet() {
        let mut member = Member::new(SSRC, at(0));
        assert!(!receive(&mut member, 20_000, 10));
        assert!(!member.is_timed_out(at(45_000), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(45_001), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_bye_ends_every_state() {
        for mut member in [Member::new(SSRC, at(0)), without_data(), with_data()] {
            member.handle_bye(at(1_000));
            assert!(!member.is_valid());
            assert!(!member.is_active_sender(at(1_000), SENDER_TIMEOUT));
            for timeout in [Duration::ZERO, MEMBER_TIMEOUT] {
                assert!(!member.is_timed_out(at(2_999), timeout));
                assert!(member.is_timed_out(at(3_000), timeout));
            }
        }
    }

    #[test]
    fn a_member_that_has_left_ignores_late_packets() {
        let mut member = with_data();
        member.handle_bye(at(1_000));
        let left = member;

        assert!(!receive(&mut member, 1_100, 101));
        assert_eq!(member, left);
        member.handle_cname(at(1_200));
        assert_eq!(member, left);
        member.handle_csrc(at(1_300));
        assert_eq!(member, left);
        member.handle_bye(at(1_400));
        assert_eq!(member, left);
    }
}
