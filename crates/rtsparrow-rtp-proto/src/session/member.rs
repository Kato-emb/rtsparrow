use core::time::Duration;

use super::Instant;
use super::reception::ReceptionStatistics;
use crate::ntp;
use crate::rtp::{ClockRate, SequenceNumber, Timestamp};

/// How long a member is kept after its BYE packet, so that packets arriving
/// late do not make it a new member (RFC 3550 §6.2.1).
///
/// This crate's choice: two seconds, the misordering that the reception
/// statistics allow at 50 packets per second.
const BYE_DELAY: Duration = Duration::from_secs(2);

/// The seconds after which the middle 32 bits of an NTP timestamp wrap around
/// (RFC 3550 §4).
const COMPACT_TIMESTAMP_PERIOD_SECS: u64 = 65_536;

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
    /// When the last RTP or RTCP packet from the member arrived, not counting
    /// the BYE packet and the packets after it.
    last_heard: Instant,
    /// When the last RTP data packet from the member arrived, whether it was valid then or
    /// not, and not counting those after the BYE packet. `None` if none has arrived, or if
    /// the sender timeout has passed since.
    last_data: Option<Instant>,
    /// The last sender report from the member, or `None` if none has arrived, not
    /// counting those after the BYE packet.
    last_sender_report: Option<LastSenderReport>,
}

/// What is kept of a sender report for the LSR and DLSR fields of a reception
/// report block (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LastSenderReport {
    /// The middle 32 bits of its NTP timestamp.
    ntp_timestamp: ntp::CompactTimestamp,
    /// When it arrived.
    arrival: Instant,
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
    pub(crate) const fn new(arrival: Instant) -> Self {
        Self {
            context: Context {
                last_heard: arrival,
                last_data: None,
                last_sender_report: None,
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

    /// Handles a sender report from the member. `ntp_timestamp` is its NTP
    /// timestamp.
    ///
    /// It is kept for the LSR and DLSR fields, even if no RTP data packet has been
    /// received from the member: they are about "the most recent RTCP sender
    /// report (SR) packet", and are zero only "if no SR has been received yet"
    /// (RFC 3550 §6.4.1).
    ///
    /// It does not make the member valid (RFC 3550 §6.2.1), but it does put off
    /// the timeout (RFC 3550 §6.3.5).
    pub(crate) fn handle_sender_report(&mut self, arrival: Instant, ntp_timestamp: ntp::Timestamp) {
        self.state
            .handle_sender_report(&mut self.context, arrival, ntp_timestamp);
    }

    /// Handles a receiver report from the member.
    ///
    /// It does not make the member valid (RFC 3550 §6.2.1), but it does put off
    /// the timeout (RFC 3550 §6.3.5).
    pub(crate) fn handle_receiver_report(&mut self, arrival: Instant) {
        self.state.hear(&mut self.context, arrival);
    }

    /// Handles an SDES chunk of the member. `contains_cname` is whether it has a
    /// CNAME item.
    ///
    /// Only "an SDES RTCP packet containing a CNAME" makes the member valid
    /// (RFC 3550 §6.2.1). Any chunk puts off the timeout (RFC 3550 §6.3.5).
    pub(crate) fn handle_sdes_chunk(&mut self, arrival: Instant, contains_cname: bool) {
        if contains_cname {
            self.state = self.state.validate(&mut self.context, arrival);
        } else {
            self.state.hear(&mut self.context, arrival);
        }
    }

    /// Handles an APP packet from the member.
    ///
    /// It does not make the member valid (RFC 3550 §6.2.1), but it does put off
    /// the timeout (RFC 3550 §6.3.5).
    pub(crate) fn handle_app(&mut self, arrival: Instant) {
        self.state.hear(&mut self.context, arrival);
    }

    /// Handles a BYE packet from the member (RFC 3550 §6.2.1).
    pub(crate) fn handle_bye(&mut self, arrival: Instant) {
        self.state = self.state.handle_bye(arrival);
    }

    /// Handles the check of the sender timeout (RFC 3550 §6.3.5): the member is
    /// no longer a sender if no RTP data packet has been received from it for
    /// longer than `timeout`. One that is not a sender yet may then lose its place, see
    /// [`replacement_order`](Self::replacement_order).
    ///
    /// It keeps its reception statistics, which are cumulative since the beginning
    /// of reception.
    pub(crate) fn handle_sender_timeout(&mut self, now: Instant, timeout: Duration) {
        self.context.last_data = self
            .context
            .last_data
            .filter(|last_data| now.saturating_duration_since(*last_data) <= timeout);
    }

    /// Handles the transmission of a report with a reception report block about the
    /// member: the next reporting interval of its reception statistics starts.
    pub(crate) fn handle_report_sent(&mut self) {
        self.state = self.state.handle_report_sent();
    }

    /// Whether the member is valid and has not left, and so counts as a member
    /// (RFC 3550 §6.3.3).
    pub(crate) const fn is_valid(&self) -> bool {
        match self.state {
            State::NoDataReceived | State::DataReceived(_) => true,
            State::NotYetValid(_) | State::Left(_) => false,
        }
    }

    /// Whether the member is a sender: an RTP data packet has been received from it
    /// since it became valid, and since it last timed out as a sender
    /// (RFC 3550 §6.3.5).
    pub(crate) const fn is_sender(&self) -> bool {
        // Not comparing times here: the timeout changes with the RTCP transmission
        // interval, and a longer one would bring back a sender that has timed out.
        match self.state {
            State::DataReceived(_) => self.context.last_data.is_some(),
            State::NotYetValid(_) | State::NoDataReceived | State::Left(_) => false,
        }
    }

    /// Whether the member may lose its place in the member table to a source of RTP
    /// data packets, and in which order: the lowest value first. `None` if it may not: an
    /// RTP data packet has arrived from it and the sender timeout has not passed since, or
    /// it has left.
    ///
    /// A member without reception statistics comes first, as it loses the least, and among
    /// those one that is not yet valid, which does not count as a member.
    // Not only senders keep their places: with more new sources than places, each could lose
    // its place before its second RTP data packet, and none would become a sender. Nor does
    // one that has left lose it: a packet that arrives late would make it a new member
    // (RFC 3550 §6.2.1).
    pub(crate) const fn replacement_order(&self) -> Option<u8> {
        if self.context.last_data.is_some() {
            return None;
        }
        match self.state {
            State::NotYetValid(_) => Some(0),
            State::NoDataReceived => Some(1),
            State::DataReceived(_) => Some(2),
            State::Left(_) => None,
        }
    }

    /// When the last RTP or RTCP packet from the member arrived, not counting the BYE
    /// packet and the packets after it.
    pub(crate) const fn last_heard(&self) -> Instant {
        self.context.last_heard
    }

    /// When the last RTP data packet from the member arrived, or `None` if none has arrived, or
    /// if the sender timeout has passed since.
    pub(crate) const fn last_data(&self) -> Option<Instant> {
        self.context.last_data
    }

    /// The statistics on the reception of its RTP data packets, or `None` if the
    /// member is not valid, has sent no RTP data packet since it became valid, or
    /// has left.
    ///
    /// The entry gives what it has recorded and not a reception report block: the
    /// block needs the SSRC identifier, which is the key of the member table and
    /// not known to the entry.
    pub(crate) const fn reception_statistics(&self) -> Option<&ReceptionStatistics> {
        match &self.state {
            State::DataReceived(state) => Some(&state.statistics),
            State::NotYetValid(_) | State::NoDataReceived | State::Left(_) => None,
        }
    }

    /// The middle 32 bits of the NTP timestamp of the last sender report. "If no
    /// SR has been received yet, the field is set to zero" (RFC 3550 §6.4.1).
    pub(crate) fn last_sr(&self) -> ntp::CompactTimestamp {
        self.context
            .last_sender_report
            .map_or(ntp::CompactTimestamp::new(0), |report| report.ntp_timestamp)
    }

    /// The delay from the arrival of the last sender report to `now`, modulo 65536
    /// seconds, or zero if no sender report has been received (RFC 3550 §6.4.1).
    pub(crate) fn delay_since_last_sr(&self, now: Instant) -> ntp::CompactDuration {
        let elapsed = self
            .context
            .last_sender_report
            .map_or(Duration::ZERO, |report| {
                now.saturating_duration_since(report.arrival)
            });
        // Not the largest value for a longer delay: the source subtracts this and the
        // LSR field from the time it receives the block, and both of those wrap around
        // after 65536 seconds. Only a delay modulo the same gives the round-trip time.
        let elapsed = Duration::new(
            elapsed.as_secs() % COMPACT_TIMESTAMP_PERIOD_SECS,
            elapsed.subsec_nanos(),
        );
        ntp::CompactDuration::from_duration(elapsed).unwrap_or(ntp::CompactDuration::new(0))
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
                context.last_data = Some(arrival);
                state.handle_data(arrival, sequence_number, timestamp, clock_rate)
            }
            Self::NoDataReceived => {
                context.last_heard = arrival;
                context.last_data = Some(arrival);
                let state = DataReceived::new(arrival, sequence_number, timestamp, clock_rate);
                (Self::DataReceived(state), true)
            }
            Self::DataReceived(state) => {
                context.last_heard = arrival;
                context.last_data = Some(arrival);
                state.handle_data(arrival, sequence_number, timestamp, clock_rate)
            }
            // Changing nothing, here and for the other inputs: the entry is timed
            // from its BYE packet, and a packet that arrives late must not move that.
            Self::Left(_) => (self, false),
        }
    }

    /// Keeps the sender report, which leaves the state as it is.
    const fn handle_sender_report(
        self,
        context: &mut Context,
        arrival: Instant,
        ntp_timestamp: ntp::Timestamp,
    ) {
        match self {
            Self::NotYetValid(_) | Self::NoDataReceived | Self::DataReceived(_) => {
                context.last_heard = arrival;
                context.last_sender_report = Some(LastSenderReport {
                    ntp_timestamp: ntp_timestamp.compact(),
                    arrival,
                });
            }
            Self::Left(_) => {}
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

    fn handle_report_sent(self) -> Self {
        match self {
            Self::DataReceived(state) => state.handle_report_sent(),
            Self::NotYetValid(_) | Self::NoDataReceived | Self::Left(_) => self,
        }
    }

    /// Records that a packet from the member arrived, which leaves the state as
    /// it is.
    const fn hear(self, context: &mut Context, arrival: Instant) {
        match self {
            Self::NotYetValid(_) | Self::NoDataReceived | Self::DataReceived(_) => {
                context.last_heard = arrival;
            }
            Self::Left(_) => {}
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
        (State::DataReceived(self), counted)
    }

    fn handle_report_sent(mut self) -> State {
        self.statistics.start_reporting_interval();
        State::DataReceived(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER_TIMEOUT: Duration = Duration::from_secs(10);
    const MEMBER_TIMEOUT: Duration = Duration::from_secs(25);
    const NTP_TIMESTAMP: ntp::Timestamp = ntp::Timestamp::new(0x1234_5678, 0x9abc_def0);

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
        let mut member = Member::new(at(0));
        member.handle_sdes_chunk(at(0), true);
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
        let member = Member::new(at(0));
        assert!(!member.is_valid());
        assert!(!member.is_sender());
    }

    #[test]
    fn two_consecutive_sequence_numbers_make_a_member_valid() {
        let mut member = Member::new(at(0));
        for (arrival_ms, sequence_number, valid) in
            [(0, 10, false), (20, 12, false), (40, 13, true)]
        {
            assert_eq!(receive(&mut member, arrival_ms, sequence_number), valid);
            assert_eq!(member.is_valid(), valid);
            assert_eq!(member.is_sender(), valid);
        }
    }

    #[test]
    fn a_cname_makes_a_member_valid() {
        let mut member = Member::new(at(0));
        member.handle_sdes_chunk(at(0), true);
        assert!(member.is_valid());
        assert!(!member.is_sender());

        assert!(receive(&mut member, 20, 77));
        assert!(member.is_valid());
        assert!(member.is_sender());
        assert!(!member.is_timed_out(at(25_020), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(25_021), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_member_made_valid_by_a_cname_does_not_wait_for_the_next_sequence_number() {
        let mut member = Member::new(at(0));
        assert!(!receive(&mut member, 0, 10));
        member.handle_sdes_chunk(at(20), true);
        assert!(member.is_valid());
        assert!(receive(&mut member, 40, 50));
    }

    #[test]
    fn a_second_appearance_as_a_csrc_makes_a_member_valid() {
        let mut member = Member::new(at(0));
        assert!(!member.is_valid());
        member.handle_csrc(at(20));
        assert!(member.is_valid());
        assert!(!member.is_sender());
        assert!(!member.is_timed_out(at(25_020), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(25_021), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_first_appearance_as_a_csrc_after_an_rtp_packet_makes_a_member_valid() {
        let mut member = Member::new(at(0));
        assert!(!receive(&mut member, 0, 10));
        assert!(!member.is_valid());
        member.handle_csrc(at(20));
        assert!(member.is_valid());
        assert!(!member.is_sender());
    }

    #[test]
    fn a_csrc_or_a_cname_of_a_valid_member_only_shows_it_is_there() {
        for before in [without_data(), with_data()] {
            for handle in [Member::handle_csrc, |member: &mut Member, arrival| {
                member.handle_sdes_chunk(arrival, true);
            }] {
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
        member.handle_sender_timeout(at(30_000), SENDER_TIMEOUT);
        assert!(member.is_sender());
        assert!(!member.is_timed_out(at(45_000), MEMBER_TIMEOUT));
        assert!(receive(&mut member, 20_020, 5101));
    }

    #[test]
    fn a_member_stops_being_a_sender_and_then_times_out() {
        let mut member = with_data();
        member.handle_sdes_chunk(at(15_000), true);
        member.handle_sender_timeout(at(10_000), SENDER_TIMEOUT);
        assert!(member.is_sender());
        member.handle_sender_timeout(at(10_001), SENDER_TIMEOUT);
        assert!(!member.is_sender());
        assert!(member.is_valid());

        assert!(!member.is_timed_out(at(40_000), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(40_001), MEMBER_TIMEOUT));
    }

    #[test]
    fn only_an_rtp_packet_makes_a_timed_out_sender_a_sender_again() {
        let mut member = with_data();
        member.handle_sender_timeout(at(10_001), SENDER_TIMEOUT);
        member.handle_sender_timeout(at(10_001), Duration::from_secs(20));
        member.handle_sdes_chunk(at(10_001), true);
        assert!(!member.is_sender());
        assert!(receive(&mut member, 10_020, 101));
        assert!(member.is_sender());
    }

    #[test]
    fn a_member_not_yet_valid_times_out_after_its_last_packet() {
        let mut member = Member::new(at(0));
        assert!(!receive(&mut member, 20_000, 10));
        assert!(!member.is_timed_out(at(45_000), MEMBER_TIMEOUT));
        assert!(member.is_timed_out(at(45_001), MEMBER_TIMEOUT));
    }

    #[test]
    fn a_bye_ends_every_state() {
        for mut member in [Member::new(at(0)), without_data(), with_data()] {
            member.handle_bye(at(1_000));
            assert!(!member.is_valid());
            assert!(!member.is_sender());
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
        member.handle_sdes_chunk(at(1_200), true);
        assert_eq!(member, left);
        member.handle_csrc(at(1_300));
        assert_eq!(member, left);
        member.handle_bye(at(1_400));
        assert_eq!(member, left);
    }

    /// The inputs from RTCP that never make a member valid.
    const NOT_VALIDATING: [fn(&mut Member, Instant); 4] = [
        |member, arrival| member.handle_sender_report(arrival, NTP_TIMESTAMP),
        Member::handle_receiver_report,
        Member::handle_app,
        |member, arrival| member.handle_sdes_chunk(arrival, false),
    ];

    #[test]
    fn the_most_recent_sender_report_is_kept_in_every_state_before_the_bye() {
        for before in [Member::new(at(0)), without_data(), with_data()] {
            let mut member = before;
            member.handle_sender_report(at(400), ntp::Timestamp::new(1, 0));
            member.handle_sender_report(at(500), NTP_TIMESTAMP);
            let expected = Member {
                context: Context {
                    last_heard: at(500),
                    last_sender_report: Some(LastSenderReport {
                        ntp_timestamp: ntp::CompactTimestamp::new(0x5678_9abc),
                        arrival: at(500),
                    }),
                    ..before.context
                },
                ..before
            };
            assert_eq!(member, expected);
        }
    }

    #[test]
    fn a_sender_report_before_the_first_counted_rtp_data_packet_stays() {
        let mut waiting = Member::new(at(0));
        assert!(!receive(&mut waiting, 0, 10));
        for mut member in [waiting, without_data()] {
            member.handle_sender_report(at(500), NTP_TIMESTAMP);
            let kept = member.context.last_sender_report;
            assert!(kept.is_some());
            assert!(receive(&mut member, 520, 11));
            assert!(member.is_sender());
            assert_eq!(member.context.last_sender_report, kept);
        }
    }

    #[test]
    fn a_sender_report_before_the_member_is_valid_stays() {
        let mut member = Member::new(at(0));
        member.handle_sender_report(at(500), NTP_TIMESTAMP);
        let kept = member.context.last_sender_report;
        assert!(kept.is_some());
        member.handle_sdes_chunk(at(500), true);
        assert!(member.is_valid());
        assert_eq!(member.context.last_sender_report, kept);
    }

    #[test]
    fn rtcp_without_a_cname_does_not_make_a_member_valid() {
        for handle in NOT_VALIDATING {
            let mut member = Member::new(at(0));
            handle(&mut member, at(500));
            assert!(!member.is_valid());
            assert!(!member.is_timed_out(at(25_500), MEMBER_TIMEOUT));
            assert!(member.is_timed_out(at(25_501), MEMBER_TIMEOUT));
        }
    }

    #[test]
    fn a_member_that_has_left_ignores_late_rtcp_without_a_cname() {
        let mut member = with_data();
        member.handle_bye(at(1_000));
        let left = member;
        for handle in NOT_VALIDATING {
            handle(&mut member, at(1_100));
            assert_eq!(member, left);
        }
    }

    /// A member from which a BYE packet arrived after RTP data packets.
    fn left() -> Member {
        let mut member = with_data();
        member.handle_bye(at(1_000));
        member
    }

    #[test]
    fn only_a_member_with_data_has_reception_statistics() {
        assert!(with_data().reception_statistics().is_some());
        for member in [Member::new(at(0)), without_data(), left()] {
            assert_eq!(member.reception_statistics(), None);
        }
    }

    #[test]
    fn without_a_sender_report_its_timestamp_and_delay_are_zero() {
        let member = with_data();
        assert_eq!(member.last_sr(), ntp::CompactTimestamp::new(0));
        assert_eq!(
            member.delay_since_last_sr(at(3_500)),
            ntp::CompactDuration::new(0)
        );
    }

    #[test]
    fn the_delay_since_the_last_sender_report_wraps_around() {
        let mut member = with_data();
        member.handle_sender_report(at(1_000), NTP_TIMESTAMP);
        assert_eq!(member.last_sr(), ntp::CompactTimestamp::new(0x5678_9abc));
        for (now_ms, delay) in [
            (500, 0),
            (1_000, 0),
            (3_500, 163_840),
            (70_001_000, 292_552_704),
        ] {
            assert_eq!(
                member.delay_since_last_sr(at(now_ms)),
                ntp::CompactDuration::new(delay)
            );
        }
    }

    #[test]
    fn a_report_sent_starts_a_reporting_interval() {
        let received = |member: &Member| {
            member
                .reception_statistics()
                .map(ReceptionStatistics::has_received_in_interval)
        };
        let mut member = with_data();
        assert_eq!(received(&member), Some(true));
        member.handle_report_sent();
        assert_eq!(received(&member), Some(false));

        for before in [Member::new(at(0)), without_data(), left()] {
            let mut member = before;
            member.handle_report_sent();
            assert_eq!(member, before);
        }
    }
}
