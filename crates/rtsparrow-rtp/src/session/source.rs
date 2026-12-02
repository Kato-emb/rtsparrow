//! One source of a session: whether it is valid, its sequence numbers and
//! reception statistics, its last sender report, and where it stands among the
//! members and senders.

mod sequence_numbers;

use core::time::Duration;

use super::ClockRate;
use crate::packet::{Ssrc, Timestamp};
use crate::rtcp;
pub use sequence_numbers::ExtendedSequenceNumber;
pub(super) use sequence_numbers::Outcome;
use sequence_numbers::SequenceNumbers;
#[cfg(test)]
pub(super) use sequence_numbers::tests::extended;

/// Units of the delay since last SR in a second.
const DELAY_UNITS_PER_SECOND: u128 = 65_536;
/// Nanoseconds in a second.
const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;

/// What a session knows of one source: whether it is valid, its reception
/// statistics, and its last sender report.
///
/// synchronization source, RFC 3550 §3
///
/// The reception statistics count the RTP packets accepted from the packet
/// that made the sequence numbers of the source valid on (RFC 3550 Appendix
/// A.1); before that packet, and for a source no RTP packet has come from,
/// each reads 0.
#[derive(Debug, Clone)]
pub struct Source {
    /// The sequence numbers of its RTP packets, from the first one received.
    sequence_numbers: Option<SequenceNumbers>,
    cname: CnameReceipt,
    last_sender_report: Option<LastSenderReport>,
    /// The last time the source was heard: an RTP packet of it accepted, or
    /// listing it as a CSRC; an RTCP packet with its SSRC; or the entry
    /// created.
    last_heard: Duration,
    participation: Participation,
}

impl Source {
    /// Whether the source is valid: its RTP packets have been in sequence,
    /// or a source description has carried a CNAME for it (RFC 3550 §6.2.1).
    pub fn is_valid(&self) -> bool {
        self.cname == CnameReceipt::Received
            || self
                .sequence_numbers
                .as_ref()
                .is_some_and(SequenceNumbers::is_valid)
    }

    /// The packets expected less the packets received, clamped to the 24-bit
    /// signed range, -8388608 to 8388607: negative where packets were
    /// duplicated.
    ///
    /// The packets expected run from the initial sequence number received,
    /// that of the packet that made the source valid or that started a new
    /// packet sequence, to the extended highest sequence number received.
    /// Packets that arrive late are not lost.
    ///
    /// cumulative number of packets lost, RFC 3550 §6.4.1
    pub fn cumulative_number_of_packets_lost(&self) -> i32 {
        self.sequence_numbers
            .as_ref()
            .map_or(0, SequenceNumbers::cumulative_number_of_packets_lost)
    }

    /// The highest sequence number received, in its lower 16 bits, with the
    /// count of the sequence number cycles since the initial sequence number
    /// received in its upper 16 bits.
    ///
    /// extended highest sequence number received, RFC 3550 §6.4.1
    pub fn extended_highest_sequence_number_received(&self) -> u32 {
        self.sequence_numbers.as_ref().map_or(
            0,
            SequenceNumbers::extended_highest_sequence_number_received,
        )
    }

    /// The estimate of how much the interarrival time of the RTP packets
    /// varies, in RTP timestamp units.
    ///
    /// interarrival jitter, RFC 3550 §6.4.1
    pub fn interarrival_jitter(&self) -> u32 {
        self.sequence_numbers
            .as_ref()
            .map_or(0, SequenceNumbers::interarrival_jitter)
    }

    /// The last sender report received from the source, if any.
    pub fn last_sender_report(&self) -> Option<LastSenderReport> {
        self.last_sender_report
    }

    /// Whether a BYE has been received for the source.
    ///
    /// The source is then no longer counted among the members and the
    /// senders, whatever packets of it follow. Until the session starts to
    /// leave ([`Session::leave`](super::Session::leave)), its entry is removed once it has not been
    /// heard for the time a member times out after; from then on, no source
    /// times out.
    pub fn has_received_bye(&self) -> bool {
        self.participation == Participation::ByeReceived
    }

    /// The reception report block of the source `ssrc` in a report sent at
    /// `now`; `None` where no RTP packet has been counted since the last
    /// report.
    pub(super) fn reception_report_block(
        &self,
        ssrc: Ssrc,
        now: Duration,
    ) -> Option<rtcp::ReceptionReportBlock> {
        let sequence_numbers = self.sequence_numbers.as_ref()?;
        if !sequence_numbers.has_received_since_last_report() {
            return None;
        }
        let (last_sr_timestamp, delay_since_last_sr) =
            self.last_sender_report.map_or((0, 0), |report| {
                let [_, _, first, second, third, fourth, _, _] =
                    report.ntp_timestamp.get().to_be_bytes();
                let delay = now.saturating_sub(report.received);
                // §6.4.1: units of 1/65536 seconds, the fraction dropped.
                let delay_since_last_sr = u32::try_from(
                    delay.as_nanos().saturating_mul(DELAY_UNITS_PER_SECOND)
                        / NANOSECONDS_PER_SECOND,
                )
                .unwrap_or(u32::MAX);
                (
                    u32::from_be_bytes([first, second, third, fourth]),
                    delay_since_last_sr,
                )
            });
        Some(rtcp::ReceptionReportBlock {
            ssrc,
            fraction_lost: sequence_numbers.fraction_lost(),
            cumulative_number_of_packets_lost: self.cumulative_number_of_packets_lost(),
            extended_highest_sequence_number_received: self
                .extended_highest_sequence_number_received(),
            interarrival_jitter: self.interarrival_jitter(),
            last_sr_timestamp,
            delay_since_last_sr,
        })
    }

    /// Takes a reception report sent. A source no RTP packet has been
    /// counted from since the last report does not change.
    pub(super) fn reported(&mut self) {
        if let Some(sequence_numbers) = &mut self.sequence_numbers {
            sequence_numbers.reported();
        }
    }

    /// How the source has timed out by an expiry of the transmission timer,
    /// where it was to be heard after `heard_since` as a member, and to send
    /// an RTP packet after `sent_since` as a sender (RFC 3550 §6.3.5).
    fn timeout(&self, heard_since: Duration, sent_since: Duration) -> Timeout {
        match self.participation {
            _ if self.last_heard < heard_since => Timeout::Member,
            Participation::Sender {
                last_rtp_packet_received,
            } if last_rtp_packet_received < sent_since => Timeout::Sender,
            Participation::Sender { .. }
            | Participation::NotSender
            | Participation::ByeReceived => Timeout::Neither,
        }
    }

    /// A source no packet has come from yet, its entry created at `now`.
    pub(super) fn new(now: Duration) -> Self {
        Self {
            sequence_numbers: None,
            cname: CnameReceipt::NotReceived,
            last_sender_report: None,
            last_heard: now,
            participation: Participation::NotSender,
        }
    }

    /// Takes an RTP packet of the source, of `sequence_number` and
    /// `timestamp`, that arrived at `now` with a payload type of `clock_rate`.
    ///
    /// A packet accepted makes the source heard at `now`, and puts it in the
    /// sender table unless it is marked as having received a BYE.
    pub(super) fn handle_rtp_packet(
        &mut self,
        now: Duration,
        sequence_number: u16,
        timestamp: Timestamp,
        clock_rate: ClockRate,
    ) -> Outcome {
        let arrival = Arrival {
            now,
            timestamp,
            clock_rate,
        };
        let outcome = match &mut self.sequence_numbers {
            Some(sequence_numbers) => sequence_numbers.handle(sequence_number, arrival),
            None => {
                let (sequence_numbers, outcome) = SequenceNumbers::new(sequence_number);
                self.sequence_numbers = Some(sequence_numbers);
                outcome
            }
        };
        match outcome {
            Outcome::Accepted(_) => {
                self.last_heard = now;
                self.participation = match self.participation {
                    Participation::Sender { .. } | Participation::NotSender => {
                        Participation::Sender {
                            last_rtp_packet_received: now,
                        }
                    }
                    Participation::ByeReceived => Participation::ByeReceived,
                };
            }
            Outcome::InvalidSequenceNumber => {}
        }
        outcome
    }

    /// Takes the source as heard at `now`.
    pub(super) fn hear(&mut self, now: Duration) {
        self.last_heard = now;
    }

    /// Replaces the last sender report of the source with `report`.
    pub(super) fn replace_last_sender_report(&mut self, report: LastSenderReport) {
        self.last_sender_report = Some(report);
    }

    /// Takes a source description that carried a CNAME for the source, which
    /// makes it valid.
    pub(super) fn receive_cname(&mut self) {
        self.cname = CnameReceipt::Received;
    }

    /// Marks the source as having received a BYE, where no BYE has marked it
    /// before.
    pub(super) fn mark_bye_received(&mut self) -> ByeMarking {
        match self.participation {
            Participation::Sender { .. } | Participation::NotSender => {
                self.participation = Participation::ByeReceived;
                ByeMarking::Marked
            }
            Participation::ByeReceived => ByeMarking::MarkedBefore,
        }
    }

    /// Takes an expiry of the transmission timer, and returns whether the
    /// source has timed out.
    ///
    /// The source was to be heard after `heard_since` as a member, and to send
    /// an RTP packet after `sent_since` as a sender (RFC 3550 §6.3.5). A
    /// sender that has timed out as a sender alone leaves the sender table.
    pub(super) fn expire(&mut self, heard_since: Duration, sent_since: Duration) -> Expiry {
        match (self.participation, self.timeout(heard_since, sent_since)) {
            (Participation::Sender { .. } | Participation::NotSender, Timeout::Member) => {
                Expiry::TimedOut
            }
            (Participation::ByeReceived, Timeout::Member) => Expiry::TimedOutAfterBye,
            (Participation::Sender { .. }, Timeout::Sender) => {
                self.participation = Participation::NotSender;
                Expiry::Remains
            }
            (Participation::NotSender | Participation::ByeReceived, Timeout::Sender)
            | (_, Timeout::Neither) => Expiry::Remains,
        }
    }

    /// Whether the source is counted among the members: valid, and not marked
    /// as having received a BYE.
    pub(super) fn is_member(&self) -> bool {
        self.is_valid() && self.participation != Participation::ByeReceived
    }

    /// Whether the source is in the sender table.
    pub(super) fn is_sender(&self) -> bool {
        matches!(self.participation, Participation::Sender { .. })
    }
}

/// Where a source stands in the session: in the sender table, out of it, or
/// marked as having received a BYE (RFC 3550 §6.2.1, §6.3.3, §6.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Participation {
    /// In the sender table, with the time its last RTP packet was accepted.
    Sender { last_rtp_packet_received: Duration },
    /// Not in the sender table.
    NotSender,
    /// Marked as having received a BYE; counted neither as a member nor as a
    /// sender.
    ByeReceived,
}

/// What a session keeps of the last sender report of a source: the times it
/// carries, and when it was received.
///
/// The NTP timestamp and RTP timestamp of a sender report are the same
/// instant, in wallclock time and in the clock of the RTP timestamps of the
/// source (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LastSenderReport {
    ntp_timestamp: rtcp::NtpTimestamp,
    rtp_timestamp: Timestamp,
    received: Duration,
}

impl LastSenderReport {
    /// The sender report of `ntp_timestamp` and `rtp_timestamp`, received at
    /// `received`.
    pub(super) fn new(
        ntp_timestamp: rtcp::NtpTimestamp,
        rtp_timestamp: Timestamp,
        received: Duration,
    ) -> Self {
        Self {
            ntp_timestamp,
            rtp_timestamp,
            received,
        }
    }

    /// The wallclock time when the report was sent.
    pub fn ntp_timestamp(&self) -> rtcp::NtpTimestamp {
        self.ntp_timestamp
    }

    /// The same time as the NTP timestamp, in the clock of the RTP timestamps
    /// of the source.
    pub fn rtp_timestamp(&self) -> Timestamp {
        self.rtp_timestamp
    }

    /// The time the report arrived, as passed to
    /// [`Session::handle_compound_rtcp_packet`](super::Session::handle_compound_rtcp_packet).
    pub fn received(&self) -> Duration {
        self.received
    }
}

/// What a BYE has done to the source it lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ByeMarking {
    /// The BYE has marked the source as having received a BYE.
    Marked,
    /// An earlier BYE has marked the source; nothing changes.
    MarkedBefore,
}

/// Whether a source has timed out by an expiry of the transmission timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Expiry {
    /// Unheard for the time a member times out after, and not marked as
    /// having received a BYE.
    TimedOut,
    /// Unheard for the time a member times out after, and marked as having
    /// received a BYE.
    TimedOutAfterBye,
    /// Not timed out as a member.
    Remains,
}

/// How a source has timed out by an expiry of the transmission timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Timeout {
    /// Unheard for the time a member times out after.
    Member,
    /// Heard, but in the sender table with no RTP packet for the time a
    /// sender times out after.
    Sender,
    /// Neither.
    Neither,
}

/// Whether a source description has carried a CNAME for a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CnameReceipt {
    NotReceived,
    Received,
}

/// What the session takes of an RTP packet for the interarrival jitter: the
/// time it arrived, its RTP timestamp, and the clock rate of its payload type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Arrival {
    now: Duration,
    timestamp: Timestamp,
    clock_rate: ClockRate,
}
