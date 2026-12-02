//! An RTP session, from a participant that receives.
//!
//! The sources it hears, the sequence numbers of their packets, their
//! reception statistics and their sender reports; and the receiver reports it
//! sends at the RTCP transmission interval.

mod config;
mod random;
mod sequence_numbers;
mod transmission;

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use crate::packet::{self, Packet, PayloadType, Ssrc, Timestamp};
use crate::rtcp;
use config::PAYLOAD_TYPES;
pub use config::{
    ClockRate, ClockRateZero, Cname, CnameTooLong, Config, LowerLayerHeadersLen, RtcpBandwidth,
    RtcpBandwidthZero,
};
use random::Xoshiro256PlusPlus;
use sequence_numbers::{Outcome, SequenceNumbers};
use transmission::{ByeSchedule, Membership, TransmissionTimer, packet_size};

/// The report blocks one receiver report holds at most: what its 5-bit
/// reception report count gives.
const MAX_REPORT_BLOCKS: usize = 31;
/// Units of the delay since last SR in a second.
const DELAY_UNITS_PER_SECOND: u128 = 65_536;
/// Nanoseconds in a second.
const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;
/// The timeout multiplier M of RFC 3550 §6.3.5: a member times out after M
/// deterministic calculated intervals unheard.
const TIMEOUT_MULTIPLIER: u32 = 5;
/// A sender leaves the sender table after this many calculated intervals
/// without an RTP packet (RFC 3550 §6.3.5).
const SENDER_TIMEOUT_MULTIPLIER: u32 = 2;
/// The octets a reason for leaving takes at most: what its 8-bit length gives.
const MAX_REASON_FOR_LEAVING_LEN: usize = 255;

/// The state of one participant of an RTP session that receives.
///
/// It keeps the sources the participant has heard, each with the sequence
/// numbers of its packets, its reception statistics and its last sender
/// report; and when the participant sends its receiver reports.
///
/// RTP session, RFC 3550 §3; source identifier table, RFC 3550 §8.2
///
/// A session is joined at a time ([`Session::join`]). Each datagram is passed
/// to [`handle_rtp_packet`](Self::handle_rtp_packet) or
/// [`handle_compound_rtcp_packet`](Self::handle_compound_rtcp_packet),
/// with the time it arrived. Each returns one result, and keeps nothing of the
/// datagram but what [`Source`] reads back. A rejected datagram changes nothing
/// but, for an RTP packet, the state of its source, and the session can take
/// the next datagram after any result. The times passed are the caller's,
/// counted from a point of its choosing, the same for every call. For the
/// interarrival jitter, each
/// time of arrival is converted to whole RTP timestamp units of the clock rate,
/// the fraction of a unit dropped, before the differences are taken; so moving
/// the point the times are counted from by a fraction of a unit can change the
/// jitter.
///
/// A source is created by its first RTP packet, which is returned as any
/// other, by a sender report or a CNAME it is described by, or by the CSRC list
/// of an RTP packet of a valid source that lists it. Following the
/// procedure of RFC 3550 Appendix A.1, the sequence numbers of a source are
/// checked against a range once they have been consecutive; until then, every
/// packet of it is returned, whatever its sequence number, and none is
/// counted in its reception statistics. A CNAME makes the source valid
/// ([`Source::is_valid`]) but leaves its sequence numbers as they are: they are
/// checked and counted only from when they have been consecutive. The session tracks at most
/// [`Config::with_max_sources`] sources; when that many are tracked, a
/// datagram that would add one is rejected with
/// [`Rejected::SourceIdentifierTableFull`], and the sources already tracked are
/// kept; a CSRC that does not fit is not tracked, and its RTP packet is
/// accepted as any other.
///
/// # Receiver reports
///
/// The session sends a compound RTCP packet at the RTCP transmission interval
/// of RFC 3550 §6.3: a receiver report from its own SSRC, drawn from the seed
/// of [`Config::new`], and a source description with its CNAME. After each
/// input, [`poll_transmit`](Self::poll_transmit) is called until it returns
/// `Ok(None)`, and then [`poll_timeout`](Self::poll_timeout) gives the time
/// at which to call [`handle_timeout`](Self::handle_timeout). A call to
/// `handle_timeout` before that time changes nothing; one after it acts as
/// at that time, with the time passed. At most one compound RTCP packet waits
/// to be written: when the transmission timer finds another due before
/// `poll_transmit` has written the one waiting, one still waits.
///
/// The session counts among the members of the session itself and each valid
/// source not marked as having received a BYE, and among the senders each
/// source in the sender table: one an RTP packet has been accepted from, and
/// not since timed out as a sender or marked as having received a BYE.
///
/// # Sources that leave
///
/// A source leaves by a BYE, or by timing out (RFC 3550 §6.3.4, §6.3.5). A
/// BYE that lists a source the session tracks marks it as having received a
/// BYE ([`Source::has_received_bye`]), once; the source is no longer counted
/// among the members and the senders, whatever packets of it follow, which
/// are taken as before. Each time the transmission timer expires
/// ([`handle_timeout`](Self::handle_timeout)), every source not heard for 5
/// deterministic calculated intervals, valid or not, is removed: heard by an
/// RTP packet of it accepted, a CSRC list of an accepted RTP packet of a valid
/// source that lists it, a sender report or a receiver report it sends, a
/// chunk of a source description of it, or a goodbye that lists it; the
/// creation of its entry counted. An application-defined packet, and a report
/// block about the source, do not count. A source marked as
/// having received a BYE is removed the same way. A sender that has sent no
/// RTP packet accepted for twice the calculated interval leaves the senders,
/// and stays tracked. Where fewer members are left than when the next
/// transmission was scheduled, the next transmission is brought forward
/// (reverse reconsideration), so [`poll_timeout`](Self::poll_timeout) is
/// called again after each input. A packet of a source removed creates it
/// anew.
///
/// After each input, [`poll_event`](Self::poll_event) is called until it
/// returns `None`: it gives an [`Event`] for each source marked as having
/// received a BYE, and for each source removed that was not, in the order of
/// the inputs, and of their SSRC within one. The session
/// holds at most [`Config::with_max_sources`] events not taken out; at that
/// many, each new one drops the earliest. One input gives at most as many
/// events as the sources tracked, so a caller that takes out every event after
/// each input loses none.
///
/// # Leaving
///
/// [`leave`](Self::leave) starts to leave the session; the session is then
/// driven as before until [`poll_timeout`](Self::poll_timeout) returns `None`,
/// at which point it has left. While it leaves, it sends no more of its
/// periodic receiver reports: the only compound RTCP packet
/// [`poll_transmit`](Self::poll_transmit) writes is the compound BYE packet,
/// once, which starts with an empty receiver report; and then the session has
/// left. Datagrams are taken as before, while it leaves
/// and after, with their results and events; but the sources no longer time
/// out, and the next transmission is no longer brought forward. Once it has
/// left, `poll_transmit` returns `Ok(None)` and
/// [`handle_timeout`](Self::handle_timeout) changes nothing. To take part in
/// the session again, [`Session::join`] builds a new value.
#[derive(Debug, Clone)]
pub struct Session {
    ssrc: Ssrc,
    cname: Cname,
    max_sources: usize,
    clock_rates: [Option<ClockRate>; PAYLOAD_TYPES],
    sources: BTreeMap<u32, Source>,
    /// What has happened that [`Session::poll_event`] has not taken out yet,
    /// at most `max_sources`.
    events: VecDeque<Event>,
    /// The source of the randomization of the transmission intervals.
    random: Xoshiro256PlusPlus,
    rtcp_bandwidth: Option<RtcpBandwidth>,
    /// What each compound RTCP packet travels under, counted in its size.
    lower_layer_headers_len: LowerLayerHeadersLen,
    state: State,
}

/// Where the participant stands in the session: a member, leaving, or gone.
///
/// It moves only in that order.
#[derive(Debug, Clone)]
enum State {
    /// A member that sends its compound RTCP packets at the RTCP
    /// transmission interval.
    Joined {
        timer: TransmissionTimer,
        /// The SSRC of the source of the last report block written, if any.
        last_reported: Option<Ssrc>,
    },
    /// Leaving, with its BYE packet not yet written.
    Leaving {
        reason_for_leaving: Option<ReasonForLeaving>,
        bye: ByeSchedule,
    },
    /// Gone from the session: it writes nothing more.
    Left,
}

impl Session {
    /// Joins a session at `now`, having heard no source.
    ///
    /// The first compound RTCP packet is scheduled for a randomized interval
    /// after `now`, around 2.5 seconds without an RTCP bandwidth.
    pub fn join(now: Duration, config: Config) -> Self {
        let mut random = Xoshiro256PlusPlus::from_seed(config.seed);
        let ssrc = Ssrc::from(random.next_u32());
        let first_len = compound_len(&compound_rtcp_packet(ssrc, &config.cname, &[]));
        let timer = TransmissionTimer::join(
            now,
            &mut random,
            config.rtcp_bandwidth,
            packet_size(first_len, config.lower_layer_headers_len),
        );
        Self {
            ssrc,
            cname: config.cname,
            max_sources: config.max_sources,
            clock_rates: config.clock_rates,
            sources: BTreeMap::new(),
            events: VecDeque::new(),
            random,
            rtcp_bandwidth: config.rtcp_bandwidth,
            lower_layer_headers_len: config.lower_layer_headers_len,
            state: State::Joined {
                timer,
                last_reported: None,
            },
        }
    }

    /// Takes one datagram that arrived at `now` as an RTP packet, and returns
    /// it with what the session knows of it, or why it is rejected.
    ///
    /// Following RFC 3550 Appendix A.1, the sequence numbers of a new source
    /// become valid with its second packet in sequence, whether or not a CNAME
    /// has made the source valid. Until then, its packets are returned from the
    /// first, and their sequence numbers are not checked against a range; a
    /// packet out of sequence starts the count over. Once the sequence numbers
    /// are valid, a sequence number is valid if it is less than 3000 ahead of
    /// the highest one received, or less than 100 behind it: the acceptable
    /// range. A packet behind is a duplicate or a packet reordered; both are
    /// accepted, and duplicates are not detected.
    ///
    /// Each packet accepted from the packet that makes the sequence numbers
    /// valid on is counted in the reception statistics of its source, which
    /// [`Source`] reads.
    ///
    /// A packet accepted puts its source in the sender table, unless it is
    /// marked as having received a BYE. Where the source is valid, each CSRC
    /// of the packet is heard at `now`, and created, not valid until a CNAME
    /// describes it, where the session does not track it and has room.
    ///
    /// # Errors
    ///
    /// - [`Rejected::InvalidHeader`]: the datagram fails the validity check of
    ///   the RTP header that [`Packet::decode`] makes.
    /// - [`Rejected::UnknownPayloadType`]: no clock rate is set for the
    ///   payload type with [`Config::with_clock_rate`]. The session does not
    ///   change, and no source is created.
    /// - [`Rejected::SourceIdentifierTableFull`]: the packet is of a new source,
    ///   and the session tracks as many sources as it may.
    /// - [`Rejected::InvalidSequenceNumber`]: the sequence numbers of the
    ///   source are valid, and the sequence number is out of the acceptable
    ///   range. If the next packet of the source carries the next higher
    ///   sequence number, and that is out of the acceptable range too, it is
    ///   taken as the valid start of a new packet sequence, after an extended
    ///   dropout or a restart of the source: that packet is accepted, the
    ///   source is tracked from it, and its packet loss statistics start over
    ///   from it.
    pub fn handle_rtp_packet<'a>(
        &mut self,
        now: Duration,
        bytes: &'a [u8],
    ) -> Result<Received<'a>, Rejected> {
        let packet = Packet::decode(bytes).map_err(Rejected::InvalidHeader)?;
        let ssrc = packet.ssrc();
        let payload_type = packet.payload_type();
        let clock_rate = self
            .clock_rates
            .get(usize::from(payload_type.get()))
            .copied()
            .flatten()
            .ok_or(Rejected::UnknownPayloadType { ssrc, payload_type })?;
        let sequence_number = packet.sequence_number();
        let arrival = Arrival {
            now,
            timestamp: packet.timestamp(),
            clock_rate,
        };
        let is_full = self.sources.len() >= self.max_sources;
        let source = match self.sources.entry(ssrc.get()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(_) if is_full => {
                return Err(Rejected::SourceIdentifierTableFull { ssrc });
            }
            Entry::Vacant(entry) => entry.insert(Source::new(now)),
        };
        let outcome = match &mut source.sequence_numbers {
            Some(sequence_numbers) => sequence_numbers.handle(sequence_number, arrival),
            None => {
                let (sequence_numbers, outcome) = SequenceNumbers::new(sequence_number);
                source.sequence_numbers = Some(sequence_numbers);
                outcome
            }
        };
        let extended_sequence_number = match outcome {
            Outcome::Accepted(extended_sequence_number) => extended_sequence_number,
            Outcome::InvalidSequenceNumber => {
                return Err(Rejected::InvalidSequenceNumber {
                    ssrc,
                    sequence_number,
                });
            }
        };
        source.last_heard = now;
        source.participation = match source.participation {
            Participation::Sender { .. } | Participation::NotSender => Participation::Sender {
                last_rtp_packet_received: now,
            },
            Participation::ByeReceived => Participation::ByeReceived,
        };
        if source.is_valid() {
            for csrc in packet.csrc_list() {
                let is_full = self.sources.len() >= self.max_sources;
                match self.sources.entry(csrc.get()) {
                    Entry::Occupied(entry) => entry.into_mut().last_heard = now,
                    Entry::Vacant(_) if is_full => {}
                    Entry::Vacant(entry) => {
                        entry.insert(Source::new(now));
                    }
                }
            }
        }
        Ok(Received {
            packet,
            extended_sequence_number,
        })
    }

    /// Takes one datagram that arrived at `now` as a compound RTCP packet.
    ///
    /// Every RTCP packet of the datagram is read before any is applied, and
    /// then each is applied in turn:
    ///
    /// - a sender report replaces the last sender report of its source,
    ///   which [`Source::last_sender_report`] reads, received at `now`;
    /// - a chunk of a source description that carries a CNAME makes its
    ///   source valid. The CNAME itself is not kept;
    /// - a goodbye marks each source it lists as having received a BYE, where
    ///   the session tracks it or an earlier packet of the datagram creates it,
    ///   and gives an [`Event::Goodbye`] for each not marked before, in the
    ///   order of their SSRC. Where
    ///   that leaves fewer members than when the next transmission was
    ///   scheduled, the next transmission is brought forward. A goodbye that
    ///   lists the SSRC of the session changes nothing for it;
    /// - a receiver report, and a chunk without a CNAME, change nothing but
    ///   when their source was last heard;
    /// - an application-defined packet, and a packet of a type not known,
    ///   change nothing.
    ///
    /// The first two create the source when the session has not heard it.
    /// The sender of a sender report or a receiver report, the source of a
    /// chunk, and each source a goodbye marks or has marked, are heard at
    /// `now`, where the session tracks them. The SSRC of a report block is not
    /// heard. The length
    /// of the datagram, with the lower-layer headers of
    /// [`Config::new`], counts in the average compound RTCP packet size that
    /// the RTCP transmission interval is computed from.
    ///
    /// While the session leaves and holds back its BYE packet, nothing is
    /// brought forward: each goodbye of the datagram counts as one more
    /// member, whatever sources it lists, the SSRC of the session among them,
    /// and only a datagram with a goodbye counts in the average compound RTCP
    /// packet size. Once the BYE packet can be written, and once the session
    /// has left, the datagram changes nothing of when it is written. Which packet
    /// comes first, and whether a CNAME is present, is not checked, so a
    /// reduced-size RTCP packet (RFC 5506) is taken as well.
    ///
    /// # Errors
    ///
    /// - [`Rejected::InvalidRtcpPacket`]: an RTCP packet of the datagram fails
    ///   to read, or the datagram is empty. The session does not change.
    /// - [`Rejected::SourceIdentifierTableFull`]: the sources the datagram
    ///   would create do not fit in the sources the session may track; the
    ///   SSRC is that of the first one that does not. No source and no event
    ///   changes, and nothing of when a receiver report is sent. While the
    ///   session leaves and holds back its BYE packet, each goodbye of the
    ///   datagram counts as a member all the same, and the datagram counts
    ///   in the average compound RTCP packet size where it holds one.
    pub fn handle_compound_rtcp_packet(
        &mut self,
        now: Duration,
        bytes: &[u8],
    ) -> Result<(), Rejected> {
        if bytes.is_empty() {
            return Err(Rejected::InvalidRtcpPacket(rtcp::Error::HeaderTruncated {
                remaining: 0,
            }));
        }
        let mut staged = Staged::new(self.max_sources.saturating_sub(self.sources.len()));
        let mut bye_packets: usize = 0;
        for packet in rtcp::CompoundPacket::new(bytes).iter() {
            match packet.map_err(Rejected::InvalidRtcpPacket)? {
                rtcp::Packet::SenderReport(report) => {
                    let is_tracked = self.sources.contains_key(&report.ssrc.get());
                    if let Some(learned) = staged.stage(report.ssrc, is_tracked) {
                        learned.last_sender_report = Some(LastSenderReport {
                            ntp_timestamp: report.ntp_timestamp,
                            rtp_timestamp: report.rtp_timestamp,
                            received: now,
                        });
                    }
                }
                rtcp::Packet::ReceiverReport(report) => {
                    let is_tracked = self.sources.contains_key(&report.ssrc.get());
                    staged.stage_without_adding(report.ssrc, is_tracked);
                }
                rtcp::Packet::SourceDescription(description) => {
                    for chunk in &description.chunks {
                        let is_tracked = self.sources.contains_key(&chunk.ssrc.get());
                        if chunk
                            .items
                            .iter()
                            .any(|item| item.item_type == rtcp::ItemType::CNAME)
                        {
                            if let Some(learned) = staged.stage(chunk.ssrc, is_tracked) {
                                learned.cname = CnameReceipt::Received;
                            }
                        } else {
                            staged.stage_without_adding(chunk.ssrc, is_tracked);
                        }
                    }
                }
                rtcp::Packet::Goodbye(goodbye) => {
                    bye_packets = bye_packets.saturating_add(1);
                    for &ssrc in goodbye.sources.iter().filter(|&&ssrc| ssrc != self.ssrc) {
                        let is_tracked = self.sources.contains_key(&ssrc.get());
                        if let Some(learned) = staged.stage_without_adding(ssrc, is_tracked) {
                            learned.bye = ByeReceipt::Received;
                        }
                    }
                }
                rtcp::Packet::ApplicationDefined(_) | rtcp::Packet::Unknown(_) => {}
            }
        }
        let packet_size = packet_size(bytes.len(), self.lower_layer_headers_len);
        if let Some(ssrc) = staged.first_that_does_not_fit {
            // §6.3.7 counts a BYE packet "regardless of whether that
            // participant exists in the member table", so the room the table
            // has does not decide it.
            if let State::Leaving { bye, .. } = &mut self.state {
                bye.received(bye_packets, packet_size);
            }
            return Err(Rejected::SourceIdentifierTableFull { ssrc });
        }
        for (ssrc, learned) in staged.sources {
            let source = self.sources.entry(ssrc).or_insert_with(|| Source::new(now));
            source.last_heard = now;
            if let Some(report) = learned.last_sender_report {
                source.last_sender_report = Some(report);
            }
            if learned.cname == CnameReceipt::Received {
                source.cname = CnameReceipt::Received;
            }
            match (source.participation, learned.bye) {
                (Participation::Sender { .. } | Participation::NotSender, ByeReceipt::Received) => {
                    source.participation = Participation::ByeReceived;
                    push_event(
                        &mut self.events,
                        self.max_sources,
                        Event::Goodbye {
                            ssrc: Ssrc::from(ssrc),
                        },
                    );
                }
                (Participation::ByeReceived, ByeReceipt::Received)
                | (_, ByeReceipt::NotReceived) => {}
            }
        }
        match &mut self.state {
            State::Joined { timer, .. } => {
                // Only a BYE takes members away here, so the members are below
                // pmembers exactly where a BYE has left them so.
                let members = membership(&self.sources).members;
                timer.perform_reverse_reconsideration(now, members);
                timer.received(packet_size);
            }
            // §6.3.4 leaves reverse reconsideration out while a BYE is to be
            // transmitted; §6.3.7 counts the BYE packets instead.
            State::Leaving { bye, .. } => bye.received(bye_packets, packet_size),
            State::Left => {}
        }
        Ok(())
    }

    /// What the session knows of the source `ssrc`, if it tracks it.
    pub fn source(&self, ssrc: Ssrc) -> Option<&Source> {
        self.sources.get(&ssrc.get())
    }

    /// Every source the session tracks, in the order of their SSRC.
    pub fn sources(&self) -> impl Iterator<Item = (Ssrc, &Source)> {
        self.sources
            .iter()
            .map(|(&ssrc, source)| (Ssrc::from(ssrc), source))
    }

    /// The time at which to call [`handle_timeout`](Self::handle_timeout):
    /// the next scheduled transmission time of a compound RTCP packet;
    /// `None` once the session has left.
    ///
    /// Until [`leave`](Self::leave), it is always some time: the session
    /// keeps sending reports. While the session leaves, it is the time the
    /// BYE packet is scheduled for, or, once that packet can be written, the
    /// time from which it can.
    pub fn poll_timeout(&self) -> Option<Duration> {
        match &self.state {
            State::Joined { timer, .. } => Some(timer.next_scheduled()),
            State::Leaving { bye, .. } => Some(bye.next_scheduled()),
            State::Left => None,
        }
    }

    /// Takes the time `now`, at or after the time
    /// [`poll_timeout`](Self::poll_timeout) gave; before it, nothing changes.
    ///
    /// At or after it, the transmission timer has expired. The calculated
    /// interval is computed again, with the members and senders counted at
    /// `now`, and a compound RTCP packet becomes due if that interval has
    /// passed since the last one was due (since joining, for the first);
    /// [`poll_transmit`](Self::poll_transmit) then writes it. Either way, the
    /// next transmission is scheduled (timer reconsideration, RFC 3550
    /// §6.3.6). The interval is at least 2.5 seconds before the first compound
    /// RTCP packet is written, and 5 seconds after, each randomized between
    /// half and one and a half times, and divided by 1.21828. With an RTCP
    /// bandwidth, it grows with the members and the average compound RTCP
    /// packet size.
    ///
    /// Then the sources time out (RFC 3550 §6.3.5), against the
    /// deterministic calculated interval and the calculated interval of the
    /// members and senders counted before: a source not heard for 5 times
    /// the one is removed, and a sender that has sent no RTP packet for twice
    /// the other leaves the senders. Where a valid source not marked as
    /// having received a BYE is removed, the next transmission is brought
    /// forward by the members left over the members counted before (reverse
    /// reconsideration, RFC 3550 §6.3.4).
    ///
    /// While the session leaves, and its BYE packet is held back, the
    /// calculated interval is computed with the BYE packets counted as the
    /// members, and the BYE packet can be written where that interval has
    /// passed since the session decided to leave; otherwise it is scheduled
    /// for that interval after it. No source times out. Once the BYE packet
    /// can be written, and once the session has left, nothing changes.
    pub fn handle_timeout(&mut self, now: Duration) {
        match &mut self.state {
            State::Joined { timer, .. } => {
                if now < timer.next_scheduled() {
                    return;
                }
                let counted = membership(&self.sources);
                let member_timeout = timer
                    .deterministic_interval(counted, self.rtcp_bandwidth)
                    .saturating_mul(TIMEOUT_MULTIPLIER);
                // Timing out after the whole of §6.3.6, not before it: the next
                // transmission time it computes would otherwise overwrite the one
                // reverse reconsideration brings forward, and leave only the last
                // transmission time moved toward `now`, which puts the next one off.
                let interval = timer.expire(now, counted, self.rtcp_bandwidth, &mut self.random);
                let heard_since = now.saturating_sub(member_timeout);
                let sent_since =
                    now.saturating_sub(interval.saturating_mul(SENDER_TIMEOUT_MULTIPLIER));
                let events = &mut self.events;
                let max_sources = self.max_sources;
                self.sources.retain(|&ssrc, source| {
                    match (
                        source.participation,
                        source.timeout(heard_since, sent_since),
                    ) {
                        (
                            Participation::Sender { .. } | Participation::NotSender,
                            Timeout::Member,
                        ) => {
                            push_event(
                                events,
                                max_sources,
                                Event::Timeout {
                                    ssrc: Ssrc::from(ssrc),
                                },
                            );
                            false
                        }
                        (Participation::ByeReceived, Timeout::Member) => false,
                        (Participation::Sender { .. }, Timeout::Sender) => {
                            source.participation = Participation::NotSender;
                            true
                        }
                        (
                            Participation::NotSender | Participation::ByeReceived,
                            Timeout::Sender,
                        )
                        | (_, Timeout::Neither) => true,
                    }
                });
                // pmembers is the members counted before the sources timed out, so
                // the members left are below it exactly where a member timed out.
                let members = membership(&self.sources).members;
                timer.perform_reverse_reconsideration(now, members);
            }
            // §6.3.5 times the members out against an interval of members,
            // which §6.3.7 takes over to count BYE packets while the BYE
            // packet is held back.
            State::Leaving { bye, .. } => {
                if now < bye.next_scheduled() {
                    return;
                }
                bye.expire(now, self.rtcp_bandwidth, &mut self.random);
            }
            State::Left => {}
        }
    }

    /// Takes out the earliest of what has happened in the session that is
    /// not taken out yet; `None` when there is nothing.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Writes the compound RTCP packet that is due, if any, to the start of
    /// `dst`, and returns the octets written; `Ok(None)` when none is due.
    ///
    /// The compound packet is a receiver report from the SSRC of the session,
    /// with a reception report block for each source an RTP packet has been
    /// counted from since it was last reported; more receiver reports follow
    /// where there are more than 31 blocks, and without any, the receiver
    /// report is empty. A source description of the CNAME of [`Config::new`]
    /// ends it. The delay since last SR of each block runs to `now`, and
    /// saturates where it does not fit in 32 bits.
    ///
    /// The length of `dst` bounds the compound packet. Where the blocks of
    /// all those sources fit, they are written in the order of their SSRC.
    /// Where they do not, a subset is written: as many as fit, round-robin,
    /// in the order of their SSRC from the source after the last one a block
    /// was written for, and back to the lowest after the highest. So over the
    /// compound packets that follow, every source is reported. The source
    /// description is always written. A source not written keeps what it is
    /// reported against, so the fraction lost of its next block counts from
    /// the last block written for it; and it stays among those to report,
    /// though no RTP packet comes from it.
    ///
    /// While the session leaves, the compound packet is the compound BYE
    /// packet of [`leave`](Self::leave), once it can be written; after it,
    /// the session has left, and writes nothing more.
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] where `dst` is shorter than an empty receiver
    /// report and the source description; while the session leaves, than the
    /// compound BYE packet.
    /// Nothing is written, and the compound packet stays due, to be written
    /// by a later call with `dst` large enough; its report blocks are those
    /// of that call. The transmission timer counts from the time the packet
    /// became due, not from when it is written: a packet written late can be
    /// followed by the next as soon as [`handle_timeout`](Self::handle_timeout)
    /// takes a time an interval after that.
    pub fn poll_transmit(
        &mut self,
        now: Duration,
        dst: &mut [u8],
    ) -> Result<Option<usize>, BufferTooSmall> {
        match &mut self.state {
            State::Joined {
                timer,
                last_reported,
            } => {
                if !timer.is_due() {
                    return Ok(None);
                }
                let candidates: Vec<rtcp::ReceptionReportBlock> = self
                    .sources
                    .iter()
                    .filter_map(|(&ssrc, source)| {
                        source.reception_report_block(Ssrc::from(ssrc), now)
                    })
                    .collect();
                let counts: Vec<usize> = (1..=candidates.len()).collect();
                // The compound packet grows with each block it holds, so the counts
                // that fit in `dst` come before those that do not.
                let fit = counts.partition_point(|&count| {
                    let (blocks, _) = candidates.split_at(count);
                    compound_len(&compound_rtcp_packet(self.ssrc, &self.cname, blocks)) <= dst.len()
                });
                let report_blocks = report_blocks_that_fit(candidates, fit, *last_reported);
                // Where `dst` holds not even the compound packet without a
                // report block, `fit` is 0, and the error gives its length.
                let len = encode_compound(
                    &compound_rtcp_packet(self.ssrc, &self.cname, &report_blocks),
                    dst,
                )?;
                for block in &report_blocks {
                    if let Some(source) = self.sources.get_mut(&block.ssrc.get()) {
                        source.reported();
                    }
                }
                if let Some(last) = report_blocks.last() {
                    *last_reported = Some(last.ssrc);
                }
                timer.transmitted(packet_size(len, self.lower_layer_headers_len));
                Ok(Some(len))
            }
            State::Leaving {
                reason_for_leaving,
                bye,
            } if bye.is_due() => {
                let len = encode_compound(
                    &compound_bye_packet(self.ssrc, &self.cname, reason_for_leaving.as_ref()),
                    dst,
                )?;
                self.state = State::Left;
                Ok(Some(len))
            }
            State::Leaving { .. } | State::Left => Ok(None),
        }
    }

    /// Leaves the session at `now`, with `reason_for_leaving` in the BYE
    /// packet if one is sent.
    ///
    /// Where the session has written no compound RTCP packet, it leaves at
    /// once, without a BYE packet: [`poll_timeout`](Self::poll_timeout)
    /// returns `None` from then on. Otherwise
    /// [`poll_transmit`](Self::poll_transmit) writes a compound BYE packet:
    /// an empty receiver report, the source description, and a goodbye of the
    /// SSRC of the session with `reason_for_leaving`. With fewer than 50
    /// members, it can be written at once. With 50 or more, it is held back
    /// by the BYE backoff algorithm of RFC 3550 §6.3.7: from `now`, the
    /// session counts itself and each goodbye it receives as the members,
    /// with no sender, and the average compound RTCP packet size starts from
    /// that of the compound BYE packet and takes in each compound RTCP packet
    /// received that holds a goodbye; the packet is scheduled, and
    /// rescheduled on each expiry of the timer, as a first compound RTCP
    /// packet is. Without an RTCP bandwidth ([`Config::with_rtcp_bandwidth`]),
    /// the interval is the minimum interval alone, so the goodbyes received
    /// do not put the BYE packet off. A compound RTCP packet that was due and
    /// not yet written is not written.
    ///
    /// Once the session has started to leave, a call changes nothing: the
    /// reason for leaving and the schedule stay those of the first.
    pub fn leave(&mut self, now: Duration, reason_for_leaving: Option<ReasonForLeaving>) {
        self.state = match &self.state {
            // §6.3.7
            State::Joined { timer, .. } if !timer.has_transmitted() => State::Left,
            State::Joined { .. } => {
                let len = compound_len(&compound_bye_packet(
                    self.ssrc,
                    &self.cname,
                    reason_for_leaving.as_ref(),
                ));
                let bye = ByeSchedule::start(
                    now,
                    membership(&self.sources).members,
                    &mut self.random,
                    self.rtcp_bandwidth,
                    packet_size(len, self.lower_layer_headers_len),
                );
                State::Leaving {
                    reason_for_leaving,
                    bye,
                }
            }
            State::Leaving { .. } | State::Left => return,
        };
    }
}

/// The members and senders of a session that tracks `sources`: the session
/// itself and each valid source not marked as having received a BYE; each
/// source in the sender table.
fn membership(sources: &BTreeMap<u32, Source>) -> Membership {
    let sources = sources.values();
    Membership {
        members: sources
            .clone()
            .filter(|source| {
                source.is_valid() && source.participation != Participation::ByeReceived
            })
            .count()
            .saturating_add(1),
        senders: sources
            .filter(|source| matches!(source.participation, Participation::Sender { .. }))
            .count(),
    }
}

/// Adds `event` to `events`, the earliest dropped first where `bound` are
/// there already.
fn push_event(events: &mut VecDeque<Event>, bound: usize, event: Event) {
    if events.len() >= bound {
        events.pop_front();
    }
    events.push_back(event);
}

/// What has happened in a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Event {
    /// A BYE has been received for the source: it has left the session.
    #[non_exhaustive]
    Goodbye {
        /// The SSRC of the source.
        ssrc: Ssrc,
    },
    /// The source has not been heard for the time a member times out after,
    /// and the session no longer tracks it.
    #[non_exhaustive]
    Timeout {
        /// The SSRC of the source.
        ssrc: Ssrc,
    },
}

/// The RTCP packets of a compound RTCP packet from `ssrc`, described by
/// `cname`, that holds `report_blocks`: receiver reports of 31 blocks at most,
/// one with none where there are none, and a source description.
fn compound_rtcp_packet<'a>(
    ssrc: Ssrc,
    cname: &'a Cname,
    report_blocks: &[rtcp::ReceptionReportBlock],
) -> Vec<rtcp::Packet<'a>> {
    let receiver_report = |report_blocks: &[rtcp::ReceptionReportBlock]| {
        rtcp::Packet::ReceiverReport(rtcp::ReceiverReport {
            ssrc,
            report_blocks: report_blocks.to_vec(),
            profile_specific_extensions: &[],
        })
    };
    let mut packets: Vec<rtcp::Packet<'_>> = if report_blocks.is_empty() {
        vec![receiver_report(&[])]
    } else {
        report_blocks
            .chunks(MAX_REPORT_BLOCKS)
            .map(receiver_report)
            .collect()
    };
    packets.push(rtcp::Packet::SourceDescription(rtcp::SourceDescription {
        chunks: vec![rtcp::Chunk {
            ssrc,
            items: vec![rtcp::Item {
                item_type: rtcp::ItemType::CNAME,
                text: rtcp::Text::from(cname.as_str()),
            }],
        }],
    }));
    packets
}

/// The RTCP packets of the compound BYE packet of `ssrc`, described by
/// `cname`, with `reason_for_leaving`: an empty receiver report, a source
/// description, and a goodbye of `ssrc` last.
fn compound_bye_packet<'a>(
    ssrc: Ssrc,
    cname: &'a Cname,
    reason_for_leaving: Option<&'a ReasonForLeaving>,
) -> Vec<rtcp::Packet<'a>> {
    let mut packets = compound_rtcp_packet(ssrc, cname, &[]);
    packets.push(rtcp::Packet::Goodbye(rtcp::Goodbye {
        sources: vec![ssrc],
        reason_for_leaving: reason_for_leaving.map(|reason| rtcp::Text::from(reason.as_str())),
    }));
    packets
}

/// Writes `packets` one after another to the start of `dst`, and returns the
/// octets written; [`BufferTooSmall`], with nothing written, where `dst` is
/// shorter than them.
fn encode_compound(packets: &[rtcp::Packet<'_>], dst: &mut [u8]) -> Result<usize, BufferTooSmall> {
    let len = compound_len(packets);
    if dst.len() < len {
        return Err(BufferTooSmall {
            required: len,
            available: dst.len(),
        });
    }
    let mut rest = dst;
    for packet in packets {
        // Every value the packets carry was checked before: the CNAME by
        // `Cname`, the reason for leaving by `ReasonForLeaving`, at most 31
        // report blocks to a receiver report, each cumulative number of
        // packets lost clamped to 24 bits; and `dst` holds the length of them
        // all. So no encoding fails.
        let written = packet.encode(rest).unwrap_or_default();
        rest = rest.get_mut(written..).unwrap_or_default();
    }
    Ok(len)
}

/// The report blocks of `candidates`, in the order of their SSRC, to write
/// where `fit` of them fit: all, where all do; otherwise as many as fit, in
/// the order of their SSRC from the source after `after`, or from the lowest
/// without one, and back to the lowest after the highest.
fn report_blocks_that_fit(
    mut candidates: Vec<rtcp::ReceptionReportBlock>,
    fit: usize,
    after: Option<Ssrc>,
) -> Vec<rtcp::ReceptionReportBlock> {
    if fit >= candidates.len() {
        return candidates;
    }
    let start = after.map_or(0, |after| {
        candidates.partition_point(|block| block.ssrc.get() <= after.get())
    });
    // `partition_point` gives at most the length, so `rotate_left` does not
    // panic.
    candidates.rotate_left(start);
    candidates.truncate(fit);
    candidates
}

/// The octets `packets` take, encoded one after another.
fn compound_len(packets: &[rtcp::Packet<'_>]) -> usize {
    packets
        .iter()
        .fold(0, |len, packet| len.saturating_add(packet.encoded_len()))
}

/// The buffer passed to [`Session::poll_transmit`] is shorter than the
/// shortest compound RTCP packet it can write.
///
/// That packet is an empty receiver report and the source description; and a
/// goodbye after them, while the session leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BufferTooSmall {
    required: usize,
    available: usize,
}

impl BufferTooSmall {
    /// The octets an empty receiver report and the source description take;
    /// with the goodbye, while the session leaves.
    pub fn required(&self) -> usize {
        self.required
    }

    /// The octets of the buffer passed.
    pub fn available(&self) -> usize {
        self.available
    }
}

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "buffer of {} octets is shorter than the shortest compound RTCP packet to write of {} octets",
            self.available, self.required
        )
    }
}

impl core::error::Error for BufferTooSmall {}

/// Why a participant leaves the session, in text, to give in its BYE packet.
///
/// reason for leaving, RFC 3550 §6.6
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReasonForLeaving(String);

impl ReasonForLeaving {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReasonForLeaving {
    type Error = ReasonForLeavingTooLong;

    /// Takes a text of at most 255 octets.
    ///
    /// # Errors
    ///
    /// Returns [`ReasonForLeavingTooLong`], holding `value`, when it is
    /// longer.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() > MAX_REASON_FOR_LEAVING_LEN {
            Err(ReasonForLeavingTooLong(value))
        } else {
            Ok(Self(value))
        }
    }
}

/// A reason for leaving longer than the 255 octets the length of a reason in
/// a goodbye gives.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReasonForLeavingTooLong(String);

impl ReasonForLeavingTooLong {
    /// The text that was given.
    pub fn value(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ReasonForLeavingTooLong {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the reason for leaving of {} octets is longer than 255 octets",
            self.0.len()
        )
    }
}

impl core::error::Error for ReasonForLeavingTooLong {}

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
    /// leave ([`Session::leave`]), its entry is removed once it has not been
    /// heard for the time a member times out after; from then on, no source
    /// times out.
    pub fn has_received_bye(&self) -> bool {
        self.participation == Participation::ByeReceived
    }

    /// The reception report block of the source `ssrc` in a report sent at
    /// `now`; `None` where no RTP packet has been counted since the last
    /// report.
    fn reception_report_block(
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
    fn reported(&mut self) {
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
    fn new(now: Duration) -> Self {
        Self {
            sequence_numbers: None,
            cname: CnameReceipt::NotReceived,
            last_sender_report: None,
            last_heard: now,
            participation: Participation::NotSender,
        }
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
    /// [`Session::handle_compound_rtcp_packet`].
    pub fn received(&self) -> Duration {
        self.received
    }
}

/// Why a session did not accept a datagram: a mistake of the sender, or a
/// limit of the session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Rejected {
    /// The datagram fails the validity check of the RTP header that
    /// [`Packet::decode`] makes.
    InvalidHeader(packet::Error),
    /// The source identifier table holds as many sources as the session
    /// tracks, and the datagram would add one.
    #[non_exhaustive]
    SourceIdentifierTableFull {
        /// The SSRC of the source that does not fit.
        ssrc: Ssrc,
    },
    /// The sequence numbers of the source are valid, and the sequence number is
    /// out of the acceptable range. If the next packet of the source carries
    /// the next higher sequence number, that packet is accepted.
    #[non_exhaustive]
    InvalidSequenceNumber {
        /// The SSRC of the packet.
        ssrc: Ssrc,
        /// The sequence number of the packet.
        sequence_number: u16,
    },
    /// No clock rate is set for the payload type of the RTP packet.
    #[non_exhaustive]
    UnknownPayloadType {
        /// The SSRC of the packet.
        ssrc: Ssrc,
        /// The payload type of the packet.
        payload_type: PayloadType,
    },
    /// The datagram fails to read as a compound RTCP packet.
    InvalidRtcpPacket(rtcp::Error),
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
            Self::UnknownPayloadType { ssrc, payload_type } => write!(
                formatter,
                "payload type {} of SSRC {:#010x} has no clock rate set",
                payload_type.get(),
                ssrc.get()
            ),
            Self::InvalidRtcpPacket(_) => write!(
                formatter,
                "the datagram fails to read as a compound RTCP packet"
            ),
        }
    }
}

impl core::error::Error for Rejected {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidHeader(error) => Some(error),
            Self::InvalidRtcpPacket(error) => Some(error),
            Self::SourceIdentifierTableFull { .. }
            | Self::InvalidSequenceNumber { .. }
            | Self::UnknownPayloadType { .. } => None,
        }
    }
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
enum CnameReceipt {
    NotReceived,
    Received,
}

/// Whether a BYE packet of a compound packet has listed a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByeReceipt {
    NotReceived,
    Received,
}

/// What the RTCP packets of one compound packet read so far tell of each
/// source, kept until every packet of it is read.
#[derive(Debug, Clone)]
struct Staged {
    sources: BTreeMap<u32, Learned>,
    /// How many sources that are not tracked may still be added.
    room: usize,
    /// The first source that is not tracked and found no room.
    first_that_does_not_fit: Option<Ssrc>,
}

impl Staged {
    /// Nothing learned yet, with room for `room` sources not tracked.
    fn new(room: usize) -> Self {
        Self {
            sources: BTreeMap::new(),
            room,
            first_that_does_not_fit: None,
        }
    }

    /// Stages the source `ssrc`, where it is tracked (`is_tracked`) or fits,
    /// and returns what is learned of it.
    ///
    /// A source not tracked and not staged before takes one of the room left;
    /// where none is left, it is not staged, the first such source is recorded,
    /// and `None` is returned.
    fn stage(&mut self, ssrc: Ssrc, is_tracked: bool) -> Option<&mut Learned> {
        match self.sources.entry(ssrc.get()) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) if is_tracked => Some(entry.insert(Learned::NOTHING)),
            Entry::Vacant(entry) => match self.room.checked_sub(1) {
                Some(room) => {
                    self.room = room;
                    Some(entry.insert(Learned::NOTHING))
                }
                None => {
                    self.first_that_does_not_fit.get_or_insert(ssrc);
                    None
                }
            },
        }
    }

    /// Stages the source `ssrc` where it is tracked (`is_tracked`) or staged
    /// already, and returns what is learned of it; `None` otherwise.
    fn stage_without_adding(&mut self, ssrc: Ssrc, is_tracked: bool) -> Option<&mut Learned> {
        if is_tracked || self.sources.contains_key(&ssrc.get()) {
            self.stage(ssrc, true)
        } else {
            None
        }
    }
}

/// What the RTCP packets of a compound packet tell of one source, which
/// they all show to have been heard: the last sender report among them,
/// whether one carried a CNAME for it, and whether a BYE listed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Learned {
    last_sender_report: Option<LastSenderReport>,
    cname: CnameReceipt,
    bye: ByeReceipt,
}

impl Learned {
    const NOTHING: Self = Self {
        last_sender_report: None,
        cname: CnameReceipt::NotReceived,
        bye: ByeReceipt::NotReceived,
    };
}

/// What the session takes of an RTP packet for the interarrival jitter: the
/// time it arrived, its RTP timestamp, and the clock rate of its payload type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Arrival {
    now: Duration,
    timestamp: Timestamp,
    clock_rate: ClockRate,
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};

    use super::sequence_numbers::tests::extended;
    use super::*;

    pub(super) const SSRC: u32 = 0x1234_5678;
    /// The seed of the sessions here, 1 to 32.
    pub(super) const SEED: [u8; 32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];
    /// The CNAME of the sessions here.
    pub(super) const CNAME: &str = "receiver@example.com";

    /// Settings of the seed `SEED`, the CNAME `CNAME`, UDP over IPv4 and no
    /// clock rate.
    pub(super) fn bare_config() -> Config {
        Config::new(
            SEED,
            Cname::try_from(String::from(CNAME)).unwrap(),
            LowerLayerHeadersLen::UDP_IPV4,
        )
    }

    /// Settings with the clock rates of the payload types of the packets
    /// here: 90000 Hz for 96, and 8000 Hz for 0 (RFC 3551 §6, PCMU).
    pub(super) fn config() -> Config {
        bare_config()
            .with_clock_rate(
                PayloadType::try_from(96).unwrap(),
                ClockRate::try_from(90_000).unwrap(),
            )
            .with_clock_rate(
                PayloadType::try_from(0).unwrap(),
                ClockRate::try_from(8000).unwrap(),
            )
    }

    /// A version 2 packet of payload type 96 from `ssrc`, with an RTP
    /// timestamp of 0 and no CSRC list, header extension, padding or payload.
    pub(super) fn packet(ssrc: u32, sequence_number: u16) -> Vec<u8> {
        packet_with(ssrc, 96, sequence_number, 0)
    }

    /// A version 2 packet from `ssrc`, with no CSRC list, header extension,
    /// padding or payload.
    pub(super) fn packet_with(
        ssrc: u32,
        payload_type: u8,
        sequence_number: u16,
        timestamp: u32,
    ) -> Vec<u8> {
        let mut bytes = vec![0x80, payload_type];
        bytes.extend_from_slice(&sequence_number.to_be_bytes());
        bytes.extend_from_slice(&timestamp.to_be_bytes());
        bytes.extend_from_slice(&ssrc.to_be_bytes());
        bytes
    }

    pub(super) fn received(bytes: &[u8], extended_sequence_number: u64) -> Received<'_> {
        Received {
            packet: Packet::decode(bytes).unwrap(),
            extended_sequence_number: ExtendedSequenceNumber(extended_sequence_number),
        }
    }

    /// Passes `session` the times its transmission timer gives, from the
    /// first on, until a compound RTCP packet is due, and returns that time
    /// and the compound packet written at it.
    pub(super) fn next_compound_rtcp_packet(session: &mut Session) -> (Duration, Vec<u8>) {
        next_compound_rtcp_packet_within(session, 1500)
    }

    /// As `next_compound_rtcp_packet`, with a buffer of `len` octets.
    pub(super) fn next_compound_rtcp_packet_within(
        session: &mut Session,
        len: usize,
    ) -> (Duration, Vec<u8>) {
        let mut buffer = vec![0xff; len];
        loop {
            let now = session.poll_timeout().unwrap();
            session.handle_timeout(now);
            if let Some(len) = session.poll_transmit(now, &mut buffer).unwrap() {
                return (now, buffer.get(..len).unwrap().to_vec());
            }
        }
    }

    /// The reception report blocks of the receiver reports of `bytes`, in
    /// order.
    pub(super) fn report_blocks(bytes: &[u8]) -> Vec<rtcp::ReceptionReportBlock> {
        rtcp::CompoundPacket::new(bytes)
            .iter()
            .filter_map(|packet| {
                let rtcp::Packet::ReceiverReport(report) = packet.unwrap() else {
                    return None;
                };
                Some(report.report_blocks)
            })
            .flatten()
            .collect()
    }

    pub(super) fn handle_all<'a, B: AsRef<[u8]>>(
        session: &mut Session,
        packets: &'a [B],
    ) -> Vec<Result<Received<'a>, Rejected>> {
        packets
            .iter()
            .map(|bytes| session.handle_rtp_packet(Duration::ZERO, bytes.as_ref()))
            .collect()
    }

    /// A datagram of a series, after its kind, 1 for a compound RTCP packet
    /// and 0 for an RTP packet, and the time since the datagram before.
    type Framed<'a> = (u8, Duration, &'a [u8]);

    /// The number of sources and the datagrams of a series of the
    /// `rtp_session` fuzz target; see tests/fixtures/session/README.md.
    fn split_series(bytes: &[u8]) -> (usize, Vec<Framed<'_>>) {
        let (&max_sources, mut rest) = bytes.split_first().unwrap();
        let mut datagrams = vec![];
        while let Some((&[kind, milliseconds_high, milliseconds_low, high, low], after_header)) =
            rest.split_first_chunk::<5>()
        {
            let (datagram, after) = after_header
                .split_at_checked(usize::from(u16::from_be_bytes([high, low])))
                .unwrap();
            let since = Duration::from_millis(u64::from(u16::from_be_bytes([
                milliseconds_high,
                milliseconds_low,
            ])));
            datagrams.push((kind, since, datagram));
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
            let (max_sources, series) = split_series(bytes);
            let kinds: Vec<_> = series
                .iter()
                .map(|&(kind, since, _)| (kind, since))
                .collect();
            let datagrams: Vec<_> = series.iter().map(|&(_, _, datagram)| datagram).collect();
            let read = handle_all(
                &mut Session::join(Duration::ZERO, config().with_max_sources(max_sources)),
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
                (max_sources, kinds, read),
                (
                    expected_max_sources,
                    vec![(0, Duration::from_millis(20)); expected_len],
                    expected
                )
            );
        }
    }

    #[test]
    fn a_series_of_sender_reports_and_rtp_packets_ffmpeg_sent_is_kept_by_source() {
        // Framed from the packets FFmpeg sent; see
        // tests/fixtures/session/README.md.
        let (max_sources, series) =
            split_series(include_bytes!("../tests/fixtures/session/streams/0005.bin"));
        let mut session = Session::join(Duration::ZERO, config().with_max_sources(max_sources));
        let mut now = Duration::ZERO;
        let results: Vec<_> = series
            .iter()
            .map(|&(kind, since, datagram)| {
                now = now.checked_add(since).unwrap();
                if kind == 1 {
                    session
                        .handle_compound_rtcp_packet(now, datagram)
                        .map(|()| None)
                } else {
                    session.handle_rtp_packet(now, datagram).map(Some)
                }
            })
            .collect();
        let mut h264_alone = Session::join(Duration::ZERO, config());
        let mut now = Duration::ZERO;
        let h264_results: Vec<_> = FFMPEG_H264
            .iter()
            .map(|bytes| {
                now = now.checked_add(Duration::from_millis(20)).unwrap();
                h264_alone.handle_rtp_packet(now, bytes).map(Some)
            })
            .collect();
        let mut expected_results = vec![Ok(None)];
        expected_results.extend(h264_results);
        expected_results.push(Ok(None));
        let expected = Known {
            last_sender_report: Some(LastSenderReport {
                ntp_timestamp: rtcp::NtpTimestamp::from(0xeeb8_0d97_d999_9999),
                rtp_timestamp: Timestamp::from(0xe629_4f9d),
                received: Duration::from_millis(5180),
            }),
            ..Known::of(h264_alone.source(Ssrc::from(SSRC)).unwrap())
        };
        assert_eq!(
            (max_sources, results, known(&session)),
            (64, expected_results, vec![(SSRC, expected)])
        );
    }

    #[test]
    fn a_series_of_sources_that_leave_gives_a_goodbye_and_times_out_the_sources_unheard() {
        // Datagrams aiortc wrote, each followed by the time passed to
        // `handle_timeout`; see tests/fixtures/session/README.md. Source 1
        // lists 0x11111111 and 0x22222222, which a CNAME makes valid with
        // 0x0a0b0c0d; source 1 leaves; 60 seconds later, more than
        // `MEMBER_TIMEOUT`, only 0x0a0b0c0d has been heard again.
        let (max_sources, series) =
            split_series(include_bytes!("../tests/fixtures/session/streams/0007.bin"));
        let mut session = Session::join(Duration::ZERO, config().with_max_sources(max_sources));
        let mut now = Duration::ZERO;
        let mut after_each = vec![];
        for &(kind, since, datagram) in &series {
            now = now.checked_add(since).unwrap();
            let accepted = if kind & 1 == 1 {
                session.handle_compound_rtcp_packet(now, datagram).is_ok()
            } else {
                session.handle_rtp_packet(now, datagram).is_ok()
            };
            session.handle_timeout(now);
            while session
                .poll_transmit(now, &mut [0; 1500])
                .unwrap()
                .is_some()
            {}
            after_each.push((kind, accepted, events(&mut session)));
        }
        let tracked: Vec<_> = session.sources().map(|(ssrc, _)| ssrc.get()).collect();
        assert_eq!(
            (max_sources, after_each, tracked),
            (
                64,
                vec![
                    (2, true, vec![]),
                    (2, true, vec![]),
                    (3, true, vec![]),
                    (
                        3,
                        true,
                        vec![Event::Goodbye {
                            ssrc: Ssrc::from(1)
                        }]
                    ),
                    (
                        3,
                        true,
                        [0x1111_1111, 0x2222_2222]
                            .map(|ssrc| Event::Timeout {
                                ssrc: Ssrc::from(ssrc)
                            })
                            .to_vec()
                    ),
                ],
                vec![0x0a0b_0c0d]
            )
        );
    }

    #[test]
    fn a_series_with_the_timer_passed_after_each_datagram_reports_on_the_source_at_the_last_one() {
        // The datagrams of the series 0005, each followed by the time passed
        // to `handle_timeout`; see tests/fixtures/session/README.md. The
        // timer first expires after 2.5 seconds at most, so at the second
        // sender report, 5.18 seconds in, which it reports with no delay.
        let (max_sources, series) =
            split_series(include_bytes!("../tests/fixtures/session/streams/0006.bin"));
        let mut session = Session::join(Duration::ZERO, config().with_max_sources(max_sources));
        let mut now = Duration::ZERO;
        let mut written = vec![];
        let mut buffer = [0; 1500];
        for &(kind, since, datagram) in &series {
            now = now.checked_add(since).unwrap();
            if kind & 1 == 1 {
                session.handle_compound_rtcp_packet(now, datagram).unwrap();
            } else {
                session.handle_rtp_packet(now, datagram).unwrap();
            }
            if kind & 2 == 2 {
                session.handle_timeout(now);
                while let Some(len) = session.poll_transmit(now, &mut buffer).unwrap() {
                    written.push((now, report_blocks(buffer.get(..len).unwrap())));
                }
            }
        }
        let source = Known::of(session.source(Ssrc::from(SSRC)).unwrap());
        assert_eq!(
            (
                series
                    .iter()
                    .map(|&(kind, ..)| kind & 2)
                    .collect::<Vec<_>>(),
                written
            ),
            (
                vec![2; series.len()],
                vec![(
                    Duration::from_millis(5180),
                    vec![rtcp::ReceptionReportBlock {
                        ssrc: Ssrc::from(SSRC),
                        fraction_lost: 0,
                        cumulative_number_of_packets_lost: 0,
                        extended_highest_sequence_number_received: 1008,
                        interarrival_jitter: source.interarrival_jitter,
                        last_sr_timestamp: 0x0d97_d999,
                        delay_since_last_sr: 0,
                    }]
                )]
            )
        );
    }

    #[test]
    fn sources_that_take_turns_are_tracked_apart() {
        let packets = [(1, 1000), (2, 5000), (1, 1001), (2, 5001), (1, 1002)]
            .map(|(ssrc, sequence_number)| packet(ssrc, sequence_number));
        let [first, second, third, fourth, fifth] = &packets;
        assert_eq!(
            handle_all(&mut Session::join(Duration::ZERO, config()), &packets),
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
                &mut Session::join(Duration::ZERO, config().with_max_sources(2)),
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
            Session::join(Duration::ZERO, config().with_max_sources(0))
                .handle_rtp_packet(Duration::ZERO, &bytes),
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
                &mut Session::join(Duration::ZERO, config()),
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
            handle_all(
                &mut Session::join(
                    Duration::ZERO,
                    bare_config().with_clock_rate(
                        PayloadType::try_from(96).unwrap(),
                        ClockRate::try_from(90_000).unwrap()
                    )
                ),
                &packets
            ),
            expected
        );
    }

    /// The compound RTCP packets `FFmpeg` sent, each a sender report and a
    /// source description with a CNAME, of SSRC 0x12345678, the last with a
    /// goodbye; see tests/fixtures/ffmpeg/README.md.
    const FFMPEG_RTCP: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0002.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0003.bin"),
    ];
    /// The H.264 packets `FFmpeg` sent, of SSRC 0x12345678 and payload type 96;
    /// see tests/fixtures/ffmpeg/README.md.
    const FFMPEG_H264: [&[u8]; 9] = [
        include_bytes!("../tests/fixtures/ffmpeg/h264/0000.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0001.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0002.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0003.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0004.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0005.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0006.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0007.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0008.bin"),
    ];
    /// An empty receiver report of SSRC 0x0a0b0c0d, and a source description
    /// of three chunks: 0x0a0b0c0d with a CNAME, 0x11111111 with no item, and
    /// 0x22222222 with a CNAME, as aiortc wrote them; see
    /// tests/fixtures/aiortc/README.md.
    const AIORTC_CNAMES: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0007.bin");

    /// What a session knows of a source, read through its accessors.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Known {
        is_valid: bool,
        cumulative_number_of_packets_lost: i32,
        extended_highest_sequence_number_received: u32,
        interarrival_jitter: u32,
        last_sender_report: Option<LastSenderReport>,
    }

    impl Known {
        fn of(source: &Source) -> Self {
            Self {
                is_valid: source.is_valid(),
                cumulative_number_of_packets_lost: source.cumulative_number_of_packets_lost(),
                extended_highest_sequence_number_received: source
                    .extended_highest_sequence_number_received(),
                interarrival_jitter: source.interarrival_jitter(),
                last_sender_report: source.last_sender_report(),
            }
        }

        /// A valid source with no RTP packet counted, and the sender report
        /// of `ntp_timestamp` and `rtp_timestamp` received at `received`.
        fn described(ntp_timestamp: u64, rtp_timestamp: u32, received: Duration) -> Self {
            Self {
                is_valid: true,
                cumulative_number_of_packets_lost: 0,
                extended_highest_sequence_number_received: 0,
                interarrival_jitter: 0,
                last_sender_report: Some(LastSenderReport {
                    ntp_timestamp: rtcp::NtpTimestamp::from(ntp_timestamp),
                    rtp_timestamp: Timestamp::from(rtp_timestamp),
                    received,
                }),
            }
        }
    }

    /// What `session` knows of each source it tracks, in the order of their
    /// SSRC.
    fn known(session: &Session) -> Vec<(u32, Known)> {
        session
            .sources()
            .map(|(ssrc, source)| (ssrc.get(), Known::of(source)))
            .collect()
    }

    #[test]
    fn the_last_sender_report_of_a_source_is_kept_with_the_time_it_arrived() {
        // The NTP timestamps and RTP timestamps are those aiortc and tcpdump
        // read; see tests/fixtures/ffmpeg/README.md.
        let mut session = Session::join(Duration::ZERO, config());
        let times = [0, 5000, 10_000, 11_500].map(Duration::from_millis);
        let after_each: Vec<_> = FFMPEG_RTCP
            .into_iter()
            .zip(times)
            .map(|(bytes, now)| {
                (
                    session.handle_compound_rtcp_packet(now, bytes),
                    known(&session),
                )
            })
            .collect();
        let [first, second, third, fourth] = times;
        assert_eq!(
            after_each,
            [
                (0xeeb8_0d92_d8d4_fdf3, 0xe628_b345, first),
                (0xeeb8_0d97_d999_9999, 0xe629_4f9d, second),
                (0xeeb8_0d9c_f851_eb85, 0xe629_ef9d, third),
                (0xeeb8_0d9e_8189_374b, 0xe62a_1f9d, fourth),
            ]
            .map(|(ntp_timestamp, rtp_timestamp, received)| (
                Ok(()),
                vec![(
                    SSRC,
                    Known::described(ntp_timestamp, rtp_timestamp, received)
                )]
            ))
        );
    }

    #[test]
    fn of_several_sender_reports_of_a_source_in_one_compound_packet_the_last_is_kept() {
        let [first, second, ..] = FFMPEG_RTCP;
        let both = [first, second].concat();
        let mut session = Session::join(Duration::ZERO, config());
        assert_eq!(
            (
                session.handle_compound_rtcp_packet(Duration::ZERO, &both),
                known(&session)
            ),
            (
                Ok(()),
                vec![(
                    SSRC,
                    Known::described(0xeeb8_0d97_d999_9999, 0xe629_4f9d, Duration::ZERO)
                )]
            )
        );
    }

    #[test]
    fn a_sender_report_before_the_rtp_packets_of_its_source_leaves_their_sequence_numbers_and_statistics_alone()
     {
        let [sender_report, ..] = FFMPEG_RTCP;
        let mut without = Session::join(Duration::ZERO, config());
        let mut with = Session::join(Duration::ZERO, config());
        with.handle_compound_rtcp_packet(Duration::ZERO, sender_report)
            .unwrap();
        let received_without: Vec<_> = FFMPEG_H264
            .iter()
            .map(|bytes| without.handle_rtp_packet(Duration::ZERO, bytes))
            .collect();
        let received_with: Vec<_> = FFMPEG_H264
            .iter()
            .map(|bytes| with.handle_rtp_packet(Duration::ZERO, bytes))
            .collect();
        let expected = Known {
            last_sender_report: Some(LastSenderReport {
                ntp_timestamp: rtcp::NtpTimestamp::from(0xeeb8_0d92_d8d4_fdf3),
                rtp_timestamp: Timestamp::from(0xe628_b345),
                received: Duration::ZERO,
            }),
            ..Known::of(without.source(Ssrc::from(SSRC)).unwrap())
        };
        assert_eq!(
            (received_with, known(&with)),
            (received_without, vec![(SSRC, expected)])
        );
    }

    #[test]
    fn a_cname_makes_its_source_valid_and_leaves_the_sequence_numbers_unchecked_and_uncounted() {
        let mut session = Session::join(Duration::ZERO, config());
        session
            .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
            .unwrap();
        let [first, second] =
            [1000, 20000].map(|sequence_number| packet(0x0a0b_0c0d, sequence_number));
        let results = [
            session.handle_rtp_packet(Duration::ZERO, &first),
            session.handle_rtp_packet(Duration::ZERO, &second),
        ];
        let valid_and_uncounted = Known {
            is_valid: true,
            cumulative_number_of_packets_lost: 0,
            extended_highest_sequence_number_received: 0,
            interarrival_jitter: 0,
            last_sender_report: None,
        };
        assert_eq!(
            (results, known(&session)),
            (
                [
                    Ok(received(&first, extended(0, 1000))),
                    Ok(received(&second, extended(1, 20000))),
                ],
                vec![
                    (0x0a0b_0c0d, valid_and_uncounted),
                    (0x2222_2222, valid_and_uncounted),
                ]
            )
        );
    }

    #[test]
    fn a_compound_packet_whose_new_sources_do_not_fit_changes_nothing_and_names_the_first_that_does_not()
     {
        let tracked = packet(0x3333_3333, 1000);
        let results = [2, 1].map(|max_sources| {
            let mut session = Session::join(Duration::ZERO, config().with_max_sources(max_sources));
            session.handle_rtp_packet(Duration::ZERO, &tracked).unwrap();
            let before = known(&session);
            let result = session.handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES);
            (result, known(&session) == before)
        });
        assert_eq!(
            results,
            [0x2222_2222, 0x0a0b_0c0d].map(|ssrc| (
                Err(Rejected::SourceIdentifierTableFull {
                    ssrc: Ssrc::from(ssrc)
                }),
                true
            ))
        );
    }

    #[test]
    fn a_source_description_alone_keeps_the_last_sender_report() {
        // The source description of the first compound packet FFmpeg sent:
        // the octets after its sender report of 28 octets.
        let [sender_report_and_cname, ..] = FFMPEG_RTCP;
        let (_, cname) = sender_report_and_cname.split_at(28);
        let mut session = Session::join(Duration::ZERO, config());
        session
            .handle_compound_rtcp_packet(Duration::ZERO, sender_report_and_cname)
            .unwrap();
        assert_eq!(
            (
                session.handle_compound_rtcp_packet(Duration::from_secs(1), cname),
                known(&session)
            ),
            (
                Ok(()),
                vec![(
                    SSRC,
                    Known::described(0xeeb8_0d92_d8d4_fdf3, 0xe628_b345, Duration::ZERO)
                )]
            )
        );
    }

    #[test]
    fn a_packet_that_fails_to_read_is_reported_before_sources_that_do_not_fit() {
        let truncated = [AIORTC_CNAMES, &[0x80]].concat();
        let mut session = Session::join(Duration::ZERO, config().with_max_sources(1));
        assert_eq!(
            (
                session.handle_compound_rtcp_packet(Duration::ZERO, &truncated),
                known(&session)
            ),
            (
                Err(Rejected::InvalidRtcpPacket(rtcp::Error::HeaderTruncated {
                    remaining: 1
                })),
                vec![]
            )
        );
    }

    #[test]
    fn a_datagram_that_fails_to_read_as_a_compound_rtcp_packet_changes_nothing() {
        let [sender_report, ..] = FFMPEG_RTCP;
        let truncated = [sender_report, &[0x80]].concat();
        let mut session = Session::join(Duration::ZERO, config());
        assert_eq!(
            (
                session.handle_compound_rtcp_packet(Duration::ZERO, &truncated),
                session.handle_compound_rtcp_packet(Duration::ZERO, &[]),
                known(&session)
            ),
            (
                Err(Rejected::InvalidRtcpPacket(rtcp::Error::HeaderTruncated {
                    remaining: 1
                })),
                Err(Rejected::InvalidRtcpPacket(rtcp::Error::HeaderTruncated {
                    remaining: 0
                })),
                vec![]
            )
        );
    }

    #[test]
    fn receiver_reports_goodbyes_application_defined_packets_and_chunks_without_a_cname_add_no_source()
     {
        // An application-defined packet that Pion wrote, and a receiver report
        // and a goodbye that aiortc wrote; see tests/fixtures/pion/README.md
        // and tests/fixtures/aiortc/README.md.
        let datagrams: [&[u8]; 2] = [
            include_bytes!("../tests/fixtures/pion/rtcp/0000.bin"),
            include_bytes!("../tests/fixtures/aiortc/rtcp/0002.bin"),
        ];
        let mut session = Session::join(Duration::ZERO, config());
        let results =
            datagrams.map(|bytes| session.handle_compound_rtcp_packet(Duration::ZERO, bytes));
        let after_those = known(&session);
        session
            .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
            .unwrap();
        assert_eq!(
            (
                results,
                after_those,
                session.source(Ssrc::from(0x1111_1111)).map(Known::of)
            ),
            ([Ok(()), Ok(())], vec![], None)
        );
    }

    #[test]
    fn a_packet_of_a_payload_type_with_no_clock_rate_is_rejected_and_creates_no_source() {
        let unregistered = packet_with(SSRC, 97, 1000, 0);
        let [sender_report, ..] = FFMPEG_RTCP;
        let mut session = Session::join(Duration::ZERO, config());
        assert_eq!(
            (
                session.handle_rtp_packet(Duration::ZERO, &unregistered),
                // A sender report reads as an RTP packet of payload type 72,
                // with the upper half of its NTP timestamp as the SSRC.
                session.handle_rtp_packet(Duration::ZERO, sender_report),
                known(&session)
            ),
            (
                Err(Rejected::UnknownPayloadType {
                    ssrc: Ssrc::from(SSRC),
                    payload_type: PayloadType::try_from(97).unwrap()
                }),
                Err(Rejected::UnknownPayloadType {
                    ssrc: Ssrc::from(0xeeb8_0d92),
                    payload_type: PayloadType::try_from(72).unwrap()
                }),
                vec![]
            )
        );
    }

    /// The compound RTCP packets Pion wrote of the values a session is to
    /// write: an empty receiver report; a report block of the source of
    /// `FFMPEG_H264` after its sender report; and 32 report blocks in two
    /// receiver reports; a report block of a source of which 3 of the 9
    /// packets expected were lost; each with the source description of
    /// `CNAME`, from
    /// the SSRC the seed `SEED` draws; see tests/fixtures/pion/README.md.
    const PION_EMPTY: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0016.bin");
    const PION_AFTER_A_SENDER_REPORT: &[u8] =
        include_bytes!("../tests/fixtures/pion/rtcp/0017.bin");
    const PION_32_SOURCES: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0018.bin");
    const PION_LOST: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0019.bin");
    /// The compound RTCP packets Pion wrote of sources 1 to 3 written with
    /// room for two report blocks, each block of extended highest sequence
    /// number received as given and every other field 0: 1 and 2 at 1001; 3
    /// and 1 at 1002; 2 at 1002; 3 and 1 at 1003.
    const PION_SUBSETS: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/pion/rtcp/0020.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0021.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0022.bin"),
        include_bytes!("../tests/fixtures/pion/rtcp/0023.bin"),
    ];
    /// The compound RTCP packets Pion wrote of the blocks of `PION_32_SOURCES`
    /// in two: sources 1 to 31 in one receiver report, and source 32.
    const PION_FIRST_31_SOURCES: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0024.bin");
    const PION_SOURCE_32: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0025.bin");
    /// The compound RTCP packet Pion wrote of the blocks of sources 1, 2 and
    /// 3 in that order, each of extended highest sequence number received
    /// 1002 and every other field 0.
    const PION_THREE_SOURCES: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0026.bin");
    /// The octets of an empty receiver report, the source description of
    /// `CNAME` and two report blocks.
    const TWO_REPORT_BLOCKS: usize = 88;

    /// What the caller sees at each of the first `expiries` expiries of the
    /// transmission timer of `session`: the time `poll_timeout` gave, passed
    /// to `handle_timeout`, and the octets `poll_transmit` then wrote, if any.
    fn timeline(session: &mut Session, expiries: usize) -> Vec<(Duration, Option<usize>)> {
        let mut buffer = [0; 1500];
        (0..expiries)
            .map(|_| {
                let now = session.poll_timeout().unwrap();
                session.handle_timeout(now);
                let written = session.poll_transmit(now, &mut buffer).unwrap();
                assert_eq!(session.poll_transmit(now, &mut buffer), Ok(None));
                (now, written)
            })
            .collect()
    }

    /// Passes `session` the times its transmission timer gives until a
    /// compound RTCP packet is due, and returns that time.
    fn due(session: &mut Session) -> Duration {
        loop {
            let now = session.poll_timeout().unwrap();
            session.handle_timeout(now);
            if matches!(&session.state, State::Joined { timer, .. } if timer.is_due()) {
                return now;
            }
        }
    }

    fn nanoseconds(nanoseconds: u64) -> Duration {
        Duration::from_nanos(nanoseconds)
    }

    #[test]
    fn the_ssrc_of_a_session_is_the_first_number_drawn_from_its_seed() {
        let seeds = [SEED, [7; 32]];
        let ssrcs = seeds.map(|seed| {
            Session::join(
                Duration::ZERO,
                Config::new(
                    seed,
                    Cname::try_from(String::from(CNAME)).unwrap(),
                    LowerLayerHeadersLen::UDP_IPV4,
                ),
            )
            .ssrc
        });
        assert_eq!(
            ssrcs,
            seeds.map(|seed| Ssrc::from(Xoshiro256PlusPlus::from_seed(seed).next_u32()))
        );
    }

    #[test]
    fn a_session_that_has_heard_no_source_sends_an_empty_receiver_report_and_its_cname() {
        let mut session = Session::join(Duration::ZERO, config());
        let packets: Vec<_> = (0..3)
            .map(|_| next_compound_rtcp_packet(&mut session))
            .collect();
        assert_eq!(
            packets,
            [
                nanoseconds(2_571_749_630),
                nanoseconds(8_385_504_411),
                nanoseconds(13_872_275_989),
            ]
            .map(|now| (now, PION_EMPTY.to_vec()))
        );
    }

    #[test]
    fn the_first_compound_rtcp_packet_comes_after_2_5_seconds_randomized_and_each_next_after_5() {
        // RFC 3550 §6.3.1: 2.5 and 5 seconds times 0.5 up to 1.5, divided by
        // 1.21828. Timer reconsideration sends at an expiry only where an
        // interval drawn anew has passed since the last packet, and
        // otherwise schedules the next expiry at one interval after it.
        let first = nanoseconds(1_026_036_706)..nanoseconds(3_078_110_122);
        let next = nanoseconds(2_052_073_413)..nanoseconds(6_156_220_244);
        let joined = Duration::from_secs(100);
        let mut session = Session::join(joined, config());
        let mut last = joined;
        let intervals: Vec<_> = (0..20)
            .map(|_| {
                let (now, _) = next_compound_rtcp_packet(&mut session);
                let interval = now - last;
                last = now;
                interval
            })
            .collect();
        let (initial, later) = intervals.split_first().unwrap();
        assert_eq!(
            (
                first.contains(initial),
                later
                    .iter()
                    .filter(|interval| !next.contains(interval))
                    .count()
            ),
            (true, 0)
        );
    }

    #[test]
    fn with_an_rtcp_bandwidth_members_that_join_put_the_next_report_off() {
        // RFC 3550 §6.3.6: at the first expiry, two more members make the
        // interval longer than the time since joining, and nothing is sent.
        let rtcp_bandwidth = RtcpBandwidth::try_from(10).unwrap();
        let mut session =
            Session::join(Duration::ZERO, config().with_rtcp_bandwidth(rtcp_bandwidth));
        session
            .handle_compound_rtcp_packet(Duration::from_millis(100), AIORTC_CNAMES)
            .unwrap();
        assert_eq!(
            timeline(&mut session, 4),
            [
                (nanoseconds(8_259_539_162), None),
                (nanoseconds(28_494_985_910), Some(40)),
                (nanoseconds(56_308_301_673), None),
                (nanoseconds(60_645_049_849), Some(40)),
            ]
        );
    }

    #[test]
    fn without_an_rtcp_bandwidth_members_that_join_leave_the_interval_alone() {
        let mut session = Session::join(Duration::ZERO, config());
        session
            .handle_compound_rtcp_packet(Duration::from_millis(100), AIORTC_CNAMES)
            .unwrap();
        let mut alone = Session::join(Duration::ZERO, config());
        assert_eq!(timeline(&mut session, 4), timeline(&mut alone, 4));
    }

    #[test]
    fn a_rejected_compound_rtcp_packet_leaves_the_average_size_and_the_interval_alone() {
        // An application-defined packet that Pion wrote, valid and of a
        // source not tracked, changes the average compound RTCP packet size
        // alone; a truncated one changes nothing.
        let config = config().with_rtcp_bandwidth(RtcpBandwidth::try_from(10).unwrap());
        let application_defined: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0000.bin");
        let truncated = application_defined.get(..15).unwrap();
        let after = |datagram: Option<&[u8]>| {
            let mut session = Session::join(Duration::ZERO, config.clone());
            if let Some(datagram) = datagram {
                let _ = session.handle_compound_rtcp_packet(Duration::ZERO, datagram);
            }
            timeline(&mut session, 3)
        };
        let alone = after(None);
        assert_eq!(
            (
                after(Some(truncated)) == alone,
                after(Some(application_defined)) == alone
            ),
            (true, false)
        );
    }

    #[test]
    fn a_report_block_carries_the_last_sr_timestamp_and_the_delay_since_last_sr() {
        // The sender report of the first compound RTCP packet FFmpeg sent,
        // of NTP timestamp 0xeeb80d92d8d4fdf3, arrives at 1 s; the report is
        // written at 2.57174963 s: 1.57174963 s later, 103006 units of
        // 1/65536 s.
        let mut session = Session::join(Duration::ZERO, config());
        let [sender_report, ..] = FFMPEG_RTCP;
        let mut now = Duration::from_secs(1);
        session
            .handle_compound_rtcp_packet(now, sender_report)
            .unwrap();
        for bytes in FFMPEG_H264 {
            now += Duration::from_millis(20);
            session.handle_rtp_packet(now, bytes).unwrap();
        }
        assert_eq!(
            next_compound_rtcp_packet(&mut session),
            (
                nanoseconds(2_571_749_630),
                PION_AFTER_A_SENDER_REPORT.to_vec()
            )
        );
    }

    #[test]
    fn a_source_with_no_packet_since_the_last_report_has_no_report_block() {
        let mut session = Session::join(Duration::ZERO, config());
        for bytes in FFMPEG_H264 {
            session.handle_rtp_packet(Duration::ZERO, bytes).unwrap();
        }
        let (_, first) = next_compound_rtcp_packet(&mut session);
        let (_, second) = next_compound_rtcp_packet(&mut session);
        assert_eq!(
            (report_blocks(&first).len(), second),
            (1, PION_EMPTY.to_vec())
        );
    }

    #[test]
    fn more_than_31_report_blocks_go_into_receiver_reports_of_31_blocks_each() {
        // Sources 1 to 32, each of sequence numbers 1000 and 1001, as aiortc
        // wrote them; see tests/fixtures/session/README.md.
        let packets: Vec<&[u8]> =
            include_bytes!("../tests/fixtures/session/packets/thirty_two_sources.bin")
                .chunks_exact(12)
                .collect();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &packets);
        let (_, written) = next_compound_rtcp_packet(&mut session);
        assert_eq!(written, PION_32_SOURCES);
    }

    #[test]
    fn a_report_block_carries_the_reception_statistics_of_its_source() {
        // The packets of the series `lost` of the code of RFC 3550 Appendix
        // A.3, which aiortc wrote, at no jitter: 1001 to 1009 expected after
        // the source is valid, of which 1003, 1006 and 1007 were lost, 3 of 9,
        // 85 / 256; see tests/fixtures/rfc3550-appendix-a/README.md.
        let lost: &[u8] = include_bytes!("../tests/fixtures/rfc3550-appendix-a/packets/lost.bin");
        let mut session = Session::join(Duration::ZERO, config());
        // Each packet arrives at its RTP timestamp, of 8000 Hz.
        let arrivals = [0, 160, 320, 640, 800, 1280, 1440];
        for (bytes, arrival) in lost.chunks_exact(12).zip(arrivals) {
            session
                .handle_rtp_packet(Duration::from_micros(arrival * 125), bytes)
                .unwrap();
        }
        let (_, written) = next_compound_rtcp_packet(&mut session);
        assert_eq!(written, PION_LOST);
    }

    #[test]
    fn a_compound_rtcp_packet_that_does_not_fit_stays_due_until_a_buffer_it_fits_in() {
        let mut session = Session::join(Duration::ZERO, config());
        let now = due(&mut session);
        let mut short = [0; 39];
        let mut long = [0xff; 41];
        let results = [
            session.poll_transmit(now, &mut short),
            session.poll_transmit(now, &mut long),
            session.poll_transmit(now, &mut long),
        ];
        assert_eq!(
            (results, long.get(..40)),
            (
                [
                    Err(BufferTooSmall {
                        required: 40,
                        available: 39
                    }),
                    Ok(Some(40)),
                    Ok(None),
                ],
                Some(PION_EMPTY)
            )
        );
    }

    #[test]
    fn report_blocks_that_do_not_all_fit_take_turns_until_every_source_is_reported() {
        // Sources 1 to 3, as aiortc wrote them: 1000 and 1001 of each, then
        // 1002 and 1003 of each in turn; see tests/fixtures/session/README.md.
        let packets: Vec<&[u8]> =
            include_bytes!("../tests/fixtures/session/packets/three_sources.bin")
                .chunks_exact(12)
                .collect();
        let (valid, next) = packets.split_at(6);
        let (second, third) = next.split_at(3);
        let mut session = Session::join(Duration::ZERO, config());
        let mut written = vec![];
        handle_all(&mut session, valid);
        written.push(next_compound_rtcp_packet_within(&mut session, TWO_REPORT_BLOCKS).1);
        handle_all(&mut session, second);
        written.push(next_compound_rtcp_packet_within(&mut session, 40).1);
        written.push(next_compound_rtcp_packet_within(&mut session, TWO_REPORT_BLOCKS).1);
        written.push(next_compound_rtcp_packet_within(&mut session, TWO_REPORT_BLOCKS).1);
        handle_all(&mut session, third);
        written.push(next_compound_rtcp_packet_within(&mut session, TWO_REPORT_BLOCKS).1);
        let [first, from_third, second_alone, from_third_again] = PION_SUBSETS;
        assert_eq!(
            written,
            [
                first,
                PION_EMPTY,
                from_third,
                second_alone,
                from_third_again
            ]
            .map(<[u8]>::to_vec)
        );
    }

    #[test]
    fn report_blocks_that_all_fit_are_written_in_the_order_of_their_ssrc_wherever_the_last_subset_ended()
     {
        // Sources 1 to 3, as in the test above: a subset of 1 and 2, then
        // packets of the three, with room for all.
        let packets: Vec<&[u8]> =
            include_bytes!("../tests/fixtures/session/packets/three_sources.bin")
                .chunks_exact(12)
                .collect();
        let (valid, next) = packets.split_at(6);
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, valid);
        let (_, subset) = next_compound_rtcp_packet_within(&mut session, TWO_REPORT_BLOCKS);
        handle_all(&mut session, next.get(..3).unwrap());
        let (_, all) = next_compound_rtcp_packet(&mut session);
        assert_eq!(
            (subset, all),
            (PION_SUBSETS[0].to_vec(), PION_THREE_SOURCES.to_vec())
        );
    }

    #[test]
    fn a_second_receiver_report_is_written_where_its_header_and_a_report_block_fit() {
        // 31 blocks take 784 octets with the empty receiver report and the
        // source description; the 32nd, 24 octets and 8 of the receiver
        // report it starts, 816.
        let packets: Vec<&[u8]> =
            include_bytes!("../tests/fixtures/session/packets/thirty_two_sources.bin")
                .chunks_exact(12)
                .collect();
        let written = [784, 815, 816].map(|len| {
            let mut session = Session::join(Duration::ZERO, config());
            handle_all(&mut session, &packets);
            let (_, first) = next_compound_rtcp_packet_within(&mut session, len);
            let (_, second) = next_compound_rtcp_packet(&mut session);
            (first, second)
        });
        assert_eq!(
            written,
            [
                (PION_FIRST_31_SOURCES, PION_SOURCE_32),
                (PION_FIRST_31_SOURCES, PION_SOURCE_32),
                (PION_32_SOURCES, PION_EMPTY),
            ]
            .map(|(first, second)| (first.to_vec(), second.to_vec()))
        );
    }

    #[test]
    fn a_buffer_of_an_empty_receiver_report_and_the_source_description_leaves_every_source_to_the_next()
     {
        // The source of `PION_LOST`, as in the test of its report block.
        let lost: &[u8] = include_bytes!("../tests/fixtures/rfc3550-appendix-a/packets/lost.bin");
        let mut session = Session::join(Duration::ZERO, config());
        let arrivals = [0, 160, 320, 640, 800, 1280, 1440];
        for (bytes, arrival) in lost.chunks_exact(12).zip(arrivals) {
            session
                .handle_rtp_packet(Duration::from_micros(arrival * 125), bytes)
                .unwrap();
        }
        let now = due(&mut session);
        let mut short = [0xff; 39];
        let mut exact = [0xff; 40];
        let results = [
            session.poll_transmit(now, &mut short),
            session.poll_transmit(now, &mut exact),
        ];
        let (_, next) = next_compound_rtcp_packet(&mut session);
        assert_eq!(
            (results, exact.as_slice(), next),
            (
                [
                    Err(BufferTooSmall {
                        required: 40,
                        available: 39
                    }),
                    Ok(Some(40)),
                ],
                PION_EMPTY,
                PION_LOST.to_vec()
            )
        );
    }

    #[test]
    fn the_average_compound_rtcp_packet_size_counts_the_octets_written() {
        // Three sources reported in a compound packet of 112 octets; then,
        // when the next is due, packets of the three, with room for two blocks
        // (88 octets written), or for all (112); and packets of two, with room
        // for all (88). With an RTCP bandwidth, the transmission the next
        // expiry schedules comes at the same time after the same octets
        // written.
        let packets: Vec<&[u8]> =
            include_bytes!("../tests/fixtures/session/packets/three_sources.bin")
                .chunks_exact(12)
                .collect();
        let (valid, next) = packets.split_at(6);
        let next = next.get(..3).unwrap();
        let config = config().with_rtcp_bandwidth(RtcpBandwidth::try_from(10).unwrap());
        let next_after = |packets: &[&[u8]], len: usize| {
            let mut session = Session::join(Duration::ZERO, config.clone());
            handle_all(&mut session, valid);
            next_compound_rtcp_packet(&mut session);
            let now = due(&mut session);
            for bytes in packets {
                session.handle_rtp_packet(now, bytes).unwrap();
            }
            let written = session.poll_transmit(now, &mut vec![0xff; len]).unwrap();
            let expiry = session.poll_timeout().unwrap();
            session.handle_timeout(expiry);
            (written, session.poll_timeout())
        };
        let (subset, all, two) = (
            next_after(next, TWO_REPORT_BLOCKS),
            next_after(next, 1500),
            next_after(next.get(..2).unwrap(), 1500),
        );
        assert_eq!(
            (subset.0, all.0, two.0, subset.1 == two.1, subset.1 == all.1),
            (Some(88), Some(112), Some(88), true, false)
        );
    }

    #[test]
    fn a_timeout_before_the_time_given_changes_nothing() {
        let mut session = Session::join(Duration::ZERO, config());
        let due = session.poll_timeout().unwrap();
        session.handle_timeout(due - nanoseconds(1));
        assert_eq!(
            (
                session.poll_timeout(),
                session.poll_transmit(due, &mut [0; 1500])
            ),
            (Some(due), Ok(None))
        );
    }

    #[test]
    fn at_most_one_compound_rtcp_packet_waits_to_be_written() {
        // Until a compound packet is written, the interval is at most 2.5
        // seconds times 1.5, divided by 1.21828, about 3.08 seconds: 10
        // seconds after the first packet became due, the timer finds another
        // due, while the first still waits.
        let mut session = Session::join(Duration::ZERO, config());
        let first = due(&mut session);
        let now = first + Duration::from_secs(10);
        session.handle_timeout(now);
        let mut buffer = [0; 1500];
        assert_eq!(
            [
                session.poll_transmit(now, &mut buffer),
                session.poll_transmit(now, &mut buffer)
            ],
            [Ok(Some(40)), Ok(None)]
        );
    }

    #[test]
    fn the_members_are_the_session_and_its_valid_sources_and_the_senders_those_rtp_packets_came_from()
     {
        // Source 1 of sequence numbers 1000 and 1001, and source 2 of payload
        // type 97, which has no clock rate, as aiortc wrote them; see
        // tests/fixtures/session/README.md.
        let [first, second, unknown_payload_type]: [&[u8]; 3] =
            include_bytes!("../tests/fixtures/session/packets/members_and_senders.bin")
                .chunks_exact(12)
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
        let mut session = Session::join(Duration::ZERO, config());
        let mut after = vec![membership(&session.sources)];
        // A source of one RTP packet: a sender, not yet valid.
        session.handle_rtp_packet(Duration::ZERO, first).unwrap();
        after.push(membership(&session.sources));
        // Its second packet in sequence makes it valid.
        session.handle_rtp_packet(Duration::ZERO, second).unwrap();
        after.push(membership(&session.sources));
        // Two sources with a CNAME, of no RTP packet: members, not senders.
        session
            .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
            .unwrap();
        after.push(membership(&session.sources));
        // Rejected packets count nowhere.
        let _ = session.handle_rtp_packet(Duration::ZERO, unknown_payload_type);
        let _ = session.handle_rtp_packet(Duration::ZERO, &[0x80]);
        after.push(membership(&session.sources));
        assert_eq!(
            after,
            [(1, 0), (1, 1), (2, 1), (4, 1), (4, 1)]
                .map(|(members, senders)| Membership { members, senders })
        );
    }

    /// The packets of sources 1 to 3 of `three_sources.bin`: 1000 and 1001
    /// of each, source by source, then 1002 of each and 1003 of each, as
    /// aiortc wrote them; see tests/fixtures/session/README.md.
    fn three_sources() -> [&'static [u8]; 12] {
        include_bytes!("../tests/fixtures/session/packets/three_sources.bin")
            .chunks_exact(12)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }
    /// The packets of source 1 of sequence numbers 1000, 1001 and 1002, each
    /// with the CSRC list 0x11111111, 0x22222222, as aiortc wrote them; see
    /// tests/fixtures/session/README.md.
    fn contributing_sources() -> [&'static [u8]; 3] {
        include_bytes!("../tests/fixtures/session/packets/contributing_sources.bin")
            .chunks_exact(20)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }
    /// An empty receiver report of SSRC 0x0a0b0c0d and a goodbye of
    /// 0x22222222; and one of a goodbye of 1, 1 again and 0x33333333, as
    /// aiortc wrote them; see tests/fixtures/aiortc/README.md.
    const AIORTC_GOODBYE: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0008.bin");
    const AIORTC_GOODBYES: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0009.bin");
    /// A receiver report of SSRC 0x0a0b0c0d with 31 report blocks, alone, as
    /// aiortc wrote it.
    const AIORTC_RECEIVER_REPORT: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0003.bin");
    /// How long a member stays unheard before it times out, once a compound
    /// RTCP packet has been sent, without an RTCP bandwidth: M = 5 times the
    /// deterministic calculated interval Td, the minimum of 5 seconds (RFC
    /// 3550 §6.3.1, §6.3.5).
    const MEMBER_TIMEOUT: Duration = Duration::from_secs(25);
    /// The calculated interval after the first compound RTCP packet without
    /// an RTCP bandwidth is below this: 5 seconds times 1.5, divided by
    /// 1.21828; so is the time from one expiry to the next.
    const LONGEST_INTERVAL: Duration = Duration::from_nanos(6_156_220_244);

    /// The events `session` holds, taken out in order.
    fn events(session: &mut Session) -> Vec<Event> {
        core::iter::from_fn(|| session.poll_event()).collect()
    }

    /// The first 20 expiries of the transmission timer of a session that
    /// hears no source, without an RTCP bandwidth.
    fn expiries_alone() -> Vec<Duration> {
        timeline(&mut Session::join(Duration::ZERO, config()), 20)
            .into_iter()
            .map(|(now, _)| now)
            .collect()
    }

    /// Passes `session` each time its transmission timer gives up to
    /// `until`, and writes each compound RTCP packet due.
    fn expire_until(session: &mut Session, until: Duration) {
        while let Some(now) = session.poll_timeout().filter(|&now| now <= until) {
            session.handle_timeout(now);
            while session
                .poll_transmit(now, &mut [0; 1500])
                .unwrap()
                .is_some()
            {}
        }
    }

    /// Passes `session` each time its transmission timer gives, and writes
    /// each compound RTCP packet due, until it no longer tracks `ssrc`; and
    /// returns that time.
    fn expire_until_source_is_removed(session: &mut Session, ssrc: u32) -> Duration {
        (0..100)
            .find_map(|_| {
                let now = session.poll_timeout().unwrap();
                expire_until(session, now);
                session.source(Ssrc::from(ssrc)).is_none().then_some(now)
            })
            .unwrap()
    }

    /// Whether `removed` is the time of the first expiry more than
    /// `MEMBER_TIMEOUT` after `heard`: after it, and within an interval.
    fn is_first_expiry_after_the_member_timeout(heard: Duration, removed: Duration) -> bool {
        let timeout = heard.checked_add(MEMBER_TIMEOUT).unwrap();
        timeout < removed && removed <= timeout.checked_add(LONGEST_INTERVAL).unwrap()
    }

    #[test]
    fn a_source_unheard_for_five_deterministic_calculated_intervals_times_out_and_not_before() {
        // RFC 3550 §6.3.5: a member that has sent nothing since tc - M Td is
        // timed out. Without an RTCP bandwidth, the expiries of the
        // transmission timer do not depend on the sources, so they are those
        // of a session that has heard none. Source 1 is heard 1 ns more than
        // `MEMBER_TIMEOUT` before one of them, and times out at it; source 2
        // exactly `MEMBER_TIMEOUT` before it, and times out at the next. Each
        // sends one packet, so neither is valid yet.
        let expiries = expiries_alone();
        let (index, &expiry) = expiries
            .iter()
            .enumerate()
            .find(|&(_, &expiry)| expiry > MEMBER_TIMEOUT + Duration::from_secs(1))
            .unwrap();
        let next = *expiries.get(index + 1).unwrap();
        let heard = expiry - MEMBER_TIMEOUT;
        let [first, _, second, ..] = three_sources();
        let mut session = Session::join(Duration::ZERO, config());
        expire_until(&mut session, heard - nanoseconds(1));
        session
            .handle_rtp_packet(heard - nanoseconds(1), first)
            .unwrap();
        session.handle_rtp_packet(heard, second).unwrap();
        let mut after = vec![];
        for until in [expiry - nanoseconds(1), expiry, next] {
            expire_until(&mut session, until);
            after.push(events(&mut session));
        }
        assert_eq!(
            after,
            [
                vec![],
                vec![Event::Timeout {
                    ssrc: Ssrc::from(1)
                }],
                vec![Event::Timeout {
                    ssrc: Ssrc::from(2)
                }],
            ]
        );
    }

    #[test]
    fn a_source_that_stops_sending_rtp_packets_leaves_the_senders_and_the_interval_grows_by_a_third()
     {
        // RFC 3550 §6.3.1: with the senders above a quarter of the members, n
        // is the members and C is avg_rtcp_size / rtcp_bw; with no sender, n
        // is the members less the senders and C is avg_rtcp_size / (0.75
        // rtcp_bw). Source 1, valid, is a sender of 2 members until it leaves
        // the sender table (§6.3.5), so n * C grows by 4/3 then. Two sessions
        // take its packets, at 0 in one and 2 seconds later in the other,
        // before either writes a compound packet: they write the same compound
        // packets and draw the same numbers until the source leaves the
        // senders of the first and not yet of the second. At that expiry,
        // where neither sends, each schedules tn = tp + T, and T of the first
        // is 4/3 of the second, less the fractions of a nanosecond dropped
        // from each, which 3 and 4 times the randomization and compensation
        // (at most 1.5 / 1.21828) keep below 10 nanoseconds.
        let [first, second, ..] = three_sources();
        let config = config().with_rtcp_bandwidth(RtcpBandwidth::try_from(10).unwrap());
        let expiries = |at: Duration| {
            let mut session = Session::join(Duration::ZERO, config.clone());
            for bytes in [first, second] {
                session.handle_rtp_packet(at, bytes).unwrap();
            }
            let mut buffer = [0; 1500];
            let after: Vec<_> = (0..12)
                .map(|_| {
                    let now = session.poll_timeout().unwrap();
                    session.handle_timeout(now);
                    let written = session.poll_transmit(now, &mut buffer).unwrap();
                    (now, written, session.poll_timeout().unwrap())
                })
                .collect();
            (after, session.sources().count(), events(&mut session))
        };
        let (stopped, tracked, stopped_events) = expiries(Duration::ZERO);
        let (later, ..) = expiries(Duration::from_secs(2));
        let index = stopped
            .iter()
            .zip(&later)
            .position(|(stopped, later)| stopped != later)
            .unwrap();
        let (stopped_expiry, later_expiry) =
            (*stopped.get(index).unwrap(), *later.get(index).unwrap());
        let last_transmitted = stopped
            .get(..index)
            .unwrap()
            .iter()
            .rev()
            .find_map(|&(now, written, _)| written.map(|_| now))
            .unwrap();
        let interval = |(_, _, next): (Duration, Option<usize>, Duration)| {
            (next - last_transmitted).as_nanos()
        };
        let difference = interval(stopped_expiry)
            .checked_mul(3)
            .unwrap()
            .abs_diff(interval(later_expiry).checked_mul(4).unwrap());
        assert_eq!(
            (
                stopped_expiry.1,
                later_expiry.1,
                difference < 10,
                tracked,
                stopped_events
            ),
            (None, None, true, 1, vec![])
        );
    }

    #[test]
    fn a_bye_marks_each_source_it_lists_once_and_counts_it_neither_as_a_member_nor_as_a_sender() {
        // Source 1 is valid and a sender; 0x0a0b0c0d and 0x22222222 are valid
        // by their CNAME. The goodbyes list 1 twice, 0x33333333, which is not
        // tracked, and 0x22222222.
        let [first, second, ..] = three_sources();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &[first, second]);
        session
            .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
            .unwrap();
        let before = membership(&session.sources);
        let results = [AIORTC_GOODBYES, AIORTC_GOODBYE]
            .map(|bytes| session.handle_compound_rtcp_packet(Duration::from_secs(1), bytes));
        let marked: Vec<_> = session
            .sources()
            .map(|(ssrc, source)| (ssrc.get(), source.has_received_bye()))
            .collect();
        assert_eq!(
            (
                before,
                results,
                events(&mut session),
                marked,
                membership(&session.sources)
            ),
            (
                Membership {
                    members: 4,
                    senders: 1
                },
                [Ok(()), Ok(())],
                vec![
                    Event::Goodbye {
                        ssrc: Ssrc::from(1)
                    },
                    Event::Goodbye {
                        ssrc: Ssrc::from(0x2222_2222)
                    },
                ],
                vec![(1, true), (0x0a0b_0c0d, false), (0x2222_2222, true)],
                Membership {
                    members: 2,
                    senders: 0
                }
            )
        );
    }

    #[test]
    fn packets_after_a_bye_are_returned_and_the_entry_leaves_unheard_without_a_timeout() {
        let [first, second, ..] = three_sources();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &[first, second]);
        session
            .handle_compound_rtcp_packet(Duration::from_secs(1), AIORTC_GOODBYES)
            .unwrap();
        let heard = Duration::from_secs(2);
        let [.., after_bye, _, _, _, _, _] = three_sources();
        let result = session.handle_rtp_packet(heard, after_bye);
        let after = (
            session.source(Ssrc::from(1)).map(Source::has_received_bye),
            membership(&session.sources),
        );
        let removed = expire_until_source_is_removed(&mut session, 1);
        assert_eq!(
            (
                result,
                after,
                events(&mut session),
                is_first_expiry_after_the_member_timeout(heard, removed)
            ),
            (
                Ok(received(after_bye, extended(0, 1002))),
                (
                    Some(true),
                    Membership {
                        members: 1,
                        senders: 0
                    }
                ),
                vec![Event::Goodbye {
                    ssrc: Ssrc::from(1)
                }],
                true
            )
        );
    }

    #[test]
    fn a_bye_that_leaves_fewer_members_than_when_the_transmission_was_scheduled_brings_it_forward()
    {
        // RFC 3550 §6.3.4: tn = tc + (members / pmembers) * (tn - tc), the
        // fraction of a nanosecond dropped. 0x0a0b0c0d and 0x22222222 join
        // by their CNAME; at the first expiry, pmembers becomes 3. Before
        // it, pmembers is 1, and a goodbye of 0x22222222 leaves 2 members,
        // not fewer, so nothing moves.
        let scheduled = |expiries: usize| {
            let mut session = Session::join(Duration::ZERO, config());
            session
                .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
                .unwrap();
            let mut now = Duration::ZERO;
            for _ in 0..expiries {
                now = session.poll_timeout().unwrap();
                expire_until(&mut session, now);
            }
            let before = session.poll_timeout().unwrap();
            session
                .handle_compound_rtcp_packet(now, AIORTC_GOODBYE)
                .unwrap();
            (now, before, session.poll_timeout().unwrap())
        };
        let (_, before_any, after_before_any) = scheduled(0);
        let (now, before, after) = scheduled(1);
        let distance = u64::try_from((before - now).as_nanos() * 2 / 3).unwrap();
        assert_eq!(
            (after_before_any, after),
            (before_any, now + nanoseconds(distance))
        );
    }

    #[test]
    fn a_member_that_times_out_brings_the_next_transmission_forward_by_the_members_left() {
        // RFC 3550 §6.3.5 and §6.3.4: at the expiry where source 1, heard
        // last at 0, times out, the next transmission time that the expiry
        // computes is brought forward to tc + (members / pmembers) * (tn -
        // tc), the fraction of a nanosecond dropped: pmembers is the 4
        // members counted at the expiry, 0x0a0b0c0d and 0x22222222 having
        // joined by their CNAME since the expiry before, and members the 3
        // left. Without an RTCP bandwidth, the expiries and the times they
        // compute do not depend on the sources, so tn is the time a session
        // without source 1 schedules.
        let expiries = expiries_alone();
        let index = expiries
            .iter()
            .position(|&expiry| expiry > MEMBER_TIMEOUT)
            .unwrap();
        let (expiry, previous) = (
            *expiries.get(index).unwrap(),
            *expiries.get(index.checked_sub(1).unwrap()).unwrap(),
        );
        let [first, second, ..] = three_sources();
        let scheduled = |source_1: bool| {
            let mut session = Session::join(Duration::ZERO, config());
            if source_1 {
                handle_all(&mut session, &[first, second]);
            }
            expire_until(&mut session, previous);
            session
                .handle_compound_rtcp_packet(previous, AIORTC_CNAMES)
                .unwrap();
            expire_until(&mut session, expiry);
            (session.poll_timeout().unwrap(), events(&mut session))
        };
        let (without, _) = scheduled(false);
        let distance = u64::try_from(
            (without - expiry)
                .as_nanos()
                .checked_mul(3)
                .unwrap()
                .checked_div(4)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            scheduled(true),
            (
                expiry + nanoseconds(distance),
                vec![Event::Timeout {
                    ssrc: Ssrc::from(1)
                }]
            )
        );
    }

    #[test]
    fn the_contributing_sources_of_a_valid_source_are_tracked_and_valid_once_described_by_a_cname()
    {
        // RFC 3550 §6.3.3: as each CSRC in a validated RTP packet. The first
        // packet of source 1 does not make it valid; the second does.
        let [first, second, _] = contributing_sources();
        let mut session = Session::join(Duration::ZERO, config());
        let validity = |session: &Session| {
            session
                .sources()
                .map(|(ssrc, source)| (ssrc.get(), source.is_valid()))
                .collect::<Vec<_>>()
        };
        let mut after = vec![];
        for bytes in [first, second] {
            session.handle_rtp_packet(Duration::ZERO, bytes).unwrap();
            after.push(validity(&session));
        }
        session
            .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
            .unwrap();
        after.push(validity(&session));
        assert_eq!(
            (after, membership(&session.sources)),
            (
                vec![
                    vec![(1, false)],
                    vec![(1, true), (0x1111_1111, false), (0x2222_2222, false)],
                    vec![
                        (1, true),
                        (0x0a0b_0c0d, true),
                        (0x1111_1111, false),
                        (0x2222_2222, true)
                    ],
                ],
                Membership {
                    members: 4,
                    senders: 1
                }
            )
        );
    }

    #[test]
    fn a_contributing_source_that_does_not_fit_is_not_tracked_and_its_packet_is_accepted() {
        let packets = contributing_sources();
        let [first, second, third] = packets;
        let mut session = Session::join(Duration::ZERO, config().with_max_sources(2));
        let results = handle_all(&mut session, &packets);
        let tracked: Vec<_> = session.sources().map(|(ssrc, _)| ssrc.get()).collect();
        assert_eq!(
            (results, tracked),
            (
                vec![
                    Ok(received(first, extended(0, 1000))),
                    Ok(received(second, extended(0, 1001))),
                    Ok(received(third, extended(0, 1002))),
                ],
                vec![1, 0x1111_1111]
            )
        );
    }

    #[test]
    fn contributing_sources_are_heard_with_each_packet_that_lists_them_and_time_out_unheard() {
        let [first, second, third] = contributing_sources();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &[first, second]);
        let heard = Duration::from_secs(10);
        session.handle_rtp_packet(heard, third).unwrap();
        let removed = expire_until_source_is_removed(&mut session, 0x2222_2222);
        assert_eq!(
            (
                is_first_expiry_after_the_member_timeout(heard, removed),
                events(&mut session),
                session.sources().count()
            ),
            (
                true,
                [1, 0x1111_1111, 0x2222_2222]
                    .map(|ssrc| Event::Timeout {
                        ssrc: Ssrc::from(ssrc)
                    })
                    .to_vec(),
                0
            )
        );
    }

    #[test]
    fn a_sender_report_keeps_its_sender_heard() {
        // The H.264 packets FFmpeg sent, then, 10 seconds later, the sender
        // report alone of the first compound packet FFmpeg sent: its first 28
        // octets, before the source description.
        let [sender_report_and_cname, ..] = FFMPEG_RTCP;
        let (sender_report, _) = sender_report_and_cname.split_at(28);
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &FFMPEG_H264);
        let heard = Duration::from_secs(10);
        session
            .handle_compound_rtcp_packet(heard, sender_report)
            .unwrap();
        let removed = expire_until_source_is_removed(&mut session, SSRC);
        assert_eq!(
            (
                is_first_expiry_after_the_member_timeout(heard, removed),
                events(&mut session)
            ),
            (
                true,
                vec![Event::Timeout {
                    ssrc: Ssrc::from(SSRC)
                }]
            )
        );
    }

    #[test]
    fn a_bye_that_lists_the_ssrc_of_the_session_marks_nothing() {
        // Packets of 0x11131517, the SSRC the session draws from `SEED`, and
        // a goodbye of it, as aiortc wrote them; see
        // tests/fixtures/session/README.md and tests/fixtures/aiortc/README.md.
        let packets: Vec<&[u8]> = include_bytes!("../tests/fixtures/session/packets/own_ssrc.bin")
            .chunks_exact(12)
            .collect();
        let goodbye: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0010.bin");
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &packets);
        let before = session.poll_timeout();
        let result = session.handle_compound_rtcp_packet(Duration::from_secs(1), goodbye);
        assert_eq!(
            (
                result,
                events(&mut session),
                session
                    .source(Ssrc::from(0x1113_1517))
                    .map(Source::has_received_bye),
                membership(&session.sources),
                session.poll_timeout()
            ),
            (
                Ok(()),
                vec![],
                Some(false),
                Membership {
                    members: 2,
                    senders: 1
                },
                before
            )
        );
    }

    #[test]
    fn a_receiver_report_keeps_its_sender_heard() {
        // 0x0a0b0c0d and 0x22222222 join by their CNAME; only 0x0a0b0c0d
        // sends a receiver report after.
        let mut session = Session::join(Duration::ZERO, config());
        session
            .handle_compound_rtcp_packet(Duration::ZERO, AIORTC_CNAMES)
            .unwrap();
        let heard = Duration::from_secs(10);
        session
            .handle_compound_rtcp_packet(heard, AIORTC_RECEIVER_REPORT)
            .unwrap();
        let removed = expire_until_source_is_removed(&mut session, 0x0a0b_0c0d);
        assert_eq!(
            (
                is_first_expiry_after_the_member_timeout(heard, removed),
                events(&mut session)
            ),
            (
                true,
                [0x2222_2222, 0x0a0b_0c0d]
                    .map(|ssrc| Event::Timeout {
                        ssrc: Ssrc::from(ssrc)
                    })
                    .to_vec()
            )
        );
    }

    #[test]
    fn a_chunk_without_a_cname_keeps_its_source_heard() {
        // Source 1 lists 0x11111111; then a source description has a chunk
        // of 0x11111111 with no item.
        let [first, second, _] = contributing_sources();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &[first, second]);
        let heard = Duration::from_secs(10);
        session
            .handle_compound_rtcp_packet(heard, AIORTC_CNAMES)
            .unwrap();
        let removed = expire_until_source_is_removed(&mut session, 0x1111_1111);
        assert_eq!(
            (
                is_first_expiry_after_the_member_timeout(heard, removed),
                session.source(Ssrc::from(1)).is_none()
            ),
            (true, true)
        );
    }

    #[test]
    fn a_second_bye_keeps_its_source_heard() {
        let [first, second, ..] = three_sources();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &[first, second]);
        let heard = Duration::from_secs(10);
        for now in [Duration::from_secs(1), heard] {
            session
                .handle_compound_rtcp_packet(now, AIORTC_GOODBYES)
                .unwrap();
        }
        let removed = expire_until_source_is_removed(&mut session, 1);
        assert_eq!(
            (
                is_first_expiry_after_the_member_timeout(heard, removed),
                events(&mut session)
            ),
            (
                true,
                vec![Event::Goodbye {
                    ssrc: Ssrc::from(1)
                }]
            )
        );
    }

    #[test]
    fn rejected_datagrams_leave_their_source_unheard() {
        // Source 1 of 1000 and 1001, then 40000, out of the acceptable range,
        // as aiortc wrote them; see tests/fixtures/session/README.md. A
        // goodbye of it, truncated.
        let [first, second, out_of_range]: [&[u8]; 3] =
            include_bytes!("../tests/fixtures/session/packets/out_of_range.bin")
                .chunks_exact(12)
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
        let truncated = [AIORTC_GOODBYES, &[0x80]].concat();
        let mut session = Session::join(Duration::ZERO, config());
        handle_all(&mut session, &[first, second]);
        let later = Duration::from_secs(10);
        let results = (
            session.handle_rtp_packet(later, out_of_range),
            session.handle_compound_rtcp_packet(later, &truncated),
        );
        let removed = expire_until_source_is_removed(&mut session, 1);
        assert_eq!(
            (
                results,
                is_first_expiry_after_the_member_timeout(Duration::ZERO, removed),
                events(&mut session)
            ),
            (
                (
                    Err(Rejected::InvalidSequenceNumber {
                        ssrc: Ssrc::from(1),
                        sequence_number: 40000
                    }),
                    Err(Rejected::InvalidRtcpPacket(rtcp::Error::HeaderTruncated {
                        remaining: 1
                    }))
                ),
                true,
                vec![Event::Timeout {
                    ssrc: Ssrc::from(1)
                }]
            )
        );
    }

    #[test]
    fn events_beyond_the_sources_tracked_drop_the_earliest() {
        // At most two sources are tracked, so at most two events are held:
        // sources 1 and 2 time out, then 3, none taken out.
        let [first, _, second, _, third, ..] = three_sources();
        let mut session = Session::join(Duration::ZERO, config().with_max_sources(2));
        session.handle_rtp_packet(Duration::ZERO, first).unwrap();
        session.handle_rtp_packet(Duration::ZERO, second).unwrap();
        let removed = expire_until_source_is_removed(&mut session, 2);
        session.handle_rtp_packet(removed, third).unwrap();
        expire_until_source_is_removed(&mut session, 3);
        assert_eq!(
            events(&mut session),
            [2, 3].map(|ssrc| Event::Timeout {
                ssrc: Ssrc::from(ssrc)
            })
        );
    }

    /// The compound BYE packet a session of the seed `SEED` and the CNAME
    /// `CNAME` writes: an empty receiver report and a source description
    /// from 0x11131517, the SSRC the seed draws, and a goodbye of it, without
    /// a reason; and with the reason "camera malfunction"; as Pion wrote
    /// them; see tests/fixtures/pion/README.md.
    const PION_GOODBYE: &[u8] = include_bytes!("../tests/fixtures/pion/rtcp/0027.bin");
    const PION_GOODBYE_WITH_A_REASON: &[u8] =
        include_bytes!("../tests/fixtures/pion/rtcp/0028.bin");
    /// An empty receiver report of SSRC 0x0a0b0c0d, and source descriptions
    /// of 48 sources, 0x03000000 to 0x0300002f, each with a CNAME; one with
    /// the CNAME of 0x03000030; and two goodbyes, one of 0x44444444 and one
    /// of no source; as aiortc wrote them; see tests/fixtures/aiortc/README.md.
    const AIORTC_48_MEMBERS: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0011.bin");
    const AIORTC_ONE_MORE_MEMBER: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0012.bin");
    const AIORTC_TWO_GOODBYES: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0013.bin");
    /// An empty receiver report of SSRC 0x0a0b0c0d and a goodbye of
    /// 0x11131517, the SSRC the seed `SEED` draws, as aiortc wrote them.
    const AIORTC_GOODBYE_OF_THE_SESSION: &[u8] =
        include_bytes!("../tests/fixtures/aiortc/rtcp/0010.bin");
    /// The RTCP bandwidth of the sessions that leave here, small enough that
    /// the interval of the BYE backoff algorithm is above the minimum
    /// interval.
    const SMALL_RTCP_BANDWIDTH: u32 = 10;

    fn reason(text: &str) -> ReasonForLeaving {
        ReasonForLeaving::try_from(String::from(text)).unwrap()
    }

    /// A session of `config` that has written its first compound RTCP
    /// packet, and taken `compounds` at that time; and that time.
    fn reported_with(config: Config, compounds: &[&[u8]]) -> (Session, Duration) {
        let mut session = Session::join(Duration::ZERO, config);
        let (now, _) = next_compound_rtcp_packet(&mut session);
        for compound in compounds {
            session.handle_compound_rtcp_packet(now, compound).unwrap();
        }
        (session, now)
    }

    fn reported(compounds: &[&[u8]]) -> (Session, Duration) {
        reported_with(config(), compounds)
    }

    /// A session with an RTCP bandwidth of `SMALL_RTCP_BANDWIDTH` and 50
    /// members, the session itself counted, that has left at the time it
    /// wrote its first compound RTCP packet, with `reason_for_leaving`; and
    /// that time.
    fn held_back(reason_for_leaving: Option<ReasonForLeaving>) -> (Session, Duration) {
        held_back_tracking(64, reason_for_leaving)
    }

    /// As `held_back`, with a session that tracks at most `max_sources`
    /// sources: with 49, it has no room left.
    fn held_back_tracking(
        max_sources: usize,
        reason_for_leaving: Option<ReasonForLeaving>,
    ) -> (Session, Duration) {
        let config = config()
            .with_rtcp_bandwidth(RtcpBandwidth::try_from(SMALL_RTCP_BANDWIDTH).unwrap())
            .with_max_sources(max_sources);
        let (mut session, now) =
            reported_with(config, &[AIORTC_48_MEMBERS, AIORTC_ONE_MORE_MEMBER]);
        session.leave(now, reason_for_leaving);
        (session, now)
    }

    /// The time `session` schedules its BYE packet for after the first
    /// expiry of its timer.
    fn rescheduled(mut session: Session) -> Duration {
        let expiry = session.poll_timeout().unwrap();
        session.handle_timeout(expiry);
        session.poll_timeout().unwrap()
    }

    #[test]
    fn while_the_bye_packet_is_held_back_a_goodbye_counts_though_its_datagram_does_not_fit_in_the_source_identifier_table()
     {
        // A sender report of 0x12345678, its CNAME and its goodbye, 112
        // octets, as aiortc wrote them; see tests/fixtures/aiortc/README.md.
        let sender_that_leaves: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0000.bin");
        let (mut full, now) = held_back_tracking(49, None);
        let (mut with_room, _) = held_back_tracking(64, None);
        let (without, _) = held_back_tracking(49, None);
        let rejected = full.handle_compound_rtcp_packet(now, sender_that_leaves);
        with_room
            .handle_compound_rtcp_packet(now, sender_that_leaves)
            .unwrap();
        let (sources, events) = (full.sources().count(), events(&mut full));
        let [full, with_room, without] = [full, with_room, without].map(rescheduled);
        assert_eq!(
            (rejected, sources, events, full, full == without),
            (
                Err(Rejected::SourceIdentifierTableFull {
                    ssrc: Ssrc::from(0x1234_5678)
                }),
                49,
                vec![],
                with_room,
                false
            )
        );
    }

    #[test]
    fn while_the_bye_packet_is_held_back_a_goodbye_in_a_datagram_that_fails_to_read_does_not_count()
    {
        // The goodbye of aiortc, followed by the RTCP header of a goodbye
        // whose length runs past the datagram.
        let mut truncated = AIORTC_GOODBYE.to_vec();
        truncated.extend_from_slice(&[0x81, 0xcb, 0x00, 0x05]);
        let (mut session, now) = held_back(None);
        let (without, _) = held_back(None);
        let rejected = session.handle_compound_rtcp_packet(now, &truncated);
        assert_eq!(
            (
                matches!(rejected, Err(Rejected::InvalidRtcpPacket(_))),
                rescheduled(session)
            ),
            (true, rescheduled(without))
        );
    }

    /// The time `session` schedules its BYE packet for after it takes
    /// `compounds` at `now` and the first expiry of its timer.
    fn rescheduled_after(mut session: Session, now: Duration, compounds: &[&[u8]]) -> Duration {
        for compound in compounds {
            session.handle_compound_rtcp_packet(now, compound).unwrap();
        }
        let expiry = session.poll_timeout().unwrap();
        session.handle_timeout(expiry);
        session.poll_timeout().unwrap()
    }

    #[test]
    fn while_the_bye_packet_is_held_back_a_timeout_before_its_time_changes_nothing() {
        let (mut session, now) = held_back(None);
        let scheduled = session.poll_timeout();
        session.handle_timeout(now);
        assert_eq!(
            (
                session.poll_timeout(),
                session.poll_transmit(now, &mut [0xff; 1500])
            ),
            (scheduled, Ok(None))
        );
    }

    #[test]
    fn a_session_that_has_written_no_compound_rtcp_packet_leaves_at_once_without_a_goodbye() {
        // RFC 3550 §6.3.7: a participant which never sent an RTCP packet
        // MUST NOT send a BYE packet; a compound RTCP packet due and not yet
        // written has not been sent.
        let left = |due_first: bool| {
            let mut session = Session::join(Duration::ZERO, config());
            let now = if due_first {
                due(&mut session)
            } else {
                Duration::ZERO
            };
            session.leave(now, Some(reason("camera malfunction")));
            (
                session.poll_transmit(now, &mut [0xff; 1500]),
                session.poll_timeout(),
            )
        };
        assert_eq!(
            [left(false), left(true)],
            [(Ok(None), None), (Ok(None), None)]
        );
    }

    #[test]
    fn with_fewer_than_50_members_the_compound_bye_packet_is_written_at_once_and_the_session_has_left()
     {
        // 48 sources and the session itself: 49 members.
        let (mut session, now) = reported(&[AIORTC_48_MEMBERS]);
        let leave = now.checked_add(Duration::from_secs(1)).unwrap();
        session.leave(leave, Some(reason("camera malfunction")));
        let (written_at, written) = next_compound_rtcp_packet(&mut session);
        assert_eq!(
            (
                written_at,
                written.as_slice(),
                session.poll_timeout(),
                session.poll_transmit(leave, &mut [0xff; 1500])
            ),
            (leave, PION_GOODBYE_WITH_A_REASON, None, Ok(None))
        );
    }

    #[test]
    fn with_50_members_the_compound_bye_packet_waits_for_the_bye_backoff_algorithm() {
        let (mut session, now) = held_back(None);
        let held = (
            session.poll_transmit(now, &mut [0xff; 1500]),
            session
                .poll_timeout()
                .is_some_and(|scheduled| scheduled > now),
        );
        // Each expiry either reschedules the BYE packet, or makes it due from
        // the time of the expiry, which `poll_timeout` then gives.
        let mut buffer = [0xff; 1500];
        let (due, timeout, written) = loop {
            let expiry = session.poll_timeout().unwrap();
            session.handle_timeout(expiry);
            let timeout = session.poll_timeout();
            if let Some(len) = session.poll_transmit(expiry, &mut buffer).unwrap() {
                break (expiry, timeout, buffer.get(..len).unwrap().to_vec());
            }
        };
        assert_eq!(
            (held, timeout, written.as_slice(), session.poll_timeout()),
            ((Ok(None), true), Some(due), PION_GOODBYE, None)
        );
    }

    #[test]
    fn the_bye_backoff_algorithm_counts_the_session_alone_with_the_size_of_its_compound_bye_packet()
    {
        // RFC 3550 §6.3.7 and §6.3.1: with 1 member, no sender, and an
        // RTCP bandwidth of 10 octets per second, 75 % of it to the
        // receivers, n * C is the average compound RTCP packet size over 7.5
        // octets per second: that of the compound BYE packet under UDP over
        // IPv4, 48 + 28 = 76 octets without a reason, and 304 + 28 = 332
        // with one of 255 octets, so above the minimum interval of 2.5
        // seconds. The same random sample randomizes both, between half
        // and one and a half times, divided by 1.21828, each step dropping
        // less than a nanosecond.
        let longest = reason(&"x".repeat(255));
        let intervals = [None, Some(longest)].map(|reason_for_leaving| {
            let (session, now) = held_back(reason_for_leaving);
            let interval = session.poll_timeout().unwrap().checked_sub(now).unwrap();
            i128::try_from(interval.as_nanos()).unwrap()
        });
        let [without_a_reason, with_a_reason] = intervals;
        // Td = octets * 10^9 / 7.5 nanoseconds, and T * 1.21828 from Td / 2
        // up to 3 Td / 2: times 15 * 10^5, octets * 10^14 up to three times
        // that. T is allowed the 3 nanoseconds it drops.
        let within = |interval: i128, octets: i128| {
            let half = octets * 100_000_000_000_000;
            half <= (interval + 3) * 121_828 * 15 && interval * 121_828 * 15 < 3 * half
        };
        assert_eq!(
            (
                within(without_a_reason, 76),
                within(with_a_reason, 332),
                (without_a_reason * 332 - with_a_reason * 76).abs() < 3 * (332 + 76)
            ),
            (true, true, true)
        );
    }

    #[test]
    fn while_the_bye_packet_is_held_back_each_goodbye_received_counts_as_a_member() {
        // RFC 3550 §6.3.7 and §6.3.1: with the BYE packets counted as the
        // members, n * C is members * avg_rtcp_size / 7.5 octets per second,
        // and avg_rtcp_size, from the 76 octets of the compound BYE packet,
        // takes in each compound packet with a goodbye: (1/16) * (len + 28)
        // + (15/16) * 76. Two goodbyes in 20 octets make 3 members and
        // 1188/16 octets; one goodbye of 3 sources in 24 octets, 2 members
        // and 1192/16 octets. The same random sample randomizes both, which
        // the session schedules from the time it left, each step dropping
        // less than a nanosecond.
        let intervals = [AIORTC_TWO_GOODBYES, AIORTC_GOODBYES].map(|goodbyes| {
            let (session, now) = held_back(None);
            let rescheduled = rescheduled_after(session, now, &[goodbyes]);
            i128::try_from(rescheduled.checked_sub(now).unwrap().as_nanos()).unwrap()
        });
        let [two_goodbyes, one_goodbye] = intervals;
        let (two, one) = (3 * 1188, 2 * 1192);
        assert!((two_goodbyes * one - one_goodbye * two).abs() < 3 * (one + two));
    }

    #[test]
    fn while_the_bye_packet_is_held_back_a_goodbye_of_the_ssrc_of_the_session_counts_as_any_other()
    {
        // Each compound packet is 16 octets: an empty receiver report and a
        // goodbye of one source.
        let rescheduled = [
            &[][..],
            &[AIORTC_GOODBYE][..],
            &[AIORTC_GOODBYE_OF_THE_SESSION][..],
        ]
        .map(|compounds| {
            let (session, now) = held_back(None);
            rescheduled_after(session, now, compounds)
        });
        let [without, of_another, of_the_session] = rescheduled;
        assert_eq!(
            (of_the_session == of_another, of_another == without),
            (true, false)
        );
    }

    #[test]
    fn while_the_bye_packet_is_held_back_other_compound_rtcp_packets_and_rtp_packets_leave_its_schedule_alone()
     {
        // Both take a goodbye of another source, so that the BYE packet is
        // rescheduled at the expiry, by an interval that the average compound
        // RTCP packet size scales.
        let rescheduled = |with_others: bool| {
            let (mut session, now) = held_back(None);
            session
                .handle_compound_rtcp_packet(now, AIORTC_GOODBYE)
                .unwrap();
            if with_others {
                session
                    .handle_compound_rtcp_packet(now, AIORTC_CNAMES)
                    .unwrap();
                for packet in three_sources() {
                    session.handle_rtp_packet(now, packet).unwrap();
                }
            }
            let expiry = session.poll_timeout().unwrap();
            (expiry, rescheduled_after(session, now, &[]))
        };
        let (expiry, without_others) = rescheduled(false);
        assert_eq!(
            (rescheduled(true), without_others > expiry),
            ((expiry, without_others), true)
        );
    }

    #[test]
    fn while_the_bye_packet_is_held_back_a_goodbye_of_a_member_gives_its_event_and_brings_nothing_forward()
     {
        let (mut session, now) = held_back(None);
        session
            .handle_compound_rtcp_packet(now, AIORTC_CNAMES)
            .unwrap();
        let before = session.poll_timeout();
        let later = now.checked_add(Duration::from_millis(100)).unwrap();
        session
            .handle_compound_rtcp_packet(later, AIORTC_GOODBYE)
            .unwrap();
        assert_eq!(
            (events(&mut session), session.poll_timeout()),
            (
                vec![Event::Goodbye {
                    ssrc: Ssrc::from(0x2222_2222)
                }],
                before
            )
        );
    }

    /// How far a session has gone in leaving.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Standing {
        Joined,
        Leaving,
        Left,
    }

    #[test]
    fn a_session_that_leaves_or_has_left_takes_rtp_packets_as_before_and_times_no_source_out() {
        // Sources 1 to 3, of sequence numbers 1000 to 1003, as aiortc wrote
        // them, after 0x0a0b0c0d and 0x22222222 joined by their CNAME.
        let taken = |standing: Standing| {
            let (mut session, now) = reported(&[AIORTC_CNAMES]);
            if standing != Standing::Joined {
                session.leave(now, None);
            }
            if standing == Standing::Left {
                session.poll_transmit(now, &mut [0xff; 1500]).unwrap();
            }
            let results: Vec<_> = three_sources()
                .iter()
                .map(|packet| {
                    session
                        .handle_rtp_packet(now, packet)
                        .map(|received| received.extended_sequence_number())
                })
                .collect();
            // Far past the time a member times out after, with no packet.
            let much_later = now.checked_add(Duration::from_secs(10_000)).unwrap();
            session.handle_timeout(much_later);
            (results, session.sources().count(), events(&mut session))
        };
        let [joined, leaving, left] =
            [Standing::Joined, Standing::Leaving, Standing::Left].map(taken);
        let timeouts: Vec<_> = [1, 2, 3, 0x0a0b_0c0d, 0x2222_2222]
            .map(|ssrc| Event::Timeout {
                ssrc: Ssrc::from(ssrc),
            })
            .into();
        let results = &joined.0;
        assert_eq!(
            [&joined, &leaving, &left],
            [
                &(results.clone(), 0, timeouts),
                &(results.clone(), 5, vec![]),
                &(results.clone(), 5, vec![])
            ]
        );
    }

    #[test]
    fn a_session_that_has_left_changes_nothing_on_a_timeout_and_still_reports_a_goodbye() {
        let (mut session, now) = reported(&[AIORTC_CNAMES]);
        session.leave(now, None);
        session.poll_transmit(now, &mut [0xff; 1500]).unwrap();
        let later = now.checked_add(Duration::from_secs(10_000)).unwrap();
        session.handle_timeout(later);
        let result = session.handle_compound_rtcp_packet(later, AIORTC_GOODBYE);
        assert_eq!(
            (
                result,
                events(&mut session),
                session.poll_timeout(),
                session.poll_transmit(later, &mut [0xff; 1500])
            ),
            (
                Ok(()),
                vec![Event::Goodbye {
                    ssrc: Ssrc::from(0x2222_2222)
                }],
                None,
                Ok(None)
            )
        );
    }

    #[test]
    fn a_second_leave_keeps_the_reason_and_the_time_of_the_first() {
        let (mut session, now) = reported(&[]);
        session.leave(now, None);
        let later = now.checked_add(Duration::from_secs(1)).unwrap();
        session.leave(later, Some(reason("camera malfunction")));
        let (written_at, written) = next_compound_rtcp_packet(&mut session);
        assert_eq!((written_at, written.as_slice()), (now, PION_GOODBYE));
    }

    #[test]
    fn a_second_leave_keeps_the_schedule_of_the_bye_packet_held_back() {
        let (mut session, now) = held_back(None);
        let scheduled = session.poll_timeout();
        session.leave(now, Some(reason("camera malfunction")));
        let scheduled_after = session.poll_timeout();
        let (_, written) = next_compound_rtcp_packet(&mut session);
        assert_eq!(
            (scheduled_after, written.as_slice()),
            (scheduled, PION_GOODBYE)
        );
    }

    #[test]
    fn a_receiver_report_due_when_the_session_leaves_gives_way_to_the_compound_bye_packet() {
        let (mut session, _) = reported(&[]);
        let now = due(&mut session);
        session.leave(now, None);
        let (_, written) = next_compound_rtcp_packet(&mut session);
        assert_eq!(written.as_slice(), PION_GOODBYE);
    }

    #[test]
    fn a_compound_bye_packet_that_does_not_fit_stays_to_be_written_until_a_buffer_it_fits_in() {
        let (mut session, now) = reported(&[]);
        session.leave(now, Some(reason("camera malfunction")));
        let short = session.poll_transmit(now, &mut [0xff; 67]);
        let timeout = session.poll_timeout();
        let mut buffer = [0xff; 68];
        let written = session.poll_transmit(now, &mut buffer);
        assert_eq!(
            (short, timeout, written, buffer.as_slice()),
            (
                Err(BufferTooSmall {
                    required: 68,
                    available: 67
                }),
                Some(now),
                Ok(Some(68)),
                PION_GOODBYE_WITH_A_REASON
            )
        );
    }

    #[test]
    fn a_reason_for_leaving_takes_at_most_255_octets() {
        let longest = "x".repeat(255);
        let too_long = "x".repeat(256);
        assert_eq!(
            (
                ReasonForLeaving::try_from(longest.clone()),
                ReasonForLeaving::try_from(too_long.clone()),
                ReasonForLeavingTooLong(too_long.clone()).to_string()
            ),
            (
                Ok(ReasonForLeaving(longest)),
                Err(ReasonForLeavingTooLong(too_long)),
                "the reason for leaving of 256 octets is longer than 255 octets".to_string()
            )
        );
    }
}
