use core::iter;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use core::time::Duration;

use super::Instant;
use super::interval::{calculated_interval, deterministic_calculated_interval};
use super::member::Member;
use super::member_table::{Entry, MemberTable};
use crate::rtcp::{
    ApplicationDefined, CompoundPacket, Goodbye, PacketType, ReceiverReport, SdesItemType,
    SenderReport, SourceDescription,
};
use crate::rtp::{ClockRate, Packet, PayloadType};
use crate::{Error, SsrcIdentifier};

/// The timeout multiplier M (RFC 3550 §6.3.5).
const TIMEOUT_MULTIPLIER: u32 = 5;

/// The number of RTCP report intervals after which a member that has sent no
/// RTP packet is no longer a sender (RFC 3550 §6.3.5).
const SENDER_TIMEOUT_INTERVALS: u32 = 2;

/// The number of units of [`Joined::avg_rtcp_size`] in an octet.
const AVG_RTCP_SIZE_SCALE: u32 = 16;

/// The octets of a receiver report without report blocks.
///
/// It is the estimate of "the probable size of the first RTCP packet"
/// (RFC 3550 §6.3.2), before the lower-layer headers: the only packet that the
/// participant is known to send.
const EMPTY_RECEIVER_REPORT_SIZE: u32 = 8;

/// A participant in one RTP session (RFC 3550 §6.3).
///
/// `N` is the capacity of the member table: how many SSRC and CSRC identifiers
/// other than its own the participant keeps track of. `P` is the number of
/// payload types it understands.
#[derive(Debug)]
pub struct Participant<const N: usize, const P: usize> {
    context: Context<N, P>,
    state: State,
}

/// What is kept across the states.
#[derive(Debug)]
struct Context<const N: usize, const P: usize> {
    /// The payload types the participant understands, with their clock rates.
    payload_types: [(PayloadType, ClockRate); P],
    members: MemberTable<N>,
    /// The target RTCP bandwidth, in octets per second.
    rtcp_bw: NonZeroU32,
    /// The octets of the lower-layer headers of a packet.
    lower_layer_header_size: u16,
    /// The random numbers not used yet. A free place is never before a number.
    random: [Option<u32>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The participant takes part in the session.
    Joined(Joined),
}

/// A participant that takes part in the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Joined {
    /// The SSRC identifier of this participant.
    ssrc: SsrcIdentifier,
    /// The last time an RTCP packet was transmitted.
    tp: Instant,
    /// The next scheduled transmission time of an RTCP packet, or `None` until the
    /// first one is scheduled.
    tn: Option<Instant>,
    /// The number of members when `tn` was last recomputed.
    pmembers: u32,
    /// Whether no RTCP packet has been sent yet.
    initial: bool,
    /// The average size of a compound RTCP packet, in sixteenths of an octet: the
    /// weights 1/16 and 15/16 of RFC 3550 §6.3.3 then lose no fraction of an octet.
    avg_rtcp_size: u32,
    /// Whether a compound RTCP packet is to be transmitted.
    transmit_pending: bool,
}

impl<const N: usize, const P: usize> Participant<N, P> {
    /// Creates a participant that has received no packet.
    ///
    /// `now` is when the participant joins the session.
    ///
    /// `ssrc` is the SSRC identifier of the participant. The caller chooses it
    /// at random, so that two participants are unlikely to have the same one
    /// (RFC 3550 §8.1).
    ///
    /// `payload_types` are the payload types the participant understands, each
    /// with the clock rate of its RTP timestamp. If a payload type is there
    /// twice, the first one is used.
    ///
    /// `rtcp_bw` is the target RTCP bandwidth in octets per second: what all the
    /// members of the session together use for RTCP packets (RFC 3550 §6.3).
    ///
    /// `lower_layer_header_size` is the number of octets that the headers of the
    /// lower-layer protocols add to each packet, such as 28 for UDP and IPv4. The
    /// average size of the RTCP packets includes them (RFC 3550 §6.3).
    pub const fn new(
        now: Instant,
        ssrc: SsrcIdentifier,
        payload_types: [(PayloadType, ClockRate); P],
        rtcp_bw: NonZeroU32,
        lower_layer_header_size: u16,
    ) -> Self {
        let avg_rtcp_size = (lower_layer_header_size as u32)
            .saturating_add(EMPTY_RECEIVER_REPORT_SIZE)
            .saturating_mul(AVG_RTCP_SIZE_SCALE);
        Self {
            context: Context {
                payload_types,
                members: MemberTable::new(),
                rtcp_bw,
                lower_layer_header_size,
                random: [None; 2],
            },
            state: State::Joined(Joined {
                ssrc,
                tp: now,
                // Not the calculated interval T after `now` (RFC 3550 §6.3.2): T needs a
                // random number, and there is none yet.
                tn: None,
                pmembers: 1,
                initial: true,
                avg_rtcp_size,
                transmit_pending: false,
            }),
        }
    }

    /// Handles the octets of one RTP packet, and returns the packet decoded from
    /// them.
    ///
    /// `arrival` is when the packet arrived, and `source_transport_address` is
    /// where it came from.
    ///
    /// Returns `Ok(None)`, and changes nothing, in two cases:
    ///
    /// - The payload type is not one the participant understands. "A receiver
    ///   MUST ignore packets with payload types that it does not understand"
    ///   (RFC 3550 §5.1).
    /// - The packet indicates a collision or a loop (RFC 3550 §8.2): its SSRC
    ///   identifier or one of its CSRC identifiers is the participant's own, or
    ///   was first received in an RTP packet from another source transport
    ///   address.
    ///
    /// Every other packet is returned, even if its source is not yet valid, has
    /// sent a BYE packet or does not fit in the member table, and even if the
    /// packet is not counted in the reception statistics.
    ///
    /// # Errors
    ///
    /// The errors of [`Packet::from_bytes`], if `packet` is not an RTP packet.
    /// Nothing changes then.
    pub fn handle_rtp_packet<'a>(
        &mut self,
        arrival: Instant,
        source_transport_address: SocketAddr,
        packet: &'a [u8],
    ) -> Result<Option<Packet<'a>>, Error> {
        let packet = Packet::from_bytes(packet)?;
        Ok(match self.state {
            State::Joined(state) => state.handle_rtp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                packet,
            ),
        })
    }

    /// Handles the octets of one compound RTCP packet, and returns the compound
    /// packet decoded from them.
    ///
    /// `arrival` is when the compound packet arrived, and
    /// `source_transport_address` is where it came from.
    ///
    /// The returned compound packet is all that was received. It includes what the
    /// participant did not process:
    ///
    /// - The packets with an unknown packet type. "An implementation SHOULD ignore
    ///   incoming RTCP packets with types unknown to it" (RFC 3550 §6.1).
    /// - The packets that are not what their packet type says: those whose
    ///   conversion to [`SenderReport`], [`ReceiverReport`], [`SourceDescription`],
    ///   [`Goodbye`] or [`ApplicationDefined`] fails. The other packets are
    ///   processed, since each "may be processed independently" (RFC 3550 §6.1).
    /// - Each element, such as an SDES chunk, that indicates a collision or a loop
    ///   (RFC 3550 §8.2): its SSRC or CSRC identifier is the participant's own, or
    ///   was first received in an RTCP packet from another source transport
    ///   address. The other elements are processed.
    ///
    /// Of the format of a compound packet, only the packet type of the first packet
    /// is checked, which is there "to facilitate header validation"
    /// (RFC 3550 §6.1). The other rules are for the sender: a compound packet with a
    /// single packet or without a CNAME is accepted.
    ///
    /// # Errors
    ///
    /// Nothing changes in these cases:
    ///
    /// - The errors of [`CompoundPacket::from_bytes`], if `packet` is not a
    ///   compound RTCP packet.
    /// - [`Error::UnexpectedPacketType`] if the packet type of the first packet is
    ///   neither that of a sender report nor that of a receiver report.
    pub fn handle_compound_rtcp_packet<'a>(
        &mut self,
        arrival: Instant,
        source_transport_address: SocketAddr,
        packet: &'a [u8],
    ) -> Result<&'a CompoundPacket, Error> {
        let compound = CompoundPacket::from_bytes(packet)?;
        if !matches!(
            compound.iter().next().map(|first| first.packet_type),
            Some(PacketType::SENDER_REPORT | PacketType::RECEIVER_REPORT)
        ) {
            return Err(Error::UnexpectedPacketType);
        }
        self.state = match self.state {
            State::Joined(state) => State::Joined(state.handle_compound_rtcp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                compound,
            )),
        };
        Ok(compound)
    }

    /// Handles a random number, which the participant uses to randomize the RTCP
    /// transmission interval (RFC 3550 §6.3.1).
    ///
    /// `value` must be uniformly distributed over all the values of `u32`.
    ///
    /// The participant keeps up to two random numbers that it has not used yet.
    /// If it has two, `value` is discarded.
    pub fn handle_random(&mut self, value: u32) {
        if let Some(free) = self.context.random.iter_mut().find(|slot| slot.is_none()) {
            *free = Some(value);
        }
    }

    /// Handles the passage of time: `now` is the current time.
    ///
    /// Removes the members that have timed out (RFC 3550 §6.3.5). The first call
    /// with a random number also schedules the first RTCP packet
    /// (RFC 3550 §6.3.2). Once the scheduled time has come, determines whether an
    /// RTCP packet is to be transmitted, and schedules the next time
    /// (RFC 3550 §6.3.6).
    ///
    /// The last part waits until the participant has two random numbers. If
    /// [`poll_timeout`](Self::poll_timeout) is still not later than `now` after this
    /// call, pass random numbers to [`handle_random`](Self::handle_random) until
    /// [`poll_random`](Self::poll_random) returns `false`, and call this again.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.state = match self.state {
            State::Joined(state) => State::Joined(state.handle_timeout(&mut self.context, now)),
        };
    }

    /// When to call [`handle_timeout`](Self::handle_timeout) next, or `None` if
    /// there is nothing to wait for.
    ///
    /// Until the first RTCP packet is scheduled, it is the time of joining.
    ///
    /// Every input can change it, also to an earlier time, so call this again after
    /// each one.
    pub const fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Joined(state) => match state.tn {
                Some(tn) => Some(tn),
                None => Some(state.tp),
            },
        }
    }

    /// Whether the participant needs a random number.
    ///
    /// While this returns `true`, pass one to
    /// [`handle_random`](Self::handle_random).
    pub fn poll_random(&self) -> bool {
        self.context.random.contains(&None)
    }
}

impl<const N: usize, const P: usize> Context<N, P> {
    /// Stores `member` in the member table, with `from` as the source transport
    /// address of its RTP packets.
    fn store(&mut self, identifier: SsrcIdentifier, from: SocketAddr, member: Member) {
        let rtcp_address = self
            .members
            .get_mut(&identifier)
            .and_then(|entry| entry.rtcp_address);
        let entry = Entry {
            rtp_address: Some(from),
            rtcp_address,
            member,
        };
        // Not an error when the table is full: the packet is still good, only its
        // source is not kept track of.
        let _ = self.members.insert(identifier, entry);
    }

    /// The number of members, including this participant.
    fn member_count(&self) -> u32 {
        self.count(Member::is_valid).saturating_add(1)
    }

    /// The number of senders.
    fn sender_count(&self) -> u32 {
        self.count(Member::is_sender)
    }

    /// The number of entries of the member table for which `f` returns `true`.
    fn count(&self, f: impl Fn(&Member) -> bool) -> u32 {
        let count = self
            .members
            .iter()
            .filter(|(_, entry)| f(&entry.member))
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }
}

impl Joined {
    fn handle_rtp_packet<'a, const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        packet: Packet<'a>,
    ) -> Option<Packet<'a>> {
        let &(_, clock_rate) = context
            .payload_types
            .iter()
            .find(|(payload_type, _)| *payload_type == packet.payload_type)?;

        // Not checking each identifier just before its entry changes: a conflicting
        // CSRC identifier aborts the processing of the whole packet (RFC 3550 §8.2),
        // so the reception statistics of the SSRC must not have advanced by then.
        for identifier in iter::once(packet.ssrc).chain(packet.csrc_list) {
            let saved = context
                .members
                .get_mut(&identifier)
                .and_then(|entry| entry.rtp_address);
            if identifier == self.ssrc || saved.is_some_and(|saved| saved != from) {
                return None;
            }
        }

        let mut member = context
            .members
            .get_mut(&packet.ssrc)
            .map_or_else(|| Member::new(arrival), |entry| entry.member);
        // Not used to drop the packet: RFC 3550 does not say to discard a packet that
        // is not counted, and the first ones after a sender restarts are not counted.
        let _ = member.handle_data(
            arrival,
            packet.sequence_number,
            packet.timestamp,
            clock_rate,
        );
        context.store(packet.ssrc, from, member);

        // Not for every packet: only "each CSRC in a validated RTP packet" is
        // processed (RFC 3550 §6.3.3).
        if member.is_valid() {
            for (index, csrc) in packet.csrc_list.iter().enumerate() {
                // Not processing a repeated identifier again: a second appearance makes a
                // member valid only if it is in another packet (RFC 3550 §6.2.1).
                if packet.csrc_list.iter().position(|first| first == csrc) != Some(index) {
                    continue;
                }
                let member = match context.members.get_mut(&csrc) {
                    Some(entry) => {
                        let mut member = entry.member;
                        member.handle_csrc(arrival);
                        member
                    }
                    None => Member::new(arrival),
                };
                context.store(csrc, from, member);
            }
        }
        Some(packet)
    }

    fn handle_compound_rtcp_packet<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        compound: &CompoundPacket,
    ) -> Self {
        // Not rejecting the compound packet when the conversion of a packet fails: each
        // packet "may be processed independently" (RFC 3550 §6.1), and rejecting them
        // all would lose the reports of a source that gets one other packet type wrong.
        for packet in compound {
            match packet.packet_type {
                // Not looking up the SSRC identifiers of the report blocks, here and in a
                // receiver report: each identifies a source heard by the reporter, which is
                // unrelated to the source transport address (RFC 3550 §8.2).
                PacketType::SENDER_REPORT => {
                    if let Ok(report) = SenderReport::try_from(packet) {
                        self.handle_element(context, arrival, from, report.ssrc, |member| {
                            member.handle_sender_report(arrival, report.sender_info.ntp_timestamp);
                        });
                    }
                }
                PacketType::RECEIVER_REPORT => {
                    if let Ok(report) = ReceiverReport::try_from(packet) {
                        self.handle_element(context, arrival, from, report.ssrc, |member| {
                            member.handle_receiver_report(arrival);
                        });
                    }
                }
                PacketType::SOURCE_DESCRIPTION => {
                    if let Ok(description) = SourceDescription::try_from(packet) {
                        for chunk in description.chunks {
                            let contains_cname = chunk
                                .items
                                .iter()
                                .any(|item| item.item_type == SdesItemType::CANONICAL_NAME);
                            self.handle_element(context, arrival, from, chunk.ssrc, |member| {
                                member.handle_sdes_chunk(arrival, contains_cname);
                            });
                        }
                    }
                }
                PacketType::GOODBYE => {
                    if let Ok(goodbye) = Goodbye::try_from(packet) {
                        for identifier in goodbye.sources {
                            // Not creating an entry, unlike for the other elements: a BYE
                            // packet only removes the entry "if present" (RFC 3550 §6.3.4).
                            if context.members.get_mut(&identifier).is_some() {
                                self.handle_element(context, arrival, from, identifier, |member| {
                                    member.handle_bye(arrival);
                                });
                            }
                        }
                    }
                }
                PacketType::APPLICATION_DEFINED => {
                    if let Ok(app) = ApplicationDefined::try_from(packet) {
                        self.handle_element(context, arrival, from, app.ssrc, |member| {
                            member.handle_app(arrival);
                        });
                    }
                }
                _ => {}
            }
        }

        let packet_size = u32::try_from(compound.as_bytes().len())
            .unwrap_or(u32::MAX)
            .saturating_add(u32::from(context.lower_layer_header_size));
        self.avg_rtcp_size = self
            .avg_rtcp_size
            .saturating_sub(self.avg_rtcp_size / AVG_RTCP_SIZE_SCALE)
            .saturating_add(packet_size);
        self.reverse_reconsideration(context.member_count(), arrival)
    }

    fn handle_timeout<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> Self {
        // Not before the first packet is scheduled: there is no interval T yet, and a
        // timeout of zero would remove every sender.
        if let Some(timeout) = self.sender_timeout() {
            context.members.retain(|_, entry| {
                entry.member.handle_sender_timeout(now, timeout);
                true
            });
        }

        // Not `self.initial`: "the fixed minimum SHOULD be used when calculating the
        // participant timeout interval" (RFC 3550 §6.2).
        let timeout = self
            .deterministic_interval(context, context.member_count(), false)
            .saturating_mul(TIMEOUT_MULTIPLIER);
        context
            .members
            .retain(|_, entry| !entry.member.is_timed_out(now, timeout));
        let members = context.member_count();
        let mut state = self
            .reverse_reconsideration(members, now)
            .schedule_first(context, members);

        if state.tn.is_none_or(|tn| now < tn) {
            return state;
        }
        // Not starting with one random number: an expiration calculates T up to twice
        // (RFC 3550 §6.3.6), and it would have to stop halfway.
        let [Some(first), Some(second)] = context.random else {
            return state;
        };
        let deterministic = state.deterministic_interval(context, members, state.initial);
        let scheduled = saturating_add(state.tp, calculated_interval(deterministic, first));
        if scheduled <= now {
            state.transmit_pending = true;
            state.tp = now;
            state.tn = Some(saturating_add(
                now,
                calculated_interval(deterministic, second),
            ));
            context.random = [None; 2];
        } else {
            state.tn = Some(scheduled);
            context.random = [Some(second), None];
        }
        state.pmembers = members;
        state
    }

    /// Schedules the first RTCP packet (RFC 3550 §6.3.2), if that is not done yet
    /// and there is a random number.
    fn schedule_first<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        members: u32,
    ) -> Self {
        // Not left to the expiration, which would give the same tn if it came in time:
        // if it came after tp + T, it would transmit without the new T that
        // RFC 3550 §6.3.6 asks for.
        if let (None, [Some(random), next]) = (self.tn, context.random) {
            let deterministic = self.deterministic_interval(context, members, self.initial);
            self.tn = Some(saturating_add(
                self.tp,
                calculated_interval(deterministic, random),
            ));
            self.pmembers = members;
            context.random = [next, None];
        }
        self
    }

    /// The deterministic calculated interval Td, for a participant that is not a
    /// sender (RFC 3550 §6.3.1).
    fn deterministic_interval<const N: usize, const P: usize>(
        self,
        context: &Context<N, P>,
        members: u32,
        initial: bool,
    ) -> Duration {
        deterministic_calculated_interval(
            members,
            context.sender_count(),
            context.rtcp_bw,
            false,
            self.avg_rtcp_size / AVG_RTCP_SIZE_SCALE,
            initial,
        )
    }

    /// How long a member stays a sender after its last RTP packet: 2T
    /// (RFC 3550 §6.3.5), or `None` until the first RTCP packet is scheduled.
    fn sender_timeout(self) -> Option<Duration> {
        // Not a new calculation of T, which would use up a random number: the time
        // from tp to tn is the RTCP report interval that is running.
        self.tn.map(|tn| {
            tn.saturating_duration_since(self.tp)
                .saturating_mul(SENDER_TIMEOUT_INTERVALS)
        })
    }

    /// Brings the next transmission forward if `members` is less than pmembers
    /// (RFC 3550 §6.3.4). `tc` is the current time.
    fn reverse_reconsideration(mut self, members: u32, tc: Instant) -> Self {
        let Some(tn) = self.tn else {
            return self;
        };
        if members >= self.pmembers {
            return self;
        }
        let pmembers = self.pmembers;
        // Not dividing first: the fraction of a nanosecond that a division drops would
        // be multiplied by `members`.
        let scale = |duration: Duration| {
            duration
                .checked_mul(members)
                .and_then(|product| product.checked_div(pmembers))
                .unwrap_or(duration)
        };
        let until_tn = scale(tn.saturating_duration_since(tc));
        let since_tp = scale(tc.saturating_duration_since(self.tp));
        self.tn = Some(saturating_add(tc, until_tn));
        self.tp = Instant::new(tc.duration_since_epoch().saturating_sub(since_tp));
        self.pmembers = members;
        self
    }

    /// Handles one element of a compound RTCP packet: calls `input` with the
    /// member that has `identifier`, creating its entry if there is none.
    ///
    /// Does nothing if the element indicates a collision or a loop.
    fn handle_element<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        identifier: SsrcIdentifier,
        input: impl FnOnce(&mut Member),
    ) {
        if identifier == self.ssrc {
            return;
        }
        if let Some(entry) = context.members.get_mut(&identifier) {
            // Not dropping the whole compound packet, as for an RTP packet: a mixer
            // puts elements of several sources into one, and "each element with its own
            // SSRC identifier" is looked up separately (RFC 3550 §8.2).
            if entry.rtcp_address.is_some_and(|saved| saved != from) {
                return;
            }
            entry.rtcp_address = Some(from);
            input(&mut entry.member);
            return;
        }
        let mut member = Member::new(arrival);
        input(&mut member);
        let entry = Entry {
            rtp_address: None,
            rtcp_address: Some(from),
            member,
        };
        // Not an error when the table is full: the compound packet is still good, only
        // this source is not kept track of.
        let _ = context.members.insert(identifier, entry);
    }
}

/// The instant later than `instant` by `duration`, or the latest one if that does
/// not fit.
fn saturating_add(instant: Instant, duration: Duration) -> Instant {
    instant
        .checked_add(duration)
        .unwrap_or(Instant::new(Duration::MAX))
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::codec::Encode;
    use crate::ntp;
    use crate::rtcp::{
        self, ByeSources, CumulativeLost, ExtendedSequenceNumber, ReportBlock, ReportBlocks,
        ReportBlocksBuf, SdesChunksBuf, SdesItem, SenderInformation,
    };
    use crate::rtp::{CsrcList, SequenceNumber, Timestamp};

    const OWN: u32 = 100;
    const ADDRESS_A: SocketAddr = address(1);
    const ADDRESS_B: SocketAddr = address(2);
    /// The host of `ADDRESS_A` with another port.
    const RTCP_ADDRESS_A: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5005);

    const RTCP_BW: NonZeroU32 = NonZeroU32::new(4_000).unwrap();
    /// The octets of the headers of UDP and IPv4.
    const LOWER_LAYER_HEADER_SIZE: u16 = 28;

    /// The random number for which T is Td divided by e-3/2.
    const FACTOR_ONE: u32 = 0x8000_0000;
    /// T for a Td of 2.5 seconds and `FACTOR_ONE`.
    const FIRST_INTERVAL: Duration = Duration::from_nanos(2_052_070_335);

    const fn address(host: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), 5004)
    }

    const fn at(ms: u64) -> Instant {
        Instant::new(Duration::from_millis(ms))
    }

    fn payload_type(value: u8) -> PayloadType {
        PayloadType::new(value).unwrap()
    }

    const fn at_nanos(ns: u64) -> Instant {
        Instant::new(Duration::from_nanos(ns))
    }

    fn participant<const N: usize>() -> Participant<N, 1> {
        joined_at(at(0))
    }

    fn joined_at<const N: usize>(now: Instant) -> Participant<N, 1> {
        Participant::new(
            now,
            SsrcIdentifier::new(OWN),
            [(payload_type(96), ClockRate::new(90_000))],
            RTCP_BW,
            LOWER_LAYER_HEADER_SIZE,
        )
    }

    const fn joined<const N: usize, const P: usize>(participant: &Participant<N, P>) -> Joined {
        match participant.state {
            State::Joined(state) => state,
        }
    }

    /// Schedules the first packet, at `FIRST_INTERVAL`, and leaves `next` as the
    /// only random number.
    fn schedule_first<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        next: u32,
    ) {
        participant.handle_random(FACTOR_ONE);
        participant.handle_random(next);
        participant.handle_timeout(at(0));
        assert_eq!(
            participant.poll_timeout(),
            Some(Instant::new(FIRST_INTERVAL))
        );
        assert_eq!(participant.context.random, [Some(next), None]);
    }

    fn packet(ssrc: u32, sequence_number: u16) -> Packet<'static> {
        Packet {
            marker: false,
            payload_type: payload_type(96),
            sequence_number: SequenceNumber::new(sequence_number),
            timestamp: Timestamp::new(0),
            ssrc: SsrcIdentifier::new(ssrc),
            csrc_list: CsrcList::EMPTY,
            extension: None,
            payload: &[0xaa, 0xbb],
            padding: 0,
        }
    }

    /// `packet` with CSRC identifiers, given as four octets each.
    fn with_csrc(packet: Packet<'static>, csrc: &'static [u8]) -> Packet<'static> {
        Packet {
            csrc_list: CsrcList::from_bytes(csrc).unwrap(),
            ..packet
        }
    }

    /// Passes the octets of `packet` to the participant, and returns whether the
    /// packet came back.
    fn receive<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        from: SocketAddr,
        packet: &Packet<'_>,
    ) -> bool {
        let mut buf = [0; 64];
        let len = packet.encode_into(&mut buf).unwrap();
        let octets = buf.get(..len).unwrap();
        let received = participant
            .handle_rtp_packet(at(arrival_ms), from, octets)
            .unwrap();
        if received.is_some() {
            assert_eq!(received, Packet::from_bytes(octets).ok());
        }
        received.is_some()
    }

    /// The octets of RTCP packets, one after another.
    struct CompoundBuf {
        buf: [u8; 256],
        len: usize,
    }

    impl CompoundBuf {
        const fn new() -> Self {
            Self {
                buf: [0; 256],
                len: 0,
            }
        }

        fn with(mut self, packet: &impl Encode<Error = Error>) -> Self {
            let free = self.buf.get_mut(self.len..).unwrap();
            let len = packet.encode_into(free).unwrap();
            self.len = self.len.saturating_add(len);
            self
        }

        fn octets(&self) -> &[u8] {
            self.buf.get(..self.len).unwrap()
        }
    }

    /// Passes the compound packet to the participant, and checks that it comes
    /// back.
    fn receive_rtcp<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        from: SocketAddr,
        compound: &CompoundBuf,
    ) {
        let octets = compound.octets();
        let received = participant.handle_compound_rtcp_packet(at(arrival_ms), from, octets);
        assert!(received.is_ok());
        assert_eq!(received, CompoundPacket::from_bytes(octets));
    }

    const fn receiver_report(ssrc: u32) -> ReceiverReport<'static> {
        ReceiverReport {
            ssrc: SsrcIdentifier::new(ssrc),
            report_blocks: ReportBlocks::EMPTY,
            extension: &[],
        }
    }

    /// SDES chunks, each with the SSRC/CSRC identifier and the type of its only
    /// item.
    fn sdes_chunks<const C: usize>(chunks: [(u32, SdesItemType); C]) -> SdesChunksBuf<64> {
        let mut buf = SdesChunksBuf::new();
        for (ssrc, item_type) in chunks {
            let item = SdesItem {
                item_type,
                text: b"a",
            };
            buf.push(SsrcIdentifier::new(ssrc), [item]).unwrap();
        }
        buf
    }

    /// A BYE packet with SSRC/CSRC identifiers, given as four octets each.
    fn goodbye(sources: &[u8]) -> Goodbye<'_> {
        Goodbye {
            sources: ByeSources::from_bytes(sources).unwrap(),
            reason: &[],
        }
    }

    fn entry<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        identifier: u32,
    ) -> Option<Entry> {
        participant
            .context
            .members
            .get_mut(&SsrcIdentifier::new(identifier))
            .copied()
    }

    /// Whether the member with `identifier` is valid, or `None` if it has no
    /// entry.
    fn validity<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        identifier: u32,
    ) -> Option<bool> {
        entry(participant, identifier).map(|entry| entry.member.is_valid())
    }

    fn is_empty<const N: usize, const P: usize>(participant: &Participant<N, P>) -> bool {
        participant.context.members.iter().next().is_none()
    }

    #[test]
    fn packets_are_returned_before_and_after_their_source_becomes_valid() {
        let mut participant = participant::<4>();
        for (arrival_ms, sequence_number, valid) in [(0, 10, false), (20, 11, true), (40, 12, true)]
        {
            let packet = packet(1, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
            assert_eq!(validity(&mut participant, 1), Some(valid));
        }
        let entry = entry(&mut participant, 1).unwrap();
        assert_eq!(entry.rtp_address, Some(ADDRESS_A));
        assert_eq!(entry.rtcp_address, None);
    }

    #[test]
    fn a_packet_that_is_not_counted_is_returned() {
        let mut participant = participant::<4>();
        for (arrival_ms, sequence_number) in [(0, 10), (20, 11), (40, 40_000)] {
            let packet = packet(1, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
    }

    #[test]
    fn a_payload_type_that_is_not_understood_is_ignored() {
        let mut participant = participant::<4>();
        let packet = Packet {
            payload_type: payload_type(0),
            ..packet(1, 10)
        };
        assert!(!receive(&mut participant, 0, ADDRESS_A, &packet));
        assert!(is_empty(&participant));
    }

    #[test]
    fn a_packet_with_the_identifier_of_the_participant_is_not_processed() {
        let mut participant = participant::<4>();
        for packet in [packet(OWN, 10), with_csrc(packet(1, 10), &[0, 0, 0, 100])] {
            assert!(!receive(&mut participant, 0, ADDRESS_A, &packet));
            assert!(is_empty(&participant));
        }
    }

    #[test]
    fn octets_that_are_not_an_rtp_packet_are_an_error() {
        let mut participant = participant::<4>();
        assert_eq!(
            participant.handle_rtp_packet(at(0), ADDRESS_A, &[0x80]),
            Err(Error::UnexpectedEnd)
        );
        assert!(is_empty(&participant));
    }

    #[test]
    fn a_packet_from_another_address_does_not_make_the_source_valid() {
        let mut participant = participant::<4>();
        for (arrival_ms, from, sequence_number, returned, valid) in [
            (0, ADDRESS_A, 10, true, false),
            (20, ADDRESS_B, 11, false, false),
            (40, ADDRESS_A, 11, true, true),
        ] {
            let packet = packet(1, sequence_number);
            assert_eq!(
                receive(&mut participant, arrival_ms, from, &packet),
                returned
            );
            assert_eq!(validity(&mut participant, 1), Some(valid));
        }
    }

    #[test]
    fn a_packet_after_the_bye_packet_is_returned_and_changes_nothing() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet(1, 11)));
        participant
            .context
            .members
            .get_mut(&SsrcIdentifier::new(1))
            .unwrap()
            .member
            .handle_bye(at(40));
        let before = entry(&mut participant, 1);
        assert!(receive(&mut participant, 60, ADDRESS_A, &packet(1, 12)));
        assert_eq!(entry(&mut participant, 1), before);
    }

    #[test]
    fn a_csrc_is_a_member_only_once_the_packets_that_carry_it_are_validated() {
        let mut participant = participant::<4>();
        for (arrival_ms, sequence_number, valid) in
            [(0, 10, None), (20, 11, Some(false)), (40, 12, Some(true))]
        {
            let packet = with_csrc(packet(1, sequence_number), &[0, 0, 0, 7]);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
            assert_eq!(validity(&mut participant, 7), valid);
        }
        assert_eq!(
            entry(&mut participant, 7).unwrap().rtp_address,
            Some(ADDRESS_A)
        );
    }

    #[test]
    fn a_csrc_repeated_in_one_packet_is_processed_once() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
        for (arrival_ms, sequence_number, valid) in [(20, 11, false), (40, 12, true)] {
            let packet = with_csrc(
                packet(1, sequence_number),
                &[0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 7],
            );
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
            assert_eq!(validity(&mut participant, 7), Some(valid));
            assert_eq!(validity(&mut participant, 8), Some(valid));
        }
    }

    #[test]
    fn a_source_known_as_a_csrc_is_conflicting_from_another_address() {
        let mut participant = participant::<4>();
        for (arrival_ms, sequence_number) in [(0, 10), (20, 11)] {
            let packet = with_csrc(packet(1, sequence_number), &[0, 0, 0, 7]);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
        let before = entry(&mut participant, 7);
        assert!(before.is_some());
        assert!(!receive(&mut participant, 40, ADDRESS_B, &packet(7, 50)));
        assert_eq!(entry(&mut participant, 7), before);
    }

    #[test]
    fn a_conflicting_csrc_leaves_the_state_of_the_mixer_as_it_was() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_B, &packet(9, 50)));
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet(1, 10)));
        let before = entry(&mut participant, 1);

        let conflicting = with_csrc(packet(1, 11), &[0, 0, 0, 9]);
        assert!(!receive(&mut participant, 40, ADDRESS_A, &conflicting));
        assert_eq!(entry(&mut participant, 1), before);
        assert_eq!(validity(&mut participant, 1), Some(false));

        assert!(receive(&mut participant, 60, ADDRESS_A, &packet(1, 11)));
        assert_eq!(validity(&mut participant, 1), Some(true));
    }

    #[test]
    fn packets_of_a_source_that_does_not_fit_in_the_table_are_returned() {
        let mut participant = participant::<1>();
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
        for (arrival_ms, sequence_number) in [(20, 50), (40, 51), (60, 52)] {
            let packet = packet(2, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_B, &packet));
            assert_eq!(entry(&mut participant, 2), None);
        }
        assert_eq!(validity(&mut participant, 1), Some(false));
    }

    #[test]
    fn the_first_clock_rate_of_a_payload_type_is_used() {
        /// The entry after three packets, whose interarrival jitter depends on
        /// the clock rate.
        fn entry_with<const P: usize>(clock_rates: [u32; P]) -> Entry {
            let payload_types = clock_rates.map(|hertz| (payload_type(96), ClockRate::new(hertz)));
            let mut participant = Participant::<4, P>::new(
                at(0),
                SsrcIdentifier::new(OWN),
                payload_types,
                RTCP_BW,
                LOWER_LAYER_HEADER_SIZE,
            );
            for (arrival_ms, sequence_number) in [(0, 10), (20, 11), (40, 12)] {
                let packet = packet(1, sequence_number);
                assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
            }
            entry(&mut participant, 1).unwrap()
        }

        let first = entry_with([90_000, 8_000]);
        assert_eq!(first, entry_with([90_000]));
        assert_ne!(first, entry_with([8_000]));
    }

    #[test]
    fn the_elements_of_a_compound_packet_make_members() {
        let mut participant = participant::<4>();
        let compound = CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&SourceDescription {
                chunks: &sdes_chunks([(1, SdesItemType::CANONICAL_NAME), (2, SdesItemType::TOOL)]),
            })
            .with(&ApplicationDefined {
                subtype: 0,
                ssrc: SsrcIdentifier::new(3),
                name: *b"test",
                data: &[],
            })
            .with(&rtcp::Packet {
                packet_type: PacketType::new(205),
                count: 1,
                body: &[0, 0, 0, 4],
                padding: 0,
            });
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);

        for (identifier, valid) in [
            (1, Some(true)),
            (2, Some(false)),
            (3, Some(false)),
            (4, None),
        ] {
            assert_eq!(validity(&mut participant, identifier), valid);
        }
        let entry = entry(&mut participant, 1).unwrap();
        assert_eq!(entry.rtp_address, None);
        assert_eq!(entry.rtcp_address, Some(RTCP_ADDRESS_A));
    }

    #[test]
    fn a_compound_packet_that_does_not_start_with_a_report_is_an_error() {
        let mut participant = participant::<4>();
        let compound = CompoundBuf::new()
            .with(&SourceDescription {
                chunks: &sdes_chunks([(1, SdesItemType::CANONICAL_NAME)]),
            })
            .with(&receiver_report(1));
        assert_eq!(
            participant.handle_compound_rtcp_packet(at(0), RTCP_ADDRESS_A, compound.octets()),
            Err(Error::UnexpectedPacketType)
        );
        assert!(is_empty(&participant));
    }

    #[test]
    fn no_octets_are_an_error() {
        let mut participant = participant::<4>();
        assert_eq!(
            participant.handle_compound_rtcp_packet(at(0), RTCP_ADDRESS_A, &[]),
            Err(Error::UnexpectedEnd)
        );
        assert!(is_empty(&participant));
    }

    #[test]
    fn only_the_malformed_packet_of_a_compound_packet_is_skipped() {
        for (packet_type, count, body) in [
            (PacketType::SENDER_REPORT, 0, &[0; 8][..]),
            (PacketType::RECEIVER_REPORT, 1, &[0; 4]),
            (PacketType::SOURCE_DESCRIPTION, 1, &[]),
            (PacketType::GOODBYE, 1, &[]),
            (PacketType::APPLICATION_DEFINED, 0, &[0; 4]),
        ] {
            let mut participant = participant::<4>();
            let compound = CompoundBuf::new()
                .with(&receiver_report(1))
                .with(&rtcp::Packet {
                    packet_type,
                    count,
                    body,
                    padding: 0,
                })
                .with(&SourceDescription {
                    chunks: &sdes_chunks([(2, SdesItemType::CANONICAL_NAME)]),
                });
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
            assert_eq!(validity(&mut participant, 1), Some(false));
            assert_eq!(validity(&mut participant, 2), Some(true));
            assert_eq!(participant.context.members.iter().count(), 2);
        }
    }

    #[test]
    fn a_malformed_first_packet_does_not_stop_the_packets_after_it() {
        let mut participant = participant::<4>();
        let compound = CompoundBuf::new()
            .with(&rtcp::Packet {
                packet_type: PacketType::RECEIVER_REPORT,
                count: 0,
                body: &[],
                padding: 0,
            })
            .with(&SourceDescription {
                chunks: &sdes_chunks([(2, SdesItemType::CANONICAL_NAME)]),
            });
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert_eq!(validity(&mut participant, 2), Some(true));
        assert_eq!(participant.context.members.iter().count(), 1);
    }

    #[test]
    fn only_the_conflicting_elements_of_a_compound_packet_are_skipped() {
        let mut participant = participant::<4>();
        let report = CompoundBuf::new().with(&receiver_report(1));
        receive_rtcp(&mut participant, 0, ADDRESS_A, &report);
        let before = entry(&mut participant, 1);
        assert!(before.is_some());

        let compound = CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&SourceDescription {
                chunks: &sdes_chunks([
                    (1, SdesItemType::CANONICAL_NAME),
                    (3, SdesItemType::CANONICAL_NAME),
                    (OWN, SdesItemType::CANONICAL_NAME),
                ]),
            })
            .with(&goodbye(&[0, 0, 0, 1]));
        receive_rtcp(&mut participant, 20, ADDRESS_B, &compound);
        assert_eq!(entry(&mut participant, 1), before);
        assert_eq!(validity(&mut participant, 3), Some(true));
        assert_eq!(validity(&mut participant, OWN), None);
    }

    #[test]
    fn a_bye_packet_ends_a_source_known_from_rtp_and_makes_no_member() {
        // Without the receiver report of the source, the BYE packet is the first RTCP
        // packet from it.
        for reporter in [1, 2] {
            let mut participant = participant::<4>();
            assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
            assert!(receive(&mut participant, 20, ADDRESS_A, &packet(1, 11)));
            assert_eq!(validity(&mut participant, 1), Some(true));

            let compound = CompoundBuf::new()
                .with(&receiver_report(reporter))
                .with(&goodbye(&[0, 0, 0, 1, 0, 0, 0, 9]));
            receive_rtcp(&mut participant, 40, RTCP_ADDRESS_A, &compound);
            let left = entry(&mut participant, 1).unwrap();
            assert!(!left.member.is_valid());
            assert_eq!(left.rtp_address, Some(ADDRESS_A));
            assert_eq!(left.rtcp_address, Some(RTCP_ADDRESS_A));
            assert_eq!(entry(&mut participant, 9), None);
        }
    }

    #[test]
    fn the_ntp_timestamp_of_a_sender_report_reaches_the_member() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet(1, 11)));
        let mut expected = entry(&mut participant, 1).unwrap().member;

        let ntp_timestamp = ntp::Timestamp::new(0x1234_5678, 0x9abc_def0);
        let compound = CompoundBuf::new().with(&SenderReport {
            ssrc: SsrcIdentifier::new(1),
            sender_info: SenderInformation {
                ntp_timestamp,
                rtp_timestamp: Timestamp::new(0),
                packet_count: 2,
                octet_count: 4,
            },
            report_blocks: ReportBlocks::EMPTY,
            extension: &[],
        });
        receive_rtcp(&mut participant, 40, RTCP_ADDRESS_A, &compound);
        expected.handle_sender_report(at(40), ntp_timestamp);
        assert_eq!(entry(&mut participant, 1).unwrap().member, expected);
    }

    #[test]
    fn rtp_and_rtcp_packets_may_come_from_different_addresses() {
        let mut participant = participant::<4>();
        let report = CompoundBuf::new().with(&receiver_report(1));
        for (arrival_ms, sequence_number) in [(0, 10), (20, 11)] {
            let packet = packet(1, sequence_number);
            receive_rtcp(&mut participant, arrival_ms, RTCP_ADDRESS_A, &report);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
        let entry = entry(&mut participant, 1).unwrap();
        assert!(entry.member.is_valid());
        assert_eq!(entry.rtp_address, Some(ADDRESS_A));
        assert_eq!(entry.rtcp_address, Some(RTCP_ADDRESS_A));
    }

    #[test]
    fn the_source_of_a_report_block_does_not_become_a_member() {
        let mut participant = participant::<4>();
        let mut report_blocks = ReportBlocksBuf::<1>::new();
        report_blocks
            .push(ReportBlock {
                ssrc: SsrcIdentifier::new(7),
                fraction_lost: 0,
                cumulative_lost: CumulativeLost::saturating(0),
                extended_highest_sequence_number: ExtendedSequenceNumber::new(0),
                interarrival_jitter: 0,
                last_sr: ntp::CompactTimestamp::new(0),
                delay_since_last_sr: ntp::CompactDuration::new(0),
            })
            .unwrap();
        let compound = CompoundBuf::new().with(&ReceiverReport {
            report_blocks: &report_blocks,
            ..receiver_report(1)
        });
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert_eq!(validity(&mut participant, 1), Some(false));
        assert_eq!(entry(&mut participant, 7), None);
    }

    /// A receiver report and an SDES packet with the CNAME of each member.
    fn report_with_cnames<const C: usize>(members: [u32; C]) -> CompoundBuf {
        let chunks = members.map(|ssrc| (ssrc, SdesItemType::CANONICAL_NAME));
        CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&SourceDescription {
                chunks: &sdes_chunks(chunks),
            })
    }

    #[test]
    fn a_new_participant_waits_for_random_numbers_from_the_time_it_joins() {
        let participant = joined_at::<4>(at(10_000));
        assert_eq!(participant.poll_timeout(), Some(at(10_000)));
        assert!(participant.poll_random());
        assert_eq!(
            joined(&participant),
            Joined {
                ssrc: SsrcIdentifier::new(OWN),
                tp: at(10_000),
                tn: None,
                pmembers: 1,
                initial: true,
                avg_rtcp_size: 576,
                transmit_pending: false,
            }
        );
    }

    #[test]
    fn nothing_is_scheduled_without_a_random_number() {
        let mut participant = joined_at::<4>(at(10_000));
        let before = joined(&participant);
        participant.handle_timeout(at(10_000));
        assert_eq!(joined(&participant), before);
        assert_eq!(participant.poll_timeout(), Some(at(10_000)));
    }

    #[test]
    fn an_expiration_changes_nothing_without_two_random_numbers() {
        let mut participant = participant::<4>();
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(at(0));
        let before = joined(&participant);
        assert_eq!(before.tn, Some(Instant::new(FIRST_INTERVAL)));
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));
        assert_eq!(joined(&participant), before);
        assert_eq!(participant.context.random, [None, None]);

        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));
        assert_eq!(joined(&participant), before);
        assert_eq!(participant.context.random, [Some(FACTOR_ONE), None]);
        assert!(participant.poll_random());
    }

    #[test]
    fn a_late_first_call_does_not_transmit_without_a_new_interval() {
        let mut participant = participant::<4>();
        let before = joined(&participant);
        participant.handle_random(0);
        participant.handle_random(u32::MAX);
        participant.handle_timeout(at(1_100));
        assert_eq!(
            joined(&participant),
            Joined {
                tn: Some(at_nanos(1_026_035_167)),
                ..before
            }
        );
        assert_eq!(participant.context.random, [Some(u32::MAX), None]);

        participant.handle_random(0);
        participant.handle_timeout(at(1_100));
        assert_eq!(
            joined(&participant),
            Joined {
                tn: Some(at_nanos(3_078_105_503)),
                ..before
            }
        );
        assert_eq!(participant.context.random, [Some(0), None]);
    }

    #[test]
    fn the_first_call_with_a_random_number_schedules_the_first_packet() {
        let mut participant = joined_at::<4>(at(10_000));
        let before = joined(&participant);
        participant.handle_random(FACTOR_ONE);
        participant.handle_random(FACTOR_ONE);
        assert!(!participant.poll_random());
        participant.handle_timeout(at(10_000));
        assert_eq!(
            joined(&participant),
            Joined {
                tn: Some(at_nanos(12_052_070_335)),
                ..before
            }
        );
        assert_eq!(participant.context.random, [Some(FACTOR_ONE), None]);
        assert!(participant.poll_random());
    }

    #[test]
    fn a_third_random_number_is_discarded() {
        let mut participant = participant::<4>();
        for value in [1, 2, 3] {
            participant.handle_random(value);
        }
        assert_eq!(participant.context.random, [Some(1), Some(2)]);
    }

    #[test]
    fn nothing_changes_before_the_expiration() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        participant.handle_random(u32::MAX);
        let before = joined(&participant);
        participant.handle_timeout(at_nanos(2_052_070_334));
        assert_eq!(joined(&participant), before);
        assert_eq!(
            participant.context.random,
            [Some(FACTOR_ONE), Some(u32::MAX)]
        );
    }

    #[test]
    fn an_expiration_transmits_if_the_new_interval_is_over() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        participant.handle_random(u32::MAX);
        let before = joined(&participant);
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));
        assert_eq!(
            joined(&participant),
            Joined {
                tp: Instant::new(FIRST_INTERVAL),
                tn: Some(at_nanos(5_130_175_838)),
                transmit_pending: true,
                ..before
            }
        );
        assert_eq!(participant.context.random, [None, None]);
    }

    #[test]
    fn an_expiration_transmits_nothing_if_the_new_interval_is_not_over() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, u32::MAX);
        participant.handle_random(0);
        let before = joined(&participant);
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));
        assert_eq!(
            joined(&participant),
            Joined {
                tn: Some(at_nanos(3_078_105_503)),
                ..before
            }
        );
        assert_eq!(participant.context.random, [Some(0), None]);
    }

    #[test]
    fn a_member_times_out_after_five_intervals() {
        let mut participant = participant::<4>();
        receive_rtcp(
            &mut participant,
            1_000,
            RTCP_ADDRESS_A,
            &report_with_cnames([1]),
        );
        participant.handle_timeout(at(26_000));
        assert_eq!(participant.context.member_count(), 2);
        participant.handle_timeout(at_nanos(26_000_000_001));
        assert_eq!(participant.context.member_count(), 1);
        assert!(is_empty(&participant));
    }

    #[test]
    fn the_average_size_follows_the_compound_packets_received() {
        let mut participant = participant::<4>();
        let compound = report_with_cnames([1]);
        assert_eq!(compound.octets().len(), 20);
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert_eq!(joined(&participant).avg_rtcp_size, 588);

        let received = participant.handle_compound_rtcp_packet(at(0), RTCP_ADDRESS_A, &[]);
        assert!(received.is_err());
        assert_eq!(joined(&participant).avg_rtcp_size, 588);
    }

    #[test]
    fn bye_packets_bring_the_next_packet_forward() {
        let mut participant = participant::<4>();
        receive_rtcp(
            &mut participant,
            0,
            RTCP_ADDRESS_A,
            &report_with_cnames([1, 2, 3, 4]),
        );
        schedule_first(&mut participant, FACTOR_ONE);
        assert_eq!(joined(&participant).pmembers, 5);

        let compound = CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&goodbye(&[0, 0, 0, 3, 0, 0, 0, 4]));
        receive_rtcp(&mut participant, 1_000, RTCP_ADDRESS_A, &compound);
        let after = joined(&participant);
        assert_eq!(after.pmembers, 3);
        assert_eq!(after.tn, Some(at_nanos(1_631_242_201)));
        assert_eq!(after.tp, at(400));
        assert!(!after.transmit_pending);
    }

    #[test]
    fn timed_out_members_bring_the_next_packet_forward() {
        let mut participant = participant::<4>();
        receive_rtcp(
            &mut participant,
            0,
            RTCP_ADDRESS_A,
            &report_with_cnames([1, 2, 3, 4]),
        );
        schedule_first(&mut participant, FACTOR_ONE);

        // With one random number only, so that the expiration does not follow.
        participant.handle_timeout(at_nanos(25_000_000_001));
        let after = joined(&participant);
        assert_eq!(after.pmembers, 1);
        assert_eq!(after.tn, Some(at_nanos(25_000_000_001)));
        // Rounding down four fifths of the elapsed time would put tp one nanosecond too early.
        assert_eq!(after.tp, at_nanos(20_000_000_001));
    }

    #[test]
    fn a_member_is_a_sender_for_two_intervals_after_its_last_rtp_packet() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        for (arrival_ms, sequence_number) in [(0, 10), (20, 11)] {
            let packet = packet(1, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
        // With one random number only, so that no expiration changes the interval.
        for (now, senders) in [(4_124_140_670, 1), (4_124_140_671, 0)] {
            participant.handle_timeout(at_nanos(now));
            assert_eq!(participant.context.sender_count(), senders);
        }
    }

    #[test]
    fn a_longer_interval_does_not_bring_back_a_timed_out_sender() {
        let mut participant = participant::<4>();
        participant.handle_random(0);
        participant.handle_timeout(at(0));
        assert_eq!(participant.poll_timeout(), Some(at_nanos(1_026_035_167)));
        for (arrival_ms, sequence_number) in [(480, 10), (500, 11)] {
            let packet = packet(1, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
        assert_eq!(participant.context.sender_count(), 1);

        for now in [3_078_105_503, 6_156_211_006] {
            participant.handle_random(u32::MAX);
            participant.handle_random(u32::MAX);
            participant.handle_timeout(at_nanos(now));
            assert_eq!(participant.context.sender_count(), 0);
        }
        assert!(receive(&mut participant, 6_200, ADDRESS_A, &packet(1, 12)));
        assert_eq!(participant.context.sender_count(), 1);
    }

    #[test]
    fn no_sender_times_out_before_the_first_packet_is_scheduled() {
        let mut participant = participant::<4>();
        for (arrival_ms, sequence_number) in [(0, 10), (20, 11)] {
            let packet = packet(1, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
        participant.handle_timeout(at(30));
        assert_eq!(participant.context.sender_count(), 1);
    }

    #[test]
    fn an_rtp_packet_leaves_the_schedule_as_it_was() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        let before = joined(&participant);
        for (arrival_ms, sequence_number) in [(0, 10), (20, 11)] {
            let packet = packet(1, sequence_number);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }
        assert_eq!(validity(&mut participant, 1), Some(true));
        assert_eq!(joined(&participant), before);
    }

    #[test]
    fn a_rejected_compound_packet_leaves_the_schedule_as_it_was() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        let before = joined(&participant);
        let compound = CompoundBuf::new().with(&SourceDescription {
            chunks: &sdes_chunks([(1, SdesItemType::CANONICAL_NAME)]),
        });
        assert_eq!(
            participant.handle_compound_rtcp_packet(at(20), RTCP_ADDRESS_A, compound.octets()),
            Err(Error::UnexpectedPacketType)
        );
        assert_eq!(joined(&participant), before);
    }
}
