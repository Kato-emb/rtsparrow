use core::cmp::Reverse;
use core::iter;
use core::net::SocketAddr;
use core::time::Duration;

use super::conflicting_addresses::ConflictingAddresses;
use super::interval::{calculated_interval, deterministic_calculated_interval};
use super::linear_map::LinearMap;
use super::member::Member;
use super::member_table::{Entry, MemberTable};
use super::reception::ReceptionStatistics;
use super::untabled::UntabledMembers;
use super::{Instant, RtcpBandwidth};
use crate::rtcp::{
    ApplicationDefined, ByeSourcesBuf, CompoundPacket, Goodbye, PacketType, ReceiverReport,
    ReportBlock, ReportBlocks, ReportBlocksBuf, SdesChunksBuf, SdesItem, SdesItemType,
    SenderInformation, SenderReport, SourceDescription,
};
use crate::rtp::{ClockRate, Packet, PayloadType};
use crate::{SsrcIdentifier, ntp, rtcp, rtp, session};

/// The timeout multiplier M (RFC 3550 §6.3.5).
const TIMEOUT_MULTIPLIER: u32 = 5;

/// The number of RTCP report intervals after which a member that has sent no
/// RTP packet is no longer a sender (RFC 3550 §6.3.5).
const SENDER_TIMEOUT_INTERVALS: u32 = 2;

/// The number of reports after an RTP data packet that are sender reports
/// (RFC 3550 §6.4).
const SENDER_REPORTS_AFTER_DATA: u32 = 2;

/// The largest number of members with which a participant that leaves transmits
/// its BYE packet immediately.
///
/// The backoff is a MUST "if the number of members is more than 50", and
/// transmitting immediately is a MAY if it "is less than 50" (RFC 3550 §6.3.7).
/// With exactly 50, no rule asks for the backoff.
const MAX_MEMBERS_WITHOUT_BYE_BACKOFF: u32 = 50;

/// The number of units of `avg_rtcp_size` in an octet.
const AVG_RTCP_SIZE_SCALE: u32 = 16;

/// The largest number of sources that are counted as reporting in one compound RTCP packet.
///
/// An Ethernet packet has no room for more: with the headers of UDP and IPv4, 1,472 octets are
/// left, and each source takes at least 16, a receiver report without blocks and an SDES chunk
/// with its CNAME. A longer packet, or one without the CNAMEs, can have more. Its size is then
/// divided by too small a number, which makes the calculated interval longer, not shorter.
// Not without a limit: comparing each source with all the others takes a time that grows with
// the square of their number, and a UDP packet has room for 8,188 receiver reports.
const MAX_REPORTING_SOURCES: usize = 92;

/// The octets of a receiver report without report blocks.
const EMPTY_RECEIVER_REPORT_SIZE: usize = 8;

/// The octets of the sender information, which a sender report has and a receiver
/// report does not.
const SENDER_INFORMATION_SIZE: usize = 20;

/// The octets of a reception report block.
const REPORT_BLOCK_SIZE: usize = 24;

/// The octets of a BYE packet with one SSRC identifier and no reason for leaving.
const GOODBYE_SIZE: usize = 8;

/// The octets of an SDES chunk with the longest CNAME.
const MAX_CNAME_CHUNK_SIZE: usize = 264;

/// The time after which an NTP timestamp wraps around to zero: 2^32 seconds.
const NTP_TIMESTAMP_PERIOD: Duration = Duration::from_secs(1 << 32);

/// A participant in one RTP session (RFC 3550 §6.3).
///
/// `N` is the capacity of the member table: how many SSRC and CSRC identifiers
/// other than its own the participant keeps track of. `P` is the number of
/// payload types it understands.
///
/// # When the member table is too small
///
/// `N` should be at least the number of participants that send RTP packets at the same time.
/// Receivers and contributing sources need no place: when the table is full, a source of RTP
/// packets takes the place of a source that is not a sender. One that has stopped sending gives
/// up its place only if there is no other, and only once it has timed out as a sender. One that
/// has sent an RTP packet but is not a sender yet keeps its place for as long as a sender would.
///
/// The participant accepts the packets of a source without a place in the table, but sends no
/// reception report block about it, whatever the size of the RTCP packets.
///
/// A source that gives up its place still counts as a member, but the participant forgets the
/// rest. If it sends RTP packets again, the reception statistics start over, such as the
/// cumulative number of packets lost. And the participant no longer notices a collision or a
/// loop of its packets.
///
/// RTP packets with chosen SSRC identifiers can take the places of all sources that are not
/// senders. New senders then get no place until no RTP packet has come from those identifiers
/// for as long as it takes a sender to time out.
///
/// The participant does count a source without a place among the members: "any algorithm
/// considered SHOULD NOT substantially underestimate the group size" (RFC 3550 §6.2.1). If it
/// sends RTP packets, it also counts as a sender, from the first packet on. The participant
/// counts up to 192 of these sources one by one. If there are more, it estimates their number,
/// and that of the senders among them, from a sample.
///
/// While members neither join nor leave, the estimate of the members is usually within a quarter
/// of the right number. That of the senders is less precise, the more so the fewer of the
/// members are senders. With 100 senders in a session of 1,000 members, it is usually between
/// half of the right number and one and a half times that number.
///
/// Both can be less than half of the right number when many participants vanish without a BYE
/// packet: for a short time, or for longer if many RTCP packets are lost.
///
/// About two hundred packets with chosen SSRC identifiers can make the estimate so high that
/// the participant practically stops transmitting RTCP packets. Fewer RTP packets with chosen
/// SSRC identifiers are enough to make a participant that is a sender transmit less often, for
/// as long as it takes a sender to time out.
///
/// Once a source was without a place, the BYE packet waits when the participant
/// [leaves](Self::leave).
///
/// The sample takes about 2.4 kilobytes, whatever `N` is.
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
    /// Whether a source was ever left out of the member table, or removed from it for another
    /// one, because it was full. The session may then have more members than
    /// [`member_count`](Self::member_count) says, also once the table has room again: an
    /// estimate can be too low.
    source_left_out: bool,
    /// The members that do not fit in `members`. Only their number and that of the senders among
    /// them are known.
    untabled: UntabledMembers,
    /// The target RTCP bandwidth.
    rtcp_bw: RtcpBandwidth,
    /// The octets of the lower-layer headers of a packet.
    lower_layer_header_size: u16,
    /// The random numbers not used yet. A free place is never before a number.
    random: [Option<u32>; 2],
    /// The CNAME of the participant: the first `cname_len` octets.
    cname: [u8; SdesItem::MAX_TEXT_LEN],
    cname_len: usize,
    /// The time of the last input that was not ignored.
    tc: Instant,
    /// The number of reception report blocks sent. It numbers the entries of the member
    /// table ([`Entry::waiting_since`]), and every second block is for a source with losses.
    // Not 32 bits, which can wrap around: a source that waited since before that would be
    // behind all others.
    blocks_sent: u64,
    /// The length of the buffer that the last [`Participant::poll_transmit`] without an
    /// error got, whether it wrote a packet or not. `None` if there was no such call yet.
    last_buf_len: Option<usize>,
    /// The source transport addresses of the RTP packets that had the SSRC identifier
    /// of this participant.
    ///
    /// The RTCP packets have a list of their own: "two source transport addresses MUST
    /// be kept to separately track conflicting RTP and RTCP packets"
    /// (RFC 3550 §8.2).
    conflicting_rtp_addresses: ConflictingAddresses,
    /// The source transport addresses of the RTCP packets with an element that had the
    /// SSRC identifier of this participant.
    conflicting_rtcp_addresses: ConflictingAddresses,
    /// A time, and the wallclock time then, as an NTP timestamp.
    wallclock: (Instant, ntp::Timestamp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The participant takes part in the session.
    Joined(Joined),
    /// The SSRC identifier of the participant collided with that of another source,
    /// and the participant waits for a new one (RFC 3550 §8.2).
    AwaitingSsrc(AwaitingSsrc),
    /// The participant is leaving the session, and its BYE packet is still to be
    /// transmitted (RFC 3550 §6.3.7).
    Leaving(Leaving),
    /// The participant has left the session.
    Left,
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
    /// Whether the participant is a sender (RFC 3550 §6.3.8).
    we_sent: bool,
    /// The last RTP data packet sent with `ssrc`, or `None` if there is none.
    last_data: Option<LastData>,
    /// The number of RTP data packets sent with `ssrc`, modulo 2^32.
    packet_count: u32,
    /// The number of payload octets sent in them, modulo 2^32.
    octet_count: u32,
}

/// The last RTP data packet that the participant sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LastData {
    /// When it was sent.
    sent: Instant,
    /// Its RTP timestamp.
    timestamp: rtp::Timestamp,
    /// The time that corresponds to `timestamp`.
    sampling_instant: Instant,
    /// The clock rate of `timestamp`.
    clock_rate: ClockRate,
    /// The number of reports issued since it was sent.
    reports: u32,
}

/// A participant whose SSRC identifier collided with that of another source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AwaitingSsrc {
    /// The participant as it was when its SSRC identifier collided, kept up to date
    /// since. Its `ssrc` is that identifier.
    joined: Joined,
    /// Whether the BYE packet for that identifier is to be transmitted.
    goodbye_pending: bool,
    /// The new SSRC identifier, once there is one.
    ///
    /// The participant takes it only after the BYE packet is transmitted: the caller
    /// may pass it first, and the BYE packet must not be lost then.
    new_ssrc: Option<SsrcIdentifier>,
    /// Whether a packet of another source had `new_ssrc` since the participant got it.
    ///
    /// The member table does not tell: it may have no entry for that source if it is full.
    new_ssrc_in_use: bool,
}

/// A participant that is leaving the session.
///
/// The other variables of RFC 3550 §6.3 are constant here: initial is true,
/// `we_sent` is false and senders is 0 (RFC 3550 §6.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Leaving {
    /// The SSRC identifier of this participant.
    ssrc: SsrcIdentifier,
    /// When the participant decided to leave.
    tp: Instant,
    /// The scheduled transmission time of the BYE packet, or `None` until it is
    /// scheduled: the calculated interval T needs a random number, and there may be
    /// none when the participant decides to leave.
    tn: Option<Instant>,
    /// The value of `members` when `tn` was last recomputed.
    pmembers: u32,
    /// The number of BYE packets received from other participants, plus one.
    members: u32,
    /// The average size of a compound RTCP packet with a BYE packet, in sixteenths
    /// of an octet.
    avg_rtcp_size: u32,
    /// Whether the BYE packet is to be transmitted.
    transmit_pending: bool,
    /// Whether `ssrc` collided with that of another source. The identifier is then
    /// that source's, and only the BYE packet still has it.
    ///
    /// The participant chooses no new identifier: the BYE packet for the old one, which
    /// a collision asks for (RFC 3550 §8.2), is to be transmitted anyway, and nothing
    /// comes after it.
    collided: bool,
    /// The last RTP data packet sent, or `None` if there is none.
    last_data: Option<LastData>,
    /// The number of RTP data packets sent, modulo 2^32.
    packet_count: u32,
    /// The number of payload octets sent in them, modulo 2^32.
    octet_count: u32,
}

impl<const N: usize, const P: usize> Participant<N, P> {
    /// Creates a participant that has received no packet.
    ///
    /// `now` is when the participant joins the session.
    ///
    /// `ssrc` is the SSRC identifier of the participant. The caller chooses it
    /// at random, so that two participants are unlikely to have the same one
    /// (RFC 3550 §8.1). If another source turns out to have it,
    /// [`poll_ssrc`](Self::poll_ssrc) asks for a new one, which
    /// [`handle_ssrc`](Self::handle_ssrc) takes.
    ///
    /// `cname` is the CNAME of the participant (RFC 3550 §6.5.1), of at most
    /// [`SdesItem::MAX_TEXT_LEN`] octets. Every compound RTCP packet that the
    /// participant sends contains it.
    ///
    /// `payload_types` are the payload types the participant understands, each
    /// with the clock rate of its RTP timestamp. If a payload type is there
    /// twice, the first one is used.
    ///
    /// `rtcp_bw` is the target RTCP bandwidth: what all the members of the session
    /// together use for RTCP packets (RFC 3550 §6.3).
    ///
    /// `lower_layer_header_size` is the number of octets that the headers of the
    /// lower-layer protocols add to each packet, such as 28 for UDP and IPv4. The
    /// average size of the RTCP packets includes them (RFC 3550 §6.3).
    ///
    /// # Errors
    ///
    /// [`rtcp::Error::SdesTextTooLong`] if `cname` has more than
    /// [`SdesItem::MAX_TEXT_LEN`] octets, which an SDES item cannot hold
    /// (RFC 3550 §6.5).
    pub fn new(
        now: Instant,
        ssrc: SsrcIdentifier,
        cname: &[u8],
        payload_types: [(PayloadType, ClockRate); P],
        rtcp_bw: RtcpBandwidth,
        lower_layer_header_size: u16,
    ) -> Result<Self, rtcp::Error> {
        let mut cname_octets = [0; SdesItem::MAX_TEXT_LEN];
        cname_octets
            .get_mut(..cname.len())
            .ok_or(rtcp::Error::SdesTextTooLong)?
            .copy_from_slice(cname);
        let avg_rtcp_size = packet_size(
            smallest_compound_packet_size(cname.len()),
            lower_layer_header_size,
        )
        .saturating_mul(AVG_RTCP_SIZE_SCALE);
        Ok(Self {
            context: Context {
                payload_types,
                members: MemberTable::new(),
                source_left_out: false,
                untabled: UntabledMembers::new(ssrc, now),
                rtcp_bw,
                lower_layer_header_size,
                random: [None; 2],
                cname: cname_octets,
                cname_len: cname.len(),
                tc: now,
                blocks_sent: 0,
                last_buf_len: None,
                conflicting_rtp_addresses: ConflictingAddresses::new(),
                conflicting_rtcp_addresses: ConflictingAddresses::new(),
                wallclock: (Instant::new(Duration::ZERO), ntp::Timestamp::new(0, 0)),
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
                we_sent: false,
                last_data: None,
                packet_count: 0,
                octet_count: 0,
            }),
        })
    }

    /// Sends an RTP data packet: returns the SSRC identifier to send it with, or `None`
    /// if no packet is to be sent.
    ///
    /// Call this before sending each RTP data packet, at `now`, and put the identifier
    /// in the [`Packet`], which the caller encodes and sends. The participant does not
    /// know of a packet that is sent without this call, and the identifier can change
    /// from one packet to the next (RFC 3550 §8.2).
    ///
    /// The participant is then a sender (RFC 3550 §6.3.8), and its next two reports are
    /// sender reports (RFC 3550 §6.4). The next report can become due earlier, so call
    /// [`poll_timeout`](Self::poll_timeout) again.
    ///
    /// `timestamp` is the RTP timestamp of the packet, `sampling_instant` is the time that
    /// corresponds to it, and `clock_rate` is its clock rate. The RTP timestamp of the
    /// sender reports, which receivers use to synchronize streams, is calculated from
    /// them (RFC 3550 §6.4.1). If the sampling instant is not known, pass `now`.
    ///
    /// Pass the same `clock_rate` every time: an RTP sender "MUST use a different SSRC for
    /// each different clock rate" (RFC 7160 §4.1). The participant does not check this. To
    /// send with another clock rate, [`leave`](Self::leave) the session, and join it again
    /// as a new participant with a new SSRC identifier. That does not follow all of
    /// RFC 7160 §4.1: the next compound RTCP packet must then also have a sender report for
    /// the clock rate before, to accelerate lip synchronization, and the one of the new
    /// participant does not.
    ///
    /// `payload_len` is the number of payload octets, "not including header or padding"
    /// (RFC 3550 §6.4.1).
    ///
    /// It is `None`, and nothing changes, if:
    ///
    /// - The participant waits for a new SSRC identifier, as
    ///   [`poll_ssrc`](Self::poll_ssrc) describes, or has still to transmit the BYE packet
    ///   for the old one: it has no identifier to send the packet with.
    /// - The participant is leaving or has left the session: it is no longer a sender
    ///   (RFC 3550 §6.3.7).
    pub fn send_rtp_packet(
        &mut self,
        now: Instant,
        timestamp: rtp::Timestamp,
        sampling_instant: Instant,
        clock_rate: ClockRate,
        payload_len: usize,
    ) -> Option<SsrcIdentifier> {
        let (state, ssrc) = match self.state {
            State::Joined(state) => state.send_rtp_packet(
                &self.context,
                now,
                timestamp,
                sampling_instant,
                clock_rate,
                payload_len,
            ),
            State::AwaitingSsrc(_) | State::Leaving(_) | State::Left => return None,
        };
        self.state = State::Joined(state);
        self.context.tc = now;
        Some(ssrc)
    }

    /// Handles one RTP packet, which [`Packet::from_bytes`] decodes from its octets.
    ///
    /// `arrival` is when the packet arrived, and `source_transport_address` is
    /// where it came from.
    ///
    /// The first RTP packet with the participant's own SSRC identifier from a source
    /// transport address is a new collision. The identifier is then that of the other
    /// source, so the packet is processed and accepted like any other (the algorithm of
    /// RFC 3550 §8.2 does not abort the processing there), and
    /// [`poll_ssrc`](Self::poll_ssrc) asks for a new identifier, unless the participant
    /// is leaving. If the packets of the participant are being looped, this happens
    /// only once for each address, as long as the participant remembers it: it
    /// remembers the last two.
    ///
    /// Every packet that is not an error below is accepted, even if its source is not
    /// yet valid, has sent a BYE packet or does not fit in the member table, and even if
    /// the packet is not counted in the reception statistics.
    ///
    /// Once the participant has left the session, it no longer keeps track of
    /// sources: every packet with a payload type that it understands is accepted, and
    /// nothing changes.
    ///
    /// # Errors
    ///
    /// The packet is to be discarded, and the participant has not processed it: the
    /// members, their validity and their reception statistics are as they were.
    ///
    /// - [`session::Error::UnknownPayloadType`] if the payload type is not one the
    ///   participant understands. "A receiver MUST ignore packets with payload types
    ///   that it does not understand" (RFC 3550 §5.1). Nothing changes.
    /// - [`session::Error::CollisionOrLoop`] if the packet indicates a collision or a
    ///   loop (RFC 3550 §8.2): its SSRC identifier or one of its CSRC identifiers was
    ///   first received in an RTP packet from another source transport address, or is the
    ///   participant's own and `source_transport_address` is already known to be
    ///   conflicting.
    ///
    /// After `CollisionOrLoop`, only what the participant records about collisions of its
    /// own identifier can have changed:
    ///
    /// - The participant remembers an address that is already known to be conflicting
    ///   anew: "mark current time in conflicting address list entry; abort processing of
    ///   data packet or control element" (RFC 3550 §8.2).
    /// - A new collision still counts if another identifier of the same packet then
    ///   indicates a collision or a loop, and [`poll_ssrc`](Self::poll_ssrc) asks for a
    ///   new identifier as above: "If a source discovers at any time that another source
    ///   is using the same SSRC identifier as its own, it MUST send an RTCP BYE packet for
    ///   the old identifier and choose another random one" (RFC 3550 §8.2).
    /// - A new identifier that the participant has not taken yet is still given up if the
    ///   packet has it, as [`poll_ssrc`](Self::poll_ssrc) describes.
    pub fn handle_rtp_packet(
        &mut self,
        arrival: Instant,
        source_transport_address: SocketAddr,
        packet: &Packet<'_>,
    ) -> Result<(), session::Error> {
        let (state, received) = match self.state {
            State::Joined(state) => state.handle_rtp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                *packet,
            ),
            State::AwaitingSsrc(state) => state.handle_rtp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                *packet,
            ),
            State::Leaving(state) => state.handle_rtp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                *packet,
            ),
            // Not an error for every packet: RFC 3550 does not say to discard the packets
            // that arrive after leaving, only those with a payload type that is not
            // understood (RFC 3550 §5.1).
            State::Left => {
                return match self.context.clock_rate(packet.payload_type) {
                    Some(_) => Ok(()),
                    None => Err(session::Error::UnknownPayloadType),
                };
            }
        };
        self.state = state;
        if received.is_ok() {
            self.context.tc = arrival;
        }
        received
    }

    /// Handles one compound RTCP packet, which [`CompoundPacket::from_bytes`] decodes
    /// from its octets.
    ///
    /// `arrival` is when the compound packet arrived, and
    /// `source_transport_address` is where it came from.
    ///
    /// An accepted compound packet can include what the participant did not process:
    ///
    /// - The packets with an unknown packet type. "An implementation SHOULD ignore
    ///   incoming RTCP packets with types unknown to it" (RFC 3550 §6.1).
    /// - The packets that are not what their packet type says: those whose
    ///   conversion to [`SenderReport`], [`ReceiverReport`], [`SourceDescription`],
    ///   [`Goodbye`] or [`ApplicationDefined`] fails. The other packets are
    ///   processed, since each "may be processed independently" (RFC 3550 §6.1).
    /// - Each element, such as an SDES chunk, that indicates a collision or a loop
    ///   (RFC 3550 §8.2): its SSRC or CSRC identifier was first received in an RTCP
    ///   packet from another source transport address, or is the participant's own and
    ///   `source_transport_address` is already known to be conflicting. The other
    ///   elements are processed. A new collision is handled as in
    ///   [`handle_rtp_packet`](Self::handle_rtp_packet); the addresses of RTP and RTCP
    ///   packets are remembered separately.
    ///
    /// Of the format of a compound packet, only the packet type of the first packet
    /// is checked, which is there "to facilitate header validation"
    /// (RFC 3550 §6.1). The other rules are for the sender: a compound packet with a
    /// single packet or without a CNAME is accepted.
    ///
    /// Once the participant has left the session, it no longer keeps track of
    /// sources: a compound packet that starts with a report is accepted, and nothing
    /// changes.
    ///
    /// # Errors
    ///
    /// [`session::Error::UnexpectedPacketType`] if the packet type of the first packet
    /// is neither that of a sender report nor that of a receiver report. Nothing changes
    /// then.
    pub fn handle_compound_rtcp_packet(
        &mut self,
        arrival: Instant,
        source_transport_address: SocketAddr,
        packet: &CompoundPacket,
    ) -> Result<(), session::Error> {
        if !matches!(
            packet.iter().next().map(|first| first.packet_type),
            Some(PacketType::SENDER_REPORT | PacketType::RECEIVER_REPORT)
        ) {
            return Err(session::Error::UnexpectedPacketType);
        }
        self.state = match self.state {
            State::Joined(state) => state.handle_compound_rtcp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                packet,
            ),
            State::AwaitingSsrc(state) => State::AwaitingSsrc(state.handle_compound_rtcp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                packet,
            )),
            State::Leaving(state) => State::Leaving(state.handle_compound_rtcp_packet(
                &mut self.context,
                arrival,
                source_transport_address,
                packet,
            )),
            State::Left => return Ok(()),
        };
        self.context.tc = arrival;
        Ok(())
    }

    /// Handles a random number, which the participant uses to randomize the RTCP
    /// transmission interval (RFC 3550 §6.3.1).
    ///
    /// `value` must be uniformly distributed over all the values of `u32`.
    ///
    /// The participant keeps up to two random numbers that it has not used yet.
    /// If it has two, `value` is discarded.
    pub fn handle_random(&mut self, value: u32) {
        match self.state {
            State::Joined(_) | State::AwaitingSsrc(_) | State::Leaving(_) => {
                if let Some(free) = self.context.random.iter_mut().find(|slot| slot.is_none()) {
                    *free = Some(value);
                }
            }
            State::Left => {}
        }
    }

    /// Handles a reading of the wallclock: at `at`, the wallclock time was `wallclock`.
    ///
    /// The NTP timestamp of the sender reports is calculated from the last reading
    /// (RFC 3550 §6.4.1). `at` may be earlier or later than the times of the other inputs.
    ///
    /// Without a reading, the NTP timestamp is the time since the epoch of [`Instant`]: "a
    /// sender MAY use that clock as a reference to calculate relative NTP timestamps"
    /// (RFC 3550 §6.4.1).
    ///
    /// Does nothing once the participant has left the session.
    ///
    /// # Leap seconds
    ///
    /// If the wallclock has leap seconds, like UTC, a sender "SHOULD NOT generate sender
    /// reports containing an originating NTP timestamp in the vicinity of a positive leap
    /// second" (RFC 7164 §5.1). The participant does not know when that is. To keep it from
    /// writing such a report:
    ///
    /// 1. Do not call [`poll_transmit`](Self::poll_transmit) from 23:59:59 UTC, the second
    ///    before the leap second, until 00:00:00 UTC, the end of the leap second. These two
    ///    seconds are the period to avoid in RFC 7164 §5. Keep passing the inputs.
    /// 2. Then pass a new reading, call [`handle_timeout`](Self::handle_timeout), and only
    ///    after that [`poll_transmit`](Self::poll_transmit). A report that has become due in
    ///    the meantime, with a BYE packet or without one, is written with the time of that
    ///    [`handle_timeout`](Self::handle_timeout).
    pub fn handle_wallclock(&mut self, at: Instant, wallclock: ntp::Timestamp) {
        match self.state {
            State::Joined(_) | State::AwaitingSsrc(_) | State::Leaving(_) => {
                self.context.wallclock = (at, wallclock);
            }
            State::Left => {}
        }
    }

    /// Handles a new SSRC identifier, for a participant whose own collided with that of
    /// another source (RFC 3550 §8.2).
    ///
    /// Call this while [`poll_ssrc`](Self::poll_ssrc) returns `true`. Choose `ssrc` at
    /// random, like the first one (RFC 3550 §8.1).
    ///
    /// The participant does not take `ssrc` if a source of the session is known to have
    /// it, which includes the identifier that collided. [`poll_ssrc`](Self::poll_ssrc)
    /// then still returns `true`: pass "another candidate" (RFC 3550 §8.2).
    ///
    /// Does nothing if the participant does not need a new SSRC identifier.
    pub fn handle_ssrc(&mut self, ssrc: SsrcIdentifier) {
        self.state = match self.state {
            State::AwaitingSsrc(state) => state.handle_ssrc(&mut self.context, ssrc),
            State::Joined(_) | State::Leaving(_) | State::Left => return,
        };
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
    ///
    /// After [`leave`](Self::leave), this schedules the BYE packet instead, and one
    /// random number is enough.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.state = match self.state {
            State::Joined(state) => State::Joined(state.handle_timeout(&mut self.context, now)),
            State::AwaitingSsrc(state) => {
                State::AwaitingSsrc(state.handle_timeout(&mut self.context, now))
            }
            State::Leaving(state) => State::Leaving(state.handle_timeout(&mut self.context, now)),
            State::Left => return,
        };
        self.context.tc = now;
    }

    /// Leaves the session (RFC 3550 §6.3.7).
    ///
    /// `now` is when the participant decides to leave. It is an argument because the
    /// interval before the BYE packet starts at "the current time" (RFC 3550 §6.3.7):
    /// counted from the last input, which may be long ago, the BYE packet would be
    /// too early.
    ///
    /// [`poll_transmit`](Self::poll_transmit) writes the BYE packet:
    ///
    /// - Right after this call, if the session has at most 50 members, including the
    ///   participant, and the member table has had room for every source so far.
    /// - After an interval, if it has more, "to avoid a flood of BYE packets when many
    ///   participants leave the system" (RFC 3550 §6.3.7), or if the member table was once
    ///   too small for a source: the participant may then have only an estimate of how many
    ///   members there are, even if that source is long gone. Until then, keep passing the
    ///   inputs as before.
    /// - Never, if the participant has sent neither an RTP data packet nor an RTCP packet
    ///   yet, or if it waits for a new SSRC identifier and has sent the BYE packet for the
    ///   old one. It has then left right after this call.
    /// - Never, if there is no RTCP bandwidth for the participant, as [`RtcpBandwidth`]
    ///   describes. But a BYE packet that is still due after a collision is written.
    ///
    /// The participant has left once [`poll_transmit`](Self::poll_transmit) returns
    /// `Ok(None)` and [`poll_timeout`](Self::poll_timeout) returns `None`.
    ///
    /// The interval is about 1 to 3 seconds. Many BYE packets from other participants make it
    /// longer, and so does an RTCP bandwidth that is very low for the size of the compound
    /// packet with the BYE packet.
    ///
    /// An application that does not want to wait can drop the participant instead: it "MAY
    /// leave the group without sending a BYE at all" (RFC 3550 §6.3.7). It stays a member for
    /// the others until it times out there.
    ///
    /// Does nothing if the participant is already leaving or has left.
    pub fn leave(&mut self, now: Instant) {
        self.state = match self.state {
            State::Joined(state) => state.leave(&mut self.context, now),
            State::AwaitingSsrc(state) => state.leave(&mut self.context, now),
            State::Leaving(_) | State::Left => return,
        };
        self.context.tc = now;
    }

    /// When to call [`handle_timeout`](Self::handle_timeout) next, or `None` if
    /// there is nothing to wait for.
    ///
    /// Until the first RTCP packet is scheduled, it is the time of joining. After
    /// [`leave`](Self::leave), until the BYE packet is scheduled, it is the time of
    /// leaving.
    ///
    /// After [`leave`](Self::leave), it is `None` while the BYE packet is waiting for
    /// [`poll_transmit`](Self::poll_transmit), and once the participant has left the
    /// session. A BYE packet after a collision of the SSRC identifier does not change it:
    /// it is still the time of the next report.
    ///
    /// Every input can change it, also to an earlier time, so call this again after
    /// each one.
    pub const fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Joined(joined) | State::AwaitingSsrc(AwaitingSsrc { joined, .. }) => {
                match joined.tn {
                    Some(tn) => Some(tn),
                    None => Some(joined.tp),
                }
            }
            State::Leaving(state) => match (state.transmit_pending, state.tn) {
                // Not `tn`, which may have passed: `handle_timeout` would change nothing
                // until the BYE packet is written, and a caller would call it in a loop.
                (true, _) => None,
                (false, Some(tn)) => Some(tn),
                (false, None) => Some(state.tp),
            },
            State::Left => None,
        }
    }

    /// Whether the participant needs a random number.
    ///
    /// While this returns `true`, pass one to
    /// [`handle_random`](Self::handle_random).
    pub fn poll_random(&self) -> bool {
        match self.state {
            State::Joined(_) | State::AwaitingSsrc(_) | State::Leaving(_) => {
                self.context.random.contains(&None)
            }
            State::Left => false,
        }
    }

    /// Whether the participant needs a new SSRC identifier, because its own collided
    /// with that of another source (RFC 3550 §8.2).
    ///
    /// While this returns `true`, pass one to [`handle_ssrc`](Self::handle_ssrc).
    /// The packets that arrive can change it to `true`, and so can
    /// [`poll_transmit`](Self::poll_transmit): it writes the BYE packet for the old
    /// identifier, and another source may have started to use the new one before that.
    pub const fn poll_ssrc(&self) -> bool {
        match self.state {
            State::AwaitingSsrc(state) => state.new_ssrc.is_none(),
            State::Joined(_) | State::Leaving(_) | State::Left => false,
        }
    }

    /// Writes the compound RTCP packet that is to be transmitted to the start of
    /// `buf`, and returns its length, or `Ok(None)` if there is nothing to
    /// transmit.
    ///
    /// Call this right after [`handle_timeout`](Self::handle_timeout) and
    /// [`leave`](Self::leave), which determine whether a packet is to be transmitted,
    /// and also after a packet that made [`poll_ssrc`](Self::poll_ssrc) return `true`
    /// and after [`handle_ssrc`](Self::handle_ssrc).
    /// There is no argument for the time of transmission: it is that of the last
    /// input, not counting packets that were ignored or were an error.
    /// [`handle_wallclock`](Self::handle_wallclock) says when to wait because of a leap
    /// second.
    ///
    /// The compound packet is a report, more receiver reports if there are more than 31
    /// reception report blocks, and an SDES packet with the CNAME of the
    /// participant (RFC 3550 §6.1). The report is a sender report if the participant has
    /// sent an RTP data packet since the last report or the one before it, and a receiver
    /// report if not (RFC 3550 §6.4). It has a reception report block for each source from
    /// which RTP data packets were received since the last report about it. The blocks
    /// that do not fit in `buf` are left for the next compound packets.
    ///
    /// # Which sources are reported first
    ///
    /// If not all blocks fit, they are alternately about:
    ///
    /// - the source that waits longest since the last block about it, or since it appeared,
    ///   "so that all sources are reported" (RFC 3550 §6.4)
    /// - the source with the highest fraction lost since the last block about it, because
    ///   "priority SHOULD be given to reports on sources that have high packet loss rates"
    ///   (RFC 8083 §4.3). Without losses, it is again the one that waits longest.
    ///
    /// So a source is reported after at most 2`N`/k compound packets, rounded up, if `buf`
    /// always has room for k blocks, whatever the number of sources with losses is. If `buf`
    /// has no room for any block, no source is reported.
    ///
    /// RFC 8083 does not define how much priority that is: one half of the blocks is a choice of
    /// this crate. Any loss counts, but the fraction lost is in 1/256, rounded down, so a
    /// smaller one is no loss.
    ///
    /// # The length of `buf`
    ///
    /// Make `buf` as long as the largest packet that the network path takes, without the
    /// headers of the lower layers, and not longer. Its length is the only limit for the
    /// compound packet: with 128 sources and room for all, the packet has more than 3,000
    /// octets. The network then splits it into fragments, or drops it. The participant does
    /// not know the path, and has no default for this length.
    ///
    /// Pass the same length each time, also when there is nothing to transmit. From the last
    /// one, [`leave`](Self::leave) estimates the size of the compound packet with the BYE
    /// packet, which the wait before it depends on. If the packet is then written to a longer
    /// `buf`, the wait can be too short.
    ///
    /// # The BYE packet
    ///
    /// After [`leave`](Self::leave), the compound packet also has a BYE packet with
    /// the SSRC identifier of the participant at its end, which takes 8 octets of
    /// `buf`. It is the last one: the participant has left the session once it is
    /// written, and the blocks that do not fit are not sent.
    ///
    /// After a collision of the SSRC identifier of the participant (RFC 3550 §8.2), the
    /// compound packet also has a BYE packet at its end, and all of it is with the old
    /// identifier. It is there only if the participant has sent an RTP data packet or an
    /// RTCP packet before, and the bandwidths for senders and for receivers are not both
    /// zero. Nothing else is written until the participant has a new identifier: a report that
    /// becomes due is written after [`handle_ssrc`](Self::handle_ssrc).
    ///
    /// # Errors
    ///
    /// [`rtcp::Error::BufferTooSmall`] if `buf` is too short for the report without
    /// blocks, the SDES packet and, after [`leave`](Self::leave) or a collision, the BYE
    /// packet. The participant does not change then: the packet is still to be
    /// transmitted.
    pub fn poll_transmit(&mut self, buf: &mut [u8]) -> Result<Option<usize>, rtcp::Error> {
        let transmitted = match self.state {
            State::Joined(state) => state
                .poll_transmit(&mut self.context, buf)?
                .map(|(state, len)| (State::Joined(state), len)),
            State::AwaitingSsrc(state) => state.poll_transmit(&mut self.context, buf)?,
            State::Leaving(state) => state
                .poll_transmit(&mut self.context, buf)?
                .map(|len| (State::Left, len)),
            State::Left => return Ok(None),
        };
        self.context.last_buf_len = Some(buf.len());
        let Some((state, len)) = transmitted else {
            return Ok(None);
        };
        self.state = state;
        Ok(Some(len))
    }
}

impl<const N: usize, const P: usize> Context<N, P> {
    /// Handles an RTP packet as the participant with the SSRC identifier `ssrc`, or
    /// `None` if the participant has none, since its own collided. Returns an error if
    /// the packet is to be ignored (RFC 3550 §5.1, §6.3.3 and §8.2), and whether `ssrc`
    /// collided with that of another source.
    fn receive_rtp_packet(
        &mut self,
        ssrc: Option<SsrcIdentifier>,
        arrival: Instant,
        from: SocketAddr,
        packet: Packet<'_>,
    ) -> (Result<(), session::Error>, bool) {
        let Some(clock_rate) = self.clock_rate(packet.payload_type) else {
            return (Err(session::Error::UnknownPayloadType), false);
        };

        // Not checking each identifier just before its entry changes: a conflicting
        // CSRC identifier aborts the processing of the whole packet (RFC 3550 §8.2),
        // so the reception statistics of the SSRC must not have advanced by then.
        let mut collided = false;
        for identifier in iter::once(packet.ssrc).chain(packet.csrc_list) {
            if !collided && ssrc == Some(identifier) {
                if !record_conflict(&mut self.conflicting_rtp_addresses, from, arrival) {
                    return (Err(session::Error::CollisionOrLoop), false);
                }
                // Not dropping the packet: after a new collision, the identifier is the
                // other source's, which gets "a new entry in the source identifier table
                // with the old SSRC plus the source transport address" (RFC 3550 §8.2).
                collided = true;
            }
            let saved = self
                .members
                .get_mut(&identifier)
                .and_then(|entry| entry.rtp_address);
            if saved.is_some_and(|saved| saved != from) {
                return (Err(session::Error::CollisionOrLoop), collided);
            }
        }

        let mut member = match self.members.get_mut(&packet.ssrc) {
            Some(entry) => entry.member,
            None => {
                self.make_room(arrival, packet.ssrc);
                Member::new(arrival)
            }
        };
        // Not used to drop the packet: RFC 3550 does not say to discard a packet that
        // is not counted, and the first ones after a sender restarts are not counted.
        let _ = member.handle_data(
            arrival,
            packet.sequence_number,
            packet.timestamp,
            clock_rate,
        );
        self.store(arrival, packet.ssrc, from, member);

        // Not for every packet: only "each CSRC in a validated RTP packet" is
        // processed (RFC 3550 §6.3.3).
        if member.is_valid() {
            for (index, csrc) in packet.csrc_list.iter().enumerate() {
                // Not processing a repeated identifier again: a second appearance makes a
                // member valid only if it is in another packet (RFC 3550 §6.2.1).
                if packet.csrc_list.iter().position(|first| first == csrc) != Some(index) {
                    continue;
                }
                let member = match self.members.get_mut(&csrc) {
                    Some(entry) => {
                        let mut member = entry.member;
                        member.handle_csrc(arrival);
                        member
                    }
                    None => Member::new(arrival),
                };
                self.store(arrival, csrc, from, member);
            }
        }
        (Ok(()), collided)
    }

    /// Handles the packets of a compound RTCP packet as the participant with the SSRC
    /// identifier `ssrc`, or `None` if the participant has none, since its own collided
    /// (RFC 3550 §6.1, §6.3.3, §6.3.4 and §8.2). Returns whether `ssrc` collided with
    /// that of another source.
    fn receive_compound_rtcp_packet(
        &mut self,
        ssrc: Option<SsrcIdentifier>,
        arrival: Instant,
        from: SocketAddr,
        compound: &CompoundPacket,
    ) -> bool {
        let mut own = ssrc;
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
                        self.receive_element(&mut own, arrival, from, report.ssrc, |member| {
                            member.handle_sender_report(arrival, report.sender_info.ntp_timestamp);
                        });
                    }
                }
                PacketType::RECEIVER_REPORT => {
                    if let Ok(report) = ReceiverReport::try_from(packet) {
                        self.receive_element(&mut own, arrival, from, report.ssrc, |member| {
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
                            self.receive_element(&mut own, arrival, from, chunk.ssrc, |member| {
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
                            // Not skipping the identifier of this participant, which has no
                            // entry: "each SSRC or CSRC identifier received in an RTP or RTCP
                            // packet is looked up" (RFC 3550 §8.2), so it is a collision.
                            if own != Some(identifier)
                                && self.members.get_mut(&identifier).is_none()
                            {
                                self.untabled.remove(identifier, arrival);
                                continue;
                            }
                            self.receive_element(&mut own, arrival, from, identifier, |member| {
                                member.handle_bye(arrival);
                            });
                        }
                    }
                }
                PacketType::APPLICATION_DEFINED => {
                    if let Ok(app) = ApplicationDefined::try_from(packet) {
                        self.receive_element(&mut own, arrival, from, app.ssrc, |member| {
                            member.handle_app(arrival);
                        });
                    }
                }
                _ => {}
            }
        }
        ssrc.is_some() && own.is_none()
    }

    /// Handles one element of a compound RTCP packet, as the participant with the
    /// SSRC identifier `own`: calls `input` with the member that has `identifier`,
    /// creating its entry if there is none (RFC 3550 §6.3.3).
    ///
    /// Does nothing if the element indicates a collision or a loop, except for a new
    /// collision with `own`: sets `own` to `None` then, and handles the element as one
    /// of the other source.
    fn receive_element(
        &mut self,
        own: &mut Option<SsrcIdentifier>,
        arrival: Instant,
        from: SocketAddr,
        identifier: SsrcIdentifier,
        input: impl FnOnce(&mut Member),
    ) {
        if *own == Some(identifier) {
            if !record_conflict(&mut self.conflicting_rtcp_addresses, from, arrival) {
                return;
            }
            *own = None;
        }
        if let Some(entry) = self.members.get_mut(&identifier) {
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
            waiting_since: self.blocks_sent,
        };
        self.insert(arrival, identifier, entry);
    }

    /// Removes the members that have timed out at `now` (RFC 3550 §6.3.5).
    ///
    /// `sender_timeout` is how long a member stays a sender after its last RTP
    /// packet, or `None` if no sender is to time out. `we_sent` is whether this
    /// participant is a sender. `avg_rtcp_size` is in sixteenths of an octet.
    fn time_out_members(
        &mut self,
        now: Instant,
        sender_timeout: Option<Duration>,
        we_sent: bool,
        avg_rtcp_size: u32,
    ) {
        // Not before a packet is scheduled: there is no interval T yet, and a timeout
        // of zero would remove every sender.
        if let Some(timeout) = sender_timeout {
            self.time_out_senders(now, timeout);
        }

        // Not the shorter minimum of a participant that has sent no RTCP packet: "the
        // fixed minimum SHOULD be used when calculating the participant timeout
        // interval" (RFC 3550 §6.2).
        //
        // Not `we_sent` for the interval of a sender: it is "Td for a receiver, that is,
        // with we_sent false" (RFC 3550 §6.3.5). The participant still counts as one of
        // the senders.
        let interval = deterministic_calculated_interval(
            self.member_count(),
            self.sender_count().saturating_add(u32::from(we_sent)),
            self.rtcp_bw,
            false,
            avg_rtcp_size / AVG_RTCP_SIZE_SCALE,
            false,
        );
        let timeout = interval.saturating_mul(TIMEOUT_MULTIPLIER);
        self.members
            .retain(|_, entry| !entry.member.is_timed_out(now, timeout));
        self.untabled.time_out(now, interval, timeout);
    }

    /// The members that have sent no RTP packet for longer than `timeout` are no senders any
    /// more (RFC 3550 §6.3.5).
    fn time_out_senders(&mut self, now: Instant, timeout: Duration) {
        self.members.retain(|_, entry| {
            entry.member.handle_sender_timeout(now, timeout);
            true
        });
        self.untabled.time_out_senders(now, timeout);
    }

    /// The clock rate of `payload_type`, or `None` if the participant does not
    /// understand it.
    fn clock_rate(&self, payload_type: PayloadType) -> Option<ClockRate> {
        self.payload_types
            .iter()
            .find(|(understood, _)| *understood == payload_type)
            .map(|&(_, clock_rate)| clock_rate)
    }

    /// Stores `member` in the member table, with `from` as the source transport
    /// address of its RTP packets.
    fn store(
        &mut self,
        arrival: Instant,
        identifier: SsrcIdentifier,
        from: SocketAddr,
        member: Member,
    ) {
        if let Some(entry) = self.members.get_mut(&identifier) {
            entry.rtp_address = Some(from);
            entry.member = member;
            return;
        }
        let entry = Entry {
            rtp_address: Some(from),
            rtcp_address: None,
            member,
            waiting_since: self.blocks_sent,
        };
        self.insert(arrival, identifier, entry);
    }

    /// Removes an entry from the member table for the source `incoming`, if the table is full
    /// and [`Member::replacement_order`] allows it. Its source still counts if it did.
    ///
    /// Of two entries alike, it removes that of the source not heard for longer.
    fn make_room(&mut self, arrival: Instant, incoming: SsrcIdentifier) {
        if !self.members.is_full() {
            return;
        }
        let removed = self
            .members
            .iter()
            .filter_map(|(ssrc, Entry { member, .. })| {
                let order = (member.replacement_order()?, member.last_heard());
                Some((order, *ssrc, member))
            })
            .min_by_key(|(order, ..)| *order);
        let Some((_, ssrc, member)) = removed else {
            return;
        };
        if member.is_valid() {
            // Not only when `incoming` is inserted: a full sample would have no room for both.
            self.untabled.remove(incoming, arrival);
            // Not the time now: the source would time out later than in the table.
            self.untabled
                .add(ssrc, member.last_heard(), member.last_data());
        }
        self.members.retain(|identifier, _| *identifier != ssrc);
        self.source_left_out = true;
    }

    /// Inserts `entry` into the member table, or only counts its source if there is no room.
    fn insert(&mut self, arrival: Instant, identifier: SsrcIdentifier, entry: Entry) {
        match self.members.insert(identifier, entry) {
            Ok(None) => self.untabled.remove(identifier, arrival),
            Ok(Some(_)) => {}
            // Not only a valid source, also as a sender: an RTP packet cannot be validated without
            // an entry for its source, and the group size MAY be overestimated
            // (RFC 3550 §6.2.1).
            Err((_, entry)) => {
                self.source_left_out = true;
                self.untabled
                    .hear(identifier, arrival, entry.member.last_data());
            }
        }
    }

    /// The number of members, including this participant. It is an estimate if the member table
    /// has been full.
    fn member_count(&self) -> u32 {
        self.count(Member::is_valid)
            .saturating_add(self.untabled.count())
            .saturating_add(1)
    }

    /// The number of senders, not including this participant. It is an estimate if the member
    /// table has been full.
    fn sender_count(&self) -> u32 {
        self.count(Member::is_sender)
            .saturating_add(self.untabled.sender_count())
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

    /// The CNAME of the participant.
    fn cname(&self) -> &[u8] {
        self.cname.get(..self.cname_len).unwrap_or(&[])
    }

    /// Writes a report, additional receiver reports and an SDES packet with the CNAME of the
    /// participant, whose SSRC identifier is `ssrc`, to the start of `buf`, and returns their
    /// length. The first report is a sender report with `sender_info`, or a receiver report if
    /// that is `None`.
    ///
    /// The reports have the reception report blocks that fit in `buf`, and the next reporting
    /// interval of their sources starts (RFC 3550 §6.4). After an error, nothing has changed.
    fn encode_report(
        &mut self,
        ssrc: SsrcIdentifier,
        mut sender_info: Option<SenderInformation>,
        buf: &mut [u8],
    ) -> Result<usize, rtcp::Error> {
        let free = buf
            .len()
            .checked_sub(smallest_compound_packet_size(self.cname_len))
            .and_then(|free| free.checked_sub(sender_information_size(sender_info)))
            .ok_or(rtcp::Error::BufferTooSmall)?;
        // Not an error when a block does not fit: "only the subset that will fit into one
        // MTU SHOULD be included in each interval", and the subsets are "selected
        // round-robin" (RFC 3550 §6.4).
        let mut count = self.report_block_count(free);
        let mut len = 0_usize;
        for _ in 0..report_count(count) {
            let report_blocks = self.take_report_blocks(count);
            count = count.saturating_sub(report_blocks.len());
            let rest = rest_of(buf, len)?;
            let report_len = match sender_info.take() {
                Some(sender_info) => SenderReport {
                    ssrc,
                    sender_info,
                    report_blocks: &report_blocks,
                    extension: &[],
                }
                .encode_into(rest)?,
                None => ReceiverReport {
                    ssrc,
                    report_blocks: &report_blocks,
                    extension: &[],
                }
                .encode_into(rest)?,
            };
            len = len.saturating_add(report_len);
        }
        let mut chunks = SdesChunksBuf::<MAX_CNAME_CHUNK_SIZE>::new();
        chunks.push(
            ssrc,
            [SdesItem {
                item_type: SdesItemType::CANONICAL_NAME,
                text: self.cname(),
            }],
        )?;
        let description = SourceDescription { chunks: &chunks };
        Ok(len.saturating_add(description.encode_into(rest_of(buf, len)?)?))
    }

    /// Writes what [`encode_report`](Self::encode_report) writes, and a BYE packet with the
    /// SSRC identifier `ssrc` after it, to the start of `buf`, and returns their length.
    fn encode_goodbye(
        &mut self,
        ssrc: SsrcIdentifier,
        sender_info: Option<SenderInformation>,
        buf: &mut [u8],
    ) -> Result<usize, rtcp::Error> {
        // Not all of `buf` for the reports: their blocks would leave no room for the BYE
        // packet.
        let report_buf = buf
            .len()
            .checked_sub(GOODBYE_SIZE)
            .and_then(|len| buf.get_mut(..len))
            .ok_or(rtcp::Error::BufferTooSmall)?;
        let report_len = self.encode_report(ssrc, sender_info, report_buf)?;
        let mut sources = ByeSourcesBuf::new();
        sources
            .push(ssrc)
            .map_err(|_| rtcp::Error::TooManyByeSources)?;
        let goodbye = Goodbye {
            sources: &sources,
            reason: &[],
        };
        let goodbye_len = goodbye.encode_into(rest_of(buf, report_len)?)?;
        Ok(report_len.saturating_add(goodbye_len))
    }

    /// The sender information of a sender report sent at tc (RFC 3550 §6.4.1), or `None`
    /// if the report is a receiver report.
    ///
    /// `last_data` is the last RTP data packet that the participant sent, and
    /// `packet_count` and `octet_count` are the counts of all of them.
    fn sender_information(
        &self,
        last_data: Option<LastData>,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<SenderInformation> {
        // Not whether `we_sent` is true: its timeout is twice the interval that is
        // running, which can be longer or shorter than the last two. "The SR is issued if
        // a site has sent any data packets during the interval since issuing the last
        // report or the previous one, otherwise the RR is issued" (RFC 3550 §6.4).
        let last = last_data.filter(|last| last.reports < SENDER_REPORTS_AFTER_DATA)?;
        let tc = self.tc;
        let (at, wallclock) = self.wallclock;
        // Not assuming that the reading and the sampling instant are before tc: either can
        // be later. Both timestamps wrap around, so going back is adding the rest of the
        // period.
        let since_reading = if tc >= at {
            tc.saturating_duration_since(at)
        } else {
            NTP_TIMESTAMP_PERIOD.saturating_sub(at.saturating_duration_since(tc))
        };
        // Not the RTP timestamp of the last packet: it "MUST be calculated from the
        // corresponding NTP timestamp using the relationship between the RTP timestamp
        // counter and real time as maintained by periodically checking the wallclock time
        // at a sampling instant" (RFC 3550 §6.4.1).
        let ticks = if tc >= last.sampling_instant {
            last.clock_rate
                .ticks(tc.saturating_duration_since(last.sampling_instant))
        } else {
            last.clock_rate
                .ticks(last.sampling_instant.saturating_duration_since(tc))
                .wrapping_neg()
        };
        Some(SenderInformation {
            ntp_timestamp: wallclock.wrapping_add(since_reading),
            rtp_timestamp: last.timestamp.wrapping_add(ticks),
            packet_count,
            octet_count,
        })
    }

    /// Takes the reception report blocks of one report, at most `max_count` and at most as
    /// many as a report can hold, and starts the next reporting interval of their sources.
    fn take_report_blocks(
        &mut self,
        max_count: usize,
    ) -> ReportBlocksBuf<{ ReportBlocks::MAX_COUNT }> {
        let mut report_blocks = ReportBlocksBuf::new();
        while report_blocks.len() < max_count.min(ReportBlocks::MAX_COUNT) {
            let Some(block) = self.next_report_block() else {
                break;
            };
            if report_blocks.push(block).is_err() {
                break;
            }
            self.blocks_sent = self.blocks_sent.saturating_add(1);
            if let Some(entry) = self.members.get_mut(&block.ssrc) {
                entry.member.handle_report_sent();
                entry.waiting_since = self.blocks_sent;
            }
        }
        report_blocks
    }

    /// The reception report block that is to be sent next, or `None` if none is due.
    ///
    /// [`Participant::poll_transmit`] says which source it is about. The source that waits
    /// longest also comes first among equal losses, and the lowest SSRC identifier among
    /// sources that wait equally long.
    fn next_report_block(&self) -> Option<ReportBlock> {
        // Not the order of the SSRC identifiers, starting after the last reported one: new
        // sources with identifiers right after it can come before the others each time.
        //
        // Not only the sources with losses while there are any: if they are enough to fill
        // each packet, the others are never reported.
        let for_loss = self.blocks_sent % 2 == 1;
        let (ssrc, entry, statistics) = self
            .members
            .iter()
            .filter_map(|(ssrc, entry)| Some((*ssrc, entry, due_statistics(&entry.member)?)))
            .min_by_key(|(ssrc, entry, statistics)| {
                let fraction_lost = for_loss.then(|| statistics.fraction_lost());
                (Reverse(fraction_lost), entry.waiting_since, *ssrc)
            })?;
        Some(ReportBlock {
            ssrc,
            fraction_lost: statistics.fraction_lost(),
            cumulative_lost: statistics.cumulative_lost(),
            extended_highest_sequence_number: statistics.extended_highest_sequence_number(),
            interarrival_jitter: statistics.interarrival_jitter(),
            last_sr: entry.member.last_sr(),
            delay_since_last_sr: entry.member.delay_since_last_sr(self.tc),
        })
    }

    /// The number of reception report blocks that are due and fit in `free` octets after a
    /// report without blocks, when each report is full before an additional one starts.
    fn report_block_count(&self, free: usize) -> usize {
        const FULL: usize =
            ReportBlocks::MAX_COUNT * REPORT_BLOCK_SIZE + EMPTY_RECEIVER_REPORT_SIZE;
        let fitting = (free / FULL)
            .saturating_mul(ReportBlocks::MAX_COUNT)
            .saturating_add(free % FULL / REPORT_BLOCK_SIZE);
        let due = self.count(|member| due_statistics(member).is_some());
        usize::try_from(due).unwrap_or(usize::MAX).min(fitting)
    }

    /// The octets of the compound RTCP packet with the BYE packet, as
    /// [`encode_goodbye`](Self::encode_goodbye) would write it now to a buffer of the last
    /// length.
    ///
    /// It is an estimate when the participant decides to leave, which is when
    /// `avg_rtcp_size` "is set to the size of the compound BYE packet" (RFC 3550 §6.3.7):
    ///
    /// - Without a last length, or with one that is too short for any BYE packet, it has room
    ///   for all blocks. It can then be too large, which makes the wait longer.
    /// - If the buffer is longer when the packet is written, or more blocks are due because
    ///   packets arrived during the wait, it can be too small, and the wait too short.
    /// - If the buffer is shorter then, it can be too large.
    fn goodbye_compound_packet_size(&self, sender_info: Option<SenderInformation>) -> usize {
        let without_blocks = smallest_compound_packet_size(self.cname_len)
            .saturating_add(sender_information_size(sender_info))
            .saturating_add(GOODBYE_SIZE);
        let free = self
            .last_buf_len
            .and_then(|len| len.checked_sub(without_blocks))
            .unwrap_or(usize::MAX);
        let count = self.report_block_count(free);
        let additional_reports = report_count(count).saturating_sub(1);
        without_blocks
            .saturating_add(count.saturating_mul(REPORT_BLOCK_SIZE))
            .saturating_add(additional_reports.saturating_mul(EMPTY_RECEIVER_REPORT_SIZE))
    }
}

impl Joined {
    /// Sends an RTP data packet at `now`, and returns the state after it and the SSRC
    /// identifier to send it with.
    fn send_rtp_packet<const N: usize, const P: usize>(
        mut self,
        context: &Context<N, P>,
        now: Instant,
        timestamp: rtp::Timestamp,
        sampling_instant: Instant,
        clock_rate: ClockRate,
        payload_len: usize,
    ) -> (Self, SsrcIdentifier) {
        let was_sender = self.we_sent;
        self.we_sent = true;
        self.last_data = Some(LastData {
            sent: now,
            timestamp,
            sampling_instant,
            clock_rate,
            reports: 0,
        });
        self.packet_count = self.packet_count.wrapping_add(1);
        // Not saturating, neither here nor in the conversion of the length: the field of
        // the sender report has 32 bits, and only the count modulo 2^32 keeps the
        // difference between two reports right.
        self.octet_count = self
            .octet_count
            .wrapping_add(u32::try_from(payload_len & 0xffff_ffff).unwrap_or(u32::MAX));
        // Not for every packet: the algorithm "SHOULD be performed" when the participant
        // "sends an RTP packet when we_sent is false" (RFC 3550 §6.3.8). It has an effect
        // only if there are fewer members than pmembers.
        if !was_sender {
            self = self.reverse_reconsideration(context.member_count(), now);
        }
        (self, self.ssrc)
    }

    fn handle_rtp_packet<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        packet: Packet<'_>,
    ) -> (State, Result<(), session::Error>) {
        let (received, collided) =
            context.receive_rtp_packet(Some(self.ssrc), arrival, from, packet);
        (self.after_receipt(context.rtcp_bw, collided), received)
    }

    fn handle_compound_rtcp_packet<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        compound: &CompoundPacket,
    ) -> State {
        let collided =
            context.receive_compound_rtcp_packet(Some(self.ssrc), arrival, from, compound);
        self.compound_received(context, arrival, compound)
            .after_receipt(context.rtcp_bw, collided)
    }

    /// The participant once it is no longer a sender. A report that is due is dropped if
    /// there is no bandwidth for receivers.
    const fn no_longer_sender(mut self, rtcp_bw: RtcpBandwidth) -> Self {
        self.we_sent = false;
        self.transmit_pending = self.transmit_pending && rtcp_bw.has_share(false);
        self
    }

    /// Whether the participant has sent an RTP or RTCP packet (RFC 3550 §6.3.7).
    const fn has_sent_packet(self) -> bool {
        // Not `packet_count`, which wraps around to zero.
        !self.initial || self.last_data.is_some()
    }

    /// The next state after the receipt of a packet. `collided` is whether the packet
    /// showed that another source has the SSRC identifier of the participant
    /// (RFC 3550 §8.2).
    const fn after_receipt(self, rtcp_bw: RtcpBandwidth, collided: bool) -> State {
        if collided {
            State::AwaitingSsrc(AwaitingSsrc {
                joined: self,
                // Not a BYE packet from every participant: if this one has sent no RTP or
                // RTCP packet, the others do not know the old identifier as its own. For
                // the same reason, a participant that leaves then sends none
                // (RFC 3550 §6.3.7).
                //
                // Not only from a participant that is a sender now: "it MUST send an RTCP BYE
                // packet for the old identifier" (RFC 3550 §8.2), and one that was a sender
                // before is known to the others too.
                goodbye_pending: self.has_sent_packet() && !rtcp_bw.is_zero(),
                new_ssrc: None,
                new_ssrc_in_use: false,
            })
        } else {
            State::Joined(self)
        }
    }

    /// Updates the variables after the receipt of `compound` (RFC 3550 §6.3.3 and
    /// §6.3.4), whose packets `context` has processed already.
    fn compound_received<const N: usize, const P: usize>(
        mut self,
        context: &Context<N, P>,
        arrival: Instant,
        compound: &CompoundPacket,
    ) -> Self {
        self.avg_rtcp_size = updated_avg_rtcp_size(
            self.avg_rtcp_size,
            div_packet_size(
                compound,
                context.lower_layer_header_size,
                reporting_source_count(compound),
            ),
        );
        self.reverse_reconsideration(context.member_count(), arrival)
    }

    fn handle_timeout<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> Self {
        let sender_timeout = sender_timeout(self.tp, self.tn);
        context.time_out_members(now, sender_timeout, self.we_sent, self.avg_rtcp_size);
        // Not derived from the time of the packet whenever it is needed: a longer interval
        // would make the participant a sender again, but "if an RTP packet has not been
        // transmitted since time tc - 2T, the participant removes itself from the sender
        // table, decrements the sender count, and sets we_sent to false"
        // (RFC 3550 §6.3.8).
        if sender_timeout
            .zip(self.last_data)
            .is_some_and(|(timeout, last)| now.saturating_duration_since(last.sent) > timeout)
        {
            self = self.no_longer_sender(context.rtcp_bw);
        }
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
        let deterministic = state.deterministic_interval(context, members);
        let scheduled = saturating_add(state.tp, calculated_interval(deterministic, first));
        if scheduled <= now {
            state.transmit_pending = context.rtcp_bw.has_share(state.we_sent);
            // Not only if a packet is transmitted: a participant without bandwidth also has to
            // check "at least once per RTCP transmission interval" whether members time out
            // (RFC 3550 §6.3.5).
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

    /// Writes the compound RTCP packet that is to be transmitted, and returns the
    /// state after it and its length, or `None` if there is nothing to transmit.
    fn poll_transmit<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        buf: &mut [u8],
    ) -> Result<Option<(Self, usize)>, rtcp::Error> {
        if !self.transmit_pending {
            return Ok(None);
        }
        let sender_info = self.sender_information(context);
        let len = context.encode_report(self.ssrc, sender_info, buf)?;
        self.transmit_pending = false;
        Ok(Some((self.report_sent(context, len), len)))
    }

    /// The sender information of the next report, or `None` if it is a receiver report.
    fn sender_information<const N: usize, const P: usize>(
        self,
        context: &Context<N, P>,
    ) -> Option<SenderInformation> {
        context.sender_information(self.last_data, self.packet_count, self.octet_count)
    }

    /// Updates the variables after the transmission of a compound RTCP packet of
    /// `len` octets (RFC 3550 §6.3.6).
    fn report_sent<const N: usize, const P: usize>(
        mut self,
        context: &Context<N, P>,
        len: usize,
    ) -> Self {
        if let Some(last) = &mut self.last_data {
            last.reports = last.reports.saturating_add(1);
        }
        self.initial = false;
        // Not div_packet_size: the own SSRC identifier is the only one that reports in it.
        self.avg_rtcp_size = updated_avg_rtcp_size(
            self.avg_rtcp_size,
            packet_size(len, context.lower_layer_header_size),
        );
        self
    }

    /// Leaves the session at `now` (RFC 3550 §6.3.7), and returns the next state.
    fn leave<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> State {
        // Not a BYE packet from every participant: one "which never sent an RTP or RTCP
        // packet MUST NOT send a BYE packet when they leave the group"
        // (RFC 3550 §6.3.7).
        //
        // Nor from one without bandwidth: it "MAY leave the group without sending a BYE at all"
        // (RFC 3550 §6.3.7).
        if !self.has_sent_packet() || !context.rtcp_bw.has_share(self.we_sent) {
            return State::Left;
        }
        State::Leaving(self.leaving(context, now))
    }

    /// The state of the participant once it has decided at `now` to leave and has a
    /// BYE packet to transmit (RFC 3550 §6.3.7).
    fn leaving<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> Leaving {
        let sender_info = self.sender_information(context);
        let avg_rtcp_size = packet_size(
            context.goodbye_compound_packet_size(sender_info),
            context.lower_layer_header_size,
        )
        .saturating_mul(AVG_RTCP_SIZE_SCALE);
        Leaving {
            ssrc: self.ssrc,
            tp: now,
            tn: None,
            pmembers: 1,
            members: 1,
            avg_rtcp_size,
            // Not from the count alone: once sources were left out of the member table, it is an
            // estimate, which can be 50 or less in a larger session. The backoff is allowed in a smaller one
            // too: "the participant MAY choose to execute the above BYE backoff algorithm"
            // (RFC 3550 §6.3.7).
            transmit_pending: !context.source_left_out
                && context.member_count() <= MAX_MEMBERS_WITHOUT_BYE_BACKOFF,
            collided: false,
            last_data: self.last_data,
            packet_count: self.packet_count,
            octet_count: self.octet_count,
        }
        .schedule(context)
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
            let deterministic = self.deterministic_interval(context, members);
            self.tn = Some(saturating_add(
                self.tp,
                calculated_interval(deterministic, random),
            ));
            self.pmembers = members;
            context.random = [next, None];
        }
        self
    }

    /// The deterministic calculated interval Td (RFC 3550 §6.3.1).
    fn deterministic_interval<const N: usize, const P: usize>(
        self,
        context: &Context<N, P>,
        members: u32,
    ) -> Duration {
        deterministic_calculated_interval(
            members,
            context
                .sender_count()
                .saturating_add(u32::from(self.we_sent)),
            context.rtcp_bw,
            self.we_sent,
            self.avg_rtcp_size / AVG_RTCP_SIZE_SCALE,
            self.initial,
        )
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
}

impl AwaitingSsrc {
    fn handle_rtp_packet<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        packet: Packet<'_>,
    ) -> (State, Result<(), session::Error>) {
        // Not only for a packet that is accepted: one that indicates a collision of
        // other sources still shows that its identifiers are in use.
        self.new_ssrc_in_use |= context.clock_rate(packet.payload_type).is_some()
            && iter::once(packet.ssrc)
                .chain(packet.csrc_list)
                .any(|identifier| self.new_ssrc == Some(identifier));
        let (received, _) = context.receive_rtp_packet(None, arrival, from, packet);
        (State::AwaitingSsrc(self), received)
    }

    fn handle_compound_rtcp_packet<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        compound: &CompoundPacket,
    ) -> Self {
        self.new_ssrc_in_use |= self
            .new_ssrc
            .is_some_and(|ssrc| has_element_of(compound, ssrc));
        context.receive_compound_rtcp_packet(None, arrival, from, compound);
        self.joined = self.joined.compound_received(context, arrival, compound);
        self
    }

    fn handle_timeout<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> Self {
        self.joined = self.joined.handle_timeout(context, now);
        self
    }

    /// Takes `ssrc` as the new SSRC identifier unless another source has it or there is
    /// a new one already (RFC 3550 §8.2), and returns the next state.
    fn handle_ssrc<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        ssrc: SsrcIdentifier,
    ) -> State {
        // Not only looking in the member table: the old identifier has no entry there if
        // the table was full, and it is still that of the other source.
        if self.new_ssrc.is_none()
            && ssrc != self.joined.ssrc
            && context.members.get_mut(&ssrc).is_none()
        {
            self.new_ssrc = Some(ssrc);
        }
        self.rejoin(context.rtcp_bw)
    }

    /// Writes the compound RTCP packet with the BYE packet for the old SSRC identifier,
    /// and returns the state after it and its length, or `None` if it is not to be
    /// transmitted.
    fn poll_transmit<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        buf: &mut [u8],
    ) -> Result<Option<(State, usize)>, rtcp::Error> {
        // Not writing a report that is due either: there is no SSRC identifier to send it
        // with until the caller passes a new one.
        if !self.goodbye_pending {
            return Ok(None);
        }
        let sender_info = self.joined.sender_information(context);
        let len = context.encode_goodbye(self.joined.ssrc, sender_info, buf)?;
        self.joined = self.joined.report_sent(context, len);
        self.goodbye_pending = false;
        Ok(Some((self.rejoin(context.rtcp_bw), len)))
    }

    /// Leaves the session at `now` (RFC 3550 §6.3.7), and returns the next state.
    fn leave<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> State {
        // Not another BYE packet after the one for the old SSRC identifier: nothing was
        // sent with a new one, and a participant that has sent nothing MUST NOT send a
        // BYE packet (RFC 3550 §6.3.7).
        if !self.goodbye_pending {
            return State::Left;
        }
        State::Leaving(Leaving {
            collided: true,
            ..self.joined.leaving(context, now)
        })
    }

    /// The next state: the participant takes part in the session again once the BYE
    /// packet for the old SSRC identifier is not to be transmitted any more and there is
    /// a new identifier.
    ///
    /// The new identifier is given up if another source uses it: "another candidate MUST
    /// be generated" then (RFC 3550 §8.2).
    const fn rejoin(mut self, rtcp_bw: RtcpBandwidth) -> State {
        if self.goodbye_pending {
            return State::AwaitingSsrc(self);
        }
        if self.new_ssrc_in_use {
            self.new_ssrc = None;
            self.new_ssrc_in_use = false;
        }
        match self.new_ssrc {
            // Not keeping what was sent with the old identifier: "The count SHOULD be
            // reset if the sender changes its SSRC identifier" (RFC 3550 §6.4.1).
            Some(ssrc) => State::Joined(Joined {
                ssrc,
                last_data: None,
                packet_count: 0,
                octet_count: 0,
                ..self.joined.no_longer_sender(rtcp_bw)
            }),
            None => State::AwaitingSsrc(self),
        }
    }
}

impl Leaving {
    /// The SSRC identifier of the participant, or `None` if it collided and is now that
    /// of another source.
    fn own_ssrc(self) -> Option<SsrcIdentifier> {
        (!self.collided).then_some(self.ssrc)
    }

    fn handle_rtp_packet<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        packet: Packet<'_>,
    ) -> (State, Result<(), session::Error>) {
        let (received, collided) =
            context.receive_rtp_packet(self.own_ssrc(), arrival, from, packet);
        self.collided |= collided;
        (State::Leaving(self), received)
    }

    /// Counts the BYE packets in `compound` and their size (RFC 3550 §6.3.7).
    ///
    /// The size is divided by the number of sources that report (RFC 8108 §5.3.1), but by no
    /// more than the number of BYE packets. That limit is a decision of this crate. RFC 3550
    /// §6.3.7 adds one member for each BYE packet, not for each source in it, so the size that
    /// is counted for these members is never less than that of the packet. Where this differs
    /// from RFC 8108, the wait before the BYE packet is longer, not shorter.
    fn handle_compound_rtcp_packet<const N: usize, const P: usize>(
        mut self,
        context: &mut Context<N, P>,
        arrival: Instant,
        from: SocketAddr,
        compound: &CompoundPacket,
    ) -> Self {
        self.collided |=
            context.receive_compound_rtcp_packet(self.own_ssrc(), arrival, from, compound);

        // Not looking up the SSRC identifiers: every BYE packet "from another
        // participant" counts, "regardless of whether that participant exists in the
        // member table or not" (RFC 3550 §6.3.7).
        let goodbyes = compound
            .iter()
            .filter_map(|packet| Goodbye::try_from(packet).ok())
            // Not leaving out a BYE packet with only the SSRC identifier of this
            // participant, or with none, which is "valid, but useless" (RFC 3550 §6.6):
            // this participant has not sent its BYE packet yet, so each one that arrives is
            // from another participant.
            .count();
        let goodbyes = u32::try_from(goodbyes).unwrap_or(u32::MAX);
        // Not for every compound packet: "avg_rtcp_size is updated only for received BYE
        // packets" (RFC 3550 §6.3.7).
        if goodbyes > 0 {
            self.members = self.members.saturating_add(goodbyes);
            // Not by the number of sources that report alone: one BYE packet can list all of
            // them, and the wait would then be too short for the octets that were sent.
            let divisor = reporting_source_count(compound).min(goodbyes);
            self.avg_rtcp_size = updated_avg_rtcp_size(
                self.avg_rtcp_size,
                div_packet_size(compound, context.lower_layer_header_size, divisor),
            );
        }
        self
    }

    fn handle_timeout<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        now: Instant,
    ) -> Self {
        context.time_out_members(
            now,
            sender_timeout(self.tp, self.tn),
            false,
            self.avg_rtcp_size,
        );
        let mut state = self.schedule(context);

        if state.transmit_pending || state.tn.is_none_or(|tn| now < tn) {
            return state;
        }
        // Not waiting for two random numbers, unlike before leaving: there is no other
        // transmission to schedule after the BYE packet.
        let [Some(random), next] = context.random else {
            return state;
        };
        let scheduled = state.transmission_time(context, random);
        if scheduled <= now {
            state.transmit_pending = true;
        } else {
            state.tn = Some(scheduled);
        }
        state.pmembers = state.members;
        context.random = [next, None];
        state
    }

    /// Writes the compound RTCP packet with the BYE packet, and returns its length,
    /// or `None` if it is not to be transmitted yet.
    fn poll_transmit<const N: usize, const P: usize>(
        self,
        context: &mut Context<N, P>,
        buf: &mut [u8],
    ) -> Result<Option<usize>, rtcp::Error> {
        if !self.transmit_pending {
            return Ok(None);
        }
        let sender_info =
            context.sender_information(self.last_data, self.packet_count, self.octet_count);
        context
            .encode_goodbye(self.ssrc, sender_info, buf)
            .map(Some)
    }

    /// Schedules the BYE packet (RFC 3550 §6.3.7), if it is not to be transmitted
    /// already, that is not done yet and there is a random number.
    fn schedule<const N: usize, const P: usize>(mut self, context: &mut Context<N, P>) -> Self {
        if let (false, None, [Some(random), next]) =
            (self.transmit_pending, self.tn, context.random)
        {
            self.tn = Some(self.transmission_time(context, random));
            self.pmembers = self.members;
            context.random = [next, None];
        }
        self
    }

    /// tp + T, with the calculated interval T (RFC 3550 §6.3.1) for the variables that
    /// RFC 3550 §6.3.7 sets for leaving.
    fn transmission_time<const N: usize, const P: usize>(
        self,
        context: &Context<N, P>,
        random: u32,
    ) -> Instant {
        let deterministic = deterministic_calculated_interval(
            self.members,
            0,
            context.rtcp_bw,
            false,
            self.avg_rtcp_size / AVG_RTCP_SIZE_SCALE,
            true,
        );
        saturating_add(self.tp, calculated_interval(deterministic, random))
    }
}

/// Whether an element of `compound` has the SSRC or CSRC identifier `ssrc`. The report
/// blocks are not elements (RFC 3550 §8.2).
fn has_element_of(compound: &CompoundPacket, ssrc: SsrcIdentifier) -> bool {
    // Not a part of `Context::receive_compound_rtcp_packet`, which has to handle the same
    // packet types: it skips a BYE packet for an identifier without an entry, and an
    // identifier that is only watched must not get into the conflicting addresses.
    compound.iter().any(|packet| match packet.packet_type {
        PacketType::SENDER_REPORT => {
            SenderReport::try_from(packet).is_ok_and(|report| report.ssrc == ssrc)
        }
        PacketType::RECEIVER_REPORT => {
            ReceiverReport::try_from(packet).is_ok_and(|report| report.ssrc == ssrc)
        }
        PacketType::SOURCE_DESCRIPTION => SourceDescription::try_from(packet)
            .is_ok_and(|description| description.chunks.iter().any(|chunk| chunk.ssrc == ssrc)),
        PacketType::GOODBYE => Goodbye::try_from(packet)
            .is_ok_and(|goodbye| goodbye.sources.iter().any(|source| source == ssrc)),
        PacketType::APPLICATION_DEFINED => {
            ApplicationDefined::try_from(packet).is_ok_and(|app| app.ssrc == ssrc)
        }
        _ => false,
    })
}

/// Records in `list` that a conflicting packet from `from` arrived at `arrival`
/// (RFC 3550 §8.2). Returns whether the address is new in the list.
fn record_conflict(list: &mut ConflictingAddresses, from: SocketAddr, arrival: Instant) -> bool {
    match list.insert(from, arrival) {
        Ok(previous) => previous.is_none(),
        Err(_) => {
            // Not removing addresses after a time, which is a MAY: the list "should be
            // short, usually empty" (RFC 3550 §8.2), so making room when it is full is
            // enough.
            if let Some((&oldest, _)) = list.iter().min_by_key(|(_, time)| **time) {
                list.retain(|address, _| *address != oldest);
            }
            let _ = list.insert(from, arrival);
            true
        }
    }
}

/// How long a member stays a sender after its last RTP packet: 2T
/// (RFC 3550 §6.3.5), or `None` until an RTCP packet is scheduled.
fn sender_timeout(tp: Instant, tn: Option<Instant>) -> Option<Duration> {
    // Not a new calculation of T, which would use up a random number: the time
    // from tp to tn is the RTCP report interval that is running.
    tn.map(|tn| {
        tn.saturating_duration_since(tp)
            .saturating_mul(SENDER_TIMEOUT_INTERVALS)
    })
}

/// `avg_rtcp_size`, in sixteenths of an octet, after a compound RTCP packet of
/// `packet_size` octets was received (RFC 3550 §6.3.3) or transmitted
/// (RFC 3550 §6.3.6). For a packet that was received, it is the [`div_packet_size`].
const fn updated_avg_rtcp_size(avg_rtcp_size: u32, packet_size: u32) -> u32 {
    avg_rtcp_size
        .saturating_sub(avg_rtcp_size / AVG_RTCP_SIZE_SCALE)
        .saturating_add(packet_size)
}

/// The number of reports that hold `block_count` reception report blocks. There is always one:
/// a compound packet starts with a report (RFC 3550 §6.1).
fn report_count(block_count: usize) -> usize {
    block_count.div_ceil(ReportBlocks::MAX_COUNT).max(1)
}

/// The reception statistics of `member` if a reception report block about it is due.
fn due_statistics(member: &Member) -> Option<&ReceptionStatistics> {
    // Not every member with statistics: there is a block only for a source "from which this
    // receiver has received RTP data packets since the last report" (RFC 3550 §6.4).
    member
        .reception_statistics()
        .filter(|statistics| statistics.has_received_in_interval())
}

/// The part of `buf` after the first `len` octets.
fn rest_of(buf: &mut [u8], len: usize) -> Result<&mut [u8], rtcp::Error> {
    buf.get_mut(len..).ok_or(rtcp::Error::BufferTooSmall)
}

/// The octets that `sender_info` adds to a report.
fn sender_information_size(sender_info: Option<SenderInformation>) -> usize {
    sender_info.map_or(0, |_| SENDER_INFORMATION_SIZE)
}

/// The octets of the smallest compound RTCP packet that the participant sends: a
/// receiver report without report blocks, and an SDES packet with a CNAME of
/// `cname_len` octets.
///
/// It is also "the probable size of the first RTCP packet" (RFC 3550 §6.3.2),
/// before the lower-layer headers.
fn smallest_compound_packet_size(cname_len: usize) -> usize {
    EMPTY_RECEIVER_REPORT_SIZE.saturating_add(cname_description_size(cname_len))
}

/// The octets of an SDES packet whose only item is a CNAME of `cname_len` octets:
/// the header, the SSRC identifier, the item with its type and length, and one or
/// more null octets up to a 32-bit boundary (RFC 3550 §6.5).
fn cname_description_size(cname_len: usize) -> usize {
    cname_len
        .saturating_add(3)
        .div_ceil(4)
        .saturating_mul(4)
        .saturating_add(8)
}

/// The size of a compound RTCP packet of `len` octets, with the lower-layer
/// headers (RFC 3550 §6.3).
fn packet_size(len: usize, lower_layer_header_size: u16) -> u32 {
    u32::try_from(len)
        .unwrap_or(u32::MAX)
        .saturating_add(u32::from(lower_layer_header_size))
}

/// The size of a received compound RTCP packet with the lower-layer headers, divided by
/// `divisor`: in RFC 8108 §5.3.1, the [`reporting_source_count`].
///
/// Rounded up, which RFC 8108 leaves open. The average is then never smaller than that of the
/// formula, like with the other rounding in [`updated_avg_rtcp_size`]: a smaller one would make
/// the calculated interval too short.
fn div_packet_size(compound: &CompoundPacket, lower_layer_header_size: u16, divisor: u32) -> u32 {
    let size = packet_size(compound.as_bytes().len(), lower_layer_header_size);
    // Not `divisor` alone, which is zero if every report is malformed.
    size.div_ceil(divisor.max(1))
}

/// "The number of different SSRCs that are the source of SR or RR RTCP packets within the
/// compound RTCP packet" (RFC 8108 §5.3.1), but at most [`MAX_REPORTING_SOURCES`].
fn reporting_source_count(compound: &CompoundPacket) -> u32 {
    let reporting = compound
        .iter()
        .filter_map(|packet| match packet.packet_type {
            PacketType::SENDER_REPORT => Some(SenderReport::try_from(packet).ok()?.ssrc),
            PacketType::RECEIVER_REPORT => Some(ReceiverReport::try_from(packet).ok()?.ssrc),
            _ => None,
        });
    let mut sources = LinearMap::<SsrcIdentifier, (), MAX_REPORTING_SOURCES>::new();
    for ssrc in reporting {
        if sources.insert(ssrc, ()).is_err() {
            break;
        }
    }
    u32::try_from(sources.iter().count()).unwrap_or(u32::MAX)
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
    extern crate std;

    use core::net::{IpAddr, Ipv4Addr};
    use std::vec::Vec;
    use std::{format, vec};

    use super::*;
    use crate::codec::{Encode, Reader};
    use crate::ntp;
    use crate::rtcp::{
        self, ByeSources, CumulativeLost, ExtendedSequenceNumber, SenderInformation,
    };
    use crate::rtp::{CsrcList, SequenceNumber, Timestamp};

    const OWN: u32 = 100;
    const CNAME: &[u8] = b"a@b";
    const ADDRESS_A: SocketAddr = address(1);
    const ADDRESS_B: SocketAddr = address(2);
    const ADDRESS_C: SocketAddr = address(3);
    /// The host of `ADDRESS_A` with another port.
    const RTCP_ADDRESS_A: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5005);

    /// 4,000 octets per second.
    const RTCP_BW: RtcpBandwidth = RtcpBandwidth {
        senders: 8_000,
        receivers: 24_000,
    };
    /// 100 octets per second.
    const MEDIUM_RTCP_BW: RtcpBandwidth = RtcpBandwidth {
        senders: 200,
        receivers: 600,
    };
    /// 10 octets per second.
    const LOW_RTCP_BW: RtcpBandwidth = RtcpBandwidth {
        senders: 20,
        receivers: 60,
    };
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

    fn participant_with<const N: usize>(rtcp_bw: RtcpBandwidth) -> Participant<N, 1> {
        let mut participant = participant();
        participant.context.rtcp_bw = rtcp_bw;
        participant
    }

    fn joined_at<const N: usize>(now: Instant) -> Participant<N, 1> {
        Participant::new(
            now,
            SsrcIdentifier::new(OWN),
            CNAME,
            [(payload_type(96), ClockRate::new(90_000))],
            RTCP_BW,
            LOWER_LAYER_HEADER_SIZE,
        )
        .unwrap()
    }

    const fn joined<const N: usize, const P: usize>(participant: &Participant<N, P>) -> Joined {
        match participant.state {
            State::Joined(state) => Some(state),
            State::AwaitingSsrc(_) | State::Leaving(_) | State::Left => None,
        }
        .unwrap()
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

    /// Passes `packet` to the participant, and returns whether it was accepted.
    fn receive<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        from: SocketAddr,
        packet: &Packet<'_>,
    ) -> bool {
        participant
            .handle_rtp_packet(at(arrival_ms), from, packet)
            .is_ok()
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

        fn with(mut self, packet: &impl Encode<Error = rtcp::Error>) -> Self {
            let free = self.buf.get_mut(self.len..).unwrap();
            let len = packet.encode_into(free).unwrap();
            self.len = self.len.saturating_add(len);
            self
        }

        /// Appends a receiver report and an SDES packet with a CNAME, both with `ssrc`.
        fn with_report_of(self, ssrc: u32) -> Self {
            self.with(&receiver_report(ssrc)).with(&SourceDescription {
                chunks: &sdes_chunks([(ssrc, SdesItemType::CANONICAL_NAME)]),
            })
        }

        fn octets(&self) -> &[u8] {
            self.buf.get(..self.len).unwrap()
        }
    }

    /// Passes the compound packet to the participant, and returns the result.
    fn try_receive_rtcp<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        from: SocketAddr,
        compound: &CompoundBuf,
    ) -> Result<(), session::Error> {
        let compound = CompoundPacket::from_bytes(compound.octets()).unwrap();
        participant.handle_compound_rtcp_packet(at(arrival_ms), from, compound)
    }

    /// Passes the compound packet to the participant, and checks that it is accepted.
    fn receive_rtcp<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        from: SocketAddr,
        compound: &CompoundBuf,
    ) {
        assert_eq!(
            try_receive_rtcp(participant, arrival_ms, from, compound),
            Ok(())
        );
    }

    /// Passes a compound packet with only a BYE packet to the participant, and checks
    /// that it is not accepted.
    fn reject_rtcp<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
    ) {
        let compound = CompoundBuf::new().with(&goodbye(&[0, 0, 0, 1]));
        assert_eq!(
            try_receive_rtcp(participant, arrival_ms, RTCP_ADDRESS_A, &compound),
            Err(session::Error::UnexpectedPacketType)
        );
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

    const fn awaiting_ssrc<const N: usize, const P: usize>(
        participant: &Participant<N, P>,
    ) -> AwaitingSsrc {
        match participant.state {
            State::AwaitingSsrc(state) => Some(state),
            State::Joined(_) | State::Leaving(_) | State::Left => None,
        }
        .unwrap()
    }

    /// Checks that `list` has exactly these addresses and times.
    fn assert_conflicts<const C: usize>(
        list: &ConflictingAddresses,
        expected: [(SocketAddr, Instant); C],
    ) {
        assert!(
            list.iter()
                .map(|(address, time)| (*address, *time))
                .eq(expected)
        );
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
    fn a_packet_with_the_identifier_of_the_participant_is_a_collision() {
        for packet in [packet(OWN, 10), with_csrc(packet(1, 10), &[0, 0, 0, 100])] {
            let mut participant = participant::<4>();
            let before = joined(&participant);
            assert!(!participant.poll_ssrc());
            assert!(receive(&mut participant, 20, ADDRESS_A, &packet));
            assert_eq!(
                awaiting_ssrc(&participant),
                AwaitingSsrc {
                    joined: before,
                    goodbye_pending: false,
                    new_ssrc: None,
                    new_ssrc_in_use: false,
                }
            );
            assert!(participant.poll_ssrc());
            assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(None));
            assert_conflicts(
                &participant.context.conflicting_rtp_addresses,
                [(ADDRESS_A, at(20))],
            );
            assert_conflicts(&participant.context.conflicting_rtcp_addresses, []);
            let entry = entry(&mut participant, packet.ssrc.get()).unwrap();
            assert_eq!(entry.rtp_address, Some(ADDRESS_A));
        }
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
                CNAME,
                payload_types,
                RTCP_BW,
                LOWER_LAYER_HEADER_SIZE,
            )
            .unwrap();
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
            try_receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound),
            Err(session::Error::UnexpectedPacketType)
        );
        assert!(is_empty(&participant));
    }

    #[test]
    fn a_packet_that_is_not_accepted_has_the_reason() {
        let not_understood = Packet {
            payload_type: payload_type(0),
            ..packet(1, 10)
        };
        let no_report_first = [
            CompoundBuf::new()
                .with(&SourceDescription {
                    chunks: &sdes_chunks([(1, SdesItemType::CANONICAL_NAME)]),
                })
                .with(&receiver_report(1)),
            CompoundBuf::new().with(&goodbye(&[0, 0, 0, 1])),
        ];

        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        assert_eq!(
            participant.handle_rtp_packet(at(0), ADDRESS_A, &packet(1, 10)),
            Ok(())
        );
        let before = format!("{participant:?}");
        assert_eq!(
            participant.handle_rtp_packet(at(20), ADDRESS_A, &not_understood),
            Err(session::Error::UnknownPayloadType)
        );
        assert_eq!(
            participant.handle_rtp_packet(at(20), ADDRESS_B, &packet(1, 11)),
            Err(session::Error::CollisionOrLoop)
        );
        for compound in &no_report_first {
            assert_eq!(
                try_receive_rtcp(&mut participant, 20, RTCP_ADDRESS_A, compound),
                Err(session::Error::UnexpectedPacketType)
            );
        }
        assert_eq!(format!("{participant:?}"), before);

        assert_eq!(
            participant.handle_rtp_packet(at(40), ADDRESS_C, &packet(OWN, 10)),
            Ok(())
        );
        assert!(participant.poll_ssrc());
        participant.handle_ssrc(SsrcIdentifier::new(200));
        assert_eq!(
            participant.handle_rtp_packet(at(60), ADDRESS_C, &packet(200, 11)),
            Err(session::Error::CollisionOrLoop)
        );

        participant.leave(at(80));
        assert_left(&mut participant);
        assert_eq!(
            participant.handle_rtp_packet(at(100), ADDRESS_A, &not_understood),
            Err(session::Error::UnknownPayloadType)
        );
        assert_eq!(
            participant.handle_rtp_packet(at(100), ADDRESS_A, &packet(1, 12)),
            Ok(())
        );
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
        assert_eq!(validity(&mut participant, OWN), Some(true));
        assert!(participant.poll_ssrc());
        assert_conflicts(
            &participant.context.conflicting_rtcp_addresses,
            [(ADDRESS_B, at(20))],
        );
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
                avg_rtcp_size: 832,
                transmit_pending: false,
                we_sent: false,
                last_data: None,
                packet_count: 0,
                octet_count: 0,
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

    /// T for `u32::MAX` is longer than `FIRST_INTERVAL`, so nothing is transmitted then.
    #[test]
    fn an_expiration_updates_pmembers_whether_or_not_it_transmits() {
        for (random, transmits) in [(FACTOR_ONE, true), (u32::MAX, false)] {
            let mut participant = participant::<4>();
            schedule_first(&mut participant, random);
            participant.handle_random(FACTOR_ONE);
            let compound = report_with_cnames([1, 2, 3, 4]);
            receive_rtcp(&mut participant, 1_000, RTCP_ADDRESS_A, &compound);
            assert_eq!(joined(&participant).pmembers, 1);

            participant.handle_timeout(Instant::new(FIRST_INTERVAL));
            assert_eq!(joined(&participant).pmembers, 5);
            assert_eq!(joined(&participant).transmit_pending, transmits);
        }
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
        assert_eq!(joined(&participant).avg_rtcp_size, 828);

        reject_rtcp(&mut participant, 0);
        assert_eq!(joined(&participant).avg_rtcp_size, 828);
    }

    /// A receiver report and the CNAME of its source for each of `sources`, 20 octets each.
    fn aggregated_reports(sources: impl IntoIterator<Item = u32>) -> Vec<u8> {
        sources
            .into_iter()
            .flat_map(|ssrc| report_of(ssrc).octets().to_vec())
            .collect()
    }

    /// The average size, in sixteenths of an octet, of a new participant that has received
    /// `compound`. It was 832 before, of which 780 stay.
    fn average_size_after(compound: &[u8]) -> u32 {
        let mut participant = participant::<4>();
        let compound = CompoundPacket::from_bytes(compound).unwrap();
        participant
            .handle_compound_rtcp_packet(at(0), RTCP_ADDRESS_A, compound)
            .unwrap();
        joined(&participant).avg_rtcp_size
    }

    /// The size of the packet is "divided by the number of SSRCs reporting in that compound
    /// packet", which is "the number of different SSRCs that are the source of SR or RR RTCP
    /// packets within the compound RTCP packet" (RFC 8108 §5.3.1).
    ///
    /// RFC 8108 has no example, so the expected values are calculated from its formula: the
    /// average was 832 sixteenths, of which 780 stay, and the divided size is added. For the
    /// five sources, that is (100 + 28) / 5 = 25.6, rounded up.
    ///
    /// In the last packet, only source 1 reports. Source 2 is in a report block, which starts with
    /// its SSRC identifier, and sources 3 and 4 are contributing sources of source 1, a mixer.
    #[test]
    fn the_average_size_is_for_each_source_that_reports() {
        let cname = |ssrc| sdes_chunks([(ssrc, SdesItemType::CANONICAL_NAME)]);
        let mut block_about_2 = [0; REPORT_BLOCK_SIZE];
        block_about_2[3] = 2;
        let five = aggregated_reports(1..=5);
        let a_sender_and_a_receiver = sender_report(1)
            .with(&SourceDescription { chunks: &cname(1) })
            .with(&receiver_report(2))
            .with(&SourceDescription { chunks: &cname(2) });
        let more_reports_of_a_receiver = report_of(1)
            .with(&receiver_report(1))
            .with(&receiver_report(1));
        let more_reports_of_a_sender = sender_report(1)
            .with(&receiver_report(1))
            .with(&SourceDescription { chunks: &cname(1) });
        let other_identifiers = CompoundBuf::new()
            .with(&ReceiverReport {
                report_blocks: ReportBlocks::from_bytes(&block_about_2).unwrap(),
                ..receiver_report(1)
            })
            .with(&SourceDescription {
                chunks: &sdes_chunks([1, 3, 4].map(|ssrc| (ssrc, SdesItemType::CANONICAL_NAME))),
            })
            .with(&goodbye(&[0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 4]));
        for (octets, len, div_packet_size) in [
            (five.as_slice(), 100, 26),
            (a_sender_and_a_receiver.octets(), 60, 44),
            (more_reports_of_a_receiver.octets(), 36, 64),
            (more_reports_of_a_sender.octets(), 48, 76),
            (other_identifiers.octets(), 76, 104),
        ] {
            assert_eq!(octets.len(), len);
            assert_eq!(average_size_after(octets), 780 + div_packet_size);
        }
    }

    /// The limit of 92 is of this crate, not of RFC 8108. With more sources, the average is too
    /// large, not too small: (3,680 + 28) / 92 = 40.3 octets for 184 sources, instead of 20.2.
    ///
    /// 95 and 96 sources show that the limit is not 91 or 93: (1,900 + 28) / 91 = 21.2 would be
    /// rounded up to 22, and (1,920 + 28) / 93 = 20.9 to 21.
    #[test]
    fn at_most_92_sources_that_report_are_counted() {
        for (sources, div_packet_size) in [(95, 21), (96, 22), (184, 41)] {
            let octets = aggregated_reports((1_001..).take(sources));
            assert_eq!(average_size_after(&octets), 780 + div_packet_size);
        }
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

    const APPENDIX_A7_AVERAGE: &str = include_str!("../../tests/fixtures/appendix_a/average.txt");
    const APPENDIX_A7_REVERSE: &str = include_str!("../../tests/fixtures/appendix_a/reverse.txt");

    /// A number of Appendix A.7 with 12 decimals, in units of 10^-12.
    fn trillionths(number: &str) -> u128 {
        // Not an `f64`, whose arithmetic a lint denies.
        number.replace('.', "").parse().unwrap()
    }

    /// Appendix A.7 calculates in `double`. This crate keeps sixteenths of an octet, and
    /// rounds down the sixteenth of the average that an update takes away, so its
    /// average is never below that of Appendix A.7:
    ///
    /// - One update leaves the remainder of the average divided by 16, which is in units
    ///   of 1/256 octet.
    /// - The next update keeps 15/16 of the difference and adds up to 15/256 octet, so
    ///   the difference stays below 15/16 octet however many updates there are.
    #[test]
    fn average_size_agrees_with_appendix_a7() {
        const SIXTEENTH: u128 = 1_000_000_000_000 / 16;

        for line in APPENDIX_A7_AVERAGE.lines() {
            let mut items = line.split(' ');
            let first: u32 = items.next().unwrap().parse().unwrap();
            let mut average = first;
            for (index, item) in items.enumerate() {
                // Not looking at what happened to the packet: this crate has one function
                // for a packet that is sent, one that is received and a BYE packet.
                let (_, update) = item.split_once(':').unwrap();
                let (size, appendix_a7) = update.split_once('=').unwrap();
                average = updated_avg_rtcp_size(average, size.parse().unwrap());
                let difference = u128::from(average)
                    .saturating_mul(SIXTEENTH)
                    .checked_sub(trillionths(appendix_a7))
                    .unwrap();
                if index == 0 {
                    let remainder = u128::from(first % 16);
                    assert_eq!(
                        difference,
                        remainder.saturating_mul(SIXTEENTH / 16),
                        "{line}"
                    );
                }
                assert!(difference <= 15 * SIXTEENTH, "{item}: {line}");
            }
        }
        assert_eq!(APPENDIX_A7_AVERAGE.lines().count(), 1_051);
    }

    /// The variables after `reverse_reconsideration` for the first five fields of a line
    /// of `APPENDIX_A7_REVERSE`, and the time tc.
    fn reversed(line: &str) -> (Joined, Instant) {
        let mut fields = line.split(' ');
        let mut next = || fields.next().unwrap().parse().unwrap();
        let members = u32::try_from(next()).unwrap();
        let pmembers = u32::try_from(next()).unwrap();
        let tc = at_nanos(next());
        let before = Joined {
            pmembers,
            tn: Some(at_nanos(next())),
            tp: at_nanos(next()),
            ..joined(&participant::<4>())
        };
        (before.reverse_reconsideration(members, tc), tc)
    }

    /// The tolerance is 2 nanoseconds: this crate rounds down to a nanosecond once, and
    /// the `double` of Appendix A.7 has an error of about 0.1 nanoseconds at 10^6 seconds.
    ///
    /// The next test has the one difference, in tn if it is before tc.
    #[test]
    fn reverse_reconsideration_agrees_with_appendix_a7() {
        const TOLERANCE: u128 = 2_000;

        fn picos(instant: Instant) -> u128 {
            instant
                .duration_since_epoch()
                .as_nanos()
                .saturating_mul(1_000)
        }

        let mut late = 0_u32;
        for line in APPENDIX_A7_REVERSE.lines() {
            let (after, tc) = reversed(line);
            let mut fields = line.split(' ').skip(5);
            let mut next = || fields.next().unwrap();
            let tn = trillionths(next());
            let tp = trillionths(next());
            let pmembers: u32 = next().parse().unwrap();

            assert_eq!(after.pmembers, pmembers, "{line}");
            assert!(picos(after.tp).abs_diff(tp) <= TOLERANCE, "{line}");
            if after.tn == Some(tc) {
                assert!(tn < picos(tc), "{line}");
                late = late.saturating_add(1);
            } else {
                assert!(picos(after.tn.unwrap()).abs_diff(tn) <= TOLERANCE, "{line}");
            }
        }
        assert_eq!(late, 61);
        assert_eq!(APPENDIX_A7_REVERSE.lines().count(), 1_002);
    }

    /// If a BYE packet arrives after tn, tn - tc is negative. The formula of
    /// RFC 3550 §6.3.4 then has a tn before tc, as Appendix A.7 does, and this crate has
    /// tc. Both have passed already, so the timer expires at once either way. Only the
    /// time after which a sender times out, which is 2 (tn - tp) in this crate, differs.
    #[test]
    fn a_bye_packet_after_tn_differs_from_appendix_a7() {
        let line = APPENDIX_A7_REVERSE.lines().nth(1).unwrap();
        assert_eq!(
            line,
            "3 5 3000000000 2000000000 0 2.400000000000 1.200000000000 3"
        );
        let (after, tc) = reversed(line);
        assert_eq!(tc, at(3_000));
        assert_eq!(after.tn, Some(at(3_000)));
        assert_eq!(after.tp, at(1_200));
        assert_eq!(after.pmembers, 3);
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
            try_receive_rtcp(&mut participant, 20, RTCP_ADDRESS_A, &compound),
            Err(session::Error::UnexpectedPacketType)
        );
        assert_eq!(joined(&participant), before);
    }

    /// Makes a compound packet due for transmission at `now_ms`.
    const fn make_due<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        now_ms: u64,
    ) {
        match &mut participant.state {
            State::Joined(state) => state.transmit_pending = true,
            State::Leaving(state) => state.transmit_pending = true,
            State::AwaitingSsrc(_) | State::Left => {}
        }
        participant.context.tc = at(now_ms);
    }

    /// Transmits a compound packet at `now_ms`, checks everything in it but the
    /// report blocks, and returns its length and the report blocks.
    fn transmit<'a, const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        now_ms: u64,
        buf: &'a mut [u8],
    ) -> (usize, &'a ReportBlocks) {
        make_due(participant, now_ms);
        let len = participant.poll_transmit(buf).unwrap().unwrap();
        assert_eq!(participant.poll_transmit(buf), Ok(None));

        let compound = CompoundPacket::from_bytes(buf.get(..len).unwrap()).unwrap();
        let mut packets = compound.iter();
        let report = ReceiverReport::try_from(packets.next().unwrap()).unwrap();
        assert_eq!(report.ssrc, SsrcIdentifier::new(OWN));
        assert!(report.extension.is_empty());
        let description = SourceDescription::try_from(packets.next().unwrap()).unwrap();
        let mut chunks = description.chunks.iter();
        let chunk = chunks.next().unwrap();
        assert_eq!(chunk.ssrc, SsrcIdentifier::new(OWN));
        assert!(chunk.items.iter().eq([SdesItem {
            item_type: SdesItemType::CANONICAL_NAME,
            text: CNAME,
        }]));
        assert!(chunks.next().is_none());
        assert!(packets.next().is_none());
        (len, report.report_blocks)
    }

    /// Passes RTP packets of `ssrc` that all arrive at `arrival_ms`.
    fn receive_all<const N: usize, const P: usize, const C: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        ssrc: u32,
        sequence_numbers: [u16; C],
    ) {
        for sequence_number in sequence_numbers {
            let packet = packet(ssrc, sequence_number);
            assert!(receive(participant, arrival_ms, ADDRESS_A, &packet));
        }
    }

    /// A sender report of `ssrc` with the NTP timestamp `0x12345678_9abcdef0`.
    fn sender_report(ssrc: u32) -> CompoundBuf {
        CompoundBuf::new().with(&SenderReport {
            ssrc: SsrcIdentifier::new(ssrc),
            sender_info: SenderInformation {
                ntp_timestamp: ntp::Timestamp::new(0x1234_5678, 0x9abc_def0),
                rtp_timestamp: Timestamp::new(0),
                packet_count: 0,
                octet_count: 0,
            },
            report_blocks: ReportBlocks::EMPTY,
            extension: &[],
        })
    }

    fn sources(report_blocks: &ReportBlocks) -> impl Iterator<Item = u32> + '_ {
        report_blocks.iter().map(|block| block.ssrc.get())
    }

    /// The packets of the compound packet in `octets`, each with the sources of its report
    /// blocks. Checks that all packets are from `ssrc`.
    fn packets_from(ssrc: u32, octets: &[u8]) -> Vec<(PacketType, Vec<u32>)> {
        let compound = CompoundPacket::from_bytes(octets).unwrap();
        let packets = compound.iter().map(|packet| {
            assert_eq!(Reader::new(packet.body).read_u32(), Ok(ssrc));
            let reported = match packet.packet_type {
                PacketType::SENDER_REPORT => {
                    sources(SenderReport::try_from(packet).unwrap().report_blocks).collect()
                }
                PacketType::RECEIVER_REPORT => {
                    sources(ReceiverReport::try_from(packet).unwrap().report_blocks).collect()
                }
                _ => Vec::new(),
            };
            (packet.packet_type, reported)
        });
        packets.collect()
    }

    /// Passes two RTP packets of each of the sources from 1 to `count`, which makes a report
    /// block about each of them due.
    fn receive_from_sources<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        arrival_ms: u64,
        count: u32,
    ) {
        for ssrc in 1..=count {
            receive_all(participant, arrival_ms, ssrc, [10, 11]);
        }
    }

    /// The reports about the sources from 1 to `count` in a compound packet that starts with
    /// a report of the type `first`: 31 blocks in each but the last.
    fn full_reports(first: PacketType, count: u32) -> Vec<(PacketType, Vec<u32>)> {
        let sources: Vec<_> = (1..=count).collect();
        let types = iter::once(first).chain(iter::repeat(PacketType::RECEIVER_REPORT));
        let blocks = sources.chunks(31).map(<[u32]>::to_vec);
        types.zip(blocks).collect()
    }

    #[test]
    fn nothing_is_transmitted_unless_a_packet_is_due() {
        let mut participant = participant::<4>();
        let before = joined(&participant);
        assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(None));
        assert_eq!(participant.poll_transmit(&mut []), Ok(None));
        assert_eq!(joined(&participant), before);
    }

    #[test]
    fn a_report_without_reception_is_an_empty_receiver_report_and_the_cname() {
        let mut participant = participant::<4>();
        make_due(&mut participant, 0);
        let before = joined(&participant);
        assert_eq!(before.avg_rtcp_size, 832);

        let mut buf = [0xff; 24];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(24)));
        assert_eq!(
            buf,
            [
                0x80, 201, 0, 1, 0, 0, 0, 100, // RR
                0x81, 202, 0, 3, 0, 0, 0, 100, // SDES
                1, 3, b'a', b'@', b'b', 0, 0, 0,
            ]
        );
        // The average size stays the same, since the estimate was the size of this
        // packet.
        assert_eq!(
            joined(&participant),
            Joined {
                transmit_pending: false,
                initial: false,
                ..before
            }
        );
        assert_eq!(participant.poll_transmit(&mut buf), Ok(None));
    }

    #[test]
    fn a_buffer_that_is_too_short_changes_nothing() {
        let mut participant = participant::<4>();
        receive_all(&mut participant, 0, 1, [10, 11]);
        let mut buf = [0; 64];
        let (_, blocks) = transmit(&mut participant, 0, &mut buf);
        assert!(sources(blocks).eq([1]));

        receive_all(&mut participant, 20, 1, [12]);
        receive_all(&mut participant, 20, 2, [50, 51]);
        make_due(&mut participant, 40);
        let state = joined(&participant);
        let entries = [1, 2].map(|ssrc| entry(&mut participant, ssrc));
        assert_eq!(
            participant.poll_transmit(&mut [0; 23]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(joined(&participant), state);
        assert_eq!([1, 2].map(|ssrc| entry(&mut participant, ssrc)), entries);
        assert_eq!(participant.context.blocks_sent, 1);
    }

    #[test]
    fn a_report_block_covers_the_interval_since_the_last_report() {
        let mut participant = participant::<4>();
        receive_all(&mut participant, 0, 1, [10, 11, 13]);
        receive_rtcp(&mut participant, 1_000, RTCP_ADDRESS_A, &sender_report(1));
        let before = joined(&participant).avg_rtcp_size;

        let expected = ReportBlock {
            ssrc: SsrcIdentifier::new(1),
            fraction_lost: 85,
            cumulative_lost: CumulativeLost::saturating(1),
            extended_highest_sequence_number: ExtendedSequenceNumber::new(13),
            interarrival_jitter: 0,
            last_sr: ntp::CompactTimestamp::new(0x5678_9abc),
            delay_since_last_sr: ntp::CompactDuration::new(163_840),
        };
        let mut buf = [0; 128];
        let (len, blocks) = transmit(&mut participant, 3_500, &mut buf);
        assert_eq!(len, 48);
        assert!(blocks.iter().eq([expected]));
        // Using the encoded length alone would omit the lower-layer headers.
        assert_eq!(before, 836);
        assert_eq!(joined(&participant).avg_rtcp_size, 860);

        let (len, blocks) = transmit(&mut participant, 4_000, &mut buf);
        assert_eq!(len, 24);
        assert!(blocks.is_empty());

        receive_all(&mut participant, 4_500, 1, [14]);
        let (len, blocks) = transmit(&mut participant, 5_000, &mut buf);
        assert_eq!(len, 48);
        let block = blocks.iter().next().unwrap();
        assert_eq!(block.fraction_lost, 0);
        assert_eq!(block.cumulative_lost, CumulativeLost::saturating(1));
    }

    #[test]
    fn a_contributing_source_is_not_reported() {
        let mut participant = participant::<4>();
        for sequence_number in [10, 11, 12] {
            let packet = with_csrc(packet(1, sequence_number), &[0, 0, 0, 7]);
            assert!(receive(&mut participant, 0, ADDRESS_A, &packet));
        }
        assert_eq!(validity(&mut participant, 7), Some(true));
        let mut buf = [0; 128];
        let (_, blocks) = transmit(&mut participant, 20, &mut buf);
        assert!(sources(blocks).eq([1]));
    }

    #[test]
    fn sources_are_reported_round_robin() {
        let mut participant = participant::<4>();
        for ssrc in [1, 2, 3] {
            receive_all(&mut participant, 0, ssrc, [10]);
        }
        for (sequence_number, expected) in [(11, [1, 2]), (12, [3, 1]), (13, [2, 3])] {
            for ssrc in [1, 2, 3] {
                receive_all(&mut participant, 0, ssrc, [sequence_number]);
            }
            // One octet less than a third block needs.
            let mut buf = [0; 95];
            let (len, blocks) = transmit(&mut participant, 0, &mut buf);
            assert_eq!(len, 72);
            assert!(sources(blocks).eq(expected));
        }
    }

    /// Times out all senders.
    fn time_out_senders<const N: usize>(participant: &mut Participant<N, 1>) {
        let context = &mut participant.context;
        context.time_out_senders(at(u64::MAX), Duration::ZERO);
        assert_eq!(participant.context.sender_count(), 0);
    }

    /// The sources of the report blocks in the next compound packet, which has room for
    /// `count` of them.
    fn next_sources<const N: usize>(participant: &mut Participant<N, 1>, count: usize) -> Vec<u32> {
        let blocks_len = count.saturating_mul(REPORT_BLOCK_SIZE);
        let len = smallest_compound_packet_size(CNAME.len()).saturating_add(blocks_len);
        let mut buf = vec![0; len];
        let (_, blocks) = transmit(participant, 0, &mut buf);
        sources(blocks).collect()
    }

    /// Passes 16 RTP packets of `ssrc` to the participant, without the last but one if
    /// `loses`. The sequence numbers are those of the reporting interval `interval`.
    fn receive_interval<const N: usize>(
        participant: &mut Participant<N, 1>,
        ssrc: u32,
        interval: u16,
        loses: bool,
    ) {
        let first = interval.checked_mul(16).unwrap();
        for sequence_number in (first..).take(16) {
            if !loses || sequence_number % 16 != 14 {
                receive_all(participant, 0, ssrc, [sequence_number]);
            }
        }
    }

    /// "so that all sources are reported" (RFC 3550 §6.4), whatever the SSRC identifiers and
    /// the losses of sources that come and go are. With room for k blocks, a source waits for
    /// at most 2N/k compound packets. Every second source that appears sends an RTCP packet
    /// before its RTP packets. The sources before them have timed out, or only stopped sending:
    /// then the new ones take their places once the table is full.
    #[test]
    fn every_source_is_reported_while_others_are_replaced() {
        const N: usize = 16;
        let identifiers_in_order: [fn(u32) -> u32; 3] = [
            |n| 1_000 + n,
            |n| u32::MAX - n,
            |n| n.wrapping_mul(0x9e37_79b9) | 1 << 31,
        ];
        let cases = [(2, false, 2), (2, true, 2), (8, true, 2), (8, true, 1)];
        for (identifier, timed_out) in identifiers_in_order
            .into_iter()
            .flat_map(|identifier| [(identifier, true), (identifier, false)])
        {
            for (new, loses, count) in cases {
                let mut participant = participant::<N>();
                let mut waited = 0;
                let mut appeared = 0;
                for interval in 0..200 {
                    if timed_out {
                        let members = &mut participant.context.members;
                        members.retain(|ssrc, _| ssrc.get() == 500);
                    }
                    time_out_senders(&mut participant);
                    receive_interval(&mut participant, 500, interval, false);
                    for _ in 0..new {
                        let ssrc = identifier(appeared);
                        if appeared % 2 == 0 {
                            receive_rtcp(&mut participant, 0, ADDRESS_A, &report_of(ssrc));
                        }
                        receive_interval(&mut participant, ssrc, 0, loses);
                        assert!(entry(&mut participant, ssrc).is_some());
                        appeared += 1;
                    }
                    waited += 1;
                    if next_sources(&mut participant, count).contains(&500) {
                        waited = 0;
                    }
                    assert!(waited < 2 * N / count, "{new} {loses} {count} {interval}");
                }
            }
        }
    }

    /// Whatever the number of sources with losses is. With n sources, a source waits for at
    /// most 2n/k compound packets.
    #[test]
    fn all_sources_are_reported_if_some_or_all_have_losses() {
        for lossy in 0..=8 {
            for count in 1..=5 {
                let mut participant = participant::<8>();
                let mut waited = [0; 8];
                for interval in 0..100 {
                    for ssrc in 1..=8 {
                        receive_interval(&mut participant, ssrc, interval, ssrc <= lossy);
                    }
                    let reported = next_sources(&mut participant, count);
                    assert_eq!(reported.len(), count);
                    for (waited, ssrc) in waited.iter_mut().zip(1..) {
                        *waited = if reported.contains(&ssrc) {
                            0
                        } else {
                            *waited + 1
                        };
                        assert!(
                            *waited < (2 * 8_usize).div_ceil(count),
                            "{lossy} {count} {ssrc}"
                        );
                    }
                }
            }
        }
    }

    /// "priority SHOULD be given to reports on sources that have high packet loss rates"
    /// (RFC 8083 §4.3). Only the source 3 has losses. With an odd number of blocks in each
    /// packet, the next packet goes on where the last one ended.
    #[test]
    fn every_second_block_is_about_the_source_with_the_highest_loss() {
        for (count, expected) in [
            (1, [1, 3, 2, 3, 4, 3, 1, 3, 2, 3, 4, 3]),
            (3, [1, 3, 2, 3, 4, 1, 2, 3, 4, 3, 1, 2]),
        ] {
            let mut participant = participant::<4>();
            for (interval, expected) in (0..).zip(expected.chunks(count)) {
                for ssrc in 1..=4 {
                    receive_interval(&mut participant, ssrc, interval, ssrc == 3);
                }
                assert_eq!(
                    next_sources(&mut participant, count),
                    expected,
                    "{interval}"
                );
            }
        }
    }

    /// The sources 3, 4 and 5 lose the same fraction, until 5 loses more in the last interval.
    #[test]
    fn the_source_that_waits_longest_comes_first_among_equal_losses() {
        let mut participant = participant::<5>();
        for (interval, expected) in [(0, [1, 3]), (1, [2, 4]), (2, [5, 3])] {
            for ssrc in 1..=5 {
                receive_interval(&mut participant, ssrc, interval, ssrc >= 3);
            }
            assert_eq!(next_sources(&mut participant, 2), expected, "{interval}");
        }
        for ssrc in 1..=5 {
            receive_interval(&mut participant, ssrc, 3, ssrc >= 3);
        }
        receive_all(&mut participant, 0, 5, [70]);
        assert_eq!(next_sources(&mut participant, 2), [1, 5]);
    }

    /// The fraction lost is that since the last report, not since the first packet.
    #[test]
    fn a_loss_before_the_last_report_gives_no_priority() {
        let mut participant = participant::<4>();
        for ssrc in 1..=4 {
            receive_interval(&mut participant, ssrc, 0, ssrc == 3);
        }
        assert_eq!(next_sources(&mut participant, 2), [1, 3]);
        for ssrc in 1..=4 {
            receive_interval(&mut participant, ssrc, 1, false);
        }
        assert_eq!(next_sources(&mut participant, 4), [2, 4, 1, 3]);
    }

    #[test]
    fn sources_are_reported_in_the_order_of_their_identifiers() {
        let mut participant = participant::<4>();
        for ssrc in [3, 1, 2] {
            receive_all(&mut participant, 0, ssrc, [10, 11]);
        }
        let mut buf = [0; 96];
        let (_, blocks) = transmit(&mut participant, 0, &mut buf);
        assert!(sources(blocks).eq([1, 2, 3]));
    }

    #[test]
    fn a_source_that_does_not_fit_is_left_for_the_next_report() {
        let mut participant = participant::<4>();
        receive_all(&mut participant, 0, 1, [10, 11]);
        let before = entry(&mut participant, 1);
        let mut buf = [0; 47];
        let (len, blocks) = transmit(&mut participant, 0, &mut buf);
        assert_eq!(len, 24);
        assert!(blocks.is_empty());
        assert_eq!(entry(&mut participant, 1), before);

        let mut buf = [0; 48];
        let (len, blocks) = transmit(&mut participant, 20, &mut buf);
        assert_eq!(len, 48);
        assert!(sources(blocks).eq([1]));
    }

    /// "additional RR packets SHOULD follow the initial report packet" (RFC 3550 §6.1), and
    /// all of them count in `avg_rtcp_size`, which is 832 before: 16 times the estimate for the
    /// first packet, 52 octets.
    #[test]
    fn more_than_31_sources_are_reported_in_additional_receiver_reports() {
        for (sends, first, first_len) in [
            (false, PacketType::RECEIVER_REPORT, 24),
            (true, PacketType::SENDER_REPORT, 44),
        ] {
            for (count, additional) in [(31, 0), (32, 1), (62, 1), (63, 2)] {
                let mut participant = participant::<64>();
                receive_from_sources(&mut participant, 0, count);
                if sends {
                    send(&mut participant, 0, 0);
                }
                make_due(&mut participant, 0);
                let mut buf = [0; 2_048];
                let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
                assert_eq!(len, first_len + count as usize * 24 + additional * 8);

                let mut expected = full_reports(first, count);
                expected.push((PacketType::SOURCE_DESCRIPTION, Vec::new()));
                assert_eq!(packets_from(OWN, buf.get(..len).unwrap()), expected);

                let size = u32::try_from(len).unwrap() + 28;
                assert_eq!(joined(&participant).avg_rtcp_size, 832 - 52 + size);
            }
        }
    }

    /// The report blocks that fit are written, each report is full before the next one, and
    /// the next compound packet has the other sources, and no source twice. An additional report
    /// takes 8 octets, and is not written without a block.
    #[test]
    fn sources_that_do_not_fit_in_additional_reports_are_left_for_the_next_packet() {
        for (buf_len, len, reported) in [
            (767, 744, 30),
            (768, 768, 31),
            (776, 768, 31),
            (799, 768, 31),
            (800, 800, 32),
            (823, 800, 32),
            (824, 824, 33),
            (991, 968, 39),
            (992, 992, 40),
        ] {
            let mut participant = participant::<64>();
            receive_from_sources(&mut participant, 0, 40);
            let mut next = |buf_len: usize| {
                make_due(&mut participant, 0);
                let mut buf = vec![0; buf_len];
                let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
                let packets = packets_from(OWN, buf.get(..len).unwrap());
                let sources = packets.into_iter().flat_map(|(_, sources)| sources);
                (len, sources.collect::<Vec<_>>())
            };
            assert_eq!(next(buf_len), (len, (1..=reported).collect()), "{buf_len}");
            assert!(next(1_472).1.into_iter().eq(reported + 1..=40), "{buf_len}");
            assert_eq!(next(1_472), (24, Vec::new()), "{buf_len}");
        }
    }

    #[test]
    fn the_delay_since_an_old_sender_report_wraps_around() {
        let mut participant = participant::<4>();
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &sender_report(1));
        receive_all(&mut participant, 0, 1, [10, 11]);
        let mut buf = [0; 128];
        let (_, blocks) = transmit(&mut participant, 70_000_000, &mut buf);
        let block = blocks.iter().next().unwrap();
        assert_eq!(block.last_sr, ntp::CompactTimestamp::new(0x5678_9abc));
        assert_eq!(
            block.delay_since_last_sr,
            ntp::CompactDuration::new(292_552_704)
        );
    }

    #[test]
    fn a_cname_has_at_most_255_octets() {
        let with_cname = |cname: &[u8]| {
            Participant::<4, 0>::new(
                at(0),
                SsrcIdentifier::new(OWN),
                cname,
                [],
                RTCP_BW,
                LOWER_LAYER_HEADER_SIZE,
            )
        };
        assert_eq!(
            with_cname(&[b'a'; 256]).err(),
            Some(rtcp::Error::SdesTextTooLong)
        );

        let mut participant = with_cname(&[b'a'; 255]).unwrap();
        make_due(&mut participant, 0);
        let mut buf = [0; 276];
        assert_eq!(
            participant.poll_transmit(&mut [0; 275]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(276)));
        let compound = CompoundPacket::from_bytes(&buf).unwrap();
        let description = SourceDescription::try_from(compound.iter().nth(1).unwrap()).unwrap();
        let chunk = description.chunks.iter().next().unwrap();
        assert_eq!(chunk.items.iter().next().unwrap().text, [b'a'; 255]);
    }

    #[test]
    fn only_an_input_that_is_not_ignored_advances_the_time() {
        let mut participant = joined_at::<4>(at(10));
        assert_eq!(participant.context.tc, at(10));

        let not_understood = Packet {
            payload_type: payload_type(0),
            ..packet(1, 10)
        };
        assert!(!receive(&mut participant, 20, ADDRESS_A, &not_understood));
        reject_rtcp(&mut participant, 20);
        assert_eq!(participant.context.tc, at(10));

        receive_all(&mut participant, 30, 1, [10]);
        assert_eq!(participant.context.tc, at(30));
        let report = CompoundBuf::new().with(&receiver_report(1));
        receive_rtcp(&mut participant, 40, RTCP_ADDRESS_A, &report);
        assert_eq!(participant.context.tc, at(40));
        participant.handle_timeout(at(50));
        assert_eq!(participant.context.tc, at(50));
    }

    #[test]
    fn an_expiration_leads_to_a_compound_packet() {
        let mut participant = participant::<4>();
        let mut buf = [0; 128];
        participant.handle_random(FACTOR_ONE);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(at(0));
        assert_eq!(participant.poll_transmit(&mut buf), Ok(None));

        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(at_nanos(2_052_070_335));
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(24)));
        assert_eq!(participant.poll_transmit(&mut buf), Ok(None));
    }

    /// The octets of the compound packet with the BYE packet of the participant.
    const GOODBYE_OCTETS: [u8; 32] = [
        0x80, 201, 0, 1, 0, 0, 0, 100, // RR
        0x81, 202, 0, 3, 0, 0, 0, 100, // SDES
        1, 3, b'a', b'@', b'b', 0, 0, 0, //
        0x81, 203, 0, 1, 0, 0, 0, 100, // BYE
    ];

    /// T for `FACTOR_ONE` and a Td of 11 * 60 / 75 = 8.8 seconds: 11 members, compound
    /// packets of 60 octets, and 75 octets per second for receivers.
    const INTERVAL_OF_11_MEMBERS: Duration = Duration::from_nanos(7_223_287_582);

    /// When the participants of the tests below leave.
    const LEAVE: Instant = at(4_000);

    const fn leaving<const N: usize, const P: usize>(participant: &Participant<N, P>) -> Leaving {
        match participant.state {
            State::Leaving(state) => Some(state),
            State::Joined(_) | State::AwaitingSsrc(_) | State::Left => None,
        }
        .unwrap()
    }

    /// `duration` after `LEAVE`.
    fn after_leave(duration: Duration) -> Instant {
        LEAVE.checked_add(duration).unwrap()
    }

    /// A participant in a session of `members` members that has transmitted its
    /// first report and has no random number.
    fn reporting(members: u32) -> Participant<64, 1> {
        let mut participant = participant_with(MEDIUM_RTCP_BW);
        schedule_first(&mut participant, FACTOR_ONE);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));
        assert_eq!(participant.poll_transmit(&mut [0; 24]), Ok(Some(24)));

        for ssrc in 1..members {
            let compound = report_with_cnames([ssrc]);
            receive_rtcp(&mut participant, 3_000, RTCP_ADDRESS_A, &compound);
        }
        assert_eq!(participant.context.member_count(), members);
        assert_eq!(participant.context.random, [None; 2]);
        participant
    }

    /// A participant that left a session of 51 members at `LEAVE`, without a random
    /// number.
    fn backing_off() -> Participant<64, 1> {
        let mut participant = reporting(51);
        participant.leave(LEAVE);
        participant
    }

    /// A receiver report of `extension.len()` more octets than an empty one.
    fn extended_report(extension: &[u8]) -> ReceiverReport<'_> {
        ReceiverReport {
            extension,
            ..receiver_report(1)
        }
    }

    /// Checks that the participant has left and that no output is left.
    fn assert_left<const N: usize, const P: usize>(participant: &mut Participant<N, P>) {
        assert_eq!(participant.state, State::Left);
        assert_eq!(participant.poll_timeout(), None);
        assert!(!participant.poll_random());
        assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(None));
    }

    #[test]
    fn a_participant_that_has_sent_nothing_leaves_without_a_bye_packet() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        participant.leave(at(1_000));
        assert_left(&mut participant);
    }

    #[test]
    fn a_bye_packet_is_transmitted_immediately_in_a_small_session() {
        let mut participant = reporting(1);
        participant.leave(LEAVE);
        let state = leaving(&participant);
        assert!(state.transmit_pending);
        assert_eq!(state.tn, None);
        assert_eq!(participant.context.tc, LEAVE);
        assert_eq!(participant.poll_timeout(), None);

        participant.handle_random(FACTOR_ONE);
        participant.leave(at(5_000));
        assert_eq!(participant.context.tc, LEAVE);
        participant.handle_timeout(at(6_000));
        assert_eq!(leaving(&participant), state);
        assert_eq!(participant.context.random, [Some(FACTOR_ONE), None]);

        assert_eq!(
            participant.poll_transmit(&mut [0; 31]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(leaving(&participant), state);

        let mut buf = [0xff; 32];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(32)));
        assert_eq!(buf, GOODBYE_OCTETS);
        assert_left(&mut participant);
    }

    #[test]
    fn the_bye_packet_is_the_last_of_three_packets() {
        let mut participant = reporting(1);
        receive_all(&mut participant, 3_000, 1, [10, 11]);
        participant.leave(LEAVE);
        let mut buf = [0; 128];
        let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
        let compound = CompoundPacket::from_bytes(buf.get(..len).unwrap()).unwrap();
        let mut packets = compound.iter();

        let report = ReceiverReport::try_from(packets.next().unwrap()).unwrap();
        assert_eq!(report.ssrc, SsrcIdentifier::new(OWN));
        assert!(sources(report.report_blocks).eq([1]));
        let description = SourceDescription::try_from(packets.next().unwrap()).unwrap();
        let mut chunks = description.chunks.iter();
        let chunk = chunks.next().unwrap();
        assert_eq!(chunk.ssrc, SsrcIdentifier::new(OWN));
        assert!(chunk.items.iter().eq([SdesItem {
            item_type: SdesItemType::CANONICAL_NAME,
            text: CNAME,
        }]));
        assert!(chunks.next().is_none());
        let last = Goodbye::try_from(packets.next().unwrap()).unwrap();
        assert_eq!(last, goodbye(&[0, 0, 0, 100]));
        assert!(packets.next().is_none());
    }

    #[test]
    fn the_report_blocks_leave_room_for_the_bye_packet() {
        for (buf_len, len, reported) in [(55, 32, 0), (56, 56, 1), (79, 56, 1), (80, 80, 2)] {
            let mut participant = reporting(1);
            receive_all(&mut participant, 3_000, 1, [10, 11]);
            receive_all(&mut participant, 3_000, 2, [10, 11]);
            participant.leave(LEAVE);
            let mut buf = [0; 80];
            let buf = buf.get_mut(..buf_len).unwrap();
            assert_eq!(participant.poll_transmit(buf), Ok(Some(len)));
            let compound = CompoundPacket::from_bytes(buf.get(..len).unwrap()).unwrap();
            let report = ReceiverReport::try_from(compound.iter().next().unwrap()).unwrap();
            assert!(sources(report.report_blocks).eq([1, 2].into_iter().take(reported)));
            let last = Goodbye::try_from(compound.iter().last().unwrap()).unwrap();
            assert_eq!(last, goodbye(&[0, 0, 0, 100]));
        }
    }

    /// The compound packet in `octets` has report blocks about the sources from 1 to
    /// `reported`, and a BYE packet at its end.
    fn assert_goodbye_with_reports(octets: &[u8], reported: u32) {
        let mut expected = full_reports(PacketType::RECEIVER_REPORT, reported);
        expected.push((PacketType::SOURCE_DESCRIPTION, Vec::new()));
        expected.push((PacketType::GOODBYE, Vec::new()));
        assert_eq!(packets_from(OWN, octets), expected);
    }

    #[test]
    fn the_bye_packet_comes_after_the_additional_reports() {
        for (buf_len, len, reported) in [
            (775, 752, 30),
            (776, 776, 31),
            (807, 776, 31),
            (808, 808, 32),
            (1_000, 1_000, 40),
        ] {
            let mut participant = reporting(1);
            receive_from_sources(&mut participant, 3_000, 40);
            participant.leave(LEAVE);
            let mut buf = vec![0; buf_len];
            assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(len)));
            assert_goodbye_with_reports(buf.get(..len).unwrap(), reported);
            assert_left(&mut participant);
        }
    }

    /// The report with the new SSRC identifier has the sources that are left.
    #[test]
    fn the_bye_packet_after_a_collision_comes_after_the_additional_reports() {
        let mut participant = reporting(1);
        receive_from_sources(&mut participant, 3_000, 40);
        receive_rtcp(&mut participant, 3_500, ADDRESS_B, &report_of(OWN));
        let mut buf = [0; 808];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(808)));
        assert_goodbye_with_reports(&buf, 32);

        participant.handle_ssrc(SsrcIdentifier::new(200));
        make_due(&mut participant, 4_000);
        let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
        assert_eq!(
            packets_from(200, buf.get(..len).unwrap()),
            [
                (PacketType::RECEIVER_REPORT, (33..=40).collect()),
                (PacketType::SOURCE_DESCRIPTION, Vec::new()),
            ]
        );
    }

    /// The order goes on from the last report to a compound packet with a BYE packet, and after
    /// a collision to the next report.
    #[test]
    fn blocks_before_a_bye_packet_are_in_the_same_order() {
        for collides in [false, true] {
            let mut participant = reporting(1);
            for ssrc in 1..=5 {
                receive_interval(&mut participant, ssrc, 0, ssrc >= 4);
            }
            assert_eq!(next_sources(&mut participant, 1), [1]);
            if collides {
                receive_rtcp(&mut participant, 3_500, ADDRESS_B, &report_of(OWN));
            } else {
                participant.leave(LEAVE);
            }
            let mut buf = [0; 80];
            assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(80)));
            let packets = packets_from(OWN, &buf);
            assert_eq!(packets.first().unwrap().1, [4, 2]);
            assert_eq!(packets.last().unwrap().0, PacketType::GOODBYE);

            if collides {
                participant.handle_ssrc(SsrcIdentifier::new(200));
                make_due(&mut participant, 4_000);
                let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
                let packets = packets_from(200, buf.get(..len).unwrap());
                assert_eq!(packets.first().unwrap().1, [5, 3]);
            }
        }
    }

    /// 16 times the octets of the compound packet with the BYE packet, with the headers of
    /// UDP and IPv4, for which the participant waits when it leaves the session.
    fn first_average_size<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
    ) -> usize {
        participant.leave(LEAVE);
        leaving(participant).avg_rtcp_size as usize
    }

    /// The size that `avg_rtcp_size` is set to (RFC 3550 §6.3.7), if the length of the buffer
    /// does not change.
    #[test]
    fn the_first_average_size_is_that_of_the_bye_packet_in_a_buffer_of_the_last_length() {
        for sends in [false, true] {
            for count in [0, 1, 30, 31, 32, 40, 62, 63] {
                for buf_len in [
                    52, 75, 76, 795, 796, 827, 828, 852, 1_571, 1_572, 1_604, 2_048,
                ] {
                    let mut participant = reporting(1);
                    receive_from_sources(&mut participant, 3_000, count);
                    if sends {
                        send(&mut participant, 3_000, 0);
                    }
                    let mut buf = vec![0; buf_len];
                    assert_eq!(participant.poll_transmit(&mut buf), Ok(None));
                    let average = first_average_size(&mut participant);
                    make_due(&mut participant, 4_000);
                    let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
                    assert_eq!(average, (len + 28) * 16, "{sends} {count} {buf_len}");
                }
            }
        }
    }

    /// Not only as many blocks as a report can hold: the wait would be too short. The packet has
    /// 52 octets without a block, so no BYE packet fits in a buffer of 51, and that length says
    /// nothing. Neither does the length of a buffer that was an error.
    #[test]
    fn the_first_average_size_includes_all_blocks_if_no_length_is_known() {
        let size = (52 + 63 * 24 + 2 * 8 + 28) * 16;
        let sending = || {
            let mut participant = participant::<64>();
            receive_from_sources(&mut participant, 0, 63);
            send(&mut participant, 0, 0);
            participant
        };
        assert_eq!(first_average_size(&mut sending()), size);

        let mut participant = sending();
        assert_eq!(participant.poll_transmit(&mut [0; 51]), Ok(None));
        assert_eq!(first_average_size(&mut participant), size);

        let mut participant = sending();
        assert_eq!(participant.poll_transmit(&mut [0; 76]), Ok(None));
        make_due(&mut participant, 0);
        assert_eq!(
            participant.poll_transmit(&mut [0; 43]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(first_average_size(&mut participant), (76 + 28) * 16);
    }

    #[test]
    fn when_all_members_fit_only_more_than_50_delay_the_bye_packet() {
        for (members, immediate) in [(50, true), (51, false)] {
            let mut participant = reporting(members);
            participant.leave(LEAVE);
            assert_eq!(leaving(&participant).transmit_pending, immediate);
        }
    }

    /// Whether the BYE packet waits, after `input` in a session with the source 1, for which
    /// alone the member table has room.
    fn delays_the_bye_packet(input: impl FnOnce(&mut Participant<1, 1>)) -> bool {
        let mut participant = participant::<1>();
        let clock_rate = ClockRate::new(90_000);
        participant.send_rtp_packet(at(0), Timestamp::new(0), at(0), clock_rate, 2);
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
        input(&mut participant);
        participant.leave(at(100));
        !leaving(&participant).transmit_pending
    }

    #[test]
    fn an_rtp_packet_of_a_source_without_a_place_delays_the_bye_packet() {
        for (packet, delayed) in [
            (packet(1, 11), false),
            (with_csrc(packet(1, 11), &[0, 0, 0, 2]), true),
            (packet(2, 10), true),
        ] {
            assert_eq!(
                delays_the_bye_packet(|participant| {
                    assert!(receive(participant, 20, ADDRESS_A, &packet));
                }),
                delayed,
                "{packet:?}"
            );
        }
    }

    /// Compound packets that have the identifier 2 in one packet only, and whether source 2 is a
    /// member after them. A BYE packet of an unknown source makes no member.
    fn compounds_of_source_2() -> [(&'static str, CompoundBuf, bool); 5] {
        let known = || CompoundBuf::new().with(&receiver_report(1));
        let app = ApplicationDefined {
            subtype: 0,
            ssrc: SsrcIdentifier::new(2),
            name: *b"test",
            data: &[],
        };
        [
            ("SR", sender_report(2), true),
            ("RR", CompoundBuf::new().with(&receiver_report(2)), true),
            ("SDES", report_with_cnames([2]), true),
            ("APP", known().with(&app), true),
            ("BYE", known().with(&goodbye(&[0, 0, 0, 2])), false),
        ]
    }

    #[test]
    fn an_rtcp_packet_of_a_source_without_a_place_delays_the_bye_packet() {
        for (name, compound, is_member) in compounds_of_source_2() {
            assert_eq!(
                delays_the_bye_packet(|participant| {
                    receive_rtcp(participant, 20, RTCP_ADDRESS_A, &compound);
                }),
                is_member,
                "{name}"
            );
        }
    }

    /// The number of members after `input`, once and twice, in a session with the source 1, for
    /// which alone the member table has room.
    fn counted_after(input: impl Fn(&mut Participant<1, 1>)) -> [u32; 2] {
        let mut participant = participant::<1>();
        receive_all(&mut participant, 0, 1, [10, 11]);
        assert_eq!(participant.context.member_count(), 2);
        [(); 2].map(|()| {
            input(&mut participant);
            participant.context.member_count()
        })
    }

    /// One RTP packet does not make its source valid (RFC 3550 §6.2.1). Without an entry it
    /// cannot become valid, so it counts.
    #[test]
    fn a_source_of_rtp_packets_without_a_place_counts_once() {
        for packet in [
            packet(2, 10),
            with_csrc(packet(1, 12), &[0, 0, 0, 2]),
            with_csrc(packet(1, 12), &[0, 0, 0, 1, 0, 0, 0, 2]),
        ] {
            let counted = counted_after(|participant| {
                assert!(receive(participant, 20, ADDRESS_A, &packet));
            });
            assert_eq!(counted, [3, 3], "{packet:?}");
        }
    }

    #[test]
    fn a_source_of_rtcp_packets_without_a_place_counts_once() {
        for (name, compound, is_member) in compounds_of_source_2() {
            let counted = counted_after(|participant| {
                receive_rtcp(participant, 20, RTCP_ADDRESS_A, &compound);
            });
            assert_eq!(counted, [if is_member { 3 } else { 2 }; 2], "{name}");
        }
    }

    #[test]
    fn a_source_without_a_place_does_not_count_after_its_bye_packet() {
        let counted = counted_after(|participant| {
            assert!(receive(participant, 20, ADDRESS_A, &packet(2, 10)));
            assert_eq!(participant.context.member_count(), 3);
            let compound = CompoundBuf::new()
                .with(&receiver_report(1))
                .with(&goodbye(&[0, 0, 0, 2]));
            receive_rtcp(participant, 20, RTCP_ADDRESS_A, &compound);
        });
        assert_eq!(counted, [2, 2]);
    }

    /// Td is 50 * 11 / (100 * 3 / 4) = 7.33 seconds. With only the 2 members that the table
    /// tells of, it would be the minimum of 5 seconds.
    #[test]
    fn sources_without_a_place_make_the_timeout_longer() {
        let mut participant = participant_with::<1>(MEDIUM_RTCP_BW);
        for ssrc in 1..=10 {
            let compound = report_with_cnames([ssrc]);
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        }
        assert_eq!(joined(&participant).avg_rtcp_size, 805);
        for (now_ms, times_out) in [(36_666, false), (36_667, true)] {
            participant.handle_timeout(at(now_ms));
            assert_eq!(entry(&mut participant, 1).is_none(), times_out);
        }
    }

    /// Checks that source 5 gets a place, with `participant` in a session with the sources 1 to
    /// 4, which were there first. All valid sources are members, and `reported` are the senders
    /// then.
    fn assert_sender_gets_a_place(mut participant: Participant<4, 1>, reported: &[u32]) {
        assert_eq!(participant.context.member_count(), 5);
        receive_all(&mut participant, 1_000, 5, [10, 11]);
        let senders = participant.context.sender_count();
        assert_eq!(usize::try_from(senders), Ok(reported.len()));
        assert_eq!(participant.context.member_count(), 6);
        assert_eq!(next_sources(&mut participant, 4), reported);
    }

    #[test]
    fn a_sender_gets_a_place_in_a_table_full_of_receivers() {
        let mut participant = participant();
        for sources in [[1, 2], [3, 4]] {
            let compound = report_with_cnames(sources);
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        }
        assert_sender_gets_a_place(participant, &[5]);
    }

    /// The second packet makes source 1 valid, and the third one the contributing sources.
    #[test]
    fn a_sender_gets_a_place_in_a_table_full_of_contributing_sources() {
        let mut participant = participant();
        for sequence_number in 10..13 {
            let csrc = &[0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4];
            let packet = with_csrc(packet(1, sequence_number), csrc);
            assert!(receive(&mut participant, 0, ADDRESS_A, &packet));
        }
        assert_sender_gets_a_place(participant, &[1, 5]);
    }

    /// The sources 1 and 2 were senders, 3 and 4 are receivers, and 5, 6 and 11 are contributing
    /// sources, of which only 11 is valid. Of two alike, the one that comes first in the table was
    /// heard last. The kinds that come later in the order were heard first.
    ///
    /// The others keep their places: 7 is a sender, 8 has sent a single RTP packet, and 9 and 10
    /// have left.
    #[test]
    fn places_are_given_up_in_order() {
        const N: usize = 11;
        let mut participant = participant::<N>();
        receive_all(&mut participant, 1, 1, [10, 11]);
        receive_all(&mut participant, 0, 2, [10, 11]);
        time_out_senders(&mut participant);
        receive_rtcp(&mut participant, 3, RTCP_ADDRESS_A, &report_of(3));
        receive_rtcp(&mut participant, 2, RTCP_ADDRESS_A, &report_of(4));

        receive_all(&mut participant, 0, 7, [10, 11]);
        let contributing: [(u64, _, &[u8]); 4] = [
            (5, 12, &[0, 0, 0, 5]),
            (4, 13, &[0, 0, 0, 6]),
            (1, 14, &[0, 0, 0, 11]),
            (1, 15, &[0, 0, 0, 11]),
        ];
        for (arrival_ms, sequence_number, csrc) in contributing {
            let packet = with_csrc(packet(7, sequence_number), csrc);
            assert!(receive(&mut participant, arrival_ms, ADDRESS_A, &packet));
        }

        receive_all(&mut participant, 0, 8, [10]);
        for (ssrc, octets) in [(9, [0, 0, 0, 9]), (10, [0, 0, 0, 10])] {
            let compound = report_of(ssrc).with(&goodbye(&octets));
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        }
        let before = participant.context.member_count();
        assert_eq!(before, 1 + 6);

        for (ssrc, gives_up) in (20..).zip([6, 5, 11, 4, 3, 2, 1]) {
            assert!(entry(&mut participant, gives_up).is_some(), "{gives_up}");
            receive_all(&mut participant, 10, ssrc, [10]);
            assert_eq!(entry(&mut participant, gives_up), None);
            assert!(entry(&mut participant, ssrc).is_some());
        }
        assert_eq!(participant.context.member_count(), before);
        receive_all(&mut participant, 10, 30, [10]);
        assert_eq!(entry(&mut participant, 30), None);
        assert_eq!(participant.context.member_count(), before + 1);
    }

    /// Only an RTP packet of its own gives a source the place of another one.
    #[test]
    fn a_source_that_sends_no_rtp_packet_takes_no_place() {
        for (name, compound, _) in compounds_of_source_2() {
            let mut participant = participant::<1>();
            let known = report_with_cnames([1]);
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &known);
            receive_rtcp(&mut participant, 20, RTCP_ADDRESS_A, &compound);
            assert!(entry(&mut participant, 1).is_some(), "{name}");
        }

        let mut participant = participant::<2>();
        receive_all(&mut participant, 0, 1, [10, 11]);
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report_of(3));
        let packet = with_csrc(packet(1, 12), &[0, 0, 0, 2]);
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet));
        assert!(entry(&mut participant, 3).is_some());
    }

    /// The timeout is 25 seconds. The times of sources without a place are whole seconds, so
    /// those stay for up to 2 seconds longer.
    #[test]
    fn a_source_that_gave_up_its_place_counts_until_it_times_out() {
        for (heard_again, times_out) in [(None, 32), (Some(22), 49)] {
            let mut participant = participant::<1>();
            receive_rtcp(&mut participant, 5_000, RTCP_ADDRESS_A, &report_of(1));
            participant.handle_timeout(at(10_000));
            assert_eq!(participant.context.member_count(), 2);
            receive_all(&mut participant, 20_000, 2, [10, 11]);
            assert_eq!(entry(&mut participant, 1), None);
            assert_eq!(participant.context.member_count(), 3);
            for seconds in 21..=times_out {
                let now_ms = seconds * 1_000;
                if heard_again == Some(seconds) {
                    receive_rtcp(&mut participant, now_ms, RTCP_ADDRESS_A, &report_of(1));
                }
                receive_all(&mut participant, now_ms, 2, [12]);
                participant.handle_timeout(at(now_ms));
                let count = if seconds < times_out { 3 } else { 2 };
                assert_eq!(participant.context.member_count(), count, "{seconds}");
            }
        }
    }

    /// A participant in a session with the senders 1 to `senders`, of which the first one has
    /// the only place.
    fn with_senders(senders: u32) -> Participant<1, 1> {
        let mut participant = participant();
        receive_from_sources(&mut participant, 0, senders);
        assert!(entry(&mut participant, 1).is_some());
        participant
    }

    /// The numbers of members and of senders.
    fn counts<const N: usize>(participant: &Participant<N, 1>) -> (u32, u32) {
        let context = &participant.context;
        (context.member_count(), context.sender_count())
    }

    /// One RTP packet is enough, as it is to count as a member.
    #[test]
    fn a_source_of_rtp_packets_without_a_place_counts_as_a_sender() {
        let mut participant = with_senders(1);
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report_of(2));
        let packet = with_csrc(packet(1, 12), &[0, 0, 0, 3]);
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet));
        assert_eq!(counts(&participant), (4, 1));
        for sequence_number in [10, 11] {
            receive_all(&mut participant, 0, 2, [sequence_number]);
            assert_eq!(counts(&participant), (4, 2));
        }
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report_of(2));
        assert_eq!(counts(&participant), (4, 2));
    }

    /// Up to 192 sources without a place are counted one by one. All are senders, so the
    /// estimate for more of them is the same for the senders as for the members.
    #[test]
    fn senders_without_a_place_are_counted_around_a_full_sample() {
        for senders in [192, 193] {
            assert_eq!(counts(&with_senders(senders)), (senders + 1, senders));
        }
        let (members, senders) = counts(&with_senders(194));
        assert_eq!(members, senders + 1);
        assert_ne!(senders, 194);
        assert!(senders.abs_diff(194) <= 194 / 4, "{senders}");
    }

    /// 2T is 4.1 seconds. The times of sources without a place are whole seconds, so those stay
    /// senders for up to 2 seconds longer. `handle_timeout` may be called at any time.
    #[test]
    fn a_source_without_a_place_is_a_sender_until_the_sender_timeout() {
        let mut participant = participant::<1>();
        schedule_first(&mut participant, FACTOR_ONE);
        receive_all(&mut participant, 0, 1, [10, 11]);
        receive_all(&mut participant, 0, 2, [10]);
        for now_ms in (100..6_000).step_by(100) {
            receive_all(&mut participant, now_ms, 1, [12]);
            receive_rtcp(&mut participant, now_ms, RTCP_ADDRESS_A, &report_of(2));
            participant.handle_timeout(at(now_ms));
            assert_eq!(counts(&participant), (3, 2), "{now_ms}");
        }
        participant.handle_timeout(at(6_000));
        assert_eq!(counts(&participant), (3, 1));
        receive_all(&mut participant, 6_000, 2, [11]);
        assert_eq!(counts(&participant), (3, 2));
    }

    #[test]
    fn a_sender_without_a_place_does_not_count_after_its_bye_packet() {
        let mut participant = with_senders(3);
        assert_eq!(counts(&participant), (4, 3));
        let compound = report_of(2).with(&goodbye(&[0, 0, 0, 2]));
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert_eq!(counts(&participant), (3, 2));
    }

    /// "Any other session member who has not sent an RTP or RTCP packet since time `tc - MTd`"
    /// (RFC 3550 §6.3.5): the last packet of source 2 is an RTCP packet, 9 seconds after its
    /// last RTP packet. The timeout is 25 seconds.
    #[test]
    fn a_sender_without_a_place_times_out_as_a_member_after_its_last_rtcp_packet() {
        let mut participant = participant::<1>();
        receive_all(&mut participant, 0, 1, [10, 11]);
        receive_all(&mut participant, 0, 2, [10]);
        receive_rtcp(&mut participant, 9_000, RTCP_ADDRESS_A, &report_of(2));
        for (now_ms, members) in [(35_999, 3), (36_000, 2)] {
            receive_all(&mut participant, now_ms, 1, [12]);
            participant.handle_timeout(at(now_ms));
            assert_eq!(participant.context.member_count(), members, "{now_ms}");
        }
    }

    /// Source 1 stops sending, and source 2 gets its place. Like in a table with room, it counts
    /// again only once it is valid.
    #[test]
    fn a_sender_that_gets_a_place_is_not_counted_twice() {
        for senders in [3, 192, 193] {
            let mut participant = with_senders(senders);
            participant.context.members.retain(|_, entry| {
                let timeout = Duration::ZERO;
                entry.member.handle_sender_timeout(at(u64::MAX), timeout);
                true
            });
            assert_eq!(counts(&participant), (senders + 1, senders - 1));
            receive_all(&mut participant, 0, 2, [12]);
            assert!(entry(&mut participant, 2).is_some());
            assert_eq!(counts(&participant), (senders, senders - 2));
            receive_all(&mut participant, 0, 2, [13]);
            assert_eq!(counts(&participant), (senders + 1, senders - 1));
        }
    }

    /// The source that gets the place had none before, so as many sources are without a place as
    /// before. Up to 192 of them are counted one by one.
    #[test]
    fn a_source_that_gets_the_place_of_another_makes_room_in_the_sample() {
        for without_a_place in [191, 192] {
            let mut participant = participant::<1>();
            let last = 200 + without_a_place;
            for ssrc in 200..=last {
                receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report_of(ssrc));
            }
            let count = without_a_place + 2;
            assert_eq!(participant.context.member_count(), count);
            receive_all(&mut participant, 20, last, [10, 11]);
            assert_eq!(entry(&mut participant, 200), None);
            assert!(entry(&mut participant, last).is_some());
            assert_eq!(participant.context.member_count(), count);
        }
    }

    /// A packet with its CNAME, or one that has it as a CSRC, makes source 1 valid. Its second
    /// RTP packet then makes it a sender, besides source 3 and source 2, which has no place.
    #[test]
    fn a_source_with_one_rtp_packet_keeps_its_place_once_it_is_valid() {
        let validate: [fn(&mut Participant<2, 1>); 2] = [
            |participant| receive_rtcp(participant, 20, RTCP_ADDRESS_A, &report_of(1)),
            |participant| {
                let packet = with_csrc(packet(3, 12), &[0, 0, 0, 1]);
                assert!(receive(participant, 20, ADDRESS_A, &packet));
            },
        ];
        for validate in validate {
            let mut participant = participant::<2>();
            receive_all(&mut participant, 0, 3, [10, 11]);
            receive_all(&mut participant, 0, 1, [10]);
            validate(&mut participant);
            assert_eq!(validity(&mut participant, 1), Some(true));
            receive_all(&mut participant, 40, 2, [10]);
            assert_eq!(entry(&mut participant, 2), None);
            assert_eq!(participant.context.sender_count(), 2);
            receive_all(&mut participant, 60, 1, [11]);
            assert_eq!(participant.context.sender_count(), 3);
        }
    }

    /// Otherwise a receiver that has sent one RTP packet would keep its place for as long as it
    /// sends RTCP packets.
    #[test]
    fn a_source_with_one_rtp_packet_gives_up_its_place_after_the_sender_timeout() {
        for valid in [false, true] {
            let mut participant = participant::<1>();
            receive_all(&mut participant, 0, 1, [10]);
            if valid {
                receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report_of(1));
            }
            receive_all(&mut participant, 0, 2, [10]);
            assert_eq!(entry(&mut participant, 2), None);
            time_out_senders(&mut participant);
            receive_all(&mut participant, 0, 2, [10]);
            assert!(entry(&mut participant, 2).is_some());
        }
    }

    /// Source 1 lost 2 packets before it stopped sending. Its address is not known any more when
    /// it sends again.
    #[test]
    fn a_source_that_gave_up_its_place_starts_over() {
        let mut participant = participant::<1>();
        receive_all(&mut participant, 0, 1, [10, 11, 14]);
        let mut buf = [0; 128];
        let (_, blocks) = transmit(&mut participant, 0, &mut buf);
        let lost = blocks.iter().next().unwrap().cumulative_lost;
        assert_eq!(lost, CumulativeLost::saturating(2));
        assert!(!receive(&mut participant, 0, ADDRESS_B, &packet(1, 15)));

        time_out_senders(&mut participant);
        receive_all(&mut participant, 20, 2, [10, 11]);
        transmit(&mut participant, 20, &mut buf);
        time_out_senders(&mut participant);

        assert!(receive(&mut participant, 40, ADDRESS_B, &packet(1, 15)));
        let returned = entry(&mut participant, 1).unwrap();
        assert!(!returned.member.is_valid());
        assert_eq!(returned.rtp_address, Some(ADDRESS_B));
        assert_eq!(returned.waiting_since, 2);
        assert!(receive(&mut participant, 40, ADDRESS_B, &packet(1, 16)));
        let (_, blocks) = transmit(&mut participant, 40, &mut buf);
        let block = blocks.iter().next().unwrap();
        assert_eq!(block.ssrc, SsrcIdentifier::new(1));
        assert_eq!(block.cumulative_lost, CumulativeLost::saturating(0));
    }

    /// The packet that does not come from the address of sender 1 is a collision or a loop
    /// (RFC 3550 §8.2), whatever other sources took places.
    #[test]
    fn a_sender_keeps_its_place_and_its_address() {
        let mut participant = participant::<2>();
        receive_all(&mut participant, 0, 1, [10, 11]);
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report_of(2));
        receive_all(&mut participant, 20, 3, [10, 11]);
        receive_all(&mut participant, 20, 4, [10, 11]);
        let before = entry(&mut participant, 1);
        assert!(before.is_some());
        assert!(!receive(&mut participant, 40, ADDRESS_B, &packet(1, 12)));
        assert_eq!(entry(&mut participant, 1), before);
        assert!(entry(&mut participant, 3).is_some());
        assert_eq!(entry(&mut participant, 4), None);
    }

    /// The session may have more members than the table ever had (RFC 3550 §6.3.7). Source 1 is
    /// a contributing source of source 3, and valid only if it appears twice.
    #[test]
    fn a_source_that_gave_up_its_place_delays_the_bye_packet() {
        for appearances in [1, 2] {
            for (source, delayed) in [(1, false), (2, true)] {
                let mut participant = participant::<2>();
                send(&mut participant, 0, 0);
                receive_all(&mut participant, 0, 3, [10, 11]);
                for sequence_number in (12..).take(appearances) {
                    let packet = with_csrc(packet(3, sequence_number), &[0, 0, 0, 1]);
                    assert!(receive(&mut participant, 0, ADDRESS_A, &packet));
                }
                assert_eq!(validity(&mut participant, 1), Some(appearances == 2));
                receive_all(&mut participant, 20, source, [10, 11]);
                assert!(entry(&mut participant, source).is_some());
                participant.leave(at(100));
                assert_eq!(!leaving(&participant).transmit_pending, delayed);
            }
        }
    }

    #[test]
    fn a_bye_packet_is_scheduled_once_there_is_a_random_number() {
        let mut participant = backing_off();
        let state = Leaving {
            ssrc: SsrcIdentifier::new(OWN),
            tp: LEAVE,
            tn: None,
            pmembers: 1,
            members: 1,
            avg_rtcp_size: 960,
            transmit_pending: false,
            collided: false,
            last_data: None,
            packet_count: 0,
            octet_count: 0,
        };
        assert_eq!(leaving(&participant), state);
        assert_eq!(participant.poll_timeout(), Some(LEAVE));
        assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(None));

        participant.handle_timeout(LEAVE);
        assert_eq!(leaving(&participant), state);

        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(LEAVE);
        let tn = Some(after_leave(FIRST_INTERVAL));
        assert_eq!(leaving(&participant), Leaving { tn, ..state });
        assert_eq!(participant.poll_timeout(), tn);
        assert_eq!(participant.context.random, [None; 2]);
    }

    #[test]
    fn leaving_with_a_random_number_schedules_the_bye_packet() {
        let mut participant = reporting(51);
        participant.handle_random(FACTOR_ONE);
        participant.leave(LEAVE);
        assert_eq!(
            participant.poll_timeout(),
            Some(after_leave(FIRST_INTERVAL))
        );
        assert_eq!(participant.context.random, [None; 2]);

        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(after_leave(
            FIRST_INTERVAL.saturating_add(Duration::from_secs(60)),
        ));
        assert!(leaving(&participant).transmit_pending);
    }

    #[test]
    fn bye_packets_of_others_delay_the_bye_packet() {
        let mut participant = backing_off();
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(LEAVE);
        let scheduled = leaving(&participant);

        for source in [1, 2, 3, 4, 5, 6, 7, 8, 9, 200] {
            let sources = [0, 0, 0, source];
            let compound = CompoundBuf::new()
                .with(&extended_report(&[0; 16]))
                .with(&goodbye(&sources));
            assert_eq!(compound.octets().len(), 32);
            receive_rtcp(&mut participant, 4_100, RTCP_ADDRESS_A, &compound);
        }
        assert_eq!(entry(&mut participant, 200), None);
        let counted = Leaving {
            members: 11,
            ..scheduled
        };
        assert_eq!(leaving(&participant), counted);

        let first = after_leave(FIRST_INTERVAL);
        participant.handle_timeout(first);
        assert_eq!(leaving(&participant), counted);

        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(first);
        let second = after_leave(INTERVAL_OF_11_MEMBERS);
        let reconsidered = Leaving {
            tn: Some(second),
            pmembers: 11,
            ..counted
        };
        assert_eq!(leaving(&participant), reconsidered);
        assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(None));

        participant.handle_timeout(second);
        assert_eq!(leaving(&participant), reconsidered);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(second);
        assert!(leaving(&participant).transmit_pending);
        assert_eq!(participant.poll_timeout(), None);
        let mut buf = [0; 32];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(32)));
        assert_eq!(buf, GOODBYE_OCTETS);
        assert_left(&mut participant);
    }

    #[test]
    fn only_the_bye_packets_of_others_are_counted() {
        let mut participant = backing_off();
        let before = leaving(&participant);
        let report = CompoundBuf::new().with(&extended_report(&[0; 40]));
        assert_eq!(report.octets().len(), 48);
        receive_rtcp(&mut participant, 4_100, RTCP_ADDRESS_A, &report);
        assert_eq!(leaving(&participant), before);
        receive_all(&mut participant, 4_100, 60, [10, 11]);
        assert_eq!(leaving(&participant), before);

        let one = CompoundBuf::new()
            .with(&extended_report(&[0; 32]))
            .with(&goodbye(&[0, 0, 0, 2]));
        let without_source = CompoundBuf::new()
            .with(&extended_report(&[0; 16]))
            .with(&goodbye(&[]));
        let two = CompoundBuf::new()
            .with(&extended_report(&[0; 16]))
            .with(&goodbye(&[0, 0, 0, 3]))
            .with(&goodbye(&[0, 0, 0, 4]));
        for (compound, len, members, avg_rtcp_size) in [
            (one, 48, 2, 976),
            (without_source, 28, 3, 971),
            (two, 40, 5, 979),
        ] {
            assert_eq!(compound.octets().len(), len);
            receive_rtcp(&mut participant, 4_100, RTCP_ADDRESS_A, &compound);
            assert_eq!(
                leaving(&participant),
                Leaving {
                    members,
                    avg_rtcp_size,
                    ..before
                }
            );
        }
    }

    /// Three sources leave in one compound packet of 84 octets, with a BYE packet each. RFC 3550
    /// §6.3.7 says which packets change the average size then, those with a BYE packet, and
    /// RFC 8108 §5.3.1 by how much: (84 + 28) / 3 = 37.3, rounded up.
    #[test]
    fn the_average_size_while_leaving_is_for_each_source_that_reports() {
        let mut participant = backing_off();
        let before = leaving(&participant);
        assert_eq!(before.avg_rtcp_size, 960);
        let mut compound = CompoundBuf::new();
        for (ssrc, source) in [(2, [0, 0, 0, 2]), (3, [0, 0, 0, 3]), (4, [0, 0, 0, 4])] {
            compound = compound.with_report_of(ssrc).with(&goodbye(&source));
        }
        assert_eq!(compound.octets().len(), 84);
        receive_rtcp(&mut participant, 4_100, RTCP_ADDRESS_A, &compound);
        assert_eq!(
            leaving(&participant),
            Leaving {
                members: 4,
                avg_rtcp_size: 960 - 60 + 38,
                ..before
            }
        );
    }

    /// The size is not divided by more than the number of BYE packets, each of which adds one
    /// member. This is a decision of this crate: RFC 8108 §5.3.1 would divide the first three
    /// sizes by 5. The reports of five sources take 100 octets, and a BYE packet takes 4 and 4
    /// more for each of its sources.
    ///
    /// In the last packet, a mixer with one report forwards three BYE packets. There, the number
    /// of sources that report is the smaller one.
    #[test]
    fn the_average_size_while_leaving_is_divided_by_at_most_the_number_of_bye_packets() {
        let (two, three, four) = ([0, 0, 0, 2], [0, 0, 0, 3], [0, 0, 0, 4]);
        let all = [0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6];
        let packets: [(_, &[&[u8]], _, _, _); 4] = [
            (2..=6, &[&all], 124, 2, 152),
            (2..=6, &[&two], 108, 2, 136),
            (2..=6, &[&two, &three], 116, 3, 72),
            (1..=1, &[&two, &three, &four], 44, 4, 72),
        ];
        for (reports, goodbyes, len, members, div_packet_size) in packets {
            let mut compound = CompoundBuf::new();
            for ssrc in reports {
                compound = compound.with_report_of(ssrc);
            }
            for sources in goodbyes {
                compound = compound.with(&goodbye(sources));
            }
            assert_eq!(compound.octets().len(), len);
            let mut participant = backing_off();
            let before = leaving(&participant);
            receive_rtcp(&mut participant, 4_100, RTCP_ADDRESS_A, &compound);
            assert_eq!(
                leaving(&participant),
                Leaving {
                    members,
                    avg_rtcp_size: 960 - 60 + div_packet_size,
                    ..before
                }
            );
        }
    }

    /// A BYE packet counts also if the SSRC sample does not have its source (RFC 3550 §6.3.7).
    /// The first of the 256 sources has the only place in the table, and the sample has at most
    /// 192 of the other 255.
    #[test]
    fn bye_packets_count_whether_or_not_their_source_is_in_the_sample() {
        let mut participant = participant::<1>();
        let clock_rate = ClockRate::new(90_000);
        participant.send_rtp_packet(at(0), Timestamp::new(0), at(0), clock_rate, 2);
        let report = |low: u8| {
            let ssrc = 0x100 | u32::from(low);
            CompoundBuf::new()
                .with(&receiver_report(ssrc))
                .with(&SourceDescription {
                    chunks: &sdes_chunks([(ssrc, SdesItemType::CANONICAL_NAME)]),
                })
        };
        for low in 0..=u8::MAX {
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &report(low));
        }
        participant.leave(at(100));
        for (low, members) in (0..=u8::MAX).zip(2..) {
            let compound = report(low).with(&goodbye(&[0, 0, 1, low]));
            receive_rtcp(&mut participant, 100, RTCP_ADDRESS_A, &compound);
            assert_eq!(leaving(&participant).members, members);
        }
    }

    /// The average size is 956 / 16 = 59.75 octets. Td is 59 * 2 / (10 * 3 / 4) = 15.73
    /// seconds.
    #[test]
    fn the_interval_before_the_bye_packet_is_for_whole_octets() {
        let mut participant = backing_off();
        participant.context.rtcp_bw = LOW_RTCP_BW;
        let compound = CompoundBuf::new()
            .with(&extended_report(&[0; 16]))
            .with(&goodbye(&[]));
        receive_rtcp(&mut participant, 4_100, RTCP_ADDRESS_A, &compound);
        assert_eq!(leaving(&participant).avg_rtcp_size, 956);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(LEAVE);
        assert_eq!(
            participant.poll_timeout(),
            Some(after_leave(Duration::from_nanos(12_914_362_646)))
        );
    }

    /// Td is 84 / (10 * 3 / 4) = 11.2 seconds. With a sender, it would be 84 / 10 = 8.4
    /// seconds.
    #[test]
    fn a_sender_from_before_leaving_does_not_count_in_the_interval_before_the_bye_packet() {
        let mut participant = reporting(51);
        participant.context.rtcp_bw = LOW_RTCP_BW;
        receive_all(&mut participant, 3_000, 60, [10, 11]);
        assert_eq!(participant.context.sender_count(), 1);
        participant.leave(LEAVE);
        assert_eq!(leaving(&participant).avg_rtcp_size, 84 * 16);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(LEAVE);
        assert_eq!(participant.context.sender_count(), 1);
        assert_eq!(
            participant.poll_timeout(),
            Some(after_leave(Duration::from_nanos(9_193_275_104)))
        );
    }

    /// Td is 60 / (10 * 3 / 4) = 8 seconds. With a sender, it would be 60 / 10 = 6 seconds.
    #[test]
    fn a_sender_from_after_leaving_does_not_count_in_the_interval_before_the_bye_packet() {
        let mut participant = backing_off();
        participant.context.rtcp_bw = LOW_RTCP_BW;
        assert_eq!(participant.context.sender_count(), 0);
        receive_all(&mut participant, 4_000, 60, [10, 11]);
        assert_eq!(participant.context.sender_count(), 1);
        assert_eq!(leaving(&participant).avg_rtcp_size, 60 * 16);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(LEAVE);
        assert_eq!(participant.context.sender_count(), 1);
        assert_eq!(
            participant.poll_timeout(),
            Some(after_leave(Duration::from_nanos(6_566_625_074)))
        );
    }

    #[test]
    fn a_participant_that_is_leaving_keeps_track_of_the_members() {
        let mut participant = backing_off();
        receive_all(&mut participant, 4_100, 60, [10, 11]);
        assert!(entry(&mut participant, 60).unwrap().member.is_sender());
        assert_eq!(participant.context.tc, at(4_100));
        assert!(!receive(
            &mut participant,
            4_200,
            ADDRESS_B,
            &packet(60, 12)
        ));
        assert_eq!(participant.context.tc, at(4_100));

        let compound = CompoundBuf::new()
            .with(&receiver_report(2))
            .with(&goodbye(&[0, 0, 0, 1]));
        receive_rtcp(&mut participant, 4_300, RTCP_ADDRESS_A, &compound);
        assert_eq!(participant.context.tc, at(4_300));
        assert_eq!(validity(&mut participant, 1), Some(false));
        participant.handle_timeout(at(6_301));
        assert_eq!(entry(&mut participant, 1), None);
        assert_eq!(validity(&mut participant, 2), Some(true));
    }

    #[test]
    fn a_participant_that_has_left_returns_packets_and_changes_nothing() {
        let mut participant = reporting(2);
        participant.leave(LEAVE);
        assert_eq!(participant.poll_transmit(&mut [0; 32]), Ok(Some(32)));
        let before = format!("{:?}", participant.context);

        assert!(receive(&mut participant, 5_000, ADDRESS_A, &packet(1, 10)));
        assert!(receive(
            &mut participant,
            5_000,
            ADDRESS_B,
            &packet(OWN, 10)
        ));
        let not_understood = Packet {
            payload_type: payload_type(0),
            ..packet(1, 10)
        };
        assert!(!receive(
            &mut participant,
            5_000,
            ADDRESS_A,
            &not_understood
        ));

        let compound = CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&goodbye(&[0, 0, 0, 1]));
        receive_rtcp(&mut participant, 5_000, RTCP_ADDRESS_A, &compound);
        reject_rtcp(&mut participant, 5_000);

        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(at(60_000));
        participant.leave(at(60_000));
        assert_left(&mut participant);
        assert_eq!(format!("{:?}", participant.context), before);
    }

    /// A receiver report and an SDES packet with a CNAME, both with `ssrc`.
    fn report_of(ssrc: u32) -> CompoundBuf {
        CompoundBuf::new().with_report_of(ssrc)
    }

    /// A participant that has transmitted its first report, has received RTP packets
    /// from source 1 since, and then got a compound RTCP packet with its own SSRC
    /// identifier.
    fn collided() -> Participant<64, 1> {
        let mut participant = reporting(1);
        receive_all(&mut participant, 3_000, 1, [10, 11]);
        receive_rtcp(&mut participant, 3_500, ADDRESS_B, &report_of(OWN));
        assert!(awaiting_ssrc(&participant).goodbye_pending);
        participant
    }

    /// Checks that `octets` are a compound RTCP packet with one report block, about
    /// source 1, and a BYE packet at its end, all with the SSRC identifier `OWN`.
    fn assert_goodbye_with_report(octets: &[u8]) {
        let compound = CompoundPacket::from_bytes(octets).unwrap();
        let mut packets = compound.iter();
        let report = ReceiverReport::try_from(packets.next().unwrap()).unwrap();
        assert_eq!(report.ssrc, SsrcIdentifier::new(OWN));
        assert!(sources(report.report_blocks).eq([1]));
        let description = SourceDescription::try_from(packets.next().unwrap()).unwrap();
        let chunks = description.chunks.iter().map(|chunk| chunk.ssrc.get());
        assert!(chunks.eq([OWN]));
        let last = Goodbye::try_from(packets.next().unwrap()).unwrap();
        assert_eq!(last, goodbye(&[0, 0, 0, 100]));
        assert!(packets.next().is_none());
    }

    #[test]
    fn the_first_identifier_that_no_source_has_is_taken() {
        let mut participant = participant::<4>();
        receive_all(&mut participant, 0, 1, [10]);
        let before = joined(&participant);
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet(OWN, 10)));
        for candidate in [OWN, 1] {
            participant.handle_ssrc(SsrcIdentifier::new(candidate));
            assert!(participant.poll_ssrc());
        }
        for candidate in [200, 300] {
            participant.handle_ssrc(SsrcIdentifier::new(candidate));
            assert!(!participant.poll_ssrc());
            assert_eq!(
                joined(&participant),
                Joined {
                    ssrc: SsrcIdentifier::new(200),
                    ..before
                }
            );
        }
    }

    #[test]
    fn the_old_identifier_is_not_taken_back_when_the_table_is_full() {
        let mut participant = participant::<1>();
        receive_all(&mut participant, 0, 1, [10]);
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet(OWN, 10)));
        assert_eq!(entry(&mut participant, OWN), None);
        participant.handle_ssrc(SsrcIdentifier::new(OWN));
        assert!(participant.poll_ssrc());
        participant.handle_ssrc(SsrcIdentifier::new(200));
        assert!(!participant.poll_ssrc());
    }

    #[test]
    fn a_loop_changes_the_identifier_only_once() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(OWN, 10)));
        participant.handle_ssrc(SsrcIdentifier::new(200));
        let before = joined(&participant);
        assert!(!receive(&mut participant, 20, ADDRESS_A, &packet(200, 11)));
        assert_eq!(joined(&participant), before);
        assert_eq!(entry(&mut participant, 200), None);
        assert_conflicts(
            &participant.context.conflicting_rtp_addresses,
            [(ADDRESS_A, at(20))],
        );
    }

    #[test]
    fn a_loop_of_rtcp_packets_is_detected_separately() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet(OWN, 10)));
        participant.handle_ssrc(SsrcIdentifier::new(200));

        // From the address in the list for RTP packets, which must not matter.
        receive_rtcp(&mut participant, 20, ADDRESS_A, &report_of(200));
        assert!(participant.poll_ssrc());
        participant.handle_ssrc(SsrcIdentifier::new(300));

        receive_rtcp(&mut participant, 40, ADDRESS_A, &report_of(300));
        assert_eq!(joined(&participant).ssrc, SsrcIdentifier::new(300));
        assert_eq!(entry(&mut participant, 300), None);
        let context = &participant.context;
        assert_conflicts(&context.conflicting_rtp_addresses, [(ADDRESS_A, at(0))]);
        assert_conflicts(&context.conflicting_rtcp_addresses, [(ADDRESS_A, at(40))]);
    }

    #[test]
    fn a_new_conflicting_address_replaces_the_oldest_one() {
        let mut participant = participant::<4>();
        for (arrival_ms, from, own, new) in [
            (0, ADDRESS_A, OWN, Some(200)),
            (10, ADDRESS_B, 200, Some(300)),
            (20, ADDRESS_A, 300, None),
            (30, ADDRESS_C, 300, Some(400)),
        ] {
            assert_eq!(joined(&participant).ssrc, SsrcIdentifier::new(own));
            let packet = packet(own, 10);
            let returned = receive(&mut participant, arrival_ms, from, &packet);
            assert_eq!(returned, new.is_some());
            assert_eq!(participant.poll_ssrc(), new.is_some());
            if let Some(new) = new {
                participant.handle_ssrc(SsrcIdentifier::new(new));
            }
        }
        assert_conflicts(
            &participant.context.conflicting_rtp_addresses,
            [(ADDRESS_A, at(20)), (ADDRESS_C, at(30))],
        );
    }

    #[test]
    fn a_packet_with_the_identifier_twice_is_one_collision() {
        let mut participant = participant::<4>();
        let packet = with_csrc(packet(OWN, 10), &[0, 0, 0, 100]);
        assert!(receive(&mut participant, 0, ADDRESS_A, &packet));
        assert!(participant.poll_ssrc());
        assert_conflicts(
            &participant.context.conflicting_rtp_addresses,
            [(ADDRESS_A, at(0))],
        );
    }

    #[test]
    fn a_collision_counts_in_a_packet_that_is_not_processed() {
        let mut participant = participant::<4>();
        assert!(receive(&mut participant, 0, ADDRESS_B, &packet(9, 50)));
        let before = entry(&mut participant, 9);
        let packet = with_csrc(packet(OWN, 10), &[0, 0, 0, 9]);
        assert!(!receive(&mut participant, 20, ADDRESS_A, &packet));
        assert!(participant.poll_ssrc());
        assert_eq!(entry(&mut participant, 9), before);
        assert_eq!(entry(&mut participant, OWN), None);
    }

    #[test]
    fn a_payload_type_that_is_not_understood_is_no_collision() {
        let mut participant = participant::<4>();
        let before = joined(&participant);
        let packet = Packet {
            payload_type: payload_type(0),
            ..packet(OWN, 10)
        };
        assert!(!receive(&mut participant, 0, ADDRESS_A, &packet));
        assert_eq!(joined(&participant), before);
        assert_conflicts(&participant.context.conflicting_rtp_addresses, []);
    }

    #[test]
    fn a_bye_packet_with_the_identifier_of_the_participant_is_a_collision() {
        let mut participant = participant::<4>();
        let compound = CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&goodbye(&[0, 0, 0, 100]));
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert!(participant.poll_ssrc());
        let mut expected = Member::new(at(0));
        expected.handle_bye(at(0));
        assert_eq!(entry(&mut participant, OWN).unwrap().member, expected);
    }

    #[test]
    fn a_collision_after_a_report_leads_to_a_bye_packet() {
        let mut participant = collided();
        assert_eq!(validity(&mut participant, OWN), Some(true));
        let state = awaiting_ssrc(&participant);
        let source = entry(&mut participant, 1);
        assert_eq!(
            participant.poll_transmit(&mut [0; 31]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(awaiting_ssrc(&participant), state);
        assert_eq!(entry(&mut participant, 1), source);

        let mut buf = [0; 56];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(56)));
        assert_goodbye_with_report(&buf);
        assert_eq!(participant.poll_transmit(&mut buf), Ok(None));
        assert!(participant.poll_ssrc());
    }

    #[test]
    fn the_bye_packet_and_the_new_identifier_come_in_either_order() {
        for goodbye_first in [false, true] {
            let mut participant = collided();
            let mut buf = [0; 56];
            if goodbye_first {
                assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(56)));
                assert!(participant.poll_ssrc());
                participant.handle_ssrc(SsrcIdentifier::new(200));
            } else {
                participant.handle_ssrc(SsrcIdentifier::new(200));
                assert!(!participant.poll_ssrc());
                let state = awaiting_ssrc(&participant);
                participant.handle_ssrc(SsrcIdentifier::new(300));
                assert_eq!(awaiting_ssrc(&participant), state);
                assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(56)));
            }
            assert_goodbye_with_report(&buf);
            assert!(!participant.poll_ssrc());
            assert_eq!(
                joined(&participant),
                Joined {
                    ssrc: SsrcIdentifier::new(200),
                    tp: Instant::new(FIRST_INTERVAL),
                    tn: Some(at_nanos(4_104_140_670)),
                    pmembers: 1,
                    initial: false,
                    avg_rtcp_size: 861,
                    transmit_pending: false,
                    we_sent: false,
                    last_data: None,
                    packet_count: 0,
                    octet_count: 0,
                }
            );
            let source = entry(&mut participant, 1).unwrap().member;
            let statistics = source.reception_statistics().unwrap();
            assert!(!statistics.has_received_in_interval());
        }
    }

    #[test]
    fn a_new_identifier_that_a_source_uses_before_the_bye_packet_is_given_up() {
        let mut participant = collided();
        participant.handle_ssrc(SsrcIdentifier::new(1));
        assert!(participant.poll_ssrc());
        participant.handle_ssrc(SsrcIdentifier::new(200));
        assert!(receive(
            &mut participant,
            3_600,
            ADDRESS_C,
            &packet(200, 10)
        ));
        assert!(!participant.poll_ssrc());
        assert_eq!(participant.poll_transmit(&mut [0; 56]), Ok(Some(56)));
        assert!(participant.poll_ssrc());
        participant.handle_ssrc(SsrcIdentifier::new(200));
        assert!(participant.poll_ssrc());
        participant.handle_ssrc(SsrcIdentifier::new(300));
        assert_eq!(joined(&participant).ssrc, SsrcIdentifier::new(300));
    }

    #[test]
    fn a_new_identifier_in_a_packet_of_an_unknown_type_is_taken() {
        let mut participant = collided();
        participant.handle_ssrc(SsrcIdentifier::new(200));
        let compound = CompoundBuf::new()
            .with(&receiver_report(1))
            .with(&rtcp::Packet {
                packet_type: PacketType::new(205),
                count: 1,
                body: &[0, 0, 0, 200],
                padding: 0,
            });
        receive_rtcp(&mut participant, 3_600, ADDRESS_A, &compound);
        assert_eq!(participant.poll_transmit(&mut [0; 56]), Ok(Some(56)));
        assert!(!participant.poll_ssrc());
        assert_eq!(joined(&participant).ssrc, SsrcIdentifier::new(200));
    }

    /// A participant whose member table is full of senders, with the BYE packet for `OWN` to be
    /// transmitted and 200 as the new SSRC identifier.
    fn collided_with_a_full_table() -> Participant<64, 1> {
        let mut participant = reporting(65);
        receive_from_sources(&mut participant, 3_400, 64);
        assert!(receive(
            &mut participant,
            3_500,
            ADDRESS_B,
            &packet(OWN, 10)
        ));
        participant.handle_ssrc(SsrcIdentifier::new(200));
        assert!(!participant.poll_ssrc());
        participant
    }

    #[test]
    fn a_new_identifier_in_an_rtp_packet_is_given_up_when_the_table_is_full() {
        let not_understood = Packet {
            payload_type: payload_type(0),
            ..packet(200, 10)
        };
        for (packet, given_up) in [
            (packet(200, 10), true),
            (with_csrc(packet(300, 10), &[0, 0, 0, 200]), true),
            (packet(300, 10), false),
            (not_understood, false),
        ] {
            let mut participant = collided_with_a_full_table();
            receive(&mut participant, 3_600, ADDRESS_C, &packet);
            assert_eq!(entry(&mut participant, 200), None);
            assert!(!participant.poll_ssrc());
            assert_eq!(participant.poll_transmit(&mut [0; 32]), Ok(Some(32)));
            assert_eq!(participant.poll_ssrc(), given_up);
            participant.handle_ssrc(SsrcIdentifier::new(400));
            let ssrc = if given_up { 400 } else { 200 };
            assert_eq!(joined(&participant).ssrc, SsrcIdentifier::new(ssrc));
        }
    }

    #[test]
    fn a_new_identifier_in_an_rtcp_packet_is_given_up_when_the_table_is_full() {
        let bye = CompoundBuf::new()
            .with(&receiver_report(300))
            .with(&goodbye(&[0, 0, 0, 200]));
        let app = CompoundBuf::new()
            .with(&receiver_report(300))
            .with(&ApplicationDefined {
                subtype: 0,
                ssrc: SsrcIdentifier::new(200),
                name: *b"test",
                data: &[],
            });
        for (compound, given_up) in [
            (sender_report(200), true),
            (CompoundBuf::new().with(&receiver_report(200)), true),
            (report_with_cnames([200]), true),
            (bye, true),
            (app, true),
            (report_of(300), false),
        ] {
            let mut participant = collided_with_a_full_table();
            receive_rtcp(&mut participant, 3_600, ADDRESS_C, &compound);
            assert_eq!(entry(&mut participant, 200), None);
            assert!(!participant.poll_ssrc());
            assert_eq!(participant.poll_transmit(&mut [0; 32]), Ok(Some(32)));
            assert_eq!(participant.poll_ssrc(), given_up);
        }
    }

    #[test]
    fn a_report_that_is_due_waits_for_the_new_identifier() {
        let mut participant = collided();
        participant.handle_random(0);
        participant.handle_random(0);
        participant.handle_timeout(at(5_000));
        assert!(awaiting_ssrc(&participant).joined.transmit_pending);

        let mut buf = [0; 128];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(56)));
        assert_goodbye_with_report(buf.get(..56).unwrap());
        assert_eq!(participant.poll_transmit(&mut buf), Ok(None));

        participant.handle_ssrc(SsrcIdentifier::new(200));
        let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
        let compound = CompoundPacket::from_bytes(buf.get(..len).unwrap()).unwrap();
        assert_eq!(compound.iter().count(), 2);
        let report = ReceiverReport::try_from(compound.iter().next().unwrap()).unwrap();
        assert_eq!(report.ssrc, SsrcIdentifier::new(200));
    }

    #[test]
    fn leaving_before_the_bye_packet_of_a_collision_transmits_it() {
        let mut participant = collided();
        participant.handle_ssrc(SsrcIdentifier::new(200));
        participant.leave(LEAVE);
        let state = leaving(&participant);
        assert_eq!(state.ssrc, SsrcIdentifier::new(OWN));
        assert!(state.transmit_pending);
        assert!(state.collided);
        assert!(!participant.poll_ssrc());

        let mut buf = [0; 32];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(32)));
        assert_eq!(buf, GOODBYE_OCTETS);
        assert_left(&mut participant);
    }

    #[test]
    fn leaving_after_the_bye_packet_of_a_collision_transmits_nothing() {
        let mut participant = collided();
        assert_eq!(participant.poll_transmit(&mut [0; 56]), Ok(Some(56)));
        participant.leave(LEAVE);
        assert_left(&mut participant);
        assert!(!participant.poll_ssrc());
    }

    #[test]
    fn a_collision_while_leaving_asks_for_no_new_identifier() {
        let mut participant = backing_off();
        let before = leaving(&participant);
        let after = Leaving {
            collided: true,
            ..before
        };
        for (from, sequence_number, returned) in [
            (ADDRESS_B, 10, true),
            (ADDRESS_B, 11, true),
            (ADDRESS_A, 12, false),
        ] {
            let packet = packet(OWN, sequence_number);
            assert_eq!(receive(&mut participant, 4_100, from, &packet), returned);
            assert_eq!(leaving(&participant), after);
            assert!(!participant.poll_ssrc());
        }
        let entry = entry(&mut participant, OWN).unwrap();
        assert_eq!(entry.rtp_address, Some(ADDRESS_B));
    }

    #[test]
    fn a_bye_packet_with_the_identifier_of_a_leaving_participant_is_counted() {
        for already_collided in [false, true] {
            let mut participant = backing_off();
            let before = leaving(&participant);
            if already_collided {
                assert!(receive(
                    &mut participant,
                    4_100,
                    ADDRESS_B,
                    &packet(OWN, 10)
                ));
            }
            let compound = CompoundBuf::new()
                .with(&receiver_report(1))
                .with(&goodbye(&[0, 0, 0, 100]));
            assert_eq!(compound.octets().len(), 16);
            receive_rtcp(&mut participant, 4_200, RTCP_ADDRESS_A, &compound);
            assert_eq!(
                leaving(&participant),
                Leaving {
                    members: 2,
                    avg_rtcp_size: 944,
                    collided: true,
                    ..before
                }
            );
        }
    }

    /// Sends an RTP data packet with 160 payload octets and a clock rate of 8,000 Hz at
    /// `now_ms`, which is also its sampling instant.
    fn send<const N: usize, const P: usize>(
        participant: &mut Participant<N, P>,
        now_ms: u64,
        timestamp: u32,
    ) -> Option<SsrcIdentifier> {
        participant.send_rtp_packet(
            at(now_ms),
            Timestamp::new(timestamp),
            at(now_ms),
            ClockRate::new(8_000),
            160,
        )
    }

    /// The sender report at the start of the compound RTCP packet `octets`.
    fn first_sender_report(octets: &[u8]) -> SenderReport<'_> {
        let compound = CompoundPacket::from_bytes(octets).unwrap();
        SenderReport::try_from(compound.iter().next().unwrap()).unwrap()
    }

    /// Makes the first report due at `FIRST_INTERVAL`, writes it, and returns its sender
    /// information.
    fn first_sender_information(participant: &mut Participant<4, 1>) -> SenderInformation {
        schedule_first(participant, FACTOR_ONE);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));
        let mut buf = [0; 44];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(44)));
        first_sender_report(&buf).sender_info
    }

    #[test]
    fn sending_an_rtp_packet_makes_the_participant_a_sender() {
        let mut participant = participant::<4>();
        let before = joined(&participant);
        assert_eq!(
            send(&mut participant, 20, 1000),
            Some(SsrcIdentifier::new(100))
        );
        assert_eq!(
            joined(&participant),
            Joined {
                we_sent: true,
                last_data: Some(LastData {
                    sent: at(20),
                    timestamp: Timestamp::new(1000),
                    sampling_instant: at(20),
                    clock_rate: ClockRate::new(8_000),
                    reports: 0,
                }),
                packet_count: 1,
                octet_count: 160,
                ..before
            }
        );
        assert_eq!(participant.context.tc, at(20));

        assert_eq!(
            send(&mut participant, 40, 1160),
            Some(SsrcIdentifier::new(100))
        );
        assert_eq!(joined(&participant).packet_count, 2);
        assert_eq!(joined(&participant).octet_count, 320);
    }

    #[test]
    fn a_sender_has_a_shorter_interval_than_a_receiver() {
        for (is_sender, tn) in [(true, 4_268_306_298), (false, 5_691_075_064)] {
            let mut participant = participant_with::<4>(LOW_RTCP_BW);
            if is_sender {
                assert!(send(&mut participant, 0, 1000).is_some());
            }
            participant.handle_random(FACTOR_ONE);
            participant.handle_timeout(at(0));
            assert_eq!(participant.poll_timeout(), Some(at_nanos(tn)));
        }
    }

    #[test]
    fn a_sender_among_many_receivers_uses_the_share_of_the_senders() {
        let mut participant = participant_with::<4>(LOW_RTCP_BW);
        let compound = report_with_cnames([1, 2, 3, 4]);
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert_eq!(joined(&participant).avg_rtcp_size, 852);
        assert!(send(&mut participant, 0, 1000).is_some());
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(at(0));
        // Td is 53 / (10 / 4) = 21.2 seconds.
        assert_eq!(participant.poll_timeout(), Some(at_nanos(17_401_556_448)));
    }

    #[test]
    fn only_becoming_a_sender_brings_the_next_packet_forward() {
        let mut participant = participant::<4>();
        schedule_first(&mut participant, FACTOR_ONE);
        let before = Joined {
            pmembers: 2,
            ..joined(&participant)
        };
        participant.state = State::Joined(before);
        assert!(send(&mut participant, 1_000, 1000).is_some());
        let after = joined(&participant);
        assert_eq!(after.pmembers, 1);
        assert_eq!(after.tn, Some(at_nanos(1_526_035_167)));
        assert_eq!(after.tp, at(500));

        participant.state = State::Joined(Joined {
            pmembers: 2,
            ..after
        });
        assert!(send(&mut participant, 1_020, 1160).is_some());
        assert_eq!(joined(&participant).pmembers, 2);
        assert_eq!(joined(&participant).tn, after.tn);
    }

    #[test]
    fn a_participant_is_a_sender_for_two_intervals_after_its_last_rtp_packet() {
        let mut participant = participant_with::<4>(LOW_RTCP_BW);
        assert!(send(&mut participant, 0, 1000).is_some());
        for (now, is_sender) in [
            (0, true),
            (4_268_306_298, true),
            (8_536_612_596, true),
            (12_804_918_894, false),
        ] {
            participant.handle_random(FACTOR_ONE);
            participant.handle_random(FACTOR_ONE);
            participant.handle_timeout(at_nanos(now));
            assert_eq!(joined(&participant).we_sent, is_sender);
        }
        assert_eq!(joined(&participant).packet_count, 1);
        assert_eq!(joined(&participant).octet_count, 160);

        assert!(send(&mut participant, 13_000, 1000).is_some());
        assert!(joined(&participant).we_sent);
        assert_eq!(joined(&participant).packet_count, 2);
    }

    /// An interval is 4.27 seconds. The expiration at 12.80 seconds is more than two
    /// intervals after the first packet, at 0, but not after the second, at 8 seconds.
    #[test]
    fn a_participant_that_keeps_sending_stays_a_sender() {
        /// Whether the participant is a sender after the timer expires at `nanos`.
        fn is_sender_at(participant: &mut Participant<4, 1>, nanos: u64) -> bool {
            participant.handle_random(FACTOR_ONE);
            participant.handle_random(FACTOR_ONE);
            participant.handle_timeout(at_nanos(nanos));
            joined(participant).we_sent
        }

        let mut participant = participant_with::<4>(LOW_RTCP_BW);
        assert!(send(&mut participant, 0, 1000).is_some());
        assert!(is_sender_at(&mut participant, 0));
        assert!(is_sender_at(&mut participant, 4_268_306_298));
        assert!(send(&mut participant, 8_000, 1000).is_some());
        assert!(is_sender_at(&mut participant, 8_536_612_596));
        assert!(is_sender_at(&mut participant, 12_804_918_894));
        assert!(!is_sender_at(&mut participant, 17_073_225_192));
    }

    #[test]
    fn no_rtp_packet_is_sent_without_an_identifier_or_after_leaving() {
        let mut left = participant();
        left.leave(LEAVE);
        assert_left(&mut left);

        for mut participant in [collided(), backing_off(), left] {
            let before = format!("{participant:?}");
            assert_eq!(send(&mut participant, 5_000, 1000), None);
            assert_eq!(format!("{participant:?}"), before);
        }
    }

    #[test]
    fn a_participant_that_has_sent_only_an_rtp_packet_leaves_with_a_bye_packet() {
        let mut participant = participant::<4>();
        assert!(send(&mut participant, 0, 1000).is_some());
        participant.leave(at(1_000));
        let state = leaving(&participant);
        assert_eq!(state.avg_rtcp_size, 1_280);
        assert_eq!(
            participant.poll_transmit(&mut [0; 51]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(leaving(&participant), state);

        let mut buf = [0xff; 52];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(52)));
        assert_eq!(
            buf,
            [
                0x80, 200, 0, 6, 0, 0, 0, 100, // SR
                0, 0, 0, 1, 0, 0, 0, 0, // NTP timestamp
                0, 0, 0x23, 0x28, // RTP timestamp
                0, 0, 0, 1, 0, 0, 0, 160, // packet count and octet count
                0x81, 202, 0, 3, 0, 0, 0, 100, // SDES
                1, 3, b'a', b'@', b'b', 0, 0, 0, //
                0x81, 203, 0, 1, 0, 0, 0, 100, // BYE
            ]
        );
        assert_left(&mut participant);
    }

    #[test]
    fn leaving_after_two_sender_reports_has_a_receiver_report() {
        let mut participant = participant::<4>();
        assert!(send(&mut participant, 0, 1000).is_some());
        for now_ms in [1_000, 2_000] {
            make_due(&mut participant, now_ms);
            assert_eq!(participant.poll_transmit(&mut [0; 44]), Ok(Some(44)));
        }
        participant.leave(at(3_000));
        let mut buf = [0xff; 32];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(32)));
        assert_eq!(buf, GOODBYE_OCTETS);
    }

    #[test]
    fn a_packet_count_that_wraps_around_does_not_prevent_the_bye_packet() {
        let mut participant = participant::<4>();
        participant.state = State::Joined(Joined {
            packet_count: u32::MAX,
            ..joined(&participant)
        });
        assert!(send(&mut participant, 0, 1000).is_some());
        assert_eq!(joined(&participant).packet_count, 0);
        participant.leave(at(1_000));
        assert!(leaving(&participant).transmit_pending);
    }

    #[test]
    fn the_two_reports_after_an_rtp_packet_are_sender_reports_whatever_the_interval() {
        for (sent_ms, sender_reports) in [
            (0, [true, true, false, false]),
            (3_200, [false, false, true, true]),
        ] {
            let mut participant = participant::<4>();
            participant.handle_random(0);
            participant.handle_timeout(at(0));
            for ((tn, next), is_sender_report) in [
                (1_026_035_167, FACTOR_ONE),
                (3_078_105_502, u32::MAX),
                (9_234_316_508, 0),
                (11_286_386_843, 0),
            ]
            .into_iter()
            .zip(sender_reports)
            {
                let tn = at_nanos(tn);
                assert_eq!(participant.poll_timeout(), Some(tn));
                if joined(&participant).last_data.is_none() && at(sent_ms) < tn {
                    assert!(send(&mut participant, sent_ms, 1000).is_some());
                }
                participant.handle_random(0);
                participant.handle_random(next);
                participant.handle_timeout(tn);
                let mut buf = [0; 64];
                let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
                let compound = CompoundPacket::from_bytes(buf.get(..len).unwrap()).unwrap();
                let first = compound.iter().next().unwrap().packet_type;
                assert_eq!(first == PacketType::SENDER_REPORT, is_sender_report);
            }
        }
    }

    #[test]
    fn a_collision_after_only_an_rtp_packet_leads_to_a_bye_packet() {
        let mut participant = participant::<4>();
        assert!(send(&mut participant, 0, 1000).is_some());
        assert!(receive(&mut participant, 20, ADDRESS_A, &packet(OWN, 10)));
        assert!(awaiting_ssrc(&participant).goodbye_pending);
    }

    #[test]
    fn the_report_of_a_sender_is_a_sender_report() {
        let mut participant = participant::<4>();
        assert!(send(&mut participant, 0, 1000).is_some());
        assert!(send(&mut participant, 20, 1160).is_some());
        schedule_first(&mut participant, FACTOR_ONE);
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(Instant::new(FIRST_INTERVAL));

        let state = joined(&participant);
        assert_eq!(
            participant.poll_transmit(&mut [0; 43]),
            Err(rtcp::Error::BufferTooSmall)
        );
        assert_eq!(joined(&participant), state);

        let mut buf = [0; 64];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(44)));
        let octets = buf.get(..44).unwrap();
        assert_eq!(
            first_sender_report(octets),
            SenderReport {
                ssrc: SsrcIdentifier::new(100),
                sender_info: SenderInformation {
                    ntp_timestamp: ntp::Timestamp::new(2, 223_640_385),
                    rtp_timestamp: Timestamp::new(17_416),
                    packet_count: 2,
                    octet_count: 320,
                },
                report_blocks: ReportBlocks::EMPTY,
                extension: &[],
            }
        );
        let compound = CompoundPacket::from_bytes(octets).unwrap();
        let types = compound.iter().map(|packet| packet.packet_type);
        assert!(types.eq([PacketType::SENDER_REPORT, PacketType::SOURCE_DESCRIPTION]));
        assert!(!joined(&participant).initial);
        assert_eq!(joined(&participant).avg_rtcp_size, 852);
    }

    #[test]
    fn the_ntp_timestamp_follows_a_reading_before_or_after_the_report() {
        for (at_ms, reading, seconds) in [(1_000, 3_900_000_000, 3_900_000_001), (3_000, 100, 99)] {
            let mut participant = participant::<4>();
            assert!(send(&mut participant, 0, 1000).is_some());
            participant.handle_wallclock(at(at_ms), ntp::Timestamp::new(reading, 0));
            assert_eq!(participant.context.tc, at(0));
            assert_eq!(
                first_sender_information(&mut participant).ntp_timestamp,
                ntp::Timestamp::new(seconds, 223_640_385)
            );
        }
    }

    #[test]
    fn the_rtp_timestamp_goes_back_from_a_later_sampling_instant() {
        let mut participant = participant::<4>();
        let ssrc = participant.send_rtp_packet(
            at(10),
            Timestamp::new(1000),
            at(3_000),
            ClockRate::new(8_000),
            160,
        );
        assert!(ssrc.is_some());
        assert_eq!(
            first_sender_information(&mut participant).rtp_timestamp,
            Timestamp::new(4_294_960_713)
        );
    }

    #[test]
    fn the_report_blocks_leave_room_for_the_sender_information() {
        let mut participant = participant::<4>();
        assert!(send(&mut participant, 0, 1000).is_some());
        for ssrc in [1, 2] {
            receive_all(&mut participant, 0, ssrc, [10, 11]);
        }
        make_due(&mut participant, 20);
        // One octet less than a second block needs.
        let mut buf = [0; 91];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(68)));
        let report = first_sender_report(buf.get(..68).unwrap());
        assert!(sources(report.report_blocks).eq([1]));
    }

    #[test]
    fn a_new_identifier_starts_without_what_was_sent_with_the_old_one() {
        let mut participant = reporting(1);
        assert!(send(&mut participant, 3_000, 1000).is_some());
        receive_rtcp(&mut participant, 3_500, ADDRESS_B, &report_of(OWN));

        let mut buf = [0; 64];
        assert_eq!(participant.poll_transmit(&mut buf), Ok(Some(52)));
        let octets = buf.get(..52).unwrap();
        let report = first_sender_report(octets);
        assert_eq!(report.ssrc, SsrcIdentifier::new(100));
        assert_eq!(report.sender_info.rtp_timestamp, Timestamp::new(5_000));
        assert_eq!(report.sender_info.packet_count, 1);
        let compound = CompoundPacket::from_bytes(octets).unwrap();
        assert_eq!(compound.iter().count(), 3);
        let last = Goodbye::try_from(compound.iter().last().unwrap()).unwrap();
        assert_eq!(last, goodbye(&[0, 0, 0, 100]));

        participant.handle_ssrc(SsrcIdentifier::new(200));
        let state = joined(&participant);
        assert!(!state.we_sent);
        assert_eq!(state.last_data, None);
        assert_eq!((state.packet_count, state.octet_count), (0, 0));
        assert_eq!(
            send(&mut participant, 4_000, 1000),
            Some(SsrcIdentifier::new(200))
        );
        assert_eq!(joined(&participant).packet_count, 1);
    }

    #[test]
    fn a_reading_of_the_wallclock_after_leaving_changes_nothing() {
        let mut participant = participant::<4>();
        let reading = (at(1_000), ntp::Timestamp::new(5, 0));
        participant.handle_wallclock(reading.0, reading.1);
        participant.leave(at(1_000));
        assert_left(&mut participant);
        participant.handle_wallclock(at(2_000), ntp::Timestamp::new(60, 0));
        assert_eq!(participant.context.wallclock, reading);
    }

    #[test]
    fn a_member_times_out_after_five_intervals_of_a_receiver_in_a_session_with_senders() {
        for (is_sender, timeout_ms) in [(true, 51_000), (false, 68_000)] {
            let mut participant = participant_with::<4>(LOW_RTCP_BW);
            if is_sender {
                assert!(send(&mut participant, 0, 1000).is_some());
            }
            let compound = report_with_cnames([1]);
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
            assert_eq!(joined(&participant).avg_rtcp_size, 828);

            participant.handle_timeout(at(timeout_ms));
            assert_eq!(participant.context.member_count(), 2);
            participant.handle_timeout(at(timeout_ms.saturating_add(1)));
            assert_eq!(participant.context.member_count(), 1);
        }
    }

    /// Td is 53 * 4 / (10 * 3 / 4) = 28.27 seconds for a receiver. For a sender, it is
    /// 53 / (10 / 4) = 21.2 seconds.
    #[test]
    fn a_sender_among_many_receivers_times_out_members_after_five_intervals_of_a_receiver() {
        let mut participant = participant_with::<4>(LOW_RTCP_BW);
        assert!(send(&mut participant, 0, 1000).is_some());
        let compound = report_with_cnames([1, 2, 3, 4]);
        receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
        assert_eq!(joined(&participant).avg_rtcp_size, 852);

        participant.handle_timeout(at(141_333));
        assert_eq!(participant.context.member_count(), 5);
        participant.handle_timeout(at(141_334));
        assert_eq!(participant.context.member_count(), 1);
    }

    /// 32,000 bits per second, as `RTCP_BW` is, but for one of the two groups only.
    const SENDERS_ONLY: RtcpBandwidth = RtcpBandwidth {
        senders: 32_000,
        receivers: 0,
    };
    const RECEIVERS_ONLY: RtcpBandwidth = RtcpBandwidth {
        senders: 0,
        receivers: 32_000,
    };
    const NO_RTCP: RtcpBandwidth = RtcpBandwidth {
        senders: 0,
        receivers: 0,
    };

    /// Passes the time of each timeout until an interval is over, and returns the type of the
    /// report that is then transmitted, if any.
    fn expire<const N: usize>(participant: &mut Participant<N, 1>) -> Option<PacketType> {
        let mut attempts = 0..10;
        loop {
            assert!(attempts.next().is_some());
            while participant.poll_random() {
                participant.handle_random(FACTOR_ONE);
            }
            let now = participant.poll_timeout().unwrap();
            participant.handle_timeout(now);
            assert!(participant.poll_timeout().unwrap() > now);
            if joined(participant).tp == now && participant.context.random == [None; 2] {
                break;
            }
        }
        let mut buf = [0; 64];
        let len = participant.poll_transmit(&mut buf).unwrap()?;
        let packets = packets_from(OWN, buf.get(..len).unwrap());
        assert_eq!(packets.len(), 2);
        packets.first().map(|(packet_type, _)| *packet_type)
    }

    /// The participant sends one RTP packet after its third interval. It is a sender for the
    /// next two: at the end of the third, the packet is more than two intervals old. The packet
    /// does not bring back a report of the time before.
    #[test]
    fn a_participant_transmits_reports_only_if_there_is_bandwidth_for_it() {
        let sender = Some(PacketType::SENDER_REPORT);
        let receiver = Some(PacketType::RECEIVER_REPORT);
        for (rtcp_bw, as_sender, as_receiver) in [
            (SENDERS_ONLY, sender, None),
            (RECEIVERS_ONLY, sender, receiver),
            (NO_RTCP, None, None),
        ] {
            let mut participant = participant_with::<4>(rtcp_bw);
            for _ in 0..3 {
                assert_eq!(expire(&mut participant), as_receiver, "{rtcp_bw:?}");
            }
            let now = participant.context.tc;
            let sent = participant.send_rtp_packet(
                now,
                Timestamp::new(0),
                now,
                ClockRate::new(8_000),
                160,
            );
            assert!(sent.is_some());
            assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(None));
            for expected in [as_sender, as_sender, as_receiver, as_receiver] {
                assert_eq!(expire(&mut participant), expected, "{rtcp_bw:?}");
            }
        }
    }

    /// A caller that is late can pass two times before it asks for the packet.
    #[test]
    fn a_report_that_is_due_is_dropped_once_the_participant_is_no_sender() {
        for (rtcp_bw, transmitted) in [(SENDERS_ONLY, None), (RECEIVERS_ONLY, Some(44))] {
            let mut participant = participant_with::<4>(rtcp_bw);
            assert!(send(&mut participant, 0, 1000).is_some());
            schedule_first(&mut participant, FACTOR_ONE);
            participant.handle_random(FACTOR_ONE);
            participant.handle_timeout(Instant::new(FIRST_INTERVAL));
            assert!(joined(&participant).transmit_pending);
            participant.handle_timeout(at(60_000));
            assert!(!joined(&participant).we_sent);
            assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(transmitted));
        }
    }

    /// Without bandwidth, the calculated interval is the minimum of 5 seconds.
    #[test]
    fn members_time_out_without_bandwidth_for_receivers_too() {
        for rtcp_bw in [SENDERS_ONLY, RECEIVERS_ONLY, NO_RTCP] {
            let mut participant = participant_with::<4>(rtcp_bw);
            assert!(receive(&mut participant, 0, ADDRESS_A, &packet(1, 10)));
            assert!(receive(&mut participant, 1_000, ADDRESS_A, &packet(1, 11)));
            assert!(!receive(&mut participant, 2_000, ADDRESS_B, &packet(1, 12)));
            participant.handle_timeout(at(26_000));
            assert_eq!(participant.context.member_count(), 2);
            participant.handle_timeout(at_nanos(26_000_000_001));
            assert_eq!(participant.context.member_count(), 1);
            assert!(receive(&mut participant, 27_000, ADDRESS_B, &packet(1, 13)));
        }
    }

    /// Td is 5 * 53 * 8 / 80 = 26.5 seconds: all 5 members share the bandwidth for
    /// senders, whether the participant is one or not.
    #[test]
    fn without_bandwidth_for_receivers_the_timeout_is_for_all_members_sharing_the_rest() {
        for is_sender in [false, true] {
            let mut participant = participant_with::<4>(RtcpBandwidth {
                senders: 80,
                receivers: 0,
            });
            if is_sender {
                assert!(send(&mut participant, 0, 1000).is_some());
            }
            let compound = report_with_cnames([1, 2, 3, 4]);
            receive_rtcp(&mut participant, 0, RTCP_ADDRESS_A, &compound);
            assert_eq!(joined(&participant).avg_rtcp_size, 852);

            participant.handle_timeout(at(132_500));
            assert_eq!(participant.context.member_count(), 5);
            participant.handle_timeout(at(132_501));
            assert_eq!(participant.context.member_count(), 1);
        }
    }

    /// The only RTP packet of the participant is a second old, or a minute.
    #[test]
    fn a_participant_leaves_with_a_bye_packet_only_if_there_is_bandwidth_for_it() {
        for (rtcp_bw, leaves_at, is_sender, expected) in [
            (SENDERS_ONLY, 1_000, true, Some(52)),
            (SENDERS_ONLY, 60_000, false, None),
            (RECEIVERS_ONLY, 1_000, true, Some(52)),
            (RECEIVERS_ONLY, 60_000, false, Some(52)),
            (NO_RTCP, 1_000, true, None),
            (NO_RTCP, 60_000, false, None),
        ] {
            let mut participant = participant_with::<4>(rtcp_bw);
            schedule_first(&mut participant, FACTOR_ONE);
            assert!(send(&mut participant, 0, 1000).is_some());
            participant.handle_timeout(at(leaves_at));
            assert_eq!(joined(&participant).we_sent, is_sender);
            participant.leave(at(leaves_at));
            assert_eq!(participant.poll_transmit(&mut [0; 52]), Ok(expected));
            assert_left(&mut participant);
        }
    }

    /// The first interval is 80 * 8 / 80 = 8 seconds divided by e-3/2: the bandwidth for
    /// senders is not for one sender alone, because one that is leaving no longer is one.
    #[test]
    fn without_bandwidth_for_receivers_the_bye_packet_of_a_sender_waits_in_a_large_session() {
        let mut participant = participant_with::<64>(RtcpBandwidth {
            senders: 80,
            receivers: 0,
        });
        assert!(send(&mut participant, 0, 1000).is_some());
        for ssrc in 1..=50 {
            receive_rtcp(&mut participant, 3_000, RTCP_ADDRESS_A, &report_of(ssrc));
        }
        participant.handle_random(FACTOR_ONE);
        participant.leave(LEAVE);
        assert_eq!(participant.poll_transmit(&mut [0; 52]), Ok(None));
        let goodbye = at_nanos(10_566_625_074);
        assert_eq!(participant.poll_timeout(), Some(goodbye));
        participant.handle_random(FACTOR_ONE);
        participant.handle_timeout(goodbye);
        assert_eq!(participant.poll_transmit(&mut [0; 52]), Ok(Some(52)));
        assert_left(&mut participant);
    }

    /// The participant has sent an RTP packet before the collision or not, and has become a
    /// receiver again or not.
    #[test]
    fn a_collision_leads_to_a_bye_packet_if_there_is_any_bandwidth() {
        for (rtcp_bw, has_sent, expected) in [
            (SENDERS_ONLY, true, Some(52)),
            (SENDERS_ONLY, false, None),
            (RECEIVERS_ONLY, true, Some(52)),
            (NO_RTCP, true, None),
        ] {
            for (collides_at, is_sender) in [(1_000, has_sent), (60_000, false)] {
                let mut participant = participant_with::<4>(rtcp_bw);
                schedule_first(&mut participant, FACTOR_ONE);
                if has_sent {
                    assert!(send(&mut participant, 0, 1000).is_some());
                }
                participant.handle_timeout(at(collides_at));
                assert_eq!(joined(&participant).we_sent, is_sender);
                assert!(receive(
                    &mut participant,
                    collides_at,
                    ADDRESS_A,
                    &packet(OWN, 10)
                ));
                assert!(participant.poll_ssrc());
                assert_eq!(participant.poll_transmit(&mut [0; 52]), Ok(expected));
                participant.handle_ssrc(SsrcIdentifier::new(200));
                assert_eq!(joined(&participant).ssrc, SsrcIdentifier::new(200));
            }
        }
    }

    /// It is for the SSRC identifier that collided, and not for leaving. The participant was a
    /// sender until the collision or not.
    #[test]
    fn a_bye_packet_after_a_collision_is_transmitted_by_a_participant_that_leaves_before_it() {
        for (rtcp_bw, expected) in [
            (SENDERS_ONLY, Some(52)),
            (RECEIVERS_ONLY, Some(52)),
            (NO_RTCP, None),
        ] {
            for (collides_at, is_sender) in [(1_000, true), (60_000, false)] {
                let mut participant = participant_with::<4>(rtcp_bw);
                schedule_first(&mut participant, FACTOR_ONE);
                assert!(send(&mut participant, 0, 1000).is_some());
                participant.handle_timeout(at(collides_at));
                assert_eq!(joined(&participant).we_sent, is_sender);
                assert!(receive(
                    &mut participant,
                    collides_at,
                    ADDRESS_A,
                    &packet(OWN, 10)
                ));
                participant.leave(at(collides_at));
                assert_eq!(participant.poll_transmit(&mut [0; 52]), Ok(expected));
                assert_left(&mut participant);
            }
        }
    }

    /// The participant is no longer a sender with its new SSRC identifier.
    #[test]
    fn a_report_that_was_due_before_a_collision_needs_bandwidth_for_receivers() {
        for (rtcp_bw, transmitted) in [(SENDERS_ONLY, None), (RECEIVERS_ONLY, Some(24))] {
            let mut participant = participant_with::<4>(rtcp_bw);
            assert!(send(&mut participant, 0, 1000).is_some());
            schedule_first(&mut participant, FACTOR_ONE);
            participant.handle_random(FACTOR_ONE);
            participant.handle_timeout(Instant::new(FIRST_INTERVAL));
            assert!(receive(
                &mut participant,
                2_100,
                ADDRESS_A,
                &packet(OWN, 10)
            ));
            assert!(awaiting_ssrc(&participant).joined.transmit_pending);
            assert!(participant.poll_transmit(&mut [0; 64]).unwrap().is_some());
            participant.handle_ssrc(SsrcIdentifier::new(200));
            assert_eq!(participant.poll_transmit(&mut [0; 64]), Ok(transmitted));
        }
    }

    /// What `transmitted_with` counts.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Transmitted {
        reports: u32,
        goodbyes_after_a_collision: u32,
        goodbyes_after_leaving: u32,
    }

    /// Passes 1,000 random inputs (from `SplitMix64`) and then leaves. Checks that each compound
    /// packet is one for which there is bandwidth, and that the participant leaves in the end.
    ///
    /// Now and then, a minute passes, after which the participant is no sender, or the caller does
    /// not ask for a packet or pass an identifier at once. Without bandwidth for receivers, only a
    /// sender leaves with a BYE packet, or a participant that still has to transmit the one after
    /// a collision.
    fn transmitted_with<const N: usize>(
        rtcp_bw: RtcpBandwidth,
        sends: bool,
        seed: u64,
        transmitted: &mut Transmitted,
    ) {
        let mut state = seed;
        let mut random = move |limit: u64| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)).checked_rem(limit).unwrap()
        };
        let mut participant = participant_with::<N>(rtcp_bw);
        let (mut now, mut own, mut sequence_number) = (0_u64, OWN, 0_u16);
        let (mut has_sent, mut leaves_with_goodbye) = (false, false);
        for step in 0..1_400 {
            let elapsed = if random(40) == 0 {
                60_000
            } else {
                random(2_500)
            };
            now = now.wrapping_add(elapsed);
            let octet = u8::try_from(random(12)).unwrap().wrapping_add(1);
            let ssrc = u32::from(octet);
            sequence_number = sequence_number.wrapping_add(1);
            match random(40) {
                0..=13 => {
                    _ = receive(
                        &mut participant,
                        now,
                        ADDRESS_A,
                        &packet(ssrc, sequence_number),
                    )
                }
                14..=22 => receive_rtcp(&mut participant, now, RTCP_ADDRESS_A, &report_of(ssrc)),
                23 => {
                    let compound = report_of(ssrc).with(&goodbye(&[0, 0, 0, octet]));
                    receive_rtcp(&mut participant, now, RTCP_ADDRESS_A, &compound);
                }
                24 => {
                    _ = receive(
                        &mut participant,
                        now,
                        ADDRESS_B,
                        &packet(own, sequence_number),
                    )
                }
                25 => receive_rtcp(&mut participant, now, ADDRESS_B, &report_of(own)),
                26..=31 if sends => has_sent |= send(&mut participant, now, 0).is_some(),
                _ => {}
            }
            if step == 1_000 {
                leaves_with_goodbye = match participant.state {
                    State::Joined(state) => state.we_sent,
                    State::AwaitingSsrc(state) => state.goodbye_pending,
                    State::Leaving(_) | State::Left => false,
                };
                participant.leave(at(now));
            }

            loop {
                while participant.poll_random() {
                    participant.handle_random(u32::try_from(random(1 << 32)).unwrap());
                }
                if participant
                    .poll_timeout()
                    .is_some_and(|timeout| timeout <= at(now))
                {
                    participant.handle_timeout(at(now));
                }
                if random(4) == 0 {
                    break;
                }
                let before = participant.state;
                let has_written = participant.poll_transmit(&mut [0; 512]).unwrap().is_some();
                if has_written {
                    let (count, is_for_senders) = match before {
                        State::Joined(state) => (&mut transmitted.reports, state.we_sent),
                        State::AwaitingSsrc(_) => {
                            (&mut transmitted.goodbyes_after_a_collision, true)
                        }
                        State::Leaving(_) | State::Left => {
                            (&mut transmitted.goodbyes_after_leaving, leaves_with_goodbye)
                        }
                    };
                    *count = count.wrapping_add(1);
                    assert!(
                        rtcp_bw.receivers > 0
                            || (rtcp_bw.senders > 0 && has_sent && is_for_senders),
                        "{rtcp_bw:?}, seed {seed}: {before:?}"
                    );
                }
                if participant.poll_ssrc() {
                    own = own.wrapping_add(1);
                    participant.handle_ssrc(SsrcIdentifier::new(own));
                } else if !has_written {
                    break;
                }
            }
        }
        assert_eq!(participant.state, State::Left, "{rtcp_bw:?}, seed {seed}");
    }

    /// The table has room for all 12 sources, or for 4 of them.
    #[test]
    fn nothing_is_transmitted_without_bandwidth_whatever_the_inputs_are() {
        for (rtcp_bw, sends, transmits) in [
            (SENDERS_ONLY, true, true),
            (SENDERS_ONLY, false, false),
            (RECEIVERS_ONLY, true, true),
            (NO_RTCP, true, false),
        ] {
            let mut transmitted = Transmitted::default();
            for seed in 0..20 {
                transmitted_with::<4>(rtcp_bw, sends, seed, &mut transmitted);
                transmitted_with::<16>(rtcp_bw, sends, seed, &mut transmitted);
            }
            if transmits {
                assert!(transmitted.reports > 0, "{rtcp_bw:?}");
                assert!(transmitted.goodbyes_after_a_collision > 0, "{rtcp_bw:?}");
                assert!(transmitted.goodbyes_after_leaving > 0, "{rtcp_bw:?}");
            } else {
                assert_eq!(transmitted, Transmitted::default(), "{rtcp_bw:?}");
            }
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_octet_count_wraps_around() {
        let mut participant = participant::<4>();
        for (payload_len, octet_count) in [(0x1_0000_0005, 5), (usize::MAX, 4)] {
            let ssrc = participant.send_rtp_packet(
                at(0),
                Timestamp::new(0),
                at(0),
                ClockRate::new(8_000),
                payload_len,
            );
            assert!(ssrc.is_some());
            assert_eq!(joined(&participant).octet_count, octet_count);
        }
    }
}
