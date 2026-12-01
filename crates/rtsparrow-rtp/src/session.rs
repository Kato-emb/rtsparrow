//! The receiving side of an RTP session: the sources heard, the sequence
//! numbers of their packets, their reception statistics, and their sender
//! reports.

mod sequence_numbers;

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use core::fmt;
use core::num::NonZeroU32;
use core::time::Duration;

use crate::packet::{self, Packet, PayloadType, Ssrc, Timestamp};
use crate::rtcp;
use sequence_numbers::{Outcome, SequenceNumbers};

/// The default of [`Config::with_max_sources`].
const DEFAULT_MAX_SOURCES: usize = 64;
/// The payload types the 7-bit field holds.
const PAYLOAD_TYPES: usize = 128;

/// The state of the receiving side of one RTP session: the sources it has
/// heard, each with the sequence numbers of its packets, its reception
/// statistics and its last sender report.
///
/// RTP session, RFC 3550 §3; source identifier table, RFC 3550 §8.2
///
/// Each datagram is passed to [`handle_rtp_packet`](Self::handle_rtp_packet)
/// or [`handle_compound_rtcp_packet`](Self::handle_compound_rtcp_packet),
/// with the time it arrived. Each returns one result, and keeps nothing of the
/// datagram but what [`Source`] reads back. A rejected datagram changes nothing
/// but, for an RTP packet, the state of its source, and the session can take
/// the next datagram after any result. The times passed are the caller's,
/// counted from a point of its choosing. For the interarrival jitter, each
/// time of arrival is converted to whole RTP timestamp units of the clock rate,
/// the fraction of a unit dropped, before the differences are taken; so moving
/// the point the times are counted from by a fraction of a unit can change the
/// jitter.
///
/// A source is created by its first RTP packet, which is returned as any
/// other, or by a sender report or a CNAME it is described by. Following the
/// procedure of RFC 3550 Appendix A.1, the sequence numbers of a source are
/// checked against a range once they have been consecutive; until then, every
/// packet of it is returned, whatever its sequence number, and none is
/// counted in its reception statistics. A CNAME makes the source valid
/// ([`Source::is_valid`]) but leaves its sequence numbers as they are: they are
/// checked and counted only from when they have been consecutive. The session tracks at most
/// [`Config::with_max_sources`] sources; when that many are tracked, a
/// datagram that would add one is rejected with
/// [`Rejected::SourceIdentifierTableFull`], and the sources already tracked are
/// kept.
#[derive(Debug, Clone)]
pub struct Session {
    max_sources: usize,
    clock_rates: [Option<ClockRate>; PAYLOAD_TYPES],
    sources: BTreeMap<u32, Source>,
}

impl Session {
    /// Starts a session that has heard no source.
    pub fn new(config: Config) -> Self {
        Self {
            max_sources: config.max_sources,
            clock_rates: config.clock_rates,
            sources: BTreeMap::new(),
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
            Entry::Vacant(entry) => entry.insert(Source::new()),
        };
        let outcome = match &mut source.sequence_numbers {
            Some(sequence_numbers) => sequence_numbers.handle(sequence_number, arrival),
            None => {
                let (sequence_numbers, outcome) = SequenceNumbers::new(sequence_number);
                source.sequence_numbers = Some(sequence_numbers);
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

    /// Takes one datagram that arrived at `now` as a compound RTCP packet.
    ///
    /// Every RTCP packet of the datagram is read before any is applied, and
    /// then each is applied in turn:
    ///
    /// - a sender report replaces the last sender report of its source,
    ///   which [`Source::last_sender_report`] reads, received at `now`;
    /// - a chunk of a source description that carries a CNAME makes its
    ///   source valid. The CNAME itself is not kept;
    /// - every other packet, and every other chunk, changes nothing.
    ///
    /// Both create the source when the session has not heard it. Which packet
    /// comes first, and whether a CNAME is present, is not checked, so a
    /// reduced-size RTCP packet (RFC 5506) is taken as well.
    ///
    /// # Errors
    ///
    /// The session does not change on either.
    ///
    /// - [`Rejected::InvalidRtcpPacket`]: an RTCP packet of the datagram fails
    ///   to read, or the datagram is empty.
    /// - [`Rejected::SourceIdentifierTableFull`]: the sources the datagram
    ///   would create do not fit in the sources the session may track; the
    ///   SSRC is that of the first one that does not.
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
        for packet in rtcp::CompoundPacket::new(bytes).iter() {
            match packet.map_err(Rejected::InvalidRtcpPacket)? {
                rtcp::Packet::SenderReport(report) => {
                    let is_tracked = self.sources.contains_key(&report.ssrc.get());
                    if let Some(learned) = staged.source(report.ssrc, is_tracked) {
                        learned.last_sender_report = Some(LastSenderReport {
                            ntp_timestamp: report.ntp_timestamp,
                            rtp_timestamp: report.rtp_timestamp,
                            received: now,
                        });
                    }
                }
                rtcp::Packet::SourceDescription(description) => {
                    for chunk in description.chunks.iter().filter(|chunk| {
                        chunk
                            .items
                            .iter()
                            .any(|item| item.item_type == rtcp::ItemType::CNAME)
                    }) {
                        let is_tracked = self.sources.contains_key(&chunk.ssrc.get());
                        if let Some(learned) = staged.source(chunk.ssrc, is_tracked) {
                            learned.cname = Cname::Received;
                        }
                    }
                }
                rtcp::Packet::ReceiverReport(_)
                | rtcp::Packet::Goodbye(_)
                | rtcp::Packet::ApplicationDefined(_)
                | rtcp::Packet::Unknown(_) => {}
            }
        }
        if let Some(ssrc) = staged.first_that_does_not_fit {
            return Err(Rejected::SourceIdentifierTableFull { ssrc });
        }
        for (ssrc, learned) in staged.sources {
            let source = self.sources.entry(ssrc).or_insert_with(Source::new);
            if let Some(report) = learned.last_sender_report {
                source.last_sender_report = Some(report);
            }
            if learned.cname == Cname::Received {
                source.cname = Cname::Received;
            }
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
}

/// The settings of a [`Session`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Config {
    max_sources: usize,
    clock_rates: [Option<ClockRate>; PAYLOAD_TYPES],
}

impl Config {
    /// The default settings, with no clock rate set.
    pub fn new() -> Self {
        Self {
            max_sources: DEFAULT_MAX_SOURCES,
            clock_rates: [None; PAYLOAD_TYPES],
        }
    }

    /// Sets how many sources the session tracks at once; 64 by default.
    ///
    /// A datagram that would add a source is rejected while that many are
    /// tracked. With 0, every RTP packet is rejected.
    #[must_use]
    pub fn with_max_sources(mut self, max_sources: usize) -> Self {
        self.max_sources = max_sources;
        self
    }

    /// Sets the clock rate of the RTP timestamps of `payload_type`, replacing
    /// the one set before.
    ///
    /// The session rejects an RTP packet of a payload type with no clock rate
    /// set.
    #[must_use]
    pub fn with_clock_rate(mut self, payload_type: PayloadType, clock_rate: ClockRate) -> Self {
        // A payload type is below `PAYLOAD_TYPES`, so the slot is always
        // there.
        if let Some(slot) = self.clock_rates.get_mut(usize::from(payload_type.get())) {
            *slot = Some(clock_rate);
        }
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// The rate of the clock of the RTP timestamps of a payload type, in Hz.
///
/// RTP timestamp clock rate, RFC 3550 §13
#[doc(alias = "RTP timestamp clock rate")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClockRate(NonZeroU32);

impl ClockRate {
    /// The clock rate, in Hz.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for ClockRate {
    type Error = ClockRateZero;

    /// Takes a clock rate in Hz.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRateZero`] for 0.
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        NonZeroU32::new(value).map(Self).ok_or(ClockRateZero(value))
    }
}

/// A clock rate of 0 Hz, which no time converts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClockRateZero(u32);

impl ClockRateZero {
    /// The value that was given.
    pub fn value(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ClockRateZero {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "clock rate {} is not above 0", self.0)
    }
}

impl core::error::Error for ClockRateZero {}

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
    cname: Cname,
    last_sender_report: Option<LastSenderReport>,
}

impl Source {
    /// Whether the source is valid: its RTP packets have been in sequence,
    /// or a source description has carried a CNAME for it (RFC 3550 §6.2.1).
    pub fn is_valid(&self) -> bool {
        self.cname == Cname::Received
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

    /// A source no packet has come from yet.
    fn new() -> Self {
        Self {
            sequence_numbers: None,
            cname: Cname::NotReceived,
            last_sender_report: None,
        }
    }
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

/// Whether a source description has carried a CNAME for a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cname {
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

    /// What is learned of `ssrc`, where it is tracked (`is_tracked`) or fits;
    /// `None` where it does not fit.
    fn source(&mut self, ssrc: Ssrc, is_tracked: bool) -> Option<&mut Learned> {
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
}

/// What the RTCP packets of a compound packet tell of one source: the last
/// sender report among them, and whether one carried a CNAME for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Learned {
    last_sender_report: Option<LastSenderReport>,
    cname: Cname,
}

impl Learned {
    const NOTHING: Self = Self {
        last_sender_report: None,
        cname: Cname::NotReceived,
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
    use alloc::vec;
    use alloc::vec::Vec;

    use super::sequence_numbers::tests::extended;
    use super::*;

    pub(super) const SSRC: u32 = 0x1234_5678;

    /// Settings with the clock rates of the payload types of the packets
    /// here: 90000 Hz for 96, and 8000 Hz for 0 (RFC 3551 §6, PCMU).
    pub(super) fn config() -> Config {
        Config::new()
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
                &mut Session::new(config().with_max_sources(max_sources)),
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
        let mut session = Session::new(config().with_max_sources(max_sources));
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
        let mut h264_alone = Session::new(config());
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
    fn sources_that_take_turns_are_tracked_apart() {
        let packets = [(1, 1000), (2, 5000), (1, 1001), (2, 5001), (1, 1002)]
            .map(|(ssrc, sequence_number)| packet(ssrc, sequence_number));
        let [first, second, third, fourth, fifth] = &packets;
        assert_eq!(
            handle_all(&mut Session::new(config()), &packets),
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
            handle_all(&mut Session::new(config().with_max_sources(2)), &packets),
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
            Session::new(config().with_max_sources(0)).handle_rtp_packet(Duration::ZERO, &bytes),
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
                &mut Session::new(config()),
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
    fn a_clock_rate_of_zero_is_out_of_range() {
        assert_eq!(
            [ClockRate::try_from(1), ClockRate::try_from(0)],
            [Ok(ClockRate(NonZeroU32::MIN)), Err(ClockRateZero(0))]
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
                &mut Session::new(Config::default().with_clock_rate(
                    PayloadType::try_from(96).unwrap(),
                    ClockRate::try_from(90_000).unwrap()
                )),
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
    /// An empty receiver report of SSRC 0x0a0b0c0d; a source description of
    /// three chunks: 0x0a0b0c0d with a CNAME, 0x11111111 with no item, and
    /// 0x22222222 with a CNAME; and a goodbye of the three, as aiortc wrote
    /// them; see tests/fixtures/aiortc/README.md.
    const AIORTC_CNAMES: &[u8] = include_bytes!("../tests/fixtures/aiortc/rtcp/0004.bin");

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
        let mut session = Session::new(config());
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
        let mut session = Session::new(config());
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
        let mut without = Session::new(config());
        let mut with = Session::new(config());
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
        let mut session = Session::new(config());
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
            let mut session = Session::new(config().with_max_sources(max_sources));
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
        let mut session = Session::new(config());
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
        let mut session = Session::new(config().with_max_sources(1));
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
        let mut session = Session::new(config());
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
    fn receiver_reports_goodbyes_application_defined_packets_and_chunks_without_a_cname_change_nothing()
     {
        // An application-defined packet that Pion wrote, and a receiver report
        // and a goodbye that aiortc wrote; see tests/fixtures/pion/README.md
        // and tests/fixtures/aiortc/README.md.
        let datagrams: [&[u8]; 2] = [
            include_bytes!("../tests/fixtures/pion/rtcp/0000.bin"),
            include_bytes!("../tests/fixtures/aiortc/rtcp/0002.bin"),
        ];
        let mut session = Session::new(config());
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
        let mut session = Session::new(config());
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
}
