//! Sessions of several participants of this crate. Each packet that one of them transmits
//! reaches all others at once, and nothing else does.
//!
//! What RFC 3550 §6.2 and §6.3 want from the RTCP transmission interval shows only here: the
//! participants together keep to the RTCP bandwidth, also when many join or leave at once.
//! The RFC says so without numbers. The limits are the choice of this project: wide enough
//! that 1,000 seeds pass, and narrow enough to notice a participant without the rule that the
//! test is for.
//!
//! B is the RTCP bandwidth in octets per second, and all octets are with the headers of UDP
//! and IPv4.

use core::ops::Range;
use std::collections::BTreeSet;

use super::*;

/// For limits on what many random numbers lead to.
const SEEDS_FOR_STATISTICS: u64 = 4;

const fn at(seconds: u64) -> Instant {
    Instant::new(Duration::from_secs(seconds))
}

/// `octets` per second, for senders only.
fn for_senders_only(octets: u32) -> RtcpBandwidth {
    RtcpBandwidth {
        senders: u64::from(octets).saturating_mul(8),
        receivers: 0,
    }
}

/// An RTCP packet that a participant has transmitted.
struct Transmission {
    time: Instant,
    /// The index of the participant.
    from: usize,
    octets: Vec<u8>,
}

/// The SSRC identifiers in an RTCP packet that a participant has transmitted.
#[derive(Debug, PartialEq)]
struct Identifiers {
    /// That of the report and of the SDES packet, which every packet starts with.
    report: SsrcIdentifier,
    /// Those in each BYE packet. There is nothing else after the SDES packet.
    goodbyes: Vec<Vec<SsrcIdentifier>>,
}

impl Identifiers {
    fn of(octets: &[u8]) -> Self {
        let compound = rtcp::CompoundPacket::from_bytes(octets).unwrap();
        let mut packets = compound.iter();
        let report = rtcp::ReceiverReport::try_from(packets.next().unwrap()).unwrap();
        let description = rtcp::SourceDescription::try_from(packets.next().unwrap()).unwrap();
        let described = description.chunks.iter().map(|chunk| chunk.ssrc);
        assert!(described.eq([report.ssrc]));
        let goodbyes = packets.map(|packet| {
            let goodbye = rtcp::Goodbye::try_from(packet).unwrap();
            goodbye.sources.iter().collect()
        });
        Self {
            report: report.ssrc,
            goodbyes: goodbyes.collect(),
        }
    }

    /// Those of a report with `ssrc` and no BYE packet.
    const fn report(ssrc: SsrcIdentifier) -> Self {
        Self {
            report: ssrc,
            goodbyes: Vec::new(),
        }
    }

    /// Those of a report with `ssrc` and one BYE packet, for `ssrc` only.
    fn goodbye(ssrc: SsrcIdentifier) -> Self {
        Self {
            report: ssrc,
            goodbyes: vec![vec![ssrc]],
        }
    }
}

/// The participants of a session, and the network between them.
///
/// The same seed gives the same transmissions. If several things are to happen at the same
/// time, the RTP packets come first, and then the participants in the order of their indexes.
struct Network<const N: usize = 64> {
    /// Each with its source transport address.
    participants: Vec<(SocketAddr, Participant<N, 1>)>,
    /// How many of the participants, from the first on, send an RTP packet every 5 seconds.
    senders: usize,
    next_rtp: Instant,
    sequence_number: u16,
    /// Whether the packets reach the other participants.
    connected: bool,
    random: Random,
    now: Instant,
    transmissions: Vec<Transmission>,
}

impl Network {
    /// Each member table has room for more members than the session has.
    fn new(seed: u64, ssrcs: impl IntoIterator<Item = u32>, rtcp_bw: u32) -> Self {
        Self::with_capacity(seed, ssrcs, rtcp_bandwidth(rtcp_bw))
    }
}

impl<const N: usize> Network<N> {
    /// A participant for each SSRC identifier joins at 0. Each has its own CNAME of 13 octets.
    fn with_capacity(
        seed: u64,
        ssrcs: impl IntoIterator<Item = u32>,
        rtcp_bw: RtcpBandwidth,
    ) -> Self {
        let participants = (1..).zip(ssrcs).map(|(host, ssrc)| {
            let participant = Participant::new(
                at(0),
                SsrcIdentifier::new(ssrc),
                format!("participant{host:02}").as_bytes(),
                [(PCMU, CLOCK_RATE)],
                rtcp_bw,
                LOWER_LAYER_HEADERS,
            );
            (address(host), participant.unwrap())
        });
        Self {
            participants: participants.collect(),
            senders: 0,
            next_rtp: at(0),
            sequence_number: 0,
            connected: true,
            random: Random(seed),
            now: at(0),
            transmissions: Vec::new(),
        }
    }

    /// Lets the time pass until `end`.
    fn run_until(&mut self, end: Instant) {
        self.exchange_rtcp();
        loop {
            let participants = self.participants.iter().enumerate();
            let timeout = participants
                .filter_map(|(index, (_, participant))| Some((participant.poll_timeout()?, index)))
                .min()
                .filter(|(time, _)| *time < end);
            let next = timeout.map_or(end, |(time, _)| time);
            if self.senders > 0 && self.next_rtp <= next && self.next_rtp < end {
                self.now = self.next_rtp;
                self.send_rtp();
            } else if let Some((time, index)) = timeout {
                self.now = time.max(self.now);
                let (_, participant) = self.participants.get_mut(index).unwrap();
                participant.handle_timeout(self.now);
                self.exchange_rtcp();
            } else {
                self.now = end;
                return;
            }
        }
    }

    /// Each sender sends an RTP packet.
    fn send_rtp(&mut self) {
        let now = self.now;
        for from in 0..self.senders {
            let (address, sender) = self.participants.get_mut(from).unwrap();
            let address = *address;
            let timestamp = Timestamp::new(0);
            let ssrc = sender
                .send_rtp_packet(now, timestamp, now, CLOCK_RATE, 160)
                .unwrap();
            let packet = rtp_packet(ssrc, self.sequence_number);
            for receiver in self.others(from) {
                receiver.handle_rtp_packet(now, address, &packet).unwrap();
            }
        }
        self.sequence_number = self.sequence_number.wrapping_add(1);
        self.next_rtp = self.now.checked_add(Duration::from_secs(5)).unwrap();
    }

    /// Lets the participants transmit until none has an RTCP packet left. After each packet, it
    /// is the turn of the first participant that has one.
    fn exchange_rtcp(&mut self) {
        while (0..self.participants.len()).any(|from| self.transmit_rtcp(from)) {}
    }

    /// Passes the next RTCP packet of a participant to the others. Returns whether it had one.
    fn transmit_rtcp(&mut self, from: usize) -> bool {
        let (address, participant) = self.participants.get_mut(from).unwrap();
        let address = *address;
        while participant.poll_random() {
            participant.handle_random(self.random.number());
        }
        while participant.poll_ssrc() {
            participant.handle_ssrc(SsrcIdentifier::new(self.random.number()));
        }
        let mut buf = [0; 1_500];
        let Some(len) = participant.poll_transmit(&mut buf).unwrap() else {
            return false;
        };
        let octets = buf.get(..len).unwrap();
        let compound = rtcp::CompoundPacket::from_bytes(octets).unwrap();
        let now = self.now;
        for receiver in self.others(from) {
            receiver
                .handle_compound_rtcp_packet(now, address, compound)
                .unwrap();
        }
        self.transmissions.push(Transmission {
            time: now,
            from,
            octets: octets.to_vec(),
        });
        true
    }

    /// The participants that a packet of the participant `from` reaches.
    fn others(&mut self, from: usize) -> impl Iterator<Item = &mut Participant<N, 1>> {
        let connected = self.connected;
        let participants = self.participants.iter_mut().enumerate();
        participants
            .filter(move |(index, _)| connected && *index != from)
            .map(|(_, (_, participant))| participant)
    }

    /// The octets that the participants with the indexes `from` transmitted during `time`.
    fn octets(&self, time: Range<Instant>, from: Range<usize>) -> u64 {
        let transmissions = self.transmissions.iter();
        transmissions
            .filter(|transmission| {
                time.contains(&transmission.time) && from.contains(&transmission.from)
            })
            .map(|transmission| {
                let len = u64::try_from(transmission.octets.len()).unwrap();
                len.saturating_add(LOWER_LAYER_HEADERS.into())
            })
            .sum()
    }

    /// The identifiers in each RTCP packet that the receiver `from` has transmitted, in order.
    fn history(&self, from: usize) -> Vec<Identifiers> {
        let transmissions = self.transmissions.iter();
        transmissions
            .filter(|transmission| transmission.from == from)
            .map(|transmission| Identifiers::of(&transmission.octets))
            .collect()
    }

    /// The sources that the participant `from` reported on during `time`.
    fn reported(&self, time: &Range<Instant>, from: usize) -> BTreeSet<u32> {
        let transmissions = self.transmissions.iter();
        transmissions
            .filter(|transmission| transmission.from == from && time.contains(&transmission.time))
            .flat_map(|transmission| {
                let compound = rtcp::CompoundPacket::from_bytes(&transmission.octets).unwrap();
                let packet = compound.iter().next().unwrap();
                let blocks = if packet.packet_type == rtcp::PacketType::SENDER_REPORT {
                    rtcp::SenderReport::try_from(packet).unwrap().report_blocks
                } else {
                    rtcp::ReceiverReport::try_from(packet)
                        .unwrap()
                        .report_blocks
                };
                blocks.iter().map(|block| block.ssrc.get())
            })
            .collect()
    }
}

/// Checks that during `time` the senders transmit a quarter of `octets`, the receivers three
/// quarters, and all together `octets`, each within 10%.
#[track_caller]
fn assert_shares<const N: usize>(
    seed: u64,
    network: &Network<N>,
    time: Range<Instant>,
    octets: u64,
) {
    let (senders, all) = (network.senders, network.participants.len());
    let fortieth = octets / 40;
    for (name, from, share) in [
        ("senders", 0..senders, 10),
        ("receivers", senders..all, 30),
        ("all", 0..all, 40),
    ] {
        let transmitted = network.octets(time.clone(), from);
        assert_octets(seed, name, transmitted, fortieth.saturating_mul(share));
    }
}

/// Checks that `transmitted` is within 10% of `expected`.
#[track_caller]
fn assert_octets(seed: u64, name: &str, transmitted: u64, expected: u64) {
    assert!(
        transmitted.abs_diff(expected) <= expected / 10,
        "seed {seed}, {name}: {transmitted} octets, not {expected}"
    );
}

/// Checks that the participants transmit at most `limit` octets in any 5 seconds.
#[track_caller]
fn assert_peak<const N: usize>(seed: u64, network: &Network<N>, limit: u64) {
    for transmission in &network.transmissions {
        let start = transmission.time;
        let end = start.checked_add(Duration::from_secs(5)).unwrap();
        let octets = network.octets(start..end, 0..network.participants.len());
        assert!(octets <= limit, "seed {seed}: {octets} from {start:?}");
    }
}

/// A steady session of 1 sender and 3 receivers, with B = 20, for 4,400 seconds from 130
/// seconds on. Each participant transmits about 260 RTCP packets.
///
/// All together transmit B, the sender a quarter of it and the receivers the rest
/// (RFC 3550 §6.2), each within 10%. Without timer reconsideration, or without the division by
/// e - 3/2 that makes up for it, the session would be about 20% off.
///
/// The sender gets only about 96% of its quarter. All transmit equally often, and its packets
/// of 80 octets are smaller than the average of 83, as it has no report blocks to send. With
/// 1,000 seeds, it is at most 8% below its quarter.
#[test]
fn steady_session_of_4() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::new(seed, 1..=4, 20);
        network.senders = 1;
        network.run_until(at(4_530));
        assert_shares(seed, &network, at(130)..at(4_530), 20 * 4_400);
    }
}

/// A steady session of 5 senders and 45 receivers, with B = 300, for 360 seconds from 110
/// seconds on. Each participant transmits about 12 RTCP packets.
///
/// The limits are those of `steady_session_of_4`. Each participant transmits fewer packets,
/// but there are more participants.
#[test]
fn steady_session_of_50() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::new(seed, 1..=50, 300);
        network.senders = 5;
        network.run_until(at(470));
        assert_shares(seed, &network, at(110)..at(470), 300 * 360);
    }
}

/// The session of `steady_session_of_50`, but the member tables have room for 16 members only,
/// and the 5 senders send their first RTP packet after 60 seconds, when receivers have taken
/// all places.
///
/// The limits are the same, from 50 seconds after that on. And each participant reports on all
/// senders: without a place for them, it would count too few senders and report on few of them.
#[test]
fn steady_session_with_more_receivers_than_places() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::<16>::with_capacity(seed, 1..=50, rtcp_bandwidth(300));
        network.run_until(at(60));
        network.senders = 5;
        network.next_rtp = at(60);
        network.run_until(at(470));
        let time = at(110)..at(470);
        for (from, own) in (1..=50).enumerate() {
            let others = (1..=5).filter(|ssrc| *ssrc != own).collect();
            let reported = network.reported(&time, from);
            assert_eq!(reported, others, "seed {seed}: {from}");
        }
        assert_shares(seed, &network, time, 300 * 360);
    }
}

/// The session of `steady_session_of_50`, but with 20 senders, and the member tables have room
/// for 4 members only.
///
/// The limit is 10%, as for all together there. More than a quarter of the participants are
/// senders, so all of them share B alike (RFC 3550 §6.2). If each counted only the senders in
/// its table, they would transmit about one and a half times B.
#[test]
fn steady_session_with_more_senders_than_places() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::<4>::with_capacity(seed, 1..=50, rtcp_bandwidth(300));
        network.senders = 20;
        network.run_until(at(470));
        let transmitted = network.octets(at(110)..at(470), 0..50);
        assert_octets(seed, "all", transmitted, 300 * 360);
    }
}

/// The session of `steady_session_of_50`, but with B = 60, and all of it for senders.
///
/// The 5 senders transmit B, within 10% as there, and the receivers nothing, not even before they
/// know the senders or when they leave. B is lower, because 5 senders alone would not use up 300
/// with the minimum interval.
#[test]
fn steady_session_without_bandwidth_for_receivers() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::<64>::with_capacity(seed, 1..=50, for_senders_only(60));
        network.senders = 5;
        network.run_until(at(470));
        let transmitted = network.octets(at(110)..at(470), 0..5);
        assert_octets(seed, "senders", transmitted, 60 * 360);
        for (_, receiver) in network.participants.iter_mut().skip(5) {
            receiver.leave(at(470));
        }
        network.run_until(at(600));
        for from in 5..50 {
            assert!(network.history(from).is_empty(), "seed {seed}: {from}");
        }
    }
}

/// 50 receivers join at the same time, with B = 250.
///
/// Each schedules its first packet as if it were alone, within 3.08 seconds: all of them would
/// be 50 * 60 = 3,000 octets, 2.4 times B in the first 5 seconds. Timer reconsideration is
/// there to prevent that. The limits are twice B in the first 5 seconds, and 1.25 times B in
/// the 45 seconds after them, so that the packets are not only put off for a moment. Each
/// receiver transmits in these 50 seconds: silence would keep to the limits too.
#[test]
fn step_join() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::new(seed, 1..=50, 250);
        network.run_until(at(50));
        let first = network.octets(at(0)..at(5), 0..50);
        assert!(first <= 2 * 250 * 5, "seed {seed}: {first}");
        let later = network.octets(at(5)..at(50), 0..50);
        assert!(later <= 250 * 45 * 5 / 4, "seed {seed}: {later}");
        for from in 0..50 {
            assert!(!network.history(from).is_empty(), "seed {seed}: {from}");
        }
    }
}

/// 60 receivers leave at the same time, after 120 seconds with B = 300. In a session of more
/// than 50 members, a BYE packet has to wait (RFC 3550 §6.3.7).
///
/// Each transmits one BYE packet in the end, for its own SSRC identifier only, and nothing
/// else but the report and the SDES packet before it. All at once would be 60 * 68 = 4,080
/// octets. The limit is twice B in any 5 seconds, 3,000 octets. It is not closer to B, because
/// each participant counts the members from 1 again when it leaves, so more BYE packets come
/// in the first seconds than later.
#[test]
fn step_leave() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::new(seed, 1..=60, 300);
        network.run_until(at(120));
        network.transmissions.clear();
        for (_, participant) in &mut network.participants {
            participant.leave(at(120));
        }
        network.run_until(at(1_000));

        for (from, ssrc) in (1..=60).map(SsrcIdentifier::new).enumerate() {
            let goodbye = Identifiers::goodbye(ssrc);
            assert_eq!(network.history(from), [goodbye], "seed {seed}");
        }
        assert_peak(seed, &network, 2 * 300 * 5);
    }
}

/// The session of `step_leave`, but all 60 are senders, and there is no bandwidth for receivers.
///
/// Each transmits one BYE packet in the end. They come with about 31 report blocks, so all at
/// once would be about 60 * 800 = 48,000 octets, and a single one is more than half of what B is
/// in 5 seconds. That is why the limit is 8 times B in any 5 seconds, 12,000 octets, and not
/// twice B. With 1,000 seeds, it is at most 6.6 times B, and about as much if the same
/// bandwidth is for receivers.
#[test]
fn step_leave_of_senders_without_bandwidth_for_receivers() {
    for seed in 0..SEEDS_FOR_STATISTICS {
        let mut network = Network::<64>::with_capacity(seed, 1..=60, for_senders_only(300));
        network.senders = 60;
        network.run_until(at(120));
        network.transmissions.clear();
        network.senders = 0;
        for (_, participant) in &mut network.participants {
            participant.leave(at(120));
        }
        network.run_until(at(1_000));

        let mut left: Vec<_> = network.transmissions.iter().map(|sent| sent.from).collect();
        left.sort_unstable();
        assert!(left.into_iter().eq(0..60), "seed {seed}");
        for transmission in &network.transmissions {
            let compound = rtcp::CompoundPacket::from_bytes(&transmission.octets).unwrap();
            let last = compound.iter().last().unwrap();
            assert_eq!(last.packet_type, rtcp::PacketType::GOODBYE, "seed {seed}");
        }
        assert_peak(seed, &network, 8 * 300 * 5);
    }
}

/// Checks that `history` is at least one report with `ssrc`, and no BYE packet.
#[track_caller]
fn assert_reports(seed: u64, history: &[Identifiers], ssrc: SsrcIdentifier) {
    let report = Identifiers::report(ssrc);
    let reports = !history.is_empty() && history.iter().all(|sent| *sent == report);
    assert!(reports, "seed {seed}, {ssrc:?}: {history:?}");
}

/// Checks that `history` is reports with `old`, one BYE packet for `old` only, and reports
/// with another SSRC identifier, which is returned.
#[track_caller]
fn assert_replaced(seed: u64, history: &[Identifiers], old: SsrcIdentifier) -> SsrcIdentifier {
    let new = history.last().unwrap().report;
    assert_ne!(new, old, "seed {seed}");
    let mut parts = history.split(|sent| *sent == Identifiers::goodbye(old));
    assert_reports(seed, parts.next().unwrap_or_default(), old);
    assert_reports(seed, parts.next().unwrap_or_default(), new);
    assert_eq!(parts.next(), None, "seed {seed}");
    new
}

/// Two receivers join with the same SSRC identifier, but do not hear each other for the first
/// 30 seconds, so both have used it when they do.
///
/// Each then transmits one BYE packet for that identifier and takes another
/// (RFC 3550 §8.2). For the rest of the 60 seconds after, about 12 intervals, they report with
/// two different identifiers. If they heard each other from the start, the second would change
/// its identifier before it has transmitted anything, and there would be no BYE packet.
#[test]
fn collision_after_a_partition() {
    let shared = SsrcIdentifier::new(1);
    for seed in 0..20 {
        let mut network = Network::new(seed, [1, 1], 6_250);
        network.connected = false;
        network.run_until(at(30));
        for from in 0..2 {
            assert_reports(seed, &network.history(from), shared);
        }

        network.connected = true;
        network.run_until(at(90));
        let [first, second] =
            [0, 1].map(|from| assert_replaced(seed, &network.history(from), shared));
        assert_ne!(first, second, "seed {seed}");
    }
}
