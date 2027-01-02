//! `Participant` over minutes and hours of virtual time, through the public interface only.
//!
//! The random numbers come from fixed seeds, so every run gives the same result. A test whose
//! result depends on them runs with several seeds, and all of them must pass.

#![cfg(test)]

mod aggregation;
mod group_size;
mod leaving;
mod rfc3158;
mod scenarios;

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::ops::RangeInclusive;
use core::time::Duration;

use rtsparrow_rtp_proto::rtp::{ClockRate, CsrcList, PayloadType, SequenceNumber, Timestamp};
use rtsparrow_rtp_proto::session::{Instant, Participant, RtcpBandwidth};
use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp, rtp};

const PCMU: PayloadType = PayloadType::new(0).unwrap();
const CLOCK_RATE: ClockRate = ClockRate::new(8_000);

/// The SSRC identifier and the CNAME of the participant that the instrument drives. The
/// CNAME makes its receiver report without blocks as long as the packets that it receives.
const OWN_SSRC: SsrcIdentifier = SsrcIdentifier::new(1_000);
const OWN_CNAME: [u8; 81] = [b'c'; 81];

/// The octets of UDP and IPv4 before each packet.
const LOWER_LAYER_HEADERS: u16 = 28;

/// The octets of each RTCP packet that the instrument sends, without those of UDP and IPv4.
const RTCP_LEN: usize = 100;

/// `SplitMix64`, whose upper half is the random number.
struct Random(u64);

impl Random {
    fn number(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        u32::try_from((z ^ (z >> 31)) >> 32).unwrap()
    }
}

/// The source transport address of the source with the SSRC identifier `ssrc`.
fn address(ssrc: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, ssrc)), 5004)
}

/// `octets` per second, of which a quarter is for senders.
fn rtcp_bandwidth(octets: u32) -> RtcpBandwidth {
    let quarter = u64::from(octets).saturating_mul(2);
    RtcpBandwidth {
        senders: quarter,
        receivers: quarter.saturating_mul(3),
    }
}

/// An RTCP packet of a receiver: a receiver report without blocks, and its CNAME.
fn receiver_report(ssrc: SsrcIdentifier) -> [u8; RTCP_LEN] {
    let mut octets = [0; RTCP_LEN];
    let (report, description) = octets.split_at_mut(8);
    write_receiver_report(report, ssrc);
    write_description(description, ssrc);
    octets
}

/// An RTCP packet of a sender: a sender report without blocks, and its CNAME.
fn sender_report(ssrc: SsrcIdentifier) -> [u8; RTCP_LEN] {
    let mut octets = [0; RTCP_LEN];
    let (report, description) = octets.split_at_mut(28);
    let packet = rtcp::SenderReport {
        ssrc,
        sender_info: rtcp::SenderInformation {
            ntp_timestamp: ntp::Timestamp::new(0, 0),
            rtp_timestamp: Timestamp::new(0),
            packet_count: 0,
            octet_count: 0,
        },
        report_blocks: rtcp::ReportBlocks::EMPTY,
        extension: &[],
    };
    assert_eq!(packet.encode_into(report), Ok(28));
    write_description(description, ssrc);
    octets
}

/// An RTCP packet of a source that leaves: a receiver report without blocks, its CNAME, and a
/// BYE packet with a reason for leaving.
fn goodbye(ssrc: SsrcIdentifier) -> [u8; RTCP_LEN] {
    let mut octets = [0; RTCP_LEN];
    let (report, rest) = octets.split_at_mut(8);
    let (description, goodbye) = rest.split_at_mut(52);
    write_receiver_report(report, ssrc);
    write_description(description, ssrc);
    let mut sources = rtcp::ByeSourcesBuf::new();
    sources.push(ssrc).unwrap();
    let packet = rtcp::Goodbye {
        sources: &sources,
        reason: &[b'r'; 31],
    };
    assert_eq!(packet.encode_into(goodbye), Ok(40));
    octets
}

fn write_receiver_report(octets: &mut [u8], ssrc: SsrcIdentifier) {
    let packet = rtcp::ReceiverReport {
        ssrc,
        report_blocks: rtcp::ReportBlocks::EMPTY,
        extension: &[],
    };
    assert_eq!(packet.encode_into(octets), Ok(8));
}

/// Fills `octets` with an SDES packet: the CNAME of the source, which is `ssrc` in 10 decimal
/// digits, and a NOTE item for the rest. All but the text of the NOTE item takes 23 octets.
fn write_description(octets: &mut [u8], ssrc: SsrcIdentifier) {
    let len = octets.len();
    let cname = format!("{:010}", ssrc.get());
    let note = vec![b'n'; len.checked_sub(23).unwrap()];
    let mut chunks = rtcp::SdesChunksBuf::<RTCP_LEN>::new();
    let items = [
        (rtcp::SdesItemType::CANONICAL_NAME, cname.as_bytes()),
        (rtcp::SdesItemType::NOTE, &note),
    ];
    let items = items.map(|(item_type, text)| rtcp::SdesItem { item_type, text });
    chunks.push(ssrc, items).unwrap();
    let packet = rtcp::SourceDescription { chunks: &chunks };
    assert_eq!(packet.encode_into(octets), Ok(len));
}

/// An RTP packet with 160 octets of payload.
fn rtp_packet(ssrc: SsrcIdentifier, sequence_number: u16) -> rtp::Packet<'static> {
    rtp::Packet {
        marker: false,
        payload_type: PCMU,
        sequence_number: SequenceNumber::new(sequence_number),
        timestamp: Timestamp::new(0),
        ssrc,
        csrc_list: CsrcList::EMPTY,
        extension: None,
        payload: &[0; 160],
        padding: 0,
    }
}

/// The test instrument of RFC 3158 §2.4, and the participant that it drives.
struct Instrument<const N: usize = 128> {
    participant: Participant<N, 1>,
    random: Random,
    now: Instant,
    /// When the participant sends its next RTP packet, if it sends any.
    next_rtp: Option<Instant>,
}

impl Instrument {
    fn new(seed: u64, rtcp_bw: u32) -> Self {
        Self::with_capacity(seed, rtcp_bw)
    }

    /// The same, with a participant that sends an RTP packet every second.
    fn with_sender(seed: u64, rtcp_bw: u32) -> Self {
        let instrument = Self::new(seed, rtcp_bw);
        Self {
            next_rtp: Some(instrument.now),
            ..instrument
        }
    }
}

impl<const N: usize> Instrument<N> {
    /// The participant joins at 0. `rtcp_bw` is in octets per second. `N` is the capacity of
    /// its member table.
    fn with_capacity(seed: u64, rtcp_bw: u32) -> Self {
        let now = Instant::new(Duration::ZERO);
        let participant = Participant::new(
            now,
            OWN_SSRC,
            &OWN_CNAME,
            [(PCMU, CLOCK_RATE)],
            rtcp_bandwidth(rtcp_bw),
            LOWER_LAYER_HEADERS,
        );
        Self {
            participant: participant.unwrap(),
            random: Random(seed),
            now,
            next_rtp: None,
        }
    }

    /// Lets the time pass until the participant transmits an RTCP packet. Returns how long
    /// that takes, and the packet, or `None` if there is nothing to wait for.
    ///
    /// Fails after an hour, so that a participant that has timeouts but never transmits does
    /// not keep a test running. The longest wait of a correct participant is 1,011 seconds, for
    /// its second packet in the first test of RFC 3158 §2.4.4: 3 * 101 S / (B Fr (e - 1.5) 2)
    /// with B = 21.
    fn next_rtcp(&mut self) -> Option<(Duration, Vec<u8>)> {
        let start = self.now;
        let mut buf = [0; 1_500];
        loop {
            while self.participant.poll_random() {
                self.participant.handle_random(self.random.number());
            }
            let waited = self.now.saturating_duration_since(start);
            if let Some(len) = self.participant.poll_transmit(&mut buf).unwrap() {
                let octets = buf.get(..len).unwrap().to_vec();
                return Some((waited, octets));
            }
            // Not `None`: a participant that has timeouts for ever after its BYE packet would
            // pass for one that has none.
            assert!(waited <= Duration::from_secs(3_600), "no RTCP packet");
            let timeout = self.participant.poll_timeout()?.max(self.now);
            if let Some(next_rtp) = self.next_rtp.filter(|next_rtp| *next_rtp <= timeout) {
                self.now = next_rtp;
                self.next_rtp = next_rtp.checked_add(Duration::from_secs(1));
                let timestamp = Timestamp::new(0);
                self.participant
                    .send_rtp_packet(next_rtp, timestamp, next_rtp, CLOCK_RATE, 160)
                    .unwrap();
            } else {
                self.now = timeout;
                self.participant.handle_timeout(timeout);
            }
        }
    }

    /// The time until the next RTCP packet.
    fn interval(&mut self) -> Duration {
        self.next_rtcp().unwrap().0
    }

    /// Sends the RTCP packet that `packet` makes for each of the 100 sources.
    fn send_rtcp(&mut self, packet: impl Fn(SsrcIdentifier) -> [u8; RTCP_LEN]) {
        self.send_rtcp_of(1..=100, packet);
    }

    /// Sends the RTCP packet that `packet` makes for each of the sources `ssrcs`.
    fn send_rtcp_of(
        &mut self,
        ssrcs: RangeInclusive<u8>,
        packet: impl Fn(SsrcIdentifier) -> [u8; RTCP_LEN],
    ) {
        for ssrc in ssrcs {
            self.send_rtcp_from(address(ssrc), &packet(SsrcIdentifier::new(ssrc.into())));
        }
    }

    fn send_rtcp_from(&mut self, from: SocketAddr, octets: &[u8]) {
        let compound = rtcp::CompoundPacket::from_bytes(octets).unwrap();
        self.participant
            .handle_compound_rtcp_packet(self.now, from, compound)
            .unwrap();
    }

    /// Sends an RTP packet from each of the first `sources` sources.
    fn send_rtp(&mut self, sources: u8, sequence_number: u16) {
        for ssrc in 1..=sources {
            let packet = rtp_packet(SsrcIdentifier::new(ssrc.into()), sequence_number);
            self.participant
                .handle_rtp_packet(self.now, address(ssrc), &packet)
                .unwrap();
        }
    }
}
