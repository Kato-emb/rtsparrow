//! What the examples share: their arguments, and a `Participant` on two UDP sockets, one for RTP
//! and one for RTCP, with the clocks and the random numbers of the standard library.

use std::error::Error;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, ErrorKind, Write};
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rtsparrow_rtp_proto::rtp::{self, ClockRate, PayloadType};
use rtsparrow_rtp_proto::session::{Instant, Participant, RtcpBandwidth};
use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp};

pub(crate) const PCMU: PayloadType = PayloadType::new(0).unwrap();
pub(crate) const CLOCK_RATE: ClockRate = ClockRate::new(8_000);

/// 1.25% and 3.75% of a session bandwidth of 80 kbit/s, which is one PCMU stream in packets of
/// 20 ms with the headers of RTP, UDP and IPv4.
const RTCP_BANDWIDTH: RtcpBandwidth = RtcpBandwidth {
    senders: 1_000,
    receivers: 3_000,
};

/// The octets of the headers of UDP and IPv4.
const LOWER_LAYER_HEADERS: u16 = 28;

/// The largest packet that Ethernet takes, without the headers of UDP and IPv4.
pub(crate) const MAX_PACKET_LEN: usize = 1_472;

/// The NTP timestamp of the UNIX epoch.
const UNIX_EPOCH_IN_NTP: ntp::Timestamp = ntp::Timestamp::new(2_208_988_800, 0);

/// What the arguments of the program say.
pub(crate) struct Arguments {
    /// The local address for RTP. RTCP uses the next higher port.
    local: SocketAddr,
    /// The address for RTP of the other side. RTCP uses the next higher port.
    pub(crate) remote: SocketAddr,
    /// When to leave.
    pub(crate) end: Instant,
}

impl Arguments {
    pub(crate) fn parse() -> Result<Self, Box<dyn Error>> {
        let arguments: Vec<_> = std::env::args().skip(1).collect();
        let [local, remote, seconds] = arguments.as_slice() else {
            return Err("arguments: <local address> <remote address> <seconds>".into());
        };
        Ok(Self {
            local: local.parse()?,
            remote: remote.parse()?,
            end: Instant::new(Duration::from_secs(seconds.parse()?)),
        })
    }
}

#[derive(Clone, Copy)]
enum Protocol {
    Rtp,
    Rtcp,
}

pub(crate) struct Endpoint {
    pub(crate) participant: Participant<64, 1>,
    pub(crate) rtp: UdpSocket,
    rtcp: UdpSocket,
    remote_rtcp: SocketAddr,
    /// What the times of the participant count from.
    start: std::time::Instant,
}

impl Endpoint {
    /// Joins the session at the time zero.
    pub(crate) fn join(arguments: &Arguments) -> Result<Self, Box<dyn Error>> {
        if arguments.local.is_ipv4() != arguments.remote.is_ipv4() {
            return Err("local and remote addresses must use the same IP version".into());
        }
        let local_rtcp = rtcp_address(arguments.local)?;
        let remote_rtcp = rtcp_address(arguments.remote)?;
        let rtp = UdpSocket::bind(arguments.local)?;
        let rtcp = UdpSocket::bind(local_rtcp)?;
        rtp.set_nonblocking(true)?;
        rtcp.set_nonblocking(true)?;
        let participant = Participant::new(
            Instant::new(Duration::ZERO),
            SsrcIdentifier::new(random()),
            format!("rtsparrow@{}", arguments.local.ip()).as_bytes(),
            [(PCMU, CLOCK_RATE)],
            RTCP_BANDWIDTH,
            LOWER_LAYER_HEADERS,
        )?;
        Ok(Self {
            participant,
            rtp,
            rtcp,
            remote_rtcp,
            start: std::time::Instant::now(),
        })
    }

    pub(crate) fn now(&self) -> Instant {
        Instant::new(self.start.elapsed())
    }

    /// Receives a packet from each socket, and sends the RTCP packet that is due. Waits a
    /// millisecond if no packet has arrived.
    pub(crate) fn poll(&mut self) -> Result<(), Box<dyn Error>> {
        // Not until no packet is left: packets that arrive faster than they are printed would
        // keep the program from leaving for as long as they arrive.
        let received_rtp = self.receive(Protocol::Rtp)?;
        let received_rtcp = self.receive(Protocol::Rtcp)?;
        let now = self.now();
        if self
            .participant
            .poll_timeout()
            .is_some_and(|time| time <= now)
        {
            self.supply();
            self.participant.handle_timeout(now);
        }
        self.transmit_rtcp()?;
        if !received_rtp && !received_rtcp {
            // Not until `poll_timeout`: the standard library cannot wait for two sockets at once,
            // short of a thread for each.
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    /// Leaves the session, and waits until the BYE packet is sent.
    pub(crate) fn leave(mut self) -> Result<(), Box<dyn Error>> {
        self.participant.leave(self.now());
        self.transmit_rtcp()?;
        while self.participant.poll_timeout().is_some() {
            self.poll()?;
        }
        Ok(())
    }

    /// Receives a datagram. Returns whether one had arrived.
    fn receive(&mut self, protocol: Protocol) -> io::Result<bool> {
        let socket = match protocol {
            Protocol::Rtp => &self.rtp,
            Protocol::Rtcp => &self.rtcp,
        };
        let mut buf = [0; 65_536];
        let (len, from) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error),
        };
        let datagram = buf.get(..len).unwrap_or(&[]);
        match protocol {
            Protocol::Rtp => self.handle_rtp(from, datagram)?,
            Protocol::Rtcp => self.handle_rtcp(from, datagram)?,
        }
        Ok(true)
    }

    /// Prints an RTP packet, and passes it to the participant.
    fn handle_rtp(&mut self, from: SocketAddr, datagram: &[u8]) -> io::Result<()> {
        let now = self.now();
        let packet = match rtp::Packet::from_bytes(datagram) {
            Ok(packet) => packet,
            Err(error) => return self.print_rejected("RTP", &error),
        };
        self.print_rtp("in", &packet)?;
        match self.participant.handle_rtp_packet(now, from, &packet) {
            Ok(()) => Ok(()),
            Err(error) => self.print_rejected("RTP", &error),
        }
    }

    /// Prints a compound RTCP packet, and passes it to the participant.
    fn handle_rtcp(&mut self, from: SocketAddr, datagram: &[u8]) -> io::Result<()> {
        let now = self.now();
        let compound = match rtcp::CompoundPacket::from_bytes(datagram) {
            Ok(compound) => compound,
            Err(error) => return self.print_rejected("RTCP", &error),
        };
        self.print_rtcp("in", compound)?;
        match self
            .participant
            .handle_compound_rtcp_packet(now, from, compound)
        {
            Ok(()) => Ok(()),
            Err(error) => self.print_rejected("RTCP", &error),
        }
    }

    fn transmit_rtcp(&mut self) -> Result<(), Box<dyn Error>> {
        let wallclock = SystemTime::now().duration_since(UNIX_EPOCH)?;
        self.participant
            .handle_wallclock(self.now(), UNIX_EPOCH_IN_NTP.wrapping_add(wallclock));
        let mut buf = [0; MAX_PACKET_LEN];
        loop {
            self.supply();
            let Some(len) = self.participant.poll_transmit(&mut buf)? else {
                return Ok(());
            };
            let datagram = buf.get(..len).unwrap_or(&[]);
            self.rtcp.send_to(datagram, self.remote_rtcp)?;
            self.print_rtcp("out", rtcp::CompoundPacket::from_bytes(datagram)?)?;
        }
    }

    /// Passes the random numbers and the SSRC identifier that the participant asks for.
    fn supply(&mut self) {
        while self.participant.poll_random() {
            self.participant.handle_random(random());
        }
        while self.participant.poll_ssrc() {
            self.participant.handle_ssrc(SsrcIdentifier::new(random()));
        }
    }

    /// Prints a line. Waits while the reader of the output does not keep up: nothing is received
    /// or sent then, and the program does not leave.
    fn print(&self, line: fmt::Arguments<'_>) -> io::Result<()> {
        // Not `println!`, which panics if the output is closed, as by `head`.
        writeln!(
            io::stdout(),
            "{:.6} {line}",
            self.start.elapsed().as_secs_f64()
        )
    }

    fn print_rejected(&self, protocol: &str, error: &dyn Error) -> io::Result<()> {
        self.print(format_args!("in {protocol} rejected: {error}"))
    }

    pub(crate) fn print_rtp(&self, direction: &str, packet: &rtp::Packet<'_>) -> io::Result<()> {
        self.print(format_args!(
            "{direction} RTP m={} pt={} seq={} ts={} ssrc={:#x} payload={}",
            u8::from(packet.marker),
            packet.payload_type.get(),
            packet.sequence_number.get(),
            packet.timestamp.get(),
            packet.ssrc.get(),
            packet.payload.len(),
        ))
    }

    fn print_rtcp(&self, direction: &str, compound: &rtcp::CompoundPacket) -> io::Result<()> {
        for packet in compound {
            let text = match describe(packet) {
                Ok(text) => text,
                Err(error) => format!("{:?} rejected: {error}", packet.packet_type),
            };
            self.print(format_args!("{direction} RTCP {text}"))?;
        }
        Ok(())
    }
}

/// A random number, from the keys that the standard library gives to each hash map. Not for
/// cryptography.
pub(crate) fn random() -> u32 {
    u32::try_from(RandomState::new().hash_one(()) >> 32).unwrap_or_default()
}

/// The address for RTCP that belongs to the address `rtp` for RTP (RFC 3550 §11).
fn rtcp_address(mut rtp: SocketAddr) -> Result<SocketAddr, Box<dyn Error>> {
    match rtp.port() {
        0 | u16::MAX => Err("the port must be from 1 to 65534".into()),
        port => {
            rtp.set_port(port.saturating_add(1));
            Ok(rtp)
        }
    }
}

/// The fields of an RTCP packet, with the names that `rtpdump` gives them.
fn describe(packet: rtcp::Packet<'_>) -> Result<String, rtcp::Error> {
    Ok(match packet.packet_type {
        rtcp::PacketType::SENDER_REPORT => {
            let report = rtcp::SenderReport::try_from(packet)?;
            let info = report.sender_info;
            format!(
                "SR ssrc={:#x} ntp={}.{} ts={} psent={} osent={}{}",
                report.ssrc.get(),
                info.ntp_timestamp.seconds(),
                info.ntp_timestamp.fraction(),
                info.rtp_timestamp.get(),
                info.packet_count,
                info.octet_count,
                describe_blocks(report.report_blocks),
            )
        }
        rtcp::PacketType::RECEIVER_REPORT => {
            let report = rtcp::ReceiverReport::try_from(packet)?;
            let blocks = describe_blocks(report.report_blocks);
            format!("RR ssrc={:#x}{blocks}", report.ssrc.get())
        }
        rtcp::PacketType::SOURCE_DESCRIPTION => {
            let description = rtcp::SourceDescription::try_from(packet)?;
            let mut text = "SDES".to_owned();
            for chunk in description.chunks {
                text += &format!(" (src={:#x}", chunk.ssrc.get());
                for item in chunk.items {
                    let value = String::from_utf8_lossy(item.text);
                    if item.item_type == rtcp::SdesItemType::CANONICAL_NAME {
                        text += &format!(" CNAME={value:?}");
                    } else {
                        text += &format!(" {}={value:?}", item.item_type.get());
                    }
                }
                text += ")";
            }
            text
        }
        rtcp::PacketType::GOODBYE => {
            let goodbye = rtcp::Goodbye::try_from(packet)?;
            let mut text = "BYE".to_owned();
            for ssrc in goodbye.sources {
                text += &format!(" ssrc={:#x}", ssrc.get());
            }
            text
        }
        other => format!("{other:?}"),
    })
}

fn describe_blocks(blocks: &rtcp::ReportBlocks) -> String {
    let describe = |block: rtcp::ReportBlock| {
        format!(
            " (ssrc={:#x} fraction={}/256 lost={} last_seq={} jit={} lsr={} dlsr={})",
            block.ssrc.get(),
            block.fraction_lost,
            block.cumulative_lost.get(),
            block.extended_highest_sequence_number.get(),
            block.interarrival_jitter,
            block.last_sr.get(),
            block.delay_since_last_sr.get(),
        )
    };
    blocks.iter().map(describe).collect()
}
