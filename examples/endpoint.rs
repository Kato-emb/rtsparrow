//! What the examples share: their arguments, and a `Participant` on two UDP sockets, one for RTP
//! and one for RTCP, with the clock and the random numbers of the standard library.

use std::error::Error;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU32;
use std::thread;
use std::time::Duration;

use rtsparrow_rtp::rtp::{self, ClockRate, PayloadType};
use rtsparrow_rtp::session::{Instant, Participant};
use rtsparrow_rtp::{SsrcIdentifier, rtcp};

const PCMU: PayloadType = PayloadType::new(0).unwrap();
const CLOCK_RATE: ClockRate = ClockRate::new(8_000);

/// 5% of a session bandwidth of 80 kbit/s, which is one PCMU stream in packets of 20 ms with
/// the headers of RTP, UDP and IPv4, in octets per second.
const RTCP_BANDWIDTH: NonZeroU32 = NonZeroU32::new(500).unwrap();

/// The octets of the headers of UDP and IPv4.
const LOWER_LAYER_HEADERS: u16 = 28;

/// The largest packet that Ethernet takes, without the headers of UDP and IPv4.
const MAX_PACKET_LEN: usize = 1_472;

/// What the arguments of the program say.
pub(crate) struct Arguments {
    /// The local address for RTP. RTCP uses the next higher port.
    local: SocketAddr,
    /// The address for RTP of the other side. RTCP uses the next higher port.
    remote: SocketAddr,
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

pub(crate) struct Endpoint {
    participant: Participant<64, 1>,
    rtp: UdpSocket,
    rtcp: UdpSocket,
    remote_rtcp: SocketAddr,
    /// What the times of the participant count from.
    start: std::time::Instant,
}

impl Endpoint {
    /// Joins the session at the time zero.
    pub(crate) fn join(arguments: &Arguments) -> Result<Self, Box<dyn Error>> {
        let rtp = UdpSocket::bind(arguments.local)?;
        let rtcp = UdpSocket::bind(rtcp_address(arguments.local)?)?;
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
            remote_rtcp: rtcp_address(arguments.remote)?,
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
        // keep the program from leaving.
        let received_rtp = self.receive_rtp()?;
        let received_rtcp = self.receive_rtcp()?;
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

    /// Receives an RTP packet. Returns whether a datagram had arrived.
    fn receive_rtp(&mut self) -> Result<bool, Box<dyn Error>> {
        let mut buf = [0; 65_536];
        let Some((datagram, from)) = receive(&self.rtp, &mut buf)? else {
            return Ok(false);
        };
        if let Err(error) = self.handle_rtp(from, datagram) {
            self.print(format_args!("in RTP rejected: {error}"));
        }
        Ok(true)
    }

    fn handle_rtp(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
    ) -> Result<(), rtsparrow_rtp::Error> {
        let now = self.now();
        let packet = rtp::Packet::from_bytes(datagram)?;
        self.print_rtp("in", &packet);
        self.participant.handle_rtp_packet(now, from, &packet)?;
        Ok(())
    }

    /// Receives a compound RTCP packet. Returns whether a datagram had arrived.
    fn receive_rtcp(&mut self) -> Result<bool, Box<dyn Error>> {
        let mut buf = [0; 65_536];
        let Some((datagram, from)) = receive(&self.rtcp, &mut buf)? else {
            return Ok(false);
        };
        if let Err(error) = self.handle_rtcp(from, datagram) {
            self.print(format_args!("in RTCP rejected: {error}"));
        }
        Ok(true)
    }

    fn handle_rtcp(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
    ) -> Result<(), rtsparrow_rtp::Error> {
        let now = self.now();
        let compound = rtcp::CompoundPacket::from_bytes(datagram)?;
        self.print_rtcp("in", compound);
        self.participant
            .handle_compound_rtcp_packet(now, from, compound)?;
        Ok(())
    }

    fn transmit_rtcp(&mut self) -> Result<(), Box<dyn Error>> {
        let mut buf = [0; MAX_PACKET_LEN];
        loop {
            self.supply();
            let Some(len) = self.participant.poll_transmit(&mut buf)? else {
                return Ok(());
            };
            let datagram = buf.get(..len).unwrap_or(&[]);
            self.rtcp.send_to(datagram, self.remote_rtcp)?;
            self.print_rtcp("out", rtcp::CompoundPacket::from_bytes(datagram)?);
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

    fn print(&self, line: fmt::Arguments<'_>) {
        println!("{:.6} {line}", self.start.elapsed().as_secs_f64());
    }

    fn print_rtp(&self, direction: &str, packet: &rtp::Packet<'_>) {
        self.print(format_args!(
            "{direction} RTP m={} pt={} seq={} ts={} ssrc={:#x} payload={}",
            u8::from(packet.marker),
            packet.payload_type.get(),
            packet.sequence_number.get(),
            packet.timestamp.get(),
            packet.ssrc.get(),
            packet.payload.len(),
        ));
    }

    fn print_rtcp(&self, direction: &str, compound: &rtcp::CompoundPacket) {
        for packet in compound {
            let text = match describe(packet) {
                Ok(text) => text,
                Err(error) => format!("{:?} rejected: {error}", packet.packet_type),
            };
            self.print(format_args!("{direction} RTCP {text}"));
        }
    }
}

/// A random number, from the keys that the standard library gives to each hash map. Not for
/// cryptography.
fn random() -> u32 {
    u32::try_from(RandomState::new().hash_one(()) >> 32).unwrap_or_default()
}

/// The address for RTCP that belongs to the address `rtp` for RTP (RFC 3550 §11).
fn rtcp_address(mut rtp: SocketAddr) -> Result<SocketAddr, Box<dyn Error>> {
    rtp.set_port(rtp.port().checked_add(1).ok_or("the port is too high")?);
    Ok(rtp)
}

/// The next datagram that has arrived, or `None` if there is none.
fn receive<'a>(
    socket: &UdpSocket,
    buf: &'a mut [u8],
) -> Result<Option<(&'a [u8], SocketAddr)>, std::io::Error> {
    match socket.recv_from(buf) {
        Ok((len, from)) => Ok(Some((buf.get(..len).unwrap_or(&[]), from))),
        Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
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
