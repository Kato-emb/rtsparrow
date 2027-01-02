//! Sends a tone in RTP packets of PCMU, and RTCP reports with them.
//!
//! ```text
//! cargo run --example rtp_sender -- <local address> <remote address> <seconds>
//! ```
//!
//! The arguments, the lines that it prints, and what makes it end early or late are the same as
//! those of `rtp_receiver`, except that it sends its first RTP packet at once: an address that
//! the system refuses to send to is an error then.
//!
//! It sends an RTP packet every 20 ms. A packet that it cannot send before the next one is due is
//! left out, for example while the reader of its output does not keep up. The RTP timestamps of
//! the following packets show the gap, and their sequence numbers do not. The marker bit is set
//! on the first packet and on the first one after each gap (RFC 3551 §4.1).
//!
//! To try it, start the receiver in another terminal:
//!
//! ```text
//! cargo run --example rtp_receiver -- 127.0.0.1:5006 127.0.0.1:5004 15
//! cargo run --example rtp_sender -- 127.0.0.1:5004 127.0.0.1:5006 10
//! ```

mod endpoint;

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use rtsparrow_rtp_proto::rtp::{CsrcList, Packet, SequenceNumber, Timestamp};
use rtsparrow_rtp_proto::session::Instant;

use endpoint::{Arguments, CLOCK_RATE, Endpoint, MAX_PACKET_LEN, PCMU, random};

/// The time between two packets.
const PACKET_TIME: Duration = Duration::from_millis(20);

/// The packets to send, which all have the same payload.
struct Tone {
    payload: Vec<u8>,
    /// Whether the next packet is the first one, or the first one after a gap.
    marker: bool,
    sequence_number: SequenceNumber,
    timestamp: Timestamp,
    /// When the first sample of the next packet is from, which is when to send it.
    sampling_instant: Instant,
}

impl Tone {
    /// A square wave of 500 Hz: 8 samples up and 8 samples down, 10 times in a packet.
    fn new() -> Self {
        Self {
            payload: [[0x90; 8], [0x10; 8]].concat().repeat(10),
            marker: true,
            sequence_number: SequenceNumber::new(u16::try_from(random() >> 16).unwrap_or_default()),
            timestamp: Timestamp::new(random()),
            sampling_instant: Instant::new(Duration::ZERO),
        }
    }

    /// Sends the next packet if it is due, and leaves out those that were missed.
    fn poll(&mut self, endpoint: &mut Endpoint, remote: SocketAddr) -> Result<(), Box<dyn Error>> {
        let now = endpoint.now();
        while self.sampling_instant <= now {
            // Not sending those that are late by their whole time: after a long wait, all of
            // them would be sent at once.
            let in_time = now.saturating_duration_since(self.sampling_instant) < PACKET_TIME;
            let sent = in_time && self.send(now, endpoint, remote)?;
            self.marker = !sent;
            self.timestamp = self.timestamp.wrapping_add(CLOCK_RATE.ticks(PACKET_TIME));
            self.sampling_instant = self
                .sampling_instant
                .checked_add(PACKET_TIME)
                .ok_or("the time is too far away")?;
        }
        Ok(())
    }

    /// Sends the next packet. Returns whether the participant had an SSRC identifier for it.
    fn send(
        &mut self,
        now: Instant,
        endpoint: &mut Endpoint,
        remote: SocketAddr,
    ) -> Result<bool, Box<dyn Error>> {
        let Some(ssrc) = endpoint.participant.send_rtp_packet(
            now,
            self.timestamp,
            self.sampling_instant,
            CLOCK_RATE,
            self.payload.len(),
        ) else {
            return Ok(false);
        };
        let packet = Packet {
            marker: self.marker,
            payload_type: PCMU,
            sequence_number: self.sequence_number,
            timestamp: self.timestamp,
            ssrc,
            csrc_list: CsrcList::EMPTY,
            extension: None,
            payload: &self.payload,
            padding: 0,
        };
        let mut buf = [0; MAX_PACKET_LEN];
        let len = packet.encode_into(&mut buf)?;
        endpoint
            .rtp
            .send_to(buf.get(..len).unwrap_or(&[]), remote)?;
        endpoint.print_rtp("out", &packet)?;
        self.sequence_number = self.sequence_number.wrapping_add(1);
        Ok(true)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = Arguments::parse()?;
    let mut tone = Tone::new();
    let mut endpoint = Endpoint::join(&arguments)?;
    while endpoint.now() < arguments.end {
        tone.poll(&mut endpoint, arguments.remote)?;
        endpoint.poll()?;
    }
    endpoint.leave()
}
