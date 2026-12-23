//! Passes arbitrary octets to a participant as the RTP packets, the compound RTCP
//! packets, the times and the random numbers of a session.
//!
//! For an RTP packet, checks that each packet it returns is the one
//! `Packet::from_bytes` decodes, that it ignores only octets that are an RTP
//! packet, and that it fails with the error of `Packet::from_bytes`.
//!
//! For a compound RTCP packet, checks that it returns the one
//! `CompoundPacket::from_bytes` decodes, and that it fails exactly when that does,
//! with its error, or when the first packet is not a report.
//!
//! For a time, checks that the next timeout is later than it if the first RTCP
//! packet was scheduled and the participant had the random numbers it needs. Then
//! asks for the compound RTCP packet to transmit, with a buffer as long as the
//! content of the record. Checks that what is written is a compound RTCP packet that
//! starts with a receiver report, that there is nothing more to transmit after it,
//! and that the only error is that the buffer is too small.
//!
//! After every record, checks that there is a next timeout.
//!
//! The input is a sequence of records: one octet whose two least significant bits
//! select an RTP packet (0), a compound RTCP packet (1), a time (2) or a random
//! number (3), one octet that selects the host of the source transport address, one
//! octet with the milliseconds since the previous record, one octet with the length
//! of the content, and the content. The content is the packet, or the random number
//! in its first four octets, with zeros for those missing. A time is that of the
//! record, and only the length of its content is used. The input ends at the first
//! record that is not complete.
//!
//! Run it at the root of the repository, with `cargo-fuzz` installed:
//!
//! ```sh
//! cargo +nightly-2026-10-13 fuzz run session_participant -- -max_total_time=60
//! ```

#![no_main]

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtcp::{CompoundPacket, PacketType};
use rtsparrow_rtp::rtp::{ClockRate, Packet, PayloadType};
use rtsparrow_rtp::session::{Instant, Participant};
use rtsparrow_rtp::{Error, SsrcIdentifier};

/// The capacity of the member table: small, so that an input fills it.
const MEMBERS: usize = 4;

/// What the participant is to return for the octets of a compound RTCP packet.
fn expected_compound(octets: &[u8]) -> Result<&CompoundPacket, Error> {
    let compound = CompoundPacket::from_bytes(octets)?;
    let first = compound.iter().next().unwrap().packet_type;
    if first != PacketType::SENDER_REPORT && first != PacketType::RECEIVER_REPORT {
        return Err(Error::UnexpectedPacketType);
    }
    Ok(compound)
}

fuzz_target!(|data: &[u8]| {
    let mut participant = Participant::<MEMBERS, 2>::new(
        Instant::new(Duration::ZERO),
        SsrcIdentifier::new(1),
        b"a@b",
        [
            (PayloadType::new(0).unwrap(), ClockRate::new(8_000)),
            (PayloadType::new(96).unwrap(), ClockRate::new(90_000)),
        ],
        NonZeroU32::new(4_000).unwrap(),
        28,
    )
    .unwrap();
    let mut now = Duration::ZERO;
    // Whether a random number was passed, and whether a time was passed after it.
    let (mut random, mut scheduled) = (false, false);
    let mut rest = data;
    while let [kind, host, elapsed_ms, len, after @ ..] = rest {
        let Some((octets, after)) = after.split_at_checked(usize::from(*len)) else {
            return;
        };
        rest = after;
        now += Duration::from_millis(u64::from(*elapsed_ms));
        let arrival = Instant::new(now);
        let host = Ipv4Addr::new(192, 0, 2, *host);

        match kind & 3 {
            0 => {
                let decoded = Packet::from_bytes(octets);
                match participant.handle_rtp_packet(arrival, (host, 5004).into(), octets) {
                    Ok(Some(packet)) => assert_eq!(decoded, Ok(packet)),
                    Ok(None) => assert!(decoded.is_ok()),
                    Err(error) => assert_eq!(decoded, Err(error)),
                }
            }
            1 => assert_eq!(
                participant.handle_compound_rtcp_packet(arrival, (host, 5005).into(), octets),
                expected_compound(octets)
            ),
            2 => {
                let expires = scheduled && !participant.poll_random();
                participant.handle_timeout(arrival);
                scheduled = random;
                if expires {
                    assert!(participant.poll_timeout().unwrap() > arrival);
                }

                let mut buf = [0; u8::MAX as usize];
                let buf = &mut buf[..octets.len()];
                match participant.poll_transmit(buf) {
                    Ok(Some(len)) => {
                        let compound = expected_compound(&buf[..len]).unwrap();
                        let first = compound.iter().next().unwrap().packet_type;
                        assert_eq!(first, PacketType::RECEIVER_REPORT);
                        assert_eq!(participant.poll_transmit(buf), Ok(None));
                    }
                    Ok(None) => {}
                    Err(error) => assert_eq!(error, Error::BufferTooSmall),
                }
            }
            _ => {
                let mut value = [0; 4];
                for (to, from) in value.iter_mut().zip(octets) {
                    *to = *from;
                }
                participant.handle_random(u32::from_be_bytes(value));
                random = true;
            }
        }
        assert!(participant.poll_timeout().is_some());
    }
});
