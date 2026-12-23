//! Passes arbitrary octets to a participant as the RTP packets, the compound RTCP
//! packets, the times, the random numbers and the new SSRC identifiers of a session.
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
//! packet was scheduled, the participant had the random numbers it needs, and it was
//! not told to leave. Then asks for the compound RTCP packet to transmit, with a
//! buffer as long as the content of the record. Checks that what is written is a
//! compound RTCP packet that starts with a receiver report, that it ends with a BYE
//! packet if the participant was told to leave, that there is nothing more to transmit
//! after it, and that the only error is that the buffer is too small. A collision of the
//! SSRC identifier also leads to a BYE packet; after that one, a report without a BYE
//! packet may follow.
//!
//! For a new SSRC identifier, checks that the participant does not ask for one after it
//! if it did not before.
//!
//! After every record, checks that there is a next timeout, unless the participant
//! was told to leave. Once there is none, asks for the compound RTCP packet to
//! transmit with a buffer that is long enough, and checks that there is at most one,
//! which ends with a BYE packet, and that the participant then has no output any more,
//! whatever the records after that are.
//!
//! The backoff before a BYE packet is not reached: it needs more than 50 members, and
//! the member table is smaller. The unit tests cover it.
//!
//! The input is a sequence of records: one octet that selects the kind, one octet
//! that selects the host of the source transport address, one octet with the
//! milliseconds since the previous record, one octet with the length of the content,
//! and the content. The content is the packet, or the random number or the SSRC
//! identifier in its first four octets, with zeros for those missing. A time is that of
//! the record, and only the length of its content is used. Leaving is at the time of the
//! record, and its content is not used. The input ends at the first record that is
//! not complete.
//!
//! The kind is to leave if the three least significant bits of its octet are 4, and a
//! new SSRC identifier if they are 5. Else the two least significant bits select an RTP
//! packet (0), a compound RTCP packet (1), a time (2) or a random number (3).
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

/// Checks that `octets` are a compound RTCP packet that starts with a receiver
/// report, and returns whether it ends with a BYE packet.
fn ends_with_goodbye(octets: &[u8]) -> bool {
    let compound = expected_compound(octets).unwrap();
    let first = compound.iter().next().unwrap().packet_type;
    assert_eq!(first, PacketType::RECEIVER_REPORT);
    compound.iter().last().unwrap().packet_type == PacketType::GOODBYE
}

/// The number in the first four octets of `octets`, with zeros for those missing.
fn first_u32(octets: &[u8]) -> u32 {
    let mut value = [0; 4];
    for (to, from) in value.iter_mut().zip(octets) {
        *to = *from;
    }
    u32::from_be_bytes(value)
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
    let (mut leaving, mut left) = (false, false);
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
            _ if kind & 7 == 4 => {
                participant.leave(arrival);
                leaving = true;
            }
            _ if kind & 7 == 5 => {
                let needed = participant.poll_ssrc();
                participant.handle_ssrc(SsrcIdentifier::new(first_u32(octets)));
                assert!(needed || !participant.poll_ssrc());
            }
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
                if expires && !leaving {
                    assert!(participant.poll_timeout().unwrap() > arrival);
                }

                let mut buf = [0; u8::MAX as usize];
                let buf = &mut buf[..octets.len()];
                match participant.poll_transmit(buf) {
                    Ok(Some(len)) => {
                        let goodbye = ends_with_goodbye(&buf[..len]);
                        assert!(goodbye || !leaving);
                        if goodbye && !leaving {
                            if let Some(len) = participant.poll_transmit(buf).unwrap() {
                                assert!(!ends_with_goodbye(&buf[..len]));
                            }
                        }
                        assert_eq!(participant.poll_transmit(buf), Ok(None));
                    }
                    Ok(None) => {}
                    Err(error) => assert_eq!(error, Error::BufferTooSmall),
                }
            }
            _ => {
                participant.handle_random(first_u32(octets));
                random = true;
            }
        }
        if participant.poll_timeout().is_none() {
            assert!(leaving);
            let mut buf = [0; u8::MAX as usize];
            if let Some(len) = participant.poll_transmit(&mut buf).unwrap() {
                assert!(!left);
                assert!(ends_with_goodbye(&buf[..len]));
            }
            left = true;
        }
        if left {
            assert_eq!(participant.poll_transmit(&mut [0; 255]), Ok(None));
            assert_eq!(participant.poll_timeout(), None);
            assert!(!participant.poll_random());
            assert!(!participant.poll_ssrc());
        }
    }
});
