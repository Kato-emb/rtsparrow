//! Passes arbitrary octets to a participant as the RTP packets, the compound RTCP
//! packets, the times, the random numbers and the new SSRC identifiers of a session.
//!
//! The octets of an RTP packet are passed only if `Packet::from_bytes` decodes them.
//! Checks that the participant fails with `UnknownPayloadType` exactly when the payload
//! type is not in its table, that the only other error is `CollisionOrLoop`, and that
//! there is none of those once the participant has left.
//!
//! The octets of a compound RTCP packet are passed only if `CompoundPacket::from_bytes`
//! decodes them. Checks that the participant accepts it if the first packet is a report,
//! and fails with `UnexpectedPacketType` if not.
//!
//! For a time, checks that the next timeout is later than it if the first RTCP
//! packet was scheduled, the participant had the random numbers it needs, and it was
//! not told to leave. Then asks for the compound RTCP packet to transmit, with a
//! buffer as long as the content of the record. Checks that what is written is a
//! compound RTCP packet that starts with a sender report or a receiver report, that it
//! ends with a BYE packet if the participant was told to leave, that there is nothing
//! more to transmit after it, and that the only error is that the buffer is too small. A
//! collision of the SSRC identifier also leads to a BYE packet; after that one, a report
//! without a BYE packet may follow.
//!
//! For an RTP data packet to send, checks that the participant gives an SSRC identifier
//! only if it was not told to leave and does not ask for a new one. For a reading of the
//! wallclock, checks nothing more: the sender reports after it use it.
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
//! The backoff before a BYE packet is reached once there was a source for which the member
//! table had no room.
//!
//! If the RTCP bandwidths for senders and for receivers are both zero, checks that no
//! compound RTCP packet is written at all. If only that for receivers is zero, checks the
//! same until the first RTP data packet is sent.
//!
//! The first two octets of the input are the RTCP bandwidths for senders and for
//! receivers, in units of 256 bits per second. A sequence of records follows: one octet that
//! selects the kind, one octet that selects the host of the source transport address, one
//! octet with the milliseconds since the previous record, one octet with the length of the
//! content, and the content. The content is the packet, or the random number or the SSRC
//! identifier in its first four octets, with zeros for those missing. A time is that of
//! the record, and only the length of its content is used. Leaving is at the time of the
//! record, and its content is not used. The input ends at the first record that is
//! not complete.
//!
//! An RTP data packet is sent at the time of the record. Its RTP timestamp is in the first
//! four octets of the content, its payload is as long as the content, and its sampling
//! instant is as many milliseconds earlier as the octet of the host says. A reading of the
//! wallclock is at the time of the record. The seconds of its NTP timestamp are in the
//! first four octets of the content, and the octet of the host is the most significant one
//! of the fraction.
//!
//! The three least significant bits of the octet of the kind select an RTP packet (0), a
//! compound RTCP packet (1), a time (2), a random number (3), to leave (4), a new SSRC
//! identifier (5), an RTP data packet to send (6) or a reading of the wallclock (7).
//!
//! Run it at the root of the repository, with `cargo-fuzz` installed:
//!
//! ```sh
//! cargo +nightly-2026-10-13 fuzz run session_participant -- -max_total_time=60
//! ```

#![no_main]

use std::net::Ipv4Addr;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp_proto::rtcp::{self, CompoundPacket, PacketType};
use rtsparrow_rtp_proto::rtp::{ClockRate, Packet, PayloadType, Timestamp};
use rtsparrow_rtp_proto::session::{self, Instant, Participant, RtcpBandwidth};
use rtsparrow_rtp_proto::{SsrcIdentifier, ntp};

/// The capacity of the member table: small, so that an input fills it.
const MEMBERS: usize = 4;

/// Whether the first packet of `compound` is a sender report or a receiver report.
fn starts_with_report(compound: &CompoundPacket) -> bool {
    let first = compound.iter().next().unwrap().packet_type;
    first == PacketType::SENDER_REPORT || first == PacketType::RECEIVER_REPORT
}

/// Checks that `octets` are a compound RTCP packet that starts with a report, and
/// returns whether it ends with a BYE packet.
fn ends_with_goodbye(octets: &[u8]) -> bool {
    let compound = CompoundPacket::from_bytes(octets).unwrap();
    assert!(starts_with_report(compound));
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
    let [senders, receivers, data @ ..] = data else {
        return;
    };
    let rtcp_bw = RtcpBandwidth {
        senders: u64::from(*senders) * 256,
        receivers: u64::from(*receivers) * 256,
    };
    let mut participant = Participant::<MEMBERS, 2>::new(
        Instant::new(Duration::ZERO),
        SsrcIdentifier::new(1),
        b"a@b",
        [
            (PayloadType::new(0).unwrap(), ClockRate::new(8_000)),
            (PayloadType::new(96).unwrap(), ClockRate::new(90_000)),
        ],
        rtcp_bw,
        28,
    )
    .unwrap();
    let mut now = Duration::ZERO;
    // Whether a random number was passed, and whether a time was passed after it.
    let (mut random, mut scheduled) = (false, false);
    let (mut leaving, mut left) = (false, false);
    // Whether the participant may transmit an RTCP packet.
    let mut may_transmit = rtcp_bw.receivers > 0;
    let mut rest = data;
    while let [kind, host_octet, elapsed_ms, len, after @ ..] = rest {
        let Some((octets, after)) = after.split_at_checked(usize::from(*len)) else {
            return;
        };
        rest = after;
        now += Duration::from_millis(u64::from(*elapsed_ms));
        let arrival = Instant::new(now);
        let host = Ipv4Addr::new(192, 0, 2, *host_octet);

        match kind & 7 {
            4 => {
                participant.leave(arrival);
                leaving = true;
            }
            5 => {
                let needed = participant.poll_ssrc();
                participant.handle_ssrc(SsrcIdentifier::new(first_u32(octets)));
                assert!(needed || !participant.poll_ssrc());
            }
            6 => {
                let needed = participant.poll_ssrc();
                let early = Duration::from_millis(u64::from(*host_octet));
                let ssrc = participant.send_rtp_packet(
                    arrival,
                    Timestamp::new(first_u32(octets)),
                    Instant::new(now.saturating_sub(early)),
                    ClockRate::new(90_000),
                    octets.len(),
                );
                assert!(ssrc.is_none() || !(leaving || needed));
                may_transmit |= ssrc.is_some() && rtcp_bw.senders > 0;
            }
            7 => {
                let fraction = u32::from(*host_octet) << 24;
                let wallclock = ntp::Timestamp::new(first_u32(octets), fraction);
                participant.handle_wallclock(arrival, wallclock);
            }
            0 => {
                if let Ok(packet) = Packet::from_bytes(octets) {
                    let understood = [0, 96].contains(&packet.payload_type.get());
                    match participant.handle_rtp_packet(arrival, (host, 5004).into(), &packet) {
                        Ok(()) => assert!(understood),
                        Err(session::Error::UnknownPayloadType) => assert!(!understood),
                        Err(error) => {
                            assert_eq!(error, session::Error::CollisionOrLoop);
                            assert!(understood && !left);
                        }
                    }
                }
            }
            1 => {
                if let Ok(compound) = CompoundPacket::from_bytes(octets) {
                    assert_eq!(
                        participant.handle_compound_rtcp_packet(
                            arrival,
                            (host, 5005).into(),
                            compound
                        ),
                        if starts_with_report(compound) {
                            Ok(())
                        } else {
                            Err(session::Error::UnexpectedPacketType)
                        }
                    );
                }
            }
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
                        assert!(may_transmit);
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
                    Err(error) => assert_eq!(error, rtcp::Error::BufferTooSmall),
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
                assert!(!left && may_transmit);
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
