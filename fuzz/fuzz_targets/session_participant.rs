//! Passes arbitrary octets to a participant as the RTP packets and the compound
//! RTCP packets of a session.
//!
//! For an RTP packet, checks that each packet it returns is the one
//! `Packet::from_bytes` decodes, that it ignores only octets that are an RTP
//! packet, and that it fails with the error of `Packet::from_bytes`.
//!
//! For a compound RTCP packet, checks that it returns the one
//! `CompoundPacket::from_bytes` decodes, and that it fails exactly when that does,
//! when the first packet is not a report, or when a packet is not what its packet
//! type says, with the error of that check.
//!
//! The input is a sequence of records: one octet whose least significant bit
//! selects an RTP packet (0) or a compound RTCP packet (1), one octet that selects
//! the host of the source transport address, one octet with the milliseconds since
//! the previous record, one octet with the length of the packet, and the packet. It
//! ends at the first record that is not complete.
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
use rtsparrow_rtp::rtcp::{
    ApplicationDefined, CompoundPacket, Goodbye, PacketType, ReceiverReport, SenderReport,
    SourceDescription,
};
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
    for packet in compound {
        match packet.packet_type {
            PacketType::SENDER_REPORT => SenderReport::try_from(packet).map(drop),
            PacketType::RECEIVER_REPORT => ReceiverReport::try_from(packet).map(drop),
            PacketType::SOURCE_DESCRIPTION => SourceDescription::try_from(packet).map(drop),
            PacketType::GOODBYE => Goodbye::try_from(packet).map(drop),
            PacketType::APPLICATION_DEFINED => ApplicationDefined::try_from(packet).map(drop),
            _ => Ok(()),
        }?;
    }
    Ok(compound)
}

fuzz_target!(|data: &[u8]| {
    let mut participant = Participant::<MEMBERS, 2>::new(
        SsrcIdentifier::new(1),
        [
            (PayloadType::new(0).unwrap(), ClockRate::new(8_000)),
            (PayloadType::new(96).unwrap(), ClockRate::new(90_000)),
        ],
    );
    let mut now = Duration::ZERO;
    let mut rest = data;
    while let [kind, host, elapsed_ms, len, after @ ..] = rest {
        let Some((octets, after)) = after.split_at_checked(usize::from(*len)) else {
            return;
        };
        rest = after;
        now += Duration::from_millis(u64::from(*elapsed_ms));
        let arrival = Instant::new(now);
        let host = Ipv4Addr::new(192, 0, 2, *host);

        if kind & 1 == 0 {
            let decoded = Packet::from_bytes(octets);
            match participant.handle_rtp_packet(arrival, (host, 5004).into(), octets) {
                Ok(Some(packet)) => assert_eq!(decoded, Ok(packet)),
                Ok(None) => assert!(decoded.is_ok()),
                Err(error) => assert_eq!(decoded, Err(error)),
            }
        } else {
            assert_eq!(
                participant.handle_compound_rtcp_packet(arrival, (host, 5005).into(), octets),
                expected_compound(octets)
            );
        }
    }
});
