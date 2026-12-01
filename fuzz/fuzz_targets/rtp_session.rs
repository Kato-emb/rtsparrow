//! Properties of [`Session::handle_rtp_packet`] and
//! [`Session::handle_compound_rtcp_packet`] that RFC 3550 §6.4.1 states for
//! any series of datagrams.
//!
//! The first octet of the input is the number of sources the session tracks.
//! The rest is a series of datagrams, each after five octets: one whose lowest
//! bit marks a compound RTCP packet where it is set and an RTP packet where it
//! is clear; two that give, in network byte order, the milliseconds since the
//! datagram before; and two that give its length in network byte order. The
//! last datagram is what is left when fewer octets remain than its length
//! gives. Payload types 0 to 63 have a clock rate of 8000 Hz, 64 to 111 of
//! 90000 Hz, and 112 to 127 none. One run passes the datagrams in order and
//! checks:
//!
//! 1. no input panics, and neither does the `Display` of a rejection
//! 2. a packet accepted is the whole datagram it was read from
//! 3. the low 16 bits of the extended sequence number of a packet accepted
//!    are its sequence number
//! 4. after each datagram, the cumulative number of packets lost of every
//!    source is within the 24-bit signed range, and the low 16 bits of its
//!    extended highest sequence number received are the sequence number of a
//!    packet of that source accepted, or 0 before one is counted
//! 5. after a compound RTCP packet accepted, the last sender report of each
//!    source that sent one in it, found by following the length fields, holds
//!    the NTP timestamp and RTP timestamp of the last one, received at the
//!    time the datagram arrived

#![no_main]

use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::packet::PayloadType;
use rtsparrow_rtp::session::{ClockRate, Config, Session};

/// The packet type of a sender report.
const SENDER_REPORT: u8 = 200;

/// The SSRC, NTP timestamp and RTP timestamp of each sender report of a
/// compound RTCP packet, found by following the length fields.
fn sender_reports(mut datagram: &[u8]) -> Vec<(u32, u64, u32)> {
    let mut reports = vec![];
    while let Some(&[_, packet_type, high, low]) = datagram.first_chunk::<4>() {
        let length = (usize::from(u16::from_be_bytes([high, low])) + 1) * 4;
        let Some((packet, after)) = datagram.split_at_checked(length) else {
            break;
        };
        if packet_type == SENDER_REPORT && packet.len() >= 20 {
            reports.push((
                u32::from_be_bytes(packet[4..8].try_into().unwrap()),
                u64::from_be_bytes(packet[8..16].try_into().unwrap()),
                u32::from_be_bytes(packet[16..20].try_into().unwrap()),
            ));
        }
        datagram = after;
    }
    reports
}

fuzz_target!(|bytes: &[u8]| {
    let Some((&max_sources, mut rest)) = bytes.split_first() else {
        return;
    };
    let config = (0..=127).fold(
        Config::new().with_max_sources(usize::from(max_sources)),
        |config, payload_type: u8| {
            let clock_rate = match payload_type {
                0..=63 => 8000,
                64..=111 => 90_000,
                _ => return config,
            };
            config.with_clock_rate(
                PayloadType::try_from(payload_type).unwrap(),
                ClockRate::try_from(clock_rate).unwrap(),
            )
        },
    );
    let mut session = Session::new(config);
    let mut now = Duration::ZERO;
    let mut accepted: HashMap<u32, HashSet<u16>> = HashMap::new();
    while let Some((&[kind, advance_high, advance_low, high, low], after_header)) =
        rest.split_first_chunk::<5>()
    {
        let length = usize::from(u16::from_be_bytes([high, low])).min(after_header.len());
        let (datagram, after) = after_header.split_at(length);
        rest = after;
        now += Duration::from_millis(u64::from(u16::from_be_bytes([advance_high, advance_low])));
        if kind & 1 == 1 {
            match session.handle_compound_rtcp_packet(now, datagram) {
                Ok(()) => {
                    let last: HashMap<u32, (u64, u32)> = sender_reports(datagram)
                        .into_iter()
                        .map(|(ssrc, ntp, rtp)| (ssrc, (ntp, rtp)))
                        .collect();
                    for (ssrc, (ntp, rtp)) in last {
                        let report = session
                            .source(ssrc.into())
                            .and_then(|source| source.last_sender_report())
                            .unwrap();
                        assert_eq!(
                            (
                                report.ntp_timestamp().get(),
                                report.rtp_timestamp().get(),
                                report.received()
                            ),
                            (ntp, rtp, now)
                        );
                    }
                }
                Err(rejected) => {
                    black_box(rejected.to_string());
                }
            }
        } else {
            match session.handle_rtp_packet(now, datagram) {
                Ok(received) => {
                    let packet = received.packet();
                    assert_eq!(packet.as_bytes(), datagram);
                    assert_eq!(
                        received.extended_sequence_number().get() & 0xffff,
                        u64::from(packet.sequence_number())
                    );
                    accepted
                        .entry(packet.ssrc().get())
                        .or_default()
                        .insert(packet.sequence_number());
                }
                Err(rejected) => {
                    black_box(rejected.to_string());
                }
            }
        }
        for (ssrc, source) in session.sources() {
            assert!((-0x80_0000..=0x7f_ffff).contains(&source.cumulative_number_of_packets_lost()));
            let highest = source.extended_highest_sequence_number_received();
            let low = u16::try_from(highest & 0xffff).unwrap();
            assert!(
                highest == 0
                    || accepted
                        .get(&ssrc.get())
                        .is_some_and(|sequence_numbers| sequence_numbers.contains(&low))
            );
        }
    }
});
