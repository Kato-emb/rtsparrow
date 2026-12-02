//! Properties of [`Session::handle_rtp_packet`],
//! [`Session::handle_compound_rtcp_packet`], [`Session::poll_transmit`],
//! [`Session::poll_event`], [`Session::poll_timeout`] and [`Session::leave`]
//! that RFC 3550 §6.1, §6.2.1, §6.3.4, §6.3.5, §6.3.7, §6.4.1, §6.6 and
//! Appendix A.2 state for any series of datagrams and times.
//!
//! The first octet of the input is the number of sources the session tracks;
//! where it is odd, the session has an RTCP bandwidth of 1000 octets per
//! second, and none otherwise. The rest is a series of datagrams, each after
//! five octets: one whose lowest bit marks a compound RTCP packet where it is
//! set and an RTP packet where it is clear, and whose next bit, where it is
//! set, passes the time to `handle_timeout` after the datagram and takes every
//! compound RTCP packet `poll_transmit` writes, into a buffer of 16 octets
//! times its upper six bits, or of 65536 octets where they are clear; two
//! that give, in network byte order, the milliseconds since the datagram
//! before; and two that give its length in network byte order. The last datagram is what is left when fewer
//! octets remain than its length gives. An RTP packet of no octet stands for
//! a call to `leave` at its time, with the reason for leaving `REASON` where
//! the upper six bits of its first octet are odd, and none otherwise. Payload types 0 to 63 have a clock
//! rate of 8000 Hz, 64 to 111 of 90000 Hz, and 112 to 127 none. One run passes
//! the datagrams in order and checks:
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
//! 6. each compound RTCP packet written fits in the buffer it is written to,
//!    and, found by following its length fields: is a multiple of 32 bits
//!    long; is as long as the lengths of its RTCP packets add up to; starts
//!    with a receiver report, from the SSRC of the source description; holds
//!    receiver reports whose length is that of the report blocks their
//!    reception report count gives; and holds a source description of one
//!    chunk with a CNAME item of the CNAME of the session
//! 7. `poll_transmit` writes a compound RTCP packet exactly where a copy of
//!    the session, given a buffer of 65536 octets, writes one and the buffer
//!    is at least an empty receiver report and the source description of the
//!    session long, and a goodbye of one source with the reason for leaving
//!    more once `leave` has been called; fails exactly where the copy writes
//!    one and the buffer is shorter, the error giving both lengths; and
//!    returns nothing otherwise
//! 8. the events taken out after each input, until `poll_event` returns
//!    nothing, are: after an RTP packet, none; after a compound RTCP packet,
//!    goodbyes, each of a source that a goodbye of it, found by following the
//!    length fields, lists, that was not marked as having received a BYE
//!    before it and is after it; after a time passed to `handle_timeout`,
//!    timeouts, each of a source tracked before it and not after it
//! 9. every source marked as having received a BYE is one a goodbye event has
//!    named
//! 10. once `poll_timeout` has returned nothing, it returns nothing after
//!     every input, and `poll_transmit` writes nothing
//! 11. after `leave`, at most one compound RTCP packet is written, and it ends
//!     with a goodbye of the SSRC of its receiver report alone, with the
//!     reason for leaving of the first call; where no compound RTCP packet
//!     was written before the first call, none is written after it, and
//!     `poll_timeout` returns nothing from then on

#![no_main]

use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::packet::PayloadType;
use rtsparrow_rtp::session::{
    ClockRate, Cname, Config, Event, LowerLayerHeadersLen, ReasonForLeaving, RtcpBandwidth, Session,
};

/// The packet type of a sender report.
const SENDER_REPORT: u8 = 200;
/// The packet type of a receiver report.
const RECEIVER_REPORT: u8 = 201;
/// The packet type of a source description.
const SOURCE_DESCRIPTION: u8 = 202;
/// The packet type of a goodbye.
const GOODBYE: u8 = 203;
/// The item type of a CNAME.
const CNAME_ITEM: u8 = 1;
/// The CNAME of the session.
const CNAME: &str = "fuzz@example.com";
/// The octets of an empty receiver report and a source description of the
/// CNAME: 8 of the receiver report; 4 of the RTCP header of the source
/// description, and its chunk of 4 of SSRC, the item of 2 and the CNAME, and
/// 1 to 4 null octets that end it on a 32-bit boundary.
const MINIMUM_LEN: usize = 8 + 4 + (4 + 2 + CNAME.len()) / 4 * 4 + 4;
/// The reason for leaving of the calls to `leave` that give one.
const REASON: &str = "fuzz over";

/// The octets of a goodbye of one source: 4 of the RTCP header and 4 of the
/// SSRC; with a reason for leaving, its length of 1 and its octets, with
/// null octets to the next 32-bit boundary.
fn goodbye_len(reason_for_leaving: Option<&str>) -> usize {
    8 + reason_for_leaving.map_or(0, |reason| (1 + reason.len()).div_ceil(4) * 4)
}

/// Where a session stands with `leave`: not called, or called with the
/// reason for leaving given, and whether a compound RTCP packet has been
/// written since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaving {
    NotCalled,
    Called {
        reason_for_leaving: Option<&'static str>,
        written_after: bool,
    },
}
/// The first octet, the packet type and the octets of each RTCP packet of a
/// compound RTCP packet, found by following the length fields, up to the
/// first that does not fit.
fn rtcp_packets(mut datagram: &[u8]) -> impl Iterator<Item = (u8, u8, &[u8])> {
    std::iter::from_fn(move || {
        let &[first, packet_type, high, low] = datagram.first_chunk::<4>()?;
        let length = (usize::from(u16::from_be_bytes([high, low])) + 1) * 4;
        let (packet, after) = datagram.split_at_checked(length)?;
        datagram = after;
        Some((first, packet_type, packet))
    })
}

/// The SSRC, NTP timestamp and RTP timestamp of each sender report of a
/// compound RTCP packet, found by following the length fields.
fn sender_reports(datagram: &[u8]) -> Vec<(u32, u64, u32)> {
    rtcp_packets(datagram)
        .filter(|&(_, packet_type, packet)| packet_type == SENDER_REPORT && packet.len() >= 20)
        .map(|(_, _, packet)| {
            (
                u32::from_be_bytes(packet[4..8].try_into().unwrap()),
                u64::from_be_bytes(packet[8..16].try_into().unwrap()),
                u32::from_be_bytes(packet[16..20].try_into().unwrap()),
            )
        })
        .collect()
}

/// The SSRC and CSRC identifiers that the goodbyes of a compound RTCP packet
/// list, found by following the length fields.
fn goodbyes(datagram: &[u8]) -> HashSet<u32> {
    rtcp_packets(datagram)
        .filter(|&(_, packet_type, _)| packet_type == GOODBYE)
        .flat_map(|(first, _, packet)| {
            packet[4..]
                .as_chunks::<4>()
                .0
                .iter()
                .take(usize::from(first & 0x1f))
                .map(|&ssrc| u32::from_be_bytes(ssrc))
        })
        .collect()
}

/// The SSRC of each source `session` tracks, and whether it is marked as
/// having received a BYE.
fn marked(session: &Session) -> HashMap<u32, bool> {
    session
        .sources()
        .map(|(ssrc, source)| (ssrc.get(), source.has_received_bye()))
        .collect()
}

/// Takes out every event of `session`, and checks property 8 of them against
/// the sources tracked before the input, `before`, and the sources a goodbye
/// of a compound RTCP packet input lists, `listed`, or `None` for a time
/// passed to `handle_timeout`; then property 9.
fn check_events(
    session: &mut Session,
    before: &HashMap<u32, bool>,
    listed: Option<&HashSet<u32>>,
    said_goodbye: &mut HashSet<u32>,
) {
    let after = marked(session);
    while let Some(event) = session.poll_event() {
        match (event, listed) {
            (Event::Goodbye { ssrc, .. }, Some(listed)) => {
                let ssrc = ssrc.get();
                assert!(listed.contains(&ssrc));
                assert_ne!(before.get(&ssrc), Some(&true));
                assert_eq!(after.get(&ssrc), Some(&true));
                said_goodbye.insert(ssrc);
            }
            (Event::Timeout { ssrc, .. }, None) => {
                assert!(before.contains_key(&ssrc.get()));
                assert!(!after.contains_key(&ssrc.get()));
            }
            (event, _) => panic!("{event:?} after {listed:?}"),
        }
    }
    for (ssrc, is_marked) in after {
        assert!(!is_marked || said_goodbye.contains(&ssrc));
    }
}

/// Checks property 6 of a compound RTCP packet written.
fn check_written(compound: &[u8]) {
    assert_eq!(compound.len() % 4, 0);
    let mut packets = vec![];
    let mut rest = compound;
    while let Some(&[first, packet_type, high, low]) = rest.first_chunk::<4>() {
        let length = (usize::from(u16::from_be_bytes([high, low])) + 1) * 4;
        let (packet, after) = rest.split_at(length);
        packets.push((first & 0x1f, packet_type, packet));
        rest = after;
    }
    assert!(rest.is_empty());
    let (&(_, first_type, first_packet), _) = packets.split_first().unwrap();
    assert_eq!(first_type, RECEIVER_REPORT);
    let descriptions: Vec<_> = packets
        .iter()
        .filter(|&&(_, packet_type, _)| packet_type == SOURCE_DESCRIPTION)
        .collect();
    assert_eq!(descriptions.len(), 1);
    let &(source_count, _, description) = descriptions[0];
    assert_eq!(source_count, 1);
    assert_eq!(description[4..8], first_packet[4..8]);
    assert_eq!(description[8], CNAME_ITEM);
    let cname_len = usize::from(description[9]);
    assert_eq!(&description[10..10 + cname_len], CNAME.as_bytes());
    for &(count, packet_type, packet) in &packets {
        if packet_type == RECEIVER_REPORT {
            assert_eq!(packet.len(), 8 + 24 * usize::from(count));
        }
    }
}

/// Checks property 11 of a compound RTCP packet written after `leave`,
/// called with `reason_for_leaving`, found by following its length fields.
fn check_goodbye(compound: &[u8], reason_for_leaving: Option<&str>) {
    let packets: Vec<_> = rtcp_packets(compound).collect();
    let (&(_, _, report), _) = packets.split_first().unwrap();
    let (&(first, packet_type, goodbye), _) = packets.split_last().unwrap();
    assert_eq!((first & 0x1f, packet_type), (1, GOODBYE));
    assert_eq!(goodbye[4..8], report[4..8]);
    assert_eq!(goodbye.len(), goodbye_len(reason_for_leaving));
    if let Some(reason) = reason_for_leaving {
        assert_eq!(usize::from(goodbye[8]), reason.len());
        assert_eq!(&goodbye[9..9 + reason.len()], reason.as_bytes());
        assert!(goodbye[9 + reason.len()..].iter().all(|&octet| octet == 0));
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Some((&max_sources, mut rest)) = bytes.split_first() else {
        return;
    };
    let config = (0..=127).fold(
        Config::new(
            [0x5a; 32],
            Cname::try_from(String::from(CNAME)).unwrap(),
            LowerLayerHeadersLen::UDP_IPV4,
        )
        .with_max_sources(usize::from(max_sources)),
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
    let config = if max_sources % 2 == 1 {
        config.with_rtcp_bandwidth(RtcpBandwidth::try_from(1000).unwrap())
    } else {
        config
    };
    let mut session = Session::join(Duration::ZERO, config);
    let mut buffer = vec![0; 1 << 16];
    let mut now = Duration::ZERO;
    let mut accepted: HashMap<u32, HashSet<u16>> = HashMap::new();
    let mut said_goodbye = HashSet::new();
    let mut written_before_leave = false;
    let mut leaving = Leaving::NotCalled;
    let mut has_left = false;
    while let Some((&[kind, advance_high, advance_low, high, low], after_header)) =
        rest.split_first_chunk::<5>()
    {
        let length = usize::from(u16::from_be_bytes([high, low])).min(after_header.len());
        let (datagram, after) = after_header.split_at(length);
        rest = after;
        now += Duration::from_millis(u64::from(u16::from_be_bytes([advance_high, advance_low])));
        let before = marked(&session);
        if kind & 1 == 0 && datagram.is_empty() {
            let reason_for_leaving = ((kind >> 2) % 2 == 1).then_some(REASON);
            session.leave(
                now,
                reason_for_leaving
                    .map(|reason| ReasonForLeaving::try_from(String::from(reason)).unwrap()),
            );
            if leaving == Leaving::NotCalled {
                leaving = Leaving::Called {
                    reason_for_leaving,
                    written_after: false,
                };
            }
            if !written_before_leave {
                assert_eq!(session.poll_timeout(), None);
            }
        } else if kind & 1 == 1 {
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
            check_events(
                &mut session,
                &before,
                Some(&goodbyes(datagram)),
                &mut said_goodbye,
            );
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
            assert_eq!(session.poll_event(), None);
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
        if kind & 2 == 2 {
            let before = marked(&session);
            session.handle_timeout(now);
            check_events(&mut session, &before, None, &mut said_goodbye);
            let len = match usize::from(kind >> 2) {
                0 => buffer.len(),
                units => units * 16,
            };
            let minimum = match leaving {
                Leaving::NotCalled => MINIMUM_LEN,
                Leaving::Called {
                    reason_for_leaving, ..
                } => MINIMUM_LEN + goodbye_len(reason_for_leaving),
            };
            loop {
                let is_due = matches!(session.clone().poll_transmit(now, &mut buffer), Ok(Some(_)));
                match session.poll_transmit(now, &mut buffer[..len]) {
                    Ok(Some(written)) => {
                        assert!(is_due && len >= minimum);
                        assert!(written <= len);
                        check_written(&buffer[..written]);
                        match &mut leaving {
                            Leaving::NotCalled => written_before_leave = true,
                            Leaving::Called {
                                reason_for_leaving,
                                written_after,
                            } => {
                                assert!(written_before_leave && !*written_after);
                                *written_after = true;
                                check_goodbye(&buffer[..written], *reason_for_leaving);
                            }
                        }
                    }
                    Ok(None) => {
                        assert!(!is_due);
                        break;
                    }
                    Err(error) => {
                        assert!(is_due && len < minimum);
                        assert_eq!((error.required(), error.available()), (minimum, len));
                        black_box(error.to_string());
                        break;
                    }
                }
            }
        }
        if has_left {
            assert_eq!(session.poll_timeout(), None);
            assert_eq!(session.clone().poll_transmit(now, &mut buffer), Ok(None));
        }
        has_left = session.poll_timeout().is_none();
    }
});
