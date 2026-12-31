//! When a participant that leaves transmits its BYE packet (RFC 3550 §6.3.7), with a member
//! table that has room for the session and with one that does not.
//!
//! In a session of more than 50 members it has to wait. It may count fewer: the number of
//! sources for which the table has no room can be an estimate.

use super::rfc3158::{assert_within, is_report, shortest, times};
use super::*;

/// One is enough: whether the BYE packet waits does not depend on the random numbers.
const SEED: u64 = 1;

/// A participant that has transmitted its first RTCP packet. The bandwidth is so high that the
/// intervals are the minimum.
fn reporting<const N: usize>() -> Instrument<N> {
    let mut instrument = Instrument::with_capacity(SEED, 125_000);
    instrument.interval();
    instrument
}

/// Whether the participant, which leaves now, waits before its BYE packet. If it does, it is
/// for an interval with the minimum of 2.5 seconds, because no other participant leaves.
fn goodbye_waits<const N: usize>(mut instrument: Instrument<N>) -> bool {
    instrument.participant.leave(instrument.now);
    let (wait, octets) = instrument.next_rtcp().unwrap();
    assert!(is_report(&octets, OWN_SSRC, true));
    if wait.is_zero() {
        return false;
    }
    let least = shortest(Duration::from_millis(2_500));
    assert_within(SEED, wait, least, times(least, 3));
    true
}

/// The same, in a session with `others` other participants, all of which send reports.
fn goodbye_waits_in_a_session<const N: usize>(others: u8) -> bool {
    let mut instrument = reporting::<N>();
    instrument.send_rtcp_of(1..=others, receiver_report);
    goodbye_waits(instrument)
}

#[test]
fn a_table_with_room_for_50_members_delays_the_bye_packet_of_a_session_of_51() {
    assert!(goodbye_waits_in_a_session::<50>(50));
    assert!(goodbye_waits_in_a_session::<64>(50));
}

#[test]
fn a_smaller_table_delays_the_bye_packet_of_a_session_of_51_too() {
    assert!(goodbye_waits_in_a_session::<1>(50));
    assert!(goodbye_waits_in_a_session::<4>(50));
    assert!(goodbye_waits_in_a_session::<16>(50));
    assert!(goodbye_waits_in_a_session::<49>(50));
}

/// The table has room for all others, even if only just.
#[test]
fn a_session_of_up_to_50_members_that_fits_in_the_table_does_not_delay_the_bye_packet() {
    assert!(!goodbye_waits_in_a_session::<1>(1));
    assert!(!goodbye_waits_in_a_session::<16>(16));
    assert!(!goodbye_waits_in_a_session::<49>(49));
    assert!(!goodbye_waits_in_a_session::<64>(49));
}

/// Each of 20 sources has sent one RTP packet, so it is not valid yet (RFC 3550 §6.2.1), but it
/// takes a place in the table. 44 of the 60 participants find one.
#[test]
fn sources_that_are_not_valid_do_not_hide_the_size_of_the_session() {
    let mut instrument = reporting::<64>();
    instrument.send_rtp(20, 0);
    instrument.send_rtcp_of(21..=80, receiver_report);
    assert!(goodbye_waits(instrument));
}

/// 60 other participants report, of which 16 are in the table. 8 of those leave, and 53 members
/// remain. At the next report their places are free: it is more than 2 seconds later.
#[test]
fn places_that_are_free_again_do_not_hide_the_size_of_the_session() {
    let mut instrument = reporting::<16>();
    instrument.send_rtcp_of(1..=60, receiver_report);
    instrument.send_rtcp_of(1..=8, goodbye);
    instrument.interval();
    assert!(goodbye_waits(instrument));
}

/// Each of 60 other participants reports every 75 seconds, which is longer than the timeout of
/// 25 seconds here: places in the table become free again and again. The participant has heard
/// all of them, and leaves right after one of its reports, when it has just removed the members
/// that timed out.
#[test]
fn members_that_time_out_do_not_hide_the_size_of_the_session() {
    let mut instrument = reporting::<16>();
    let mut next = instrument.now;
    for ssrc in 1..=60 {
        while instrument.participant.poll_timeout().unwrap() <= next {
            instrument.interval();
        }
        instrument.now = next;
        instrument.send_rtcp_of(ssrc..=ssrc, receiver_report);
        next = next.checked_add(Duration::from_millis(1_250)).unwrap();
    }
    instrument.interval();
    assert!(goodbye_waits(instrument));
}

/// The table is empty again when the participant leaves: both sources have been silent for more
/// than their timeout of 25 seconds. The participant does not know whether they have left.
#[test]
fn a_source_without_a_place_long_ago_still_delays_the_bye_packet() {
    let mut instrument = reporting::<1>();
    instrument.send_rtcp_of(1..=2, receiver_report);
    let start = instrument.now;
    while instrument.now.saturating_duration_since(start) < Duration::from_secs(60) {
        instrument.interval();
    }
    assert!(goodbye_waits(instrument));
}
