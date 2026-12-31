//! How many members a participant counts in a session that has more than its member table has
//! room for: "any algorithm considered SHOULD NOT substantially underestimate the group size"
//! (RFC 3550 §6.2.1).
//!
//! The participant does not tell the number, so the tests take it from an interval between its
//! RTCP packets. With 512 octets per second, of which receivers have 384, and packets of 128
//! octets, the deterministic calculated interval Td is a third of a second for each member.

use super::rfc3158::seconds;
use super::*;

/// The capacity of the member table.
const CAPACITY: usize = 16;

/// The interval Td of a session with `others` other participants.
fn td(others: usize) -> Duration {
    seconds(others.saturating_add(1).try_into().unwrap(), 3)
}

/// `count` SSRC identifiers chosen at random.
fn random_ssrcs(seed: u64, count: usize) -> Vec<SsrcIdentifier> {
    let mut random = Random(seed);
    let ssrc = || SsrcIdentifier::new(random.number());
    std::iter::repeat_with(ssrc).take(count).collect()
}

/// How many members the participant counts, and how many of the packets had arrived then.
struct Reading {
    members: u32,
    arrived: usize,
}

/// `counted` / `members`, in percent.
fn percent(counted: u32, members: usize) -> usize {
    let hundredfold = usize::try_from(counted).unwrap().saturating_mul(100);
    hundredfold.checked_div(members).unwrap()
}

impl Instrument<CAPACITY> {
    /// A participant that has just joined. The seed does not matter: `members_before` does not
    /// use the random numbers of the instrument.
    fn observer() -> Self {
        Self::with_capacity(0, 512)
    }

    /// Lets each of `sources` send an RTCP packet, evenly spread over `duration`. Returns a
    /// reading for each RTCP packet that the participant transmits meanwhile.
    fn hear(
        &mut self,
        sources: &[SsrcIdentifier],
        packet: fn(SsrcIdentifier) -> [u8; RTCP_LEN],
        duration: Duration,
    ) -> Vec<Reading> {
        let step = duration
            .checked_div(sources.len().try_into().unwrap())
            .unwrap();
        let mut readings = Vec::new();
        for (arrived, ssrc) in sources.iter().enumerate() {
            self.send_rtcp_from(address(1), &packet(*ssrc));
            let next = self.now.checked_add(step).unwrap();
            while let Some(members) = self.members_before(next) {
                let arrived = arrived.saturating_add(1);
                readings.push(Reading { members, arrived });
            }
            self.now = next;
        }
        readings
    }

    /// Lets the time pass until the participant transmits an RTCP packet, and returns how many
    /// members it counts then, or `None` if it transmits none before `end`.
    ///
    /// With the random number 2^31, the factor of the interval is 1: it is Td / (e - 1.5).
    fn members_before(&mut self, end: Instant) -> Option<u32> {
        loop {
            while self.participant.poll_random() {
                self.participant.handle_random(1 << 31);
            }
            let timeout = self.participant.poll_timeout().filter(|t| *t < end)?;
            self.now = timeout.max(self.now);
            self.participant.handle_timeout(self.now);
            if let Some(len) = self.participant.poll_transmit(&mut [0; 1_500]).unwrap() {
                assert_eq!(len, RTCP_LEN);
                let next = self.participant.poll_timeout().unwrap();
                let interval = next.saturating_duration_since(self.now).as_nanos();
                let thirds = interval.saturating_mul(3 * 1_218_281_828);
                let rounded = thirds.saturating_add(500_000_000_000_000_000);
                return Some((rounded / 1_000_000_000_000_000_000).try_into().unwrap());
            }
        }
    }

    /// Lets `sources` send reports every Td for `rounds` times that, and returns the last
    /// reading.
    fn hear_reports(&mut self, sources: &[SsrcIdentifier], rounds: u32) -> u32 {
        let mut last = None;
        for _ in 0..rounds {
            let readings = self.hear(sources, receiver_report, td(sources.len()));
            last = readings.last().map(|reading| reading.members).or(last);
        }
        last.unwrap()
    }
}

/// The members that a participant counts in a session with `sources`, after three reports of
/// each.
fn counted(sources: &[SsrcIdentifier]) -> u32 {
    Instrument::observer().hear_reports(sources, 3)
}

/// Checks that the count is close to the right number.
///
/// The estimate has to be at least 0.8 of it. With other seeds and numbers of members it is less
/// in up to 1% of the cases.
fn assert_close(sources: &[SsrcIdentifier], name: &str) {
    let percent = percent(counted(sources), sources.len().saturating_add(1));
    let others = sources.len();
    assert!(
        (80..=125).contains(&percent),
        "{name}, {others} others: {percent}%"
    );
}

/// The control: the member table has room for all others.
#[test]
fn a_session_that_fits_in_the_table_is_counted_exactly() {
    assert_eq!(counted(&random_ssrcs(0, CAPACITY)), 17);
}

#[test]
fn up_to_192_sources_without_a_place_are_counted_exactly() {
    for (seed, others) in [(0, 17), (1, 50), (2, 100), (3, CAPACITY + 192)] {
        let members = u32::try_from(others).unwrap().saturating_add(1);
        assert_eq!(counted(&random_ssrcs(seed, others)), members);
    }
}

/// 209 is the first number of others that does not fit in the sample: half of it has just been
/// dropped. That happens again near 400 and 784.
#[test]
fn a_steady_session_is_not_substantially_underestimated() {
    for others in [209, 210, 250, 300, 390, 410, 500, 600, 780, 800] {
        for seed in 0..10 {
            assert_close(&random_ssrcs(seed, others), &format!("seed {seed}"));
        }
    }
}

/// Some implementations do not choose all bits of an SSRC identifier at random
/// (RFC 2762 §2).
#[test]
fn identifiers_that_are_not_random_do_not_hide_the_size_of_the_session() {
    for (name, first, step) in [
        ("consecutive", 2_000, 1),
        ("same low octet", 0, 1 << 8),
        ("same lower half", 0, 1 << 16),
    ] {
        for others in [300, 800] {
            let ssrcs = (first..).step_by(step).take(others);
            let ssrcs: Vec<_> = ssrcs.map(SsrcIdentifier::new).collect();
            assert_close(&ssrcs, name);
        }
    }
}

/// 540 of 600 other participants leave within Td, while the other 60 go on sending reports. The
/// estimate has to be at least half of the right number until it is exact again, which takes
/// up to the Td of 601 members: ten times that of 61.
#[test]
fn a_session_that_shrinks_by_bye_packets_is_not_substantially_underestimated() {
    for seed in 0..10 {
        let others = random_ssrcs(seed, 600);
        let (staying, leaving) = others.split_at(60);
        let mut instrument = Instrument::observer();
        instrument.hear_reports(&others, 2);

        let mut members = 601_usize;
        let check = |reading: Reading, members| {
            let percent = percent(reading.members, members);
            assert!(percent >= 50, "seed {seed}, {members} members: {percent}%");
        };
        let part = td(600).checked_div(20).unwrap();
        for leaving in leaving.chunks(54) {
            for reading in instrument.hear(leaving, goodbye, part) {
                let members = members.saturating_sub(reading.arrived);
                check(reading, members);
            }
            members = members.saturating_sub(leaving.len());
            for reading in instrument.hear(staying, receiver_report, part) {
                check(reading, members);
            }
        }
        for _ in 0..10 {
            for reading in instrument.hear(staying, receiver_report, td(60)) {
                check(reading, members);
            }
        }
        assert_eq!(instrument.hear_reports(staying, 1), 61, "seed {seed}");
    }
}

/// 540 of 600 other participants vanish. They count until they time out: after 5 Td.
#[test]
fn silent_sources_without_a_place_time_out() {
    let others = random_ssrcs(1, 600);
    let (staying, _) = others.split_at(60);
    let mut instrument = Instrument::observer();
    instrument.hear_reports(&others, 2);
    let before = instrument.hear_reports(staying, 30);
    assert!(before >= 400, "{before}");
    assert_eq!(instrument.hear_reports(staying, 50), 61);
}

/// 10 members in the table leave, and 10 of the sources that had no place take theirs.
#[test]
fn a_source_that_gets_a_place_is_not_counted_twice() {
    let others = random_ssrcs(1, 100);
    let mut instrument = Instrument::observer();
    assert_eq!(instrument.hear_reports(&others, 2), 101);
    let (leaving, staying) = others.split_at(10);
    instrument.hear(leaving, goodbye, Duration::from_secs(1));
    assert_eq!(instrument.hear_reports(staying, 2), 91);
}
