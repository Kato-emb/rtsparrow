use core::num::NonZeroU32;
use core::time::Duration;

use super::Instant;
use super::linear_map::LinearMap;
use crate::SsrcIdentifier;

/// The number of sources in a full sample. The documentation of `Participant` has this number
/// too, and the memory that the sample takes.
const CAPACITY: usize = 192;

/// The number of sources that have no place in the member table, and of the senders among them,
/// from a sample of their SSRC identifiers: "SSRC sampling" (RFC 3550 §6.2.1), with the additive
/// correction of RFC 2762 §4.1.
///
/// The sample has the sources whose hash ends with `zeros` zero bits, so each stands for
/// 2^`zeros` sources. It starts with all of them, and the count is exact until it is full. Then
/// one more bit halves it (RFC 2762 §3).
///
/// When it has become small, it takes all sources again. Those that were not in it are heard
/// again only over time, so a correction is added to the count meanwhile: what the count has
/// just lost, decaying linearly to 0.
///
/// RFC 2762 leaves these open, or leaves a choice:
///
/// - The sources of the sample are only those without a place in the table. The others are
///   counted there.
/// - The sample is small when at most a quarter of it is used.
/// - It goes back to all sources at once. The corrections for one bit after the other, all at
///   the same time, would have the same sum.
/// - The correction lasts for the interval Td from which the last timeout of members followed.
/// - There is one correction at a time. The sample stays small until it has decayed.
/// - The senders are in the sample too. RFC 2762 §4.4 wants all of them in a separate table, as
///   they are few but matter for the interval. That table is the member table: here are only
///   those that do not fit in it. Up to [`CAPACITY`] sources, the sample has them all.
#[derive(Debug)]
pub(crate) struct UntabledMembers {
    /// The SSRC identifier of this participant, so that others have another sample.
    key: u32,
    /// When the session started. The seconds of the sample count from then: the caller chooses
    /// the epoch, so those since the epoch may not fit in 32 bits.
    start: Instant,
    /// The sources by their hashes.
    sample: LinearMap<u32, Source, CAPACITY>,
    zeros: u32,
    correction: Correction,
    /// The interval Td from which the last timeout followed.
    interval: Duration,
    /// The time of the last call that has the time now, other than
    /// [`time_out_senders`](Self::time_out_senders). The correction decays only up to it, so
    /// the count can be too high until the next one.
    now: Instant,
}

/// The seconds in which something from a source in the sample was last heard.
#[derive(Debug, Clone, Copy)]
struct Source {
    /// Any packet.
    last_heard: NonZeroU32,
    /// An RTP data packet, or `None` if none has arrived, or if the sender timeout has passed
    /// since. The source is a sender if there is one.
    // Not a mark at `last_heard` instead, which would need no memory: while it is there,
    // `last_heard` would have to be the time of the last RTP packet, and a source that then
    // sends only RTCP packets would time out too early.
    last_data: Option<NonZeroU32>,
}

/// Two numbers that decay linearly to 0.
#[derive(Debug)]
struct Correction {
    /// The number for the count of all sources at the start.
    sources: u32,
    /// The number for the count of the senders at the start.
    senders: u32,
    since: Instant,
    lasts: Duration,
}

impl Correction {
    /// What is left at `now` of `start`, which is one of the two numbers.
    fn left(&self, start: u32, now: Instant) -> u32 {
        let elapsed = now.saturating_duration_since(self.since);
        let left = self.lasts.saturating_sub(elapsed);
        u128::from(start)
            .saturating_mul(left.as_nanos())
            .checked_div(self.lasts.as_nanos())
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0)
    }
}

impl UntabledMembers {
    pub(crate) const fn new(key: SsrcIdentifier, now: Instant) -> Self {
        Self {
            key: key.get(),
            start: now,
            sample: LinearMap::new(),
            zeros: 0,
            correction: Correction {
                sources: 0,
                senders: 0,
                since: now,
                lasts: Duration::ZERO,
            },
            interval: Duration::ZERO,
            now,
        }
    }

    /// A packet of a source without a place in the member table has arrived. `last_data` is as
    /// in [`add`](Self::add).
    pub(crate) fn hear(&mut self, ssrc: SsrcIdentifier, now: Instant, last_data: Option<Instant>) {
        self.now = now;
        self.add(ssrc, now, last_data);
    }

    /// Adds a source that was last heard at `last_heard`, which may be long ago: it may have
    /// lost its place in the member table.
    ///
    /// `last_data` is when its last RTP data packet arrived. If it is `None`, the source is a
    /// sender only if it was one here.
    pub(crate) fn add(
        &mut self,
        ssrc: SsrcIdentifier,
        last_heard: Instant,
        last_data: Option<Instant>,
    ) {
        let hash = self.hash(ssrc);
        let source = Source {
            last_heard: self.seconds(last_heard),
            last_data: last_data
                .map(|at| self.seconds(at))
                .or_else(|| self.sample.get_mut(&hash)?.last_data),
        };
        while hash.trailing_zeros() >= self.zeros {
            if self.sample.insert(hash, source).is_ok() {
                return;
            }
            self.zeros = self.zeros.saturating_add(1);
            let zeros = self.zeros;
            self.sample.retain(|hash, _| hash.trailing_zeros() >= zeros);
        }
    }

    /// The source has left, or it gets a place in the member table.
    pub(crate) fn remove(&mut self, ssrc: SsrcIdentifier, now: Instant) {
        self.now = now;
        let gone = self.hash(ssrc);
        self.sample.retain(|hash, _| *hash != gone);
        self.enlarge();
    }

    /// The sources that have sent no RTP data packet for longer than `timeout` are no senders
    /// any more.
    // Not setting `now`: the correction would decay before the interval for `time_out` is
    // calculated from the counts, and members would time out earlier.
    pub(crate) fn time_out_senders(&mut self, now: Instant, timeout: Duration) {
        let now = self.seconds(now);
        self.sample.retain(|_, source| {
            source.last_data = source
                .last_data
                .filter(|data| !has_passed(*data, now, timeout));
            true
        });
    }

    /// Removes the sources not heard for longer than `timeout`, which follows from `interval`.
    pub(crate) fn time_out(&mut self, now: Instant, interval: Duration, timeout: Duration) {
        self.now = now;
        self.interval = interval;
        let now = self.seconds(now);
        self.sample
            .retain(|_, source| !has_passed(source.last_heard, now, timeout));
        self.enlarge();
    }

    /// The number of sources, or an estimate once the sample was full.
    pub(crate) fn count(&self) -> u32 {
        self.estimate(self.sampled(), self.correction.sources)
    }

    /// The number of senders among the sources, or an estimate once the sample was full.
    pub(crate) fn sender_count(&self) -> u32 {
        self.estimate(self.sampled_senders(), self.correction.senders)
    }

    /// The number of sources that `sampled` sources of the sample stand for, with what is left
    /// of `correction`, the one of the two numbers that is for them.
    fn estimate(&self, sampled: usize, correction: u32) -> u32 {
        let each = 1_u32.checked_shl(self.zeros).unwrap_or(u32::MAX);
        u32::try_from(sampled)
            .unwrap_or(u32::MAX)
            .saturating_mul(each)
            .saturating_add(self.correction.left(correction, self.now))
    }

    /// The number of sources in the sample.
    fn sampled(&self) -> usize {
        self.sample.iter().count()
    }

    /// The number of senders in the sample.
    fn sampled_senders(&self) -> usize {
        self.sample
            .iter()
            .filter(|(_, source)| source.last_data.is_some())
            .count()
    }

    /// Takes all sources again if the sample has become small.
    fn enlarge(&mut self) {
        let correction = self.correction.left(self.correction.sources, self.now);
        if self.zeros == 0 || self.sampled() > CAPACITY / 4 || correction > 0 {
            return;
        }
        // Not the binning algorithm of RFC 2762 §4.2, although it performs better: the IETF has
        // been notified of intellectual property rights claimed in regard to that RFC, and to
        // this algorithm in particular (§1). The authors believe that there are none on the
        // corrections (§1, §4). Nor a second sample that takes over once it is complete: as with
        // binning, the old estimate would stay in use until then, less the sources that leave.
        let (sources, senders) = (self.count(), self.sender_count());
        self.zeros = 0;
        self.correction = Correction {
            sources: sources.saturating_sub(self.count()),
            senders: senders.saturating_sub(self.sender_count()),
            since: self.now,
            lasts: self.interval,
        };
    }

    /// Not the identifier itself: some implementations do not choose all of its bits at
    /// random (RFC 2762 §2). Different identifiers have different hashes.
    const fn hash(&self, ssrc: SsrcIdentifier) -> u32 {
        let hash = ssrc.get() ^ self.key;
        let hash = (hash ^ (hash >> 16)).wrapping_mul(0x85eb_ca6b);
        let hash = (hash ^ (hash >> 13)).wrapping_mul(0xc2b2_ae35);
        hash ^ (hash >> 16)
    }

    /// The second of `at`, counted from 1: never zero, so that the sample needs 12 octets for a
    /// source and not 20.
    fn seconds(&self, at: Instant) -> NonZeroU32 {
        let since = at.saturating_duration_since(self.start).as_secs();
        NonZeroU32::MIN.saturating_add(u32::try_from(since).unwrap_or(u32::MAX))
    }
}

/// Whether more than `timeout` has passed from `since` to `now`.
///
/// The times are whole seconds, so it can be up to 2 seconds late, but is never early.
fn has_passed(since: NonZeroU32, now: NonZeroU32, timeout: Duration) -> bool {
    let elapsed = now.get().saturating_sub(since.get());
    u64::from(elapsed) > timeout.as_secs().saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(100);
    const TIMEOUT: Duration = Duration::from_secs(500);

    const fn at(seconds: u64) -> Instant {
        Instant::new(Duration::from_secs(seconds))
    }

    /// The sources 1 to `count`, all heard at 0.
    fn hearing(count: u32) -> UntabledMembers {
        let mut members = UntabledMembers::new(SsrcIdentifier::new(1), at(0));
        members.time_out(at(0), INTERVAL, TIMEOUT);
        for ssrc in 1..=count {
            members.hear(SsrcIdentifier::new(ssrc), at(0), None);
        }
        members
    }

    /// Removes one of the 300 sources after the other until the sample takes all sources again.
    fn shrink(members: &mut UntabledMembers, now: Instant) {
        let mut sources = 1..=300;
        while members.zeros > 0 {
            members.remove(SsrcIdentifier::new(sources.next().unwrap()), now);
        }
    }

    /// The sources 1 to `senders` have sent an RTP packet at 10.
    fn hearing_senders(count: u32, senders: u32) -> UntabledMembers {
        let mut members = hearing(count);
        for ssrc in 1..=senders {
            members.hear(SsrcIdentifier::new(ssrc), at(10), Some(at(10)));
        }
        members
    }

    /// The estimate for the sources 1 to `count` from a sample of those with an even hash.
    fn estimate_of_half(members: &UntabledMembers, count: u32) -> u32 {
        let hashes = (1..=count).map(|ssrc| members.hash(SsrcIdentifier::new(ssrc)));
        let even = hashes.filter(|hash| hash % 2 == 0).count();
        u32::try_from(even).unwrap().saturating_mul(2)
    }

    #[test]
    fn the_sample_is_halved_when_it_is_full() {
        let members = hearing(192);
        assert_eq!((members.count(), members.zeros), (192, 0));

        let members = hearing(193);
        assert_eq!(members.zeros, 1);
        assert_eq!(members.count(), estimate_of_half(&members, 193));
    }

    /// Halving the sample keeps the senders in it.
    #[test]
    fn senders_are_counted_from_the_sample() {
        assert_eq!(hearing_senders(192, 100).sender_count(), 100);

        let mut members = hearing_senders(192, 100);
        members.hear(SsrcIdentifier::new(193), at(10), None);
        assert_eq!(members.zeros, 1);
        assert_eq!(members.sender_count(), estimate_of_half(&members, 100));
    }

    /// So their estimates are not all too low at the same time.
    #[test]
    fn other_participants_have_another_sample() {
        let sample = |key| {
            let mut members = UntabledMembers::new(SsrcIdentifier::new(key), at(0));
            for ssrc in 1..=300 {
                members.hear(SsrcIdentifier::new(ssrc), at(0), None);
            }
            assert_eq!(members.zeros, 1);
            (1..=300).filter(move |ssrc| members.hash(SsrcIdentifier::new(*ssrc)) % 2 == 0)
        };
        assert!(sample(1).ne(sample(2)));
    }

    /// Each of the last 48 sources in the sample stood for 2.
    #[test]
    fn the_correction_decays_linearly_over_the_interval() {
        let mut members = hearing(300);
        assert_eq!(members.zeros, 1);
        shrink(&mut members, at(10));
        for (seconds, count) in [(10, 96), (35, 84), (60, 72), (109, 48), (110, 48)] {
            members.remove(SsrcIdentifier::new(1_000), at(seconds));
            assert_eq!(members.count(), count, "{seconds}");
        }
    }

    /// Every third source is a sender. Each that is left in the sample stood for 2.
    #[test]
    fn the_count_of_senders_is_corrected_too() {
        let mut members = hearing(300);
        for ssrc in (3..=300).step_by(3) {
            members.hear(SsrcIdentifier::new(ssrc), at(10), Some(at(10)));
        }
        shrink(&mut members, at(10));
        let left = u32::try_from(members.sampled_senders()).unwrap();
        assert!((1..48).contains(&left), "{left}");
        for (seconds, count) in [(10, 2 * left), (60, left + left / 2), (110, left)] {
            members.remove(SsrcIdentifier::new(1_000), at(seconds));
            assert_eq!(members.sender_count(), count, "{seconds}");
        }
    }

    /// The sample has at most a quarter of its places used from 10 seconds on, but the first
    /// correction lasts until 110 seconds.
    #[test]
    fn the_sample_stays_small_while_there_is_a_correction() {
        let mut members = hearing(300);
        shrink(&mut members, at(10));
        for ssrc in 1_001..=1_300 {
            members.hear(SsrcIdentifier::new(ssrc), at(20), None);
        }
        let zeros = members.zeros;
        assert!(zeros > 0);
        for ssrc in (1..=300).chain(1_001..=1_300) {
            members.remove(SsrcIdentifier::new(ssrc), at(100));
        }
        assert_eq!((members.sampled(), members.zeros), (0, zeros));
        members.remove(SsrcIdentifier::new(1), at(110));
        assert_eq!((members.count(), members.zeros), (0, 0));
    }

    /// The times are whole seconds, so a source stays for up to 2 seconds longer.
    #[test]
    fn a_source_times_out_unless_it_is_heard_again() {
        let mut members = hearing(2);
        members.hear(SsrcIdentifier::new(2), at(300), None);
        for (seconds, count) in [(501, 2), (502, 1), (801, 1), (802, 0)] {
            members.time_out(at(seconds), INTERVAL, TIMEOUT);
            assert_eq!(members.count(), count, "{seconds}");
        }
    }

    /// Only an RTP packet makes a source a sender for longer. The times are whole seconds here
    /// too.
    #[test]
    fn a_source_times_out_as_a_sender() {
        let timeout = Duration::from_millis(4_100);
        let mut members = hearing_senders(3, 2);
        members.hear(SsrcIdentifier::new(1), at(12), None);
        members.hear(SsrcIdentifier::new(2), at(12), Some(at(12)));
        for (seconds, senders) in [(15, 2), (16, 1), (17, 1), (18, 0)] {
            members.time_out_senders(at(seconds), timeout);
            assert_eq!(members.sender_count(), senders, "{seconds}");
            assert_eq!(members.count(), 3);
        }
    }

    /// The interval for the timeout of members is calculated after it, from the numbers before.
    #[test]
    fn the_sender_timeout_does_not_change_the_number_of_sources() {
        let mut members = hearing(300);
        shrink(&mut members, at(10));
        assert_eq!(members.count(), 96);
        members.time_out_senders(at(60), INTERVAL);
        assert_eq!(members.count(), 96);
        members.time_out(at(60), INTERVAL, TIMEOUT);
        assert_eq!(members.count(), 72);
    }

    /// The caller chooses the epoch of the times.
    #[test]
    fn a_source_times_out_however_late_the_session_starts() {
        let source = SsrcIdentifier::new(2);
        for start in [0, u64::from(u32::MAX) - 1, u64::from(u32::MAX) * 2] {
            let mut members = UntabledMembers::new(SsrcIdentifier::new(1), at(start));
            members.hear(source, at(start), None);
            for (seconds, count) in [(501, 1), (502, 0)] {
                members.time_out(at(start + seconds), INTERVAL, TIMEOUT);
                assert_eq!(members.count(), count, "{start} + {seconds}");
            }
        }
    }
}
