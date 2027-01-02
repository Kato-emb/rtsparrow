use core::time::Duration;

/// A point in monotonic time: the time elapsed since an epoch the caller
/// chooses.
///
/// It does not wrap around, so instants with the same epoch have an order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Duration);

impl Instant {
    /// Creates an instant from the time elapsed since the epoch.
    pub const fn new(since_epoch: Duration) -> Self {
        Self(since_epoch)
    }

    /// The time elapsed since the epoch.
    pub const fn duration_since_epoch(self) -> Duration {
        self.0
    }

    /// The instant later by `duration`, or `None` on overflow.
    pub const fn checked_add(self, duration: Duration) -> Option<Self> {
        match self.0.checked_add(duration) {
            Some(since_epoch) => Some(Self(since_epoch)),
            None => None,
        }
    }

    /// The time elapsed since `earlier`, or zero if `earlier` is later than
    /// this instant.
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT_10_S: Instant = Instant::new(Duration::from_secs(10));
    const AT_11_5_S: Instant = Instant::new(Duration::from_millis(11_500));

    #[test]
    fn instant_keeps_the_duration_since_its_epoch() {
        for since_epoch in [Duration::ZERO, Duration::from_secs(10), Duration::MAX] {
            assert_eq!(
                Instant::new(since_epoch).duration_since_epoch(),
                since_epoch
            );
        }
    }

    #[test]
    fn instants_are_ordered_by_time() {
        assert!(AT_10_S < AT_11_5_S);
    }

    #[test]
    fn checked_add_gives_the_later_instant() {
        assert_eq!(
            AT_10_S.checked_add(Duration::from_millis(1_500)),
            Some(AT_11_5_S)
        );
    }

    #[test]
    fn checked_add_is_none_on_overflow() {
        assert_eq!(
            Instant::new(Duration::MAX).checked_add(Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn saturating_duration_since_is_the_time_elapsed() {
        assert_eq!(
            AT_11_5_S.saturating_duration_since(AT_10_S),
            Duration::from_millis(1_500)
        );
    }

    #[test]
    fn saturating_duration_since_is_zero_unless_earlier() {
        assert_eq!(AT_10_S.saturating_duration_since(AT_11_5_S), Duration::ZERO);
        assert_eq!(AT_10_S.saturating_duration_since(AT_10_S), Duration::ZERO);
    }
}
