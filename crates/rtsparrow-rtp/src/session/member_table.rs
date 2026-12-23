use super::member::Member;
use crate::SsrcIdentifier;

/// The member table: the members of the session other than this participant,
/// indexed by the SSRC or CSRC identifier (RFC 3550 §6.2.1).
///
/// The SSRC identifier of this participant is not in the table; the caller must
/// not insert it.
///
/// The table holds at most `N` members, and a search looks at every entry: `N`
/// is expected to be a few dozen, and a sorted table would move entries on every
/// insertion.
///
/// A full table takes no new member. If it evicted one instead, a source that
/// keeps changing its identifier could push out the existing members. This is
/// provisional: members beyond the capacity are missing from the count of
/// members.
#[derive(Debug)]
pub(crate) struct MemberTable<const N: usize> {
    entries: [Option<(SsrcIdentifier, Member)>; N],
}

impl<const N: usize> MemberTable<N> {
    /// Creates an empty table.
    pub(crate) const fn new() -> Self {
        Self { entries: [None; N] }
    }

    /// The member with the SSRC or CSRC identifier `ssrc`, or `None` if it is
    /// not in the table.
    pub(crate) fn get_mut(&mut self, ssrc: SsrcIdentifier) -> Option<&mut Member> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|(key, _)| *key == ssrc)
            .map(|(_, member)| member)
    }

    /// Adds a member to the table (RFC 3550 §6.3.3).
    ///
    /// Returns `Ok(None)` if `ssrc` was not in the table. If it was, `member`
    /// replaces the member there, which is returned as `Ok(Some(_))`.
    ///
    /// # Errors
    ///
    /// Gives `ssrc` and `member` back if `ssrc` is not in the table and the
    /// table is full.
    pub(crate) fn insert(
        &mut self,
        ssrc: SsrcIdentifier,
        member: Member,
    ) -> Result<Option<Member>, (SsrcIdentifier, Member)> {
        // Not looking for a free entry first: a replacement needs none, so it must
        // not fail when the table is full.
        if let Some(existing) = self.get_mut(ssrc) {
            return Ok(Some(core::mem::replace(existing, member)));
        }
        match self.entries.iter_mut().find(|entry| entry.is_none()) {
            Some(entry) => {
                *entry = Some((ssrc, member));
                Ok(None)
            }
            None => Err((ssrc, member)),
        }
    }

    /// Removes the members for which `f` returns `false` (RFC 3550 §6.3.5).
    pub(crate) fn retain(&mut self, mut f: impl FnMut(&SsrcIdentifier, &mut Member) -> bool) {
        for entry in &mut self.entries {
            // Not `if let ... && ...`: let chains do not compile on Rust 1.85, the
            // minimum supported version.
            let keep = match entry {
                Some((ssrc, member)) => f(ssrc, member),
                None => true,
            };
            if !keep {
                *entry = None;
            }
        }
    }

    /// The members in the table with their SSRC or CSRC identifiers, in no
    /// particular order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&SsrcIdentifier, &Member)> {
        self.entries
            .iter()
            .flatten()
            .map(|(ssrc, member)| (ssrc, member))
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;
    use crate::session::Instant;

    const SSRC_1: SsrcIdentifier = SsrcIdentifier::new(1);
    const SSRC_2: SsrcIdentifier = SsrcIdentifier::new(2);
    const SSRC_3: SsrcIdentifier = SsrcIdentifier::new(3);

    const fn at(ms: u64) -> Instant {
        Instant::new(Duration::from_millis(ms))
    }

    /// A table of capacity 2 with SSRC 1, created at 1 ms, and SSRC 2, created
    /// at 2 ms.
    fn full() -> MemberTable<2> {
        let mut table = MemberTable::new();
        assert_eq!(table.insert(SSRC_1, Member::new(at(1))), Ok(None));
        assert_eq!(table.insert(SSRC_2, Member::new(at(2))), Ok(None));
        table
    }

    #[test]
    fn a_new_table_is_empty() {
        let mut table = MemberTable::<2>::new();
        assert_eq!(table.iter().count(), 0);
        assert_eq!(table.get_mut(SSRC_1), None);
    }

    #[test]
    fn an_inserted_member_is_found_by_its_ssrc() {
        let mut table = MemberTable::<2>::new();
        assert_eq!(table.insert(SSRC_1, Member::new(at(0))), Ok(None));
        table.get_mut(SSRC_1).unwrap().handle_cname(at(0));
        assert!(table.get_mut(SSRC_1).unwrap().is_valid());
        assert_eq!(table.get_mut(SSRC_2), None);
    }

    #[test]
    fn inserting_an_ssrc_again_replaces_the_member() {
        let (first, mut second) = (Member::new(at(0)), Member::new(at(20)));
        let mut table = MemberTable::<2>::new();
        assert_eq!(table.insert(SSRC_1, first), Ok(None));
        assert_eq!(table.insert(SSRC_1, second), Ok(Some(first)));
        assert_eq!(table.iter().count(), 1);
        assert_eq!(table.get_mut(SSRC_1), Some(&mut second));
    }

    #[test]
    fn a_full_table_gives_a_new_member_back() {
        let mut table = full();
        let member = Member::new(at(3));
        assert_eq!(table.insert(SSRC_3, member), Err((SSRC_3, member)));
        assert!(table.iter().eq([
            (&SSRC_1, &Member::new(at(1))),
            (&SSRC_2, &Member::new(at(2))),
        ]));
    }

    #[test]
    fn a_full_table_replaces_a_member() {
        let mut table = full();
        let mut member = Member::new(at(3));
        assert_eq!(table.insert(SSRC_2, member), Ok(Some(Member::new(at(2)))));
        assert_eq!(table.get_mut(SSRC_2), Some(&mut member));
    }

    #[test]
    fn a_removed_member_makes_room() {
        let mut table = full();
        table.retain(|ssrc, _| *ssrc != SSRC_1);
        assert_eq!(table.get_mut(SSRC_1), None);
        assert_eq!(table.insert(SSRC_3, Member::new(at(3))), Ok(None));
        assert!(table.iter().map(|(ssrc, _)| *ssrc).eq([SSRC_3, SSRC_2]));
    }

    #[test]
    fn retain_can_change_the_members_it_keeps() {
        let mut table = full();
        table.retain(|_, member| {
            member.handle_cname(at(20));
            true
        });
        assert_eq!(table.iter().count(), 2);
        assert!(table.iter().all(|(_, member)| member.is_valid()));
    }

    #[test]
    fn a_table_of_capacity_zero_takes_no_member() {
        let mut table = MemberTable::<0>::new();
        let member = Member::new(at(0));
        assert_eq!(table.insert(SSRC_1, member), Err((SSRC_1, member)));
    }

    #[test]
    fn a_csrc_that_appears_twice_becomes_valid() {
        let mut table = MemberTable::<2>::new();
        for (arrival_ms, valid) in [(0, false), (20, true)] {
            let arrival = at(arrival_ms);
            if let Some(member) = table.get_mut(SSRC_1) {
                member.handle_csrc(arrival);
            } else {
                assert_eq!(table.insert(SSRC_1, Member::new(arrival)), Ok(None));
            }
            assert_eq!(table.get_mut(SSRC_1).unwrap().is_valid(), valid);
        }
    }
}
