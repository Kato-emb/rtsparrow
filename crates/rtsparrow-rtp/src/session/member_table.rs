use super::linear_map::LinearMap;
use super::member::Member;
use crate::SsrcIdentifier;

/// The member table: the members of the session other than this participant,
/// indexed by the SSRC or CSRC identifier (RFC 3550 §6.2.1).
///
/// The SSRC identifier of this participant is not in the table; the caller must
/// not insert it.
///
/// A full table takes no new member. This is provisional: members beyond the
/// capacity are missing from the count of members.
pub(crate) type MemberTable<const N: usize> = LinearMap<SsrcIdentifier, Member, N>;

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;
    use crate::session::Instant;

    const SSRC_1: SsrcIdentifier = SsrcIdentifier::new(1);

    const fn at(ms: u64) -> Instant {
        Instant::new(Duration::from_millis(ms))
    }

    #[test]
    fn a_csrc_that_appears_twice_becomes_valid() {
        let mut table = MemberTable::<2>::new();
        for (arrival_ms, valid) in [(0, false), (20, true)] {
            let arrival = at(arrival_ms);
            if let Some(member) = table.get_mut(&SSRC_1) {
                member.handle_csrc(arrival);
            } else {
                assert_eq!(table.insert(SSRC_1, Member::new(arrival)), Ok(None));
            }
            assert_eq!(table.get_mut(&SSRC_1).unwrap().is_valid(), valid);
        }
    }
}
