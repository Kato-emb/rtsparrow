use core::net::SocketAddr;

use super::linear_map::LinearMap;
use super::member::Member;
use crate::SsrcIdentifier;

/// The member table: the members of the session other than this participant,
/// indexed by the SSRC or CSRC identifier (RFC 3550 §6.2.1).
///
/// The SSRC identifier of this participant is not in the table; the caller must
/// not insert it.
///
/// A full table takes no new member, but a source of RTP packets can take the place of
/// another one: see [`Member::replacement_order`]. `UntabledMembers` counts the members
/// beyond the capacity.
pub(crate) type MemberTable<const N: usize> = LinearMap<SsrcIdentifier, Entry, N>;

/// A table entry: the source transport addresses for an SSRC or CSRC
/// identifier, "along with other state for that source" (RFC 3550 §8.2).
///
/// The addresses are not part of [`Member`]: a packet whose source transport
/// address does not match the one saved here is not from the member, so it must
/// not reach `member`. The caller compares them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The source transport address of the first RTP packet received with the
    /// identifier, or `None` if only RTCP packets have been received with it.
    ///
    /// For a CSRC identifier, it is the address of the mixer that sent the
    /// packet.
    pub(crate) rtp_address: Option<SocketAddr>,
    /// The source transport address of the first RTCP packet received with the
    /// identifier, or `None` if only RTP packets have been received with it.
    pub(crate) rtcp_address: Option<SocketAddr>,
    /// The other state for the source.
    pub(crate) member: Member,
    /// The number of reception report blocks that the participant had sent in all, right after
    /// the last one about the source or when it made the entry. The source with the lowest
    /// number waits longest.
    pub(crate) waiting_since: u64,
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};
    use core::time::Duration;

    use super::*;
    use crate::session::Instant;

    const SSRC_1: SsrcIdentifier = SsrcIdentifier::new(1);

    const ADDRESS_A: SocketAddr = address(1, 5004);
    const ADDRESS_B: SocketAddr = address(2, 5004);
    const ADDRESS_C: SocketAddr = address(1, 5005);

    const fn address(host: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
    }

    const fn at(ms: u64) -> Instant {
        Instant::new(Duration::from_millis(ms))
    }

    /// An entry created on receipt of an RTP packet from `from`.
    const fn entry(from: SocketAddr, arrival: Instant) -> Entry {
        Entry {
            rtp_address: Some(from),
            rtcp_address: None,
            member: Member::new(arrival),
            waiting_since: 0,
        }
    }

    /// The procedure of RFC 3550 §8.2 for the SSRC identifier of an RTP packet
    /// that is not the participant's own. Returns whether the packet is
    /// processed further.
    fn check_rtp_address(table: &mut MemberTable<2>, from: SocketAddr, arrival: Instant) -> bool {
        let Some(entry) = table.get_mut(&SSRC_1) else {
            return table.insert(SSRC_1, entry(from, arrival)).is_ok();
        };
        match entry.rtp_address {
            None => {
                entry.rtp_address = Some(from);
                true
            }
            Some(saved) => saved == from,
        }
    }

    #[test]
    fn a_csrc_that_appears_twice_becomes_valid() {
        let mut table = MemberTable::<2>::new();
        for (arrival_ms, valid) in [(0, false), (20, true)] {
            let arrival = at(arrival_ms);
            if let Some(entry) = table.get_mut(&SSRC_1) {
                entry.member.handle_csrc(arrival);
            } else {
                assert_eq!(table.insert(SSRC_1, entry(ADDRESS_A, arrival)), Ok(None));
            }
            assert_eq!(table.get_mut(&SSRC_1).unwrap().member.is_valid(), valid);
        }
    }

    #[test]
    fn an_entry_keeps_the_address_of_the_first_packet() {
        let mut table = MemberTable::<2>::new();
        assert!(check_rtp_address(&mut table, ADDRESS_A, at(0)));
        assert!(check_rtp_address(&mut table, ADDRESS_A, at(20)));
        assert!(!check_rtp_address(&mut table, ADDRESS_B, at(40)));
        let entry = table.get_mut(&SSRC_1).unwrap();
        assert_eq!(entry.rtp_address, Some(ADDRESS_A));
        assert_eq!(entry.rtcp_address, None);
    }

    #[test]
    fn an_entry_can_be_changed_in_the_table() {
        let mut table = MemberTable::<2>::new();
        assert_eq!(table.insert(SSRC_1, entry(ADDRESS_A, at(0))), Ok(None));
        let entry = table.get_mut(&SSRC_1).unwrap();
        entry.rtcp_address = Some(ADDRESS_C);
        entry.member.handle_sdes_chunk(at(20), true);

        let (_, entry) = table.iter().next().unwrap();
        assert_eq!(entry.rtp_address, Some(ADDRESS_A));
        assert_eq!(entry.rtcp_address, Some(ADDRESS_C));
        assert!(entry.member.is_valid());
    }
}
