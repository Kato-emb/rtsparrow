use core::net::SocketAddr;

use super::Instant;
use super::linear_map::LinearMap;

// Not a parameter: a user has nothing to choose it by. The list "should be
// short, usually empty" (RFC 3550 §8.2); this is room for two conflicting
// sources.
const CAPACITY: usize = 2;

/// The source transport addresses found to be conflicting with the SSRC
/// identifier of this participant, each with the time when the most recent
/// conflicting packet arrived (RFC 3550 §8.2).
///
/// The participant keeps two lists, one for RTP packets and one for RTCP
/// packets: conflicting RTP and RTCP packets MUST be tracked separately.
pub(crate) type ConflictingAddresses = LinearMap<SocketAddr, Instant, CAPACITY>;

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};
    use core::time::Duration;

    use super::*;

    const ADDRESS_A: SocketAddr = address(1);
    const ADDRESS_B: SocketAddr = address(2);
    const ADDRESS_C: SocketAddr = address(3);

    const fn address(host: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), 5004)
    }

    const fn at(secs: u64) -> Instant {
        Instant::new(Duration::from_secs(secs))
    }

    /// A full list with address A, last conflicting at 20 s, and address B, at
    /// 10 s.
    fn full() -> ConflictingAddresses {
        let mut list = ConflictingAddresses::new();
        assert_eq!(list.insert(ADDRESS_A, at(20)), Ok(None));
        assert_eq!(list.insert(ADDRESS_B, at(10)), Ok(None));
        list
    }

    #[test]
    fn rtp_and_rtcp_conflicts_are_tracked_separately() {
        let mut rtp = ConflictingAddresses::new();
        let mut rtcp = ConflictingAddresses::new();
        assert_eq!(rtp.insert(ADDRESS_A, at(0)), Ok(None));
        assert_eq!(rtcp.get_mut(&ADDRESS_A), None);

        assert_eq!(rtcp.insert(ADDRESS_A, at(1)), Ok(None));
        *rtp.get_mut(&ADDRESS_A).unwrap() = at(2);
        assert_eq!(rtp.get_mut(&ADDRESS_A), Some(&mut at(2)));
        assert_eq!(rtcp.get_mut(&ADDRESS_A), Some(&mut at(1)));
    }

    #[test]
    fn the_oldest_conflict_can_be_replaced_in_a_full_list() {
        let mut list = full();
        assert_eq!(list.insert(ADDRESS_C, at(30)), Err((ADDRESS_C, at(30))));

        let (&oldest, _) = list.iter().min_by_key(|(_, time)| **time).unwrap();
        list.retain(|address, _| *address != oldest);
        assert_eq!(list.insert(ADDRESS_C, at(30)), Ok(None));
        assert!(
            list.iter()
                .eq([(&ADDRESS_A, &at(20)), (&ADDRESS_C, &at(30))])
        );
    }

    #[test]
    fn conflicts_before_a_time_limit_can_be_removed() {
        let mut list = full();
        list.retain(|_, time| *time >= at(15));
        assert!(list.iter().eq([(&ADDRESS_A, &at(20))]));
    }
}
