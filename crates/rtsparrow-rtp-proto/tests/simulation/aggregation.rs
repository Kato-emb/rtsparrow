//! A participant in a session with endpoints that aggregate the RTCP packets of several sources
//! into one compound packet (RFC 8108 §5.3).

use super::rfc3158::{assert_within, seconds, shortest, times};
use super::*;

/// How many sources each endpoint has.
const SOURCES: u8 = 5;

/// 10 endpoints have 5 sources each, all receivers. A compound packet of an endpoint takes
/// 5 * 100 + 28 = 528 octets, which is 105.6 for each source (RFC 8108 §5.3.1). That of the
/// participant takes 128, so the average is from 105 to 108 octets. With 400 octets per second,
/// of which receivers have 300, and 51 members, Td is from 17.85 to 18.36 seconds.
///
/// The first five intervals are not checked: the average still starts from the size of the
/// participant's own packet.
///
/// With 528 octets for the size of a packet, Td would be about 90 seconds, and no interval would
/// be shorter than 30 seconds.
#[test]
fn the_interval_is_not_longer_because_others_aggregate_their_reports() {
    let least = shortest(seconds(51 * 105, 300));
    let most = times(shortest(seconds(51 * 108, 300)), 3);
    for seed in 0..20 {
        let mut instrument = Instrument::new(seed, 400);
        for round in 0..20 {
            for first in (1..=50).step_by(SOURCES.into()) {
                let sources = (first..).take(SOURCES.into());
                let octets: Vec<u8> = sources
                    .flat_map(|ssrc| receiver_report(SsrcIdentifier::new(ssrc.into())))
                    .collect();
                instrument.send_rtcp_from(address(first), &octets);
            }
            let interval = instrument.interval();
            if round >= 5 {
                assert_within(seed, interval, least, most);
            }
        }
    }
}
