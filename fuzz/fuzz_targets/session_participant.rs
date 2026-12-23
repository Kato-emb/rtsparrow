//! Passes arbitrary octets to a participant as the RTP packets of a session, and
//! checks that each packet it returns is the one `Packet::from_bytes` decodes,
//! that it ignores only octets that are an RTP packet, and that it fails with the
//! error of `Packet::from_bytes`.
//!
//! The input is a sequence of records: one octet that selects the source transport
//! address, one octet with the milliseconds since the previous record, one octet
//! with the length of the packet, and the packet. It ends at the first record that
//! is not complete.
//!
//! Run it at the root of the repository, with `cargo-fuzz` installed:
//!
//! ```sh
//! cargo +nightly-2026-10-13 fuzz run session_participant -- -max_total_time=60
//! ```

#![no_main]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::SsrcIdentifier;
use rtsparrow_rtp::rtp::{ClockRate, Packet, PayloadType};
use rtsparrow_rtp::session::{Instant, Participant};

/// The capacity of the member table: small, so that an input fills it.
const MEMBERS: usize = 4;

fuzz_target!(|data: &[u8]| {
    let mut participant = Participant::<MEMBERS, 2>::new(
        SsrcIdentifier::new(1),
        [
            (PayloadType::new(0).unwrap(), ClockRate::new(8_000)),
            (PayloadType::new(96).unwrap(), ClockRate::new(90_000)),
        ],
    );
    let mut now = Duration::ZERO;
    let mut rest = data;
    while let [host, elapsed_ms, len, after @ ..] = rest {
        let Some((octets, after)) = after.split_at_checked(usize::from(*len)) else {
            return;
        };
        rest = after;
        now += Duration::from_millis(u64::from(*elapsed_ms));
        let from = SocketAddr::from((Ipv4Addr::new(192, 0, 2, *host), 5004));

        let decoded = Packet::from_bytes(octets);
        match participant.handle_rtp_packet(Instant::new(now), from, octets) {
            Ok(Some(packet)) => assert_eq!(decoded, Ok(packet)),
            Ok(None) => assert!(decoded.is_ok()),
            Err(error) => assert_eq!(decoded, Err(error)),
        }
    }
});
