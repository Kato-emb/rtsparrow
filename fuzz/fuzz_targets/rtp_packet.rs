//! Decodes arbitrary octets as an RTP packet, and checks that a packet it
//! accepts encodes to octets that decode to the same packet.
//!
//! Run it at the root of the repository, with `cargo-fuzz` installed:
//!
//! ```sh
//! cargo +nightly-2026-10-13 fuzz run rtp_packet -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp_proto::rtp::Packet;

fuzz_target!(|data: &[u8]| {
    let Ok(packet) = Packet::from_bytes(data) else {
        return;
    };
    let len = packet.encoded_len();
    assert_eq!(len, data.len());

    // Not compared with `data`: the content of the padding is not kept.
    let mut buf = vec![0; len];
    assert_eq!(packet.encode_into(&mut buf), Ok(len));
    assert_eq!(Packet::from_bytes(&buf), Ok(packet));
});
