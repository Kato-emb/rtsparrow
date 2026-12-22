//! Decodes arbitrary octets as a compound RTCP packet, and checks that each
//! packet it accepts, and each report read from one, encodes to octets that
//! decode to the same value.
//!
//! Run it at the root of the repository, with `cargo-fuzz` installed:
//!
//! ```sh
//! cargo +nightly-2026-10-13 fuzz run rtcp_compound_packet -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtcp::{CompoundPacket, Packet, ReceiverReport, SenderReport};

/// Decodes octets that hold exactly one packet.
fn decode_one(octets: &[u8]) -> Packet<'_> {
    let mut packets = CompoundPacket::from_bytes(octets).unwrap().iter();
    let packet = packets.next().unwrap();
    assert_eq!(packets.next(), None);
    packet
}

fuzz_target!(|data: &[u8]| {
    let Ok(compound) = CompoundPacket::from_bytes(data) else {
        return;
    };
    let mut rest = data;
    for packet in compound {
        let len = packet.encoded_len();
        let (octets, after) = rest.split_at(len);
        rest = after;

        // Not compared with `octets`: the content of the padding is not kept.
        let mut buf = vec![0; len];
        assert_eq!(packet.encode_into(&mut buf), Ok(len));
        assert_eq!(decode_one(&buf), packet);

        if let Ok(report) = SenderReport::try_from(packet) {
            let len = report.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(report.encode_into(&mut buf), Ok(len));
            assert_eq!(SenderReport::try_from(decode_one(&buf)), Ok(report));
            if packet.padding == 0 {
                assert_eq!(buf, octets);
            }
        }
        if let Ok(report) = ReceiverReport::try_from(packet) {
            let len = report.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(report.encode_into(&mut buf), Ok(len));
            assert_eq!(ReceiverReport::try_from(decode_one(&buf)), Ok(report));
            if packet.padding == 0 {
                assert_eq!(buf, octets);
            }
        }
    }
    assert!(rest.is_empty());
});
