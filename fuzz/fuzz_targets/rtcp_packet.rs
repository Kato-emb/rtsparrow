//! Reads the RTCP packet at the start of any octets, and checks that a packet
//! read and the octets after it are the whole input, the packet taking as many
//! 32-bit words as its length field gives, plus one (RFC 3550 §6.4.1). Checks
//! that octets that end within the packet are reported as fewer than it needs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtcp;

fuzz_target!(|input: &[u8]| {
    match rtcp::Packet::decode_prefix(input) {
        Ok((packet, rest)) => {
            assert_eq!(
                4 * (usize::from(packet.length()) + 1) + rest.len(),
                input.len()
            );
        }
        Err(rtcp::Error::TruncatedPacket { needed, found }) => {
            assert_eq!((found, found < needed), (input.len(), true));
        }
        Err(_) => {}
    }
});
