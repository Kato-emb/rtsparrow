//! Reads the RTCP packet at the start of any octets, and checks that a packet
//! read and the octets after it are the whole input, the packet taking as many
//! 32-bit words as its length field gives, plus one (RFC 3550 §6.4.1). Checks
//! that octets that end within the packet are reported as fewer than it needs.
//! Checks that a packet read is written back as the octets it was read from,
//! but for the octets of its padding before the last, which are written as
//! zeros (RFC 3550 §4), and that writing it into a buffer one octet too
//! small fails and leaves the buffer as it was.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtcp;

fuzz_target!(|input: &[u8]| {
    match rtcp::Packet::decode_prefix(input) {
        Ok((packet, rest)) => {
            let packet_length = 4 * (usize::from(packet.length()) + 1);
            assert_eq!(packet_length + rest.len(), input.len());

            let mut expected = input[..packet_length].to_vec();
            if input[0] & 0x20 != 0 {
                let octet_count = usize::from(expected[packet_length - 1]);
                expected[packet_length - octet_count..packet_length - 1].fill(0);
            }
            let mut written = vec![0; packet.encoded_len()];
            let result = packet.encode(&mut written);
            assert_eq!(
                (result, written, packet.encoded_len()),
                (Ok(()), expected, packet_length)
            );

            let short_length = packet_length - 1;
            let mut short = vec![0xee; short_length];
            assert!(
                packet.encode(&mut short).is_err() && short.iter().all(|octet| *octet == 0xee),
                "a packet of {packet_length} octets written into {short_length}"
            );
        }
        Err(rtcp::Error::TruncatedPacket { needed, found }) => {
            assert_eq!((found, found < needed), (input.len(), true));
        }
        Err(_) => {}
    }
});
