//! Reads any octets as one RTP packet, and checks that a packet read agrees
//! with the format of the RTP header (RFC 3550 §5.1) and of the header
//! extension (RFC 3550 §5.3.1).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::{RtpPacket, VERSION};

fuzz_target!(|input: &[u8]| {
    let Ok(packet) = RtpPacket::decode(input) else {
        return;
    };
    let [first_octet, second_octet, ..] = *input else {
        panic!("an RTP packet read from {} octets", input.len());
    };

    assert_eq!(first_octet >> 6, VERSION);
    assert_eq!(packet.padding_bit(), first_octet & 0b0010_0000 != 0);
    assert_eq!(packet.extension_bit(), first_octet & 0b0001_0000 != 0);
    let csrc_count = usize::from(first_octet & 0b0000_1111);
    assert_eq!(packet.header.csrc_list.len(), csrc_count);
    assert_eq!(packet.header.marker, second_octet & 0b1000_0000 != 0);
    assert_eq!(packet.header.payload_type.get(), second_octet & 0b0111_1111);

    let header_extension_length = packet
        .header_extension
        .map_or(0, |extension| 4 + 4 * usize::from(extension.length()));
    let padding_length = packet
        .padding
        .map_or(0, |padding| usize::from(padding.octet_count()));
    assert_eq!(
        12 + 4 * csrc_count
            + header_extension_length
            + packet.payload.as_bytes().len()
            + padding_length,
        input.len()
    );

    if let Some(padding) = packet.padding {
        assert_eq!(input.last(), Some(&padding.octet_count()));
    }
});
