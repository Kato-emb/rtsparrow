//! Reads any octets as one RTP packet, checks that a packet read agrees with
//! the format of the RTP header (RFC 3550 §5.1) and of the header extension
//! (RFC 3550 §5.3.1), and that writing it gives back the octets read, with
//! the padding octets before the last zero (RFC 3550 §4). Checks that octets
//! that end within a part are reported as fewer than the part needs, and that
//! writing into a buffer too small for the packet fails and leaves it as it
//! was.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::{InvalidRtpPacket, RtpPacket, VERSION};

fuzz_target!(|input: &[u8]| {
    let packet = match RtpPacket::decode(input) {
        Ok(packet) => packet,
        Err(
            InvalidRtpPacket::TruncatedHeader { needed, found }
            | InvalidRtpPacket::TruncatedHeaderExtension { needed, found },
        ) => {
            assert_eq!((found, found < needed), (input.len(), true));
            return;
        }
        Err(_) => return,
    };
    let [first_octet, second_octet, .., last_octet] = *input else {
        panic!("an RTP packet read from {} octets", input.len());
    };

    let csrc_count = usize::from(first_octet & 0b0000_1111);
    assert_eq!(
        (
            VERSION,
            packet.padding_bit(),
            packet.extension_bit(),
            packet.header.csrc_list.len(),
            packet.header.marker,
            packet.header.payload_type.get(),
        ),
        (
            first_octet >> 6,
            first_octet & 0b0010_0000 != 0,
            first_octet & 0b0001_0000 != 0,
            csrc_count,
            second_octet & 0b1000_0000 != 0,
            second_octet & 0b0111_1111,
        )
    );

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

    let mut expected = input.to_vec();
    if let Some(padding) = packet.padding {
        assert_eq!(input.last(), Some(&padding.octet_count()));
        let before_padding = input.len() - padding_length;
        expected[before_padding..input.len() - 1].fill(0);
    }

    let mut output = vec![0; input.len()];
    let result = packet.encode(&mut output);
    assert_eq!(
        (packet.encoded_len(), result, output),
        (input.len(), Ok(()), expected)
    );

    let short_length = input.len() * usize::from(last_octet) / 256;
    let mut short = vec![0xee; short_length];
    assert!(
        packet.encode(&mut short).is_err() && short.iter().all(|octet| *octet == 0xee),
        "a packet of {} octets written into {short_length}",
        input.len()
    );
});
