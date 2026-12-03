//! Reads any octets as one RTP packet, checks that a packet read agrees with
//! the format of the RTP header (RFC 3550 §5.1) and of the header extension
//! (RFC 3550 §5.3.1), and that writing it gives back the octets read. Checks
//! that octets that end within a field, and a buffer too small for the packet,
//! are reported at a field that ends past them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::{InvalidRtpPacket, RtpPacket, VERSION};

fuzz_target!(|input: &[u8]| {
    let packet = match RtpPacket::decode(input) {
        Ok(packet) => packet,
        Err(
            InvalidRtpPacket::TruncatedHeader(end)
            | InvalidRtpPacket::TruncatedHeaderExtension(end),
        ) => {
            assert_ends_within_field(
                "input",
                input.len(),
                end.position(),
                end.requested(),
                end.available(),
            );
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

    if let Some(padding) = packet.padding {
        assert_eq!(input.last(), Some(&padding.octet_count()));
    }

    let mut output = vec![0; input.len()];
    assert_eq!(
        (packet.encoded_len(), packet.encode(&mut output)),
        (input.len(), Ok(input))
    );

    let short_length = input.len() * usize::from(last_octet) / 256;
    let mut short = vec![0; short_length];
    let Err(too_small) = packet.encode(&mut short) else {
        panic!(
            "a packet of {} octets written into {short_length}",
            input.len()
        );
    };
    assert_ends_within_field(
        "buffer",
        short_length,
        too_small.position(),
        too_small.requested(),
        too_small.available(),
    );
});

/// Checks that octets, or a buffer, of `length` that `label` names end within
/// the field after the first `position`, of `requested` octets, with
/// `available` of them present.
fn assert_ends_within_field(
    label: &str,
    length: usize,
    position: usize,
    requested: usize,
    available: usize,
) {
    assert_eq!(
        (position + available, available < requested),
        (length, true),
        "{label}"
    );
}
