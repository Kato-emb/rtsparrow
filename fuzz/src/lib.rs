//! Checks that more than one fuzz target makes.

use rtsparrow_rtp::{BufferTooSmall, rtcp};

/// The padding bit in the first octet of an RTCP packet.
const PADDING_BIT: u8 = 0x20;

/// The number of octets of a 32-bit word, the unit of the length field.
const OCTETS_PER_WORD: usize = 4;

/// Checks that a report read from `packet`, the octets of `input` before
/// `after_packet`, is written by `encode` as one RTCP packet with no padding
/// (RFC 3550 §6.4.1): the octets of `packet` when it has no padding, and
/// otherwise its first octet with the padding bit cleared, its packet type,
/// the length field that counts the 32-bit words of its body, and its body.
/// Checks writing into a buffer one octet shorter than `encoded_len` with
/// [`check_buffer_too_small`].
pub fn check_report_written(
    input: &[u8],
    after_packet: &[u8],
    packet: rtcp::Packet<'_>,
    encoded_len: usize,
    encode: impl Fn(&mut [u8]) -> Result<(), BufferTooSmall>,
) {
    let mut written = vec![0; encoded_len];
    let result = encode(&mut written);
    let packet_octets = input
        .len()
        .checked_sub(after_packet.len())
        .and_then(|packet_length| input.get(..packet_length))
        .expect("a packet read and the octets after it should be the input");
    let expected = if packet.padding().is_none() {
        packet_octets.to_vec()
    } else {
        let [first_octet, packet_type, ..] = *packet_octets else {
            panic!("a packet read should have its first word");
        };
        let body = packet.body().as_bytes();
        let length = u16::try_from(body.len() / OCTETS_PER_WORD)
            .expect("the body of a report read should be words that the length field counts");
        [
            &[first_octet & !PADDING_BIT, packet_type][..],
            &length.to_be_bytes(),
            body,
        ]
        .concat()
    };
    assert_eq!((result, written), (Ok(()), expected));

    let short_length = encoded_len
        .checked_sub(1)
        .expect("a report should have at least its first word");
    check_buffer_too_small(short_length, &encode);
}

/// Checks that `encode` fails on a buffer of `short_length` octets, which
/// the caller makes shorter than what `encode` writes, and leaves that buffer
/// as it was.
pub fn check_buffer_too_small(
    short_length: usize,
    encode: impl FnOnce(&mut [u8]) -> Result<(), BufferTooSmall>,
) {
    let mut short = vec![0xee; short_length];
    assert!(
        encode(&mut short).is_err() && short.iter().all(|octet| *octet == 0xee),
        "writing into a buffer of {short_length} octets"
    );
}
