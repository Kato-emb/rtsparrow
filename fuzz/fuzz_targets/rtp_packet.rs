//! Reads any octets as one RTP packet, checks that a packet read agrees with
//! the format of the RTP header (RFC 3550 §5.1) and of the header extension
//! (RFC 3550 §5.3.1), and that writing it gives back the octets read, with
//! the padding octets before the last zero (RFC 3550 §4). Checks that octets
//! that end within a part are reported as fewer than the part needs, and that
//! writing into a buffer too small for the packet fails and leaves it as it
//! was.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::{VERSION, rtp};

fuzz_target!(|input: &[u8]| {
    let packet = match rtp::Packet::decode(input) {
        Ok(packet) => packet,
        Err(
            rtp::Error::TruncatedHeader { needed, found }
            | rtp::Error::TruncatedHeaderExtension { needed, found },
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

    let header_extension_length = packet.header_extension.map_or(0, |extension| {
        usize::from(extension.length())
            .checked_mul(4)
            .and_then(|octets| octets.checked_add(4))
            .expect(
                "the first word of a header extension and the words that its 16-bit length \
                 field counts should fit a usize",
            )
    });
    let padding_length = packet
        .padding
        .map_or(0, |padding| usize::from(padding.get()));
    assert_eq!(
        csrc_count
            .checked_mul(4)
            .and_then(|octets| octets.checked_add(12))
            .and_then(|octets| octets.checked_add(header_extension_length))
            .and_then(|octets| octets.checked_add(packet.payload.as_bytes().len()))
            .and_then(|octets| octets.checked_add(padding_length)),
        Some(input.len()),
        "the RTP header, the header extension, the payload and the padding of a packet read \
         should be the whole input"
    );

    let mut expected = input.to_vec();
    if let Some(padding) = packet.padding {
        assert_eq!(input.last(), Some(&padding.get()));
        let last = input
            .len()
            .checked_sub(1)
            .expect("a packet read should have its last octet");
        let before_padding = input
            .len()
            .checked_sub(padding_length)
            .expect("the padding of a packet read should fit the input");
        expected
            .get_mut(before_padding..last)
            .expect("the padding of a packet read should fit the input")
            .fill(0);
    }

    let mut output = vec![0; input.len()];
    let result = packet.encode(&mut output);
    assert_eq!(
        (packet.encoded_len(), result, output),
        (input.len(), Ok(()), expected)
    );

    let short_length = input
        .len()
        .checked_mul(usize::from(last_octet))
        .expect("the octets of a packet read, times the value of an octet, should fit a usize")
        / 256;
    let mut short = vec![0xee; short_length];
    assert!(
        packet.encode(&mut short).is_err() && short.iter().all(|octet| *octet == 0xee),
        "a packet of {} octets written into {short_length}",
        input.len()
    );
});
