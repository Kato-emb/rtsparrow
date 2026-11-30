//! Properties of [`Packet::parse`] that RFC 3550 §5.1 states for any input.
//!
//! The input is one datagram, so a captured RTP packet is a seed as it is. Of
//! a packet read from it, one run checks:
//!
//! 1. no input panics, and neither does any accessor or the error's `Display`
//! 2. the packet is the whole input
//! 3. the payload lies within the input
//! 4. the payload type fits in 7 bits
//! 5. the CSRC list holds at most 15 identifiers, as many as it says it holds

#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::packet::Packet;

fuzz_target!(|bytes: &[u8]| {
    let packet = match Packet::parse(bytes) {
        Ok(packet) => packet,
        Err(error) => {
            black_box(error.to_string());
            return;
        }
    };
    black_box((
        packet.marker(),
        packet.sequence_number(),
        packet.timestamp(),
        packet.ssrc(),
    ));

    assert_eq!(
        packet.as_bytes(),
        bytes,
        "the packet is not the whole input"
    );

    let input = bytes.as_ptr_range();
    let payload = packet.payload().as_ptr_range();
    assert!(
        input.start <= payload.start && payload.end <= input.end,
        "the payload of {} octets lies outside the input of {}",
        packet.payload().len(),
        bytes.len()
    );

    assert!(
        packet.payload_type().get() <= 0x7f,
        "payload type {} does not fit in 7 bits",
        packet.payload_type().get()
    );

    let csrc_list = packet.csrc_list();
    let stated = csrc_list.len();
    let identifiers = csrc_list.count();
    assert!(
        stated <= 15 && identifiers == stated,
        "the CSRC list states {stated} identifiers and holds {identifiers}"
    );
});
