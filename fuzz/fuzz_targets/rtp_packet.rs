//! Properties of [`Packet::parse`] that RFC 3550 §5.1 and §5.3.1, and RFC 8285
//! §4, state for any input.
//!
//! The input is one datagram, so a captured RTP packet is a seed as it is. Of
//! a packet read from it, one run checks:
//!
//! 1. no input panics, and neither does any accessor or the error's `Display`
//! 2. the packet is the whole input
//! 3. the payload lies within the input
//! 4. the payload type fits in 7 bits
//! 5. the CSRC list holds as many identifiers as the CSRC count (CC), the low
//!    four bits of the first octet, states, and its length says as much
//! 6. there is a header extension exactly when the extension bit (X), 0x10 of
//!    the first octet, is set; its "defined by profile" is the 16 bits after
//!    the CSRC list, and its data the octets after those four, as many as four
//!    times the 16-bit length between them
//! 7. its elements are read exactly when "defined by profile" is 0xBEDE
//!    (one-byte headers) or has 0x100 in its upper 12 bits (two-byte headers,
//!    whose appbits are the lower 4); each element's data lies within the data
//!    of the header extension, after the one before it, with an ID of 1 to 14
//!    and 1 to 16 octets of data for one-byte headers, or an ID of 1 to 255
//!    for two-byte headers; nothing is read after an error

#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::packet::Packet;
use rtsparrow_rtp::packet::header_extension::Form;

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

    let csrc_count = bytes.first().map_or(0, |first_octet| first_octet & 0x0f);
    let csrc_list = packet.csrc_list();
    let length = csrc_list.len();
    let identifiers = csrc_list.count();
    assert!(
        length == usize::from(csrc_count) && identifiers == length,
        "CSRC count {csrc_count} gives a CSRC list of length {length} that holds {identifiers}"
    );

    let has_extension = bytes
        .first()
        .is_some_and(|first_octet| first_octet & 0x10 != 0);
    let Some(header_extension) = packet.header_extension() else {
        assert!(
            !has_extension,
            "the extension bit is set, and there is no header extension"
        );
        return;
    };
    assert!(
        has_extension,
        "the extension bit is clear, and there is a header extension"
    );

    let extension_at = 12 + 4 * usize::from(csrc_count);
    let read_u16 = |at: usize| {
        bytes
            .get(at..)
            .and_then(<[u8]>::first_chunk)
            .map(|&octets| u16::from_be_bytes(octets))
    };
    let defined_by_profile = read_u16(extension_at).unwrap();
    let data_len = 4 * usize::from(read_u16(extension_at + 2).unwrap());
    assert_eq!(
        header_extension.defined_by_profile(),
        defined_by_profile,
        "\"defined by profile\" is not the 16 bits after the CSRC list"
    );
    assert_eq!(
        Some(header_extension.data()),
        bytes.get(extension_at + 4..extension_at + 4 + data_len),
        "the data of the header extension is not the {data_len} octets its length gives"
    );

    let form = if defined_by_profile == 0xbede {
        Some(Form::OneByte)
    } else if defined_by_profile & 0xfff0 == 0x1000 {
        Some(Form::TwoByte)
    } else {
        None
    };
    let Some(elements) = header_extension.elements() else {
        assert_eq!(form, None, "no elements read for {defined_by_profile:#06x}");
        return;
    };
    let Some(form) = form else {
        panic!("elements read for {defined_by_profile:#06x}");
    };
    assert_eq!(
        elements.form(),
        form,
        "elements of the wrong form for {defined_by_profile:#06x}"
    );
    let [_, low] = defined_by_profile.to_be_bytes();
    let appbits = (form == Form::TwoByte).then_some(low & 0x0f);
    assert_eq!(
        elements.appbits(),
        appbits,
        "wrong appbits for {defined_by_profile:#06x}"
    );

    let (ids, data_lens) = if form == Form::OneByte {
        (1..=14, 1..=16)
    } else {
        (1..=255, 0..=255)
    };
    let extension_data = header_extension.data().as_ptr_range();
    let mut previous_end = extension_data.start;
    let mut iter = elements.iter();
    for read in iter.by_ref() {
        let element = match read {
            Ok(element) => element,
            Err(error) => {
                black_box(error.to_string());
                break;
            }
        };
        let element_data = element.data().as_ptr_range();
        assert!(
            previous_end <= element_data.start && element_data.end <= extension_data.end,
            "the data of element {} lies outside the header extension or before the element before it",
            element.id()
        );
        previous_end = element_data.end;
        assert!(
            ids.contains(&element.id()) && data_lens.contains(&element.data().len()),
            "element {} of {} octets in {form:?}",
            element.id(),
            element.data().len()
        );
    }
    assert!(iter.next().is_none(), "the elements go on after an error");
});
