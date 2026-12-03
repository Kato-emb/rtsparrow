//! Reads any octets as one RTP packet and the extension elements of its header
//! extension (RFC 8285 §4). Checks that the header form agrees with the first
//! 16 bits, that the elements and their headers fit the data, that in the
//! one-byte header form every element has a local identifier of 1 to 14 and 1
//! to 16 octets of data, that an element that does not fit is reported at a
//! field that ends past the data, and that nothing follows an error or the
//! end.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::RtpPacket;
use rtsparrow_rtp_header_ext::{Appbits, ExtensionElements, HeaderForm};

fuzz_target!(|input: &[u8]| {
    let Some(header_extension) = RtpPacket::decode(input)
        .ok()
        .and_then(|packet| packet.header_extension)
    else {
        return;
    };
    let bits = header_extension.extension_profile.get();
    let expected_header_form = if bits == 0xBEDE {
        Some(HeaderForm::OneByte)
    } else if bits >> 4 == 0x100 {
        Some(HeaderForm::TwoByte {
            appbits: Appbits::try_from(u8::try_from(bits & 0xF).unwrap()).unwrap(),
        })
    } else {
        None
    };
    let mut elements = match ExtensionElements::try_from(header_extension) {
        Ok(elements) => elements,
        Err(error) => {
            assert_eq!(
                (error.get(), expected_header_form),
                (header_extension.extension_profile, None)
            );
            return;
        }
    };
    let header_form = elements.header_form();

    let data_length = header_extension.data.as_bytes().len();
    let header_length = match header_form {
        HeaderForm::OneByte => 1,
        _ => 2,
    };
    let items: Vec<_> = elements.by_ref().collect();
    let (read, error) = match items.split_last() {
        Some((Err(error), read)) => (read, Some(*error)),
        _ => (items.as_slice(), None),
    };
    let read: Vec<_> = read.iter().map(|item| item.unwrap()).collect();
    let octets_read: usize = read
        .iter()
        .map(|element| header_length + element.data.as_bytes().len())
        .sum();
    let out_of_one_byte_form = (header_form == HeaderForm::OneByte)
        .then(|| {
            read.iter().find(|element| {
                !((1..=14).contains(&element.local_identifier.get())
                    && (1..=16).contains(&element.data.as_bytes().len()))
            })
        })
        .flatten();
    let error_fits = error.map(|error| {
        (
            error.position() + error.available(),
            error.available() < error.requested(),
        )
    });
    assert_eq!(
        (
            Some(header_form),
            octets_read <= data_length,
            out_of_one_byte_form,
            error_fits,
            elements.next(),
            elements.next()
        ),
        (
            expected_header_form,
            true,
            None,
            error.map(|_| (data_length, true)),
            None,
            None
        )
    );
});
