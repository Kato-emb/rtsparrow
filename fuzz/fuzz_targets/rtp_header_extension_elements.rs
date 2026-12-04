//! Reads any octets as one RTP packet and the sequence of extension elements
//! of its header extension (RFC 8285 §4). Checks that the header form agrees
//! with the first 16 bits, that an element that does not fit is reported at a
//! field that ends past the data, that the elements and their headers fit the
//! data, that in the one-byte header form every element has a local identifier
//! of 1 to 14 and 1 to 16 octets of data, and that nothing follows the end.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::RtpPacket;
use rtsparrow_rtp_header_ext::{
    Appbits, ExtensionElementSequenceRef, HeaderForm, InvalidExtensionElementSequence,
};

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
    let data_length = header_extension.data.as_bytes().len();
    let sequence = match ExtensionElementSequenceRef::try_from(header_extension) {
        Ok(sequence) => sequence,
        Err(InvalidExtensionElementSequence::UnsupportedHeaderForm(error)) => {
            assert_eq!(
                (error.get(), expected_header_form),
                (header_extension.extension_profile, None)
            );
            return;
        }
        Err(InvalidExtensionElementSequence::TruncatedExtensionElement(error)) => {
            assert_eq!(
                (
                    expected_header_form.is_some(),
                    error.position() + error.available(),
                    error.available() < error.requested()
                ),
                (true, data_length, true)
            );
            return;
        }
        Err(error) => panic!("unexpected error {error:?}"),
    };
    let header_form = sequence.header_form();

    let header_length = match header_form {
        HeaderForm::OneByte => 1,
        _ => 2,
    };
    let mut elements = sequence.extension_elements();
    let read: Vec<_> = elements.by_ref().collect();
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
    assert_eq!(
        (
            Some(header_form),
            octets_read <= data_length,
            out_of_one_byte_form,
            elements.next(),
            elements.next()
        ),
        (expected_header_form, true, None, None, None)
    );
});
