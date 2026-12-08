//! Reads any octets as one RTP packet and the sequence of extension elements
//! of its header extension (RFC 8285 §4). Checks that the header form agrees
//! with the first 16 bits, that an element the data ends within is reported
//! with the number of octets of the data found, fewer than needed, that the
//! elements and their headers fit the data, that in the one-byte header form
//! every element has a local identifier of 1 to 14 and 1 to 16 octets of data,
//! and that nothing follows the end.
//! Then adds the elements, in order, to an owned sequence in the same header
//! form, and checks that every one fits and that the owned sequence and the
//! header extension it forms give back the same elements.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtp;
use rtsparrow_rtp_header_ext::{
    Appbits, ExtensionElementSequence, ExtensionElementSequenceRef, HeaderForm,
    InvalidExtensionElementSequence,
};

fuzz_target!(|input: &[u8]| {
    let Some(header_extension) = rtp::Packet::decode(input)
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
            appbits: Appbits::try_from(
                u8::try_from(bits & 0xF).expect("the four least significant bits should fit a u8"),
            )
            .expect("the four least significant bits should be appbits"),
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
        Err(InvalidExtensionElementSequence::TruncatedExtensionElement { needed, found }) => {
            assert_eq!(
                (expected_header_form.is_some(), found, found < needed),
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
    let octets_read = read
        .iter()
        .try_fold(0_usize, |octets, element| {
            octets
                .checked_add(header_length)?
                .checked_add(element.data.as_bytes().len())
        })
        .expect("the octets of the elements read and their headers should fit a usize");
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

    let mut written = ExtensionElementSequence::new(header_form);
    let pushed: Vec<_> = read.iter().map(|element| written.push(*element)).collect();
    let read_again =
        ExtensionElementSequenceRef::try_from(written.as_header_extension()).map(|sequence| {
            (
                sequence.header_form(),
                sequence.extension_elements().collect(),
            )
        });
    assert_eq!(
        (
            pushed,
            written.extension_elements().collect::<Vec<_>>(),
            read_again
        ),
        (
            vec![Ok(()); read.len()],
            read.clone(),
            Ok((header_form, read))
        )
    );
});
