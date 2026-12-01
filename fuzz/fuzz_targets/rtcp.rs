//! Properties of [`CompoundPacket::iter`], and of encoding what it reads, that
//! RFC 3550 §6.1, §6.4.1, §6.4.2, §6.5, §6.6 and §6.7 state for any input.
//!
//! The input is one datagram, so a captured compound RTCP packet is a seed as
//! it is. The target finds where each packet starts and ends by walking the
//! length fields of the input itself, and one run checks:
//!
//! 1. no input panics, and neither does any accessor, encoding, or the
//!    error's `Display`
//! 2. the packets read are the packets the walk finds, in order, without
//!    overlap: each starts where the one before it ended, and is (length + 1)
//!    × 4 octets long, length being the 16 bits at its third octet; reading
//!    ends without an error only where the input ends
//! 3. a packet of a type with no type of its own has as contents the octets
//!    the walk found for it after its first four, less the padding its last
//!    octet gives when its padding bit is set, and its packet type and count
//!    are its second octet and the low five bits of its first
//! 4. a sender or receiver report has the SSRC of the 32 bits after its first
//!    four octets, as many report blocks as the reception report count (RC),
//!    the low five bits of its first octet, gives, and its profile-specific
//!    extensions lie within it
//! 5. a goodbye has as many sources as the source count (SC), the low five
//!    bits of its first octet, gives
//! 6. the items of a source description lie within it, each text as long as
//!    the octet before it gives; and unless reading them ends in an error,
//!    there are as many items of type 0, which end the chunks, as the source
//!    count gives
//! 7. an application-defined packet has the subtype of the low five bits of
//!    its first octet, and the name of its octets 8 to 11
//! 8. a sender report, a receiver report, or a packet of a type with no type
//!    of its own, when it encodes, encodes to a multiple of four octets whose
//!    length field gives that length, with version 2 and the padding bit
//!    clear. It may not encode: padding whose length is not a multiple of four
//!    is accepted on reading, and leaves octets that do not encode

#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtcp::{CompoundPacket, EncodeError, Packet, ReceptionReportBlock};

fuzz_target!(|bytes: &[u8]| {
    let mut start = 0;
    // The longest packet its length field can give.
    let mut dst = vec![0; 0x1_0000 * 4];
    for read in CompoundPacket::new(bytes).iter() {
        let packet = match read {
            Ok(packet) => packet,
            Err(error) => {
                black_box(error.to_string());
                return;
            }
        };
        let header = bytes
            .get(start..start + 4)
            .expect("a packet was read past the end");
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let end = start + (length + 1) * 4;
        let octets = bytes
            .get(start..end)
            .expect("a packet was read past the end");
        let ssrc = octets
            .get(4..8)
            .map(|ssrc| u32::from_be_bytes(ssrc.try_into().unwrap()));
        let count = header[0] & 0x1f;

        let (read_ssrc, report_blocks, extensions) = match packet {
            Packet::SenderReport(report) => {
                black_box((
                    report.ntp_timestamp,
                    report.rtp_timestamp,
                    report.sender_packet_count,
                    report.sender_octet_count,
                ));
                check_encoded(start, report.encode(&mut dst), &dst);
                (
                    report.ssrc.get(),
                    read_report_blocks(&report.report_blocks),
                    report.profile_specific_extensions,
                )
            }
            Packet::ReceiverReport(report) => {
                check_encoded(start, report.encode(&mut dst), &dst);
                (
                    report.ssrc.get(),
                    read_report_blocks(&report.report_blocks),
                    report.profile_specific_extensions,
                )
            }
            Packet::Unknown(packet) => {
                let padding = if header[0] & 0x20 != 0 {
                    usize::from(octets[octets.len() - 1])
                } else {
                    0
                };
                assert_eq!(
                    packet.contents,
                    &octets[4..octets.len() - padding],
                    "packet at {start} does not hold the octets its length and padding give"
                );
                assert_eq!(
                    (packet.packet_type.get(), packet.count),
                    (header[1], count),
                    "packet at {start} has another packet type or count"
                );
                check_encoded(start, packet.encode(&mut dst), &dst);
                start = end;
                continue;
            }
            Packet::Goodbye(goodbye) => {
                black_box(goodbye.reason_for_leaving());
                assert_eq!(
                    goodbye.sources().map(black_box).count(),
                    usize::from(count),
                    "goodbye at {start} has another count of sources"
                );
                start = end;
                continue;
            }
            Packet::SourceDescription(description) => {
                let within = octets.as_ptr_range();
                let mut ends = 0;
                let mut failed = false;
                for item in description.items() {
                    let item = match item {
                        Ok(item) => item,
                        Err(error) => {
                            black_box(error.to_string());
                            failed = true;
                            break;
                        }
                    };
                    black_box(item.ssrc());
                    if item.item_type().get() == 0 {
                        ends += 1;
                        continue;
                    }
                    let text = item.text().as_ptr_range();
                    assert!(
                        within.start < text.start && text.end <= within.end,
                        "an item of the source description at {start} lies outside it"
                    );
                    let length_at = text.start as usize - bytes.as_ptr() as usize - 1;
                    assert_eq!(
                        item.text().len(),
                        usize::from(bytes[length_at]),
                        "an item of the source description at {start} is not as long as its length gives"
                    );
                }
                if !failed {
                    assert_eq!(
                        ends,
                        usize::from(count),
                        "source description at {start} ends another count of chunks"
                    );
                }
                start = end;
                continue;
            }
            Packet::ApplicationDefined(packet) => {
                black_box((packet.ssrc(), packet.application_dependent_data()));
                assert_eq!(
                    (packet.subtype(), packet.name()),
                    (count, octets[8..12].try_into().unwrap()),
                    "application-defined packet at {start} has another subtype or name"
                );
                start = end;
                continue;
            }
            _ => panic!("packet at {start} of an unexpected kind"),
        };
        assert_eq!(Some(read_ssrc), ssrc, "report at {start} has another SSRC");
        assert_eq!(
            report_blocks,
            usize::from(count),
            "report at {start} has another count of report blocks"
        );
        let within = octets.as_ptr_range();
        let extensions = extensions.as_ptr_range();
        assert!(
            within.start < extensions.start && extensions.end <= within.end,
            "the profile-specific extensions of the report at {start} lie outside it"
        );
        start = end;
    }
    assert_eq!(
        start,
        bytes.len(),
        "reading ended without an error before the end"
    );
});

/// Reads every field of every report block, and returns how many there are.
fn read_report_blocks(blocks: &[ReceptionReportBlock]) -> usize {
    for block in blocks {
        black_box(block);
    }
    blocks.len()
}

/// Checks a packet encoded into `dst`, when it encodes.
fn check_encoded(start: usize, encoded: Result<usize, EncodeError>, dst: &[u8]) {
    let written = match encoded {
        Ok(written) => written,
        Err(error) => {
            black_box(error.to_string());
            return;
        }
    };
    let packet = &dst[..written];
    assert_eq!(
        written % 4,
        0,
        "packet at {start} encodes to {written} octets, not a multiple of four"
    );
    let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    assert_eq!(
        (length + 1) * 4,
        written,
        "packet at {start} encodes a length field that does not give its length"
    );
    assert_eq!(
        packet[0] & 0xe0,
        0x80,
        "packet at {start} encodes another version or the padding bit"
    );
}
