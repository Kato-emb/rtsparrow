//! Properties of [`CompoundPacket::iter`], and of encoding what it reads, that
//! RFC 3550 §6.1, §6.4.1, §6.4.2, §6.5, §6.6 and §6.7 state for any input.
//!
//! The input is one datagram, so a captured compound RTCP packet is a seed as
//! it is. The target finds where each packet starts and ends by walking the
//! length fields of the input itself, and one run checks:
//!
//! 1. no input panics, and neither does encoding or the error's `Display`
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
//!    bits of its first octet, gives, the 32-bit words after its first four
//!    octets; and a reason for leaving that lies within it, as long as the
//!    octet before it gives
//! 6. a source description has as many chunks as the source count gives; and
//!    its items lie within it, none of item type 0, which ends a chunk, each
//!    text as long as the octet before it gives
//! 7. an application-defined packet has the subtype of the low five bits of
//!    its first octet, the SSRC or CSRC of its octets 4 to 7, and the name of
//!    its octets 8 to 11
//! 8. a packet, when it encodes, encodes to a multiple of four octets whose
//!    length field gives that length, with version 2 and the padding bit
//!    clear. It may not encode: padding whose length is not a multiple of four
//!    is accepted on reading, and leaves octets that do not encode, and text
//!    that is not UTF-8 is read as it is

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
        check_encoded(start, packet.encode(&mut dst), &dst);

        let (read_ssrc, report_blocks, extensions) = match packet {
            Packet::SenderReport(report) => {
                black_box((
                    report.ntp_timestamp,
                    report.rtp_timestamp,
                    report.sender_packet_count,
                    report.sender_octet_count,
                ));
                (
                    report.ssrc.get(),
                    read_report_blocks(&report.report_blocks),
                    report.profile_specific_extensions,
                )
            }
            Packet::ReceiverReport(report) => (
                report.ssrc.get(),
                read_report_blocks(&report.report_blocks),
                report.profile_specific_extensions,
            ),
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
                start = end;
                continue;
            }
            Packet::Goodbye(goodbye) => {
                let sources: Vec<u32> = goodbye.sources.iter().map(|source| source.get()).collect();
                let words: Vec<u32> = octets[4..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(usize::from(count))
                    .map(|word| u32::from_be_bytes(*word))
                    .collect();
                assert_eq!(
                    (sources.len(), sources),
                    (usize::from(count), words),
                    "goodbye at {start} has other sources"
                );
                if let Some(reason) = goodbye.reason_for_leaving {
                    check_text(start, bytes, octets, reason.as_bytes());
                }
                start = end;
                continue;
            }
            Packet::SourceDescription(description) => {
                assert_eq!(
                    description.chunks.len(),
                    usize::from(count),
                    "source description at {start} has another count of chunks"
                );
                for chunk in &description.chunks {
                    for item in &chunk.items {
                        assert_ne!(
                            item.item_type.get(),
                            0,
                            "source description at {start} has an item of item type 0"
                        );
                        check_text(start, bytes, octets, item.text.as_bytes());
                    }
                }
                start = end;
                continue;
            }
            Packet::ApplicationDefined(packet) => {
                assert_eq!(
                    (packet.subtype, packet.ssrc.get(), packet.name),
                    (count, ssrc.unwrap(), octets[8..12].try_into().unwrap()),
                    "application-defined packet at {start} has another subtype, SSRC or name"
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

/// Checks that the text of an item or a reason for leaving lies within the
/// octets of the packet at `start`, and is as long as the octet before it
/// gives.
fn check_text(start: usize, bytes: &[u8], octets: &[u8], text: &[u8]) {
    let within = octets.as_ptr_range();
    let range = text.as_ptr_range();
    assert!(
        within.start < range.start && range.end <= within.end,
        "a text of the packet at {start} lies outside it"
    );
    let length_at = range.start as usize - bytes.as_ptr() as usize - 1;
    assert_eq!(
        text.len(),
        usize::from(bytes[length_at]),
        "a text of the packet at {start} is not as long as its length gives"
    );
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
