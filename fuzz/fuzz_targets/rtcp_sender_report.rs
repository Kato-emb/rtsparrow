//! Reads the RTCP packet at the start of any octets and, when one is read,
//! reads it as a sender report. Checks that it is one exactly when its packet
//! type is 200, its body holds the SSRC identifier of the sender, the sender
//! information of 20 octets and the reception report blocks of 24 octets that
//! its count gives (RFC 3550 §6.4.1), and the octets after them are whole
//! 32-bit words; and that a sender report read has as many blocks as the count
//! gives, and the octets after them as its profile-specific extensions (RFC
//! 3550 §6.4.3).
//!
//! Checks the writing of a report read with `check_packet_written`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_fuzz::check_packet_written;
use rtsparrow_rtp::rtcp;

/// What an RTCP packet is when read as a sender report.
#[derive(Debug, PartialEq, Eq)]
enum Reading<'a> {
    /// A sender report, with its number of reception report blocks and the
    /// octets of its profile-specific extensions.
    SenderReport {
        blocks: usize,
        profile_specific_extensions: &'a [u8],
    },
    /// Not a sender report.
    NotSenderReport,
}

fuzz_target!(|input: &[u8]| {
    let Ok((packet, after_packet)) = rtcp::Packet::decode_prefix(input) else {
        return;
    };
    let count = usize::from(packet.count().get());
    let body = packet.body().as_bytes();
    let blocks_end = count
        .checked_mul(24)
        .and_then(|octets| octets.checked_add(4 + 20))
        .expect(
            "the SSRC identifier, the sender information and 31 blocks at most should fit a usize",
        );
    let expected = match body.get(blocks_end..) {
        Some(after_blocks)
            if packet.packet_type() == rtcp::PacketType::from(200)
                && after_blocks.len() % 4 == 0 =>
        {
            Reading::SenderReport {
                blocks: count,
                profile_specific_extensions: after_blocks,
            }
        }
        _ => Reading::NotSenderReport,
    };

    let report = rtcp::SenderReport::try_from(packet);
    let read = match report {
        Ok(report) => Reading::SenderReport {
            blocks: report.reception_report_blocks().len(),
            profile_specific_extensions: report.profile_specific_extensions().as_bytes(),
        },
        Err(_) => Reading::NotSenderReport,
    };
    assert_eq!(read, expected);

    let Ok(report) = report else {
        return;
    };
    check_packet_written(
        input,
        after_packet,
        packet,
        body,
        report.encoded_len(),
        |buffer| report.encode(buffer),
    );
});
