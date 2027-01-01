//! The packets that the encoder of `rtsparrow-rtp-proto` makes.
//!
//! This is the only module that uses the crate under test.

use std::{fs, path::Path};

use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp, rtp};

use crate::{Result, at};

const SSRC: SsrcIdentifier = SsrcIdentifier::new(0x0102_0304);
const OTHER_SSRC: SsrcIdentifier = SsrcIdentifier::new(0x0506_0708);

/// Writes each packet to a file.
pub(crate) fn encode(output: &Path) -> Result<()> {
    at(output, fs::create_dir_all(output))?;
    for (fixture, octets) in [
        ("sr-blocks", sr_blocks()?),
        ("sdes-padded", sdes_padded()?),
        ("sdes-unregistered-item", sdes_unregistered_item()?),
        ("bye-reason", bye(b"bye")?),
        ("bye-reason-null-padded", bye(b"late")?),
    ] {
        let file = output.join(format!("{fixture}.bin"));
        at(&file, fs::write(&file, octets))?;
    }
    Ok(())
}

fn sr_blocks() -> Result<Vec<u8>> {
    let mut report_blocks = rtcp::ReportBlocksBuf::<2>::new();
    for block in [
        rtcp::ReportBlock {
            ssrc: SsrcIdentifier::new(0x2122_2324),
            fraction_lost: 64,
            cumulative_lost: rtcp::CumulativeLost::saturating(4660),
            extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(67_438_087),
            interarrival_jitter: 134_810_123,
            last_sr: ntp::CompactTimestamp::new(202_182_159),
            delay_since_last_sr: ntp::CompactDuration::new(269_554_195),
        },
        rtcp::ReportBlock {
            ssrc: SsrcIdentifier::new(0x3132_3334),
            fraction_lost: 255,
            cumulative_lost: rtcp::CumulativeLost::saturating(22136),
            extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(336_926_231),
            interarrival_jitter: 404_298_267,
            last_sr: ntp::CompactTimestamp::new(471_670_303),
            delay_since_last_sr: ntp::CompactDuration::new(539_042_339),
        },
    ] {
        report_blocks
            .push(block)
            .map_err(|_| "too many report blocks")?;
    }
    let sender_report = rtcp::SenderReport {
        ssrc: SSRC,
        sender_info: rtcp::SenderInformation {
            ntp_timestamp: ntp::Timestamp::new(84_281_096, 151_653_132),
            rtp_timestamp: rtp::Timestamp::new(219_025_168),
            packet_count: 286_397_204,
            octet_count: 353_769_240,
        },
        report_blocks: &report_blocks,
        extension: &[],
    };
    octets(|buf| sender_report.encode_into(buf))
}

fn sdes_padded() -> Result<Vec<u8>> {
    let unpadded = sdes(&[(rtcp::SdesItemType::CANONICAL_NAME, b"padded")])?;
    let mut packets = rtcp::CompoundPacket::from_bytes(&unpadded)?.iter();
    let mut packet = packets.next().ok_or("no packet")?;
    packet.padding = 8;
    octets(|buf| packet.encode_into(buf))
}

fn sdes_unregistered_item() -> Result<Vec<u8>> {
    let unregistered = rtcp::SdesItemType::new(9).ok_or("the item type is END")?;
    sdes(&[
        (rtcp::SdesItemType::CANONICAL_NAME, b"a"),
        (unregistered, b"new"),
    ])
}

fn sdes(items: &[(rtcp::SdesItemType, &[u8])]) -> Result<Vec<u8>> {
    let mut chunks = rtcp::SdesChunksBuf::<64>::new();
    let items = items
        .iter()
        .map(|&(item_type, text)| rtcp::SdesItem { item_type, text });
    chunks.push(SSRC, items)?;
    let source_description = rtcp::SourceDescription { chunks: &chunks };
    octets(|buf| source_description.encode_into(buf))
}

fn bye(reason: &[u8]) -> Result<Vec<u8>> {
    let mut sources = rtcp::ByeSourcesBuf::new();
    for ssrc in [SSRC, OTHER_SSRC] {
        sources.push(ssrc).map_err(|_| "too many sources")?;
    }
    let goodbye = rtcp::Goodbye {
        sources: &sources,
        reason,
    };
    octets(|buf| goodbye.encode_into(buf))
}

fn octets(
    encode_into: impl FnOnce(&mut [u8]) -> std::result::Result<usize, rtcp::Error>,
) -> Result<Vec<u8>> {
    let mut buf = vec![0; 128];
    let len = encode_into(&mut buf)?;
    buf.truncate(len);
    Ok(buf)
}
