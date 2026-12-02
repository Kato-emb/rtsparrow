//! The compound RTCP packets a session sends: which report blocks they hold,
//! and how they are written.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use super::{Cname, ReasonForLeaving};
use crate::packet::Ssrc;
use crate::rtcp;

/// The report blocks one receiver report holds at most: what its 5-bit
/// reception report count gives.
const MAX_REPORT_BLOCKS: usize = 31;

/// The RTCP packets of a compound RTCP packet from `ssrc`, described by
/// `cname`, that holds `report_blocks`: receiver reports of 31 blocks at most,
/// one with none where there are none, and a source description.
pub(super) fn compound_rtcp_packet<'a>(
    ssrc: Ssrc,
    cname: &'a Cname,
    report_blocks: &[rtcp::ReceptionReportBlock],
) -> Vec<rtcp::Packet<'a>> {
    let receiver_report = |report_blocks: &[rtcp::ReceptionReportBlock]| {
        rtcp::Packet::ReceiverReport(rtcp::ReceiverReport {
            ssrc,
            report_blocks: report_blocks.to_vec(),
            profile_specific_extensions: &[],
        })
    };
    let mut packets: Vec<rtcp::Packet<'_>> = if report_blocks.is_empty() {
        vec![receiver_report(&[])]
    } else {
        report_blocks
            .chunks(MAX_REPORT_BLOCKS)
            .map(receiver_report)
            .collect()
    };
    packets.push(rtcp::Packet::SourceDescription(rtcp::SourceDescription {
        chunks: vec![rtcp::Chunk {
            ssrc,
            items: vec![rtcp::Item {
                item_type: rtcp::ItemType::CNAME,
                text: rtcp::Text::from(cname.as_str()),
            }],
        }],
    }));
    packets
}

/// The RTCP packets of the compound BYE packet of `ssrc`, described by
/// `cname`, with `reason_for_leaving`: an empty receiver report, a source
/// description, and a goodbye of `ssrc` last.
pub(super) fn compound_bye_packet<'a>(
    ssrc: Ssrc,
    cname: &'a Cname,
    reason_for_leaving: Option<&'a ReasonForLeaving>,
) -> Vec<rtcp::Packet<'a>> {
    let mut packets = compound_rtcp_packet(ssrc, cname, &[]);
    packets.push(rtcp::Packet::Goodbye(rtcp::Goodbye {
        sources: vec![ssrc],
        reason_for_leaving: reason_for_leaving.map(|reason| rtcp::Text::from(reason.as_str())),
    }));
    packets
}

/// Writes `packets` one after another to the start of `dst`, and returns the
/// octets written; [`BufferTooSmall`], with nothing written, where `dst` is
/// shorter than them.
pub(super) fn encode_compound(
    packets: &[rtcp::Packet<'_>],
    dst: &mut [u8],
) -> Result<usize, BufferTooSmall> {
    let len = compound_len(packets);
    if dst.len() < len {
        return Err(BufferTooSmall {
            required: len,
            available: dst.len(),
        });
    }
    let mut rest = dst;
    for packet in packets {
        // Every value the packets carry was checked before: the CNAME by
        // `Cname`, the reason for leaving by `ReasonForLeaving`, at most 31
        // report blocks to a receiver report, each cumulative number of
        // packets lost clamped to 24 bits; and `dst` holds the length of them
        // all. So no encoding fails.
        let written = packet.encode(rest).unwrap_or_default();
        rest = rest.get_mut(written..).unwrap_or_default();
    }
    Ok(len)
}

/// The report blocks of `candidates`, in the order of their SSRC, to write
/// in a compound RTCP packet from `ssrc`, described by `cname`, of at most
/// `available` octets: all, where all fit; otherwise as many as fit, in the
/// order of their SSRC from the source after `after`, or from the lowest
/// without one, and back to the lowest after the highest.
pub(super) fn report_blocks_that_fit(
    ssrc: Ssrc,
    cname: &Cname,
    mut candidates: Vec<rtcp::ReceptionReportBlock>,
    available: usize,
    after: Option<Ssrc>,
) -> Vec<rtcp::ReceptionReportBlock> {
    let counts: Vec<usize> = (1..=candidates.len()).collect();
    // The compound packet grows with each block it holds, so the counts
    // that fit in `available` come before those that do not.
    let fit = counts.partition_point(|&count| {
        let (blocks, _) = candidates.split_at(count);
        compound_len(&compound_rtcp_packet(ssrc, cname, blocks)) <= available
    });
    if fit >= candidates.len() {
        return candidates;
    }
    let start = after.map_or(0, |after| {
        candidates.partition_point(|block| block.ssrc.get() <= after.get())
    });
    // `partition_point` gives at most the length, so `rotate_left` does not
    // panic.
    candidates.rotate_left(start);
    candidates.truncate(fit);
    candidates
}

/// The octets `packets` take, encoded one after another.
pub(super) fn compound_len(packets: &[rtcp::Packet<'_>]) -> usize {
    packets
        .iter()
        .fold(0, |len, packet| len.saturating_add(packet.encoded_len()))
}

/// The buffer passed to [`Session::poll_transmit`](super::Session::poll_transmit) is shorter than the
/// shortest compound RTCP packet it can write.
///
/// That packet is an empty receiver report and the source description; and a
/// goodbye after them, while the session leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BufferTooSmall {
    pub(super) required: usize,
    pub(super) available: usize,
}

impl BufferTooSmall {
    /// The octets an empty receiver report and the source description take;
    /// with the goodbye, while the session leaves.
    pub fn required(&self) -> usize {
        self.required
    }

    /// The octets of the buffer passed.
    pub fn available(&self) -> usize {
        self.available
    }
}

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "buffer of {} octets is shorter than the shortest compound RTCP packet to write of {} octets",
            self.available, self.required
        )
    }
}

impl core::error::Error for BufferTooSmall {}
