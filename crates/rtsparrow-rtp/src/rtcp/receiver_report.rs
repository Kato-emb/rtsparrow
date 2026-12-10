//! The receiver report.

use super::packet::{FIRST_WORD_OCTETS, check_body_length, write_first_word};
use super::reception_report_block::octets_of;
use super::sender_report::SSRC_OCTETS;
use super::{
    Error, InvalidBodyLength, Packet, PacketType, ProfileSpecificExtensions, ReceptionReportBlocks,
};
use crate::codec::{Reader, Writer};
use crate::{BufferTooSmall, SsrcIdentifier};

/// The reception quality of the sources heard by the reporting participant.
///
/// receiver report, RFC 3550 §6.4.2
///
/// It holds the SSRC identifier of its sender, its reception report blocks
/// and its profile-specific extensions. These fields determine the packet
/// type, the reception report count and the unpadded packet length.
/// Conversion discards any padding in the original packet.
#[doc(alias = "RR")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceiverReport<'a> {
    ssrc: SsrcIdentifier,
    reception_report_blocks: ReceptionReportBlocks,
    profile_specific_extensions: ProfileSpecificExtensions<'a>,
}

impl<'a> ReceiverReport<'a> {
    /// The receiver report of the sender `ssrc`, with `reception_report_blocks`
    /// and `profile_specific_extensions`, or an error if they do not fit one
    /// RTCP packet.
    ///
    /// # Errors
    ///
    /// [`InvalidBodyLength`] if the SSRC identifier, the reception report
    /// blocks and the profile-specific extensions take more than 65535 32-bit
    /// words, the most the length field counts after the first word.
    pub fn new(
        ssrc: SsrcIdentifier,
        reception_report_blocks: ReceptionReportBlocks,
        profile_specific_extensions: ProfileSpecificExtensions<'a>,
    ) -> Result<Self, InvalidBodyLength> {
        let report = Self {
            ssrc,
            reception_report_blocks,
            profile_specific_extensions,
        };
        check_body_length(report.body_length())?;
        Ok(report)
    }

    /// The SSRC identifier of the sender of the report.
    #[doc(alias = "SSRC of packet sender")]
    pub fn ssrc(&self) -> SsrcIdentifier {
        self.ssrc
    }

    /// The reception report blocks, one for each source the report covers.
    pub fn reception_report_blocks(&self) -> &ReceptionReportBlocks {
        &self.reception_report_blocks
    }

    /// The octets that a profile adds after the reception report blocks.
    #[doc(alias = "extension section")]
    pub fn profile_specific_extensions(&self) -> ProfileSpecificExtensions<'a> {
        self.profile_specific_extensions
    }

    /// The number of octets that [`ReceiverReport::encode`] writes.
    pub fn encoded_len(&self) -> usize {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "a ReceiverReport keeps a body of at most as many 32-bit words as the 16-bit \
                      length field counts: new checks it with check_body_length, and TryFrom \
                      takes the body of a Packet, which its length field counts"
        )]
        let encoded_len = FIRST_WORD_OCTETS
            .checked_add(self.body_length())
            .expect("the octets of a receiver report should fit a usize");
        encoded_len
    }

    /// Writes the report as one RTCP packet with no padding into the first
    /// [`ReceiverReport::encoded_len`] octets of `buffer`, and leaves the octets after
    /// them as they were.
    ///
    /// The packet type is [`PacketType::RECEIVER_REPORT`], the reception report
    /// count is the number of the reception report blocks, and the length
    /// field counts the 32-bit words of the packet, minus one.
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] if `buffer` is shorter than
    /// [`ReceiverReport::encoded_len`]. Nothing is then written into `buffer`.
    pub fn encode(&self, buffer: &mut [u8]) -> Result<(), BufferTooSmall> {
        let encoded_len = self.encoded_len();
        // Writer needs room for the whole packet up front to avoid a partial write before a panic.
        if buffer.len() < encoded_len {
            return Err(BufferTooSmall);
        }
        let mut writer = Writer::new(buffer);
        write_first_word(
            &mut writer,
            false,
            self.reception_report_blocks.reception_report_count(),
            PacketType::RECEIVER_REPORT,
            encoded_len,
        );
        writer.write_u32(self.ssrc.get());
        self.reception_report_blocks.write(&mut writer);
        writer.write_slice(self.profile_specific_extensions.as_bytes());
        Ok(())
    }

    /// The number of octets of the body: the SSRC identifier of the sender,
    /// the reception report blocks and the profile-specific extensions.
    fn body_length(&self) -> usize {
        #[expect(
            clippy::expect_used,
            reason = "the reception report blocks take few octets, and the profile-specific \
                      extensions are a slice, of at most isize::MAX octets"
        )]
        let body_length = SSRC_OCTETS
            .checked_add(self.reception_report_blocks.encoded_len())
            .and_then(|octets| {
                octets.checked_add(self.profile_specific_extensions.as_bytes().len())
            })
            .expect("the octets of the body of a receiver report should fit a usize");
        body_length
    }
}

impl<'a> TryFrom<Packet<'a>> for ReceiverReport<'a> {
    type Error = Error;

    /// The receiver report that `packet` is, or an error if it is not one.
    ///
    /// The profile-specific extensions borrow the body of `packet`. The
    /// padding of `packet` is not kept.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedPacketType`] if the packet type is not
    /// [`PacketType::RECEIVER_REPORT`]; [`Error::TruncatedReceiverReport`] if
    /// the body ends before the SSRC identifier and the reception report
    /// blocks that the count gives; [`Error::InvalidProfileSpecificExtensionsLength`]
    /// if the octets after them are not whole 32-bit words.
    fn try_from(packet: Packet<'a>) -> Result<Self, Self::Error> {
        let packet_type = packet.packet_type();
        if packet_type != PacketType::RECEIVER_REPORT {
            return Err(Error::UnexpectedPacketType(packet_type));
        }
        let count = packet.count();
        let body = packet.body().as_bytes();

        // Why not a reader of the whole packet: the body starts one 32-bit
        // word after the first octet of the packet, so its 32-bit fields stay
        // aligned.
        let mut reader = Reader::new(body);
        let mut ssrc_and_blocks = || {
            Some((
                reader.read_u32()?,
                ReceptionReportBlocks::read(&mut reader, count)?,
            ))
        };
        let Some((ssrc, reception_report_blocks)) = ssrc_and_blocks() else {
            #[expect(
                clippy::expect_used,
                reason = "the blocks that a Count gives take few octets, and the body is a slice, \
                          of at most isize::MAX octets"
            )]
            let (needed, found) = FIRST_WORD_OCTETS
                .checked_add(SSRC_OCTETS)
                .and_then(|octets| octets.checked_add(octets_of(count)))
                .zip(FIRST_WORD_OCTETS.checked_add(body.len()))
                .expect("the octets of a receiver report should fit a usize");
            return Err(Error::TruncatedReceiverReport { needed, found });
        };
        let profile_specific_extensions = ProfileSpecificExtensions::try_from(reader.rest())
            .map_err(Error::InvalidProfileSpecificExtensionsLength)?;

        Ok(Self {
            ssrc: SsrcIdentifier::from(ssrc),
            reception_report_blocks,
            profile_specific_extensions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtcp::Count;
    use crate::rtcp::reception_report_block::{BlockFields, blocks};

    extern crate alloc;
    use alloc::vec;

    const AIORTC_0000: &[u8] = include_bytes!("../../../../fixtures/aiortc/rtcp/0000.bin");
    const AIORTC_0001: &[u8] = include_bytes!("../../../../fixtures/aiortc/rtcp/0001.bin");
    const AIORTC_0006: &[u8] = include_bytes!("../../../../fixtures/aiortc/rtcp/0006.bin");
    const PION_0014: &[u8] = include_bytes!("../../../../fixtures/pion/rtcp/0014.bin");
    const WEBRTC_RS_0001: &[u8] = include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0001.bin");

    /// The receiver report of the sender `ssrc` with the blocks of `fields`
    /// and the profile-specific extensions `extensions`.
    fn report<'a>(ssrc: u32, fields: &[BlockFields], extensions: &'a [u8]) -> ReceiverReport<'a> {
        ReceiverReport::new(
            SsrcIdentifier::from(ssrc),
            blocks(fields),
            ProfileSpecificExtensions::try_from(extensions).unwrap(),
        )
        .unwrap()
    }

    /// The RTCP packet at the start of `input`.
    fn first_packet(input: &[u8]) -> Packet<'_> {
        let (packet, _) = Packet::decode_prefix(input).unwrap();
        packet
    }

    /// The receiver report that the RTCP packet at the start of `input` is.
    fn first_receiver_report(input: &[u8]) -> Result<ReceiverReport<'_>, Error> {
        ReceiverReport::try_from(first_packet(input))
    }

    /// What aiortc read of 0003 in the README of `fixtures/aiortc`: 31
    /// blocks.
    const AIORTC_0003_BLOCKS: [BlockFields; 31] = [
        (0x01000000, 0, -15, 0x00020000, 0, 0x00000000, 0x00000000),
        (0x01000001, 1, -14, 0x00020001, 10, 0x00000100, 0x00010000),
        (0x01000002, 2, -13, 0x00020002, 20, 0x00000200, 0x00020000),
        (0x01000003, 3, -12, 0x00020003, 30, 0x00000300, 0x00030000),
        (0x01000004, 4, -11, 0x00020004, 40, 0x00000400, 0x00040000),
        (0x01000005, 5, -10, 0x00020005, 50, 0x00000500, 0x00050000),
        (0x01000006, 6, -9, 0x00020006, 60, 0x00000600, 0x00060000),
        (0x01000007, 7, -8, 0x00020007, 70, 0x00000700, 0x00070000),
        (0x01000008, 8, -7, 0x00020008, 80, 0x00000800, 0x00080000),
        (0x01000009, 9, -6, 0x00020009, 90, 0x00000900, 0x00090000),
        (0x0100000a, 10, -5, 0x0002000a, 100, 0x00000a00, 0x000a0000),
        (0x0100000b, 11, -4, 0x0002000b, 110, 0x00000b00, 0x000b0000),
        (0x0100000c, 12, -3, 0x0002000c, 120, 0x00000c00, 0x000c0000),
        (0x0100000d, 13, -2, 0x0002000d, 130, 0x00000d00, 0x000d0000),
        (0x0100000e, 14, -1, 0x0002000e, 140, 0x00000e00, 0x000e0000),
        (0x0100000f, 15, 0, 0x0002000f, 150, 0x00000f00, 0x000f0000),
        (0x01000010, 16, 1, 0x00020010, 160, 0x00001000, 0x00100000),
        (0x01000011, 17, 2, 0x00020011, 170, 0x00001100, 0x00110000),
        (0x01000012, 18, 3, 0x00020012, 180, 0x00001200, 0x00120000),
        (0x01000013, 19, 4, 0x00020013, 190, 0x00001300, 0x00130000),
        (0x01000014, 20, 5, 0x00020014, 200, 0x00001400, 0x00140000),
        (0x01000015, 21, 6, 0x00020015, 210, 0x00001500, 0x00150000),
        (0x01000016, 22, 7, 0x00020016, 220, 0x00001600, 0x00160000),
        (0x01000017, 23, 8, 0x00020017, 230, 0x00001700, 0x00170000),
        (0x01000018, 24, 9, 0x00020018, 240, 0x00001800, 0x00180000),
        (0x01000019, 25, 10, 0x00020019, 250, 0x00001900, 0x00190000),
        (0x0100001a, 26, 11, 0x0002001a, 260, 0x00001a00, 0x001a0000),
        (0x0100001b, 27, 12, 0x0002001b, 270, 0x00001b00, 0x001b0000),
        (0x0100001c, 28, 13, 0x0002001c, 280, 0x00001c00, 0x001c0000),
        (0x0100001d, 29, 14, 0x0002001d, 290, 0x00001d00, 0x001d0000),
        (0x0100001e, 30, 15, 0x0002001e, 300, 0x00001e00, 0x001e0000),
    ];

    /// What aiortc read of 0006 in the README of `fixtures/aiortc`: 31
    /// blocks, of negative cumulative numbers of packets lost among them.
    /// Pion wrote the same octets, `fixtures/pion/rtcp/0005.bin`.
    const AIORTC_0006_BLOCKS: [BlockFields; 31] = [
        (0x02000000, 0, -15000, 0x00050000, 0, 0x00000000, 0x00000000),
        (0x02000001, 8, -14000, 0x00050001, 1, 0x00010000, 0x00000001),
        (
            0x02000002, 16, -13000, 0x00050002, 2, 0x00020000, 0x00000002,
        ),
        (
            0x02000003, 24, -12000, 0x00050003, 3, 0x00030000, 0x00000003,
        ),
        (
            0x02000004, 32, -11000, 0x00050004, 4, 0x00040000, 0x00000004,
        ),
        (
            0x02000005, 40, -10000, 0x00050005, 5, 0x00050000, 0x00000005,
        ),
        (0x02000006, 48, -9000, 0x00050006, 6, 0x00060000, 0x00000006),
        (0x02000007, 56, -8000, 0x00050007, 7, 0x00070000, 0x00000007),
        (0x02000008, 64, -7000, 0x00050008, 8, 0x00080000, 0x00000008),
        (0x02000009, 72, -6000, 0x00050009, 9, 0x00090000, 0x00000009),
        (
            0x0200000a, 80, -5000, 0x0005000a, 10, 0x000a0000, 0x0000000a,
        ),
        (
            0x0200000b, 88, -4000, 0x0005000b, 11, 0x000b0000, 0x0000000b,
        ),
        (
            0x0200000c, 96, -3000, 0x0005000c, 12, 0x000c0000, 0x0000000c,
        ),
        (
            0x0200000d, 104, -2000, 0x0005000d, 13, 0x000d0000, 0x0000000d,
        ),
        (
            0x0200000e, 112, -1000, 0x0005000e, 14, 0x000e0000, 0x0000000e,
        ),
        (0x0200000f, 120, 0, 0x0005000f, 15, 0x000f0000, 0x0000000f),
        (
            0x02000010, 128, 1000, 0x00050010, 16, 0x00100000, 0x00000010,
        ),
        (
            0x02000011, 136, 2000, 0x00050011, 17, 0x00110000, 0x00000011,
        ),
        (
            0x02000012, 144, 3000, 0x00050012, 18, 0x00120000, 0x00000012,
        ),
        (
            0x02000013, 152, 4000, 0x00050013, 19, 0x00130000, 0x00000013,
        ),
        (
            0x02000014, 160, 5000, 0x00050014, 20, 0x00140000, 0x00000014,
        ),
        (
            0x02000015, 168, 6000, 0x00050015, 21, 0x00150000, 0x00000015,
        ),
        (
            0x02000016, 176, 7000, 0x00050016, 22, 0x00160000, 0x00000016,
        ),
        (
            0x02000017, 184, 8000, 0x00050017, 23, 0x00170000, 0x00000017,
        ),
        (
            0x02000018, 192, 9000, 0x00050018, 24, 0x00180000, 0x00000018,
        ),
        (
            0x02000019, 200, 10000, 0x00050019, 25, 0x00190000, 0x00000019,
        ),
        (
            0x0200001a, 208, 11000, 0x0005001a, 26, 0x001a0000, 0x0000001a,
        ),
        (
            0x0200001b, 216, 12000, 0x0005001b, 27, 0x001b0000, 0x0000001b,
        ),
        (
            0x0200001c, 224, 13000, 0x0005001c, 28, 0x001c0000, 0x0000001c,
        ),
        (
            0x0200001d, 232, 14000, 0x0005001d, 29, 0x001d0000, 0x0000001d,
        ),
        (
            0x0200001e, 240, 15000, 0x0005001e, 30, 0x001e0000, 0x0000001e,
        ),
    ];

    /// The README of `fixtures/aiortc` gives what aiortc read of the receiver
    /// report at the start of each file, its SSRC identifier and its blocks
    /// (tcpdump read the same SSRC identifiers and numbers of blocks), and
    /// says that aiortc writes no profile-specific extensions. With each is
    /// the number of octets of the receiver report: the octets of the file
    /// that the source description and the goodbye after it leave, whose
    /// lengths tcpdump read in that README (`sdes 20`, `bye 8`); 0003 and
    /// 0006 are the receiver report alone.
    fn aiortc_receiver_reports()
    -> [(&'static str, &'static [u8], usize, ReceiverReport<'static>); 4] {
        [
            (
                "0001",
                AIORTC_0001,
                32,
                report(
                    0x0a0b_0c0d,
                    &[(
                        0x12345678, 0, -8388608, 0x00010064, 7, 0xb80d97d9, 0x00010000,
                    )],
                    &[],
                ),
            ),
            (
                "0002",
                include_bytes!("../../../../fixtures/aiortc/rtcp/0002.bin"),
                8,
                report(0x0a0b_0c0d, &[], &[]),
            ),
            (
                "0003",
                include_bytes!("../../../../fixtures/aiortc/rtcp/0003.bin"),
                752,
                report(0x0a0b_0c0d, &AIORTC_0003_BLOCKS, &[]),
            ),
            (
                "0006",
                AIORTC_0006,
                752,
                report(0x0a0b_0c0d, &AIORTC_0006_BLOCKS, &[]),
            ),
        ]
    }

    #[test]
    fn receiver_reports_that_aiortc_wrote_read_as_aiortc_read_them() {
        for (label, input, _, expected) in aiortc_receiver_reports() {
            assert_eq!(first_receiver_report(input), Ok(expected), "{label}");
        }
    }

    /// The README of `fixtures/webrtc-rs` gives the SSRC identifier and the
    /// number of blocks (none) that webrtc-rs read of each receiver report,
    /// and its program writes empty profile-specific extensions. An empty
    /// receiver report is its first word and the SSRC identifier: 8 octets.
    const WEBRTC_RS_EMPTY_RECEIVER_REPORTS: [(&str, &[u8]); 3] = [
        (
            "0000",
            include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0000.bin"),
        ),
        ("0001", WEBRTC_RS_0001),
        (
            "0002",
            include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0002.bin"),
        ),
    ];

    #[test]
    fn empty_receiver_reports_that_webrtc_rs_wrote_read_as_webrtc_rs_read_them() {
        for (label, input) in WEBRTC_RS_EMPTY_RECEIVER_REPORTS {
            assert_eq!(
                first_receiver_report(input),
                Ok(report(0x0a0b_0c0d, &[], &[])),
                "{label}"
            );
        }
    }

    /// The README of `fixtures/pion` gives what Pion read of 0014: one block,
    /// whose cumulative number of packets lost it prints as the 24 unsigned
    /// bits 16777214, -2, and 12 octets of profile-specific extensions. The
    /// file is the receiver report alone.
    fn pion_0014() -> ReceiverReport<'static> {
        report(
            0x0a0b_0c0d,
            &[(
                0x1234_5678,
                64,
                -2,
                0x0001_0203,
                99,
                0x0da0_0123,
                0x0001_0000,
            )],
            &[
                0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb,
            ],
        )
    }

    #[test]
    fn a_receiver_report_that_pion_wrote_with_profile_specific_extensions_reads_as_pion_read_it() {
        assert_eq!(first_receiver_report(PION_0014), Ok(pion_0014()));
    }

    /// Checks that `report`, which `label` names, is written into a buffer of
    /// its encoded length as the first `length` octets of `input`.
    fn assert_writes(label: &str, input: &[u8], length: usize, report: ReceiverReport<'_>) {
        let mut buffer = vec![0; report.encoded_len()];
        report.encode(&mut buffer).unwrap();
        assert_eq!(buffer, input.get(..length).unwrap(), "{label}");
    }

    #[test]
    fn receiver_reports_as_aiortc_read_them_are_written_as_the_octets_aiortc_wrote() {
        for (label, input, length, report) in aiortc_receiver_reports() {
            assert_writes(label, input, length, report);
        }
    }

    #[test]
    fn empty_receiver_reports_as_webrtc_rs_read_them_are_written_as_the_octets_webrtc_rs_wrote() {
        for (label, input) in WEBRTC_RS_EMPTY_RECEIVER_REPORTS {
            assert_writes(label, input, 8, report(0x0a0b_0c0d, &[], &[]));
        }
    }

    #[test]
    fn a_receiver_report_with_profile_specific_extensions_as_pion_read_it_is_written_as_the_octets_pion_wrote()
     {
        assert_writes("0014", PION_0014, PION_0014.len(), pion_0014());
    }

    /// The receiver report of 0001 of `fixtures/aiortc` takes 32 octets.
    #[test]
    fn a_buffer_shorter_than_the_receiver_report_is_too_small_and_left_as_it_was() {
        let report = first_receiver_report(AIORTC_0001).unwrap();
        for buffer_length in 0..32 {
            let mut buffer = vec![0xee; buffer_length];
            assert_eq!(
                (report.encode(&mut buffer), buffer),
                (Err(BufferTooSmall), vec![0xee; buffer_length]),
                "{buffer_length}"
            );
        }
    }

    /// The receiver report of 0001 of `fixtures/aiortc` takes 32 octets.
    #[test]
    fn a_buffer_as_long_as_the_receiver_report_or_longer_gets_the_report_at_its_start_and_the_rest_as_it_was()
     {
        let report = first_receiver_report(AIORTC_0001).unwrap();
        for buffer_length in [32, 33, 1500] {
            let mut buffer = vec![0xee; buffer_length];
            let result = report.encode(&mut buffer);
            let after = vec![0xee; buffer_length.checked_sub(32).unwrap()];
            assert_eq!(
                (result, buffer),
                (
                    Ok(()),
                    [AIORTC_0001.get(..32).unwrap(), after.as_slice()].concat()
                ),
                "{buffer_length}"
            );
        }
    }

    /// The values that the getters of a receiver report read return build
    /// the same report.
    #[test]
    fn the_parts_of_a_receiver_report_read_build_the_same_report() {
        for input in [AIORTC_0006, PION_0014] {
            let read = first_receiver_report(input).unwrap();
            assert_eq!(
                ReceiverReport::new(
                    read.ssrc(),
                    *read.reception_report_blocks(),
                    read.profile_specific_extensions()
                ),
                Ok(read)
            );
        }
    }

    /// 0000 of `fixtures/aiortc` starts with a sender report.
    #[test]
    fn a_packet_of_another_packet_type_is_not_a_receiver_report() {
        assert_eq!(
            first_receiver_report(AIORTC_0000),
            Err(Error::UnexpectedPacketType(PacketType::SENDER_REPORT))
        );
    }

    /// The receiver report at the start of 0001 of `fixtures/aiortc` has a
    /// body of 28 octets: the SSRC identifier and one block.
    #[test]
    fn a_body_that_ends_before_the_ssrc_identifier_and_the_blocks_that_the_count_gives_is_a_truncated_receiver_report()
     {
        let body = first_packet(AIORTC_0001).body().as_bytes();
        let packet = |count: u8, body| {
            Packet::new(
                PacketType::RECEIVER_REPORT,
                Count::try_from(count).unwrap(),
                body,
            )
            .unwrap()
        };
        assert_eq!(
            (
                ReceiverReport::try_from(packet(0, &[])),
                ReceiverReport::try_from(packet(2, body))
            ),
            (
                Err(Error::TruncatedReceiverReport {
                    needed: 8,
                    found: 4
                }),
                Err(Error::TruncatedReceiverReport {
                    needed: 56,
                    found: 32
                })
            )
        );
    }

    /// The goodbye after the receiver report of 0001 of `fixtures/webrtc-rs`
    /// has a body of 27 octets and one octet of padding, which webrtc-rs
    /// writes against RFC 3550 §6.4.1; here it is given the packet type of a
    /// receiver report and the count 0, so that 23 octets follow the SSRC
    /// identifier.
    #[test]
    fn deviation_padding_of_a_number_of_octets_not_a_multiple_of_four_leaves_profile_specific_extensions_that_are_not_whole_words()
     {
        let mut octets = WEBRTC_RS_0001.get(8..).unwrap().to_vec();
        octets.get_mut(..2).unwrap().copy_from_slice(&[0xa0, 201]);
        assert_eq!(
            first_receiver_report(&octets),
            Err(Error::InvalidProfileSpecificExtensionsLength(
                ProfileSpecificExtensions::try_from([0; 23].as_slice()).unwrap_err()
            ))
        );
    }

    /// With 31 blocks, the SSRC identifier and the blocks take 748 octets of
    /// the 262140 that the length field counts after the first word.
    #[test]
    fn a_receiver_report_is_built_only_when_its_parts_fit_the_words_that_the_length_field_counts() {
        let extensions = vec![0; 261_396];
        let build = |length: usize| {
            ReceiverReport::new(
                SsrcIdentifier::from(0),
                blocks(&AIORTC_0003_BLOCKS),
                ProfileSpecificExtensions::try_from(extensions.get(..length).unwrap()).unwrap(),
            )
            .map(|report| report.profile_specific_extensions().as_bytes().len())
            .map_err(InvalidBodyLength::get)
        };
        assert_eq!(
            (build(261_392), build(261_396)),
            (Ok(261_392), Err(262_144))
        );
    }
}
