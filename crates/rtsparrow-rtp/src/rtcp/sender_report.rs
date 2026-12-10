//! The sender report and its sender information.

use super::packet::{FIRST_WORD_OCTETS, check_body_length, write_first_word};
use super::reception_report_block::octets_of;
use super::{
    Error, InvalidBodyLength, Packet, PacketType, ProfileSpecificExtensions, ReceptionReportBlocks,
};
use crate::codec::{Reader, Writer};
use crate::{BufferTooSmall, NtpTimestamp, SsrcIdentifier, rtp};

/// The number of octets of the SSRC identifier of the sender of a report.
pub(super) const SSRC_OCTETS: usize = 4;

/// The number of octets of the sender information.
const SENDER_INFORMATION_OCTETS: usize = 20;

/// The time at which a sender report was sent, and a summary of the data
/// transmissions of its sender.
///
/// sender information, RFC 3550 §6.4.1
///
/// Every combination of field values is a sender information.
#[doc(alias = "sender info")]
#[expect(
    clippy::exhaustive_structs,
    reason = "the sender information gains fields only with a new version of RTP"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderInformation {
    /// The wallclock time when the report was sent. A sender may give a
    /// relative NTP timestamp instead, or zero if it has no notion of
    /// wallclock or elapsed time.
    pub ntp_timestamp: NtpTimestamp,
    /// The same time as the NTP timestamp, in the units and with the random
    /// offset of the RTP timestamps in the data packets of the sender.
    pub rtp_timestamp: rtp::Timestamp,
    /// The total number of RTP data packets that the sender has transmitted.
    pub senders_packet_count: SendersPacketCount,
    /// The total number of payload octets that the sender has transmitted in
    /// RTP data packets.
    pub senders_octet_count: SendersOctetCount,
}

impl SenderInformation {
    /// Reads a sender information, or returns `None` if fewer octets are left
    /// than it takes.
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let integer_part = reader.read_u32()?;
        let fractional_part = reader.read_u32()?;
        let rtp_timestamp = reader.read_u32()?;
        let senders_packet_count = reader.read_u32()?;
        let senders_octet_count = reader.read_u32()?;
        Some(Self {
            ntp_timestamp: NtpTimestamp::from_parts(integer_part, fractional_part),
            rtp_timestamp: rtp::Timestamp::from(rtp_timestamp),
            senders_packet_count: SendersPacketCount::from(senders_packet_count),
            senders_octet_count: SendersOctetCount::from(senders_octet_count),
        })
    }

    /// Writes the sender information.
    fn write(&self, writer: &mut Writer<'_>) {
        writer.write_u32(self.ntp_timestamp.integer_part());
        writer.write_u32(self.ntp_timestamp.fractional_part());
        writer.write_u32(self.rtp_timestamp.get());
        writer.write_u32(self.senders_packet_count.get());
        writer.write_u32(self.senders_octet_count.get());
    }
}

/// The total number of RTP data packets that a sender has transmitted since
/// starting transmission, up until it generated a sender report.
///
/// sender's packet count, RFC 3550 §6.4.1
///
/// The count should be reset if the sender changes its SSRC identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendersPacketCount(u32);

impl SendersPacketCount {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for SendersPacketCount {
    /// The sender's packet count whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// The total number of payload octets, not including header or padding, that
/// a sender has transmitted in RTP data packets since starting transmission,
/// up until it generated a sender report.
///
/// sender's octet count, RFC 3550 §6.4.1
///
/// The count should be reset if the sender changes its SSRC identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendersOctetCount(u32);

impl SendersOctetCount {
    /// The 32 bits.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for SendersOctetCount {
    /// The sender's octet count whose 32 bits are `bits`.
    fn from(bits: u32) -> Self {
        Self(bits)
    }
}

/// A summary of the data transmissions of the reporting participant, and the
/// reception quality of the sources it has heard.
///
/// sender report, RFC 3550 §6.4.1
///
/// It holds the SSRC identifier of its sender, its sender information, its
/// reception report blocks and its profile-specific extensions. These fields
/// determine the packet type, the reception report count and the unpadded
/// packet length. Conversion discards any padding in the original packet.
#[doc(alias = "SR")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderReport<'a> {
    ssrc: SsrcIdentifier,
    sender_information: SenderInformation,
    reception_report_blocks: ReceptionReportBlocks,
    profile_specific_extensions: ProfileSpecificExtensions<'a>,
}

impl<'a> SenderReport<'a> {
    /// The sender report of the sender `ssrc`, with `sender_information`,
    /// `reception_report_blocks` and `profile_specific_extensions`, or an
    /// error if they do not fit one RTCP packet.
    ///
    /// # Errors
    ///
    /// [`InvalidBodyLength`] if the SSRC identifier, the sender information,
    /// the reception report blocks and the profile-specific extensions take
    /// more than 65535 32-bit words, the most the length field counts after
    /// the first word.
    pub fn new(
        ssrc: SsrcIdentifier,
        sender_information: SenderInformation,
        reception_report_blocks: ReceptionReportBlocks,
        profile_specific_extensions: ProfileSpecificExtensions<'a>,
    ) -> Result<Self, InvalidBodyLength> {
        let report = Self {
            ssrc,
            sender_information,
            reception_report_blocks,
            profile_specific_extensions,
        };
        check_body_length(report.body_length())?;
        Ok(report)
    }

    /// The SSRC identifier of the sender of the report.
    #[doc(alias = "SSRC of sender")]
    pub fn ssrc(&self) -> SsrcIdentifier {
        self.ssrc
    }

    /// The time at which the report was sent, and a summary of the data
    /// transmissions of its sender.
    #[doc(alias = "sender info")]
    pub fn sender_information(&self) -> SenderInformation {
        self.sender_information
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

    /// The number of octets that [`SenderReport::encode`] writes.
    pub fn encoded_len(&self) -> usize {
        #[expect(
            clippy::expect_used,
            clippy::missing_panics_doc,
            reason = "a SenderReport keeps a body of at most as many 32-bit words as the 16-bit \
                      length field counts: new checks it with check_body_length, and TryFrom \
                      takes the body of a Packet, which its length field counts"
        )]
        let encoded_len = FIRST_WORD_OCTETS
            .checked_add(self.body_length())
            .expect("the octets of a sender report should fit a usize");
        encoded_len
    }

    /// Writes the report as one RTCP packet with no padding into the first
    /// [`SenderReport::encoded_len`] octets of `buffer`, and leaves the octets after
    /// them as they were.
    ///
    /// The packet type is [`PacketType::SENDER_REPORT`], the reception report
    /// count is the number of the reception report blocks, and the length
    /// field counts the 32-bit words of the packet, minus one.
    ///
    /// # Errors
    ///
    /// [`BufferTooSmall`] if `buffer` is shorter than
    /// [`SenderReport::encoded_len`]. Nothing is then written into `buffer`.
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
            PacketType::SENDER_REPORT,
            encoded_len,
        );
        writer.write_u32(self.ssrc.get());
        self.sender_information.write(&mut writer);
        self.reception_report_blocks.write(&mut writer);
        writer.write_slice(self.profile_specific_extensions.as_bytes());
        Ok(())
    }

    /// The number of octets of the body: the SSRC identifier of the sender,
    /// the sender information, the reception report blocks and the
    /// profile-specific extensions.
    fn body_length(&self) -> usize {
        #[expect(
            clippy::expect_used,
            reason = "the sender information and the reception report blocks take few octets, \
                      and the profile-specific extensions are a slice, of at most isize::MAX \
                      octets"
        )]
        let body_length = SSRC_OCTETS
            .checked_add(SENDER_INFORMATION_OCTETS)
            .and_then(|octets| octets.checked_add(self.reception_report_blocks.encoded_len()))
            .and_then(|octets| {
                octets.checked_add(self.profile_specific_extensions.as_bytes().len())
            })
            .expect("the octets of the body of a sender report should fit a usize");
        body_length
    }
}

impl<'a> TryFrom<Packet<'a>> for SenderReport<'a> {
    type Error = Error;

    /// The sender report that `packet` is, or an error if it is not one.
    ///
    /// The profile-specific extensions borrow the body of `packet`. The
    /// padding of `packet` is not kept.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedPacketType`] if the packet type is not
    /// [`PacketType::SENDER_REPORT`]; [`Error::TruncatedSenderReport`] if the
    /// body ends before the SSRC identifier, the sender information and the
    /// reception report blocks that the count gives;
    /// [`Error::InvalidProfileSpecificExtensionsLength`] if the octets after
    /// them are not whole 32-bit words.
    fn try_from(packet: Packet<'a>) -> Result<Self, Self::Error> {
        let packet_type = packet.packet_type();
        if packet_type != PacketType::SENDER_REPORT {
            return Err(Error::UnexpectedPacketType(packet_type));
        }
        let count = packet.count();
        let body = packet.body().as_bytes();

        // Why not a reader of the whole packet: the body starts one 32-bit
        // word after the first octet of the packet, so its 32-bit fields stay
        // aligned.
        let mut reader = Reader::new(body);
        let mut ssrc_information_and_blocks = || {
            Some((
                reader.read_u32()?,
                SenderInformation::read(&mut reader)?,
                ReceptionReportBlocks::read(&mut reader, count)?,
            ))
        };
        let Some((ssrc, sender_information, reception_report_blocks)) =
            ssrc_information_and_blocks()
        else {
            #[expect(
                clippy::expect_used,
                reason = "the sender information and the blocks that a Count gives take few \
                          octets, and the body is a slice, of at most isize::MAX octets"
            )]
            let (needed, found) = FIRST_WORD_OCTETS
                .checked_add(SSRC_OCTETS)
                .and_then(|octets| octets.checked_add(SENDER_INFORMATION_OCTETS))
                .and_then(|octets| octets.checked_add(octets_of(count)))
                .zip(FIRST_WORD_OCTETS.checked_add(body.len()))
                .expect("the octets of a sender report should fit a usize");
            return Err(Error::TruncatedSenderReport { needed, found });
        };
        let profile_specific_extensions = ProfileSpecificExtensions::try_from(reader.rest())
            .map_err(Error::InvalidProfileSpecificExtensionsLength)?;

        Ok(Self {
            ssrc: SsrcIdentifier::from(ssrc),
            sender_information,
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
    use alloc::vec::Vec;

    const AIORTC_0000: &[u8] = include_bytes!("../../../../fixtures/aiortc/rtcp/0000.bin");
    const AIORTC_0005: &[u8] = include_bytes!("../../../../fixtures/aiortc/rtcp/0005.bin");
    const WEBRTC_RS_0001: &[u8] = include_bytes!("../../../../fixtures/webrtc-rs/rtcp/0001.bin");

    /// The sender information of the NTP timestamp `ntp_timestamp`, the RTP
    /// timestamp `rtp_timestamp`, and the sender's packet and octet counts.
    fn information(
        ntp_timestamp: NtpTimestamp,
        rtp_timestamp: u32,
        packets: u32,
        octets: u32,
    ) -> SenderInformation {
        SenderInformation {
            ntp_timestamp,
            rtp_timestamp: rtp::Timestamp::from(rtp_timestamp),
            senders_packet_count: SendersPacketCount::from(packets),
            senders_octet_count: SendersOctetCount::from(octets),
        }
    }

    /// The sender report of the sender `ssrc` with `information`, the blocks
    /// of `fields` and the profile-specific extensions `extensions`.
    fn report<'a>(
        ssrc: u32,
        information: SenderInformation,
        fields: &[BlockFields],
        extensions: &'a [u8],
    ) -> SenderReport<'a> {
        SenderReport::new(
            SsrcIdentifier::from(ssrc),
            information,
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

    /// The sender report that the RTCP packet at the start of `input` is.
    fn first_sender_report(input: &[u8]) -> Result<SenderReport<'_>, Error> {
        SenderReport::try_from(first_packet(input))
    }

    /// The RTCP packet of a sender report with the count `count` and the body
    /// `body`.
    fn sender_report_packet(count: u8, body: &[u8]) -> Packet<'_> {
        Packet::new(
            PacketType::SENDER_REPORT,
            Count::try_from(count).unwrap(),
            body,
        )
        .unwrap()
    }

    /// What aiortc read of 0005 in the README of `fixtures/aiortc`. Pion
    /// wrote the same octets, `fixtures/pion/rtcp/0004.bin`.
    fn aiortc_0005(extensions: &[u8]) -> SenderReport<'_> {
        report(
            0x1234_5678,
            information(
                NtpTimestamp::from(0xeeb8_0da0_0123_4567),
                0x8000_0001,
                4_294_967_295,
                16_909_060,
            ),
            &[
                (
                    0x0a0b_0c0d,
                    128,
                    -1,
                    0x0003_0005,
                    42,
                    0x0da0_0123,
                    0x0002_8000,
                ),
                (0x8765_4321, 0, -8_388_608, 0, 4_294_967_295, 0, 0),
                (
                    0x1111_1111,
                    255,
                    8_388_607,
                    0xffff_ffff,
                    0,
                    0xffff_ffff,
                    0xffff_ffff,
                ),
            ],
            extensions,
        )
    }

    /// The README of `fixtures/aiortc` gives what aiortc read of the sender
    /// report at the start of each file, its SSRC identifier, its sender info
    /// and its blocks, and says that aiortc writes no profile-specific
    /// extensions. With each is the number of octets of the sender report:
    /// the octets of the file that the source description and the goodbye
    /// after it leave, whose lengths tcpdump read in that README (`sdes 28`,
    /// `bye 8`); 0005 is the sender report alone.
    fn aiortc_sender_reports() -> [(&'static str, &'static [u8], usize, SenderReport<'static>); 2] {
        [
            (
                "0000",
                AIORTC_0000,
                76,
                report(
                    0x1234_5678,
                    information(
                        NtpTimestamp::from(0xeeb8_0d97_d999_9999),
                        0xe629_4f9d,
                        41,
                        41_984,
                    ),
                    &[
                        (
                            0x0a0b_0c0d,
                            25,
                            -3,
                            0x0001_ffff,
                            1234,
                            0x0d97_d999,
                            0x0001_8000,
                        ),
                        (0x8765_4321, 255, 8_388_607, 0xffff_ffff, 0, 0, 0),
                    ],
                    &[],
                ),
            ),
            ("0005", AIORTC_0005, 100, aiortc_0005(&[])),
        ]
    }

    #[test]
    fn sender_reports_that_aiortc_wrote_read_as_aiortc_read_them() {
        for (label, input, _, expected) in aiortc_sender_reports() {
            assert_eq!(first_sender_report(input), Ok(expected), "{label}");
        }
    }

    /// The README of `fixtures/ffmpeg` gives what aiortc and tcpdump read of
    /// the sender report at the start of each file, which has no block, and
    /// the two parts of its NTP timestamp, split with Python. A sender report
    /// with no block is its first word, the SSRC identifier and the sender
    /// information: 28 octets.
    fn ffmpeg_sender_reports() -> [(&'static str, &'static [u8], SenderInformation); 4] {
        [
            (
                "0000",
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0000.bin"),
                information(
                    NtpTimestamp::from_parts(4_005_039_506, 3_637_837_299),
                    0xe628_b345,
                    0,
                    0,
                ),
            ),
            (
                "0001",
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0001.bin"),
                information(
                    NtpTimestamp::from_parts(4_005_039_511, 3_650_722_201),
                    0xe629_4f9d,
                    41,
                    41_984,
                ),
            ),
            (
                "0002",
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0002.bin"),
                information(
                    NtpTimestamp::from_parts(4_005_039_516, 4_166_118_277),
                    0xe629_ef9d,
                    83,
                    84_992,
                ),
            ),
            (
                "0003",
                include_bytes!("../../../../fixtures/ffmpeg/rtcp/0003.bin"),
                information(
                    NtpTimestamp::from_parts(4_005_039_518, 2_173_253_451),
                    0xe62a_1f9d,
                    94,
                    96_000,
                ),
            ),
        ]
    }

    #[test]
    fn sender_reports_that_ffmpeg_sent_read_as_aiortc_and_tcpdump_read_them() {
        for (label, input, information) in ffmpeg_sender_reports() {
            assert_eq!(
                first_sender_report(input),
                Ok(report(0x1234_5678, information, &[], &[])),
                "{label}"
            );
        }
    }

    /// The octets that `report` writes into a buffer of its encoded length.
    fn written(report: SenderReport<'_>) -> Vec<u8> {
        let mut buffer = vec![0; report.encoded_len()];
        report.encode(&mut buffer).unwrap();
        buffer
    }

    /// Checks that `report`, which `label` names, is written as the first
    /// `length` octets of `input`.
    fn assert_writes(label: &str, input: &[u8], length: usize, report: SenderReport<'_>) {
        assert_eq!(written(report), input.get(..length).unwrap(), "{label}");
    }

    #[test]
    fn sender_reports_as_aiortc_read_them_are_written_as_the_octets_aiortc_wrote() {
        for (label, input, length, report) in aiortc_sender_reports() {
            assert_writes(label, input, length, report);
        }
    }

    #[test]
    fn sender_reports_as_aiortc_and_tcpdump_read_them_are_written_as_the_octets_ffmpeg_sent() {
        for (label, input, information) in ffmpeg_sender_reports() {
            assert_writes(label, input, 28, report(0x1234_5678, information, &[], &[]));
        }
    }

    /// No writer in `fixtures/` writes a sender report with profile-specific
    /// extensions that an independent reader reads, so here the octets are
    /// built by hand: 0005 of `fixtures/aiortc` with the extensions after its
    /// blocks, and its length field 24 raised by their two 32-bit words.
    #[test]
    fn a_sender_report_with_profile_specific_extensions_is_written_with_them_after_the_blocks() {
        let extensions = [0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7];
        let mut expected = [AIORTC_0005, extensions.as_slice()].concat();
        *expected.get_mut(3).unwrap() = 26;
        assert_eq!(written(aiortc_0005(&extensions)), expected);
    }

    /// The sender report of 0000 of `fixtures/aiortc` takes 76 octets.
    #[test]
    fn a_buffer_shorter_than_the_sender_report_is_too_small_and_left_as_it_was() {
        let report = first_sender_report(AIORTC_0000).unwrap();
        for buffer_length in 0..76 {
            let mut buffer = vec![0xee; buffer_length];
            assert_eq!(
                (report.encode(&mut buffer), buffer),
                (Err(BufferTooSmall), vec![0xee; buffer_length]),
                "{buffer_length}"
            );
        }
    }

    /// The sender report of 0000 of `fixtures/aiortc` takes 76 octets.
    #[test]
    fn a_buffer_as_long_as_the_sender_report_or_longer_gets_the_report_at_its_start_and_the_rest_as_it_was()
     {
        let report = first_sender_report(AIORTC_0000).unwrap();
        for buffer_length in [76, 77, 1500] {
            let mut buffer = vec![0xee; buffer_length];
            let result = report.encode(&mut buffer);
            let after = vec![0xee; buffer_length.checked_sub(76).unwrap()];
            assert_eq!(
                (result, buffer),
                (
                    Ok(()),
                    [AIORTC_0000.get(..76).unwrap(), after.as_slice()].concat()
                ),
                "{buffer_length}"
            );
        }
    }

    /// No writer in `fixtures/` writes a sender report with profile-specific
    /// extensions that an independent reader reads, so here the octets after
    /// the blocks of 0005 of `fixtures/aiortc` are added to its body.
    #[test]
    fn the_whole_words_after_the_blocks_of_a_sender_report_are_its_profile_specific_extensions() {
        let extensions = [0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7];
        let mut body = first_packet(AIORTC_0005).body().as_bytes().to_vec();
        body.extend_from_slice(&extensions);
        assert_eq!(
            SenderReport::try_from(sender_report_packet(3, &body)),
            Ok(aiortc_0005(&extensions))
        );
    }

    /// The values that the getters of a sender report read return build the
    /// same report.
    #[test]
    fn the_parts_of_a_sender_report_read_build_the_same_report() {
        let mut body = first_packet(AIORTC_0005).body().as_bytes().to_vec();
        body.extend_from_slice(&[0xe0; 8]);
        let reads = [
            first_sender_report(AIORTC_0005).unwrap(),
            SenderReport::try_from(sender_report_packet(3, &body)).unwrap(),
        ];
        for read in reads {
            assert_eq!(
                SenderReport::new(
                    read.ssrc(),
                    read.sender_information(),
                    *read.reception_report_blocks(),
                    read.profile_specific_extensions()
                ),
                Ok(read)
            );
        }
    }

    /// 0001 of `fixtures/aiortc` starts with a receiver report, and a source
    /// description follows the sender report at the start of 0000.
    #[test]
    fn a_packet_of_another_packet_type_is_not_a_sender_report() {
        let (_, after_sender_report) = Packet::decode_prefix(AIORTC_0000).unwrap();
        assert_eq!(
            (
                first_sender_report(include_bytes!("../../../../fixtures/aiortc/rtcp/0001.bin")),
                first_sender_report(after_sender_report)
            ),
            (
                Err(Error::UnexpectedPacketType(PacketType::RECEIVER_REPORT)),
                Err(Error::UnexpectedPacketType(PacketType::SOURCE_DESCRIPTION))
            )
        );
    }

    /// The sender report at the start of 0000 of `fixtures/aiortc` has a body
    /// of 72 octets: the SSRC identifier, the sender information and two
    /// blocks.
    #[test]
    fn a_body_that_ends_before_the_ssrc_identifier_the_sender_information_and_the_blocks_that_the_count_gives_is_a_truncated_sender_report()
     {
        let body = first_packet(AIORTC_0000).body().as_bytes();
        assert_eq!(
            (
                SenderReport::try_from(sender_report_packet(0, &[0; 4])),
                SenderReport::try_from(sender_report_packet(3, body))
            ),
            (
                Err(Error::TruncatedSenderReport {
                    needed: 28,
                    found: 8
                }),
                Err(Error::TruncatedSenderReport {
                    needed: 100,
                    found: 76
                })
            )
        );
    }

    /// The goodbye after the receiver report of 0001 of `fixtures/webrtc-rs`
    /// has a body of 27 octets and one octet of padding, which webrtc-rs
    /// writes against RFC 3550 §6.4.1; here it is given the packet type of a
    /// sender report and the count 0, so that 3 octets follow the sender
    /// information.
    #[test]
    fn deviation_padding_of_a_number_of_octets_not_a_multiple_of_four_leaves_a_sender_report_profile_specific_extensions_that_are_not_whole_words()
     {
        let mut octets = WEBRTC_RS_0001.get(8..).unwrap().to_vec();
        octets.get_mut(..2).unwrap().copy_from_slice(&[0xa0, 200]);
        assert_eq!(
            first_sender_report(&octets),
            Err(Error::InvalidProfileSpecificExtensionsLength(
                ProfileSpecificExtensions::try_from([0; 3].as_slice()).unwrap_err()
            ))
        );
    }

    /// With 31 blocks, the SSRC identifier, the sender information and the
    /// blocks take 768 octets of the 262140 that the length field counts
    /// after the first word.
    #[test]
    fn a_sender_report_is_built_only_when_its_parts_fit_the_words_that_the_length_field_counts() {
        let extensions = vec![0; 261_376];
        let fields: [BlockFields; 31] = [(0, 0, 0, 0, 0, 0, 0); 31];
        let build = |length: usize| {
            SenderReport::new(
                SsrcIdentifier::from(0),
                information(NtpTimestamp::from(0), 0, 0, 0),
                blocks(&fields),
                ProfileSpecificExtensions::try_from(extensions.get(..length).unwrap()).unwrap(),
            )
            .map(|report| report.profile_specific_extensions().as_bytes().len())
            .map_err(InvalidBodyLength::get)
        };
        assert_eq!(
            (build(261_372), build(261_376)),
            (Ok(261_372), Err(262_144))
        );
    }
}
