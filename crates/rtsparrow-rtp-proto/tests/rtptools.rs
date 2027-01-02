//! Decoding and encoding against packets that rtptools, or the code of RFC 3550,
//! Appendix A, made or read.
//!
//! Each fixture has the reading of `rtpdump`, or of Appendix A, next to it. The expected values are
//! copied from there, except the payload of an RTP data packet: the tests compare
//! it with the `data` of the reading. `README.md` in the directory of the fixtures
//! says where they come from.
//!
//! The elements of a list are compared one by one, because comparing two lists
//! compares their octets, and does not decode the elements.

use rtsparrow_rtp_proto::rtp;

/// Checks that `octets` decode to `expected`, that its payload is the `data` of
/// `reading`, and that it encodes to `octets`.
#[track_caller]
fn assert_rtp_packet<const N: usize>(octets: &[u8; N], reading: &str, expected: rtp::Packet<'_>) {
    assert_eq!(rtp::Packet::from_bytes(octets), Ok(expected));

    let payload: String = expected
        .payload
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let data = reading
        .trim_end()
        .split_once(" data=")
        .map(|(_, data)| data);
    assert_eq!(Some(payload.as_str()), data);

    let mut buf = [0xff; N];
    assert_eq!(expected.encode_into(&mut buf), Ok(N));
    assert_eq!(&buf, octets);
}

#[cfg(test)]
mod rtcp_helpers {
    use rtsparrow_rtp_proto::{SsrcIdentifier, rtcp};

    /// The packet that `octets` are, with nothing after it.
    #[track_caller]
    pub(super) fn only_packet(octets: &[u8]) -> rtcp::Packet<'_> {
        let mut packets = rtcp::CompoundPacket::from_bytes(octets).unwrap().iter();
        let packet = packets.next().unwrap();
        assert_eq!(packets.next(), None);
        packet
    }

    /// Decodes `octets`, which are one packet with the `count` and the `len` of
    /// the reading, and without padding.
    #[track_caller]
    pub(super) fn single_packet(
        octets: &[u8],
        packet_type: rtcp::PacketType,
        count: u8,
        body_len: usize,
    ) -> rtcp::Packet<'_> {
        let packet = only_packet(octets);
        assert_header(packet, packet_type, count, body_len);
        packet
    }

    #[track_caller]
    pub(super) fn assert_header(
        packet: rtcp::Packet<'_>,
        packet_type: rtcp::PacketType,
        count: u8,
        body_len: usize,
    ) {
        assert_eq!(packet.packet_type, packet_type);
        assert_eq!(packet.count, count);
        assert_eq!(packet.body.len(), body_len);
        assert_eq!(packet.padding, 0);
    }

    #[track_caller]
    pub(super) fn assert_encodes_to<const N: usize>(
        octets: &[u8; N],
        encode_into: impl FnOnce(&mut [u8]) -> Result<usize, rtcp::Error>,
    ) {
        let mut buf = [0xff; N];
        assert_eq!(encode_into(&mut buf), Ok(N));
        assert_eq!(&buf, octets);
    }

    /// The SSRC of a chunk, and the type and the text of its items.
    pub(super) type Chunk<'a> = (SsrcIdentifier, &'a [(rtcp::SdesItemType, &'a [u8])]);

    #[track_caller]
    pub(super) fn assert_chunks(decoded: rtcp::SourceDescription<'_>, chunks: &[Chunk<'_>]) {
        let decoded: Vec<(_, Vec<_>)> = decoded
            .chunks
            .iter()
            .map(|chunk| {
                let items = chunk.items.iter().map(|item| (item.item_type, item.text));
                (chunk.ssrc, items.collect())
            })
            .collect();
        let chunks: Vec<_> = chunks
            .iter()
            .map(|(ssrc, items)| (*ssrc, items.to_vec()))
            .collect();
        assert_eq!(decoded, chunks);
    }

    /// Checks that `octets` are an SDES packet of `chunks`, and that these encode
    /// to `octets`.
    #[track_caller]
    pub(super) fn assert_source_description<const N: usize>(
        octets: &[u8; N],
        count: u8,
        body_len: usize,
        chunks: &[Chunk<'_>],
    ) {
        let mut expected = rtcp::SdesChunksBuf::<N>::new();
        for (ssrc, items) in chunks {
            let items = items
                .iter()
                .map(|&(item_type, text)| rtcp::SdesItem { item_type, text });
            expected.push(*ssrc, items).unwrap();
        }

        let packet = single_packet(
            octets,
            rtcp::PacketType::SOURCE_DESCRIPTION,
            count,
            body_len,
        );
        assert_chunks(rtcp::SourceDescription::try_from(packet).unwrap(), chunks);

        let expected = rtcp::SourceDescription { chunks: &expected };
        assert_encodes_to(octets, |buf| expected.encode_into(buf));
    }

    /// Checks that `octets` are a BYE packet of `ssrcs` with `reason`, and that
    /// these encode to `octets`.
    #[track_caller]
    pub(super) fn assert_goodbye<const N: usize>(
        octets: &[u8; N],
        count: u8,
        body_len: usize,
        ssrcs: &[SsrcIdentifier],
        reason: &[u8],
    ) {
        let mut sources = rtcp::ByeSourcesBuf::new();
        for &ssrc in ssrcs {
            sources.push(ssrc).unwrap();
        }
        let expected = rtcp::Goodbye {
            sources: &sources,
            reason,
        };

        let packet = single_packet(octets, rtcp::PacketType::GOODBYE, count, body_len);
        let decoded = rtcp::Goodbye::try_from(packet).unwrap();
        assert_eq!(decoded.sources.iter().collect::<Vec<_>>(), ssrcs);
        assert_eq!(decoded, expected);
        assert_encodes_to(octets, |buf| expected.encode_into(buf));
    }
}

#[cfg(test)]
mod bark {
    use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp, rtp};

    use super::assert_rtp_packet;

    const RTP_MARKER: &[u8; 172] = include_bytes!("fixtures/bark/rtp-marker.bin");
    const RTP_NO_MARKER: &[u8; 172] = include_bytes!("fixtures/bark/rtp-no-marker.bin");
    const SR_SDES: &[u8; 72] = include_bytes!("fixtures/bark/sr-sdes.bin");

    const SSRC: SsrcIdentifier = SsrcIdentifier::new(0x59c72);

    #[test]
    fn rtp_packet_with_marker() {
        assert_rtp_packet(
            RTP_MARKER,
            include_str!("fixtures/bark/rtp-marker.rtpdump.txt"),
            rtp::Packet {
                marker: true,
                payload_type: rtp::PayloadType::new(0).unwrap(),
                sequence_number: rtp::SequenceNumber::new(54553),
                timestamp: rtp::Timestamp::new(3_988_999_488),
                ssrc: SSRC,
                csrc_list: rtp::CsrcList::EMPTY,
                extension: None,
                payload: RTP_MARKER.last_chunk::<160>().unwrap(),
                padding: 0,
            },
        );
    }

    #[test]
    fn rtp_packet_without_marker() {
        assert_rtp_packet(
            RTP_NO_MARKER,
            include_str!("fixtures/bark/rtp-no-marker.rtpdump.txt"),
            rtp::Packet {
                marker: false,
                payload_type: rtp::PayloadType::new(0).unwrap(),
                sequence_number: rtp::SequenceNumber::new(54554),
                timestamp: rtp::Timestamp::new(3_988_999_648),
                ssrc: SSRC,
                csrc_list: rtp::CsrcList::EMPTY,
                extension: None,
                payload: RTP_NO_MARKER.last_chunk::<160>().unwrap(),
                padding: 0,
            },
        );
    }

    #[test]
    fn sender_report() {
        let expected = rtcp::SenderReport {
            ssrc: SSRC,
            sender_info: rtcp::SenderInformation {
                ntp_timestamp: ntp::Timestamp::new(3_167_928_311, 3_622_222_025),
                rtp_timestamp: rtp::Timestamp::new(3_988_999_508),
                packet_count: 1,
                octet_count: 160,
            },
            report_blocks: rtcp::ReportBlocks::EMPTY,
            extension: &[],
        };

        let mut packets = rtcp::CompoundPacket::from_bytes(SR_SDES).unwrap().iter();
        let packet = packets.next().unwrap();
        assert_eq!(packet.packet_type, rtcp::PacketType::SENDER_REPORT);
        assert_eq!(packet.count, 0);
        assert_eq!(packet.padding, 0);
        assert_eq!(packet.body.len(), 6 * 4);
        assert_eq!(rtcp::SenderReport::try_from(packet), Ok(expected));

        let mut buf = [0xff; 28];
        assert_eq!(expected.encode_into(&mut buf), Ok(28));
        assert_eq!(Some(&buf), SR_SDES.first_chunk());
    }

    /// `rtpdump` reads a CNAME item and a NAME item here. This crate rejects the
    /// packet, because the octets that pad the chunk to a 32-bit boundary are not
    /// all null: the last one is 0xc8.
    #[test]
    fn source_description_with_non_null_padding_is_rejected() {
        let mut packets = rtcp::CompoundPacket::from_bytes(SR_SDES).unwrap().iter();
        let packet = packets.nth(1).unwrap();
        assert_eq!(packet.packet_type, rtcp::PacketType::SOURCE_DESCRIPTION);
        assert_eq!(packet.count, 1);
        assert_eq!(packet.padding, 0);
        assert_eq!(packet.body.len(), 10 * 4);
        assert_eq!(
            rtcp::SourceDescription::try_from(packet),
            Err(rtcp::Error::NonNullSdesPadding)
        );
        assert_eq!(packets.next(), None);
    }
}

#[cfg(test)]
mod rtpsend {
    use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp, rtp};

    use super::{
        assert_rtp_packet,
        rtcp_helpers::{
            assert_chunks, assert_encodes_to, assert_goodbye, assert_header,
            assert_source_description, single_packet,
        },
    };

    /// What the readings of the RTP data packets have in common.
    fn rtp_packet(payload: &[u8]) -> rtp::Packet<'_> {
        rtp::Packet {
            marker: false,
            payload_type: rtp::PayloadType::new(96).unwrap(),
            sequence_number: rtp::SequenceNumber::new(4660),
            timestamp: rtp::Timestamp::new(305_419_896),
            ssrc: SsrcIdentifier::new(0x89ab_cdef),
            csrc_list: rtp::CsrcList::EMPTY,
            extension: None,
            payload,
            padding: 0,
        }
    }

    #[test]
    fn rtp_header_fields() {
        assert_rtp_packet(
            include_bytes!("fixtures/rtpsend/rtp-fields.bin"),
            include_str!("fixtures/rtpsend/rtp-fields.rtpdump.txt"),
            rtp::Packet {
                marker: true,
                ..rtp_packet(&[0x01, 0x02, 0x03, 0x04, 0x05])
            },
        );
    }

    #[test]
    fn rtp_header_extension() {
        assert_rtp_packet(
            include_bytes!("fixtures/rtpsend/rtp-extension.bin"),
            include_str!("fixtures/rtpsend/rtp-extension.rtpdump.txt"),
            rtp::Packet {
                extension: Some(rtp::HeaderExtension {
                    defined_by_profile: 0x1234,
                    data: &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
                }),
                ..rtp_packet(&[0xaa, 0xbb])
            },
        );
    }

    #[test]
    fn rtp_header_extension_of_length_zero() {
        assert_rtp_packet(
            include_bytes!("fixtures/rtpsend/rtp-extension-empty.bin"),
            include_str!("fixtures/rtpsend/rtp-extension-empty.rtpdump.txt"),
            rtp::Packet {
                extension: Some(rtp::HeaderExtension {
                    defined_by_profile: 0x1234,
                    data: &[],
                }),
                ..rtp_packet(&[0xaa, 0xbb])
            },
        );
    }

    /// The identifiers are the same in either byte order, so this does not show
    /// that they are read in network byte order.
    #[test]
    fn rtp_csrc_list_of_15() {
        let csrcs = [
            0x01a0_a001,
            0x02a0_a002,
            0x03a0_a003,
            0x04a0_a004,
            0x05a0_a005,
            0x06a0_a006,
            0x07a0_a007,
            0x08a0_a008,
            0x09a0_a009,
            0x0aa0_a00a,
            0x0ba0_a00b,
            0x0ca0_a00c,
            0x0da0_a00d,
            0x0ea0_a00e,
            0x0fa0_a00f,
        ]
        .map(SsrcIdentifier::new);
        let mut csrc_list = rtp::CsrcListBuf::new();
        for csrc in csrcs {
            csrc_list.push(csrc).unwrap();
        }

        let octets = include_bytes!("fixtures/rtpsend/rtp-csrc-15.bin");
        let packet = rtp::Packet::from_bytes(octets).unwrap();
        assert_eq!(packet.csrc_list.iter().collect::<Vec<_>>(), csrcs);
        assert_rtp_packet(
            octets,
            include_str!("fixtures/rtpsend/rtp-csrc-15.rtpdump.txt"),
            rtp::Packet {
                csrc_list: &csrc_list,
                ..rtp_packet(&[0xaa, 0xbb])
            },
        );
    }

    #[test]
    fn rtp_header_extension_after_csrc_list() {
        let csrc = SsrcIdentifier::new(0x01a0_a001);
        let mut csrc_list = rtp::CsrcListBuf::new();
        csrc_list.push(csrc).unwrap();

        let octets = include_bytes!("fixtures/rtpsend/rtp-csrc-extension.bin");
        let packet = rtp::Packet::from_bytes(octets).unwrap();
        assert_eq!(packet.csrc_list.iter().collect::<Vec<_>>(), [csrc]);
        assert_rtp_packet(
            octets,
            include_str!("fixtures/rtpsend/rtp-csrc-extension.rtpdump.txt"),
            rtp::Packet {
                csrc_list: &csrc_list,
                extension: Some(rtp::HeaderExtension {
                    defined_by_profile: 0x1234,
                    data: &[0x01, 0x02, 0x03, 0x04],
                }),
                ..rtp_packet(&[0xaa, 0xbb])
            },
        );
    }

    /// The SSRC of the RTCP packets, and of the first chunk or source.
    const SSRC: SsrcIdentifier = SsrcIdentifier::new(0x0102_0304);
    /// The SSRC of the second one.
    const OTHER_SSRC: SsrcIdentifier = SsrcIdentifier::new(0x0506_0708);

    #[test]
    fn receiver_report() {
        let blocks = [
            rtcp::ReportBlock {
                ssrc: SsrcIdentifier::new(0x0506_0708),
                fraction_lost: 0,
                cumulative_lost: rtcp::CumulativeLost::saturating(2314),
                extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(185_339_150),
                interarrival_jitter: 252_711_186,
                last_sr: ntp::CompactTimestamp::new(320_083_222),
                delay_since_last_sr: ntp::CompactDuration::new(387_455_258),
            },
            rtcp::ReportBlock {
                ssrc: SsrcIdentifier::new(0x1516_1718),
                fraction_lost: 0,
                cumulative_lost: rtcp::CumulativeLost::saturating(6426),
                extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(454_827_294),
                interarrival_jitter: 522_199_330,
                last_sr: ntp::CompactTimestamp::new(589_571_366),
                delay_since_last_sr: ntp::CompactDuration::new(656_943_402),
            },
        ];
        let mut report_blocks = rtcp::ReportBlocksBuf::<2>::new();
        for block in blocks {
            report_blocks.push(block).unwrap();
        }
        let expected = rtcp::ReceiverReport {
            ssrc: SSRC,
            report_blocks: &report_blocks,
            extension: &[],
        };

        let octets = include_bytes!("fixtures/rtpsend/rr-blocks.bin");
        let packet = single_packet(octets, rtcp::PacketType::RECEIVER_REPORT, 2, 13 * 4);
        let decoded = rtcp::ReceiverReport::try_from(packet).unwrap();
        assert_eq!(decoded.report_blocks.iter().collect::<Vec<_>>(), blocks);
        assert_eq!(decoded, expected);
        assert_encodes_to(octets, |buf| expected.encode_into(buf));
    }

    #[test]
    fn receiver_report_with_31_report_blocks() {
        let blocks: Vec<_> = (1..=31)
            .map(|number| rtcp::ReportBlock {
                ssrc: SsrcIdentifier::new(number),
                fraction_lost: 0,
                cumulative_lost: rtcp::CumulativeLost::saturating(0),
                extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(number),
                interarrival_jitter: 0,
                last_sr: ntp::CompactTimestamp::new(0),
                delay_since_last_sr: ntp::CompactDuration::new(0),
            })
            .collect();
        let mut report_blocks = rtcp::ReportBlocksBuf::<31>::new();
        for &block in &blocks {
            report_blocks.push(block).unwrap();
        }
        let expected = rtcp::ReceiverReport {
            ssrc: SSRC,
            report_blocks: &report_blocks,
            extension: &[],
        };

        let octets = include_bytes!("fixtures/rtpsend/rr-31-blocks.bin");
        let packet = single_packet(octets, rtcp::PacketType::RECEIVER_REPORT, 31, 187 * 4);
        let decoded = rtcp::ReceiverReport::try_from(packet).unwrap();
        assert_eq!(decoded.report_blocks.iter().collect::<Vec<_>>(), blocks);
        assert_eq!(decoded, expected);
        assert_encodes_to(octets, |buf| expected.encode_into(buf));
    }

    #[test]
    fn source_description_with_every_item_type() {
        assert_source_description(
            include_bytes!("fixtures/rtpsend/sdes-items.bin"),
            1,
            24 * 4,
            &[(
                SSRC,
                &[
                    (rtcp::SdesItemType::CANONICAL_NAME, b"user@host"),
                    (rtcp::SdesItemType::USER_NAME, b"name"),
                    (
                        rtcp::SdesItemType::ELECTRONIC_MAIL_ADDRESS,
                        b"user@example.com",
                    ),
                    (rtcp::SdesItemType::PHONE_NUMBER, b"+1 908 555 1212"),
                    (rtcp::SdesItemType::GEOGRAPHIC_USER_LOCATION, b"Murray Hill"),
                    (rtcp::SdesItemType::TOOL, b"tool 1"),
                    (rtcp::SdesItemType::NOTE, b"busy"),
                    (rtcp::SdesItemType::PRIVATE_EXTENSIONS, b"\x03abcvalue"),
                ],
            )],
        );
    }

    #[test]
    fn source_description_with_two_chunks() {
        assert_source_description(
            include_bytes!("fixtures/rtpsend/sdes-chunks.bin"),
            2,
            6 * 4,
            &[
                (
                    SSRC,
                    &[
                        (rtcp::SdesItemType::CANONICAL_NAME, b"bc"),
                        (rtcp::SdesItemType::USER_NAME, b"def"),
                    ],
                ),
                (OTHER_SSRC, &[(rtcp::SdesItemType::CANONICAL_NAME, b"a")]),
            ],
        );
    }

    #[test]
    fn source_description_without_chunks() {
        assert_source_description(
            include_bytes!("fixtures/rtpsend/sdes-no-chunks.bin"),
            0,
            0,
            &[],
        );
    }

    #[test]
    fn source_description_with_chunk_without_items() {
        assert_source_description(
            include_bytes!("fixtures/rtpsend/sdes-no-items.bin"),
            1,
            2 * 4,
            &[(SSRC, &[])],
        );
    }

    #[test]
    fn source_description_with_text_of_255_octets() {
        let mut text = [b'x'; 255];
        *text.last_mut().unwrap() = b'y';
        assert_source_description(
            include_bytes!("fixtures/rtpsend/sdes-text-255.bin"),
            1,
            66 * 4,
            &[(SSRC, &[(rtcp::SdesItemType::CANONICAL_NAME, &text)])],
        );
    }

    #[test]
    fn goodbye_with_two_sources() {
        assert_goodbye(
            include_bytes!("fixtures/rtpsend/bye-sources.bin"),
            2,
            2 * 4,
            &[SSRC, OTHER_SSRC],
            b"",
        );
    }

    #[test]
    fn goodbye_without_sources() {
        assert_goodbye(
            include_bytes!("fixtures/rtpsend/bye-no-sources.bin"),
            0,
            0,
            &[],
            b"",
        );
    }

    #[test]
    fn compound_packet() {
        let receiver_report = rtcp::ReceiverReport {
            ssrc: SSRC,
            report_blocks: rtcp::ReportBlocks::EMPTY,
            extension: &[],
        };
        let mut chunks = rtcp::SdesChunksBuf::<12>::new();
        let cname = rtcp::SdesItem {
            item_type: rtcp::SdesItemType::CANONICAL_NAME,
            text: b"abc",
        };
        chunks.push(SSRC, [cname]).unwrap();
        let source_description = rtcp::SourceDescription { chunks: &chunks };
        let mut sources = rtcp::ByeSourcesBuf::new();
        sources.push(SSRC).unwrap();
        let goodbye = rtcp::Goodbye {
            sources: &sources,
            reason: &[],
        };

        let octets = include_bytes!("fixtures/rtpsend/compound.bin");
        let mut packets = rtcp::CompoundPacket::from_bytes(octets).unwrap().iter();

        let packet = packets.next().unwrap();
        assert_header(packet, rtcp::PacketType::RECEIVER_REPORT, 0, 4);
        assert_eq!(rtcp::ReceiverReport::try_from(packet), Ok(receiver_report));

        let packet = packets.next().unwrap();
        assert_header(packet, rtcp::PacketType::SOURCE_DESCRIPTION, 1, 3 * 4);
        let decoded = rtcp::SourceDescription::try_from(packet).unwrap();
        assert_chunks(
            decoded,
            &[(SSRC, &[(rtcp::SdesItemType::CANONICAL_NAME, b"abc")])],
        );
        assert_eq!(decoded, source_description);

        let packet = packets.next().unwrap();
        assert_header(packet, rtcp::PacketType::GOODBYE, 1, 4);
        let decoded = rtcp::Goodbye::try_from(packet).unwrap();
        assert_eq!(decoded.sources.iter().collect::<Vec<_>>(), [SSRC]);
        assert_eq!(decoded, goodbye);

        assert_eq!(packets.next(), None);

        assert_encodes_to(octets, |buf| {
            let (first, rest) = buf.split_at_mut(8);
            let (second, third) = rest.split_at_mut(16);
            Ok(receiver_report.encode_into(first)?
                + source_description.encode_into(second)?
                + goodbye.encode_into(third)?)
        });
    }
}

/// The encoder of this crate made these packets. `rtpdump` does not show the octets
/// at the end of three of them, so the tests compare those with octets written out
/// from the layout in RFC 3550.
#[cfg(test)]
mod encoder {
    use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp, rtp};

    use super::rtcp_helpers::{
        assert_chunks, assert_encodes_to, assert_goodbye, assert_source_description, only_packet,
        single_packet,
    };

    const SSRC: SsrcIdentifier = SsrcIdentifier::new(0x0102_0304);
    /// The SSRC of the second source.
    const OTHER_SSRC: SsrcIdentifier = SsrcIdentifier::new(0x0506_0708);

    #[test]
    fn sender_report_with_fraction_lost() {
        let blocks = [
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
        ];
        let mut report_blocks = rtcp::ReportBlocksBuf::<2>::new();
        for block in blocks {
            report_blocks.push(block).unwrap();
        }
        let expected = rtcp::SenderReport {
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

        let octets = include_bytes!("fixtures/encoder/sr-blocks.bin");
        let packet = single_packet(octets, rtcp::PacketType::SENDER_REPORT, 2, 18 * 4);
        let decoded = rtcp::SenderReport::try_from(packet).unwrap();
        assert_eq!(decoded.report_blocks.iter().collect::<Vec<_>>(), blocks);
        assert_eq!(decoded, expected);
        assert_encodes_to(octets, |buf| expected.encode_into(buf));
    }

    /// `rtpdump` reads the padding bit and the length of 6, but not how many of
    /// these 32-bit words are padding.
    ///
    /// The packet ends with END and three null octets, then the padding, whose last
    /// octet is its count.
    #[test]
    fn source_description_with_padding() {
        let octets = include_bytes!("fixtures/encoder/sdes-padded.bin");
        assert!(octets.ends_with(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]));
        let packet = only_packet(octets);
        assert_eq!(packet.packet_type, rtcp::PacketType::SOURCE_DESCRIPTION);
        assert_eq!(packet.count, 1);
        assert_eq!(packet.padding, 8);
        assert_eq!(packet.body.len() + 8, 6 * 4);
        assert_chunks(
            rtcp::SourceDescription::try_from(packet).unwrap(),
            &[(SSRC, &[(rtcp::SdesItemType::CANONICAL_NAME, b"padded")])],
        );
        assert_encodes_to(octets, |buf| packet.encode_into(buf));
    }

    /// The packet ends with the text of the item, then END and three null octets.
    #[test]
    fn source_description_with_unregistered_item_type() {
        let octets = include_bytes!("fixtures/encoder/sdes-unregistered-item.bin");
        assert!(octets.ends_with(b"new\0\0\0\0"));
        assert_source_description(
            octets,
            1,
            4 * 4,
            &[(
                SSRC,
                &[
                    (rtcp::SdesItemType::CANONICAL_NAME, b"a"),
                    (rtcp::SdesItemType::new(9).unwrap(), b"new"),
                ],
            )],
        );
    }

    #[test]
    fn goodbye_with_reason() {
        assert_goodbye(
            include_bytes!("fixtures/encoder/bye-reason.bin"),
            2,
            3 * 4,
            &[SSRC, OTHER_SSRC],
            b"bye",
        );
    }

    #[test]
    fn goodbye_with_null_octets_after_reason() {
        let octets = include_bytes!("fixtures/encoder/bye-reason-null-padded.bin");
        assert!(octets.ends_with(b"late\0\0\0"));
        assert_goodbye(octets, 2, 4 * 4, &[SSRC, OTHER_SSRC], b"late");
    }
}

#[cfg(test)]
mod appendix_a {
    use core::{net::SocketAddr, time::Duration};
    use std::fmt::Write;

    use rtsparrow_rtp_proto::{
        SsrcIdentifier, ntp, rtcp, rtp,
        session::{Instant, Participant, RtcpBandwidth},
    };

    use super::rtcp_helpers::{assert_encodes_to, assert_source_description, single_packet};

    /// The octets that `hex` writes with two digits each.
    fn octets(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|digits| u8::from_str_radix(core::str::from_utf8(digits).unwrap(), 16).unwrap())
            .collect()
    }

    /// `rtp_hdr_t` reads the identifiers.
    #[test]
    fn rtp_csrc_list_in_network_byte_order() {
        let csrcs = [0x0102_0304, 0x0506_0708].map(SsrcIdentifier::new);
        let mut csrc_list = rtp::CsrcListBuf::new();
        for csrc in csrcs {
            csrc_list.push(csrc).unwrap();
        }

        let expected = rtp::Packet {
            marker: true,
            payload_type: rtp::PayloadType::new(96).unwrap(),
            sequence_number: rtp::SequenceNumber::new(4660),
            timestamp: rtp::Timestamp::new(305_419_896),
            ssrc: SsrcIdentifier::new(0x89ab_cdef),
            csrc_list: &csrc_list,
            extension: None,
            payload: &[0xaa, 0xbb],
            padding: 0,
        };

        let octets = include_bytes!("fixtures/appendix_a/csrc.bin");
        let decoded = rtp::Packet::from_bytes(octets).unwrap();
        assert_eq!(decoded.csrc_list.iter().collect::<Vec<_>>(), csrcs);
        assert_eq!(decoded, expected);
        let mut buf = [0xff; 22];
        assert_eq!(expected.encode_into(&mut buf), Ok(22));
        assert_eq!(&buf, octets);
    }

    /// `rtcp_rr_t` reads the blocks.
    #[test]
    fn receiver_report_with_cumulative_lost() {
        let blocks = [
            (1, -1, 17),
            (2, -5, 33),
            (3, 65536, 49),
            (4, 66051, 65),
            (5, 8_388_607, 81),
            (6, -8_388_608, 97),
        ]
        .map(|(number, lost, last_seq)| rtcp::ReportBlock {
            ssrc: SsrcIdentifier::new(u32::from(number)),
            fraction_lost: number,
            cumulative_lost: rtcp::CumulativeLost::saturating(lost),
            extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(last_seq),
            interarrival_jitter: last_seq + 1,
            last_sr: ntp::CompactTimestamp::new(last_seq + 2),
            delay_since_last_sr: ntp::CompactDuration::new(last_seq + 3),
        });
        let mut report_blocks = rtcp::ReportBlocksBuf::<6>::new();
        for block in blocks {
            report_blocks.push(block).unwrap();
        }
        let expected = rtcp::ReceiverReport {
            ssrc: SsrcIdentifier::new(0x0102_0304),
            report_blocks: &report_blocks,
            extension: &[],
        };

        let octets = include_bytes!("fixtures/appendix_a/cumulative-lost.bin");
        let packet = single_packet(octets, rtcp::PacketType::RECEIVER_REPORT, 6, 37 * 4);
        let decoded = rtcp::ReceiverReport::try_from(packet).unwrap();
        assert_eq!(decoded.report_blocks.iter().collect::<Vec<_>>(), blocks);
        assert_eq!(decoded, expected);
        assert_encodes_to(octets, |buf| expected.encode_into(buf));
    }

    /// A.4 wrote the chunks into octets of 0xff, so the null octets are its own.
    #[test]
    fn source_description_with_null_octets() {
        use rtcp::SdesItemType as Type;

        assert_source_description(
            include_bytes!("fixtures/appendix_a/sdes-null-octets.bin"),
            6,
            21 * 4,
            &[
                (
                    SsrcIdentifier::new(0x0102_0304),
                    &[(Type::CANONICAL_NAME, b"a")],
                ),
                (
                    SsrcIdentifier::new(0x0506_0708),
                    &[(Type::CANONICAL_NAME, b"bc")],
                ),
                (
                    SsrcIdentifier::new(0x090a_0b0c),
                    &[(Type::CANONICAL_NAME, b"def")],
                ),
                (
                    SsrcIdentifier::new(0x0d0e_0f10),
                    &[(Type::CANONICAL_NAME, b"gh"), (Type::USER_NAME, b"ij")],
                ),
                (
                    SsrcIdentifier::new(0x1112_1314),
                    &[(Type::CANONICAL_NAME, b"klmn"), (Type::TOOL, b"opqrs")],
                ),
                (
                    SsrcIdentifier::new(0x1516_1718),
                    &[(Type::CANONICAL_NAME, b"t"), (Type::NOTE, b"uvw")],
                ),
            ],
        );
    }

    /// Reads the SDES packet of `octets` in the form of `sdes.txt`.
    fn read_source_description(octets: &[u8]) -> Result<String, rtcp::Error> {
        let packet = rtcp::CompoundPacket::from_bytes(octets)?
            .iter()
            .find(|packet| packet.packet_type == rtcp::PacketType::SOURCE_DESCRIPTION)
            .unwrap();
        let mut reading = String::new();
        for chunk in rtcp::SourceDescription::try_from(packet)?.chunks {
            write!(reading, " {:#x}", chunk.ssrc.get()).unwrap();
            for item in chunk.items {
                write!(reading, " {}=", item.item_type.get()).unwrap();
                for octet in item.text {
                    write!(reading, "{octet:02x}").unwrap();
                }
            }
        }
        Ok(reading)
    }

    /// A.5 and this crate read the same in every SDES packet but that of
    /// `bark.rtp`, where the last octet that pads the chunk is 0xc8. A.5 does not
    /// look at these octets. RFC 3550 §6.5 says that they MUST be null, which is a
    /// rule for the sender, and does not say what a receiver does if they are not.
    ///
    /// The first line of `sdes.txt` is the input of A.4. In the reading of `bark.rtp`, the
    /// CNAME is `good_dog@columbia.edu`, and the NAME `nice_dog`.
    #[test]
    fn source_descriptions_that_a5_reads() {
        let packets: [(_, &[u8]); 10] = [
            (
                "appendix_a/sdes-null-octets",
                include_bytes!("fixtures/appendix_a/sdes-null-octets.bin"),
            ),
            ("bark/sr-sdes", include_bytes!("fixtures/bark/sr-sdes.bin")),
            (
                "rtpsend/compound",
                include_bytes!("fixtures/rtpsend/compound.bin"),
            ),
            (
                "rtpsend/sdes-items",
                include_bytes!("fixtures/rtpsend/sdes-items.bin"),
            ),
            (
                "rtpsend/sdes-chunks",
                include_bytes!("fixtures/rtpsend/sdes-chunks.bin"),
            ),
            (
                "rtpsend/sdes-no-chunks",
                include_bytes!("fixtures/rtpsend/sdes-no-chunks.bin"),
            ),
            (
                "rtpsend/sdes-no-items",
                include_bytes!("fixtures/rtpsend/sdes-no-items.bin"),
            ),
            (
                "rtpsend/sdes-text-255",
                include_bytes!("fixtures/rtpsend/sdes-text-255.bin"),
            ),
            (
                "encoder/sdes-padded",
                include_bytes!("fixtures/encoder/sdes-padded.bin"),
            ),
            (
                "encoder/sdes-unregistered-item",
                include_bytes!("fixtures/encoder/sdes-unregistered-item.bin"),
            ),
        ];
        let mut lines = include_str!("fixtures/appendix_a/sdes.txt").lines().skip(1);
        for (name, octets) in packets {
            let reading = lines.next().unwrap().strip_prefix(name).unwrap();
            let expected = if name == "bark/sr-sdes" {
                assert_eq!(
                    reading,
                    " 0x59c72 1=676f6f645f646f6740636f6c756d6269612e656475 2=6e6963655f646f67"
                );
                Err(rtcp::Error::NonNullSdesPadding)
            } else {
                Ok(reading.to_owned())
            };
            assert_eq!(read_source_description(octets), expected, "{name}");
        }
        assert_eq!(lines.next(), None);
    }

    /// Whether this crate accepts a compound packet: `CompoundPacket` checks the
    /// lengths, and `Participant` the packet type of the first packet.
    fn accepts(octets: &[u8]) -> bool {
        let now = Instant::new(Duration::ZERO);
        let mut participant = Participant::<8, 1>::new(
            now,
            SsrcIdentifier::new(0xffff_ffff),
            b"cname",
            [(rtp::PayloadType::new(0).unwrap(), rtp::ClockRate::new(8000))],
            RtcpBandwidth {
                senders: 2_000,
                receivers: 6_000,
            },
            28,
        )
        .unwrap();
        let address = SocketAddr::from(([192, 0, 2, 1], 5005));
        rtcp::CompoundPacket::from_bytes(octets).is_ok_and(|packet| {
            participant
                .handle_compound_rtcp_packet(now, address, packet)
                .is_ok()
        })
    }

    /// A.2 and this crate accept the same compound packets, but for padding:
    ///
    /// - A.2 rejects padding in the first packet. This crate accepts it. RFC 3550
    ///   §6.4.1 says that padding MUST only be added to the last individual packet,
    ///   which is a rule for the sender, and the first packet can be the last.
    /// - A.2 does not look at the count of padding octets. This crate rejects a
    ///   count that cannot be: "it will be a multiple of four", "including itself"
    ///   (RFC 3550 §6.4.1), and the padding is part of the packet.
    #[test]
    fn compound_packets_that_a2_accepts() {
        for line in include_str!("fixtures/appendix_a/compound-packets.txt").lines() {
            let mut fields = line.split(' ');
            let name = fields.next().unwrap();
            let valid = fields.next().unwrap() == "valid";
            let octets = octets(fields.next().unwrap());
            let expected = match name {
                "padding-in-first" | "padding-in-only" => {
                    assert!(!valid, "{name}");
                    true
                }
                "padding-count-0" | "padding-count-3" | "padding-count-12" => {
                    assert!(valid, "{name}");
                    false
                }
                _ => valid,
            };
            assert_eq!(accepts(&octets), expected, "{name}");
        }
    }

    /// The payload types 72 and 73, with the marker bit, are the octets that A.2
    /// takes for the packet type of an SR or an RR packet. This crate rejects them
    /// without the marker bit too: RFC 3550 §12 reserves the payload types.
    #[test]
    fn reserved_payload_types() {
        let reserved: Vec<u8> = include_str!("fixtures/appendix_a/reserved-payload-types.txt")
            .lines()
            .map(|octet| octet.parse().unwrap())
            .collect();
        for octet in 0..=u8::MAX {
            let packet = [0x80, octet, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let is_reserved = reserved.contains(&(octet | 0x80));
            assert_eq!(
                rtp::Packet::from_bytes(&packet).err(),
                is_reserved.then_some(rtp::Error::ReservedPayloadType),
                "{octet}"
            );
        }
    }
}
