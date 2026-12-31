//! Decoding and encoding against packets that rtptools made or read.
//!
//! Each fixture has the reading of `rtpdump` next to it. The expected values are
//! copied from there, except the payload of an RTP data packet: the tests compare
//! it with the `data` of the reading. `README.md` in the directory of the fixtures
//! says where they come from.

use rtsparrow_rtp::rtp;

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
mod bark {
    use rtsparrow_rtp::{SsrcIdentifier, ntp, rtcp, rtp};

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
