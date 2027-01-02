//! What a `Participant` accepts and transmits, through the public interface only.

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use core::time::Duration;

    use rtsparrow_rtp_proto::rtp::{CsrcList, PayloadType, SequenceNumber, Timestamp};
    use rtsparrow_rtp_proto::session::{self, Instant, Participant, RtcpBandwidth};
    use rtsparrow_rtp_proto::{SsrcIdentifier, ntp, rtcp, rtp};

    const ADDRESS_A: SocketAddr = address(1);
    const ADDRESS_B: SocketAddr = address(2);

    /// The payload types PCMU and PCMA, both of 8,000 Hz: 8 timestamp units are a
    /// millisecond.
    const PCMU: u8 = 0;
    const PCMA: u8 = 8;
    const CLOCK_RATE: rtp::ClockRate = rtp::ClockRate::new(8_000);

    /// A dynamic payload type of 16,000 Hz.
    const WIDEBAND: u8 = 96;
    const WIDEBAND_CLOCK_RATE: rtp::ClockRate = rtp::ClockRate::new(16_000);

    const fn address(host: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), 5004)
    }

    const fn at(ms: u64) -> Instant {
        Instant::new(Duration::from_millis(ms))
    }

    /// A participant that joins at 0.
    fn participant() -> Participant<4, 2> {
        participant_with([(PCMU, CLOCK_RATE), (PCMA, CLOCK_RATE)])
    }

    /// A participant that joins at 0 and understands `payload_types`.
    fn participant_with<const N: usize>(
        payload_types: [(u8, rtp::ClockRate); 2],
    ) -> Participant<N, 2> {
        Participant::new(
            at(0),
            SsrcIdentifier::new(100),
            b"a@b",
            payload_types.map(|(value, rate)| (PayloadType::new(value).unwrap(), rate)),
            RtcpBandwidth {
                senders: 8_000,
                receivers: 24_000,
            },
            28,
        )
        .unwrap()
    }

    /// Passes an RTP packet to the participant. `packet` is its SSRC identifier, payload
    /// type, sequence number and RTP timestamp.
    fn receive_rtp<const N: usize>(
        participant: &mut Participant<N, 2>,
        arrival_ms: u64,
        from: SocketAddr,
        (ssrc, payload_type, sequence_number, timestamp): (u32, u8, u16, u32),
    ) -> Result<(), session::Error> {
        let packet = rtp::Packet {
            marker: false,
            payload_type: PayloadType::new(payload_type).unwrap(),
            sequence_number: SequenceNumber::new(sequence_number),
            timestamp: Timestamp::new(timestamp),
            ssrc: SsrcIdentifier::new(ssrc),
            csrc_list: CsrcList::EMPTY,
            extension: None,
            payload: &[0; 160],
            padding: 0,
        };
        participant.handle_rtp_packet(at(arrival_ms), from, &packet)
    }

    /// Passes packets from `ADDRESS_A` to the participant, which accepts them. Each is its
    /// arrival time in milliseconds and the packet that [`receive_rtp`] takes.
    fn receive_packets<const N: usize>(
        participant: &mut Participant<4, 2>,
        packets: [(u64, (u32, u8, u16, u32)); N],
    ) {
        for (arrival_ms, packet) in packets {
            assert_eq!(
                receive_rtp(participant, arrival_ms, ADDRESS_A, packet),
                Ok(())
            );
        }
    }

    /// Passes PCMU packets of the source `ssrc` from `ADDRESS_A` to the participant, which
    /// accepts them. Each packet is its arrival time in milliseconds, sequence number and
    /// RTP timestamp.
    fn receive_all<const N: usize>(
        participant: &mut Participant<4, 2>,
        ssrc: u32,
        packets: [(u64, u16, u32); N],
    ) {
        let packets = packets.map(|(arrival_ms, sequence_number, timestamp)| {
            (arrival_ms, (ssrc, PCMU, sequence_number, timestamp))
        });
        receive_packets(participant, packets);
    }

    /// Passes a compound packet with a sender report and a CNAME to the participant. The CNAME
    /// is the IP address of `from`, so that another address is another source.
    fn receive_sender_report(
        participant: &mut Participant<4, 2>,
        arrival_ms: u64,
        from: SocketAddr,
        ssrc: u32,
        ntp_timestamp: ntp::Timestamp,
    ) {
        receive_sender_reports(participant, arrival_ms, from, &[(ssrc, 0)], ntp_timestamp);
    }

    /// The same with several sender reports, all of `ntp_timestamp`. Each is its SSRC
    /// identifier and RTP timestamp. Reports of the same source follow each other.
    fn receive_sender_reports(
        participant: &mut Participant<4, 2>,
        arrival_ms: u64,
        from: SocketAddr,
        reports: &[(u32, u32)],
        ntp_timestamp: ntp::Timestamp,
    ) {
        let mut buf = [0; 64];
        let mut octets = Vec::new();
        for &(ssrc, rtp_timestamp) in reports {
            let report = rtcp::SenderReport {
                ssrc: SsrcIdentifier::new(ssrc),
                sender_info: rtcp::SenderInformation {
                    ntp_timestamp,
                    rtp_timestamp: Timestamp::new(rtp_timestamp),
                    packet_count: 0,
                    octet_count: 0,
                },
                report_blocks: rtcp::ReportBlocks::EMPTY,
                extension: &[],
            };
            let len = report.encode_into(&mut buf).unwrap();
            octets.extend_from_slice(buf.get(..len).unwrap());
        }

        let cname = from.ip().to_string();
        let mut sources: Vec<_> = reports.iter().map(|&(ssrc, _)| ssrc).collect();
        sources.dedup();
        let mut chunks = rtcp::SdesChunksBuf::<32>::new();
        for ssrc in sources {
            let item = rtcp::SdesItem {
                item_type: rtcp::SdesItemType::CANONICAL_NAME,
                text: cname.as_bytes(),
            };
            chunks.push(SsrcIdentifier::new(ssrc), [item]).unwrap();
        }
        let description = rtcp::SourceDescription { chunks: &chunks };
        let len = description.encode_into(&mut buf).unwrap();
        octets.extend_from_slice(buf.get(..len).unwrap());

        let compound = rtcp::CompoundPacket::from_bytes(&octets).unwrap();
        assert_eq!(
            participant.handle_compound_rtcp_packet(at(arrival_ms), from, compound),
            Ok(())
        );
    }

    /// The octets of the next compound RTCP packet that is transmitted, at `now_ms` or
    /// later. The random numbers are all 1/2.
    fn next_report<const N: usize>(participant: &mut Participant<N, 2>, now_ms: u64) -> Vec<u8> {
        let mut buf = [0; 1_500];
        loop {
            while participant.poll_random() {
                participant.handle_random(1 << 31);
            }
            let now = participant.poll_timeout().unwrap().max(at(now_ms));
            participant.handle_timeout(now);
            if let Some(len) = participant.poll_transmit(&mut buf).unwrap() {
                return buf.get(..len).unwrap().to_vec();
            }
        }
    }

    /// The reception report blocks in the receiver report that `octets` start with.
    fn report_blocks(octets: &[u8]) -> Vec<rtcp::ReportBlock> {
        let compound = rtcp::CompoundPacket::from_bytes(octets).unwrap();
        let report = rtcp::ReceiverReport::try_from(compound.iter().next().unwrap()).unwrap();
        report.report_blocks.iter().collect()
    }

    /// The only reception report block in the receiver report that `octets` start with.
    fn only_report_block(octets: &[u8]) -> rtcp::ReportBlock {
        let [block] = report_blocks(octets).try_into().unwrap();
        block
    }

    /// A block without loss, jitter or a sender report.
    fn block_without_loss(ssrc: u32, highest: u16) -> rtcp::ReportBlock {
        rtcp::ReportBlock {
            ssrc: SsrcIdentifier::new(ssrc),
            fraction_lost: 0,
            cumulative_lost: rtcp::CumulativeLost::saturating(0),
            extended_highest_sequence_number: rtcp::ExtendedSequenceNumber::new(highest.into()),
            interarrival_jitter: 0,
            last_sr: ntp::CompactTimestamp::new(0),
            delay_since_last_sr: ntp::CompactDuration::new(0),
        }
    }

    #[test]
    fn a_source_can_change_its_payload_type() {
        let mut participant = participant();
        for (arrival_ms, payload_type, sequence_number, timestamp) in [
            (0, PCMU, 10, 0),
            (20, PCMU, 11, 160),
            (40, PCMA, 12, 320),
            (60, PCMU, 13, 480),
            (80, PCMA, 14, 640),
        ] {
            let packet = (1, payload_type, sequence_number, timestamp);
            assert_eq!(
                receive_rtp(&mut participant, arrival_ms, ADDRESS_A, packet),
                Ok(())
            );
        }
        let report = next_report(&mut participant, 80);
        assert_eq!(only_report_block(&report), block_without_loss(1, 14));
    }

    /// The packets are those of Table 4 in RFC 7160 Appendix A, from a source that changes its
    /// clock rate twice. They arrive one day after the epoch of the arrival times. The jitter
    /// is the last value of the column "Average jitter", which is zero.
    #[test]
    fn a_source_can_change_its_clock_rate_without_jitter() {
        let mut participant =
            participant_with([(PCMU, CLOCK_RATE), (WIDEBAND, WIDEBAND_CLOCK_RATE)]);
        receive_packets(
            &mut participant,
            [
                (86_400_100, (1, PCMU, 10, 0)),
                (86_400_120, (1, PCMU, 11, 160)),
                (86_400_140, (1, PCMU, 12, 320)),
                (86_400_160, (1, PCMU, 13, 480)),
                (86_400_180, (1, WIDEBAND, 14, 640)),
                (86_400_200, (1, WIDEBAND, 15, 960)),
                (86_400_220, (1, WIDEBAND, 16, 1_280)),
                (86_400_240, (1, PCMU, 17, 1_600)),
                (86_400_260, (1, PCMU, 18, 1_760)),
            ],
        );
        let report = next_report(&mut participant, 86_400_260);
        assert_eq!(only_report_block(&report), block_without_loss(1, 18));
    }

    /// "An RTP Receiver MUST be able to handle a compound RTCP packet with multiple SR
    /// packets" (RFC 7160 §4.3).
    ///
    /// The first compound packet is that of a sender which has changed its clock rate, and
    /// its SSRC identifier with it: the sender report with the current clock rate, then the
    /// one with the clock rate before (RFC 7160 §4.1). Each source gets the LSR field from
    /// its own report.
    ///
    /// In the second one, the sender has kept its SSRC identifier. The NTP timestamp is the
    /// time "when this report was sent" (RFC 3550 §6.4.1), so it is the same in both
    /// reports, and the LSR field does not depend on which one it is from.
    ///
    /// The participant reports 1.05207 seconds after the compound packet arrived, which is
    /// 68,948 units of 1/65536 seconds.
    #[test]
    fn a_compound_packet_can_have_two_sender_reports() {
        let ntp_timestamp = ntp::Timestamp::new(0x1234_5678, 0x9abc_def0);
        for (second_source, sources) in [(2, [1, 2].as_slice()), (1, &[1])] {
            let mut participant =
                participant_with([(PCMU, CLOCK_RATE), (WIDEBAND, WIDEBAND_CLOCK_RATE)]);
            receive_packets(
                &mut participant,
                [
                    (0, (1, PCMU, 10, 0)),
                    (20, (1, PCMU, 11, 160)),
                    (40, (second_source, WIDEBAND, 12, 320)),
                    (60, (second_source, WIDEBAND, 13, 640)),
                ],
            );
            let reports = [(second_source, 15_680), (1, 8_000)];
            receive_sender_reports(&mut participant, 1_000, ADDRESS_A, &reports, ntp_timestamp);

            let blocks = report_blocks(&next_report(&mut participant, 1_000));
            assert_eq!(blocks.len(), sources.len());
            for (block, &source) in blocks.iter().zip(sources) {
                assert_eq!(block.ssrc, SsrcIdentifier::new(source));
                assert_eq!(block.last_sr, ntp::CompactTimestamp::new(0x5678_9abc));
                assert_eq!(block.delay_since_last_sr, ntp::CompactDuration::new(68_948));
            }
        }
    }

    /// A participant that joins at 0, when the wallclock is `wallclock`, and sends an RTP packet
    /// every 20 milliseconds before `end_ms`. Nothing that it has to transmit is written. At
    /// 2,000 milliseconds, `event` happens.
    ///
    /// The time from `poll_timeout` has never passed, so an application can sleep until then.
    fn sender_without_transmission(
        wallclock: ntp::Timestamp,
        end_ms: u64,
        event: fn(&mut Participant<4, 2>),
    ) -> Participant<4, 2> {
        let mut participant = participant();
        participant.handle_wallclock(at(0), wallclock);
        for (now_ms, timestamp) in (0..end_ms).step_by(20).zip((0..).step_by(160)) {
            while participant.poll_random() {
                participant.handle_random(1 << 31);
            }
            if now_ms == 2_000 {
                event(&mut participant);
            }
            let now = at(now_ms);
            participant.send_rtp_packet(now, Timestamp::new(timestamp), now, CLOCK_RATE, 160);
            participant.handle_timeout(now);
            assert!(participant.poll_timeout().is_none_or(|next| next > now));
        }
        participant
    }

    /// The packet types in the next compound RTCP packet, and the NTP timestamp of the sender
    /// report that it starts with.
    fn transmit_sender_report(
        participant: &mut Participant<4, 2>,
    ) -> (Vec<rtcp::PacketType>, ntp::Timestamp) {
        let mut buf = [0; 1_500];
        let len = participant.poll_transmit(&mut buf).unwrap().unwrap();
        let compound = rtcp::CompoundPacket::from_bytes(buf.get(..len).unwrap()).unwrap();
        let report = rtcp::SenderReport::try_from(compound.iter().next().unwrap()).unwrap();
        let packet_types = compound.iter().map(|packet| packet.packet_type).collect();
        (packet_types, report.sender_info.ntp_timestamp)
    }

    /// A sender "SHOULD NOT generate sender reports containing an originating NTP timestamp in
    /// the vicinity of a positive leap second" (RFC 7164 §5.1), which is from 23:59:59 to
    /// 00:00:00 UTC (RFC 7164 §5). How to avoid that is not from the RFC: it is what
    /// `Participant::handle_wallclock` promises.
    ///
    /// The leap second is that of Table 1 in RFC 7164. The participant joins at 23:59:57.5, so
    /// the two seconds are from 1,500 to 3,500 milliseconds. In them, a report becomes due,
    /// the participant leaves, or its SSRC identifier collides. Written in them, the sender
    /// report is from 23:59:59. Written as `handle_wallclock` says, it is from the new
    /// reading, 00:00:00.
    #[test]
    fn a_sender_report_can_wait_until_a_leap_second_is_over() {
        /// 2012-07-01 00:00:00 UTC.
        const MIDNIGHT: u32 = 3_550_089_600;
        const JOINING: ntp::Timestamp = ntp::Timestamp::new(MIDNIGHT - 3, 1 << 31);
        const REPORT: [rtcp::PacketType; 2] = [
            rtcp::PacketType::SENDER_REPORT,
            rtcp::PacketType::SOURCE_DESCRIPTION,
        ];
        const REPORT_AND_BYE: [rtcp::PacketType; 3] = [
            rtcp::PacketType::SENDER_REPORT,
            rtcp::PacketType::SOURCE_DESCRIPTION,
            rtcp::PacketType::GOODBYE,
        ];

        let nothing: fn(&mut Participant<4, 2>) = |_| {};
        let leave: fn(&mut Participant<4, 2>) = |participant| participant.leave(at(2_000));
        let collide: fn(&mut Participant<4, 2>) = |participant| {
            receive_packets(participant, [(2_000, (100, PCMU, 10, 0))]);
            participant.handle_ssrc(SsrcIdentifier::new(101));
        };
        for (event, packet_types) in [
            (nothing, REPORT.as_slice()),
            (leave, &REPORT_AND_BYE),
            (collide, &REPORT_AND_BYE),
        ] {
            let mut hasty = sender_without_transmission(JOINING, 2_100, event);
            let (early_packet_types, early) = transmit_sender_report(&mut hasty);
            assert_eq!(early_packet_types, packet_types);
            assert_eq!(early.seconds(), MIDNIGHT - 1);

            let midnight = ntp::Timestamp::new(MIDNIGHT, 0);
            let mut participant = sender_without_transmission(JOINING, 3_500, event);
            participant.handle_wallclock(at(3_500), midnight);
            participant.handle_timeout(at(3_500));
            assert_eq!(
                transmit_sender_report(&mut participant),
                (packet_types.to_vec(), midnight)
            );
        }
    }

    /// The report is at 2,052.07 milliseconds, so its RTP timestamp is
    /// 640 + (2,052.07 - 80) * 8 = 16,416.
    #[test]
    fn the_timestamp_of_a_packet_that_is_sent_can_go_back() {
        let mut participant = participant();
        for (now_ms, timestamp, sampling_ms) in [(100, 800, 100), (120, 640, 80)] {
            let ssrc = participant.send_rtp_packet(
                at(now_ms),
                Timestamp::new(timestamp),
                at(sampling_ms),
                CLOCK_RATE,
                160,
            );
            assert_eq!(ssrc, Some(SsrcIdentifier::new(100)));
        }
        let octets = next_report(&mut participant, 120);
        let compound = rtcp::CompoundPacket::from_bytes(&octets).unwrap();
        let report = rtcp::SenderReport::try_from(compound.iter().next().unwrap()).unwrap();
        assert_eq!(report.sender_info.rtp_timestamp, Timestamp::new(16_416));
        assert_eq!(report.sender_info.packet_count, 2);
    }

    /// The third packet of the first identifier is 30 milliseconds late, which is 240
    /// timestamp units: the jitter is 240 / 16 = 15. Three packets before it are lost.
    #[test]
    fn a_source_with_a_new_identifier_starts_with_new_statistics() {
        let mut participant = participant();
        receive_all(
            &mut participant,
            1,
            [(0, 10, 0), (20, 11, 160), (130, 15, 800)],
        );
        let ntp_timestamp = ntp::Timestamp::new(1, 0);
        receive_sender_report(&mut participant, 130, ADDRESS_A, 1, ntp_timestamp);
        let before = only_report_block(&next_report(&mut participant, 130));
        assert_eq!(before.cumulative_lost, rtcp::CumulativeLost::saturating(3));
        assert_eq!(before.interarrival_jitter, 15);
        assert_eq!(before.last_sr, ntp_timestamp.compact());

        receive_all(&mut participant, 2, [(3_020, 16, 960), (3_040, 17, 1_120)]);
        let after = only_report_block(&next_report(&mut participant, 3_040));
        assert_eq!(after, block_without_loss(2, 17));
    }

    /// The third packet is 10 milliseconds late, which is 80 timestamp units: J is
    /// 80 / 16 = 5. The fourth packet is as late as the third, so D is 0: J is
    /// 5 - 5 / 16 = 4.69.
    #[test]
    fn each_report_has_the_jitter_at_its_time() {
        let mut participant = participant();
        receive_all(
            &mut participant,
            1,
            [(0, 10, 0), (20, 11, 160), (50, 12, 320)],
        );
        let first = only_report_block(&next_report(&mut participant, 50));
        assert_eq!(first.interarrival_jitter, 5);

        receive_all(&mut participant, 1, [(3_000, 13, 23_920)]);
        let second = only_report_block(&next_report(&mut participant, 3_000));
        assert_eq!(second.interarrival_jitter, 4);
    }

    /// The timeout is five times Td, which is 5 seconds. The last packet of the first source
    /// is at 20 milliseconds, so the source times out after 25,020 milliseconds.
    #[test]
    fn another_source_takes_over_an_identifier_that_has_timed_out() {
        let mut participant = participant();
        receive_sender_report(&mut participant, 0, ADDRESS_A, 1, ntp::Timestamp::new(1, 0));
        for (arrival_ms, from, sequence_number, received) in [
            (0, ADDRESS_A, 10, Ok(())),
            (20, ADDRESS_A, 11, Ok(())),
            (25_020, ADDRESS_B, 50, Err(session::Error::CollisionOrLoop)),
            (25_021, ADDRESS_B, 50, Ok(())),
            (25_040, ADDRESS_B, 51, Ok(())),
        ] {
            participant.handle_timeout(at(arrival_ms));
            let packet = (1, PCMU, sequence_number, 0);
            assert_eq!(
                receive_rtp(&mut participant, arrival_ms, from, packet),
                received
            );
        }
        receive_sender_report(
            &mut participant,
            25_040,
            ADDRESS_B,
            1,
            ntp::Timestamp::new(2, 0),
        );

        let block = only_report_block(&next_report(&mut participant, 25_040));
        assert_eq!(
            block.extended_highest_sequence_number,
            rtcp::ExtendedSequenceNumber::new(51)
        );
        assert_eq!(block.last_sr, ntp::Timestamp::new(2, 0).compact());
    }

    /// `rtpsend` of rtptools made the same compound packet from a description: a receiver
    /// report with 31 report blocks, one with 9, and an SDES packet.
    #[test]
    fn additional_receiver_reports_are_those_of_rtpsend() {
        let mut participant = participant_with::<40>([(PCMU, CLOCK_RATE), (PCMA, CLOCK_RATE)]);
        for ssrc in 1..=40_u16 {
            for sequence_number in [ssrc - 1, ssrc] {
                let packet = (ssrc.into(), PCMU, sequence_number, 0);
                receive_rtp(&mut participant, 0, ADDRESS_A, packet).unwrap();
            }
        }
        assert_eq!(
            next_report(&mut participant, 0),
            include_bytes!("fixtures/rtpsend/compound-additional-report.bin")
        );
    }
}
