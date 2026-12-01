//! Reading compound RTCP packets as a receiver does: every packet of a
//! compound packet; the sender info of a sender report; every reception report
//! block; and every item of a source description. And writing a sender
//! report, a receiver report of 31 report blocks, and source descriptions of
//! three chunks.
//!
//! The inputs are the unit tests' test data: a sender report and a source
//! description from `FFmpeg`, receiver reports from `aiortc` with 1, 0 and 31
//! report blocks, each followed by a source description, a goodbye, or
//! nothing, source descriptions of three chunks from `aiortc` and
//! `webrtc-rs`, and a sender report, a source description and a goodbye from
//! `FFmpeg`.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion};

/// What one benchmark group does with each input.
type Operation = fn(&[u8]);
/// Which packet of an input the `encode` group writes.
type Select = fn(&Packet<'_>) -> bool;
use rtsparrow_rtp::rtcp::{CompoundPacket, Packet, ReceptionReportBlock};

const INPUTS: [(&str, &[u8]); 7] = [
    (
        "sender_report",
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0001.bin"),
    ),
    (
        "receiver_report_1_block",
        include_bytes!("../tests/fixtures/aiortc/rtcp/0001.bin"),
    ),
    (
        "receiver_report_0_blocks",
        include_bytes!("../tests/fixtures/aiortc/rtcp/0002.bin"),
    ),
    (
        "receiver_report_31_blocks",
        include_bytes!("../tests/fixtures/aiortc/rtcp/0003.bin"),
    ),
    (
        "source_description_7_items",
        include_bytes!("../tests/fixtures/aiortc/rtcp/0004.bin"),
    ),
    (
        "source_description_9_items",
        include_bytes!("../tests/fixtures/webrtc-rs/rtcp/0000.bin"),
    ),
    (
        "sender_report_goodbye",
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0003.bin"),
    ),
];

/// Reads every packet of the compound packet, without looking into it.
fn read_packets(bytes: &[u8]) {
    for packet in CompoundPacket::new(bytes).iter() {
        black_box(&packet);
    }
}

/// Reads the sender info of every sender report of the compound packet.
fn read_sender_info(bytes: &[u8]) {
    for packet in CompoundPacket::new(bytes).iter() {
        let Ok(Packet::SenderReport(report)) = packet else {
            continue;
        };
        black_box((
            report.ssrc,
            report.ntp_timestamp,
            report.rtp_timestamp,
            report.sender_packet_count,
            report.sender_octet_count,
        ));
    }
}

/// Reads every field of every reception report block of the compound packet.
fn read_report_blocks(bytes: &[u8]) {
    for packet in CompoundPacket::new(bytes).iter() {
        match packet {
            Ok(Packet::SenderReport(report)) => read_blocks(&report.report_blocks),
            Ok(Packet::ReceiverReport(report)) => read_blocks(&report.report_blocks),
            Ok(_) | Err(_) => {}
        }
    }
}

/// Reads every SDES item of every source description of the compound packet.
fn read_items(bytes: &[u8]) {
    for packet in CompoundPacket::new(bytes).iter() {
        let Ok(Packet::SourceDescription(description)) = packet else {
            continue;
        };
        for chunk in &description.chunks {
            for item in &chunk.items {
                black_box((chunk.ssrc, item.item_type, item.text));
            }
        }
    }
}

/// Reads every field of `blocks`.
fn read_blocks(blocks: &[ReceptionReportBlock]) {
    for block in blocks {
        black_box((
            block.ssrc,
            block.fraction_lost,
            block.cumulative_number_of_packets_lost,
            block.extended_highest_sequence_number_received,
            block.interarrival_jitter,
            block.last_sr_timestamp,
            block.delay_since_last_sr,
        ));
    }
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let operations: [(&str, Operation); 4] = [
        ("read_packets", read_packets),
        ("read_sender_info", read_sender_info),
        ("read_report_blocks", read_report_blocks),
        ("read_items", read_items),
    ];
    for (group_name, operation) in operations {
        let mut group = criterion.benchmark_group(group_name);
        for (name, input) in INPUTS {
            group.bench_with_input(
                BenchmarkId::from_parameter(name),
                input,
                |bencher, input| {
                    bencher.iter(|| operation(black_box(input)));
                },
            );
        }
        group.finish();
    }

    let [
        (sender_report_name, sender_report),
        _,
        _,
        (receiver_report_name, receiver_report),
        (aiortc_description_name, aiortc_description),
        (webrtc_rs_description_name, webrtc_rs_description),
        _,
    ] = INPUTS;
    let selected: [(&str, &[u8], Select); 4] = [
        (sender_report_name, sender_report, |packet| {
            matches!(packet, Packet::SenderReport(_))
        }),
        (receiver_report_name, receiver_report, |packet| {
            matches!(packet, Packet::ReceiverReport(_))
        }),
        (aiortc_description_name, aiortc_description, |packet| {
            matches!(packet, Packet::SourceDescription(_))
        }),
        (
            webrtc_rs_description_name,
            webrtc_rs_description,
            |packet| matches!(packet, Packet::SourceDescription(_)),
        ),
    ];
    let mut group = criterion.benchmark_group("encode");
    let mut dst = [0_u8; 1500];
    for (name, input, select) in selected {
        let packet = CompoundPacket::new(input)
            .iter()
            .filter_map(Result::ok)
            .find(select);
        if let Some(packet) = packet {
            group.bench_function(BenchmarkId::from_parameter(name), |bencher| {
                bencher.iter(|| black_box(&packet).encode(black_box(&mut dst)));
            });
        }
    }
    group.finish();
    criterion.final_summary();
}
