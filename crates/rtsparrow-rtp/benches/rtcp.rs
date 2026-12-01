//! Reading compound RTCP packets as a receiver does: every packet of a
//! compound packet; the sender info of a sender report; every reception report
//! block; and every item of a source description. And writing a sender report
//! and a receiver report of 31 report blocks.
//!
//! The inputs are the unit tests' test data: a sender report and a source
//! description from `FFmpeg`, receiver reports from `aiortc` with 1, 0 and 31
//! report blocks, each followed by a source description, a goodbye, or
//! nothing, and source descriptions of three chunks from `aiortc` and
//! `webrtc-rs`.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion};

/// What one benchmark group does with each input.
type Operation = fn(&[u8]);
use rtsparrow_rtp::rtcp::{CompoundPacket, Packet, ReceptionReportBlock};

const INPUTS: [(&str, &[u8]); 6] = [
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
        for item in description.items() {
            let Ok(item) = item else {
                break;
            };
            black_box((item.ssrc(), item.item_type(), item.text()));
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

    // The values to write are read from the same inputs, outside the
    // measurement.
    let [
        (sender_report_name, sender_report),
        _,
        _,
        (receiver_report_name, receiver_report),
        ..,
    ] = INPUTS;
    let mut group = criterion.benchmark_group("encode");
    let mut dst = [0_u8; 1500];
    if let Ok((Packet::SenderReport(report), _)) = Packet::decode(sender_report) {
        group.bench_function(BenchmarkId::from_parameter(sender_report_name), |bencher| {
            bencher.iter(|| black_box(&report).encode(black_box(&mut dst)));
        });
    }
    if let Ok((Packet::ReceiverReport(report), _)) = Packet::decode(receiver_report) {
        group.bench_function(
            BenchmarkId::from_parameter(receiver_report_name),
            |bencher| {
                bencher.iter(|| black_box(&report).encode(black_box(&mut dst)));
            },
        );
    }
    group.finish();
    criterion.final_summary();
}
