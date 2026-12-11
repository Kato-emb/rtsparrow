//! Reading and writing an RTCP packet: a sender report with no report block,
//! a receiver report with 31 report blocks, and an application-defined packet
//! with padding.
//!
//! Reading an RTCP packet as a sender report or a receiver report, and writing
//! the report: a sender report with no report block and one with 2, a
//! receiver report with 31 report blocks and one with profile-specific
//! extensions.
//!
//! Reading an RTCP packet as a source description, and writing it: one of one
//! chunk with a CNAME, and one of 31 such chunks.

use std::hint::black_box;

use criterion::{Criterion, criterion_main};
use rtsparrow_rtp::rtcp;

/// The octets that start with each packet, by the name of their case.
const PACKETS: [(&str, &[u8]); 3] = [
    (
        "ffmpeg_0000",
        include_bytes!("../../../fixtures/ffmpeg/rtcp/0000.bin"),
    ),
    (
        "aiortc_0003",
        include_bytes!("../../../fixtures/aiortc/rtcp/0003.bin"),
    ),
    (
        "pion_0000",
        include_bytes!("../../../fixtures/pion/rtcp/0000.bin"),
    ),
];

fn decode_prefix(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_decode_prefix");
    for (case, input) in PACKETS {
        group.bench_function(case, |bencher| {
            bencher.iter(|| rtcp::Packet::decode_prefix(black_box(input)));
        });
    }
    group.finish();
}

fn encode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_encode");
    for (case, input) in PACKETS {
        let packet = first_packet(input);
        let mut output = vec![0; packet.encoded_len()];
        group.bench_function(case, |bencher| {
            bencher.iter(|| {
                black_box(black_box(&packet).encode(&mut output).is_ok());
            });
        });
    }
    group.finish();
}

/// The octets that start with each sender report, by the name of their case.
const SENDER_REPORTS: [(&str, &[u8]); 2] = [
    (
        "ffmpeg_0000",
        include_bytes!("../../../fixtures/ffmpeg/rtcp/0000.bin"),
    ),
    (
        "aiortc_0000",
        include_bytes!("../../../fixtures/aiortc/rtcp/0000.bin"),
    ),
];

/// The octets that start with each receiver report, by the name of their
/// case.
const RECEIVER_REPORTS: [(&str, &[u8]); 2] = [
    (
        "aiortc_0003",
        include_bytes!("../../../fixtures/aiortc/rtcp/0003.bin"),
    ),
    (
        "pion_0014",
        include_bytes!("../../../fixtures/pion/rtcp/0014.bin"),
    ),
];

/// The RTCP packet at the start of `input`.
fn first_packet(input: &[u8]) -> rtcp::Packet<'_> {
    #[expect(
        clippy::unwrap_used,
        reason = "the unit tests read every packet here, and a benchmark has no error to return"
    )]
    let (packet, _) = rtcp::Packet::decode_prefix(input).unwrap();
    packet
}

fn sender_report_try_from(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_sender_report_try_from");
    for (case, input) in SENDER_REPORTS {
        let packet = first_packet(input);
        group.bench_function(case, |bencher| {
            bencher.iter(|| rtcp::SenderReport::try_from(black_box(packet)));
        });
    }
    group.finish();
}

fn sender_report_encode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_sender_report_encode");
    for (case, input) in SENDER_REPORTS {
        #[expect(
            clippy::unwrap_used,
            reason = "the unit tests read every report here, and a benchmark has no error to return"
        )]
        let report = rtcp::SenderReport::try_from(first_packet(input)).unwrap();
        let mut output = vec![0; report.encoded_len()];
        group.bench_function(case, |bencher| {
            bencher.iter(|| {
                black_box(black_box(&report).encode(&mut output).is_ok());
            });
        });
    }
    group.finish();
}

fn receiver_report_try_from(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_receiver_report_try_from");
    for (case, input) in RECEIVER_REPORTS {
        let packet = first_packet(input);
        group.bench_function(case, |bencher| {
            bencher.iter(|| rtcp::ReceiverReport::try_from(black_box(packet)));
        });
    }
    group.finish();
}

fn receiver_report_encode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_receiver_report_encode");
    for (case, input) in RECEIVER_REPORTS {
        #[expect(
            clippy::unwrap_used,
            reason = "the unit tests read every report here, and a benchmark has no error to return"
        )]
        let report = rtcp::ReceiverReport::try_from(first_packet(input)).unwrap();
        let mut output = vec![0; report.encoded_len()];
        group.bench_function(case, |bencher| {
            bencher.iter(|| {
                black_box(black_box(&report).encode(&mut output).is_ok());
            });
        });
    }
    group.finish();
}

/// The octets of each source description, by the name of their case.
const SOURCE_DESCRIPTIONS: [(&str, &[u8]); 2] = [
    (
        "pion_0029",
        include_bytes!("../../../fixtures/pion/rtcp/0029.bin"),
    ),
    (
        "pion_0012",
        include_bytes!("../../../fixtures/pion/rtcp/0012.bin"),
    ),
];

fn source_description_try_from(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_source_description_try_from");
    for (case, input) in SOURCE_DESCRIPTIONS {
        let packet = first_packet(input);
        group.bench_function(case, |bencher| {
            bencher.iter(|| rtcp::SourceDescriptionRef::try_from(black_box(packet)));
        });
    }
    group.finish();
}

fn source_description_encode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("rtcp_source_description_encode");
    for (case, input) in SOURCE_DESCRIPTIONS {
        #[expect(
            clippy::unwrap_used,
            reason = "the unit tests read every source description here, and a benchmark has no \
                      error to return"
        )]
        let description = rtcp::SourceDescriptionRef::try_from(first_packet(input)).unwrap();
        let mut output = vec![0; description.encoded_len()];
        group.bench_function(case, |bencher| {
            bencher.iter(|| {
                black_box(black_box(&description).encode(&mut output).is_ok());
            });
        });
    }
    group.finish();
}

mod group {
    use criterion::criterion_group;

    criterion_group!(
        benches,
        super::decode_prefix,
        super::encode,
        super::sender_report_try_from,
        super::sender_report_encode,
        super::receiver_report_try_from,
        super::receiver_report_encode,
        super::source_description_try_from,
        super::source_description_encode
    );
}
criterion_main!(group::benches);
