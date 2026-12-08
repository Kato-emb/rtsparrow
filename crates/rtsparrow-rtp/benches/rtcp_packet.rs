//! Reading and writing an RTCP packet: a sender report with no report block,
//! a receiver report with 31 report blocks, and an application-defined packet
//! with padding.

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
        #[expect(
            clippy::unwrap_used,
            reason = "the unit tests read every packet here, and a benchmark has no error to return"
        )]
        let (packet, _) = rtcp::Packet::decode_prefix(input).unwrap();
        let mut output = vec![0; packet.encoded_len()];
        group.bench_function(case, |bencher| {
            bencher.iter(|| {
                black_box(black_box(&packet).encode(&mut output).is_ok());
            });
        });
    }
    group.finish();
}

mod group {
    use criterion::criterion_group;

    criterion_group!(benches, super::decode_prefix, super::encode);
}
criterion_main!(group::benches);
