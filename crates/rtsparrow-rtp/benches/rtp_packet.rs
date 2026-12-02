//! Reading and writing an RTP packet: a PCMU packet with no CSRC list, header
//! extension or padding, and a packet with 15 CSRC identifiers, a header
//! extension and padding.

use std::hint::black_box;

use criterion::{Criterion, criterion_main};
use rtsparrow_rtp::RtpPacket;

/// The packets, by the name of their case.
const PACKETS: [(&str, &[u8]); 2] = [
    (
        "pcmu",
        include_bytes!("../../../fixtures/ffmpeg/pcmu/0000.bin"),
    ),
    (
        "aiortc_0001",
        include_bytes!("../../../fixtures/aiortc/packets/0001.bin"),
    ),
];

fn decode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("decode");
    for (case, input) in PACKETS {
        group.bench_function(case, |bencher| {
            bencher.iter(|| RtpPacket::decode(black_box(input)));
        });
    }
    group.finish();
}

fn encode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("encode");
    for (case, input) in PACKETS {
        #[expect(
            clippy::unwrap_used,
            reason = "the unit tests read every packet here, and a benchmark has no error to return"
        )]
        let packet = RtpPacket::decode(input).unwrap();
        let mut output = vec![0; input.len()];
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

    criterion_group!(benches, super::decode, super::encode);
}
criterion_main!(group::benches);
