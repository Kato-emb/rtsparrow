//! Reading an RTP packet as a receiver does: decoding alone; decoding and the
//! fields an RTP session reads; decoding and every accessor; and comparing and
//! hashing two packets read from equal bytes.
//!
//! The inputs are the unit tests' test data: an H.264 fragmentation unit of
//! MTU size, a small PCMU packet, and a packet with 15 CSRC identifiers, a
//! header extension of two-byte elements, and padding.

use std::hash::{BuildHasher, RandomState};
use std::hint::black_box;

use criterion::{BenchmarkId, Criterion};
use rtsparrow_rtp::packet::Packet;

const INPUTS: [(&str, &[u8]); 3] = [
    (
        "h264",
        include_bytes!("../tests/fixtures/ffmpeg/h264/0001.bin"),
    ),
    (
        "pcmu",
        include_bytes!("../tests/fixtures/ffmpeg/pcmu/0000.bin"),
    ),
    (
        "csrc_and_extension",
        include_bytes!("../tests/fixtures/aiortc/packets/0001.bin"),
    ),
];

/// Reads the fields an RTP session reads of every packet, and the payload.
fn read_session_fields(packet: &Packet<'_>) {
    black_box((
        packet.sequence_number(),
        packet.timestamp(),
        packet.ssrc(),
        packet.payload_type(),
        packet.marker(),
        packet.payload(),
    ));
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();

    let mut group = criterion.benchmark_group("decode");
    for (name, input) in INPUTS {
        group.bench_with_input(
            BenchmarkId::from_parameter(name),
            input,
            |bencher, input| {
                bencher.iter(|| black_box(Packet::decode(black_box(input))));
            },
        );
    }
    group.finish();

    let mut group = criterion.benchmark_group("decode_and_session_fields");
    for (name, input) in INPUTS {
        group.bench_with_input(
            BenchmarkId::from_parameter(name),
            input,
            |bencher, input| {
                bencher.iter(|| {
                    let Ok(packet) = Packet::decode(black_box(input)) else {
                        return;
                    };
                    read_session_fields(&packet);
                });
            },
        );
    }
    group.finish();

    let mut group = criterion.benchmark_group("decode_and_every_accessor");
    for (name, input) in INPUTS {
        group.bench_with_input(
            BenchmarkId::from_parameter(name),
            input,
            |bencher, input| {
                bencher.iter(|| {
                    let Ok(packet) = Packet::decode(black_box(input)) else {
                        return;
                    };
                    read_session_fields(&packet);
                    black_box(packet.as_bytes());
                    for csrc in packet.csrc_list() {
                        black_box(csrc);
                    }
                    let Some(header_extension) = packet.header_extension() else {
                        return;
                    };
                    black_box((
                        header_extension.defined_by_profile(),
                        header_extension.data(),
                    ));
                    let Some(elements) = header_extension.elements() else {
                        return;
                    };
                    black_box((elements.form(), elements.appbits()));
                    for element in elements.iter() {
                        let Ok(element) = element else {
                            break;
                        };
                        black_box((element.id(), element.data()));
                    }
                });
            },
        );
    }
    group.finish();

    let mut group = criterion.benchmark_group("eq_and_hash");
    let hasher = RandomState::new();
    for (name, input) in INPUTS {
        // Why not decode `input` twice: a receiver compares packets read from
        // different datagrams, not one buffer with itself.
        let copy = input.to_vec();
        let (Ok(packet), Ok(other)) = (Packet::decode(input), Packet::decode(&copy)) else {
            continue;
        };
        group.bench_function(BenchmarkId::from_parameter(name), |bencher| {
            bencher.iter(|| {
                black_box((
                    black_box(&packet) == black_box(&other),
                    hasher.hash_one(black_box(&packet)),
                ));
            });
        });
    }
    group.finish();

    criterion.final_summary();
}
