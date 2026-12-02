//! Taking series of RTP packets into a new session, as a receiver does: the
//! packets of one source in order, and of several sources taking turns. Each is
//! measured per packet. The session is created before the measurement; adding
//! its sources is measured, and over the long series it is a small share.
//! Each packet arrives a millisecond after the one before, and its source
//! counts it in its reception statistics once it is valid.
//!
//! The short series are the unit tests' test data: the H.264 packets `FFmpeg`
//! sent, and those taking turns with its PCMU packets; and the packets aiortc
//! wrote of one source that list two contributing sources, which the session
//! tracks from the second packet on, when the source is valid. The long series
//! are built here, as headers alone: one source, and 16 sources taking turns.
//!
//! Writing the compound RTCP packet due after the series of one source and of
//! 16 sources is measured per compound packet; the session has taken the
//! series and its transmission timer has made the packet due before the
//! measurement.

use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput};
use rtsparrow_rtp::packet::PayloadType;
use rtsparrow_rtp::session::{ClockRate, Cname, Config, LowerLayerHeadersLen, Session};

const H264: [&[u8]; 9] = [
    include_bytes!("../tests/fixtures/ffmpeg/h264/0000.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0001.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0002.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0003.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0004.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0005.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0006.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0007.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/h264/0008.bin"),
];
/// Three packets of one source, each listing two CSRC identifiers, 20 octets
/// each; see tests/fixtures/session/README.md.
const CONTRIBUTING_SOURCES: &[u8] =
    include_bytes!("../tests/fixtures/session/packets/contributing_sources.bin");
const PCMU: [&[u8]; 3] = [
    include_bytes!("../tests/fixtures/ffmpeg/pcmu/0000.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/pcmu/0001.bin"),
    include_bytes!("../tests/fixtures/ffmpeg/pcmu/0002.bin"),
];

/// Packets of each source in the series built here.
const PACKETS_PER_SOURCE: u16 = 1024;

/// The fixed headers of packets of payload type 96 from `sources` sources
/// taking turns, each from sequence number 0 on.
fn series_of(sources: u32) -> Vec<Vec<u8>> {
    (0..PACKETS_PER_SOURCE)
        .flat_map(|sequence_number| {
            (0..sources).map(move |ssrc| {
                let [sequence_high, sequence_low] = sequence_number.to_be_bytes();
                let mut bytes = vec![0x80, 96, sequence_high, sequence_low, 0, 0, 0, 0];
                bytes.extend_from_slice(&ssrc.to_be_bytes());
                bytes
            })
        })
        .collect()
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();

    let two_sources: Vec<&[u8]> = H264
        .into_iter()
        .zip(PCMU)
        .flat_map(|(h264, pcmu)| [h264, pcmu])
        .chain(H264.into_iter().skip(PCMU.len()))
        .collect();
    let (one_source_long, sixteen_sources_long) = (series_of(1), series_of(16));
    let one_source_long: Vec<&[u8]> = one_source_long.iter().map(Vec::as_slice).collect();
    let sixteen_sources_long: Vec<&[u8]> = sixteen_sources_long.iter().map(Vec::as_slice).collect();
    let contributing_sources: Vec<&[u8]> = CONTRIBUTING_SOURCES.chunks_exact(20).collect();
    let series: [(&str, &[&[u8]]); 5] = [
        ("one_source", &H264),
        ("two_sources", &two_sources),
        ("contributing_sources", &contributing_sources),
        ("one_source_long", &one_source_long),
        ("sixteen_sources_long", &sixteen_sources_long),
    ];

    #[expect(
        clippy::unwrap_used,
        reason = "96 and 0 are payload types, the clock rates are above 0, and the CNAME is short"
    )]
    let config = Config::new(
        [1; 32],
        Cname::try_from(String::from("receiver@example.com")).unwrap(),
        LowerLayerHeadersLen::UDP_IPV4,
    )
    .with_clock_rate(
        PayloadType::try_from(96).unwrap(),
        ClockRate::try_from(90_000).unwrap(),
    )
    .with_clock_rate(
        PayloadType::try_from(0).unwrap(),
        ClockRate::try_from(8000).unwrap(),
    );

    let mut group = criterion.benchmark_group("handle_rtp_packet");
    for (name, packets) in series {
        group.throughput(Throughput::Elements(
            packets.len().try_into().unwrap_or(u64::MAX),
        ));
        group.bench_with_input(
            BenchmarkId::from_parameter(name),
            packets,
            |bencher, packets| {
                bencher.iter_batched_ref(
                    || Session::join(Duration::ZERO, config.clone()),
                    |session| {
                        let mut now = Duration::ZERO;
                        for bytes in packets {
                            now = now.saturating_add(Duration::from_millis(1));
                            let _ = black_box(
                                session.handle_rtp_packet(black_box(now), black_box(bytes)),
                            );
                        }
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }
    group.finish();

    let mut group = criterion.benchmark_group("poll_transmit");
    for (name, packets) in [
        ("one_source", &H264[..]),
        ("sixteen_sources_long", &sixteen_sources_long),
    ] {
        let mut session = Session::join(Duration::ZERO, config.clone());
        for bytes in packets {
            let _ = session.handle_rtp_packet(Duration::ZERO, bytes);
        }
        let mut buffer = [0; 1500];
        let now = loop {
            let Some(now) = session.poll_timeout() else {
                return;
            };
            session.handle_timeout(now);
            if let Ok(Some(_)) = session.clone().poll_transmit(now, &mut buffer) {
                break now;
            }
        };
        group.bench_with_input(
            BenchmarkId::from_parameter(name),
            &session,
            |bencher, session| {
                bencher.iter_batched_ref(
                    || session.clone(),
                    |session| {
                        let _ = black_box(
                            session.poll_transmit(black_box(now), black_box(&mut buffer)),
                        );
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }
    group.finish();
}
