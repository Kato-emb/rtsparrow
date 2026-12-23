//! Decodes arbitrary octets as a compound RTCP packet, and checks that each
//! packet it accepts, and each report, source description, goodbye and
//! application-defined packet read from one, encodes to octets that decode to the
//! same value. The chunks of a source description and the identifiers of a
//! goodbye, pushed to a buffer one by one, and the private extensions in the
//! chunks must also encode to the octets they were read from.
//!
//! Run it at the root of the repository, with `cargo-fuzz` installed:
//!
//! ```sh
//! cargo +nightly-2026-10-13 fuzz run rtcp_compound_packet -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::rtcp::{
    ApplicationDefined, ByeSourcesBuf, CompoundPacket, Goodbye, Packet, ReceiverReport,
    SdesChunksBuf, SdesPrivateExtension, SenderReport, SourceDescription,
};

/// The room for the chunks of one packet: as many octets as libFuzzer puts in an
/// input by default. Longer chunks are not pushed.
const CHUNKS_LEN: usize = 4096;

/// Decodes octets that hold exactly one packet.
fn decode_one(octets: &[u8]) -> Packet<'_> {
    let mut packets = CompoundPacket::from_bytes(octets).unwrap().iter();
    let packet = packets.next().unwrap();
    assert_eq!(packets.next(), None);
    packet
}

fuzz_target!(|data: &[u8]| {
    let Ok(compound) = CompoundPacket::from_bytes(data) else {
        return;
    };
    let mut rest = data;
    for packet in compound {
        let len = packet.encoded_len();
        let (octets, after) = rest.split_at(len);
        rest = after;

        // Not compared with `octets`: the content of the padding is not kept.
        let mut buf = vec![0; len];
        assert_eq!(packet.encode_into(&mut buf), Ok(len));
        assert_eq!(decode_one(&buf), packet);

        if let Ok(report) = SenderReport::try_from(packet) {
            let len = report.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(report.encode_into(&mut buf), Ok(len));
            assert_eq!(SenderReport::try_from(decode_one(&buf)), Ok(report));
            if packet.padding == 0 {
                assert_eq!(buf, octets);
            }
        }
        if let Ok(report) = ReceiverReport::try_from(packet) {
            let len = report.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(report.encode_into(&mut buf), Ok(len));
            assert_eq!(ReceiverReport::try_from(decode_one(&buf)), Ok(report));
            if packet.padding == 0 {
                assert_eq!(buf, octets);
            }
        }
        if let Ok(description) = SourceDescription::try_from(packet) {
            let len = description.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(description.encode_into(&mut buf), Ok(len));
            assert_eq!(
                SourceDescription::try_from(decode_one(&buf)),
                Ok(description)
            );
            if packet.padding == 0 {
                assert_eq!(buf, octets);
            }

            let chunks = description.chunks;
            if chunks.as_bytes().len() <= CHUNKS_LEN {
                let mut pushed = SdesChunksBuf::<CHUNKS_LEN>::new();
                for chunk in chunks {
                    assert_eq!(pushed.push(chunk.ssrc, chunk.items), Ok(()));
                }
                assert_eq!(pushed.as_bytes(), chunks.as_bytes());
            }

            for item in chunks.iter().flat_map(|chunk| chunk.items) {
                if let Ok(extension) = SdesPrivateExtension::try_from(item) {
                    let len = extension.encoded_len();
                    let mut buf = vec![0; len];
                    assert_eq!(extension.encode_into(&mut buf), Ok(len));
                    assert_eq!(buf, item.text);
                }
            }
        }
        if let Ok(goodbye) = Goodbye::try_from(packet) {
            let len = goodbye.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(goodbye.encode_into(&mut buf), Ok(len));
            assert_eq!(Goodbye::try_from(decode_one(&buf)), Ok(goodbye));
            if packet.padding == 0 {
                if len == octets.len() {
                    assert_eq!(buf, octets);
                } else {
                    // A reason of length zero is not written. The headers are not
                    // compared: their lengths differ.
                    assert!(goodbye.reason.is_empty());
                    assert_eq!(len + 4, octets.len());
                    assert_eq!(buf[4..], octets[4..len]);
                }
            }

            let sources = goodbye.sources;
            let mut pushed = ByeSourcesBuf::new();
            for source in sources {
                assert_eq!(pushed.push(source), Ok(()));
            }
            assert_eq!(pushed.as_bytes(), sources.as_bytes());
            assert_eq!(ByeSourcesBuf::from(sources), pushed);
        }
        if let Ok(app) = ApplicationDefined::try_from(packet) {
            let len = app.encoded_len();
            let mut buf = vec![0; len];
            assert_eq!(app.encode_into(&mut buf), Ok(len));
            assert_eq!(ApplicationDefined::try_from(decode_one(&buf)), Ok(app));
            if packet.padding == 0 {
                assert_eq!(buf, octets);
            }
        }
    }
    assert!(rest.is_empty());
});
