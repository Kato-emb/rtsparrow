# RTCP packets written and read by webrtc-rs

FFmpeg sends neither several chunks or items in a source description nor a
reason for leaving in a goodbye, and aiortc writes no reason for leaving.
These compound RTCP packets were written by webrtc-rs, a Rust implementation
of RTCP independent of this repository, and read back by it.

- The `rtcp` crate of webrtc-rs, version 0.17.3, built with Rust 1.100.
- Taken on 2026-12-01.
- `rtcp/NNNN.bin`: one compound packet each, as `rtcp::packet::marshal` wrote
  it.

| Packet | Contents |
|---|---|
| `0000` | empty receiver report; source description of 3 chunks: 3 items, 1 item, and an item of 255 octets with one of 0 |
| `0001` | empty receiver report; goodbye of 2 sources with a reason for leaving |
| `0002` | empty receiver report; goodbye of 1 source with a reason for leaving |

## Procedure

A program of its own, outside this repository:

```toml
[package]
name = "webrtc-rtcp-fixtures"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]

[dependencies]
rtcp = "=0.17.3"
bytes = "1"
```

```rust
//! Writes compound RTCP packets with webrtc-rs `rtcp`, reads each back with
//! the same crate, and prints what it reads.
use bytes::Bytes;
use rtcp::goodbye::Goodbye;
use rtcp::packet::{marshal, unmarshal, Packet};
use rtcp::receiver_report::ReceiverReport;
use rtcp::source_description::{SdesType, SourceDescription, SourceDescriptionChunk, SourceDescriptionItem};

fn item(sdes_type: SdesType, text: &[u8]) -> SourceDescriptionItem {
    SourceDescriptionItem { sdes_type, text: Bytes::copy_from_slice(text) }
}

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("output directory"));
    let receiver_report = || -> Box<dyn Packet + Send + Sync> {
        Box::new(ReceiverReport { ssrc: 0x0a0b_0c0d, reports: vec![], profile_extensions: Bytes::new() })
    };
    let long_note: Vec<u8> = (0..255).map(|i| b'a' + (i % 26) as u8).collect();
    let compounds: Vec<Vec<Box<dyn Packet + Send + Sync>>> = vec![
        vec![
            receiver_report(),
            Box::new(SourceDescription {
                chunks: vec![
                    SourceDescriptionChunk {
                        source: 0x0a0b_0c0d,
                        items: vec![
                            item(SdesType::SdesCname, b"receiver@example.test"),
                            item(SdesType::SdesName, b"Receiver"),
                            item(SdesType::SdesTool, b"webrtc-rs rtcp"),
                        ],
                    },
                    SourceDescriptionChunk { source: 0x1234_5678, items: vec![item(SdesType::SdesCname, b"a")] },
                    SourceDescriptionChunk {
                        source: 0x8765_4321,
                        items: vec![item(SdesType::SdesNote, &long_note), item(SdesType::SdesEmail, b"")],
                    },
                ],
            }),
        ],
        vec![
            receiver_report(),
            Box::new(Goodbye { sources: vec![0x0a0b_0c0d, 0x1234_5678], reason: Bytes::from_static(b"camera malfunction") }),
        ],
        vec![
            receiver_report(),
            Box::new(Goodbye { sources: vec![0x0a0b_0c0d], reason: Bytes::from_static(b"bye") }),
        ],
    ];
    for (index, packets) in compounds.iter().enumerate() {
        let data = marshal(packets).expect("marshal");
        std::fs::write(out.join(format!("{index:04}.bin")), &data).expect("write");
        let mut read = data.clone();
        println!("== {index:04}.bin ({} octets)", data.len());
        for packet in unmarshal(&mut read).expect("unmarshal") {
            if let Some(sdes) = packet.as_any().downcast_ref::<SourceDescription>() {
                for chunk in &sdes.chunks {
                    println!("sdes chunk 0x{:08x}", chunk.source);
                    for item in &chunk.items {
                        println!("  item {} len {} {:?}", item.sdes_type as u8, item.text.len(), String::from_utf8_lossy(&item.text));
                    }
                }
            } else if let Some(bye) = packet.as_any().downcast_ref::<Goodbye>() {
                let sources: Vec<String> = bye.sources.iter().map(|s| format!("0x{s:08x}")).collect();
                println!("bye sources {sources:?} reason {:?}", String::from_utf8_lossy(&bye.reason));
            } else if let Some(rr) = packet.as_any().downcast_ref::<ReceiverReport>() {
                println!("rr 0x{:08x} blocks {}", rr.ssrc, rr.reports.len());
            }
        }
    }
}
```

`cargo run -- rtcp` writes the files and prints what webrtc-rs reads from each.
For a source description, each item is its type, its length and its text; for
a goodbye, the sources and the reason for leaving:

```
== 0000.bin (340 octets)
rr 0x0a0b0c0d blocks 0
sdes chunk 0x0a0b0c0d
  item 1 len 21 "receiver@example.test"
  item 2 len 8 "Receiver"
  item 6 len 14 "webrtc-rs rtcp"
sdes chunk 0x12345678
  item 1 len 1 "a"
sdes chunk 0x87654321
  item 7 len 255 "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu"
  item 3 len 0 ""
== 0001.bin (40 octets)
rr 0x0a0b0c0d blocks 0
bye sources ["0x0a0b0c0d", "0x12345678"] reason "camera malfunction"
== 0002.bin (20 octets)
rr 0x0a0b0c0d blocks 0
bye sources ["0x0a0b0c0d"] reason "bye"
```

## Other readers

aiortc 1.17.0 (see `../aiortc/README.md`) read the same packets with
`RtcpPacket.parse`. For a source description, each chunk is its SSRC and its
items as (type, text in hex); for a goodbye, the sources. aiortc does not read
a reason for leaving:

```
{"file": "webrtc-rs 0000.bin", "packets": [{"type": "RtcpRrPacket"}, {"type": "SDES", "chunks": [["0x0a0b0c0d", [[1, "7265636569766572406578616d706c652e74657374"], [2, "5265636569766572"], [6, "7765627274632d72732072746370"]]], ["0x12345678", [[1, "61"]]], ["0x87654321", [[7, "6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475"], [3, ""]]]]}]}
{"file": "webrtc-rs 0001.bin", "packets": [{"type": "RtcpRrPacket"}, {"type": "BYE", "sources": ["0x0a0b0c0d", "0x12345678"]}]}
{"file": "webrtc-rs 0002.bin", "packets": [{"type": "RtcpRrPacket"}, {"type": "BYE", "sources": ["0x0a0b0c0d"]}]}
```

tcpdump 4.99.6, as `../ffmpeg/README.md` describes, prints the length of each
packet in octets and the first SSRC or CSRC only:

```
rr 168496141 sdes 332 168496141
rr 168496141 bye 32 168496141
rr 168496141 bye 12 168496141
```
