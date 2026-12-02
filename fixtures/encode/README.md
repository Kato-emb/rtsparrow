# What aiortc, Pion and webrtc-rs read from packets this crate wrote

A record of checking what `encode` writes against readers independent of this
repository: aiortc and Pion for the reports below, and Pion and webrtc-rs for
[a goodbye with an empty reason for leaving](#a-goodbye-with-an-empty-reason-for-leaving). The values were built in a program, without
reading anything, and written with `encode` into files outside the repository;
both readers read every field as the value written. The files are not
committed: the unit tests compare `encode` with octets that independent
implementations wrote (`../pion/rtcp/0004.bin` to `0007.bin`, and
`../aiortc/rtcp/0005.bin` and `0006.bin`), and the octets read here are the
same as those Pion wrote from the same values, given beside each file below.

- Taken on 2026-12-01.
- One file a packet, or a receiver report followed by one more packet.

| File | Contents | The same octets as |
|---|---|---|
| `0000` | sender report with 3 report blocks, of cumulative numbers of packets lost -1, -8388608 and 8388607, and 8 octets of profile-specific extensions | `../pion/rtcp/0006.bin` |
| `0001` | receiver report with 31 report blocks | `../pion/rtcp/0005.bin`, `../aiortc/rtcp/0006.bin` |
| `0002` | receiver report with no report block, then a packet of type 210, which this crate has no type for, of count 7 and 8 octets after its RTCP header | `../pion/rtcp/0007.bin` |

## Procedure

A Cargo project of its own, outside this repository, with a `[workspace]` of
its own and `rtsparrow-rtp` as a path dependency. `cargo run -- <dir>` writes
the files into `<dir>`:

```rust
//! Writes the RTCP packets of the table from values, into a directory.
use rtsparrow_rtp::packet::{Ssrc, Timestamp};
use rtsparrow_rtp::rtcp::{NtpTimestamp, PacketType, ReceiverReport, ReceptionReportBlock, SenderReport, Unknown};

fn block(ssrc: u32, fraction_lost: u8, lost: i32, extended: u32, jitter: u32, lsr: u32, dlsr: u32) -> ReceptionReportBlock {
    ReceptionReportBlock {
        ssrc: Ssrc::from(ssrc),
        fraction_lost,
        cumulative_number_of_packets_lost: lost,
        extended_highest_sequence_number_received: extended,
        interarrival_jitter: jitter,
        last_sr_timestamp: lsr,
        delay_since_last_sr: dlsr,
    }
}

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    let mut buffer = [0_u8; 1500];

    let sender_report = SenderReport {
        ssrc: Ssrc::from(0x1234_5678),
        ntp_timestamp: NtpTimestamp::from(0xeeb8_0da0_0123_4567),
        rtp_timestamp: Timestamp::from(0x8000_0001),
        sender_packet_count: 0xffff_ffff,
        sender_octet_count: 0x0102_0304,
        report_blocks: vec![
            block(0x0a0b_0c0d, 128, -1, 0x0003_0005, 42, 0x0da0_0123, 0x0002_8000),
            block(0x8765_4321, 0, -8_388_608, 0, 0xffff_ffff, 0, 0),
            block(0x1111_1111, 255, 8_388_607, 0xffff_ffff, 0, 0xffff_ffff, 0xffff_ffff),
        ],
        profile_specific_extensions: &[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
    };
    let written = sender_report.encode(&mut buffer).unwrap();
    std::fs::write(out.join("0000.bin"), &buffer[..written]).unwrap();

    let full = ReceiverReport {
        ssrc: Ssrc::from(0x0a0b_0c0d),
        report_blocks: (0..31_u32)
            .map(|i| block(0x0200_0000 | i, (i * 8) as u8, i as i32 * 1000 - 15000, 0x0005_0000 | i, i, i << 16, i))
            .collect(),
        profile_specific_extensions: &[],
    };
    let written = full.encode(&mut buffer).unwrap();
    std::fs::write(out.join("0001.bin"), &buffer[..written]).unwrap();

    let empty = ReceiverReport { ssrc: Ssrc::from(0x0a0b_0c0d), report_blocks: vec![], profile_specific_extensions: &[] };
    let unknown = Unknown { packet_type: PacketType::from(210), count: 7, contents: &[1, 2, 3, 4, 5, 6, 7, 8] };
    let first = empty.encode(&mut buffer).unwrap();
    let second = unknown.encode(&mut buffer[first..]).unwrap();
    std::fs::write(out.join("0002.bin"), &buffer[..first + second]).unwrap();
}
```

## What aiortc read

aiortc 1.17.0, in a virtual environment made with `uv`, Python 3.14. aiortc
reads a sender or receiver report only when it ends after its report blocks,
and skips a packet of a type it does not know, so the program finds each packet
by its length field, gives aiortc the report without its profile-specific
extensions, and prints the extensions and the other packets as they are.
`python aiortc_read.py <dir>`:

```python
"""Read the RTCP packets of each <dir>/*.bin with aiortc, and print what it reads.

aiortc reads a sender or receiver report only when it ends after its report
blocks, so each packet is found by its length field here, and aiortc is given
the report without the profile-specific extensions, which are printed as they are.
"""
import json, pathlib, struct, sys
from aiortc import rtp

def describe(packet):
    info = {"type": type(packet).__name__, "ssrc": f"0x{packet.ssrc:08x}",
            "reports": [[f"0x{r.ssrc:08x}", r.fraction_lost, r.packets_lost, f"0x{r.highest_sequence:08x}",
                         r.jitter, f"0x{r.lsr:08x}", f"0x{r.dlsr:08x}"] for r in packet.reports]}
    if isinstance(packet, rtp.RtcpSrPacket):
        s = packet.sender_info
        info["sender_info"] = [f"0x{s.ntp_timestamp:016x}", f"0x{s.rtp_timestamp:08x}", s.packet_count, s.octet_count]
    return info

for path in sorted(pathlib.Path(sys.argv[1]).glob("*.bin")):
    data, pos, packets = path.read_bytes(), 0, []
    while pos < len(data):
        first, packet_type, length = struct.unpack_from("!BBH", data, pos)
        count, payload = first & 0x1F, data[pos + 4 : pos + 4 + 4 * length]
        pos += 4 + 4 * length
        head = {rtp.RTCP_SR: 24, rtp.RTCP_RR: 4}.get(packet_type)
        if head is None:
            packets.append({"version": first >> 6, "padding": (first >> 5) & 1, "packet_type": packet_type,
                            "count": count, "contents": payload.hex()})
            continue
        end = head + 24 * count
        parse = rtp.RtcpSrPacket.parse if packet_type == rtp.RTCP_SR else rtp.RtcpRrPacket.parse
        info = describe(parse(payload[:end], count))
        info["profile_specific_extensions"] = payload[end:].hex()
        info["version"], info["padding"] = first >> 6, (first >> 5) & 1
        packets.append(info)
    print(json.dumps({"file": path.name, "length": len(data), "packets": packets}))
```

Each report block is the SSRC, the fraction lost, the cumulative number of
packets lost, the extended highest sequence number received, the interarrival
jitter, the last SR timestamp and the delay since last SR; the sender info is
the NTP timestamp, the RTP timestamp, and the sender's packet and octet counts:

```
{"file": "0000.bin", "length": 108, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "reports": [["0x0a0b0c0d", 128, -1, "0x00030005", 42, "0x0da00123", "0x00028000"], ["0x87654321", 0, -8388608, "0x00000000", 4294967295, "0x00000000", "0x00000000"], ["0x11111111", 255, 8388607, "0xffffffff", 0, "0xffffffff", "0xffffffff"]], "sender_info": ["0xeeb80da001234567", "0x80000001", 4294967295, 16909060], "profile_specific_extensions": "e0e1e2e3e4e5e6e7", "version": 2, "padding": 0}]}
{"file": "0001.bin", "length": 752, "packets": [{"type": "RtcpRrPacket", "ssrc": "0x0a0b0c0d", "reports": [["0x02000000", 0, -15000, "0x00050000", 0, "0x00000000", "0x00000000"], ["0x02000001", 8, -14000, "0x00050001", 1, "0x00010000", "0x00000001"], ["0x02000002", 16, -13000, "0x00050002", 2, "0x00020000", "0x00000002"], ["0x02000003", 24, -12000, "0x00050003", 3, "0x00030000", "0x00000003"], ["0x02000004", 32, -11000, "0x00050004", 4, "0x00040000", "0x00000004"], ["0x02000005", 40, -10000, "0x00050005", 5, "0x00050000", "0x00000005"], ["0x02000006", 48, -9000, "0x00050006", 6, "0x00060000", "0x00000006"], ["0x02000007", 56, -8000, "0x00050007", 7, "0x00070000", "0x00000007"], ["0x02000008", 64, -7000, "0x00050008", 8, "0x00080000", "0x00000008"], ["0x02000009", 72, -6000, "0x00050009", 9, "0x00090000", "0x00000009"], ["0x0200000a", 80, -5000, "0x0005000a", 10, "0x000a0000", "0x0000000a"], ["0x0200000b", 88, -4000, "0x0005000b", 11, "0x000b0000", "0x0000000b"], ["0x0200000c", 96, -3000, "0x0005000c", 12, "0x000c0000", "0x0000000c"], ["0x0200000d", 104, -2000, "0x0005000d", 13, "0x000d0000", "0x0000000d"], ["0x0200000e", 112, -1000, "0x0005000e", 14, "0x000e0000", "0x0000000e"], ["0x0200000f", 120, 0, "0x0005000f", 15, "0x000f0000", "0x0000000f"], ["0x02000010", 128, 1000, "0x00050010", 16, "0x00100000", "0x00000010"], ["0x02000011", 136, 2000, "0x00050011", 17, "0x00110000", "0x00000011"], ["0x02000012", 144, 3000, "0x00050012", 18, "0x00120000", "0x00000012"], ["0x02000013", 152, 4000, "0x00050013", 19, "0x00130000", "0x00000013"], ["0x02000014", 160, 5000, "0x00050014", 20, "0x00140000", "0x00000014"], ["0x02000015", 168, 6000, "0x00050015", 21, "0x00150000", "0x00000015"], ["0x02000016", 176, 7000, "0x00050016", 22, "0x00160000", "0x00000016"], ["0x02000017", 184, 8000, "0x00050017", 23, "0x00170000", "0x00000017"], ["0x02000018", 192, 9000, "0x00050018", 24, "0x00180000", "0x00000018"], ["0x02000019", 200, 10000, "0x00050019", 25, "0x00190000", "0x00000019"], ["0x0200001a", 208, 11000, "0x0005001a", 26, "0x001a0000", "0x0000001a"], ["0x0200001b", 216, 12000, "0x0005001b", 27, "0x001b0000", "0x0000001b"], ["0x0200001c", 224, 13000, "0x0005001c", 28, "0x001c0000", "0x0000001c"], ["0x0200001d", 232, 14000, "0x0005001d", 29, "0x001d0000", "0x0000001d"], ["0x0200001e", 240, 15000, "0x0005001e", 30, "0x001e0000", "0x0000001e"]], "profile_specific_extensions": "", "version": 2, "padding": 0}]}
{"file": "0002.bin", "length": 20, "packets": [{"type": "RtcpRrPacket", "ssrc": "0x0a0b0c0d", "reports": [], "profile_specific_extensions": "", "version": 2, "padding": 0}, {"version": 2, "padding": 0, "packet_type": 210, "count": 7, "contents": "0102030405060708"}]}
```

## What Pion read

`github.com/pion/rtcp` v1.2.20, built with Go 1.27.4 (installed with `mise`
for this alone), in a module of its own made with `go mod init` and
`go get github.com/pion/rtcp@v1.2.20`:

```
module pion-report-reader

go 1.27.4

require github.com/pion/rtcp v1.2.20 // indirect
```

```go
// Reads the RTCP packets of each <dir>/*.bin with pion/rtcp, and prints
// what it reads.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pion/rtcp"
)

func reports(reports []rtcp.ReceptionReport) {
	for _, r := range reports {
		fmt.Printf("  block ssrc 0x%08x fraction %d lost %d highest 0x%08x jitter %d lsr 0x%08x dlsr 0x%08x\n",
			r.SSRC, r.FractionLost, r.TotalLost, r.LastSequenceNumber, r.Jitter, r.LastSenderReport, r.Delay)
	}
}

func main() {
	paths, err := filepath.Glob(filepath.Join(os.Args[1], "*.bin"))
	if err != nil {
		panic(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		packets, err := rtcp.Unmarshal(data)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets): %d packets\n", filepath.Base(path), len(data), len(packets))
		for _, packet := range packets {
			switch p := packet.(type) {
			case *rtcp.SenderReport:
				fmt.Printf(" SR ssrc 0x%08x ntp 0x%016x rtp 0x%08x packets %d octets %d blocks %d extensions %x\n",
					p.SSRC, p.NTPTime, p.RTPTime, p.PacketCount, p.OctetCount, len(p.Reports), p.ProfileExtensions)
				reports(p.Reports)
			case *rtcp.ReceiverReport:
				fmt.Printf(" RR ssrc 0x%08x blocks %d extensions %x\n", p.SSRC, len(p.Reports), p.ProfileExtensions)
				reports(p.Reports)
			case *rtcp.RawPacket:
				var header rtcp.Header
				if err := header.Unmarshal(*p); err != nil {
					panic(err)
				}
				fmt.Printf(" raw padding %t count %d type %d length %d contents %x\n",
					header.Padding, header.Count, header.Type, header.Length, []byte(*p)[4:])
			default:
				fmt.Printf(" other %T\n", p)
			}
		}
	}
}
```

`go run . <dir>` prints what Pion reads. Pion reads the cumulative number of
packets lost as an unsigned 24-bit value: 16777215 is -1, 8388608 is -8388608,
and 16762216 is -15000:

```
0000.bin (108 octets): 1 packets
 SR ssrc 0x12345678 ntp 0xeeb80da001234567 rtp 0x80000001 packets 4294967295 octets 16909060 blocks 3 extensions e0e1e2e3e4e5e6e7
  block ssrc 0x0a0b0c0d fraction 128 lost 16777215 highest 0x00030005 jitter 42 lsr 0x0da00123 dlsr 0x00028000
  block ssrc 0x87654321 fraction 0 lost 8388608 highest 0x00000000 jitter 4294967295 lsr 0x00000000 dlsr 0x00000000
  block ssrc 0x11111111 fraction 255 lost 8388607 highest 0xffffffff jitter 0 lsr 0xffffffff dlsr 0xffffffff
0001.bin (752 octets): 1 packets
 RR ssrc 0x0a0b0c0d blocks 31 extensions 
  block ssrc 0x02000000 fraction 0 lost 16762216 highest 0x00050000 jitter 0 lsr 0x00000000 dlsr 0x00000000
  block ssrc 0x02000001 fraction 8 lost 16763216 highest 0x00050001 jitter 1 lsr 0x00010000 dlsr 0x00000001
  block ssrc 0x02000002 fraction 16 lost 16764216 highest 0x00050002 jitter 2 lsr 0x00020000 dlsr 0x00000002
  block ssrc 0x02000003 fraction 24 lost 16765216 highest 0x00050003 jitter 3 lsr 0x00030000 dlsr 0x00000003
  block ssrc 0x02000004 fraction 32 lost 16766216 highest 0x00050004 jitter 4 lsr 0x00040000 dlsr 0x00000004
  block ssrc 0x02000005 fraction 40 lost 16767216 highest 0x00050005 jitter 5 lsr 0x00050000 dlsr 0x00000005
  block ssrc 0x02000006 fraction 48 lost 16768216 highest 0x00050006 jitter 6 lsr 0x00060000 dlsr 0x00000006
  block ssrc 0x02000007 fraction 56 lost 16769216 highest 0x00050007 jitter 7 lsr 0x00070000 dlsr 0x00000007
  block ssrc 0x02000008 fraction 64 lost 16770216 highest 0x00050008 jitter 8 lsr 0x00080000 dlsr 0x00000008
  block ssrc 0x02000009 fraction 72 lost 16771216 highest 0x00050009 jitter 9 lsr 0x00090000 dlsr 0x00000009
  block ssrc 0x0200000a fraction 80 lost 16772216 highest 0x0005000a jitter 10 lsr 0x000a0000 dlsr 0x0000000a
  block ssrc 0x0200000b fraction 88 lost 16773216 highest 0x0005000b jitter 11 lsr 0x000b0000 dlsr 0x0000000b
  block ssrc 0x0200000c fraction 96 lost 16774216 highest 0x0005000c jitter 12 lsr 0x000c0000 dlsr 0x0000000c
  block ssrc 0x0200000d fraction 104 lost 16775216 highest 0x0005000d jitter 13 lsr 0x000d0000 dlsr 0x0000000d
  block ssrc 0x0200000e fraction 112 lost 16776216 highest 0x0005000e jitter 14 lsr 0x000e0000 dlsr 0x0000000e
  block ssrc 0x0200000f fraction 120 lost 0 highest 0x0005000f jitter 15 lsr 0x000f0000 dlsr 0x0000000f
  block ssrc 0x02000010 fraction 128 lost 1000 highest 0x00050010 jitter 16 lsr 0x00100000 dlsr 0x00000010
  block ssrc 0x02000011 fraction 136 lost 2000 highest 0x00050011 jitter 17 lsr 0x00110000 dlsr 0x00000011
  block ssrc 0x02000012 fraction 144 lost 3000 highest 0x00050012 jitter 18 lsr 0x00120000 dlsr 0x00000012
  block ssrc 0x02000013 fraction 152 lost 4000 highest 0x00050013 jitter 19 lsr 0x00130000 dlsr 0x00000013
  block ssrc 0x02000014 fraction 160 lost 5000 highest 0x00050014 jitter 20 lsr 0x00140000 dlsr 0x00000014
  block ssrc 0x02000015 fraction 168 lost 6000 highest 0x00050015 jitter 21 lsr 0x00150000 dlsr 0x00000015
  block ssrc 0x02000016 fraction 176 lost 7000 highest 0x00050016 jitter 22 lsr 0x00160000 dlsr 0x00000016
  block ssrc 0x02000017 fraction 184 lost 8000 highest 0x00050017 jitter 23 lsr 0x00170000 dlsr 0x00000017
  block ssrc 0x02000018 fraction 192 lost 9000 highest 0x00050018 jitter 24 lsr 0x00180000 dlsr 0x00000018
  block ssrc 0x02000019 fraction 200 lost 10000 highest 0x00050019 jitter 25 lsr 0x00190000 dlsr 0x00000019
  block ssrc 0x0200001a fraction 208 lost 11000 highest 0x0005001a jitter 26 lsr 0x001a0000 dlsr 0x0000001a
  block ssrc 0x0200001b fraction 216 lost 12000 highest 0x0005001b jitter 27 lsr 0x001b0000 dlsr 0x0000001b
  block ssrc 0x0200001c fraction 224 lost 13000 highest 0x0005001c jitter 28 lsr 0x001c0000 dlsr 0x0000001c
  block ssrc 0x0200001d fraction 232 lost 14000 highest 0x0005001d jitter 29 lsr 0x001d0000 dlsr 0x0000001d
  block ssrc 0x0200001e fraction 240 lost 15000 highest 0x0005001e jitter 30 lsr 0x001e0000 dlsr 0x0000001e
0002.bin (20 octets): 2 packets
 RR ssrc 0x0a0b0c0d blocks 0 extensions 
 raw padding false count 7 type 210 length 2 contents 0102030405060708
```

## A goodbye with an empty reason for leaving

No independent implementation on hand writes a goodbye whose reason for
leaving is empty: Pion and webrtc-rs write no reason in its place, and aiortc
writes no reason at all. Every other source description, goodbye and
application-defined packet the unit tests build from values is compared with
octets Pion wrote (`../pion/rtcp/`). This one was written with `encode` into
`0003.bin` outside the repository on 2026-12-01, and read by Pion and
webrtc-rs. Both read one source, `0x0a0b0c0d`, and an empty reason; neither
tells an empty reason from none, so the unit test
`an_empty_reason_for_leaving_encodes_as_its_length_of_zero_padded_with_null_octets`
checks that the packet reads back as written.

The writer, a Cargo project of its own as above, `cargo run -- <dir>`:

```rust
//! Writes a goodbye of one source and an empty reason for leaving, from values, into a directory.
use rtsparrow_rtp::packet::Ssrc;
use rtsparrow_rtp::rtcp::{Goodbye, Text};

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    let mut buffer = [0_u8; 1500];
    let goodbye = Goodbye { sources: vec![Ssrc::from(0x0a0b_0c0d)], reason_for_leaving: Some(Text::from("")) };
    let written = goodbye.encode(&mut buffer).unwrap();
    std::fs::write(out.join("0003.bin"), &buffer[..written]).unwrap();
}
```

It wrote `81 cb 00 02 0a 0b 0c 0d 00 00 00 00`.

Pion `rtcp` v1.2.20, in a module of its own as above (`module
pion-goodbye-reader`), `go run . <dir>`:

```go
// Reads the RTCP packets of each <dir>/*.bin with pion/rtcp, and prints the
// goodbyes it reads.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pion/rtcp"
)

func main() {
	paths, err := filepath.Glob(filepath.Join(os.Args[1], "*.bin"))
	if err != nil {
		panic(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		packets, err := rtcp.Unmarshal(data)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets): %d packets\n", filepath.Base(path), len(data), len(packets))
		for _, packet := range packets {
			if p, ok := packet.(*rtcp.Goodbye); ok {
				fmt.Printf(" BYE sources %x reason len %d %q\n", p.Sources, len(p.Reason), p.Reason)
			} else {
				fmt.Printf(" other %T\n", p)
			}
		}
	}
}
```

```
0003.bin (12 octets): 1 packets
 BYE sources [a0b0c0d] reason len 0 ""
```

The `rtcp` crate of webrtc-rs, version 0.17.3, in a Cargo project of its own
with the manifest of `../webrtc-rs/README.md`, `cargo run -- <dir>`:

```rust
//! Reads the compound RTCP packet of each <dir>/*.bin with webrtc-rs `rtcp`,
//! and prints the goodbyes it reads.
use rtcp::goodbye::Goodbye;
use rtcp::packet::unmarshal;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("input directory"));
    let mut paths: Vec<_> = std::fs::read_dir(&dir).expect("read_dir").map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "bin")).collect();
    paths.sort();
    for path in paths {
        let data = bytes::Bytes::from(std::fs::read(&path).expect("read"));
        let mut read = data.clone();
        let packets = unmarshal(&mut read).expect("unmarshal");
        println!("{} ({} octets): {} packets", path.file_name().unwrap().to_string_lossy(), data.len(), packets.len());
        for packet in packets {
            if let Some(bye) = packet.as_any().downcast_ref::<Goodbye>() {
                let sources: Vec<String> = bye.sources.iter().map(|s| format!("0x{s:08x}")).collect();
                println!(" bye sources {sources:?} reason len {} {:?}", bye.reason.len(), String::from_utf8_lossy(&bye.reason));
            }
        }
    }
}
```

```
0003.bin (12 octets): 1 packets
 bye sources ["0x0a0b0c0d"] reason len 0 ""
```
