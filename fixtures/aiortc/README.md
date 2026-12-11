# RTP and RTCP packets written and read by aiortc

FFmpeg neither sends nor reports the CSRC identifiers or the content of a
header extension. These packets were written by aiortc, a Python
implementation of RTP that writes and reads both, and the values below are
what aiortc read back from them.

- aiortc 1.17.0, installed with `uv pip install aiortc` into a virtual
  environment. Python 3.14.
- Taken on 2026-11-30.
- `packets/NNNN.bin`: one packet each, as `RtpPacket.serialize` wrote it.

aiortc writes the extension elements with `pack_header_extensions`, which picks
one-byte headers when every ID is 1 to 14 and every length 1 to 16, two-byte
headers otherwise, and pads the data to a multiple of four octets. It reads
them with `unpack_header_extensions`, for `0xBEDE` and for `0x1000` only, and
does not stop at an ID of 15; none of these packets holds one.

## Procedure

`python aiortc_packets.py packets` writes the files and prints what aiortc reads
from each:

```python
import json, pathlib, sys
from aiortc import rtp

out = pathlib.Path(sys.argv[1])

class Extensions:
    """Stands in for HeaderExtensionsMap: writes and reads (ID, data) pairs as they are."""
    def __init__(self, elements=()):
        self.elements, self.read = list(elements), None
    def set(self, _extensions):
        return rtp.pack_header_extensions(self.elements)
    def get(self, profile, value):
        self.read = (profile, value, rtp.unpack_header_extensions(profile, value))
        return rtp.HeaderExtensions()

cases = [
    dict(csrc=[0x01020304, 0xFEDCBA98], padding=0, payload=b"\xaa\xbb",
         elements=[(1, b"\x10"), (14, bytes(range(0x20, 0x30))), (7, b"\x30\x31")]),
    dict(csrc=[0x11111111 * i for i in range(1, 16)], padding=3, payload=b"\xcc",
         elements=[(15, b""), (200, bytes(range(0x40, 0x45))), (1, bytes(range(0x50, 0x61)))]),
    dict(csrc=[], padding=0, payload=b"", elements=[(3, b"")]),
    dict(csrc=[], padding=0, payload=b"\xdd", elements=[(2, b"\x01\x02\x03")]),
]
for index, case in enumerate(cases):
    packet = rtp.RtpPacket(payload_type=96, sequence_number=index, timestamp=0x01020304,
                           ssrc=0x0A0B0C0D, payload=case["payload"])
    packet.csrc = case["csrc"]
    packet.padding_size = case["padding"]
    data = packet.serialize(Extensions(case["elements"]))
    (out / f"{index:04}.bin").write_bytes(data)

    reader = Extensions()
    read = rtp.RtpPacket.parse(data, reader)
    profile, value, elements = reader.read
    print(json.dumps({
        "file": f"{index:04}.bin",
        "csrc": [f"0x{c:08x}" for c in read.csrc],
        "defined_by_profile": f"0x{profile:04x}",
        "extension_data": value.hex(),
        "elements": [[i, d.hex()] for i, d in elements],
        "payload": read.payload.hex(),
    }))
```

## What aiortc read

Every packet has payload type 96, marker clear, timestamp `0x01020304`, SSRC
`0x0a0b0c0d`, and the sequence number of its file name. `0001.bin` also has 3
octets of padding, which aiortc fills with random octets but the last.

```
{"file": "0000.bin", "csrc": ["0x01020304", "0xfedcba98"], "defined_by_profile": "0xbede", "extension_data": "1010ef202122232425262728292a2b2c2d2e2f7130310000", "elements": [[1, "10"], [14, "202122232425262728292a2b2c2d2e2f"], [7, "3031"]], "payload": "aabb"}
{"file": "0001.bin", "csrc": ["0x11111111", "0x22222222", "0x33333333", "0x44444444", "0x55555555", "0x66666666", "0x77777777", "0x88888888", "0x99999999", "0xaaaaaaaa", "0xbbbbbbbb", "0xcccccccc", "0xdddddddd", "0xeeeeeeee", "0xffffffff"], "defined_by_profile": "0x1000", "extension_data": "0f00c80540414243440111505152535455565758595a5b5c5d5e5f60", "elements": [[15, ""], [200, "4041424344"], [1, "505152535455565758595a5b5c5d5e5f60"]], "payload": "cc"}
{"file": "0002.bin", "csrc": [], "defined_by_profile": "0x1000", "extension_data": "03000000", "elements": [[3, ""]], "payload": ""}
{"file": "0003.bin", "csrc": [], "defined_by_profile": "0xbede", "extension_data": "22010203", "elements": [[2, "010203"]], "payload": "dd"}
```

## RTCP: `rtcp/`

`rtcp/NNNN.bin`: compound RTCP packets that aiortc wrote with the `bytes()` of
its `RtcpSrPacket`, `RtcpRrPacket`, `RtcpSdesPacket` and `RtcpByePacket`, one
after another, and read back with `RtcpPacket.parse`. aiortc writes neither
padding nor profile-specific extensions. Taken on 2026-11-30, with the same
aiortc.

| Packet | Contents |
|---|---|
| `0000` | sender report with 2 report blocks, source description, goodbye |
| `0001` | receiver report with 1 report block, source description |
| `0002` | receiver report with no report block, goodbye |
| `0003` | receiver report with 31 report blocks |
| `0004` | empty receiver report; source description of 3 chunks, the second with no item; goodbye of 3 sources |
| `0007` | empty receiver report; source description of 3 chunks, the second with no item |
| `0008` | empty receiver report; goodbye of 1 source |
| `0009` | empty receiver report; goodbye that lists one source twice, and another |
| `0010` | empty receiver report; goodbye of the SSRC the session tests draw from their seed |
| `0011` | empty receiver report; source descriptions of 31 and 17 chunks, each with a CNAME |
| `0012` | empty receiver report; source description of 1 chunk with a CNAME |
| `0013` | empty receiver report; goodbye of 1 source; goodbye of no source |

`python aiortc_rtcp.py rtcp` writes the files and prints what aiortc reads from
each:

```python
import json, pathlib, sys
from aiortc import rtp

out = pathlib.Path(sys.argv[1])

def block(ssrc, fraction_lost, packets_lost, highest_sequence, jitter, lsr, dlsr):
    return rtp.RtcpReceiverInfo(ssrc=ssrc, fraction_lost=fraction_lost, packets_lost=packets_lost,
                                highest_sequence=highest_sequence, jitter=jitter, lsr=lsr, dlsr=dlsr)

sender_info = rtp.RtcpSenderInfo(ntp_timestamp=0xEEB80D97D9999999, rtp_timestamp=0xE6294F9D,
                                 packet_count=41, octet_count=41984)
compounds = [
    [rtp.RtcpSrPacket(ssrc=0x12345678, sender_info=sender_info, reports=[
        block(0x0A0B0C0D, 25, -3, 0x0001FFFF, 1234, 0x0D97D999, 0x00018000),
        block(0x87654321, 255, 0x7FFFFF, 0xFFFFFFFF, 0, 0, 0)]),
     rtp.RtcpSdesPacket.cname(0x12345678, "rtsparrow-test"),
     rtp.RtcpByePacket(sources=[0x12345678])],
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[
        block(0x12345678, 0, -0x800000, 0x00010064, 7, 0xB80D97D9, 65536)]),
     rtp.RtcpSdesPacket.cname(0x0A0B0C0D, "receiver")],
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
     rtp.RtcpByePacket(sources=[0x0A0B0C0D])],
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[
        block(0x01000000 + i, i, i - 15, 0x00020000 + i, 10 * i, 0x100 * i, 0x10000 * i) for i in range(31)])],
]

def describe(packet):
    if isinstance(packet, (rtp.RtcpSrPacket, rtp.RtcpRrPacket)):
        info = {"type": type(packet).__name__, "ssrc": f"0x{packet.ssrc:08x}",
                "reports": [[f"0x{r.ssrc:08x}", r.fraction_lost, r.packets_lost, f"0x{r.highest_sequence:08x}",
                             r.jitter, f"0x{r.lsr:08x}", f"0x{r.dlsr:08x}"] for r in packet.reports]}
        if isinstance(packet, rtp.RtcpSrPacket):
            s = packet.sender_info
            info["sender_info"] = [f"0x{s.ntp_timestamp:016x}", f"0x{s.rtp_timestamp:08x}", s.packet_count, s.octet_count]
        return info
    return {"type": type(packet).__name__}

for index, packets in enumerate(compounds):
    data = b"".join(bytes(p) for p in packets)
    (out / f"{index:04}.bin").write_bytes(data)
    print(json.dumps({"file": f"{index:04}.bin", "length": len(data),
                      "packets": [describe(p) for p in rtp.RtcpPacket.parse(data)]}))
```

What aiortc read. Each report block is the SSRC, the fraction lost, the
cumulative number of packets lost, the extended highest sequence number
received, the interarrival jitter, the last SR timestamp and the delay since
last SR; the sender info is the NTP timestamp, the RTP timestamp, and the
sender's packet and octet counts:

```
{"file": "0000.bin", "length": 112, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "reports": [["0x0a0b0c0d", 25, -3, "0x0001ffff", 1234, "0x0d97d999", "0x00018000"], ["0x87654321", 255, 8388607, "0xffffffff", 0, "0x00000000", "0x00000000"]], "sender_info": ["0xeeb80d97d9999999", "0xe6294f9d", 41, 41984]}, {"type": "RtcpSdesPacket"}, {"type": "RtcpByePacket"}]}
{"file": "0001.bin", "length": 52, "packets": [{"type": "RtcpRrPacket", "ssrc": "0x0a0b0c0d", "reports": [["0x12345678", 0, -8388608, "0x00010064", 7, "0xb80d97d9", "0x00010000"]]}, {"type": "RtcpSdesPacket"}]}
{"file": "0002.bin", "length": 16, "packets": [{"type": "RtcpRrPacket", "ssrc": "0x0a0b0c0d", "reports": []}, {"type": "RtcpByePacket"}]}
{"file": "0003.bin", "length": 752, "packets": [{"type": "RtcpRrPacket", "ssrc": "0x0a0b0c0d", "reports": [["0x01000000", 0, -15, "0x00020000", 0, "0x00000000", "0x00000000"], ["0x01000001", 1, -14, "0x00020001", 10, "0x00000100", "0x00010000"], ["0x01000002", 2, -13, "0x00020002", 20, "0x00000200", "0x00020000"], ["0x01000003", 3, -12, "0x00020003", 30, "0x00000300", "0x00030000"], ["0x01000004", 4, -11, "0x00020004", 40, "0x00000400", "0x00040000"], ["0x01000005", 5, -10, "0x00020005", 50, "0x00000500", "0x00050000"], ["0x01000006", 6, -9, "0x00020006", 60, "0x00000600", "0x00060000"], ["0x01000007", 7, -8, "0x00020007", 70, "0x00000700", "0x00070000"], ["0x01000008", 8, -7, "0x00020008", 80, "0x00000800", "0x00080000"], ["0x01000009", 9, -6, "0x00020009", 90, "0x00000900", "0x00090000"], ["0x0100000a", 10, -5, "0x0002000a", 100, "0x00000a00", "0x000a0000"], ["0x0100000b", 11, -4, "0x0002000b", 110, "0x00000b00", "0x000b0000"], ["0x0100000c", 12, -3, "0x0002000c", 120, "0x00000c00", "0x000c0000"], ["0x0100000d", 13, -2, "0x0002000d", 130, "0x00000d00", "0x000d0000"], ["0x0100000e", 14, -1, "0x0002000e", 140, "0x00000e00", "0x000e0000"], ["0x0100000f", 15, 0, "0x0002000f", 150, "0x00000f00", "0x000f0000"], ["0x01000010", 16, 1, "0x00020010", 160, "0x00001000", "0x00100000"], ["0x01000011", 17, 2, "0x00020011", 170, "0x00001100", "0x00110000"], ["0x01000012", 18, 3, "0x00020012", 180, "0x00001200", "0x00120000"], ["0x01000013", 19, 4, "0x00020013", 190, "0x00001300", "0x00130000"], ["0x01000014", 20, 5, "0x00020014", 200, "0x00001400", "0x00140000"], ["0x01000015", 21, 6, "0x00020015", 210, "0x00001500", "0x00150000"], ["0x01000016", 22, 7, "0x00020016", 220, "0x00001600", "0x00160000"], ["0x01000017", 23, 8, "0x00020017", 230, "0x00001700", "0x00170000"], ["0x01000018", 24, 9, "0x00020018", 240, "0x00001800", "0x00180000"], ["0x01000019", 25, 10, "0x00020019", 250, "0x00001900", "0x00190000"], ["0x0100001a", 26, 11, "0x0002001a", 260, "0x00001a00", "0x001a0000"], ["0x0100001b", 27, 12, "0x0002001b", 270, "0x00001b00", "0x001b0000"], ["0x0100001c", 28, 13, "0x0002001c", 280, "0x00001c00", "0x001c0000"], ["0x0100001d", 29, 14, "0x0002001d", 290, "0x00001d00", "0x001d0000"], ["0x0100001e", 30, 15, "0x0002001e", 300, "0x00001e00", "0x001e0000"]]}]}
```

tcpdump 4.99.6 read them as well, as `../ffmpeg/README.md` describes. It finds
each packet of a compound packet by its length field, and prints the count of
report blocks (`c2`, `c31`) and the fields of the first block, but repeats the
first block for every later one, prints the cumulative number of packets lost
as an unsigned 24-bit value, and leaves out the fraction lost. The lines are
cut at 200 characters:

```
sr 305419896 @4005039511.85 3861467037 41p 41984b c2 168496141 16777213l 131071s 1234j @3479.85+1.50 168496141 16777213l 131071s 1234j @3479.85+1.50 sdes 28 305419896 bye 8 305419896
rr 168496141 305419896 8388608l 65636s 7j @47117.59+1.00 sdes 20 168496141
rr 168496141 bye 8 168496141
rr 168496141 c31 16777216 16777201l 131072s 0j @0.00+0.00 16777216 16777201l 131072s 0j @0.00+0.00 16777216 16777201l 131072s 0j @0.00+0.00 16777216 16777201l 131072s 0j @0.00+0.00 16777216 16777201l 
```

`0004.bin` was written later, on 2026-12-01, with the same aiortc, by
`python aiortc_sdes.py rtcp ../webrtc-rs/rtcp`, which also reads the packets
of `../webrtc-rs/rtcp/` (see `../webrtc-rs/README.md`):

```python
import json, pathlib, sys
from aiortc import rtp

out, other = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
packets = [
    rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
    rtp.RtcpSdesPacket(chunks=[
        rtp.RtcpSourceInfo(ssrc=0x0A0B0C0D, items=[(1, b"aiortc@example.test"), (5, b"Tokyo"), (8, b"\x03abcxyz")]),
        rtp.RtcpSourceInfo(ssrc=0x11111111, items=[]),
        rtp.RtcpSourceInfo(ssrc=0x22222222, items=[(1, b"ab")]),
    ]),
    rtp.RtcpByePacket(sources=[0x0A0B0C0D, 0x11111111, 0x22222222]),
]
data = b"".join(bytes(p) for p in packets)
(out / "0004.bin").write_bytes(data)

def describe(packet):
    if isinstance(packet, rtp.RtcpSdesPacket):
        return {"type": "SDES", "chunks": [[f"0x{c.ssrc:08x}", [[t, v.hex()] for t, v in c.items]] for c in packet.chunks]}
    if isinstance(packet, rtp.RtcpByePacket):
        return {"type": "BYE", "sources": [f"0x{s:08x}" for s in packet.sources]}
    return {"type": type(packet).__name__}

print(json.dumps({"file": "0004.bin", "length": len(data), "packets": [describe(p) for p in rtp.RtcpPacket.parse(data)]}))
for path in sorted(other.glob("*.bin")):
    print(json.dumps({"file": "webrtc-rs " + path.name, "packets": [describe(p) for p in rtp.RtcpPacket.parse(path.read_bytes())]}))
```

What aiortc read from it. For a source description, each chunk is its SSRC and
its items as (type, text in hex); for a goodbye, the sources:

```
{"file": "0004.bin", "length": 92, "packets": [{"type": "RtcpRrPacket"}, {"type": "SDES", "chunks": [["0x0a0b0c0d", [[1, "61696f727463406578616d706c652e74657374"], [5, "546f6b796f"], [8, "0361626378797a"]]], ["0x11111111", []], ["0x22222222", [[1, "6162"]]]]}, {"type": "BYE", "sources": ["0x0a0b0c0d", "0x11111111", "0x22222222"]}]}
```

tcpdump read it as:

```
rr 168496141 sdes 68 168496141 bye 16 168496141
```

## Sender and receiver reports: `0005` and `0006`

`0005.bin` and `0006.bin` were written later, on 2026-12-01, with the same
aiortc, from values that the unit tests build in the same way: a sender report
with 3 report blocks, of cumulative numbers of packets lost -1, -8388608 and
8388607, and a receiver report with 31 report blocks. The unit tests check that
`encode` of those values gives these octets. aiortc writes neither
profile-specific extensions nor packets of a type it has no type for; Pion
wrote those, in `../pion/rtcp/`. Pion wrote these two values as the same octets
(`../pion/rtcp/0004.bin` and `0005.bin`).

`python aiortc_reports.py rtcp` writes the files and prints what aiortc reads
back from each:

```python
"""Write a sender report and a receiver report of 31 report blocks with aiortc, one
packet a file, to <dir>/0005.bin and 0006.bin, read each back, and print what it reads."""
import json, pathlib, sys
from aiortc import rtp

out = pathlib.Path(sys.argv[1])

def block(ssrc, fraction_lost, packets_lost, highest_sequence, jitter, lsr, dlsr):
    return rtp.RtcpReceiverInfo(ssrc=ssrc, fraction_lost=fraction_lost, packets_lost=packets_lost,
                                highest_sequence=highest_sequence, jitter=jitter, lsr=lsr, dlsr=dlsr)

sender_info = rtp.RtcpSenderInfo(ntp_timestamp=0xEEB80DA001234567, rtp_timestamp=0x80000001,
                                 packet_count=0xFFFFFFFF, octet_count=0x01020304)
packets = [
    rtp.RtcpSrPacket(ssrc=0x12345678, sender_info=sender_info, reports=[
        block(0x0A0B0C0D, 128, -1, 0x00030005, 42, 0x0DA00123, 0x00028000),
        block(0x87654321, 0, -8388608, 0, 0xFFFFFFFF, 0, 0),
        block(0x11111111, 255, 8388607, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0xFFFFFFFF)]),
    rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[
        block(0x02000000 + i, 8 * i, 1000 * i - 15000, 0x00050000 + i, i, i << 16, i) for i in range(31)]),
]

def describe(packet):
    info = {"type": type(packet).__name__, "ssrc": f"0x{packet.ssrc:08x}",
            "reports": [[f"0x{r.ssrc:08x}", r.fraction_lost, r.packets_lost, f"0x{r.highest_sequence:08x}",
                         r.jitter, f"0x{r.lsr:08x}", f"0x{r.dlsr:08x}"] for r in packet.reports]}
    if isinstance(packet, rtp.RtcpSrPacket):
        s = packet.sender_info
        info["sender_info"] = [f"0x{s.ntp_timestamp:016x}", f"0x{s.rtp_timestamp:08x}", s.packet_count, s.octet_count]
    return info

for index, packet in enumerate(packets, start=5):
    data = bytes(packet)
    (out / f"{index:04}.bin").write_bytes(data)
    print(json.dumps({"file": f"{index:04}.bin", "length": len(data),
                      "packets": [describe(p) for p in rtp.RtcpPacket.parse(data)]}))
```

What aiortc read, in the form of the table above:

```
{"file": "0005.bin", "length": 100, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "reports": [["0x0a0b0c0d", 128, -1, "0x00030005", 42, "0x0da00123", "0x00028000"], ["0x87654321", 0, -8388608, "0x00000000", 4294967295, "0x00000000", "0x00000000"], ["0x11111111", 255, 8388607, "0xffffffff", 0, "0xffffffff", "0xffffffff"]], "sender_info": ["0xeeb80da001234567", "0x80000001", 4294967295, 16909060]}]}
{"file": "0006.bin", "length": 752, "packets": [{"type": "RtcpRrPacket", "ssrc": "0x0a0b0c0d", "reports": [["0x02000000", 0, -15000, "0x00050000", 0, "0x00000000", "0x00000000"], ["0x02000001", 8, -14000, "0x00050001", 1, "0x00010000", "0x00000001"], ["0x02000002", 16, -13000, "0x00050002", 2, "0x00020000", "0x00000002"], ["0x02000003", 24, -12000, "0x00050003", 3, "0x00030000", "0x00000003"], ["0x02000004", 32, -11000, "0x00050004", 4, "0x00040000", "0x00000004"], ["0x02000005", 40, -10000, "0x00050005", 5, "0x00050000", "0x00000005"], ["0x02000006", 48, -9000, "0x00050006", 6, "0x00060000", "0x00000006"], ["0x02000007", 56, -8000, "0x00050007", 7, "0x00070000", "0x00000007"], ["0x02000008", 64, -7000, "0x00050008", 8, "0x00080000", "0x00000008"], ["0x02000009", 72, -6000, "0x00050009", 9, "0x00090000", "0x00000009"], ["0x0200000a", 80, -5000, "0x0005000a", 10, "0x000a0000", "0x0000000a"], ["0x0200000b", 88, -4000, "0x0005000b", 11, "0x000b0000", "0x0000000b"], ["0x0200000c", 96, -3000, "0x0005000c", 12, "0x000c0000", "0x0000000c"], ["0x0200000d", 104, -2000, "0x0005000d", 13, "0x000d0000", "0x0000000d"], ["0x0200000e", 112, -1000, "0x0005000e", 14, "0x000e0000", "0x0000000e"], ["0x0200000f", 120, 0, "0x0005000f", 15, "0x000f0000", "0x0000000f"], ["0x02000010", 128, 1000, "0x00050010", 16, "0x00100000", "0x00000010"], ["0x02000011", 136, 2000, "0x00050011", 17, "0x00110000", "0x00000011"], ["0x02000012", 144, 3000, "0x00050012", 18, "0x00120000", "0x00000012"], ["0x02000013", 152, 4000, "0x00050013", 19, "0x00130000", "0x00000013"], ["0x02000014", 160, 5000, "0x00050014", 20, "0x00140000", "0x00000014"], ["0x02000015", 168, 6000, "0x00050015", 21, "0x00150000", "0x00000015"], ["0x02000016", 176, 7000, "0x00050016", 22, "0x00160000", "0x00000016"], ["0x02000017", 184, 8000, "0x00050017", 23, "0x00170000", "0x00000017"], ["0x02000018", 192, 9000, "0x00050018", 24, "0x00180000", "0x00000018"], ["0x02000019", 200, 10000, "0x00050019", 25, "0x00190000", "0x00000019"], ["0x0200001a", 208, 11000, "0x0005001a", 26, "0x001a0000", "0x0000001a"], ["0x0200001b", 216, 12000, "0x0005001b", 27, "0x001b0000", "0x0000001b"], ["0x0200001c", 224, 13000, "0x0005001c", 28, "0x001c0000", "0x0000001c"], ["0x0200001d", 232, 14000, "0x0005001d", 29, "0x001d0000", "0x0000001d"], ["0x0200001e", 240, 15000, "0x0005001e", 30, "0x001e0000", "0x0000001e"]]}]}
```

## Sources that leave: `0007` to `0010`

`0007.bin` to `0010.bin` were written later, on 2026-12-02, with the same
aiortc, for the session tests of sources that leave: `0007` is `0004` without
its goodbye, `0009` lists source 1 twice, and `0010` lists 0x11131517, the
SSRC the session tests draw from their seed (`0010` was added after the
others, which the program wrote again as the same octets). `python
aiortc_departures.py rtcp` writes them and prints what aiortc reads back from
each:

```python
"""Write, with aiortc, the compound RTCP packets of the session tests of sources that leave to <out>/0007.bin to 0010.bin, read each back with aiortc, and print what it read."""
import json, pathlib, sys
from aiortc import rtp

out = pathlib.Path(sys.argv[1])
compounds = [
    # A source description of three chunks, the second with no item, with no goodbye.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
     rtp.RtcpSdesPacket(chunks=[
         rtp.RtcpSourceInfo(ssrc=0x0A0B0C0D, items=[(1, b"aiortc@example.test")]),
         rtp.RtcpSourceInfo(ssrc=0x11111111, items=[]),
         rtp.RtcpSourceInfo(ssrc=0x22222222, items=[(1, b"ab")]),
     ])],
    # A goodbye of one source.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
     rtp.RtcpByePacket(sources=[0x22222222])],
    # A goodbye that lists source 1 twice, and a source no packet has come from.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
     rtp.RtcpByePacket(sources=[0x00000001, 0x00000001, 0x33333333])],
    # A goodbye of 0x11131517, the SSRC the session tests draw from their seed.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
     rtp.RtcpByePacket(sources=[0x11131517])],
]

def describe(packet):
    if isinstance(packet, rtp.RtcpRrPacket):
        return {"type": "RR", "ssrc": f"0x{packet.ssrc:08x}", "reports": len(packet.reports)}
    if isinstance(packet, rtp.RtcpSdesPacket):
        return {"type": "SDES", "chunks": [[f"0x{c.ssrc:08x}", [[t, v.hex()] for t, v in c.items]] for c in packet.chunks]}
    if isinstance(packet, rtp.RtcpByePacket):
        return {"type": "BYE", "sources": [f"0x{s:08x}" for s in packet.sources]}
    return {"type": type(packet).__name__}

for index, packets in enumerate(compounds, start=7):
    data = b"".join(bytes(p) for p in packets)
    (out / f"{index:04}.bin").write_bytes(data)
    print(json.dumps({"file": f"{index:04}.bin", "length": len(data), "packets": [describe(p) for p in rtp.RtcpPacket.parse(data)]}))
```

What aiortc read, in the form of the table of `0004`:

```
{"file": "0007.bin", "length": 60, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "SDES", "chunks": [["0x0a0b0c0d", [[1, "61696f727463406578616d706c652e74657374"]]], ["0x11111111", []], ["0x22222222", [[1, "6162"]]]]}]}
{"file": "0008.bin", "length": 16, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "BYE", "sources": ["0x22222222"]}]}
{"file": "0009.bin", "length": 24, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "BYE", "sources": ["0x00000001", "0x00000001", "0x33333333"]}]}
{"file": "0010.bin", "length": 16, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "BYE", "sources": ["0x11131517"]}]}
```

## A session that leaves: `0011` to `0013`

`0011.bin` to `0013.bin` were written later, on 2026-12-02, with the same
aiortc, for the session tests of a session that leaves: `0011` makes 48
sources valid by their CNAME, 0x03000000 to 0x0300002f, so that a session has
49 members; `0012` makes one more valid, 0x03000030, for 50; `0013` holds two
goodbyes in one compound packet, one of 0x44444444 and one that lists no
source. `python aiortc_leave.py rtcp` writes them and prints what aiortc reads
back from each:

```python
"""Write, with aiortc, the compound RTCP packets of the session tests of leaving to <out>/0011.bin to 0013.bin, read each back with aiortc, and print what it read."""
import json, pathlib, sys
from aiortc import rtp

out = pathlib.Path(sys.argv[1])

def cnames(first, count):
    return rtp.RtcpSdesPacket(chunks=[
        rtp.RtcpSourceInfo(ssrc=ssrc, items=[(1, f"member-{ssrc:08x}".encode())])
        for ssrc in range(first, first + count)])

compounds = [
    # 48 sources, 0x03000000 to 0x0300002f, each with a CNAME: two source
    # descriptions, of 31 chunks and of 17.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]), cnames(0x03000000, 31), cnames(0x0300001F, 17)],
    # One more, 0x03000030.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]), cnames(0x03000030, 1)],
    # Two goodbyes: one of a source no packet has come from, and one that
    # lists no source.
    [rtp.RtcpRrPacket(ssrc=0x0A0B0C0D, reports=[]),
     rtp.RtcpByePacket(sources=[0x44444444]),
     rtp.RtcpByePacket(sources=[])],
]

def describe(packet):
    if isinstance(packet, rtp.RtcpRrPacket):
        return {"type": "RR", "ssrc": f"0x{packet.ssrc:08x}", "reports": len(packet.reports)}
    if isinstance(packet, rtp.RtcpSdesPacket):
        return {"type": "SDES", "chunks": [[f"0x{c.ssrc:08x}", [[t, v.decode()] for t, v in c.items]] for c in packet.chunks]}
    if isinstance(packet, rtp.RtcpByePacket):
        return {"type": "BYE", "sources": [f"0x{s:08x}" for s in packet.sources]}
    return {"type": type(packet).__name__}

for index, packets in enumerate(compounds, start=11):
    data = b"".join(bytes(p) for p in packets)
    (out / f"{index:04}.bin").write_bytes(data)
    print(json.dumps({"file": f"{index:04}.bin", "length": len(data), "packets": [describe(p) for p in rtp.RtcpPacket.parse(data)]}))
```

What aiortc read, in the form of the table of `0004`; each CNAME is
`member-` and the SSRC in eight hexadecimal digits:

```
{"file": "0011.bin", "length": 1168, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "SDES", "chunks": [["0x03000000", [[1, "member-03000000"]]], ["0x03000001", [[1, "member-03000001"]]], ["0x03000002", [[1, "member-03000002"]]], ["0x03000003", [[1, "member-03000003"]]], ["0x03000004", [[1, "member-03000004"]]], ["0x03000005", [[1, "member-03000005"]]], ["0x03000006", [[1, "member-03000006"]]], ["0x03000007", [[1, "member-03000007"]]], ["0x03000008", [[1, "member-03000008"]]], ["0x03000009", [[1, "member-03000009"]]], ["0x0300000a", [[1, "member-0300000a"]]], ["0x0300000b", [[1, "member-0300000b"]]], ["0x0300000c", [[1, "member-0300000c"]]], ["0x0300000d", [[1, "member-0300000d"]]], ["0x0300000e", [[1, "member-0300000e"]]], ["0x0300000f", [[1, "member-0300000f"]]], ["0x03000010", [[1, "member-03000010"]]], ["0x03000011", [[1, "member-03000011"]]], ["0x03000012", [[1, "member-03000012"]]], ["0x03000013", [[1, "member-03000013"]]], ["0x03000014", [[1, "member-03000014"]]], ["0x03000015", [[1, "member-03000015"]]], ["0x03000016", [[1, "member-03000016"]]], ["0x03000017", [[1, "member-03000017"]]], ["0x03000018", [[1, "member-03000018"]]], ["0x03000019", [[1, "member-03000019"]]], ["0x0300001a", [[1, "member-0300001a"]]], ["0x0300001b", [[1, "member-0300001b"]]], ["0x0300001c", [[1, "member-0300001c"]]], ["0x0300001d", [[1, "member-0300001d"]]], ["0x0300001e", [[1, "member-0300001e"]]]]}, {"type": "SDES", "chunks": [["0x0300001f", [[1, "member-0300001f"]]], ["0x03000020", [[1, "member-03000020"]]], ["0x03000021", [[1, "member-03000021"]]], ["0x03000022", [[1, "member-03000022"]]], ["0x03000023", [[1, "member-03000023"]]], ["0x03000024", [[1, "member-03000024"]]], ["0x03000025", [[1, "member-03000025"]]], ["0x03000026", [[1, "member-03000026"]]], ["0x03000027", [[1, "member-03000027"]]], ["0x03000028", [[1, "member-03000028"]]], ["0x03000029", [[1, "member-03000029"]]], ["0x0300002a", [[1, "member-0300002a"]]], ["0x0300002b", [[1, "member-0300002b"]]], ["0x0300002c", [[1, "member-0300002c"]]], ["0x0300002d", [[1, "member-0300002d"]]], ["0x0300002e", [[1, "member-0300002e"]]], ["0x0300002f", [[1, "member-0300002f"]]]]}]}
{"file": "0012.bin", "length": 36, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "SDES", "chunks": [["0x03000030", [[1, "member-03000030"]]]]}]}
{"file": "0013.bin", "length": 20, "packets": [{"type": "RR", "ssrc": "0x0a0b0c0d", "reports": 0}, {"type": "BYE", "sources": ["0x44444444"]}, {"type": "BYE", "sources": []}]}
```

## The source description of `0000`, read by Pion

On 2026-12-11, Pion `rtcp` v1.2.20 read `rtcp/0000.bin` with this program, in
a module of its own made with `go mod init pion-read` and
`go get github.com/pion/rtcp@v1.2.20` (go 1.27.4):

```go
// Reads each file named on the command line as a compound RTCP packet with
// pion/rtcp, and prints the chunks and items of its source descriptions.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pion/rtcp"
)

func main() {
	for _, name := range os.Args[1:] {
		data, err := os.ReadFile(name)
		if err != nil {
			panic(err)
		}
		packets, err := rtcp.Unmarshal(data)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets):\n", filepath.Base(name), len(data))
		for _, packet := range packets {
			p, ok := packet.(*rtcp.SourceDescription)
			if !ok {
				fmt.Printf(" %T\n", packet)
				continue
			}
			fmt.Printf(" SDES chunks %d\n", len(p.Chunks))
			for _, chunk := range p.Chunks {
				fmt.Printf("  chunk 0x%08x items %d\n", chunk.Source, len(chunk.Items))
				for _, item := range chunk.Items {
					fmt.Printf("   item %d len %d %q\n", item.Type, len(item.Text), item.Text)
				}
			}
		}
	}
}
```

`go run . rtcp/0000.bin` printed, for the source description, each chunk with
its SSRC and each item as its type, its length and its text:

```
0000.bin (112 octets):
 *rtcp.SenderReport
 SDES chunks 1
  chunk 0x12345678 items 1
   item 1 len 14 "rtsparrow-test"
 *rtcp.Goodbye
```

## The middle 32 bits of an NTP timestamp

When aiortc's `RTCRtpReceiver` receives a sender report, it keeps the middle 32
bits of its NTP timestamp, to send back as the last SR timestamp of its
reception report blocks. `python aiortc_compact.py ../ffmpeg/rtcp
0123456789abcdef ffff00000000ffff 0000ffffffff0000` passes it, unchanged, the
sender reports of `../ffmpeg/rtcp/` as `RtcpPacket.parse` reads them, then one
sender report for each NTP timestamp given in hexadecimal, and prints what the
receiver keeps for each. Only the transport is a stand-in: the receiver reads
nothing of it for a sender report but its `state` and `_stats_id`. Taken on
2026-12-02, with the same aiortc.

```python
import asyncio, json, pathlib, sys
from aiortc import rtp
from aiortc.rtcrtpreceiver import RTCRtpReceiver

class Transport:
    """Stands in for RTCDtlsTransport: the receiver reads only these two attributes on a sender report."""
    state = "new"
    _stats_id = "transport"

async def main(directory, extra):
    receiver = RTCRtpReceiver("audio", Transport())
    reports = []
    for path in sorted(pathlib.Path(directory).glob("*.bin")):
        reports += [(path.name, p) for p in rtp.RtcpPacket.parse(path.read_bytes())
                    if isinstance(p, rtp.RtcpSrPacket)]
    for ntp in extra:
        info = rtp.RtcpSenderInfo(ntp_timestamp=ntp, rtp_timestamp=0, packet_count=0, octet_count=0)
        reports.append(("-", rtp.RtcpSrPacket(ssrc=1, sender_info=info)))
    for name, report in reports:
        await receiver._handle_rtcp_packet(report)
        lsr = receiver._RTCRtpReceiver__lsr[report.ssrc]
        print(json.dumps({"file": name, "ntp_timestamp": f"0x{report.sender_info.ntp_timestamp:016x}",
                          "last_sr": f"0x{lsr:08x}"}))

asyncio.run(main(sys.argv[1], [int(value, 16) for value in sys.argv[2:]]))
```

```
{"file": "0000.bin", "ntp_timestamp": "0xeeb80d92d8d4fdf3", "last_sr": "0x0d92d8d4"}
{"file": "0001.bin", "ntp_timestamp": "0xeeb80d97d9999999", "last_sr": "0x0d97d999"}
{"file": "0002.bin", "ntp_timestamp": "0xeeb80d9cf851eb85", "last_sr": "0x0d9cf851"}
{"file": "0003.bin", "ntp_timestamp": "0xeeb80d9e8189374b", "last_sr": "0x0d9e8189"}
{"file": "-", "ntp_timestamp": "0x0123456789abcdef", "last_sr": "0x456789ab"}
{"file": "-", "ntp_timestamp": "0xffff00000000ffff", "last_sr": "0x00000000"}
{"file": "-", "ntp_timestamp": "0x0000ffffffff0000", "last_sr": "0xffffffff"}
```
