# RTP packets written and read by aiortc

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
