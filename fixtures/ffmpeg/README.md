# RTP and RTCP packets sent by FFmpeg

Each `.bin` file is one UDP datagram, as received, that FFmpeg's RTP muxer
sent to a local port. Files are numbered in the order they arrived.

- FFmpeg: `ffmpeg version 8.0.1-3ubuntu2` (Ubuntu package), with libx264.
- Taken on 2026-11-30, on the loopback interface. No packet was lost or
  reordered: the sequence numbers run without a gap.

## Receiving

A UDP socket keeps the boundary of each datagram: one `recv` returns one
datagram. Each was written to its own file by this program, run before the
sender:

```python
import pathlib, socket, sys
port, out, idle = int(sys.argv[1]), pathlib.Path(sys.argv[2]), float(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
sock.settimeout(idle)
index = 0
try:
    while True:
        (out / f"{index:04}.bin").write_bytes(sock.recv(65535))
        index += 1
except socket.timeout:
    pass
```

```sh
python3 receive.py 40000 h264 3
python3 receive.py 40002 pcmu 3
```

RTCP goes to the port above each, which nothing received.

## Sending

`h264/`: three frames of a test pattern, H.264 with dynamic payload type 96.
The first frame is an IDR picture split into fragmentation units; the marker
bit is set on the last packet of each frame.

```sh
ffmpeg -fflags +bitexact -f lavfi -i testsrc=size=320x240:rate=10 -frames:v 3 \
  -c:v libx264 -preset ultrafast -tune zerolatency -g 10 -bsf:v h264_mp4toannexb \
  -payload_type 96 -ssrc 305419896 -seq 1000 -flags +bitexact \
  -f rtp rtp://127.0.0.1:40000
```

`pcmu/`: 60 ms of a 440 Hz tone, PCMU with static payload type 0, 160 samples
per packet. The SSRC has its most significant bit set (`-ssrc` takes a signed
32-bit value: -2023406815 is 0x87654321), and the sequence number wraps from
65535 to 0.

```sh
ffmpeg -fflags +bitexact -f lavfi -i sine=frequency=440:sample_rate=8000 -t 0.06 \
  -c:a pcm_mulaw -ar 8000 -ac 1 \
  -payload_type 0 -ssrc -2023406815 -seq 65534 -packetsize 172 \
  -f rtp rtp://127.0.0.1:40002
```

## Expected values

The payload type, SSRC and first sequence number are the ones given to
FFmpeg. FFmpeg picks the first timestamp at random, so the timestamps, the
marker bits and the payload lengths are taken from tcpdump 4.99.6, which
decoded the same datagrams independently. For that, each datagram was wrapped
in an IPv4 and a UDP header, in a pcap file of link type `LINKTYPE_RAW`, and
read with `tcpdump -nn -v -T rtp -r <file>`. The columns are the payload
length, `c` and the payload type, `*` for the marker bit, the sequence number,
the timestamp, and the SSRC:

```
udp/rtp 625 c96  1000 466536297 305419896
udp/rtp 1460 c96  1001 466536297 305419896
udp/rtp 837 c96  1002 466536297 305419896
udp/rtp 1434 c96  1003 466536297 305419896
udp/rtp 1460 c96  1004 466536297 305419896
udp/rtp 1460 c96  1005 466536297 305419896
udp/rtp 1180 c96 * 1006 466536297 305419896
udp/rtp 689 c96 * 1007 466545297 305419896
udp/rtp 1017 c96 * 1008 466554297 305419896
```

```
udp/rtp 160 c0  65534 3742691161 2271560481
udp/rtp 160 c0  65535 3742691321 2271560481
udp/rtp 160 c0  0 3742691481 2271560481
```

None of the packets has padding, a header extension or a CSRC list: FFmpeg
does not send them.

### The CSRC count, the padding bit and the extension bit

tcpdump prints `+` after the payload type when the extension bit is set, and
none of the lines above has one; it prints neither the CSRC count nor the
padding bit. `python3 -I rtp_parts.py h264` and `python3 -I rtp_parts.py pcmu`
read the three from the first octet of each file with Python 3.14, and count
the octets after the first twelve:

```python
"""Print the CSRC count, the padding bit, the extension bit and the octets after the first twelve of each <dir>/*.bin."""
import pathlib, sys
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.bin")):
    data = path.read_bytes()
    first = data[0]
    print(f"{path.name} CSRC count {first & 0x0f} padding {first >> 5 & 1} extension {first >> 4 & 1} after the first twelve {len(data) - 12}")
```

```
0000.bin CSRC count 0 padding 0 extension 0 after the first twelve 625
0001.bin CSRC count 0 padding 0 extension 0 after the first twelve 1460
0002.bin CSRC count 0 padding 0 extension 0 after the first twelve 837
0003.bin CSRC count 0 padding 0 extension 0 after the first twelve 1434
0004.bin CSRC count 0 padding 0 extension 0 after the first twelve 1460
0005.bin CSRC count 0 padding 0 extension 0 after the first twelve 1460
0006.bin CSRC count 0 padding 0 extension 0 after the first twelve 1180
0007.bin CSRC count 0 padding 0 extension 0 after the first twelve 689
0008.bin CSRC count 0 padding 0 extension 0 after the first twelve 1017
```

```
0000.bin CSRC count 0 padding 0 extension 0 after the first twelve 160
0001.bin CSRC count 0 padding 0 extension 0 after the first twelve 160
0002.bin CSRC count 0 padding 0 extension 0 after the first twelve 160
```

With no CSRC list, header extension or padding, the payload is every octet
after the first twelve, and their number is the payload length tcpdump
printed for each packet.

## RTCP: `rtcp/`

Each `.bin` file is one compound RTCP packet, as received, that FFmpeg's RTP
muxer sent to the port above the RTP port while it sent RTP: a sender report
and a source description, and, in the last, a goodbye as well. Taken on
2026-11-30, with the same FFmpeg, by the receiving program above:

```sh
python3 receive.py 40041 rtcp 20
python3 receive.py 40040 rtp 20   # the RTP packets, not kept
```

```sh
ffmpeg -re -fflags +bitexact -f lavfi -i sine=frequency=440:sample_rate=8000 -t 12 \
  -c:a pcm_mulaw -ar 8000 -ac 1 \
  -payload_type 0 -ssrc 305419896 -seq 100 -cname rtsparrow-test -rtpflags send_bye \
  -f rtp rtp://127.0.0.1:40040
```

FFmpeg sends a sender report when it starts, then about every 5 seconds, and
the goodbye when it stops. Its sender reports carry no reception report block.

tcpdump 4.99.6 read them, wrapped in IPv4 and UDP headers as above, with
`tcpdump -nn -v -T rtcp -r <file>`. It prints the SSRC, the NTP timestamp as
seconds, the RTP timestamp, and the sender's packet and octet counts, and it
finds the next packet of the compound packet by the length field:

```
sr 305419896 @4005039506.85 3861427013 0p 0b sdes 28 305419896
sr 305419896 @4005039511.85 3861467037 41p 41984b sdes 28 305419896
sr 305419896 @4005039516.97 3861507997 83p 84992b sdes 28 305419896
sr 305419896 @4005039518.51 3861520285 94p 96000b sdes 28 305419896 bye 8 305419896
```

aiortc 1.17.0 (see `../aiortc/README.md`) read them too, with
`RtcpPacket.parse`; the sender info is the NTP timestamp, the RTP timestamp,
and the sender's packet and octet counts:

```
{"file": "0000.bin", "length": 56, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "sender_info": ["0xeeb80d92d8d4fdf3", "0xe628b345", 0, 0], "reports": 0}, {"type": "RtcpSdesPacket"}]}
{"file": "0001.bin", "length": 56, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "sender_info": ["0xeeb80d97d9999999", "0xe6294f9d", 41, 41984], "reports": 0}, {"type": "RtcpSdesPacket"}]}
{"file": "0002.bin", "length": 56, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "sender_info": ["0xeeb80d9cf851eb85", "0xe629ef9d", 83, 84992], "reports": 0}, {"type": "RtcpSdesPacket"}]}
{"file": "0003.bin", "length": 64, "packets": [{"type": "RtcpSrPacket", "ssrc": "0x12345678", "sender_info": ["0xeeb80d9e8189374b", "0xe62a1f9d", 94, 96000], "reports": 0}, {"type": "RtcpSdesPacket"}, {"type": "RtcpByePacket"}]}
```

### The source description

On 2026-12-11, aiortc 1.17.0 read the source description of `rtcp/0000.bin`
with this program, `python aiortc_read.py rtcp/0000.bin`:

```python
import json, pathlib, sys
from aiortc import rtp

def describe(packet):
    if isinstance(packet, rtp.RtcpSdesPacket):
        return {"type": "SDES", "chunks": [[f"0x{c.ssrc:08x}", [[t, v.hex()] for t, v in c.items]] for c in packet.chunks]}
    if isinstance(packet, rtp.RtcpByePacket):
        return {"type": "BYE", "sources": [f"0x{s:08x}" for s in packet.sources]}
    return {"type": type(packet).__name__}

for name in sys.argv[1:]:
    path = pathlib.Path(name)
    print(json.dumps({"file": path.name, "packets": [describe(p) for p in rtp.RtcpPacket.parse(path.read_bytes())]}))
```

For a source description, each chunk is its SSRC and its items as (type, text
in hex):

```
{"file": "0000.bin", "packets": [{"type": "RtcpSrPacket"}, {"type": "SDES", "chunks": [["0x12345678", [[1, "727473706172726f772d74657374"]]]]}]}
```

Pion `rtcp` v1.2.20 read the same, with the program in "The source description
of `0000`, read by Pion" in `../aiortc/README.md`:

```
0000.bin (56 octets):
 *rtcp.SenderReport
 SDES chunks 1
  chunk 0x12345678 items 1
   item 1 len 14 "rtsparrow-test"
```

### The two parts of the NTP timestamp

tcpdump prints the NTP timestamp of a sender report with two decimals, which
gives the integer part exactly but not the 32 bits of the fractional part.
`python3 -I ntp_parts.py rtcp` splits the NTP timestamp of the sender report
that starts each file into its first and last 32 bits with the standard library
of Python 3.14, and prints the fraction they make, rounded to two decimals as
tcpdump prints it:

```python
"""Print the NTP timestamp of the sender report that starts each <dir>/*.bin, split into its first and last 32 bits."""
import pathlib, struct, sys
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.bin")):
    data = path.read_bytes()
    assert data[1] == 200, "not a sender report"
    integer, fraction = struct.unpack("!II", data[8:16])
    print(f"{path.name} integer {integer} fractional {fraction} (0x{fraction:08x}) fraction/2^32 {fraction / 2**32:.2f}")
```

```
0000.bin integer 4005039506 fractional 3637837299 (0xd8d4fdf3) fraction/2^32 0.85
0001.bin integer 4005039511 fractional 3650722201 (0xd9999999) fraction/2^32 0.85
0002.bin integer 4005039516 fractional 4166118277 (0xf851eb85) fraction/2^32 0.97
0003.bin integer 4005039518 fractional 2173253451 (0x8189374b) fraction/2^32 0.51
```

Every integer part is the one tcpdump printed, and every fraction, rounded to
two decimals, is the one it printed after it.
