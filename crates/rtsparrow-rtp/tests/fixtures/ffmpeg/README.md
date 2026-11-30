# RTP packets sent by FFmpeg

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
