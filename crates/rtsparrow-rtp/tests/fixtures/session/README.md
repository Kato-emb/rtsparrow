# Series of RTP and RTCP datagrams

The seeds of the `rtp_session` fuzz target, which the session unit tests also
read. Each file under `streams/` is one input of the target: the number of
sources the session tracks, in one octet, then datagrams, each after five
octets: one whose lowest bit is 1 for a compound RTCP packet and 0 for an RTP
packet, and whose next bit, where it is 1, passes the time to the transmission
timer after the datagram; two that give the milliseconds since the datagram
before; and two that give its length, both in network byte order.

The datagrams are the packets FFmpeg sent, under `../ffmpeg/` (see its
README), unchanged:

- `0000.bin`: the three PCMU packets in order, 64 sources;
- `0001.bin`: the nine H.264 packets in order, 64 sources;
- `0002.bin`: the PCMU packets, the first two swapped, 64 sources;
- `0003.bin`: the H.264 and PCMU packets taking turns, two sources of 64;
- `0004.bin`: the same, but a session that tracks one source;
- `0005.bin`: the first compound RTCP packet (a sender report and a source
  description), the nine H.264 packets, then the second compound RTCP packet
  five seconds later, 64 sources. The RTCP packets were sent with the same
  SSRC as the H.264 packets, in another run of FFmpeg.
- `0006.bin`: the datagrams of `0005.bin`, each followed by the time passed to
  the transmission timer.
- `0007.bin`: datagrams aiortc wrote, under `../aiortc/` and `packets/`, each
  followed by the time passed to the transmission timer, 64 sources: two RTP
  packets of source 1 that list the CSRC identifiers 0x11111111 and
  0x22222222 (`packets/contributing_sources.bin`); a source description with a
  CNAME of 0x0a0b0c0d and of 0x22222222 (`rtcp/0007.bin`); a goodbye of source
  1 (`rtcp/0009.bin`); and, 60 seconds later, a receiver report of
  0x0a0b0c0d (`rtcp/0003.bin`). Added on 2026-12-02.

The RTP packets are 20 ms apart. They were written by this program (`0006.bin`
added on 2026-12-02, when it wrote the others again as the same octets), run as
`python3 streams.py crates/rtsparrow-rtp/tests/fixtures`:

```python
"""Write the series of datagrams of the rtp_session fuzz target, from FFmpeg's packets under <fixtures>, to <fixtures>/session/streams."""
import pathlib, sys
fixtures = pathlib.Path(sys.argv[1])
def read(directory):
    return [p.read_bytes() for p in sorted((fixtures / directory).glob("*.bin"))]
h264, pcmu, rtcp = read("ffmpeg/h264"), read("ffmpeg/pcmu"), read("ffmpeg/rtcp")
aiortc = read("aiortc/rtcp")
csrc = (fixtures / "session/packets/contributing_sources.bin").read_bytes()
RTP, RTCP, TIMER = 0, 1, 2
def series(max_sources, datagrams, kind=RTP, milliseconds=20):
    return bytes([max_sources]) + b"".join(
        bytes([k]) + ms.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d
        for k, ms, d in ((kind, milliseconds, d) if isinstance(d, bytes) else d for d in datagrams))
interleaved = [d for pair in zip(h264, pcmu + [b""] * len(h264)) for d in pair if d]
sender_report_first = [(RTCP, 0, rtcp[0])] + [(RTP, 20, d) for d in h264] + [(RTCP, 5000, rtcp[1])]
streams = [
    series(64, pcmu),
    series(64, h264),
    series(64, [pcmu[1], pcmu[0], pcmu[2]]),
    series(64, interleaved),
    series(1, interleaved),
    series(64, sender_report_first),
    series(64, [(kind | TIMER, ms, d) for kind, ms, d in sender_report_first]),
    series(64, [(RTP | TIMER, 20, csrc[:20]), (RTP | TIMER, 20, csrc[20:40]), (RTCP | TIMER, 20, aiortc[7]),
                (RTCP | TIMER, 20, aiortc[9]), (RTCP | TIMER, 60000, aiortc[3])]),
]
out = fixtures / "session/streams"
out.mkdir(parents=True, exist_ok=True)
for index, stream in enumerate(streams):
    (out / f"{index:04}.bin").write_bytes(stream)
```

# RTP packets of the session tests: `packets/`

The session tests of receiver reports pass these packets to the session. They
were written by aiortc 1.17.0 (see `../aiortc/README.md`), not by this
repository. Each file holds the packets of one test, one after another, each a
version 2 fixed header of 12 octets with no payload and an RTP timestamp of 0.
They are not seeds of the fuzz target.

- `thirty_two_sources.bin`: SSRC 1 to 32, each with sequence numbers 1000 and
  1001, of payload type 96, source by source;
- `members_and_senders.bin`: SSRC 1 with sequence numbers 1000 and 1001, of
  payload type 96; then SSRC 2 with sequence number 1000, of payload type 97;
- `three_sources.bin`: SSRC 1 to 3, each with sequence numbers 1000 and 1001,
  of payload type 96, source by source; then 1002 of each, and 1003 of each.

Taken on 2026-12-02, with `python session_packets.py packets`; `three_sources`
was added later, and the program wrote the other two again as the same octets in the virtual
environment of `../aiortc/README.md`:

```python
"""Write, with aiortc, the RTP packets of the session tests to <out>/<name>.bin: version 2 fixed headers with no payload, 12 octets each, one after another, RTP timestamp 0. Reads each file back with aiortc and prints what it read."""
import pathlib, sys
from aiortc.rtp import RtpPacket
out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
def write(name, packets):
    data = b"".join(RtpPacket(payload_type=pt, sequence_number=seq, timestamp=0, ssrc=ssrc).serialize() for ssrc, pt, seq in packets)
    (out / f"{name}.bin").write_bytes(data)
    read = [RtpPacket.parse(data[i:i + 12]) for i in range(0, len(data), 12)]
    shown = read if len(read) <= 6 else read[:3] + read[-3:]
    print(name, len(read), [(p.version, p.payload_type, p.sequence_number, p.timestamp, p.ssrc) for p in shown])
# 32 sources, each with sequence numbers 1000 and 1001, of payload type 96, source by source.
write("thirty_two_sources", [(ssrc, 96, seq) for ssrc in range(1, 33) for seq in (1000, 1001)])
# Source 1 with 1000 and 1001 of payload type 96; source 2 with 1000 of payload type 97.
write("members_and_senders", [(1, 96, 1000), (1, 96, 1001), (2, 97, 1000)])
# Sources 1 to 3 with 1000 and 1001 of payload type 96, source by source; then 1002 and 1003, one of each source in turn.
write("three_sources", [(ssrc, 96, seq) for ssrc in (1, 2, 3) for seq in (1000, 1001)] + [(ssrc, 96, seq) for seq in (1002, 1003) for ssrc in (1, 2, 3)])
```

What aiortc read back from each file: its name, the number of packets, and the
version, payload type, sequence number, RTP timestamp and SSRC of each (the
first and last three of a long file):

```
thirty_two_sources 64 [(2, 96, 1000, 0, 1), (2, 96, 1001, 0, 1), (2, 96, 1000, 0, 2), (2, 96, 1001, 0, 31), (2, 96, 1000, 0, 32), (2, 96, 1001, 0, 32)]
members_and_senders 3 [(2, 96, 1000, 0, 1), (2, 96, 1001, 0, 1), (2, 97, 1000, 0, 2)]
three_sources 12 [(2, 96, 1000, 0, 1), (2, 96, 1001, 0, 1), (2, 96, 1000, 0, 2), (2, 96, 1003, 0, 1), (2, 96, 1003, 0, 2), (2, 96, 1003, 0, 3)]
```


The tests of sources that leave pass these, written later, on 2026-12-02, by
`python session_departures.py packets` in the same virtual environment:

- `contributing_sources.bin`: SSRC 1 with sequence numbers 1000, 1001 and
  1002, of payload type 96, each with the CSRC list 0x11111111, 0x22222222;
  20 octets each;
- `out_of_range.bin`: SSRC 1 with sequence numbers 1000, 1001 and 40000, of
  payload type 96; 12 octets each;
- `own_ssrc.bin`: SSRC 0x11131517, the one the session tests draw from their
  seed, with sequence numbers 1000 and 1001, of payload type 96; 12 octets
  each. Added after the other two, which the program wrote again as the same
  octets.

```python
"""Write, with aiortc, the RTP packets of the session tests of sources that leave to <out>/<name>.bin, one after another, RTP timestamp 0, no payload. Reads each file back with aiortc and prints what it read."""
import pathlib, sys
from aiortc.rtp import RtpPacket
out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
def write(name, packets, size):
    data = b""
    for ssrc, seq, csrc in packets:
        packet = RtpPacket(payload_type=96, sequence_number=seq, timestamp=0, ssrc=ssrc)
        packet.csrc = csrc
        data += packet.serialize()
    (out / f"{name}.bin").write_bytes(data)
    read = [RtpPacket.parse(data[i:i + size]) for i in range(0, len(data), size)]
    print(name, len(read), [(p.version, p.payload_type, p.sequence_number, p.timestamp, p.ssrc, [f"0x{c:08x}" for c in p.csrc]) for p in read])
# Source 1 with 1000, 1001 and 1002, each listing 0x11111111 and 0x22222222: 20 octets each.
write("contributing_sources", [(1, seq, [0x11111111, 0x22222222]) for seq in (1000, 1001, 1002)], 20)
# Source 1 with 1000 and 1001, then 40000, out of the acceptable range: 12 octets each.
write("out_of_range", [(1, 1000, []), (1, 1001, []), (1, 40000, [])], 12)
# Source 0x11131517, the SSRC the session tests draw from their seed, with 1000 and 1001: 12 octets each.
write("own_ssrc", [(0x11131517, 1000, []), (0x11131517, 1001, [])], 12)
```

What aiortc read back, with the CSRC list of each packet:

```
contributing_sources 3 [(2, 96, 1000, 0, 1, ['0x11111111', '0x22222222']), (2, 96, 1001, 0, 1, ['0x11111111', '0x22222222']), (2, 96, 1002, 0, 1, ['0x11111111', '0x22222222'])]
out_of_range 3 [(2, 96, 1000, 0, 1, []), (2, 96, 1001, 0, 1, []), (2, 96, 40000, 0, 1, [])]
own_ssrc 2 [(2, 96, 1000, 0, 286463255, []), (2, 96, 1001, 0, 286463255, [])]
```
