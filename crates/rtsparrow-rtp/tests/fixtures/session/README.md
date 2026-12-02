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
]
out = fixtures / "session/streams"
out.mkdir(parents=True, exist_ok=True)
for index, stream in enumerate(streams):
    (out / f"{index:04}.bin").write_bytes(stream)
```
