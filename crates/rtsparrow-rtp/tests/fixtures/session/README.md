# Series of RTP datagrams

The seeds of the `rtp_session` fuzz target, which the session unit tests also
read. Each file under `streams/` is one input of the target: the number of sources the session tracks, in one octet,
then datagrams, each after two octets that give its length in network byte
order.

The datagrams are the packets FFmpeg sent, under `../ffmpeg/` (see its
README), unchanged:

- `0000.bin`: the three PCMU packets in order, 64 sources;
- `0001.bin`: the nine H.264 packets in order, 64 sources;
- `0002.bin`: the PCMU packets, the first two swapped, 64 sources;
- `0003.bin`: the H.264 and PCMU packets taking turns, two sources of 64;
- `0004.bin`: the same, but a session that tracks one source.

They were written by this program, run as
`python3 streams.py crates/rtsparrow-rtp/tests/fixtures`:

```python
"""Write the series of datagrams of the rtp_session fuzz target, from FFmpeg's packets under <fixtures>, to <fixtures>/session/streams."""
import pathlib, sys
fixtures = pathlib.Path(sys.argv[1])
h264 = [p.read_bytes() for p in sorted((fixtures / "ffmpeg/h264").glob("*.bin"))]
pcmu = [p.read_bytes() for p in sorted((fixtures / "ffmpeg/pcmu").glob("*.bin"))]
def series(max_sources, datagrams):
    return bytes([max_sources]) + b"".join(len(d).to_bytes(2, "big") + d for d in datagrams)
interleaved = [d for pair in zip(h264, pcmu + [b""] * len(h264)) for d in pair if d]
streams = [
    series(64, pcmu),
    series(64, h264),
    series(64, [pcmu[1], pcmu[0], pcmu[2]]),
    series(64, interleaved),
    series(1, interleaved),
]
out = fixtures / "session/streams"
out.mkdir(parents=True, exist_ok=True)
for index, stream in enumerate(streams):
    (out / f"{index:04}.bin").write_bytes(stream)
```
