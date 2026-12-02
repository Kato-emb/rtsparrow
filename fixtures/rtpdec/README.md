# RTP packets with a CSRC list, a header extension and padding, read by FFmpeg

FFmpeg does not send a CSRC list, a header extension or padding, and no other
sender on hand does. These packets were built by the program below, which is
not this repository's code, and their payloads were then read by FFmpeg's RTP
receiver (`rtpdec`), an independent reader of all three.

- `packets/NNNN.bin`: the packets, one file per datagram, in the order sent.
- `payloads.raw`: what FFmpeg wrote for them: the payloads, one after another,
  eight octets each.
- `stream.sdp`: the session description FFmpeg received with.

FFmpeg: `ffmpeg version 8.0.1-3ubuntu2` (Ubuntu package). Taken on 2026-11-30,
on the loopback interface.

| Packet | CSRC count | Header extension | Padding | Payload |
|---|---|---|---|---|
| `0000` | 2 | — | — | `10` to `17` |
| `0001` | 15 | — | — | `20` to `27` |
| `0002` | 0 | length 2 | — | `30` to `37` |
| `0003` | 0 | length 0 | — | `40` to `47` |
| `0004` | 0 | — | 3 octets | `50` to `57` |
| `0005` | 2 | length 1 | 2 octets | `60` to `67` |

Every packet has payload type 0, marker clear, SSRC `0x0a0b0c0d`, sequence
number 1 to 6, and timestamp 160 times the sequence number.

## Procedure

FFmpeg receives first, and writes each payload as it arrives (`-flush_packets 1`)
until it is interrupted:

```sh
timeout -s INT 6 ffmpeg -protocol_whitelist file,udp,rtp -reorder_queue_size 0 \
  -i stream.sdp -c copy -flush_packets 1 -f mulaw -y payloads.raw
```

Then, from another shell, `python3 build_and_send.py packets 40010` runs:

```python
import pathlib, socket, sys, time
out, port = pathlib.Path(sys.argv[1]), int(sys.argv[2])
def packet(seq, flags, between, payload, padding=b""):
    first = 0x80 | flags
    head = bytes([first, 0]) + seq.to_bytes(2, "big") + (160 * seq).to_bytes(4, "big") + bytes([10, 11, 12, 13])
    return head + between + payload + padding
csrc = lambda *ids: b"".join(i.to_bytes(4, "big") for i in ids)
ext = lambda words: bytes([0xbe, 0xde]) + len(words).to_bytes(2, "big") + b"".join(words)
packets = [
    packet(1, 0x02, csrc(1, 2), bytes(range(0x10, 0x18))),
    packet(2, 0x0f, csrc(*range(1, 16)), bytes(range(0x20, 0x28))),
    packet(3, 0x10, ext([b"\x01\x02\x03\x04", b"\x05\x06\x07\x08"]), bytes(range(0x30, 0x38))),
    packet(4, 0x10, ext([]), bytes(range(0x40, 0x48))),
    packet(5, 0x20, b"", bytes(range(0x50, 0x58)), b"\x00\x00\x03"),
    packet(6, 0x20 | 0x10 | 0x02, csrc(1, 2) + ext([b"\x09\x09\x09\x09"]), bytes(range(0x60, 0x68)), b"\x00\x02"),
]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for index, data in enumerate(packets):
    (out / f"{index:04}.bin").write_bytes(data)
    sock.sendto(data, ("127.0.0.1", port))
    time.sleep(0.02)
```
