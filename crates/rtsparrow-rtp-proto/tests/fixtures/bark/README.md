# Packets of `bark.rtp`

`bark.rtp` is the sample recording that comes with
[rtptools](https://github.com/irtlab/rtptools), here from commit 520c0a3. Its
license is in `LICENSE`, and covers the files of this directory made from it.

| Fixture | Packet of `bark.rtp`, from 0 | Content |
| --- | --- | --- |
| `rtp-marker` | 0 | RTP data packet, marker bit set |
| `rtp-no-marker` | 2 | RTP data packet, marker bit not set |
| `sr-sdes` | 1 | Compound RTCP packet: SR and SDES |

`<fixture>.bin` is the packet, and `<fixture>.rtpdump.txt` is what `rtpdump` of
the same commit reads in it. The tests take their expected values from the
latter. `xtask/README.md` says how to read it.

The last octet of `sr-sdes` is 0xc8, where RFC 3550 §6.5 asks for a null octet.
It is so in the recording.

## Making them again

Made on 2026-12-31. From the root of the repository, with `$RTPTOOLS` the
directory of the build that `xtask/README.md` describes:

```sh
bark=crates/rtsparrow-rtp-proto/tests/fixtures/bark
packets=$(mktemp -d)
cargo xtask extract "$RTPTOOLS/bark.rtp" "$packets"
cp "$packets/00-rtp.bin" $bark/rtp-marker.bin
cp "$packets/02-rtp.bin" $bark/rtp-no-marker.bin
cp "$packets/01-rtcp.bin" $bark/sr-sdes.bin
for fixture in rtp-marker rtp-no-marker; do
    cargo xtask read --rtptools "$RTPTOOLS" rtp \
        $bark/$fixture.bin > $bark/$fixture.rtpdump.txt
done
cargo xtask read --rtptools "$RTPTOOLS" rtcp \
    $bark/sr-sdes.bin > $bark/sr-sdes.rtpdump.txt
```
