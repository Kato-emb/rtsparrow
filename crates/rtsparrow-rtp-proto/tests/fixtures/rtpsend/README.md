# Packets that `rtpsend` made

`rtpsend` of [rtptools](https://github.com/irtlab/rtptools), at commit 520c0a3,
made each packet from a description that was written for this project.

| Fixture | Content |
| --- | --- |
| `rtp-fields` | RTP data packet, no field of the header zero except P, X and CC |
| `rtp-extension` | Header extension of two 32-bit words |
| `rtp-extension-empty` | Header extension of length zero |
| `rtp-csrc-15` | 15 CSRC identifiers |
| `rtp-csrc-extension` | One CSRC identifier, then a header extension |
| `rr-blocks` | RR packet, two reception report blocks |
| `rr-31-blocks` | RR packet, 31 reception report blocks |
| `sdes-items` | SDES packet, one item of each type from CNAME to PRIV |
| `sdes-chunks` | SDES packet, two chunks, the first with null octets after END |
| `sdes-no-chunks` | SDES packet, no chunks |
| `sdes-no-items` | SDES packet, a chunk with no items |
| `sdes-text-255` | SDES packet, an item with 255 octets of text |
| `bye-sources` | BYE packet, two sources |
| `bye-no-sources` | BYE packet, no sources |
| `compound` | Compound RTCP packet: RR, SDES and BYE |
| `compound-additional-report` | Compound RTCP packet: RR with 31 reception report blocks, RR with 9, and SDES |

`<fixture>.rtpsend.txt` is the description, `<fixture>.bin` the packet, and
`<fixture>.rtpdump.txt` what `rtpdump` of the same commit reads in it. The values
of the description, of the reading, and those that this crate decodes are the same.
`xtask/README.md` says how to read them.

Some values are what they are because of mistakes in rtptools:

- The CSRC identifiers are the same in either byte order, because both programs
  leave them in host byte order. The fixtures show how many there are and where,
  not their byte order.
- The fraction lost is zero, because `rtpsend` writes zero for any value.
- The cumulative number of packets lost fits in 16 bits, because both programs
  misplace the bits of the first octet.
- `rr-31-blocks` and `compound-additional-report` leave out the values that are
  zero, because a longer description makes `rtpsend` crash.

There is no SR packet, because `rtpsend` takes the fraction of the NTP timestamp
from the clock, and no reason for leaving, because it cannot write one. The PRIV
item in the description has the octet 0x03, its prefix length, as it is.

## Making them again

Made on 2026-12-31. From the root of the repository, with `$RTPTOOLS` the
directory of the build that `xtask/README.md` describes:

```sh
for description in crates/rtsparrow-rtp-proto/tests/fixtures/rtpsend/*.rtpsend.txt; do
    fixture=${description%.rtpsend.txt}
    case ${fixture##*/} in
        rtp-*) protocol=rtp ;;
        *) protocol=rtcp ;;
    esac
    cargo xtask send --rtptools "$RTPTOOLS" $description $fixture.bin
    cargo xtask read --rtptools "$RTPTOOLS" $protocol $fixture.bin > $fixture.rtpdump.txt
done
```
