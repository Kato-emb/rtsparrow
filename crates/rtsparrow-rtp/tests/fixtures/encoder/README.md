# Packets that the encoder of this crate made

`rtpsend` cannot make these packets: it writes zero for the fraction lost and for
an item type that it has no name for, and it writes neither padding nor a reason
for leaving. So the encoder of this crate made them, and `rtpdump` of
[rtptools](https://github.com/irtlab/rtptools), at commit 520c0a3, read them.

| Fixture | Content |
| --- | --- |
| `sr-blocks` | SR packet, two reception report blocks with a fraction lost of 64 and 255 |
| `sdes-padded` | SDES packet with 8 octets of padding |
| `sdes-unregistered-item` | SDES packet, an item of type 9 after the CNAME |
| `bye-reason` | BYE packet, a reason for leaving that ends at a 32-bit boundary |
| `bye-reason-null-padded` | BYE packet, a reason for leaving with three null octets after it |

`<fixture>.bin` is the packet, and `<fixture>.rtpdump.txt` what `rtpdump` reads in
it. The values given to the encoder are in `xtask/src/encoder.rs`, and are the same
as those of the reading. The evidence is the reading: the octets alone would only
show that this crate agrees with itself.

`rtpdump` prints the fraction lost divided by 256: 0.25 is 64, and 0.996094 is 255.
It does not show everything:

- In `sdes-padded`, it reads the padding bit and the length, which includes the
  padding, but not the count in the last octet of the padding.
- In `bye-reason-null-padded`, it reads the length, which includes the null octets,
  but not their values.

## Making them again

Made on 2026-12-31. From the root of the repository, with `$RTPTOOLS` the
directory of the build that `xtask/README.md` describes:

```sh
encoder=crates/rtsparrow-rtp/tests/fixtures/encoder
cargo xtask encode $encoder
for packet in $encoder/*.bin; do
    cargo xtask read --rtptools "$RTPTOOLS" rtcp $packet > ${packet%.bin}.rtpdump.txt
done
```
