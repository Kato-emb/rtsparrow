# Sequence numbers through the code of RFC 3550 Appendix A.1

The session tests (`src/session.rs`) compare what a session returns for a
series of sequence numbers with what the code of RFC 3550 Appendix A.1,
`init_seq` and `update_seq`, does with them. That code is an independent
implementation of the procedure the session follows. It is not committed here:
it is copied out of the RFC, built, and run as below. Its output is in the tests
as `A1Step` values.

- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.
- Taken on 2026-12-01.

## Copying the code out of the RFC

This program writes `rfc3550_a1.c`: the integer typedefs, `RTP_SEQ_MOD`, the
per-source state `source`, `init_seq` and `update_seq`, as RFC 3550 prints
them, without the page headers and footers that fall inside them. It is run as
`python3 extract.py rfc3550.txt .`.

```python
"""Write <out>/rfc3550_a1.c: the typedefs, RTP_SEQ_MOD, the per-source state, init_seq and update_seq of RFC 3550 <rfc>, without page headers and footers."""
import sys, pathlib, re
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
out = pathlib.Path(sys.argv[2])
def find(pat, after=0):
    return next(n for n in range(after, len(lines)) if re.match(pat, lines[n]))
def clean(seg):
    return [l for l in seg if not re.match(r"^(Schulzrinne, et al\.|RFC 3550\s+RTP\s+July 2003)", l) and "\f" not in l]
i = find(r"^   typedef unsigned char  u_int8;")
types = lines[i:i+3]
mod = [lines[find(r"^   #define RTP_SEQ_MOD")]]
i = find(r"^   typedef struct \{$", find(r".*Per-source state information"))
src = clean(lines[i:find(r"^   \} source;$", i)+1])
i = find(r"^   void init_seq\(source \*s, u_int16 seq\)")
code = clean(lines[i:find(r"^   \}$", find(r"^   int update_seq", i))+1])
(out/"rfc3550_a1.c").write_text("\n".join(types + mod + src + code) + "\n")
```

## The program that drives it

For the first sequence number, it does the initialization that Appendix A.1
gives for a new source, then calls `update_seq` for every sequence number:

```c
/* Reads the sequence numbers of one source, one per line, from standard
 * input, and passes each to update_seq of RFC 3550 Appendix A.1, after the
 * initialization the appendix gives for a new source. Prints for each:
 *   <seq> <update_seq result> <max_seq> <cycles> <probation> <restart>
 * where <restart> is 1 when update_seq called init_seq for a valid source
 * (its "two sequential packets" branch), and 0 otherwise. */
#include <stdio.h>
#include "rfc3550_a1.c"
int main(void) {
    source s; unsigned seq; int first = 1;
    while (scanf("%u", &seq) == 1) {
        if (first) {
            init_seq(&s, seq);
            s.max_seq = seq - 1;
            s.probation = 2; /* MIN_SEQUENTIAL */
            first = 0;
        }
        u_int32 probation = s.probation, bad_seq = s.bad_seq;
        int result = update_seq(&s, (u_int16)seq);
        int restart = probation == 0 && seq == bad_seq && s.bad_seq == RTP_SEQ_MOD + 1;
        printf("%u %d %u %u %u %d\n", seq, result, s.max_seq, s.cycles, s.probation, restart);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o a1 harness.c` (and the same with `clang`),
it was given each series below, one number per line, on standard input.

## The series and the output

Each column of the output is, in order: the sequence number; what `update_seq`
returned; then `max_seq`, `cycles` and `probation` after it; and whether it
restarted a valid source.

```
consecutive: 1000 1001 1002 1003 1004
out_of_sequence_before_valid: 1000 1002 1003 1004
reordered: 1000 1001 1003 1002 1004
duplicated: 1000 1001 1002 1002 1001 1003
wrapped: 65533 65534 65535 0 1
late_across_the_wrap: 65533 65534 0 65535 1
small_gap: 1000 1001 1005 1010
max_dropout: 1000 1001 4000 7000
max_misorder: 1000 1001 902 901
restarted: 1000 1001 20000 20001 20002 1002
restarted_after_a_packet_in_range: 1000 1001 20000 1002 20001 20002
first_sequence_number_zero: 0 1 2
out_of_range_before_valid: 1000 20000 20001 40000
out_of_sequence_in_range_before_valid: 1000 1002 5002 5003 9000
wrapped_before_valid: 65535 0 20000
ffmpeg_pcmu_in_order: 65534 65535 0
ffmpeg_pcmu_first_two_swapped: 65535 65534 0
ffmpeg_pcmu_last_two_swapped: 65534 0 65535
```

```
== consecutive
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1002 1 1002 0 0 0
1003 1 1003 0 0 0
1004 1 1004 0 0 0
== out_of_sequence_before_valid
1000 0 1000 0 1 0
1002 0 1002 0 1 0
1003 1 1003 0 0 0
1004 1 1004 0 0 0
== reordered
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1003 1 1003 0 0 0
1002 1 1003 0 0 0
1004 1 1004 0 0 0
== duplicated
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1002 1 1002 0 0 0
1002 1 1002 0 0 0
1001 1 1002 0 0 0
1003 1 1003 0 0 0
== wrapped
65533 0 65533 0 1 0
65534 1 65534 0 0 0
65535 1 65535 0 0 0
0 1 0 65536 0 0
1 1 1 65536 0 0
== late_across_the_wrap
65533 0 65533 0 1 0
65534 1 65534 0 0 0
0 1 0 65536 0 0
65535 1 0 65536 0 0
1 1 1 65536 0 0
== small_gap
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1005 1 1005 0 0 0
1010 1 1010 0 0 0
== max_dropout
1000 0 1000 0 1 0
1001 1 1001 0 0 0
4000 1 4000 0 0 0
7000 0 4000 0 0 0
== max_misorder
1000 0 1000 0 1 0
1001 1 1001 0 0 0
902 1 1001 0 0 0
901 0 1001 0 0 0
== restarted
1000 0 1000 0 1 0
1001 1 1001 0 0 0
20000 0 1001 0 0 0
20001 1 20001 0 0 1
20002 1 20002 0 0 0
1002 0 20002 0 0 0
== restarted_after_a_packet_in_range
1000 0 1000 0 1 0
1001 1 1001 0 0 0
20000 0 1001 0 0 0
1002 1 1002 0 0 0
20001 1 20001 0 0 1
20002 1 20002 0 0 0
== first_sequence_number_zero
0 0 0 0 1 0
1 1 1 0 0 0
2 1 2 0 0 0
== out_of_range_before_valid
1000 0 1000 0 1 0
20000 0 20000 0 1 0
20001 1 20001 0 0 0
40000 0 20001 0 0 0
== out_of_sequence_in_range_before_valid
1000 0 1000 0 1 0
1002 0 1002 0 1 0
5002 0 5002 0 1 0
5003 1 5003 0 0 0
9000 0 5003 0 0 0
== wrapped_before_valid
65535 0 65535 0 1 0
0 0 0 0 1 0
20000 0 20000 0 1 0
== ffmpeg_pcmu_in_order
65534 0 65534 0 1 0
65535 1 65535 0 0 0
0 1 0 65536 0 0
== ffmpeg_pcmu_first_two_swapped
65535 0 65535 0 1 0
65534 0 65534 0 1 0
0 0 0 0 1 0
== ffmpeg_pcmu_last_two_swapped
65534 0 65534 0 1 0
0 0 0 0 1 0
65535 0 65535 0 1 0
```

The `ffmpeg_pcmu_*` series are the sequence numbers of the three PCMU packets in
`../ffmpeg/pcmu/`, in the order the test passes them.

## How the session differs, on purpose

- A packet for which `update_seq` returns 0 while `probation` stays above 0 is
  returned as any other, not discarded.
- The extended sequence number of a packet is `cycles` plus its sequence
  number, one cycle less for a packet behind `max_seq` from before a wrap. It
  starts far above 0, so that packets from before the first one received, a
  cycle down each time one crosses a wrap backward, stay above 0.
- Before the source is valid, the code keeps `cycles` at 0. The session gives
  each packet the cycle of the packet before, moved as a valid source moves
  it: to the next cycle where the packet is less than 3000 ahead and wrapped,
  or neither ahead nor behind; to the cycle before where it is less than 100
  behind and from before a wrap. The packets order as they would once the
  source is valid.
- Where `update_seq` takes a packet as the valid start of a new packet
  sequence and sets `cycles` back to 0, the session moves on to the cycle after
  the one it was in, so that the packets of the new sequence order after all
  the packets before it.
- Before a source is valid, the sequence number after 65535 is 0. In the code,
  `seq == s->max_seq + 1` promotes `max_seq` to `int`, compares 0 with 65536,
  and starts the count over. The series `wrapped_before_valid` shows it:
  `probation` stays 1 on all three lines, so the code takes 20000 while the
  source is still not valid, where the session, which 0 made valid, finds 20000
  out of the acceptable range.
