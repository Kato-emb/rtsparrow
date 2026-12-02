# Pseudorandom numbers through the reference implementation of xoshiro256++

The session draws its SSRC and the randomization of its RTCP transmission
interval from xoshiro256++, seeded with the 32 octets of `Config::new`. The
test in `src/session/random.rs` compares its first outputs with those of the
reference implementation in C by David Blackman and Sebastiano Vigna,
`xoshiro256plusplus.c` from <https://prng.di.unimi.it/>, which its authors
dedicate to the public domain. It is not committed here: it is fetched, built
and run as below.

- `xoshiro256plusplus.c` fetched on 2026-12-02, of SHA-256
  `c60fa97279fea9da87b0ffa047eccb6f85d66102ce559aaed8bb5a7217809919`.
- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.

The file also holds jump functions, which include a file of their own; this
program writes the part before them, the state `s`, `rotl` and `next`, to
`xoshiro256plusplus_next.c`. It is run as `python3 extract.py
xoshiro256plusplus.c .`:

```python
"""Write <out>/xoshiro256plusplus_next.c: the lines of the reference implementation <in> from its #include <stdint.h> up to, not including, its jump function (the state s, rotl and next)."""
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
start = lines.index("#include <stdint.h>")
end = next(n for n in range(start, len(lines)) if lines[n].startswith("/* This is the jump function"))
pathlib.Path(sys.argv[2], "xoshiro256plusplus_next.c").write_text("\n".join(lines[start:end]) + "\n")
```

The program that drives it seeds the state as the session reads its seed:

```c
/* Seeds the state s of the reference xoshiro256++ with the 32 octets 1, 2,
 * ..., 32, read as four 64-bit words in network byte order, and prints its
 * first six outputs. */
#include <stdio.h>
#include <inttypes.h>
#include "xoshiro256plusplus_next.c"
int main(void) {
    for (int word = 0; word < 4; word++) {
        s[word] = 0;
        for (int octet = 0; octet < 8; octet++) s[word] = (s[word] << 8) | (uint64_t)(word * 8 + octet + 1);
    }
    for (int i = 0; i < 6; i++) printf("0x%016" PRIx64 "\n", next());
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o driver driver.c` (and the same with
`clang`), it printed:

```
0x1113151719131517
0x9c1d9f20b21fa342
0xc0d4a0f118d0e160
0x1879eaced91365cf
0xb927d06ff6248b86
0xeaa36deea9c890be
```

The session takes the upper 32 bits of each output: the SSRC that seed draws
is 0x11131517.
