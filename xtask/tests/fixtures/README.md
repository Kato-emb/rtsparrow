# Test fixtures

## `metadata.json`

The output of `cargo metadata --format-version 1 --no-deps --offline`, taken
with cargo 1.100.1 (3acc79c0c 2026-11-05), in a workspace of five members
(`publish = false`, edition 2024, an empty `src/lib.rs` or `src/main.rs` each):

| Member | Target | Dependencies |
|---|---|---|
| `rtsparrow-rtp` | lib | `libc = "0.2"`; `tool = { path = "../../fixture-external/tool" }`; `memchr = "2"` under `[target.'cfg(unix)'.dependencies]`; dev: `proptest = "1"`; build: `cc = "1"` |
| `rtsparrow-sdp` | lib | dev: `rtsparrow-rtp` (path) |
| `rtsparrow-rtsp` | lib | `rtsparrow-sdp` (path); `rtsparrow = "1"` |
| `rtsparrow` | lib | `rtsparrow-rtp`, `rtsparrow-rtsp`, `rtsparrow-sdp` (path) |
| `tool` | bin | `serde_json = "1"` |

`fixture-external/tool`, beside the workspace directory and outside it, is a
library crate named `tool` with no dependencies. With the registry dependency
`rtsparrow = "1"`, it gives two dependencies that share a member's name but are
not members.

The directories are replaced throughout, the external one first:

```
sed -e "s|<parent>/fixture-external|/fixture-external|g" \
    -e "s|<parent>/fixture|/fixture|g"
```
