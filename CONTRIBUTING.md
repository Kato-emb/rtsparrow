# Contributing

Coding and naming rules are in [AGENTS.md](AGENTS.md); they apply to people and
agents alike.

## Branches

Every change to `main` goes through a pull request. Name a branch
`<type>/<issue-number>-<short-description>` (`feat/12-sender-report`), or
`<type>/<short-description>` when there is no issue; `<type>` is one of the
[types](#types) below.

## Checks

The jobs of `.github/workflows/ci.yml` are the checks a pull request must
pass; each runs a command you can run locally before opening one. Among them,
the checks specific to this repository are in `xtask`:

```sh
cargo xtask check                # every check below
cargo xtask check dependencies   # the dependency policy of the workspace
cargo xtask check todo           # TODO and FIXME name an issue or a URL
```

`cargo xtask check pr-body` checks a pull request description, read from the
`PR_BODY` environment variable, for a `## Summary` and a `## Verification`
section with something in them besides comments. The `pr-body` job of
`.github/workflows/pr-title.yml` runs it on every pull request but
Dependabot's.

### Dependency policy

A library crate depends on crates of this workspace only, and `rtsparrow-rtp`,
`rtsparrow-rtsp` and `rtsparrow-sdp` do not depend on one another;
dev-dependencies are free. An exception is added to the `EXCEPTIONS` table in
`xtask/src/dependencies.rs`, in a pull request that states why it is needed.

### Fuzzing

The fuzz targets in `fuzz/`, one for each parser, need
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and the nightly the
`fuzz` job of `.github/workflows/ci.yml` pins. Their seeds are the test data
of the unit tests, which the job lists for each target; pass the directories
after a corpus directory of your own:

```sh
mkdir -p fuzz/corpus/rtp_packet
cargo +nightly-2026-10-13 fuzz run rtp_packet --target x86_64-unknown-linux-gnu \
  --sanitizer leak fuzz/corpus/rtp_packet \
  crates/rtsparrow-rtp/tests/fixtures/ffmpeg/h264 \
  crates/rtsparrow-rtp/tests/fixtures/ffmpeg/pcmu \
  crates/rtsparrow-rtp/tests/fixtures/rtpdec/packets \
  crates/rtsparrow-rtp/tests/fixtures/aiortc/packets \
  -- -max_total_time=60
```

A failing input lands in `fuzz/artifacts/`. Shrink it with `cargo fuzz tmin`,
and fix the bug with a unit test that holds the shrunk bytes, added before the
fix. The artifact itself is not committed.

A target checks only what the specification states of any input, not how the
code is built. A new parser adds its target to `fuzz/Cargo.toml` and to the
matrix of the `fuzz` job, with its seeds.

### Benchmarks

The code that runs once per packet has benchmarks in the `benches/` directory
of its crate, with [criterion](https://github.com/bheisler/criterion.rs):

```sh
cargo bench -p rtsparrow-rtp
```

CI builds them (`cargo clippy --all-targets`) but does not run them: timings
on shared runners do not compare. A change made for speed, or a choice between
forms of a reader, carries the numbers in its pull request: the machine, the
command, and the means with their spread, measured before and after on the
same machine. Pin the run to one core and repeat it, and compare readers built
the same way: where one of them lives in another crate, build with
`CARGO_PROFILE_BENCH_LTO=fat`, so that the crate boundary does not decide what
is inlined.

## Pull request titles

This repository **squash-merges**: a merged pull request becomes one commit on
`main` whose subject is the **PR title** and whose body is the **PR
description**. CI (`pr-title`) checks the title:

```
<type>[(<scope>)][!]: <subject>
```

```
feat(rtp): add the sender report
fix(rtsp)!: reject a Content-Length that overruns the message
build(deps): bump serde_json from 1.0.154 to 1.0.155
```

- **subject**: an imperative phrase that starts lower-case or with a
  backticked identifier, with no trailing period. Say what a user gains, not
  how.
- **scope**: optional. One that is given must be in the `scopes` list of
  `.github/workflows/pr-title.yml`; a pull request that first needs a new scope
  adds it there.
- **`!`**: marks a breaking change, of any type. A `BREAKING CHANGE:` footer in
  the description may explain the break but does not replace the `!`.
- Commits inside a pull request are free-form; they are squashed away.

### Types

No release tooling is set up yet. The CHANGELOG and version columns below are
the usual Conventional Commits mapping, and become binding when the release
tooling is configured.

| Type | Use for | CHANGELOG | Version |
|---|---|---|---|
| `feat` | a capability a user can call | Added | minor (patch before 1.0) |
| `fix` | wrong behavior corrected | Fixed | patch |
| `perf` | the same behavior, faster or smaller | Performance | patch |
| `refactor` | code restructured with no change in behavior | — | patch |
| `docs` | documentation only | — | patch |
| `revert` | a previous commit undone | Reverted | patch |
| `test` | tests only | — | none |
| `build` | Cargo manifests, dependencies, build configuration, `xtask` | — | none |
| `ci` | workflows and CI configuration | — | none |
| `chore` | anything else that ships nothing | — | none |
| any, with `!` | a breaking change | Breaking | major (minor before 1.0) |

Dependabot titles its pull requests `build(deps): ...` and `ci(deps): ...`.

## Minimum supported Rust version

The MSRV is `rust-version` in `Cargo.toml`, and CI checks it there. Raising it
is not a breaking change, but it never ships in a patch release: before 1.0 it
takes a new `0.x`, after 1.0 a new minor. Its pull request is titled
`build: raise the MSRV to 1.xx`.

## Repository settings this scheme relies on

Recorded here because they live outside the repository:

- **Settings → General → Pull Requests**: allow squash merging only, with the
  default commit message **Pull request title and description**. GitHub's
  default reuses the commit message when a pull request has one commit, which
  would replace the checked title.
- **Settings → Rules → Rulesets**: import `.github/rulesets/main.json`. It
  protects `main` from deletion and force pushes, requires a pull request merged
  by squash, and requires the `ci-success`, `pr-title` and `pr-body` checks.
- **Settings → Security**: enable private vulnerability reporting
  ([SECURITY.md](SECURITY.md)), Dependabot alerts, and secret scanning with push
  protection.
