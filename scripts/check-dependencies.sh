#!/usr/bin/env bash
# Checks the dependency policy of the workspace:
#
# 1. A library crate has normal dependencies on workspace crates only.
#    Dev-dependencies and build-dependencies are not checked.
# 2. rtsparrow-rtp, rtsparrow-rtsp and rtsparrow-sdp do not depend on one
#    another, by any kind of dependency.
#
# An exception to rule 1 is added to the lists below, in a pull request that
# states why.
set -euo pipefail

# Crates exempt from rule 1 as a whole, such as one that is never published.
exempt_crates='[]'
# Single external dependencies allowed to one crate: {"crate": ["dependency"]}.
allowed_dependencies='{}'

violations=$(
  cargo metadata --format-version 1 --no-deps | jq -r \
    --argjson exempt "$exempt_crates" \
    --argjson allowed "$allowed_dependencies" '
    # With --no-deps, the packages are exactly the workspace members.
    (.packages | map(.name)) as $members
    | ["rtsparrow-rtp", "rtsparrow-rtsp", "rtsparrow-sdp"] as $separate
    | .packages[]
    | .name as $crate
    | (
        select(any(.targets[].kind[]; . == "lib"))
        | select($crate | IN($exempt[]) | not)
        | .dependencies[]
        | select(.kind == null)
        | select(.name | IN($members[]) | not)
        | select(.name | IN(($allowed[$crate] // [])[]) | not)
        | "\($crate) has a normal dependency on \(.name), which is not a workspace crate"
      ),
      (
        select($crate | IN($separate[]))
        | .dependencies[]
        | select(.name | IN($separate[]))
        | "\($crate) depends on \(.name)"
      )
    '
)

if [ -n "$violations" ]; then
  printf '%s\n' "$violations" >&2
  exit 1
fi
