#!/bin/bash
# release-notes.sh TAG COMMIT OUT: writes CHANGELOG.md's section of TAG to OUT
# and prints GORELEASER_PREVIOUS_TAG=<the release before COMMIT>. Without it,
# goreleaser takes the newest tag of any kind, a CI run's on the commit before.
set -euo pipefail
tag=${1:?usage: release-notes.sh TAG COMMIT OUT}
sha=${2:?usage: release-notes.sh TAG COMMIT OUT}
out=${3:?usage: release-notes.sh TAG COMMIT OUT}
awk -v h="## $tag" '$0 == h { on = 1; next } on && /^## / { exit } on' CHANGELOG.md >"$out"
grep -q '[^[:space:]]' "$out" || {
  echo "::error::CHANGELOG.md has no section '## $tag'" >&2
  exit 1
}
prev=$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$sha^")
echo "GORELEASER_PREVIOUS_TAG=$prev"
