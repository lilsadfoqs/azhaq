#!/bin/bash
# check-tag.sh TAG COMMIT: the release tag's message carries a passing gate-report line
# (report.py --tag-line) for this very commit. Run from a checkout with the tags.
#   gate-report: release=vX.Y.Z commit=SHA result=pass bars=HASH runs=bench-NAME,parity-NAME
# The line must name this tag and commit, say pass, hold the hash of bars.json as it is
# in the commit, and every run it names must be a tag on that commit. It does not run the
# report again: the results are encrypted, so only the person who fetched them can.
set -euo pipefail
tag=${1:?usage: check-tag.sh TAG COMMIT}
sha=${2:?usage: check-tag.sh TAG COMMIT}
die() {
  echo "::error::$*" >&2
  exit 1
}
# actions/checkout can leave a lightweight copy of the tag: fetch the annotated one.
git fetch -q --force origin "refs/tags/$tag:refs/tags/$tag" 2>/dev/null || true
line=$(git for-each-ref --format='%(contents)' "refs/tags/$tag" | grep '^gate-report: ' | tail -n 1 || true)
[ -n "$line" ] || die "the message of $tag has no gate-report line: run .github/ci/gate/report.py --tag-line and tag with it"
field() { printf '%s\n' "$line" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }
[ "$(field release)" = "$tag" ] || die "the gate report is for release '$(field release)', not $tag"
[ "$(field commit)" = "$sha" ] || die "the gate report is for commit '$(field commit)', not $sha"
[ "$(field result)" = pass ] || die "the gate report for $tag did not pass"
have=$(git show "$sha:.github/ci/gate/bars.json" | sha256sum | cut -c1-16)
[ "$(field bars)" = "$have" ] || die "the gate report used a bars.json that is not the one in $sha"
runs=$(field runs)
[ -n "$runs" ] || die "the gate report names no run"
for run in ${runs//,/ }; do
  at=$(git rev-parse -q --verify "refs/tags/$run^{commit}" || true)
  [ "$at" = "$sha" ] || die "the run $run is not a tag on $sha"
done
echo "gate report for $tag: pass, runs $runs"
