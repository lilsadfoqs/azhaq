#!/usr/bin/env bash
# Lints what a squash merge of a pull request writes, before it is merged:
# the title plus " (#N)" as the subject over the first commit's body, then
# every commit of the branch. Rules: .commitlintrc.yml (CONTRIBUTING.md).
#   PR_TITLE=... lint-pr.sh N BASE HEAD     (BASE and HEAD are commits)
# Needs commitlint on PATH and BASE's history; reads no token.
set -euo pipefail

n=${1:?pull request number}
base=${2:?base commit}
head=${3:?head commit}
title=${PR_TITLE:?PR_TITLE is empty}

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cfg=$root/.commitlintrc.yml

first=$(git rev-list --reverse "$base..$head" | sed -n 1p)
if [ -z "$first" ]; then
  echo "lint-pr: no commits in $base..$head" >&2
  exit 1
fi

# The title is data: it reaches commitlint on stdin, never a shell word.
msg=$(printf '%s (#%s)' "$title" "$n")
body=$(git log -1 --format=%b "$first")
if [ -n "$body" ]; then
  msg=$(printf '%s\n\n%s' "$msg" "$body")
fi

status=0
echo "squash message:"
printf '%s\n\n' "$msg" | sed 's/^/  | /'
printf '%s\n' "$msg" | commitlint --config "$cfg" || status=1

echo "commits of the branch:"
commitlint --config "$cfg" --from "$base" --to "$head" || status=1
exit "$status"
