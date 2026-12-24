#!/bin/bash
# range-tag.sh KIND NAME: prints KIND-NAME, the tag whose ranges estates=NAME
# builds. Fails when there is no such tag, and when that run was itself on the
# ranges of another: its own name then gives ranges it never ran on, and a
# comparison with it would be between two different sets.
set -euo pipefail
kind=${1:?usage: range-tag.sh KIND NAME}
name=${2:?usage: range-tag.sh KIND NAME}
tag=$kind-$name
git fetch -q --force origin "refs/tags/$tag:refs/tags/$tag" 2> /dev/null ||
  { echo "range-tag.sh: there is no tag $tag" >&2; exit 1; }
of=$(git for-each-ref --format=' %(contents:subject) ' "refs/tags/$tag" | sed -n 's/.* estates=\([A-Za-z0-9._-]*\) .*/\1/p')
[ -z "$of" ] || { echo "range-tag.sh: $tag ran on the ranges of $of: say estates=$of" >&2; exit 1; }
printf '%s\n' "$tag"
