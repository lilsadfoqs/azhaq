#!/bin/bash
# publish.sh DEST FILE...: commits the files under DEST on the ruler-results
# branch, which raw.githubusercontent.com serves without a login.
# A branch of its own: a clone of it takes seconds, one of ci-results took over ten minutes.
# PUBLISH_REPO overrides the remote (tests point it at a local bare repo).
set -euo pipefail
dest=${1:?usage: publish.sh DEST FILE...}
shift
case $dest in /* | *..*) echo "publish.sh: DEST must be a relative path inside the branch" >&2; exit 2 ;; esac
repo=${PUBLISH_REPO:-"https://x-access-token:${GITHUB_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"}
files=()
for f in "$@"; do
  files+=("$(realpath "$f")")
done
git_() { git -C "$w" -c user.name=lilsadfoqs -c user.email=lilsadfoqs@gmail.com "$@"; }
# One slow clone; a refused push then fetches the new tip into the same
# clone and copies the files again onto it. Files already in DEST stay:
# the shards of one bench run and a trial's heartbeat share a folder.
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
if ! git clone -q --depth 1 --branch ruler-results "$repo" "$w" 2>/dev/null; then
  git init -q "$w"
  git_ checkout -q --orphan ruler-results
  git_ remote add origin "$repo"
fi
max=40
for ((i = 1; i <= max; i++)); do
  mkdir -p "$w/$dest"
  cp -r "${files[@]}" "$w/$dest/"
  git_ add -A
  if git_ diff --cached --quiet; then
    echo "publish.sh: $dest already on ruler-results"
    exit 0
  fi
  git_ commit -qm "$dest"
  if git_ push -q origin HEAD:ruler-results 2>/dev/null; then
    echo "publish.sh: pushed $dest after $i tries"
    exit 0
  fi
  # Random 0.5-3 s wait so busy publishers do not collide in lockstep.
  ms=$((500 + RANDOM % 2501))
  sleep "$(printf '%d.%03d' $((ms / 1000)) $((ms % 1000)))"
  if git_ fetch -q --depth 1 origin ruler-results 2>/dev/null; then
    git_ reset -q --hard FETCH_HEAD
  else
    # Fetch failed: drop our commit so the next try re-commits it.
    git_ reset -q --soft HEAD~1 2>/dev/null || git_ update-ref -d HEAD
  fi
done
echo "publish.sh: could not push $dest to ruler-results after $max tries" >&2
exit 1
