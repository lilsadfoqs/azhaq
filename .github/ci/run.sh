#!/bin/bash
# run.sh bench|hunt|gate|trial|range-smoke|checklist|parity|compete NAME [WORDS...]: starts a CI run
# by pushing the annotated tag KIND-NAME on HEAD. A checklist (the review's
# capability checklist as commands, under 20 minutes) takes no words; run it
# on the commit to be tagged: the release workflow wants a passing run of it.
# WORDS are the tag's first
# line: the bench flags ("-only probe -profile polite"; the word
# "limit=example.com,example.org" instead runs only the source-limit probe
# on those domains, .github/ci/bench/README.md), "areas=web,net
# model=…" for a hunt, "only=ID,ID" for a range-smoke, and for a trial its
# kind: switch (the default, kept for now), gate, baseline or control (the
# gate's review with a front end over the usual tools as the candidate, to
# measure the scale: ".github/ci/trial/README.md"), or the older
# research or hunter, optionally with
# "seed=WORDS" (a pool entry, for gate, baseline and control) and "samples=N" (N from
# 1 to 4) to run each part N times, two sessions at a time, and "persona=allinone"
# (gate and baseline) for a reviewer who relies on an all-in-one tool. "gate" as this script's
# own first positional KIND is a different thing: it starts the bench
# (default flags) and the hunt (WORDS as for a hunt) on this commit at once;
# fetch.sh gate NAME brings back both. A parity run (an agent-free replay of the
# documented flow on fresh estates, .github/ci/parity/README.md) takes "count=N
# minutes=M" (1 to 4 estates, a cap in minutes) and carries no Codex session;
# parity/fetch.sh NAME DIR brings back its aggregates. A compete run (azhaq beside the
# usual tools, .github/ci/compete/README.md) takes the targets passive, sites and
# estate (at least one; the words are required) with "count=N minutes=M groups=a,b estates=NAME
# tools=a,b sites=a,b"; it carries no Codex session, and it builds the commit the
# tag is on. A hunt, a gate or a trial also carries
# this machine's Codex session, encrypted to the CI's key (its private half
# is the secret CODEX_AUTH_KEY). fetch.sh brings back what the run wrote;
# beat.sh reads a trial's heartbeat while it runs.
# "pairs=1" in a parity tag keeps a second run of each sample as a run pair
# (parity/README.md, "Run pairs").
set -euo pipefail
kind=${1:?usage: run.sh bench|hunt|gate|trial|range-smoke|checklist|parity|compete NAME [WORDS...]}
name=${2:?usage: run.sh bench|hunt|gate|trial|range-smoke|checklist|parity|compete NAME [WORDS...]}
shift 2
ci_recipient=age1s5k75wkcjwpps44lup59t048lxtsmc48l2lkg42mly922kj6g3ks3flrqj
age=$(command -v age || echo "$HOME/go/bin/age")
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT
case $kind in
bench) printf '%s\n' "${*:--profile both}" > "$msg" ;;
range-smoke) printf '%s\n' "${*:-all}" > "$msg" ;;
checklist) printf '%s\n' "${*:-checklist}" > "$msg" ;;
parity) printf '%s\n' "${*:-count=3 minutes=30}" > "$msg" ;;
compete)
  [ $# -gt 0 ] || { echo "run.sh: compete needs words naming the targets: passive, sites, estate (the sites group reaches public hosts)" >&2; exit 2; }
  printf '%s\n' "$*" > "$msg"
  ;;
hunt | gate | trial)
  if [ "$kind" = trial ]; then
    case "${1:-switch}" in
    switch | research | hunter | gate | baseline | control) ;;
    *)
      echo "run.sh: a trial's kind is switch, gate, baseline, control, research or hunter, not $1" >&2
      exit 2
      ;;
    esac
  fi
  printf '%s\n\n' "${*:-$kind}" > "$msg"
  "$age" -a -r "$ci_recipient" "${CODEX_HOME:-$HOME/.codex}/auth.json" >> "$msg"
  ;;
*)
  echo "run.sh: KIND is bench, hunt, gate, trial, range-smoke, checklist, parity or compete" >&2
  exit 2
  ;;
esac
git tag -a "$kind-$name" -F "$msg"
git push --no-verify -q origin "$kind-$name"
echo "$kind-$name: https://github.com/lilsadfoqs/azhaq/actions"
