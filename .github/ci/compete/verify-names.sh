#!/bin/bash
# verify-names.sh OUT DOMAINS: confirms the pooled names of each domain
# (OUT/pool/<domain>.txt) through public resolvers, with a wildcard filter of
# its own (wildcards.py), not any compared tool's:
#   1. resolve every pooled name (1.1.1.1, 1.0.0.1): A, AAAA, CNAME
#   2. two made-up names under each parent zone seen (8.8.8.8, 8.8.4.4); a
#      name whose every answer is among its zone's made-up answers is left out
#   3. what is left resolves again through other resolvers (8.8.8.8, 8.8.4.4,
#      9.9.9.9): OUT/verified/<domain>.jsonl
# dnsx on PATH.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: verify-names.sh OUT DOMAINS}
domains=${2:?}
mkdir -p "$out/verified" "$out/pass1"
resolve() { # IN OUT RESOLVERS
  timeout 2400 dnsx -l "$1" -r "$3" -rl 300 -t 100 -retry 3 -a -aaaa -cname -resp -silent -json -o "$2" > /dev/null 2>> "$out/verify.err"
}
while read -r d; do
  case $d in '' | '#'*) continue ;; esac
  pool=$out/pool/$d.txt
  failed="$out/verified/$d.jsonl.failed"
  rm -f -- "$failed"
  : > "$out/verified/$d.jsonl"
  [ -s "$pool" ] || continue
  p=$out/pass1/$d
  resolve "$pool" "$p.jsonl" 1.1.1.1,1.0.0.1 || echo "$?" >> "$failed"
  python3 -I "$here/wildcards.py" probes "$p.jsonl" "$d" > "$p.probes" || echo "$?" >> "$failed"
  : > "$p.wild.jsonl"
  if [ -s "$p.probes" ]; then
    resolve "$p.probes" "$p.wild.jsonl" 8.8.8.8,8.8.4.4 || echo "$?" >> "$failed"
  fi
  python3 -I "$here/wildcards.py" keep "$p.jsonl" "$p.wild.jsonl" > "$p.txt" || echo "$?" >> "$failed"
  if [ -s "$p.txt" ]; then
    resolve "$p.txt" "$out/verified/$d.jsonl" 8.8.8.8,8.8.4.4,9.9.9.9 || echo "$?" >> "$failed"
  fi
  echo "verify: $(wc -l < "$pool") pooled, $(jq -r '.host' "$p.jsonl" 2> /dev/null | sort -u | wc -l) resolved," \
    "$(grep -c . "$p.wild.jsonl") made-up names answered, $(wc -l < "$p.txt") past the wildcard filter," \
    "$(jq -r 'select((.a // []) + (.aaaa // []) + (.cname // []) | length > 0) | .host' "$out/verified/$d.jsonl" 2> /dev/null | sort -u | wc -l) confirmed"
done < "$domains"
