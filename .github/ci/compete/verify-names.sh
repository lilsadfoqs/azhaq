#!/bin/bash
# verify-names.sh OUT DOMAINS: confirms the pooled names of each domain
# (OUT/pool/<domain>.txt) with two independent dnsx passes through public
# resolvers: the first leaves out wildcard answers (-wd), the second, through
# other resolvers, must answer A, AAAA or CNAME as well. Writes
# OUT/verified/<domain>.jsonl (the second pass). dnsx on PATH.
set -uo pipefail
out=${1:?usage: verify-names.sh OUT DOMAINS}
domains=${2:?}
mkdir -p "$out/verified" "$out/pass1"
while read -r d; do
  case $d in '' | '#'*) continue ;; esac
  pool=$out/pool/$d.txt
  : > "$out/verified/$d.jsonl"
  [ -s "$pool" ] || continue
  timeout 1800 dnsx -l "$pool" -wd "$d" -r 1.1.1.1,1.0.0.1 -rl 300 -retry 3 -silent -json \
    -o "$out/pass1/$d.jsonl" > /dev/null 2>> "$out/verify.err"
  jq -r '.host // empty' "$out/pass1/$d.jsonl" 2> /dev/null | sort -u > "$out/pass1/$d.txt"
  [ -s "$out/pass1/$d.txt" ] || continue
  timeout 1800 dnsx -l "$out/pass1/$d.txt" -r 8.8.8.8,8.8.4.4,9.9.9.9 -rl 300 -retry 3 -a -aaaa -cname -silent -json \
    -o "$out/verified/$d.jsonl" > /dev/null 2>> "$out/verify.err"
  echo "verify: $(wc -l < "$pool") pooled, $(wc -l < "$out/pass1/$d.txt") past the wildcard pass, $(wc -l < "$out/verified/$d.jsonl") confirmed"
done < "$domains"
