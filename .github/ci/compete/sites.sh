#!/bin/bash
# sites.sh URL OUT: maps one scanner-test site with each web tool in turn, the
# way its users run it, at a polite pace (about 10 requests a second, GET
# only; nuclei with its technology, exposure and panel templates only). Each
# tool runs under measure.sh into OUT/<tool>/. Tools on PATH; azhaq at $AZHAQ;
# wordlists in $WORDS; ZAP as its docker image.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
url=${1:?usage: sites.sh URL OUT}
out=${2:?}
mkdir -p "$out"
out=$(cd "$out" && pwd)
words=${WORDS:?}
azhaq=${AZHAQ:-azhaq}
host=$(python3 -I -c 'import sys; from urllib.parse import urlsplit; print(urlsplit(sys.argv[1]).hostname)' "$url")
ua="Mozilla/5.0 (compatible; recon-comparison; +https://github.com/lilsadfoqs/azhaq)"

run() { # NAME CAP_MINUTES COMMAND
  mkdir -p "$out/$1"
  "$here/measure.sh" "$out/$1" step $(($2 * 60)) "$3"
  jq -c --arg tool "$1" '{tool: $tool, exit, timed_out, seconds, peak_mb, tcp_connections}' "$out/$1/step.measure.json"
}

run katana 20 "katana -u '$url' -d 3 -jc -kf all -fs rdn -c 3 -p 3 -rl 10 -H 'User-Agent: $ua' -silent -jsonl -o crawl.jsonl"
# Endpoints for the parameter tools: what katana crawled, without queries, at most 10.
jq -r '.request.endpoint // empty' "$out/katana/crawl.jsonl" 2> /dev/null | sed 's/[?#].*//' | grep -v -E '\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf)$' |
  sort -u | head -10 > "$out/endpoints.txt"
[ -s "$out/endpoints.txt" ] || echo "$url" > "$out/endpoints.txt"
run ffuf 20 "ffuf -u '${url%/}/FUZZ' -w '$words/common.txt' -ac -mc all -fc 404 -sf -se -t 5 -rate 10 -H 'User-Agent: $ua' -s -of json -o ffuf.json > /dev/null"
run arjun 25 "arjun -i '$out/endpoints.txt' -m GET -t 2 -d 0.5 --stable --headers 'User-Agent: $ua' -oJ params.json -q"
run nuclei 15 "nuclei -u '$url' -tags tech,exposure,panel -rl 10 -c 5 -H 'User-Agent: $ua' -duc -silent -jsonl -o nuclei.jsonl"
run zap 20 "docker run --rm -u root -v '$out/zap:/zap/wrk:rw' ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t '$url' -j -m 10 -I -J zap.json > zap.log 2>&1"
run azhaq-crawl 20 "'$azhaq' crawl -u '$url' -d 3 -fs rdn -rl 10 -silent -jsonl > crawl.jsonl"
run azhaq-dirs 20 "'$azhaq' dirs -u '$url' -w '$words/common.txt' -rate 10 -json > dirs.jsonl"
run azhaq-params 25 "'$azhaq' params -i '$out/endpoints.txt' -t 2 -d 0.5 -stable -rate 10 -oJ params.json > /dev/null"
run azhaq-run 25 "'$azhaq' run -url '$url' -allow '$host' -rate 10 -max-time 20m -db ws.db > run.out 2> run.err; '$azhaq' export -db ws.db -format urls > urls.txt; '$azhaq' export -db ws.db -format jsonl > export.jsonl"
