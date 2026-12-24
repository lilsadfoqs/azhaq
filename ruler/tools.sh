#!/bin/bash
# tools.sh URL OUT: maps one application of ours with the tools people use for
# it, set the way skilled users set them for a target they may load freely.
# Each writes the addresses it found under OUT/<tool>/. $BIN holds the tools,
# $WORDS the word lists.
set -uo pipefail
url=${1:?usage: tools.sh URL OUT}
mkdir -p "${2:?}"
out=$(cd "$2" && pwd)
run() { # NAME MINUTES COMMAND
  mkdir -p "$out/$1"
  local t0=$SECONDS
  (cd "$out/$1" && timeout -k 30 $(($2 * 60)) bash -c "$3") > "$out/$1.log" 2>&1 < /dev/null
  echo "{\"seconds\": $((SECONDS - t0)), \"exit\": $?}" > "$out/$1/took.json"
}
run katana 10 "'$BIN/katana' -u '$url' -d 5 -jc -kf all -fs fqdn -c 10 -p 10 -rl 500 -silent -o urls.txt"
run ffuf 15 "'$BIN/ffuf' -u '${url%/}/FUZZ' -w '$WORDS/web.txt' -ac -mc all -fc 404 -sf -se -t 100 -recursion -recursion-depth 2 -maxtime 840 -s -noninteractive -of json -o ffuf.json"
run ffuf-common 10 "'$BIN/ffuf' -u '${url%/}/FUZZ' -w '$WORDS/common.txt' -ac -mc all -fc 404 -t 100 -maxtime 540 -s -noninteractive -of json -o ffuf.json"
run feroxbuster 15 "'$BIN/feroxbuster' -u '$url' -w '$WORDS/web.txt' -t 100 --depth 3 --time-limit 14m --no-state --silent -o urls.txt"
run nuclei 15 "'$BIN/nuclei' -u '$url' -t http/ -tags tech,exposure,panel,config,api,files -rl 500 -c 50 -duc -silent -jsonl -omit-raw -omit-template -o nuclei.jsonl"
mkdir -p "$out/zap"
cat > "$out/zap/plan.yaml" << PLAN
env:
  contexts:
  - name: app
    urls: ["$url"]
  parameters: {failOnError: false, failOnWarning: false, progressToStdout: false}
jobs:
- type: spider
  parameters: {context: app, url: "$url", maxDuration: 8}
- type: spiderAjax
  parameters: {context: app, url: "$url", maxDuration: 5, browserId: firefox-headless}
- type: export
  parameters: {context: app, type: url, source: all, fileName: /zap/wrk/urls.txt}
PLAN
run zap 20 "docker run --rm --network host -u root -v '$out/zap:/zap/wrk:rw' ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -silent -port 17999 -autorun /zap/wrk/plan.yaml"
exit 0
