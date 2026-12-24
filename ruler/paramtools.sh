#!/bin/bash
# paramtools.sh URL PAGES OUT: looks for the names each page listens to with the
# tools people use for it. $BIN holds the tools, $WORDS the word lists.
set -uo pipefail
url=${1:?usage: paramtools.sh URL PAGES OUT}
mkdir -p "${3:?}"
pages=$(realpath "$2")
out=$(cd "$3" && pwd)
run() { # NAME MINUTES COMMAND
  mkdir -p "$out/$1"
  local t0=$SECONDS
  (cd "$out/$1" && timeout -k 30 $(($2 * 60)) bash -c "$3") > "$out/$1.log" 2>&1 < /dev/null
  echo "{\"seconds\": $((SECONDS - t0)), \"exit\": $?}" > "$out/$1/took.json"
}
run katana 10 "'$BIN/katana' -u '$url' -d 5 -jc -kf all -fx -fs fqdn -c 10 -p 10 -rl 500 -silent -jsonl -o katana.jsonl"
mkdir -p "$out/zap"
cat > "$out/zap/plan.yaml" << PLAN
env:
  contexts:
  - name: app
    urls: ["$url"]
  parameters: {failOnError: false, failOnWarning: false, progressToStdout: false}
jobs:
- type: spider
  parameters: {context: app, url: "$url", maxDuration: 5}
- type: export
  parameters: {context: app, type: url, source: all, fileName: /zap/wrk/urls.txt}
PLAN
run zap 10 "docker run --rm --network host -u root -v '$out/zap:/zap/wrk:rw' ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -silent -port 17999 -autorun /zap/wrk/plan.yaml"
for m in GET POST; do
  # A page that stops arjun would end the whole list, so each has its own run.
  run "arjun-$m" 15 "n=0; while read -r u; do n=\$((n + 1)); timeout 180 arjun -u \"\$u\" -m $m -t 10 -oJ \"p\$n.json\"; done < '$pages'"
  run "x8-$m" 15 "'$BIN/x8' -u '$pages' -X $m -w '$WORDS/params.txt' -W 4 -c 10 --disable-progress-bar -O json -o x8.json"
done
exit 0
