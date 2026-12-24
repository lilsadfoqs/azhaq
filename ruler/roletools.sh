#!/bin/bash
# roletools.sh APP URL OUT: reads an application of ours as somebody who signed
# in, with the tools people use before they replay the requests as another. Each
# starts with a session of its own. $BIN holds the tools, $WORDS the word lists.
set -uo pipefail
app=${1:?usage: roletools.sh APP URL OUT} url=${2:?}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${3:?}"
out=$(cd "$3" && pwd)
ends='(?i)(log|sign)[_-]?(out|off)|delete|remove|destroy|disable|revoke|reset'
run() { # TOOL WHO MINUTES COMMAND...: "$@" with the headers of WHO at the end
  local dir="$out/$1.$2" who=$2 most=$3 t0
  mkdir -p "$dir"
  shift 3
  python3 -I "$here/roles.py" sign "$app" "$out/roles.json"
  mapfile -t as < <(python3 -I "$here/roles.py" args "$out/roles.json" tool "$who")
  t0=$SECONDS
  (cd "$dir" && timeout -k 30 $((most * 60)) "$@" "${as[@]}") > "$dir.log" 2>&1 < /dev/null
  echo "{\"seconds\": $((SECONDS - t0))}" > "$dir/took.json"
}
for who in high low; do
  run katana $who 10 "$BIN/katana" -u "$url" -d 5 -jc -kf all -fs fqdn -cos "$ends" -c 10 -p 10 -rl 500 -silent -jsonl -or -ob -o katana.jsonl
  run browser $who 10 "$BIN/katana" -u "$url" -d 4 -hl -sc -nos -xhr -jc -fs fqdn -cos "$ends" -c 5 -ct 8m -silent -jsonl -or -ob -o katana.jsonl
done
run ffuf high 10 "$BIN/ffuf" -u "${url}FUZZ" -w "$WORDS/common.txt" -ac -mc all -fc 404 -t 50 -maxtime 540 -s -noninteractive -of json -o ffuf.json
zap() { # the headers come as -H 'Name: value'
  local rules=""
  while [ $# -gt 1 ]; do
    rules+="  - {description: \"${2%%: *}\", matchType: req_header, matchString: \"${2%%: *}\", matchRegex: false, replacementString: \"${2#*: }\"}"$'\n'
    shift 2
  done
  cat > plan.yaml << PLAN
env:
  contexts:
  - name: app
    urls: ["$url"]
    excludePaths: ["(?i).*(logout|log_out|signout|sign_out|logoff|delete|remove|destroy|disable|revoke|reset).*"]
  parameters: {failOnError: false, failOnWarning: false, progressToStdout: true}
jobs:
- type: replacer
  parameters: {deleteAllRules: true}
  rules:
$rules
- type: spider
  parameters: {context: app, url: "$url", maxDuration: 6, postForm: false}
- type: spiderAjax
  parameters: {context: app, url: "$url", maxDuration: 6, browserId: firefox-headless}
- type: export
  parameters: {context: app, type: url, source: all, fileName: /zap/wrk/urls.txt}
PLAN
  docker run --rm --name zap --network host -u root -v "$PWD:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -silent -port 17999 -autorun /zap/wrk/plan.yaml
}
export -f zap
export url
run zap high 18 bash -c 'zap "$@"' zap
python3 -I "$here/roles.py" sign "$app" "$out/roles.json"
exit 0
