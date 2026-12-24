#!/bin/bash
# sites.sh URL OUT: maps one scanner-test site with each web tool in turn, the
# way its users run it, at a polite pace (about 10 requests a second, GET
# only; nuclei with those of its technology, exposure and panel templates that
# only read). Each tool runs under measure.sh into OUT/<tool>/. Tools on PATH;
# azhaq at $AZHAQ; wordlists in $WORDS; ZAP as its docker image.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
url=${1:?usage: sites.sh URL OUT}
out=${2:?}
mkdir -p "$out"
out=$(cd "$out" && pwd)
words=${WORDS:?}
azhaq=${AZHAQ:-azhaq}
host=$(python3 -I -c 'import sys; from urllib.parse import urlsplit; print(urlsplit(sys.argv[1]).hostname)' "$url")
# Each site's permission covers its own host and port only (pentest-ground.com: its listed app ports;
# its subdomains and other ports are not the site): every tool is held to that origin.
port=$(python3 -I -c 'import sys; from urllib.parse import urlsplit; u = urlsplit(sys.argv[1]); print(u.port or (443 if u.scheme == "https" else 80))' "$url")
ua="Mozilla/5.0 (compatible; recon-comparison; +https://github.com/lilsadfoqs/azhaq)"

run() { # NAME CAP_MINUTES COMMAND
  mkdir -p "$out/$1"
  "$here/measure.sh" "$out/$1" step $(($2 * 60)) "$3"
  jq -c --arg tool "$1" '{tool: $tool, exit, timed_out, seconds, peak_mb, tcp_connections}' "$out/$1/step.measure.json"
}

run katana 20 "katana -u '$url' -d 3 -jc -kf all -fs fqdn -c 3 -p 3 -rl 10 -H 'User-Agent: $ua' -silent -jsonl -o crawl.jsonl"
# Endpoints for the parameter tools: what katana crawled, without queries, at most 10.
jq -r '.request.endpoint // empty' "$out/katana/crawl.jsonl" 2> /dev/null | sed 's/[?#].*//' | grep -v -E '\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf)$' |
  sort -u | head -10 > "$out/endpoints.txt"
[ -s "$out/endpoints.txt" ] || echo "$url" > "$out/endpoints.txt"
run ffuf 20 "ffuf -u '${url%/}/FUZZ' -w '$words/common.txt' -ac -mc all -fc 404 -sf -se -t 5 -rate 10 -H 'User-Agent: $ua' -s -of json -o ffuf.json > /dev/null"
run arjun 25 "arjun -i '$out/endpoints.txt' -m GET -t 2 -d 0.5 --headers 'User-Agent: $ua' -oJ params.json -q"
# nuclei: its technology, exposure and panel templates that only GET (get_templates.py)
python3 -I "$here/get_templates.py" "$HOME/nuclei-templates" tech,exposure,panel > "$out/nuclei-templates.txt"
run nuclei 15 "nuclei -u '$url' -t '$out/nuclei-templates.txt' -rl 10 -c 5 -H 'User-Agent: $ua' -duc -silent -jsonl -o nuclei.jsonl"
# ZAP through an automation plan, not zap-baseline.py: the baseline's spider posts forms by default
# and has no pace, and its browser spiders click and submit. Here: the traditional spider only, no
# form processed (so none posted), 10 minutes; then the alerts its passive rules raised and the URLs
# it requested. The pace is the Network add-on's rate limit (a rule for every host, 10 a second, one
# shared bucket), set in zap.properties: the spider's own requestWaitTime is deprecated and does
# nothing. -silent: no update check or other unsolicited request. The context is the site's origin
# (ZAP adds "ORIGIN.*" as its include regex), so its scope is this host and port.
origin=$(python3 -I -c 'import sys; from urllib.parse import urlsplit; u = urlsplit(sys.argv[1]); print("%s://%s/" % (u.scheme, u.netloc))' "$url")
mkdir -p "$out/zap"
cat > "$out/zap/zap.properties" << 'PROPS'
network.ratelimit.rules.rule(0).description=site
network.ratelimit.rules.rule(0).enabled=true
network.ratelimit.rules.rule(0).matchStr=.*
network.ratelimit.rules.rule(0).regex=true
network.ratelimit.rules.rule(0).reqsPerSec=10
network.ratelimit.rules.rule(0).groupBy=RULE
PROPS
# The export is every URL ZAP requested in the context (type url, source all): the site tree can only
# be exported as YAML. That file is urls.txt, one URL a line, which sites_pool.py reads with zap.json.
# One spider thread, and the same requests as HAR (each with its start time), so that the pace the
# rate limit kept can be read afterwards: one thread also bounds it if the limit were not applied.
cat > "$out/zap/plan.yaml" << PLAN
env:
  contexts:
  - name: site
    urls: ["$origin"]
  parameters: {failOnError: false, failOnWarning: false, progressToStdout: false}
jobs:
- type: spider
  parameters: {context: site, url: "$url", maxDuration: 10, threadCount: 1, postForm: false, processForm: false, userAgent: "$ua"}
- type: passiveScan-wait
  parameters: {maxDuration: 5}
- type: report
  parameters: {template: traditional-json, reportDir: /zap/wrk/, reportFile: zap.json}
- type: export
  parameters: {context: site, type: url, source: all, fileName: /zap/wrk/urls.txt}
- type: export
  parameters: {context: site, type: har, source: all, fileName: /zap/wrk/requests.har}
PLAN
# To check the plan without a request: the same command with -autocheck /zap/wrk/plan.yaml in place of -autorun.
# measure.sh sees the docker command, not the container: ZAP's own peak memory is read inside it.
run zap 20 "docker run --rm --network host -u root -v '$out/zap:/zap/wrk:rw' ghcr.io/zaproxy/zaproxy:stable sh -c 'zap.sh -cmd -silent -configfile /zap/wrk/zap.properties -autorun /zap/wrk/plan.yaml; rc=\$?; cat /sys/fs/cgroup/memory.peak > /zap/wrk/memory.peak; exit \$rc' > zap.log 2>&1"
python3 -I "$here/container_peak.py" "$out/zap"
run azhaq-crawl 20 "'$azhaq' crawl -u '$url' -d 3 -fs fqdn -rl 10 -silent -jsonl > crawl.jsonl"
run azhaq-dirs 20 "'$azhaq' dirs -u '$url' -w '$words/common.txt' -rate 10 -json > dirs.jsonl"
run azhaq-params 25 "'$azhaq' params -i '$out/endpoints.txt' -t 2 -d 0.5 -rate 10 -oJ params.json > /dev/null"
run azhaq-run 25 "'$azhaq' run -url '$url' -allow '=$host:$port' -rate 10 -max-time 20m -db ws.db > run.out 2> run.err; '$azhaq' export -db ws.db -format urls > urls.txt; '$azhaq' export -db ws.db -format jsonl > export.jsonl"
