#!/bin/bash
# estate.sh GROUP OUT DOMAIN NET DNS [MINUTES]: runs one group of tools on a
# running estate, the way their users run them on an external assessment of a
# domain and an address range with a given resolver. Each step runs under
# measure.sh into OUT/<step>/ and is read by estate_rows.py; OUT/group.json
# says when the group started. MINUTES (default 30) is azhaq's cap and the
# base of the steps' caps. Tools on PATH (install.sh); azhaq at $AZHAQ;
# wordlists in $WORDS (words.sh).
#
#   azhaq   the documented flow (parity/replay.sh): run, hunt, export
#   stack   the usual chain, step by step, with the flags experienced users
#           and the recon frameworks (reconFTW, Osmedeus, BBOT) give each tool:
#           DNS brute force (puredns, dnsx) and permutations (alterx), takeovers
#           (nuclei -tags takeover), ports
#           (naabu: the top 1000, then every port of each address that
#           answered), web probe (httpx on the usual web ports), templates
#           (nuclei, default set), services (nmap -sV -sC), crawl
#           (katana), paths (ffuf, recursive), parameters (arjun), screenshots
#           (gowitness)
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
group=${1:?usage: estate.sh GROUP OUT DOMAIN NET DNS [MINUTES]}
out=${2:?}
domain=${3:?}
net=${4:?}
dns=${5:?}
minutes=${6:-30}
mkdir -p "$out"
out=$(cd "$out" && pwd)
words=${WORDS:?WORDS names the wordlist folder}
azhaq=${AZHAQ:-azhaq}
start=$(date +%s)
printf '{"group":"%s","start":%s}\n' "$group" "$start" > "$out/group.json"

# step NAME KIND CAP_MINUTES COMMAND: one measured step; KIND tells estate_rows.py how to read it.
step() {
  local d=$out/$1
  mkdir -p "$d"
  "$here/measure.sh" "$d" step $(($3 * 60)) "$4"
  python3 -I "$here/estate_rows.py" "$d" "$2" "$start"
  jq -c --arg step "$1" '{step: $step, exit, timed_out, seconds, cpu_seconds, peak_mb, tcp_connections, udp_packets}' "$d/step.measure.json"
}

# Files later steps read, built from earlier steps' graded output.
names() { cat "$out"/names-*/graded/names.txt 2> /dev/null | sort -u; }
open_ports() { # "ADDRESS PORT" lines from the port steps
  cat "$out"/ports-*/*.jsonl 2> /dev/null | jq -r '"\(.ip // .host) \(.port)"' 2> /dev/null | sort -u
}
web_urls() { cat "$out"/web-httpx/graded/urls.txt 2> /dev/null | sort -u; }

# The usual web ports: 80 and 443 plus reconFTW's 92 uncommon ones (config/uncommon_ports_web.txt).
web_ports=80,443,81,300,591,593,832,981,1010,1311,1099,2082,2095,2096,2480,3000,3001,3002,3003,3128,3333,4243,4567,4711,4712,4993,5000,5104,5108,5280,5281,5601,5800,6543,7000,7001,7396,7474,8000,8001,8008,8014,8042,8060,8069,8080,8081,8083,8088,8090,8091,8095,8118,8123,8172,8181,8222,8243,8280,8281,8333,8337,8443,8500,8834,8880,8888,8983,9000,9001,9043,9060,9080,9090,9091,9092,9200,9443,9502,9800,9981,10000,10250,11371,12443,15672,16080,17778,18091,18092,20720,32000,55440,55672

case $group in
azhaq)
  step azhaq-run azhaq "$((minutes + 10))" "AZHAQ='$azhaq' '$here/../parity/replay.sh' '$out/azhaq-run/replay' '$domain' '$net' '$dns' '$minutes'"
  r=$out/azhaq-run/replay
  python3 -I "$here/../parity/to_leads.py" --export "$r/export.jsonl" --hunt "$r/hunt.jsonl" --out "$out/azhaq-run/graded" \
    --start "$(jq -r .start "$r/replay.json")" --end "$(jq -r .end "$r/replay.json")" > /dev/null
  cp "$r/export.jsonl" "$out/azhaq-run/graded/export.jsonl" 2> /dev/null
  ;;
stack)
  ns=$(dig +short -p "${dns##*:}" "@${dns%:*}" NS "$domain" | head -1)
  ns_addr=$(dig +short -p "${dns##*:}" "@${dns%:*}" A "$ns" | head -1)
  printf '%s\n' "${ns_addr:-${dns%:*}}" > "$out/resolvers.txt"
  printf '%s\n' "$dns" > "$out/resolver-file.txt" # for the tools whose -r takes only a file
  # Names: brute force with wildcard filtering, then permutations of what was found
  step names-puredns names 25 "puredns bruteforce '$words/dns.txt' '$domain' -r '$out/resolvers.txt' --resolvers-trusted '$out/resolvers.txt' -l 0 --wildcard-tests 30 -q -w names.raw"
  step names-dnsx names 25 "dnsx -d '$domain' -w '$words/dns.txt' -r '$dns' -auto-wildcard -a -resp -t 500 -retry 2 -silent -json -o names.jsonl"
  names > "$out/names.txt"
  step names-alterx names 15 "alterx -l '$out/names.txt' -enrich -silent | puredns resolve -r '$out/resolvers.txt' --resolvers-trusted '$out/resolvers.txt' -l 0 -q -w names.raw"
  names > "$out/names.txt"
  # Takeovers: nuclei's takeover templates on every name found, as reconFTW runs them
  step vulns-takeover nuclei 15 "nuclei -l '$out/names.txt' -tags takeover -r '$out/resolver-file.txt' -rl 500 -c 50 -ni -duc -silent -jsonl -o nuclei.jsonl"
  # Ports: the top 1000 of the range, then every port of each address that answered
  step ports-top naabu 15 "naabu -host '$net' -top-ports 1000 -rate 5000 -c 25 -retries 3 -verify -silent -json -o ports.jsonl"
  open_ports | cut -d' ' -f1 | sort -u > "$out/live-addresses.txt"
  # Web probe on every name (the usual web ports) and every open port
  { names; open_ports | tr ' ' ':'; } > "$out/web-inputs.txt"
  step web-httpx httpx 20 "httpx -l '$out/web-inputs.txt' -r '$dns' -p '$web_ports' -threads 100 -rl 500 -pa -title -tech-detect -status-code -web-server -location -ip -cname -cdn -fhr -silent -json -o web.jsonl"
  web_urls > "$out/web-urls.txt"
  # Templates on the web services and every open port: nuclei's default templates, every severity
  { web_urls; open_ports | tr ' ' ':'; } > "$out/nuclei-inputs.txt"
  step vulns-nuclei nuclei 45 "nuclei -l '$out/nuclei-inputs.txt' -r '$out/resolver-file.txt' -rl 500 -c 50 -ni -duc -silent -jsonl -o nuclei.jsonl"
  # Every other port, then services on all of them
  step ports-all naabu 30 "naabu -list '$out/live-addresses.txt' -p - -rate 5000 -c 25 -retries 3 -verify -silent -json -o ports.jsonl"
  open_ports > "$out/open.txt"
  step services-nmap nmap 40 "while read -r a; do p=\$(grep \"^\$a \" '$out/open.txt' | cut -d' ' -f2 | paste -sd,); [ -n \"\$p\" ] && nmap -sV -sC -Pn -n --open -T4 --max-retries 2 -p \"\$p\" -oX \"nmap-\$a.xml\" \"\$a\" > /dev/null; done < '$out/live-addresses.txt'"
  # Web content
  step crawl-katana urls 25 "katana -list '$out/web-urls.txt' -d 3 -jc -kf all -fs rdn -c 10 -p 10 -rl 500 -silent -jsonl -o crawl.jsonl"
  step fuzz-ffuf urls 45 "n=0; while read -r u; do n=\$((n+1)); ffuf -u \"\${u%/}/FUZZ\" -w '$words/web.txt' -ac -mc all -fc 404 -sf -se -t 100 -recursion -recursion-depth 2 -maxtime 900 -s -of json -o \"ffuf-\$n.json\" > /dev/null; done < '$out/web-urls.txt'"
  jq -r '.request.endpoint // empty' "$out"/crawl-katana/*.jsonl 2> /dev/null | sed 's/[?#].*//' | sort -u | head -500 > "$out/param-inputs.txt"
  step params-arjun urls 60 "arjun -i '$out/param-inputs.txt' -m GET -t 20 -T 15 -c 250 -oJ params.json -q"
  step shots-gowitness urls 15 "gowitness scan file -f '$out/web-urls.txt' --threads 12 --timeout 30 --write-jsonl --screenshot-path shots -q"
  ;;
*)
  echo "estate.sh: unknown group $group" >&2
  exit 2
  ;;
esac
