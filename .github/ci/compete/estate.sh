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
#   stack   the usual chain, step by step: DNS brute force (dnsx, puredns) and
#           permutations (alterx), ports (naabu, top 1000 then every port of
#           each address that answered), web probe (httpx), templates (nuclei),
#           services (nmap -sV -sC, UDP top 100), crawl (katana), paths (ffuf),
#           parameters (arjun), screenshots (gowitness)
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
  # Names
  step names-dnsx names 20 "dnsx -d '$domain' -w '$words/dns.txt' -r '$dns' -wd '$domain' -silent -json -o names.jsonl"
  step names-puredns names 20 "puredns bruteforce '$words/dns.txt' '$domain' -r '$out/resolvers.txt' --resolvers-trusted '$out/resolvers.txt' -q -w names.raw"
  names > "$out/names.txt"
  step names-alterx names 15 "alterx -l '$out/names.txt' -silent | dnsx -r '$dns' -silent -json -o names-alterx.jsonl"
  names > "$out/names.txt"
  # Ports: the top 1000 of the range, then every port of each address that answered
  step ports-top naabu 15 "naabu -host '$net' -top-ports 1000 -s c -rate 2000 -silent -json -o ports.jsonl"
  open_ports | cut -d' ' -f1 | sort -u > "$out/live-addresses.txt"
  # Web probe on every name and every open port
  { names; open_ports | tr ' ' ':'; } > "$out/web-inputs.txt"
  step web-httpx httpx 15 "httpx -l '$out/web-inputs.txt' -r '$dns' -sc -title -td -server -fr -silent -json -o web.jsonl"
  web_urls > "$out/web-urls.txt"
  # Templates on the web services and every open port
  { web_urls; open_ports | tr ' ' ':'; } > "$out/nuclei-inputs.txt"
  step vulns-nuclei nuclei 45 "nuclei -l '$out/nuclei-inputs.txt' -r '$dns' -silent -jsonl -duc -o nuclei.jsonl"
  # Services and every other port
  step ports-all naabu 30 "naabu -list '$out/live-addresses.txt' -p - -s c -rate 2000 -silent -json -o ports.jsonl"
  open_ports > "$out/open.txt"
  step services-nmap nmap 40 "while read -r a; do p=\$(grep \"^\$a \" '$out/open.txt' | cut -d' ' -f2 | paste -sd,); [ -n \"\$p\" ] && nmap -sV -sC -Pn -n -p \"\$p\" -oX \"nmap-\$a.xml\" \"\$a\" > /dev/null; done < '$out/live-addresses.txt'"
  step services-udp nmap 20 "sudo \$(command -v nmap) -sU --top-ports 100 -sV --version-intensity 0 -Pn -n -iL '$out/live-addresses.txt' -oX nmap-udp.xml > /dev/null"
  # Web content
  step crawl-katana urls 25 "katana -list '$out/web-urls.txt' -d 3 -jc -kf all -silent -jsonl -o crawl.jsonl"
  step fuzz-ffuf urls 40 "n=0; while read -r u; do n=\$((n+1)); ffuf -u \"\${u%/}/FUZZ\" -w '$words/web.txt' -ac -t 40 -s -of json -o \"ffuf-\$n.json\" > /dev/null; done < '$out/web-urls.txt'"
  jq -r '.request.endpoint // empty' "$out"/crawl-katana/*.jsonl 2> /dev/null | grep -v '?' | sort -u | head -200 > "$out/param-inputs.txt"
  step params-arjun urls 25 "arjun -i '$out/param-inputs.txt' -oJ params.json -t 5 -q"
  step shots-gowitness urls 15 "gowitness scan file -f '$out/web-urls.txt' --write-jsonl --screenshot-path shots -q"
  ;;
*)
  echo "estate.sh: unknown group $group" >&2
  exit 2
  ;;
esac
