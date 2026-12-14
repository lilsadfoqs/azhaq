#!/bin/bash
# passive.sh TOOL DOMAINS OUT [MINUTES]: runs one passive tool, as its users
# run it, on each domain of the file DOMAINS (third-party sources only: no
# request reaches the domain's own hosts), each run under measure.sh with a
# cap of MINUTES (default 15). Writes OUT/<domain>.raw (the tool's own output)
# and OUT/<domain>.measure.json. Tools on PATH (install.sh); azhaq at $AZHAQ.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tool=${1:?usage: passive.sh TOOL DOMAINS OUT [MINUTES]}
domains=${2:?}
out=${3:?}
minutes=${4:-15}
mkdir -p "$out"
out=$(cd "$out" && pwd)
azhaq=${AZHAQ:-azhaq}

command_for() { # DOMAIN RAW: the command line for one domain
  local d=$1 raw=$2
  case $tool in
  # Names. subfinder's names go through dnsx, as its users confirm them: one measured unit, and
  # pipefail so that a failed subfinder is a failed run.
  subfinder) echo "set -o pipefail; subfinder -d $d -all -silent | dnsx -silent -duc -a -aaaa -cname -resp -json -o $raw" ;;
  assetfinder) echo "assetfinder --subs-only $d > $raw" ;;
  # amass: -timeout is minutes without progress, not a deadline, and its engine outlives the command
  # in a process group of its own (a later run would reuse it): a deadline of its own, then the
  # engine stopped, then the names listed. The pattern is '[a]mass engine' so that it does not match
  # this command line itself (measure.sh and its shell carry it).
  # No -dir: it moves enum's config lookup to that (empty) folder, so enum sent the engine a config
  # without transformations and the engine ran no source after the root (config/config.go
  # AcquireConfig, engine/registry/pipelines.go handlerTask). The default config in ~/.config/amass
  # (written by amass itself on first use; keyless sources are on, keyed ones need datasources.yaml)
  # is passed with -config so that a missing one is an error. No -silent: it hides enum's errors.
  # The engine's own log and the session log are in that folder; they are moved, with the configs,
  # to OUT/amass-DOMAIN/ after each run: that is the evidence if the names are few again.
  amass) local cfg=${XDG_CONFIG_HOME:-$HOME/.config}/amass keep=$out/amass-$d
    echo "mkdir -p $keep; pgrep -af '[a]mass engine' > $keep/engine-before.txt; timeout -s INT $(((minutes - 1) * 60)) amass enum -d $d -config $cfg/config.yaml -nocolor; pkill -f '[a]mass engine'; sleep 2; mv -f $cfg/amass_engine_*.log $cfg/session-*.log $keep/ 2> /dev/null; cp $cfg/*.yaml $keep/ 2> /dev/null; ls -lR $cfg > $keep/config-dir.txt 2>&1; amass subs -names -d $d -nocolor > $raw" ;;
  # bbot has no deadline of its own; on SIGINT it stops cleanly, and its JSON is written as it goes.
  bbot) echo "timeout -s INT $(((minutes - 1) * 60)) bbot -t $d -p subdomain-enum -rf passive -y --silent -om json -o $out/bbot -n $d; cp $out/bbot/$d/output.json $raw" ;;
  azhaq-subs) echo "$azhaq subs -d $d -live -json -silent -o $raw" ;;
  # Archived URLs
  gau) echo "gau --subs --threads 5 --o $raw $d" ;;
  waybackurls) echo "echo $d | waybackurls > $raw" ;;
  azhaq-urls) echo "$azhaq urls -d $d -subs -silent -o $raw" ;;
  *) return 1 ;;
  esac
}

command_for example.com /dev/null > /dev/null || { echo "passive.sh: unknown tool $tool" >&2; exit 2; }
[ "$tool" != subfinder ] || command -v dnsx > /dev/null || { echo "passive.sh: subfinder needs dnsx on PATH" >&2; exit 2; }
while read -r d; do
  case $d in '' | '#'*) continue ;; esac
  raw=$out/$d.raw
  : > "$raw"
  "$here/measure.sh" "$out" "$d" $((minutes * 60)) "$(command_for "$d" "$raw")"
  jq -c --arg tool "$tool" --arg domain "$d" --argjson lines "$(wc -l < "$raw")" \
    '{tool: $tool, domain: $domain, exit, timed_out, seconds, peak_mb, raw_lines: $lines}' "$out/$d.measure.json" | tee -a "$out/runs.jsonl"
done < "$domains"
jq -s -r --arg tool "$tool" '"\(length) domains, \(map(select(.exit != 0 or .timed_out)) | length) failed (exits \(map(.exit | tostring) | unique | join(","))), \(map(.raw_lines) | add // 0) output lines, \(map(.seconds) | add // 0 | floor) s, max \(map(.peak_mb) | max // 0) MB"' \
  "$out/runs.jsonl" | "$here/notice.sh" "passive $tool"
