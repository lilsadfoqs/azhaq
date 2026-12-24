#!/bin/bash
# hosttools.sh RANGE OUT: finds machines, ports and versions in a range of ours
# with the tools people use for it, set the way skilled users set them for a
# range they may load freely. Each writes under OUT/<tool>/. $BIN holds the tools.
set -uo pipefail
range=${1:?usage: hosttools.sh RANGE OUT}
mkdir -p "${2:?}"
out=$(cd "$2" && pwd)
run() { # NAME MINUTES COMMAND
  mkdir -p "$out/$1"
  local t0=$SECONDS
  (cd "$out/$1" && timeout -k 30 $(($2 * 60)) bash -c "$3") > "$out/$1.log" 2>&1 < /dev/null
  echo "{\"seconds\": $((SECONDS - t0)), \"exit\": $?}" > "$out/$1/took.json"
}
run nmap 40 "sudo nmap -sS -sV -sC -p- -T4 --open -oX nmap.xml '$range'"
run naabu 15 "'$BIN/naabu' -host '$range' -p - -rate 10000 -c 100 -duc -silent -json -o naabu.jsonl; jq -r '\"\\(.ip):\\(.port)\"' naabu.jsonl > '$out/open.txt'"
run httpx 10 "'$BIN/httpx' -l '$out/open.txt' -td -sc -title -server -fr -duc -silent -json -o httpx.jsonl"
run nuclei 20 "'$BIN/nuclei' -l '$out/open.txt' -t http/technologies -t http/exposed-panels -t network/detection -t javascript/detection -rl 1000 -c 50 -duc -silent -jsonl -omit-raw -omit-template -o nuclei.jsonl"
exit 0
