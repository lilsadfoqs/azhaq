#!/bin/bash
# holetools.sh RANGE OUT: looks for what stands open and for known holes in a
# range of ours, with the tools people use for it. $BIN holds the tools.
set -uo pipefail
range=${1:?usage: holetools.sh RANGE OUT}
mkdir -p "${2:?}"
out=$(cd "$2" && pwd)
run() { # NAME MINUTES COMMAND
  mkdir -p "$out/$1"
  local t0=$SECONDS
  (cd "$out/$1" && timeout -k 30 $(($2 * 60)) bash -c "$3") > "$out/$1.log" 2>&1 < /dev/null
  echo "{\"seconds\": $((SECONDS - t0)), \"exit\": $?}" > "$out/$1/took.json"
}
run nmap 40 "sudo nmap -sS -sV -p- -T4 --open --script vulners,http-enum,http-git,http-config-backup -oX nmap.xml '$range'"
python3 -I - "$out" << 'PY'
import sys, xml.etree.ElementTree as ET
ports, webs = [], []
for h in ET.parse(sys.argv[1] + "/nmap/nmap.xml").getroot().iter("host"):
    ip = next(a.get("addr") for a in h.iter("address") if a.get("addrtype") == "ipv4")
    for p in h.iter("port"):
        if p.find("state").get("state") == "open" and not ip.endswith(".1"):
            ports.append(ip + ":" + p.get("portid"))
            s = p.find("service")
            if s is not None and "http" in (s.get("name") or ""):
                webs.append(("https" if s.get("tunnel") == "ssl" else "http") + "://" + ports[-1])
open(sys.argv[1] + "/open.txt", "w").write("\n".join(ports) + "\n")
open(sys.argv[1] + "/webs.txt", "w").write("\n".join(webs) + "\n")
PY
run nuclei 45 "'$BIN/nuclei' -l '$out/open.txt' -t http/ -t network/ -t javascript/ -t ssl/ -etags fuzz,dos,intrusive,bruteforce -rl 1000 -c 100 -duc -silent -jsonl -omit-raw -omit-template -o nuclei.jsonl"
run nikto 30 "n=0; while read -r u; do n=\$((n + 1)); docker run --rm --network host -u root -v '$out/nikto:/out' ghcr.io/sullo/nikto:latest -h \"\$u\" -maxtime 5m -nointeractive -Format json -o \"/out/n\$n.json\" & [ \$((n % 4)) = 0 ] && wait; done < '$out/webs.txt'; wait"
exit 0
