#!/bin/bash
# measure.sh OUT NAME SECONDS COMMAND: runs COMMAND (one shell string, run by
# bash in OUT) with a time cap, in a cgroup of its own, and writes
# OUT/NAME.measure.json: exit code, whether the cap stopped it, wall seconds,
# CPU seconds and peak memory of the whole process tree, and what the COMPETE
# iptables chain counted while it ran (targets.sh adds the rules): new TCP
# connections, UDP packets and bytes sent to the target. Stdout and stderr go
# to OUT/NAME.out and OUT/NAME.err. Runs one at a time: the counters are
# zeroed before each command.
set -uo pipefail
out=${1:?usage: measure.sh OUT NAME SECONDS COMMAND}
name=${2:?}
cap=${3:?}
cmd=${4:?}
mkdir -p "$out"
out=$(cd "$out" && pwd)
root=/sys/fs/cgroup/compete
cg=$root/$name-$$
if [ ! -d "$root" ]; then
  sudo mkdir -p "$root"
  echo "+memory +cpu" | sudo tee "$root/cgroup.subtree_control" > /dev/null 2>&1 || true
fi
sudo mkdir -p "$cg"
sudo iptables -Z COMPETE 2> /dev/null || true
start=$(date +%s.%N)
# The child moves itself into the cgroup, then execs the capped command, so
# everything it starts is counted there.
bash -c 'echo $$ | sudo tee "$1/cgroup.procs" > /dev/null; cd "$2" && exec timeout -k 30 "$3" bash -c "$4"' \
  _ "$cg" "$out" "$cap" "$cmd" > "$out/$name.out" 2> "$out/$name.err" < /dev/null
rc=$?
end=$(date +%s.%N)
peak=$(cat "$cg/memory.peak" 2> /dev/null || echo 0)
cpu=$(awk '$1 == "usage_usec" { print $2 }' "$cg/cpu.stat" 2> /dev/null || echo 0)
# Rules carry a comment naming what they count (targets.sh); -S -v prints
# "... --comment syn -c PACKETS BYTES".
counters=$(sudo iptables -S COMPETE -v 2> /dev/null | awk '
  { kind = ""; for (i = 1; i < NF; i++) { if ($i == "--comment") kind = $(i + 1); if ($i == "-c") { p = $(i + 1); b = $(i + 2) } } }
  kind == "syn" { syn += p } kind == "udp" { udp += p } kind == "all" { bytes += b }
  END { printf "%d %d %d", syn, udp, bytes }')
read -r syn udp bytes <<< "${counters:-0 0 0}"
sudo rmdir "$cg" 2> /dev/null || true
timed_out=false
[ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] && timed_out=true
python3 -I -c '
import json, sys
a = sys.argv
print(json.dumps({"name": a[1], "exit": int(a[2]), "timed_out": a[3] == "true", "cap_seconds": int(a[4]),
                  "start": round(float(a[5]), 1), "end": round(float(a[6]), 1), "seconds": round(float(a[6]) - float(a[5]), 1), "cpu_seconds": round(int(a[7] or 0) / 1e6, 1),
                  "peak_mb": round(int(a[8] or 0) / 1048576, 1), "tcp_connections": int(a[9]),
                  "udp_packets": int(a[10]), "bytes_sent": int(a[11])}))
' "$name" "$rc" "$timed_out" "$cap" "$start" "$end" "${cpu:-0}" "${peak:-0}" "${syn:-0}" "${udp:-0}" "${bytes:-0}" > "$out/$name.measure.json"
exit 0
