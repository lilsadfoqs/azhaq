#!/bin/bash
# wire.sh run OUT DOMAIN NET DNS MINUTES: replay.sh, with the packets of its processes counted and the
# ledger it wrote read afterwards (wire.py compares them in the job's `wire` step).
#   begin NET DNS        a cgroup and the iptables counter chains
#   exec CMD...          CMD as this user, inside the cgroup (every child of it too)
#   end FILE NET DNS     the counters into FILE; the chains and the cgroup are removed
# The counters match the cgroup, not a user: the runner's own traffic (log upload, apt, the Go module
# proxy) is this user's too, and a dedicated user would not meet the fence's rules for this one.
# With WIRE_LEAK_TO=ADDRESS, run also sends a few requests from inside the cgroup that the ledger does not
# hold, sized from the ledger it just read (wire.py leak-size), so the check has something to fail on.
# AZHAQ names the binary (default: azhaq on the path).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cg=${WIRE_CGROUP:-azq-parity}
root=/sys/fs/cgroup
wire() { python3 -I "$here/wire.py" "$@"; }

case ${1:-} in
begin)
  net=${2:?usage: wire.sh begin NET DNS}
  dns=${3:?usage: wire.sh begin NET DNS}
  [ -r "$root/cgroup.controllers" ] || { echo "wire.sh: no cgroup v2 at $root" >&2; exit 1; }
  sudo -n mkdir -p "$root/$cg" || exit 1
  wire begin --net "$net" --dns "$dns"
  ;;
exec)
  shift
  [ "$#" -gt 0 ] || { echo "usage: wire.sh exec CMD..." >&2; exit 2; }
  # root joins the cgroup, then becomes this user again; sudo's own process stays outside it.
  # The runner's sudo refuses -E, so the environment goes through a file this user sources.
  envf=$(mktemp)
  export -p > "$envf"
  exec sudo -n bash -c '
    echo $$ > "/sys/fs/cgroup/$1/cgroup.procs" || exit 125
    envf=$2 uid=$3 gid=$4
    shift 4
    exec setpriv --reuid "$uid" --regid "$gid" --init-groups bash -c ". \"\$0\"; rm -f \"\$0\"; exec \"\$@\"" "$envf" "$@"
  ' wire "$cg" "$envf" "$(id -u)" "$(id -g)" "$@"
  ;;
end)
  out=${2:?usage: wire.sh end FILE NET DNS}
  net=${3:?usage: wire.sh end FILE NET DNS}
  dns=${4:?usage: wire.sh end FILE NET DNS}
  wire end --net "$net" --dns "$dns" --out "$out"
  rc=$?
  sudo -n rmdir "$root/$cg" 2>/dev/null
  exit $rc
  ;;
run)
  out=${2:?usage: wire.sh run OUT DOMAIN NET DNS MINUTES}
  domain=${3:?usage: wire.sh run OUT DOMAIN NET DNS MINUTES}
  net=${4:?usage: wire.sh run OUT DOMAIN NET DNS MINUTES}
  dns=${5:?usage: wire.sh run OUT DOMAIN NET DNS MINUTES}
  minutes=${6:?usage: wire.sh run OUT DOMAIN NET DNS MINUTES}
  azhaq=${AZHAQ:-azhaq}
  mkdir -p "$out/wire"
  out=$(cd "$out" && pwd)
  "$0" begin "$net" "$dns" || exit 1
  rc=0
  "$0" exec "$here/replay.sh" "$out" "$domain" "$net" "$dns" "$minutes" || rc=$?
  # Read before anything else writes to the workspace (the pair step runs azhaq again into it).
  ledger=$out/work/workspace.db.ledger.jsonl
  "$azhaq" ledger -csv "$ledger" > "$out/wire/ledger.csv" 2> "$out/wire/ledger.err"
  "$azhaq" ledger -verify "$ledger" > "$out/wire/verify.txt" 2>&1
  echo "wire: ledger -verify exit $?"
  if [ -n "${WIRE_LEAK_TO:-}" ]; then
    n=$(wire leak-size --ledger "$out/wire/ledger.csv" --net "$net" --dns "$dns") || n=10
    "$0" exec curl -s -o /dev/null --max-time 300 "http://$WIRE_LEAK_TO/leak-[1-$n]"
    echo "wire: ledger-leak=1: $n requests sent from the run's cgroup that the ledger does not hold"
  fi
  "$0" end "$out/wire/counters.json" "$net" "$dns" || exit 1
  exit $rc
  ;;
*)
  echo "usage: wire.sh run|begin|exec|end ..." >&2
  exit 2
  ;;
esac
