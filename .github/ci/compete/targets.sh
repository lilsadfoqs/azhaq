#!/bin/bash
# targets.sh DEST...: counts what is sent to each DEST (an address, a CIDR, or
# ADDRESS:PORT for one UDP/TCP port such as a resolver) in the COMPETE chain,
# which measure.sh zeroes and reads around each command: new TCP connections
# (comment syn), UDP packets (udp) and all bytes (all). Counting rules only:
# nothing is accepted or dropped here.
set -euo pipefail
sudo iptables -N COMPETE 2> /dev/null || true
sudo iptables -C OUTPUT -j COMPETE 2> /dev/null || sudo iptables -I OUTPUT 1 -j COMPETE
for dest in "$@"; do
  port=()
  case $dest in
  *:*)
    port=(--dport "${dest##*:}")
    dest=${dest%:*}
    ;;
  esac
  sudo iptables -A COMPETE -d "$dest" -p tcp "${port[@]}" --syn -m comment --comment syn
  sudo iptables -A COMPETE -d "$dest" -p udp "${port[@]}" -m comment --comment udp
  if [ ${#port[@]} -eq 0 ]; then
    sudo iptables -A COMPETE -d "$dest" -m comment --comment all
  else
    sudo iptables -A COMPETE -d "$dest" -p tcp "${port[@]}" -m comment --comment all
    sudo iptables -A COMPETE -d "$dest" -p udp "${port[@]}" -m comment --comment all
  fi
done
