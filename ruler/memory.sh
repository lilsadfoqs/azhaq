#!/bin/bash
# memory.sh: who holds the memory of this machine, in MB. Names nothing. Stops
# azhaq before the machine runs out, so that the run ends with what it has.
free=$(free -m | awk 'NR == 2 {print $7}')
echo "MB: free $free, azhaq $(ps -C azhaq -o rss= | awk '{s += $1} END {print int(s / 1024)}'), targets $(
  docker stats --no-stream --format '{{.MemUsage}}' | awk '{u = $1; n = u + 0; if (u ~ /GiB/) n *= 1024; if (u ~ /KiB/) n /= 1024; if (u ~ /[0-9]B/) n = 0; s += n; if (n > m) m = n} END {print int(s) ", the largest " int(m)}')"
if [ "$free" -lt 1200 ]; then
  echo "::warning title=ruler::azhaq was stopped, the machine ran out of memory"
  pkill -INT -x azhaq
fi
