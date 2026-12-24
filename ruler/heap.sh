#!/bin/bash
# heap.sh: which functions held the memory when it passed 1, 2, 4 ... GB
# (AZHAQ_HEAP=heap). Names functions of the program and nothing of the target.
for f in $(ls heap.* 2> /dev/null | sort -t. -k2 -n); do
  echo "== $f GB"
  go tool pprof -sample_index=inuse_space -top -cum -nodecount=45 "$f" 2> /dev/null | tail -n +5
done
exit 0
