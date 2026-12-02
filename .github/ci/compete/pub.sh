#!/bin/bash
# pub.sh DEST FILE...: publish.sh, with every file over 90 MB cut into parts
# FILE.00, FILE.01, ... (GitHub refuses a file over 100 MB); cat them back in
# order before decrypting.
set -euo pipefail
dest=${1:?usage: pub.sh DEST FILE...}
shift
files=()
for f in "$@"; do
  if [ "$(stat -c %s "$f")" -gt $((90 * 1024 * 1024)) ]; then
    split -b 90M -d "$f" "$f."
    rm -f "$f"
    files+=("$f".[0-9][0-9])
  else
    files+=("$f")
  fi
done
exec "$(dirname "$0")/../publish.sh" "$dest" "${files[@]}"
