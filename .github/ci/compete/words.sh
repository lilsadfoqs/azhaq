#!/bin/bash
# words.sh DIR: the wordlists the head-to-head gives every tool, from SecLists
# (MIT) at the commit the bench pins, checked against their sha256:
#   dns.txt  subdomains-top1million-110000.txt (110,000 labels)
#   web.txt  raft-medium-directories.txt (29,999 paths)
#   common.txt  common.txt (4,750 paths; the polite list for shared test sites)
set -euo pipefail
dir=${1:?usage: words.sh DIR}
mkdir -p "$dir"
base=https://raw.githubusercontent.com/danielmiessler/SecLists/61060549893d61b428d2184bb719abf23b4b3f13
get() { # NAME PATH SHA
  curl -fsSL --retry 3 -o "$dir/$1" "$base/$2"
  [ "$(sha256sum "$dir/$1" | cut -d' ' -f1)" = "$3" ] || { echo "words.sh: $2: checksum mismatch" >&2; exit 1; }
}
get dns.txt Discovery/DNS/subdomains-top1million-110000.txt 7b8359732bdee838ecdb9ef2cd3bb9a792347dab0457fd9b33a9b152d8dc238d
get web.txt Discovery/Web-Content/raft-medium-directories.txt a9626959f818d9e198259665c5a88053b7b061c538f46da215d172bcba305fe9
get common.txt Discovery/Web-Content/common.txt 74400ab9b9948c411afdf68adf5e49079801450068350cd801d0aa8fe7588d5a
