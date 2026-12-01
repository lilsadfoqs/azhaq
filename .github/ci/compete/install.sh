#!/bin/bash
# install.sh DIR TOOL...: installs the named tools into DIR from their pinned
# rows: tools.tsv, else the usual stack's pins in ../control/stack.tsv.
# Release assets are checked against their sha256 before anything is unpacked.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: install.sh DIR TOOL...}
shift
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

row() { # prints "version kind source sha" of TOOL: tools.tsv first (newer pins), then stack.tsv
  awk -F'\t' -v t="$1" '$1 !~ /^#/ && $1 == t { print $2, $3, $4, $5; exit }' "$here/tools.tsv"
  awk -F'\t' -v t="$1" '$1 !~ /^#/ && $2 == t { print $3, $4, $5, $6; exit }' "$here/../control/stack.tsv"
}

fetch() { # URL SHA FILE
  curl -fsSL --retry 3 -o "$3" "$1"
  local got
  got=$(sha256sum "$3" | cut -d' ' -f1)
  [ "$got" = "$2" ] || { echo "install.sh: $1: checksum mismatch (got $got, want $2)" >&2; exit 1; }
}

for tool in "$@"; do
  [ -x "$dir/$tool" ] && continue
  read -r version kind source sha < <(row "$tool" | head -1) || true
  [ -n "${kind:-}" ] || { echo "install.sh: no row for $tool" >&2; exit 1; }
  echo "install.sh: $tool $version"
  x=$work/$tool.x
  mkdir -p "$x"
  case $kind in
  zip | tgz | bin)
    fetch "$source" "$sha" "$work/$tool.download"
    case $kind in
    zip) unzip -oq "$work/$tool.download" -d "$x" ;;
    tgz) tar -xzf "$work/$tool.download" -C "$x" ;;
    bin) cp "$work/$tool.download" "$x/$tool" ;;
    esac
    bin=$(find "$x" -type f -name "$tool" | head -1)
    [ -n "$bin" ] || { echo "install.sh: $tool: no file named $tool in the asset" >&2; exit 1; }
    install -m 755 "$bin" "$dir/$tool"
    ;;
  massdns)
    fetch "$source" "$sha" "$work/$tool.download"
    tar -xzf "$work/$tool.download" -C "$x" --strip-components 1
    make -s -C "$x" > /dev/null
    install -m 755 "$x/bin/massdns" "$dir/massdns"
    ;;
  go)
    GOBIN="$dir" go install "$source@$version"
    ;;
  pip)
    python3 -m venv "$dir/.$tool-venv"
    "$dir/.$tool-venv/bin/pip" install -q "$tool==$version"
    printf '#!/bin/sh\nexec "%s/.%s-venv/bin/%s" "$@"\n' "$dir" "$tool" "$tool" > "$dir/$tool"
    chmod 755 "$dir/$tool"
    ;;
  apt)
    command -v "$tool" > /dev/null || "$here/../apt-tools.sh" "$work/debs" "$tool"
    ln -sf "$(command -v "$tool")" "$dir/$tool"
    ;;
  *)
    echo "install.sh: $tool: unknown kind $kind" >&2
    exit 1
    ;;
  esac
done
