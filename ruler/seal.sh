#!/bin/bash
# seal.sh shut|open: encrypts or decrypts standard input with a key that only
# this repository's CI can make, so that nobody reads the check set by accident.
set -euo pipefail
[ -n "${CODEX_AUTH_KEY:-}" ] || { echo "seal.sh: no key" >&2; exit 1; }
K=$(printf 'ruler-panel' | openssl dgst -sha256 -hmac "$CODEX_AUTH_KEY" | sed 's/.* //')
export K
case ${1:?} in
shut) openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:K ;;
open) openssl enc -d -aes-256-cbc -pbkdf2 -pass env:K ;;
esac
