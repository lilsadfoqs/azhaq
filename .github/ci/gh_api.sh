# Sourced by fetch.sh and parity/fetch.sh: the GitHub listing call and the folder it may leave.
# gh_api URL prints the answer. With GH_TOKEN (else GITHUB_TOKEN) set it sends the token to
# api.github.com only, so the limit is the token's own, not 60 an hour (raw downloads never
# carry it). A spent limit (403 or 429) is named with its reset time and returns 75; any other
# failure returns curl's own status, as plain `curl -fsS` did.

# The token goes in a curl config on stdin, not in argv: the process list never shows it.
# Tracing (set -x) is off while the call holds the token and is back as the caller had it. Both
# temp files live in one folder that goes on every return and on INT or TERM; the caller's own
# INT and TERM traps are put back.
gh_api() {
  local traced=0 rc=0 oldtrap
  case $- in *x*) traced=1; set +x ;; esac
  oldtrap=$(trap -p INT TERM)
  _gh_dir='' _gh_pid=''
  trap '_gh_stop 130' INT
  trap '_gh_stop 143' TERM
  _gh_call "$1" || rc=$?
  trap - INT TERM
  [ -z "$oldtrap" ] || eval "$oldtrap"
  [ -z "$_gh_dir" ] || rm -rf "$_gh_dir"
  if [ "$traced" = 1 ]; then set -x; fi
  return "$rc"
}

_gh_stop() { # STATUS: an interrupt ends the call, its curl and its folder
  [ -z "$_gh_pid" ] || kill "$_gh_pid" 2>/dev/null
  [ -z "$_gh_dir" ] || rm -rf "$_gh_dir"
  exit "$1"
}

_gh_call() {
  local url=$1 hdr err rc=0 tok=${GH_TOKEN:-${GITHUB_TOKEN:-}}
  case $tok in
    *'"'* | *\\* | *$'\n'* | *$'\r'*)
      echo "fetch.sh: the GitHub token (GH_TOKEN or GITHUB_TOKEN) has a character a header cannot carry; no request was sent." >&2
      return 2
      ;;
  esac
  _gh_dir=$(mktemp -d) || return 1
  hdr=$_gh_dir/headers err=$_gh_dir/err
  # In the background and waited for, so a signal is handled at once, not after curl.
  if [ -n "$tok" ]; then
    printf 'header = "Authorization: Bearer %s"\n' "$tok" | curl -fsS -K - -D "$hdr" "$url" 2>"$err" &
  else
    curl -fsS -D "$hdr" "$url" 2>"$err" &
  fi
  _gh_pid=$!
  wait "$_gh_pid" || rc=$?
  _gh_pid=''
  [ "$rc" -ne 0 ] || return 0
  local status remaining reset retry
  status=$(awk 'toupper(substr($0, 1, 5)) == "HTTP/" { s = $2 } END { print s }' "$hdr")
  remaining=$(gh_header "$hdr" x-ratelimit-remaining)
  reset=$(gh_header "$hdr" x-ratelimit-reset)
  retry=$(gh_header "$hdr" retry-after)
  if { [ "$status" = 403 ] || [ "$status" = 429 ]; } && { [ "$remaining" = 0 ] || [ -n "$retry" ] || [ "$status" = 429 ]; }; then
    gh_limit_message "$status" "$reset" "$retry" "${tok:+1}" >&2
    return 75
  fi
  if [ "$status" = 403 ] || [ "$status" = 429 ]; then
    echo "fetch.sh: GitHub answered HTTP $status for $url (not a spent limit: x-ratelimit-remaining is ${remaining:-absent})" >&2
  else
    cat "$err" >&2
  fi
  return "$rc"
}

gh_header() { # FILE NAME: the last value of that response header, any case
  awk -v k="$2" '{ sub(/\r$/, "") } index($0, ":") && tolower(substr($0, 1, index($0, ":") - 1)) == k { v = substr($0, index($0, ":") + 1); gsub(/^[ \t]+|[ \t]+$/, "", v); r = v } END { print r }' "$1"
}

gh_limit_message() { # STATUS RESET RETRY HAS_TOKEN (1 or empty)
  local status=$1 reset=$2 retry=$3 tok=$4 now at when="the reset time is not known" mins
  now=$(date +%s)
  if [[ $reset =~ ^[0-9]+$ ]]; then at=$reset; elif [[ $retry =~ ^[0-9]+$ ]]; then at=$((now + retry)); fi
  if [ -n "${at:-}" ]; then
    mins=$(((at - now + 59) / 60))
    [ "$mins" -lt 0 ] && mins=0
    when="it resets at $(date -d "@$at" '+%Y-%m-%d %H:%M' 2>/dev/null || date -r "$at" '+%Y-%m-%d %H:%M') (in $mins minute$([ "$mins" = 1 ] || echo s))"
  fi
  echo "fetch.sh: the GitHub API limit is spent (HTTP $status from api.github.com); $when."
  [ -n "$tok" ] || echo "fetch.sh: no token was sent: set GH_TOKEN to raise the limit (60 calls an hour without a token)."
}

# gh_mkdir DIR makes DIR and remembers the topmost folder it created, if any.
gh_mkdir() {
  local p=$1 q top=
  case $p in /*) ;; *) p=$PWD/$p ;; esac
  q=$p
  while [ ! -e "$q" ] && [ "$q" != / ]; do
    top=$q
    q=$(dirname "$q")
  done
  mkdir -p "$p"
  gh_made=$top
  gh_made_dir=$p
}

# gh_unmake removes what gh_mkdir created, from DIR up, only while each folder is still empty.
gh_unmake() {
  local p=${gh_made_dir:-}
  [ -n "${gh_made:-}" ] || return 0
  cd /
  while rmdir "$p" 2>/dev/null; do
    [ "$p" = "$gh_made" ] && break
    p=$(dirname "$p")
  done
  return 0
}

# gh_incomplete DIR MISSING marks a folder whose fetch stopped on the limit after some parts
# arrived: the parts in it are whole, so they stay, and the marker says what is missing.
gh_incomplete() {
  printf 'fetch.sh stopped early: the GitHub API limit was spent. What is in this folder is whole; missing: %s\n' "$2" >"$1/INCOMPLETE.txt"
  echo "fetch.sh: $1 holds a partial result, marked by INCOMPLETE.txt; run fetch.sh again after the reset" >&2
}
