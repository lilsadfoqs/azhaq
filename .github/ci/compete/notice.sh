#!/bin/bash
# notice.sh TITLE [FILE]: prints FILE (or stdin) as one GitHub notice, so the
# counts a step printed can be read from the run's annotations, which are
# public, as the log is not. Counts only: nothing that names a target.
set -uo pipefail
title=${1:?usage: notice.sh TITLE [FILE]}
text=$(cat "${2:-/dev/stdin}" | head -c 4000)
text=${text//'%'/'%25'}
text=${text//$'\r'/'%0D'}
text=${text//$'\n'/'%0A'}
echo "::notice title=$title::$text"
