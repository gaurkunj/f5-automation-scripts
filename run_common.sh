#!/bin/bash
# Shared part of the run_*.sh jobs. Not run directly.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
DIR="$(cd "$(dirname "$0")" && pwd)"
OUT=/shared/f5tools_out
mkdir -p "$OUT"
if [ ! -r "$DIR/f5tools.env" ]; then echo "Missing $DIR/f5tools.env"; exit 1; fi
. "$DIR/f5tools.env"
cd "$DIR" || exit 1
HOST=$(hostname -s)
LOG="$OUT/$(basename "$0" .sh)_last.txt"
: > "$LOG"
# report "<title>" [--issues-only] -- <script and args>
report() {
    local title="$1"; shift
    echo "===== $(date '+%F %T') $title" >> "$LOG"
    python gchat_send.py --title "$HOST $title" "$@" >> "$LOG" 2>&1
    echo "exit=$?" >> "$LOG"
    sleep 30          # spread the load on the REST API
}
