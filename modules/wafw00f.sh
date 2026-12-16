#!/usr/bin/env bash
# modules/wafw00f.sh — identifies what (if any) WAF is in front of a host.
# Worth running when scan.sh/sqlmap.sh/xsstrike.sh see a wall of 403s --
# knowing which WAF it is tells you whether to adjust payloads/rate or
# just stop, rather than guessing.
# Usage: bash modules/wafw00f.sh <url> [target-name]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check
hunt_require_cmd wafw00f

URL="${1:-}"
[ -z "$URL" ] && { echo "Usage: wafw00f.sh <url> [target-name]"; exit 1; }
H="$(hunt_url_host "$URL")" || hunt_fatal "Invalid target URL: use an absolute http(s) URL without user-info."
T="${2:-$H}"
hunt_validate_label "$T"
hunt_scope_require "$H"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" wafw00f)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

EXIT_CODE=0
wafw00f "$URL" -a -o "$STAGE_DIR/wafw00f.txt" || EXIT_CODE=$?
cat "$STAGE_DIR/wafw00f.txt" 2>/dev/null

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
exit "$EXIT_CODE"
