#!/usr/bin/env bash
# modules/corsy.sh — CORS misconfiguration checker
# (https://github.com/s0md3v/Corsy). Not vendored -- clone it yourself,
# same as XSStrike. Good follow-up on recon's live.txt, especially for
# anything that looked API-ish.
# Usage: bash modules/corsy.sh <target-name> [url-file]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

CORSY_PATH="${CORSY_PATH:-}"
if [ -z "$CORSY_PATH" ]; then
  for cand in "$HOME/Corsy/corsy.py" "$HOME/tools/Corsy/corsy.py"; do
    [ -f "$cand" ] && CORSY_PATH="$cand" && break
  done
fi
[ -z "$CORSY_PATH" ] && hunt_fatal "Corsy not found. Clone it yourself and either place it at \$HOME/Corsy/corsy.py or set: export CORSY_PATH=/path/to/corsy.py"
hunt_require_cmd python3

T="${1:-}"
[ -z "$T" ] && { echo "Usage: corsy.sh <target-name> [url-file]"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T"
URLFILE="${2:-$D/recon/live.txt}"
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE"
COUNT=$(wc -l < "$URLFILE")

BAD_HOSTS=()
while IFS= read -r URL; do
  [ -z "$URL" ] && continue
  H="$(hunt_url_host "$URL")" || { BAD_HOSTS+=("$URL"); continue; }
  hunt_scope_check "$H" >/dev/null 2>&1 || BAD_HOSTS+=("$H")
done < "$URLFILE"
if [ "${#BAD_HOSTS[@]}" -gt 0 ]; then
  hunt_fatal "Refusing to run: $URLFILE contains host(s) not in scope: ${BAD_HOSTS[*]}"
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" corsy)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

echo "Hosts: $COUNT (all re-verified against scope allowlist)"
hunt_active_gate "Corsy CORS check against $COUNT URL(s) in $T" || exit 1

EXIT_CODE=0
python3 "$CORSY_PATH" -i "$URLFILE" -o "$STAGE_DIR/corsy.json" || EXIT_CODE=$?

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $STAGE_DIR/corsy.json"
exit "$EXIT_CODE"
