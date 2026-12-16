#!/usr/bin/env bash
# modules/dalfox.sh — XSS scanning fallback for when XSStrike fails to
# install/run, or came up clean and you want a second opinion from a
# differently-built scanner before ruling a parameter out.
# Usage: bash modules/dalfox.sh <target-name> [url-file] [--auth]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check
hunt_require_cmd dalfox

ARGS=(); AUTHFLAG=0
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1; else ARGS+=("$a"); fi
done
[ "$AUTHFLAG" = "1" ] && hunt_fatal "Authenticated Dalfox runs are temporarily disabled because -C exposes session cookies in process arguments."
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: dalfox.sh <target-name> [url-file] [--auth]"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T"
URLFILE="${ARGS[1]:-$D/recon/gf_xss.txt}"
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE"
COUNT=$(wc -l < "$URLFILE")
[ "$COUNT" -eq 0 ] && hunt_fatal "$URLFILE is empty -- nothing to test."

BAD_HOSTS=()
while IFS= read -r URL; do
  [ -z "$URL" ] && continue
  H="${URL#http://}"; H="${H#https://}"; H="${H%%/*}"; H="${H%%:*}"
  hunt_scope_check "$H" >/dev/null 2>&1 || BAD_HOSTS+=("$H")
done < "$URLFILE"
if [ "${#BAD_HOSTS[@]}" -gt 0 ]; then
  hunt_fatal "Refusing to run: $URLFILE contains host(s) not in scope: ${BAD_HOSTS[*]}"
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" dalfox)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

COOKIEFLAG=()
if [ "$AUTHFLAG" = "1" ]; then
  if bash "$ROOT/core/session.sh" show "$T" >/dev/null 2>&1; then
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T")" || hunt_fatal "Failed to decrypt session for '$T'"
    COOKIEFLAG=(-C "${COOKIE_LINE#Cookie: }")
    unset COOKIE_LINE
  else
    hunt_warn "--auth given but no stored session for '$T'. Run: bash modules/auth.sh $T login"
  fi
fi

echo "URL file: $URLFILE ($COUNT URLs, all re-verified against scope allowlist)"
hunt_active_gate "dalfox against $COUNT URL(s) in $T" || { unset COOKIEFLAG; exit 1; }

EXIT_CODE=0
dalfox file "$URLFILE" "${COOKIEFLAG[@]}" --silence -o "$OUT/dalfox_results.txt" || EXIT_CODE=$?
unset COOKIEFLAG

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT/dalfox_results.txt"
echo "Confirm any hit manually (reflected != exploitable) before reporting."
exit "$EXIT_CODE"
