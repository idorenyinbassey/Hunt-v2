#!/usr/bin/env bash
# modules/brute.sh — V2 wrapper around the original throttled Hydra runner.
# Disabled by default. A general authorization to test a site does not
# automatically authorize password-guessing / credential-stuffing.
# Usage: bash modules/brute.sh <host> <login-path> [target-name]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
: "${BRUTE_FORCE_ENABLED:=0}"
: "${MAX_THREADS:=10}"
[ -f "$ROOT/config/settings.conf" ] && source "$ROOT/config/settings.conf"

hunt_stop_check

if [ "$BRUTE_FORCE_ENABLED" != "1" ]; then
  hunt_fatal "Brute-force testing is disabled (config/settings.conf: BRUTE_FORCE_ENABLED=0). Enable it yourself only after separately confirming the program's rules explicitly permit credential-guessing against this target."
fi

HOST="${1:-}"; PATH_LOGIN="${2:-}"; T="${3:-$HOST}"
if [ -z "$HOST" ] || [ -z "$PATH_LOGIN" ]; then
  echo "Usage: brute.sh <host> </login-path> [target-name]"; exit 1
fi
hunt_validate_label "$T"
hunt_require_cmd hydra

HOSTONLY="$(hunt_url_host "$HOST")" || hunt_fatal "Invalid target URL"
hunt_scope_require "$HOST"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" brute)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/hydra_results.txt"

echo "=============================================="
echo " Target:      $HOST$PATH_LOGIN"
echo " Output:      $OUT"
echo "=============================================="
echo "Before continuing, confirm:"
echo "  1. This exact host/path is in written scope"
echo "  2. Brute-force / credential-stuffing testing is explicitly permitted"
echo "     (many programs exclude this even with a general pentest scope)"
echo "  3. You have the program's current rate-limit rules"
hunt_active_gate "Hydra brute-force against $HOST$PATH_LOGIN" || exit 1

read -r -p "Username (or path to userlist): " USERARG
read -r -p "Password wordlist path [default: SecLists 10k]: " PASSLIST
PASSLIST="${PASSLIST:-$HOME/wordlists/SecLists/Passwords/Common-Credentials/10k-most-common.txt}"
[ -f "$PASSLIST" ] || hunt_fatal "Password list not found: $PASSLIST"
read -r -p "Failure string shown on bad login (e.g. 'Invalid credentials'): " FAILSTR
read -r -p "Threads (default 4, keep low to respect rate limits): " THREADS
THREADS="${THREADS:-4}"
hunt_rate_limit_ok "$THREADS" "$MAX_THREADS" "hydra threads" || { runner_mark_done "$STAGE_DIR" 1; exit 1; }

USERFLAG=(-l "$USERARG")
[ -f "$USERARG" ] && USERFLAG=(-L "$USERARG")

hunt_stop_check
hunt_info "Starting throttled Hydra run (t=$THREADS)"
EXIT_CODE=0
hydra "${USERFLAG[@]}" -P "$PASSLIST" \
  -t "$THREADS" -W 2 \
  "$HOSTONLY" http-post-form \
  "$PATH_LOGIN:username=^USER^&password=^PASS^:$FAILSTR" \
  -o "$OUT" -V || EXIT_CODE=$?

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT"
echo "Review hits manually in Caido before reporting anything as a valid finding."
exit "$EXIT_CODE"
