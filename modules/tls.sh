#!/usr/bin/env bash
# modules/tls.sh — TLS/SSL configuration check. Prefers testssl.sh
# (thorough, slower); falls back to sslscan (faster, less detail) if
# testssl.sh isn't installed. Recommended as a follow-up once recon.sh
# has found live HTTPS hosts.
# Usage: bash modules/tls.sh <host[:port]> [target-name]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

HOSTPORT="${1:-}"
[ -z "$HOSTPORT" ] && { echo "Usage: tls.sh <host[:port]> [target-name]"; exit 1; }
H="$(hunt_url_host "$HOSTPORT")" || hunt_fatal "Invalid host or port"
T="${2:-$H}"
hunt_validate_label "$T"
hunt_scope_require "$H"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" tls)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

hunt_active_gate "TLS configuration check against $HOSTPORT" || exit 1

EXIT_CODE=0
if command -v testssl.sh >/dev/null 2>&1; then
  hunt_info "Using testssl.sh"
  testssl.sh --jsonfile "$STAGE_DIR/testssl.json" --logfile "$STAGE_DIR/testssl.log" "$HOSTPORT" || EXIT_CODE=$?
elif command -v sslscan >/dev/null 2>&1; then
  hunt_info "testssl.sh not found -- using sslscan instead"
  sslscan --no-colour "$HOSTPORT" | tee "$STAGE_DIR/sslscan.txt" || EXIT_CODE=$?
else
  hunt_fatal "Neither testssl.sh nor sslscan is installed."
fi

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results in $STAGE_DIR/"
echo "Weak ciphers/protocols here are a finding on their own merits -- still confirm severity against the program's rules (some accept a baseline TLS report, some don't)."
exit "$EXIT_CODE"
