#!/usr/bin/env bash
# modules/naabu.sh — fast SYN/connect port discovery, as a fallback when
# nmap isn't installed/working, or a quicker first pass before a full
# nmap -sV run. Note: SYN scanning typically needs root or a capability
# (setcap cap_net_raw+ep on the binary) -- naabu will fall back to a
# slower full-connect scan on its own if it can't get raw sockets.
# Usage: bash modules/naabu.sh <target-name>
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
[ -f "$ROOT/config/settings.conf" ] && source "$ROOT/config/settings.conf"

hunt_stop_check
hunt_require_cmd naabu

T="${1:-}"
[ -z "$T" ] && { echo "Usage: naabu.sh <target-name>"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T"
HOSTFILE="$D/recon/resolved.txt"
[ -f "$HOSTFILE" ] || HOSTFILE="$D/recon/live.txt"
[ ! -f "$HOSTFILE" ] && hunt_fatal "No host list found ($D/recon/resolved.txt or live.txt). Run modules/recon.sh first."
COUNT=$(wc -l < "$HOSTFILE")

BAD_HOSTS=()
while IFS= read -r H; do
  [ -z "$H" ] && continue
  if [[ "$H" == http://* || "$H" == https://* ]]; then
    H="$(hunt_url_host "$H")" || { BAD_HOSTS+=("$H"); continue; }
  elif [[ "$H" == *@* ]]; then
    BAD_HOSTS+=("$H")
    continue
  fi
  hunt_scope_check "$H" >/dev/null 2>&1 || BAD_HOSTS+=("$H")
done < "$HOSTFILE"
if [ "${#BAD_HOSTS[@]}" -gt 0 ]; then
  hunt_fatal "Refusing to scan: $HOSTFILE contains host(s) not in scope: ${BAD_HOSTS[*]}"
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" naabu)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

echo "Hosts: $COUNT (all re-verified against scope allowlist)"
hunt_active_gate "naabu port scan against $COUNT host(s) in $T" || exit 1

read -r -p "Rate limit (packets/sec, default 100): " RATE
RATE="${RATE:-100}"
hunt_rate_limit_ok "$RATE" "${MAX_NMAP_RATE:-100}" "naabu rate" || { runner_mark_done "$STAGE_DIR" 1; exit 1; }
read -r -p "Top ports (default 100) or 'all': " TOPPORTS
TOPPORTS="${TOPPORTS:-100}"

EXIT_CODE=0
if [ "$TOPPORTS" = "all" ]; then
  naabu -list "$HOSTFILE" -p - -rate "$RATE" -silent -o "$STAGE_DIR/naabu.txt" || EXIT_CODE=$?
else
  naabu -list "$HOSTFILE" -top-ports "$TOPPORTS" -rate "$RATE" -silent -o "$STAGE_DIR/naabu.txt" || EXIT_CODE=$?
fi

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $STAGE_DIR/naabu.txt"
if [ ! -s "$STAGE_DIR/naabu.txt" ]; then
  hunt_warn "No open ports found. If this seems wrong, naabu may be missing raw-socket capability -- try nmap instead, or: sudo setcap cap_net_raw+ep \$(which naabu)"
fi
exit "$EXIT_CODE"
