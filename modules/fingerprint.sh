#!/usr/bin/env bash
# modules/fingerprint.sh — deeper web fingerprinting (nikto and/or whatweb)
# for when httpx's -tech-detect in recon.sh comes up thin. Both are
# noisier/slower than httpx, so this is an explicit follow-up step, not
# something recon.sh runs automatically.
# Usage: bash modules/fingerprint.sh <target-name> [url]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

T="${1:-}"; SINGLE_URL="${2:-}"
[ -z "$T" ] && { echo "Usage: fingerprint.sh <target-name> [single-url]"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T"
if [ -n "$SINGLE_URL" ]; then
  URLS=("$SINGLE_URL")
else
  LIVE="$D/recon/live.txt"
  [ ! -f "$LIVE" ] && hunt_fatal "No live.txt found at $LIVE. Run modules/recon.sh first, or pass a single URL."
  mapfile -t URLS < "$LIVE"
fi

BAD_HOSTS=()
for URL in "${URLS[@]}"; do
  H="$(hunt_url_host "$URL")" || { BAD_HOSTS+=("$URL"); continue; }
  hunt_scope_check "$H" >/dev/null 2>&1 || BAD_HOSTS+=("$H")
done
if [ "${#BAD_HOSTS[@]}" -gt 0 ]; then
  hunt_fatal "Refusing to run: host(s) not in scope: ${BAD_HOSTS[*]}"
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" fingerprint)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

echo "Hosts: ${#URLS[@]} (all re-verified against scope allowlist)"
echo "Tools: [1] whatweb (fast, quiet)  [2] nikto (slower, noisier, more checks)  [3] both"
read -r -p "Choice: " CHOICE
hunt_active_gate "fingerprinting ${#URLS[@]} host(s) in $T" || exit 1

EXIT_CODE=0
n=0
for URL in "${URLS[@]}"; do
  n=$((n+1))
  hunt_stop_check
  HOST_SAFE=$(echo "$URL" | sed -E 's#https?://##; s#[/:]#_#g')
  echo "---- [$n/${#URLS[@]}] $URL ----"

  if [ "$CHOICE" = "1" ] || [ "$CHOICE" = "3" ]; then
    if command -v whatweb >/dev/null 2>&1; then
      whatweb -a 3 "$URL" --log-json="$OUT/whatweb_${HOST_SAFE}.json" || EXIT_CODE=$?
    else
      hunt_warn "whatweb not installed -- skipping for $URL"
    fi
  fi

  if [ "$CHOICE" = "2" ] || [ "$CHOICE" = "3" ]; then
    if command -v nikto >/dev/null 2>&1; then
      nikto -h "$URL" -output "$OUT/nikto_${HOST_SAFE}.txt" || EXIT_CODE=$?
    else
      hunt_warn "nikto not installed -- skipping for $URL"
    fi
  fi
done

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT/"
exit "$EXIT_CODE"
