#!/usr/bin/env bash
# modules/xsstrike.sh — V2 wrapper around XSStrike (https://github.com/s0md3v/XSStrike).
# XSStrike sends crafted payloads to find XSS, so it's gated the same way
# as scan.sh/sqlmap.sh: independent per-URL scope check + explicit active
# confirmation, not just a one-time check at launch.
#
# This script does NOT vendor or reimplement XSStrike -- it expects you to
# have it already (clone it yourself: git clone
# https://github.com/s0md3v/XSStrike && pip install -r requirements.txt),
# and just locates + invokes it the same way the rest of this toolkit
# shells out to nmap/sqlmap/hydra rather than reimplementing them.
#
# Usage: bash modules/xsstrike.sh <target-name> [url-file] [--crawl]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
source "$ROOT/core/recommend.sh"
[ -f "$ROOT/config/settings.conf" ] && source "$ROOT/config/settings.conf"

hunt_stop_check

# --- locate XSStrike (never bundled; you supply it) ---
XSSTRIKE_PATH="${XSSTRIKE_PATH:-}"
if [ -z "$XSSTRIKE_PATH" ]; then
  for cand in "$HOME/XSStrike/xsstrike.py" "$HOME/tools/XSStrike/xsstrike.py" "$ROOT/third_party/XSStrike/xsstrike.py"; do
    [ -f "$cand" ] && XSSTRIKE_PATH="$cand" && break
  done
fi
[ -z "$XSSTRIKE_PATH" ] && hunt_fatal "XSStrike not found. Clone it yourself and either place it at \$HOME/XSStrike/xsstrike.py or set: export XSSTRIKE_PATH=/path/to/xsstrike.py"
hunt_require_cmd python3

ARGS=(); CRAWLFLAG=0
for a in "$@"; do
  if [ "$a" = "--crawl" ]; then CRAWLFLAG=1; else ARGS+=("$a"); fi
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: xsstrike.sh <target-name> [url-file] [--crawl]"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T"
URLFILE="${ARGS[1]:-$D/recon/gf_xss.txt}"
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE (run modules/recon.sh first, or pass a file)"
COUNT=$(wc -l < "$URLFILE")
[ "$COUNT" -eq 0 ] && hunt_fatal "$URLFILE is empty -- nothing to test."

# Independent, per-URL scope re-check -- same fail-closed pattern as
# scan.sh / sqlmap.sh. Does not trust that recon.sh already checked these.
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
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" xsstrike)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

echo "=============================================="
echo " Target:    $T"
echo " URL file:  $URLFILE ($COUNT URLs, all re-verified against scope allowlist)"
echo " XSStrike:  $XSSTRIKE_PATH"
echo " Crawl:     $([ "$CRAWLFLAG" = 1 ] && echo enabled || echo disabled)"
echo " Output:    $OUT"
echo "=============================================="
echo "XSStrike actively sends crafted payloads, not just probes."
hunt_active_gate "XSStrike against $COUNT URL(s) in $T" || exit 1

EXIT_CODE=0
n=0
while IFS= read -r URL; do
  n=$((n+1))
  hunt_stop_check
  echo "---- [$n/$COUNT] $URL ----" | tee -a "$OUT/run_log.txt"
  CRAWLOPT=()
  [ "$CRAWLFLAG" = 1 ] && CRAWLOPT=(--crawl)
  python3 "$XSSTRIKE_PATH" -u "$URL" "${CRAWLOPT[@]}" --skip-dom \
    >> "$OUT/run_log.txt" 2>&1 || EXIT_CODE=$?
done < "$URLFILE"

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Review $OUT/run_log.txt."
echo "A hit here still needs manual confirmation (reflected != exploitable) before reporting."

if [ "$EXIT_CODE" -ne 0 ] || ! grep -qi 'vulnerable' "$OUT/run_log.txt" 2>/dev/null; then
  hunt_recommend_offer \
    "XSStrike $([ "$EXIT_CODE" -ne 0 ] && echo "hit an error" || echo "found nothing") on these URLs." \
    "dalfox (differently-built XSS scanner, worth a second opinion before ruling a parameter out)" \
    -- "$ROOT/modules/dalfox.sh" "$T" "$URLFILE"
fi

exit "$EXIT_CODE"
