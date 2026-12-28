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
# Usage: bash modules/xsstrike.sh <target-name> [url-file] [--crawl] [--auth]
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

ARGS=(); CRAWLFLAG=0; AUTHFLAG=auto; DATA_ARG=()
while (($#)); do
  case "$1" in
    --crawl) CRAWLFLAG=1; shift ;;
    --auth) AUTHFLAG=1; shift ;;
    --no-auth) AUTHFLAG=0; shift ;;
    --data) [ "$#" -ge 2 ] || hunt_fatal "--data requires a POST body"; DATA_ARG=(--data "$2"); shift 2 ;;
    --data=*) DATA_ARG=(--data "${1#*=}"); shift ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: xsstrike.sh <target-name> [url-file] [--crawl] [--auth]"; exit 1; }
hunt_validate_label "$T"

# Automatically attach the workspace's saved session when one exists.
# Use --no-auth to deliberately run without it, or --auth to require it.
if [ "$AUTHFLAG" = "auto" ]; then
  if [ -s "$ROOT/private/sessions/data/$T.age" ] &&
     [ -s "$ROOT/private/sessions/metadata/$T.meta" ]; then
    AUTHFLAG=1
  else
    AUTHFLAG=0
  fi
fi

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

if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated testing requires a complete saved session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding. Re-authenticate this target."
  while IFS= read -r URL; do
    [ -z "$URL" ] && continue
    URL_HOST="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated candidate URLs must use HTTPS on the standard port."
    [ "$URL_HOST" = "$SESSION_HOST" ] || hunt_fatal "Authenticated URL host '$URL_HOST' does not match session host '$SESSION_HOST'."
  done < "$URLFILE"
fi

AUTH_STATUS="none"
AUTH_TMP=""
COOKIE_HEADER_FILE=""
if [ "$AUTHFLAG" = "1" ]; then
  if bash "$ROOT/core/session.sh" show "$T" >/dev/null 2>&1; then
    hunt_log "Auth enabled: decrypting saved session for '$T'"
    umask 077
    AUTH_TMP="$(mktemp -d)"
    chmod 700 "$AUTH_TMP"
    trap 'rm -rf "$AUTH_TMP"' EXIT
    COOKIE_HEADER_FILE="$AUTH_TMP/cookie.header"
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt session for '$T'"
    printf '%s\n' "$COOKIE_LINE" > "$COOKIE_HEADER_FILE"
    chmod 600 "$COOKIE_HEADER_FILE"
    unset COOKIE_LINE
    AUTH_STATUS="enabled"
  else
    hunt_fatal "--auth requested but no stored session for '$T'. Authenticate again; refusing unauthenticated fallback."
  fi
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
echo " Auth:      $AUTH_STATUS"
echo " Output:    $OUT"
echo "=============================================="
echo "XSStrike actively sends crafted payloads, not just probes."

EXIT_CODE=0
n=0
while IFS= read -r URL; do
  n=$((n+1))
  hunt_stop_check
  echo "---- [$n/$COUNT] $URL ----" | tee -a "$OUT/run_log.txt"
  URL_HOST="$(hunt_url_host "$URL")" || { hunt_err "Invalid URL; skipping."; EXIT_CODE=1; continue; }
  hunt_scope_check "$URL_HOST" >/dev/null 2>&1 || { hunt_err "Scope changed; refusing $URL."; EXIT_CODE=1; continue; }
  CRAWLOPT=()
  [ "$CRAWLFLAG" = 1 ] && CRAWLOPT=(--crawl)
  if [ -n "$COOKIE_HEADER_FILE" ]; then
    # XSStrike's documented --headers option accepts a header string. Run it
    # inside Python so the cookie stays out of the OS process command line.
    python3 - "$XSSTRIKE_PATH" "$URL" "$COOKIE_HEADER_FILE" "${CRAWLOPT[@]}" "${DATA_ARG[@]}" <<'PYEOF' \
      >> "$OUT/run_log.txt" 2>&1 || EXIT_CODE=$?
import os, runpy, sys
script, url, header_file, *extra = sys.argv[1:]
with open(header_file, encoding="utf-8") as source:
    headers = source.read().strip()
sys.path.insert(0, os.path.dirname(os.path.abspath(script)))
sys.argv = [script, "-u", url, "--headers", headers, *extra, "--skip-dom"]
runpy.run_path(script, run_name="__main__")
PYEOF
  else
    python3 "$XSSTRIKE_PATH" -u "$URL" "${CRAWLOPT[@]}" "${DATA_ARG[@]}" --skip-dom \
      >> "$OUT/run_log.txt" 2>&1 || EXIT_CODE=$?
  fi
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
