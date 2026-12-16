#!/usr/bin/env bash
# modules/curl-tools.sh — scope-gated ad-hoc HTTP requests, for manually
# verifying a finding or poking at something recon turned up. Every
# request and its full response are logged to the run directory as
# evidence. State-changing methods get an extra confirmation since they
# can modify real data.
# Usage: bash modules/curl-tools.sh <target-name> [--auth]
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check
hunt_require_cmd curl

ARGS=(); AUTHFLAG=0
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1; else ARGS+=("$a"); fi
done
[ "$AUTHFLAG" = "1" ] && hunt_fatal "Authenticated ad-hoc requests are temporarily disabled until this module uses a protected header-file interface instead of command-line cookie arguments."
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: curl-tools.sh <target-name> [--auth]"; exit 1; }
hunt_validate_label "$T"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" curl)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/requests"
mkdir -p "$OUT"

CURL_TMP="$(mktemp -d)"
chmod 700 "$CURL_TMP"
trap 'rm -rf "$CURL_TMP"' EXIT

n=0
while true; do
  echo
  read -r -p "URL (blank to quit): " URL
  [ -z "$URL" ] && break
  if ! hunt_scope_check "$URL" >/dev/null 2>&1; then
    hunt_err "'$URL' is not in the scope allowlist -- request refused."
    continue
  fi
  hunt_stop_check

  read -r -p "Method [GET]: " METHOD
  METHOD="${METHOD:-GET}"
  METHOD_UPPER="${METHOD^^}"
  if [ "$METHOD_UPPER" = "POST" ] || [ "$METHOD_UPPER" = "PUT" ] || [ "$METHOD_UPPER" = "DELETE" ] || [ "$METHOD_UPPER" = "PATCH" ]; then
    hunt_warn "$METHOD_UPPER can modify real data on a live system."
    hunt_confirm "Confirm this is a test account / non-destructive case, per the manual-assessment checklist" || { echo "Skipped."; continue; }
  fi

  read -r -p "Extra header (e.g. 'X-Foo: bar', blank for none): " HDR
  read -r -p "Request body / data (blank for none): " DATA

  n=$((n+1))
  REQFILE="$OUT/req_${n}.txt"
  {
    echo "### Request $n"
    echo "URL:    $URL"
    echo "Method: $METHOD_UPPER"
    [ -n "$HDR" ] && echo "Header: [provided; value withheld from log]"
    [ -n "$DATA" ] && echo "Data:   [provided; value withheld from log]"
    echo "Time:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "---- response ----"
  } | tee "$REQFILE"

  HEADER_FILE="$CURL_TMP/headers_${n}.txt"
  DATA_FILE="$CURL_TMP/body_${n}.txt"
  : > "$HEADER_FILE"
  [ -n "$HDR" ] && printf '%s\\n' "$HDR" > "$HEADER_FILE"
  [ -n "$DATA" ] && printf '%s' "$DATA" > "$DATA_FILE"
  chmod 600 "$HEADER_FILE"
  [ -f "$DATA_FILE" ] && chmod 600 "$DATA_FILE"

  CURLARGS=(-sS -i --max-time 20 -X "$METHOD_UPPER" -A "Mozilla/5.0")
  [ -s "$HEADER_FILE" ] && CURLARGS+=(-H "@$HEADER_FILE")
  [ -s "$DATA_FILE" ] && CURLARGS+=(--data-binary "@$DATA_FILE")

  curl "${CURLARGS[@]}" "$URL" 2>&1 | tee -a "$REQFILE"
  rm -f "$HEADER_FILE" "$DATA_FILE"
  unset HDR DATA
  hunt_log "request $n: $METHOD_UPPER $URL -> $REQFILE"
done

runner_mark_done "$STAGE_DIR" 0
hunt_info "$n request(s) logged under $OUT/"
echo "This is a manual tool -- nothing here is auto-flagged as a finding."
