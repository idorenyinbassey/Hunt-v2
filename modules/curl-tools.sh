#!/usr/bin/env bash
# modules/curl-tools.sh — scope-gated ad-hoc HTTP requests, for manually
# verifying a finding or poking at something recon turned up. Every
# request and its full response are logged to the run directory as
# evidence. State-changing methods get an extra confirmation since they
# can modify real data.
# Usage: bash modules/curl-tools.sh <target-name> [--auth]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check
hunt_require_cmd curl

ARGS=(); AUTHFLAG=auto
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1
  elif [ "$a" = "--no-auth" ]; then AUTHFLAG=0
  else ARGS+=("$a"); fi
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: curl-tools.sh <target-name> [--auth]"; exit 1; }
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

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" curl)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/requests"
mkdir -p "$OUT"

COOKIE_HEADER_FILE=""
COOKIE_TMP=""
SESSION_HOST=""
if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated curl requires a complete host-bound session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding. Re-authenticate."
  hunt_log "Auth enabled: decrypting saved session for '$T'"
  umask 077
  COOKIE_TMP="$(mktemp -d)"
  chmod 700 "$COOKIE_TMP"
  trap 'rm -rf "$COOKIE_TMP"' EXIT
  COOKIE_HEADER_FILE="$COOKIE_TMP/cookie.header"
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt host-bound session for '$T'"
  printf '%s\n' "$COOKIE_LINE" > "$COOKIE_HEADER_FILE"
  chmod 600 "$COOKIE_HEADER_FILE"
  unset COOKIE_LINE
fi

n=0
while true; do
  echo
  read -r -p "URL (blank to quit): " URL
  [ -z "$URL" ] && break
  H="$(hunt_url_host "$URL")" || { hunt_err "Invalid URL (use an absolute http(s) URL without user-info)."; continue; }
  if ! hunt_scope_check "$H" >/dev/null 2>&1; then
    hunt_err "'$H' is not in the scope allowlist -- request refused."
    continue
  fi
  if [ "$AUTHFLAG" = "1" ]; then
    AUTH_URL_HOST="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated curl requests require HTTPS on the standard port."
    [ "$AUTH_URL_HOST" = "$SESSION_HOST" ] || hunt_fatal "Authenticated curl requests must use the exact session host '$SESSION_HOST'."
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
    [ -n "$HDR" ] && echo "Header: $HDR"
    [ -n "$DATA" ] && echo "Data:   $DATA"
    echo "Time:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "---- response ----"
  } | tee "$REQFILE"

  CURLARGS=(-sS -i --max-time 20 -X "$METHOD_UPPER" -A "Mozilla/5.0")
  [ -n "$COOKIE_HEADER_FILE" ] && CURLARGS+=(-H "@$COOKIE_HEADER_FILE")
  [ -n "$HDR" ] && CURLARGS+=(-H "$HDR")
  [ -n "$DATA" ] && CURLARGS+=(--data "$DATA")

  curl "${CURLARGS[@]}" "$URL" 2>&1 | tee -a "$REQFILE"
  hunt_log "request $n: $METHOD_UPPER $URL -> $REQFILE"
done

unset COOKIE_LINE
runner_mark_done "$STAGE_DIR" 0
hunt_info "$n request(s) logged under $OUT/"
echo "This is a manual tool -- nothing here is auto-flagged as a finding."
