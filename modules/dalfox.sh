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

ARGS=(); OPTS=(); AUTHFLAG=auto
while (($#)); do
  case "$1" in
    --auth) AUTHFLAG=1; shift ;;
    --no-auth) AUTHFLAG=0; shift ;;
    --data|--method|--header|--param|--worker|--timeout|--delay)
      [ "$#" -ge 2 ] || hunt_fatal "$1 requires a value"
      OPTS+=("$1" "$2"); shift 2 ;;
    --data=*|--method=*|--header=*|--param=*|--worker=*|--timeout=*|--delay=*)
      OPTS+=("$1"); shift ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: dalfox.sh <target-name> [url-file] [--auth]"; exit 1; }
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
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE"
COUNT=$(wc -l < "$URLFILE")
[ "$COUNT" -eq 0 ] && hunt_fatal "$URLFILE is empty -- nothing to test."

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

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" dalfox)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

COOKIEFLAG=()
COOKIE_TMP=""
RAW_REQUEST_FILE=""
if [ "$AUTHFLAG" = "1" ]; then
  if bash "$ROOT/core/session.sh" show "$T" >/dev/null 2>&1; then
    hunt_log "Auth enabled: decrypting saved session for '$T'"
    umask 077
    COOKIE_TMP="$(mktemp -d)"
    chmod 700 "$COOKIE_TMP"
    trap 'rm -rf "$COOKIE_TMP"' EXIT
    COOKIE_HEADER_FILE="$COOKIE_TMP/cookie.header"
    RAW_REQUEST_FILE="$COOKIE_TMP/auth-request.txt"
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt session for '$T'"
    printf '%s\n' "$COOKIE_LINE" > "$COOKIE_HEADER_FILE"
    chmod 600 "$COOKIE_HEADER_FILE"
    python3 - "$SESSION_HOST" "$COOKIE_HEADER_FILE" "$RAW_REQUEST_FILE" <<'PYEOF'
import sys
host, header_path, request_path = sys.argv[1:]
with open(header_path, encoding="utf-8") as source:
    cookie = source.read().strip()
if not cookie.lower().startswith("cookie:"):
    cookie = "Cookie: " + cookie
if any(ch in cookie for ch in "\r\n"):
    raise SystemExit("Stored session contains an invalid cookie header.")
with open(request_path, "w", encoding="utf-8", newline="") as target:
    target.write(f"GET / HTTP/1.1\r\nHost: {host}\r\n{cookie}\r\n\r\n")
PYEOF
    chmod 600 "$RAW_REQUEST_FILE"
    if ! dalfox file --help 2>&1 | grep -Eq -- '(^|[[:space:],])--cookie-from-raw([=[:space:],]|$)'; then
      hunt_fatal "This Dalfox build lacks --cookie-from-raw. Update Dalfox v2.10+ before authenticated XSS testing; HUNT will not put the cookie in command arguments."
    fi
    COOKIEFLAG=(--cookie-from-raw "$RAW_REQUEST_FILE")
    unset COOKIE_LINE
  else
    hunt_fatal "--auth requested but no stored session for '$T'. Authenticate again; refusing unauthenticated fallback."
  fi
fi

echo "URL file: $URLFILE ($COUNT URLs, all re-verified against scope allowlist)"

EXIT_CODE=0
dalfox file "$URLFILE" "${OPTS[@]}" "${COOKIEFLAG[@]}" --silence -o "$OUT/dalfox_results.txt" || EXIT_CODE=$?
unset COOKIEFLAG

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT/dalfox_results.txt"
echo "Confirm any hit manually (reflected != exploitable) before reporting."
exit "$EXIT_CODE"
