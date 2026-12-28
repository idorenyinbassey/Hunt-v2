#!/usr/bin/env bash
# modules/wpscan.sh — V2 wrapper around WPScan (WordPress vuln scanner).
# Does not vendor WPScan -- install it yourself (gem install wpscan) and
# this just locates + invokes it, same as nmap/sqlmap/hydra elsewhere here.
# Usage: bash modules/wpscan.sh <target-url> [target-name] [--auth]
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
hunt_require_cmd wpscan

ARGS=(); AUTHFLAG=auto; ENUM_OVERRIDE=""
while (($#)); do
  case "$1" in
    --auth) AUTHFLAG=1; shift ;;
    --no-auth) AUTHFLAG=0; shift ;;
    --enumerate) [ "$#" -ge 2 ] || hunt_fatal "--enumerate requires WPScan enumeration selectors"; ENUM_OVERRIDE="$2"; shift 2 ;;
    --enumerate=*) ENUM_OVERRIDE="${1#*=}"; shift ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
URL="${ARGS[0]:-}"
[ -z "$URL" ] && { echo "Usage: wpscan.sh <target-url> [target-name] [--auth]"; exit 1; }
H="$(hunt_url_host "$URL")" || hunt_fatal "Invalid target URL: use an absolute http(s) URL without user-info."
T="${ARGS[1]:-$H}"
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

# Independent scope check -- same as every other active module here.
hunt_scope_require "$H"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" wpscan)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

COOKIE_JAR=""
COOKIE_TMP=""
AUTH_STATUS="none"
if [ "$AUTHFLAG" = "1" ]; then
  AUTH_URL_HOST="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated WPScan requires HTTPS on the standard port."
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated WPScan requires a complete host-bound session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ "$SESSION_HOST" = "$AUTH_URL_HOST" ] || hunt_fatal "WPScan URL host '$AUTH_URL_HOST' does not match the saved session host."
  hunt_log "Auth enabled: decrypting saved session for '$T'"
  umask 077
  COOKIE_TMP="$(mktemp -d)"
  chmod 700 "$COOKIE_TMP"
  trap 'rm -rf "$COOKIE_TMP"' EXIT
  COOKIE_JAR="$COOKIE_TMP/cookies.txt"
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt host-bound session for '$T'"
    SECURE_COOKIE=FALSE
    [[ "$URL" == https://* ]] && SECURE_COOKIE=TRUE
    COOKIE_HEADER_FILE="$COOKIE_TMP/cookie.header"
    printf '%s\n' "${COOKIE_LINE#Cookie: }" > "$COOKIE_HEADER_FILE"
    chmod 600 "$COOKIE_HEADER_FILE"
    python3 - "$H" "$SECURE_COOKIE" "$COOKIE_JAR" "$COOKIE_HEADER_FILE" <<'PYEOF'
import re, sys
domain, secure, output, header_file = sys.argv[1:]
with open(header_file, encoding="utf-8") as source:
    raw = source.read().strip()
if not raw:
    raise SystemExit("Stored session is empty.")
rows = ["# Netscape HTTP Cookie File"]
for item in raw.split(";"):
    item = item.strip()
    if not item:
        continue
    name, sep, value = item.partition("=")
    if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
        raise SystemExit("Stored session contains an invalid cookie entry.")
    if any(ch in value for ch in "\r\n\t"):
        raise SystemExit("Stored session contains an invalid cookie value.")
    rows.append("\t".join((domain, "FALSE", "/", secure, "0", name, value)))
if len(rows) == 1:
    raise SystemExit("Stored session contains no cookies.")
with open(output, "w", encoding="utf-8") as f:
    f.write("\n".join(rows) + "\n")
PYEOF
    rm -f "$COOKIE_HEADER_FILE"
    unset COOKIE_LINE
    chmod 600 "$COOKIE_JAR"
    AUTH_STATUS="enabled"
fi

echo "=============================================="
echo " Target:   $URL"
echo " Label:    $T"
echo " Auth:     $AUTH_STATUS"
echo " Output:   $OUT"
echo "=============================================="
echo "WPScan actively probes the site (plugin/theme/user enumeration, vuln lookups)."

ENUM="${ENUM_OVERRIDE:-}"
if [ -z "$ENUM" ]; then read -r -p "Enumerate what? [vp=vuln plugins, vt=vuln themes, u=users, ap=all plugins, at=all themes] (default vp,vt,u): " ENUM; ENUM="${ENUM:-vp,vt,u}"; fi
read -r -p "Request timeout seconds (default 10): " TIMEOUT
TIMEOUT="${TIMEOUT:-10}"
read -r -p "Throttle between requests, ms (default 0, raise if rate-limited): " THROTTLE
THROTTLE="${THROTTLE:-0}"

TOKEN="${WPSCAN_API_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  read -r -s -p "WPScan API token for vuln-database lookups (blank to skip, hidden input): " TOKEN
  echo
fi

TOKENFLAG=(); [ -n "$TOKEN" ] && TOKENFLAG=(--api-token "$TOKEN")
COOKIEFLAG=(); [ -n "$COOKIE_JAR" ] && COOKIEFLAG=(--cookie-jar "$COOKIE_JAR")

EXIT_CODE=0
hunt_stop_check
wpscan --url "$URL" \
  --enumerate "$ENUM" \
  --request-timeout "$TIMEOUT" \
  --throttle "$THROTTLE" \
  --random-user-agent \
  --format json \
  --output "$OUT/wpscan.json" \
  "${TOKENFLAG[@]}" "${COOKIEFLAG[@]}" || EXIT_CODE=$?

unset TOKEN
runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT/wpscan.json"
echo "A reported vulnerability still needs manual confirmation (version banners can be wrong/outdated) before reporting."
exit "$EXIT_CODE"
