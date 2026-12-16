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

ARGS=(); AUTHFLAG=0
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1; else ARGS+=("$a"); fi
done
[ "$AUTHFLAG" = "1" ] && hunt_fatal "Authenticated WPScan is temporarily disabled because --cookie-string exposes session cookies in process arguments."
URL="${ARGS[0]:-}"
[ -z "$URL" ] && { echo "Usage: wpscan.sh <target-url> [target-name] [--auth]"; exit 1; }
H="${URL#http://}"; H="${H#https://}"; H="${H%%/*}"; H="${H%%:*}"
T="${ARGS[1]:-$H}"
hunt_validate_label "$T"

# Independent scope check -- same as every other active module here.
hunt_scope_require "$H"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" wpscan)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

COOKIE_STR=""
if [ "$AUTHFLAG" = "1" ]; then
  if bash "$ROOT/core/session.sh" show "$T" >/dev/null 2>&1; then
    hunt_log "Auth enabled: decrypting saved session for '$T'"
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T")" || hunt_fatal "Failed to decrypt session for '$T'"
    COOKIE_STR="${COOKIE_LINE#Cookie: }"
    unset COOKIE_LINE
  else
    hunt_warn "--auth given but no stored session for '$T'. Run: bash modules/auth.sh $T login"
  fi
fi

echo "=============================================="
echo " Target:   $URL"
echo " Label:    $T"
echo " Auth:     ${COOKIE_STR:+enabled}${COOKIE_STR:-none}"
echo " Output:   $OUT"
echo "=============================================="
echo "WPScan actively probes the site (plugin/theme/user enumeration, vuln lookups)."
hunt_active_gate "WPScan against $URL" || { unset COOKIE_STR; exit 1; }

read -r -p "Enumerate what? [vp=vuln plugins, vt=vuln themes, u=users, ap=all plugins, at=all themes] (default vp,vt,u): " ENUM
ENUM="${ENUM:-vp,vt,u}"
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
COOKIEFLAG=(); [ -n "$COOKIE_STR" ] && COOKIEFLAG=(--cookie-string "$COOKIE_STR")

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

unset COOKIE_STR TOKEN
runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT/wpscan.json"
echo "A reported vulnerability still needs manual confirmation (version banners can be wrong/outdated) before reporting."
exit "$EXIT_CODE"
