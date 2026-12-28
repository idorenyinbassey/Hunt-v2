#!/usr/bin/env bash
# modules/sqlmap.sh — V2 wrapper. SQLi testing is disabled by default
# (config/settings.conf: SQLI_ENABLED). A general pentest authorization
# does not automatically authorize active SQL injection testing.
# Usage: bash modules/sqlmap.sh <target-name> [url-file] [--auth]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
source "$ROOT/core/recommend.sh"
: "${SQLI_ENABLED:=0}"
[ -f "$ROOT/config/settings.conf" ] && source "$ROOT/config/settings.conf"

hunt_stop_check

if [ "$SQLI_ENABLED" != "1" ]; then
  hunt_fatal "SQLi testing is disabled (config/settings.conf: SQLI_ENABLED=0). Set it to 1 yourself only after separately confirming the program's rules explicitly permit active SQL injection testing."
fi

ARGS=(); AUTHFLAG=auto
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1
  elif [ "$a" = "--no-auth" ]; then AUTHFLAG=0
  else ARGS+=("$a"); fi
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: sqlmap.sh <target-name> [url-file] [--auth]"; exit 1; }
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
hunt_require_cmd sqlmap

D="$ROOT/targets/$T"
URLFILE="${ARGS[1]:-$D/recon/gf_sqli.txt}"
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE"
COUNT=$(wc -l < "$URLFILE")
[ "$COUNT" -eq 0 ] && hunt_fatal "$URLFILE is empty -- nothing to test."

# Independent, per-URL scope re-check -- fail closed on the whole run if
# even one URL's host is not currently in the allowlist.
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
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" sqlmap)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
LOOT="$STAGE_DIR/output"
mkdir -p "$LOOT"

COOKIE_FILE=""
COOKIE_TMP=""
AUTH_STATUS="none"
if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated SQLmap requires a complete host-bound session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding. Re-authenticate."
  while IFS= read -r URL; do
    [ -z "$URL" ] && continue
    H="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated SQLmap URLs must use HTTPS on the standard port."
    [ "$H" = "$SESSION_HOST" ] || hunt_fatal "Authenticated SQLmap URLs must use the exact session host '$SESSION_HOST'."
  done < "$URLFILE"
  hunt_log "Auth enabled: decrypting saved session for '$T'"
  umask 077
  COOKIE_TMP="$(mktemp -d)"
  chmod 700 "$COOKIE_TMP"
  trap 'rm -rf "$COOKIE_TMP"' EXIT
  COOKIE_FILE="$COOKIE_TMP/live-cookies.txt"
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt host-bound session for '$T'"
    printf '%s\n' "${COOKIE_LINE#Cookie: }" > "$COOKIE_FILE"
    chmod 600 "$COOKIE_FILE"
    unset COOKIE_LINE
    AUTH_STATUS="enabled"
fi

echo "=============================================="
echo " Target:    $T"
echo " URL file:  $URLFILE ($COUNT URLs, all re-verified against scope allowlist)"
echo " Output:    $LOOT"
echo " Auth:      $AUTH_STATUS"
echo "=============================================="
echo "sqlmap actively sends injection payloads, not just probes."
echo "Confirm before continuing:"
echo "  1. Active SQLi testing is permitted (not just passive recon)"
echo "  2. You've reviewed the program's rate-limit / request-volume rules"
hunt_active_gate "sqlmap against $COUNT URL(s) in $T" || exit 1;

read -r -p "Risk level 1-3 (default 1, keep low unless explicitly cleared): " RISK
RISK="${RISK:-1}"
read -r -p "Test level 1-5 (default 1, higher = more requests): " LEVEL
LEVEL="${LEVEL:-1}"
read -r -p "Delay between requests in seconds (default 1, raise if rate-limited): " DELAY
DELAY="${DELAY:-1}"
read -r -p "Test one URL at a time for review, or batch all? [one/batch]: " MODE

COOKIEFLAG=()
[ -n "$COOKIE_FILE" ] && COOKIEFLAG=(--live-cookies "$COOKIE_FILE")

EXIT_CODE=0
if [ "$MODE" = "one" ]; then
  n=0
  while IFS= read -r URL; do
    n=$((n+1))
    hunt_stop_check
    echo; echo "---- [$n/$COUNT] $URL ----"
    read -r -p "Test this URL? (y/n/stop): " go
    [ "$go" = "stop" ] && { echo "Stopped by user."; break; }
    [ "$go" != "y" ] && continue
    sqlmap -u "$URL" --batch --level="$LEVEL" --risk="$RISK" --delay="$DELAY" \
      "${COOKIEFLAG[@]}" --output-dir="$LOOT" | tee -a "$LOOT/run_log.txt" || EXIT_CODE=$?
  done < "$URLFILE"
else
  hunt_info "Running sqlmap against all $COUNT URLs (level=$LEVEL risk=$RISK delay=${DELAY}s)"
  n=0
  while IFS= read -r URL; do
    n=$((n+1))
    hunt_stop_check
    echo "---- [$n/$COUNT] $URL ----" | tee -a "$LOOT/run_log.txt"
    sqlmap -u "$URL" --batch --level="$LEVEL" --risk="$RISK" --delay="$DELAY" \
      "${COOKIEFLAG[@]}" --output-dir="$LOOT" >> "$LOOT/run_log.txt" 2>&1 || EXIT_CODE=$?
  done < "$URLFILE"
fi
unset COOKIE_LINE
runner_mark_done "$STAGE_DIR" "$EXIT_CODE"

hunt_info "Done. Review results in $LOOT/run_log.txt and its per-host folders."
echo "A finding here still needs manual confirmation before reporting -- false"
echo "positives happen, especially at higher risk levels."

RCEFILE="$D/recon/gf_rce.txt"
if [ -s "$RCEFILE" ]; then
  hunt_recommend "sqlmap only covers SQL injection -- $RCEFILE has parameters recon flagged as possibly command-injection-prone, a different bug class entirely." \
    "commix (OS command injection -- separate tool, separate vuln class, not a sqlmap substitute)" \
    "bash modules/commix.sh $T $RCEFILE"
fi

exit "$EXIT_CODE"
