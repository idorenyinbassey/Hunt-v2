#!/usr/bin/env bash
# modules/fingerprint.sh — deeper web fingerprinting (nikto and/or whatweb)
# for when httpx's -tech-detect in recon.sh comes up thin. Both are
# noisier/slower than httpx, so this is an explicit follow-up step, not
# something recon.sh runs automatically.
# Usage: bash modules/fingerprint.sh <target-name> [url] [--auth]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

ARGS=(); AUTHFLAG=auto
for a in "$@"; do
  case "$a" in
    --auth) AUTHFLAG=1 ;;
    *) ARGS+=("$a") ;;
  esac
done
T="${ARGS[0]:-}"; SINGLE_URL="${ARGS[1]:-}"
[ -z "$T" ] && { echo "Usage: fingerprint.sh <target-name> [single-url] [--auth]"; exit 1; }
hunt_validate_label "$T"

if [ "$AUTHFLAG" = "auto" ]; then
  if [ -s "$ROOT/private/sessions/data/$T.age" ] &&
     [ -s "$ROOT/private/sessions/metadata/$T.meta" ]; then
    AUTHFLAG=1
  else
    AUTHFLAG=0
  fi
fi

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

COOKIE_TMP=""
COOKIE_JAR=""
NIKTO_CONF=""
if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated fingerprinting requires a complete saved session."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding."
  for URL in "${URLS[@]}"; do
    URL_HOST="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated fingerprinting requires HTTPS on the standard port."
    [ "$URL_HOST" = "$SESSION_HOST" ] || hunt_fatal "Fingerprint URL host '$URL_HOST' does not match saved session host '$SESSION_HOST'."
  done
  hunt_log "Auth enabled: decrypting saved session for '$T'"
  umask 077
  COOKIE_TMP="$(mktemp -d)"
  chmod 700 "$COOKIE_TMP"
  trap 'rm -rf "$COOKIE_TMP"' EXIT
  COOKIE_JAR="$COOKIE_TMP/whatweb.cookies"
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt saved session."
  printf '%s\n' "${COOKIE_LINE#Cookie: }" > "$COOKIE_JAR"
  chmod 600 "$COOKIE_JAR"
  unset COOKIE_LINE
  # Nikto has no --cookie-file flag; its only file-based way to receive
  # cookies is STATIC-COOKIE in a config file loaded via -config. Verified
  # directly against the actual installed Nikto (git-cloned by setup.sh,
  # not a distro package): -config loads ONLY the given file and skips the
  # normal cascade, but EXECDIR/PLUGINDIR/DBDIR are derived from the
  # script's own location regardless of which config loads, so a minimal
  # file containing only STATIC-COOKIE does not break plugin/database
  # discovery.
  NIKTO_CONF="$COOKIE_TMP/nikto.conf"
  STATIC_COOKIE=""
  IFS=';' read -ra NIKTO_COOKIE_PAIRS <<< "$(cat "$COOKIE_JAR")"
  for pair in "${NIKTO_COOKIE_PAIRS[@]}"; do
    pair="${pair#"${pair%%[![:space:]]*}"}"
    pair="${pair%"${pair##*[![:space:]]}"}"
    [ -n "$pair" ] || continue
    STATIC_COOKIE+="\"$pair\";"
  done
  printf 'STATIC-COOKIE=%s\n' "$STATIC_COOKIE" > "$NIKTO_CONF"
  chmod 600 "$NIKTO_CONF"
  unset STATIC_COOKIE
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

EXIT_CODE=0
n=0
for URL in "${URLS[@]}"; do
  n=$((n+1))
  hunt_stop_check
  HOST_SAFE=$(echo "$URL" | sed -E 's#https?://##; s#[/:]#_#g')
  echo "---- [$n/${#URLS[@]}] $URL ----"

  if [ "$CHOICE" = "1" ] || [ "$CHOICE" = "3" ]; then
    if command -v whatweb >/dev/null 2>&1; then
      WHATWEB_AUTH=()
      [ -z "$COOKIE_JAR" ] || WHATWEB_AUTH=(--cookiejar="$COOKIE_JAR")
      whatweb -a 3 "$URL" "${WHATWEB_AUTH[@]}" --log-json="$OUT/whatweb_${HOST_SAFE}.json" || EXIT_CODE=$?
    else
      hunt_warn "whatweb not installed -- skipping for $URL"
    fi
  fi

  if [ "$CHOICE" = "2" ] || [ "$CHOICE" = "3" ]; then
    if command -v nikto >/dev/null 2>&1; then
      NIKTO_AUTH_ARGS=()
      [ -z "$NIKTO_CONF" ] || NIKTO_AUTH_ARGS=(-config "$NIKTO_CONF")
      nikto -h "$URL" "${NIKTO_AUTH_ARGS[@]}" -output "$OUT/nikto_${HOST_SAFE}.txt" || EXIT_CODE=$?
    else
      hunt_warn "nikto not installed -- skipping for $URL"
    fi
  fi
done

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Results: $OUT/"
exit "$EXIT_CODE"
