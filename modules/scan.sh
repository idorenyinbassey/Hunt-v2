#!/usr/bin/env bash
# modules/scan.sh — V2 wrapper around the original scan.sh (nmap + ffuf + arjun).
# Usage: bash modules/scan.sh <target-name> [--auth]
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

ARGS=(); AUTHFLAG=auto; SCAN_DATA=""
while (($#)); do
  case "$1" in
    --auth) AUTHFLAG=1; shift ;;
    --no-auth) AUTHFLAG=0; shift ;;
    --data) [ "$#" -ge 2 ] || hunt_fatal "--data requires a POST body"; SCAN_DATA="$2"; shift 2 ;;
    --data=*) SCAN_DATA="${1#*=}"; shift ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: scan.sh <target-name> [--auth]"; exit 1; }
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

# nmap is recommended-but-not-required: a missing/broken nmap shouldn't
# block ffuf/arjun from running, it should point at naabu instead.
hunt_require_cmd ffuf arjun
NMAP_AVAILABLE=1
command -v nmap >/dev/null 2>&1 || NMAP_AVAILABLE=0

D="$ROOT/targets/$T"
R="$D/recon"
LIVE="$R/live.txt"
WORDLIST="$HOME/wordlists/SecLists/Discovery/Web-Content/raft-medium-directories.txt"
[ -f "$WORDLIST" ] || WORDLIST="$HOME/wordlists/web/raft-medium-directories.txt"

[ ! -f "$LIVE" ] && hunt_fatal "No live.txt found at $LIVE. Run modules/recon.sh first."
COUNT=$(wc -l < "$LIVE")

# --- Independent scope re-check: scan.sh does NOT trust that recon.sh
# already validated these hosts. Every host in live.txt is re-checked
# against the current allowlist, and the whole run is refused (fail
# closed) if even one host is out of scope -- scope may have changed,
# or live.txt may have been hand-edited, since recon ran. ---
BAD_HOSTS=()
while IFS= read -r URL; do
  [ -z "$URL" ] && continue
  HOSTONLY="$(hunt_url_host "$URL")" || { BAD_HOSTS+=("$URL"); continue; }
  hunt_scope_check "$HOSTONLY" >/dev/null 2>&1 || BAD_HOSTS+=("$HOSTONLY")
done < "$LIVE"
if [ "${#BAD_HOSTS[@]}" -gt 0 ]; then
  hunt_fatal "Refusing to scan: $LIVE contains host(s) not in the current scope allowlist: ${BAD_HOSTS[*]}"
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" scan)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

AUTH_STATUS="none"
AUTH_TMP=""
COOKIE_HEADER_FILE=""
if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated scan requires a complete host-bound session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding. Re-authenticate."
  while IFS= read -r URL; do
    [ -z "$URL" ] && continue
    HOSTONLY="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated scan input must use HTTPS on the standard port."
    [ "$HOSTONLY" = "$SESSION_HOST" ] || hunt_fatal "Authenticated scan input must use the exact session host '$SESSION_HOST'."
  done < "$LIVE"
  hunt_log "Auth enabled: decrypting saved session for '$T'"
  umask 077
  AUTH_TMP="$(mktemp -d)"
  chmod 700 "$AUTH_TMP"
  trap 'rm -rf "$AUTH_TMP"' EXIT
  COOKIE_HEADER_FILE="$AUTH_TMP/cookie.header"
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt host-bound session for '$T'"
    printf '%s\n' "$COOKIE_LINE" > "$COOKIE_HEADER_FILE"
    chmod 600 "$COOKIE_HEADER_FILE"
    unset COOKIE_LINE
    AUTH_STATUS="enabled"
fi

build_raw_request() {
  local url="$1" output="$2" fuzz="$3"
  python3 - "$url" "$COOKIE_HEADER_FILE" "$output" "$fuzz" <<'PYEOF'
import sys
from urllib.parse import urlsplit
url, cookie_path, output, fuzz = sys.argv[1:]
u = urlsplit(url)
if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or u.password is not None:
    raise SystemExit("Invalid target URL.")
with open(cookie_path, encoding="utf-8") as source:
    cookie = source.read().strip()
if not cookie.lower().startswith("cookie:"):
    cookie = "Cookie: " + cookie
if any(ch in cookie for ch in "\r\n"):
    raise SystemExit("Invalid stored cookie header.")
path = u.path or "/"
if fuzz == "yes":
    path = path.rstrip("/") + "/FUZZ"
target = path + (("?" + u.query) if u.query else "")
with open(output, "w", encoding="utf-8", newline="") as request:
    request.write(f"GET {target} HTTP/1.1\r\nHost: {u.netloc}\r\n{cookie}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
print(u.scheme)
PYEOF
}

echo "=============================================="
echo " Target:       $T"
echo " Live hosts:   $COUNT ($LIVE) -- all re-verified against scope allowlist"
echo " Wordlist:     $WORDLIST"
echo " Auth session: $AUTH_STATUS"
echo "=============================================="
echo "nmap and ffuf send real traffic and probe beyond passive recon."
[ ! -f "$WORDLIST" ] && hunt_fatal "Wordlist not found: $WORDLIST"
POST_ARGS=(); ARJUN_POST_ARGS=()
if [ -n "$SCAN_DATA" ]; then POST_ARGS=(-X POST -d "$SCAN_DATA"); ARJUN_POST_ARGS=(-m POST -d "$SCAN_DATA"); fi

mkdir -p "$D/loot/nmap" "$D/loot/ffuf" "$D/loot/arjun"
ask(){ read -r -p "$1 (y/n): " a; [ "$a" = "y" ]; }

EXIT_CODE=0

# --- Stage 1: nmap (never uses auth -- it's not an HTTP tool) ---
if [ "$NMAP_AVAILABLE" = "0" ]; then
  hunt_recommend_offer "nmap isn't installed/available." \
    "naabu (fast port discovery, same role as nmap's port-finding step)" \
    -- "$ROOT/modules/naabu.sh" "$T"
elif ask "Run nmap service/version scan on all $COUNT hosts?"; then
  hunt_stop_check
  read -r -p "Rate limit (packets/sec, default 50, lower on mobile data): " RATE
  RATE="${RATE:-50}"
  hunt_rate_limit_ok "$RATE" "${MAX_NMAP_RATE:-100}" "nmap rate" || { EXIT_CODE=1; }
  if [ "$EXIT_CODE" -eq 0 ]; then
    sed -E 's#https?://##; s#/.*##' "$LIVE" | sort -u > "$D/loot/nmap/hosts.txt"
    HCOUNT=$(wc -l < "$D/loot/nmap/hosts.txt")
    hunt_info "Scanning $HCOUNT unique hosts (rate=$RATE)"
    nmap -sT -Pn --top-ports 100 --max-rate "$RATE" -sV \
      -iL "$D/loot/nmap/hosts.txt" \
      -oN "$D/loot/nmap/scan.txt" -oG "$D/loot/nmap/scan.grep" || EXIT_CODE=$?
    hunt_info "nmap done: $D/loot/nmap/scan.txt"
  fi
else
  hunt_info "Skipping nmap"
fi

# --- Stage 2: ffuf directory fuzzing ---
if [ "$EXIT_CODE" -eq 0 ] && ask "Run ffuf directory fuzzing on all $COUNT hosts?"; then
  hunt_stop_check
  if [ "$EXIT_CODE" -eq 0 ]; then
    n=0
    while IFS= read -r URL; do
      n=$((n+1))
      HOST_SAFE=$(echo "$URL" | sed -E 's#https?://##; s#[/:]#_#g')
      echo "---- [$n/$COUNT] $URL ----"
      if [ -n "$COOKIE_HEADER_FILE" ]; then
        REQ_FILE="$AUTH_TMP/ffuf-$n.request"
        REQ_PROTO="$(build_raw_request "$URL" "$REQ_FILE" yes)"
        chmod 600 "$REQ_FILE"
        ffuf -request "$REQ_FILE" -request-proto "$REQ_PROTO" -w "$WORDLIST" \
          "${POST_ARGS[@]}" -mc 200,204,301,302,307,401,403 -t 20 -s \
          -o "$D/loot/ffuf/${HOST_SAFE}.json" -of json || {
            EXIT_CODE=$?
            hunt_err "ffuf failed for $URL (exit $EXIT_CODE); stopping remaining scan stages"
            break
          }
      else
        ffuf -u "${URL%/}/FUZZ" -w "$WORDLIST" \
          ${SCAN_DATA:+-X POST -d "$SCAN_DATA"} -mc 200,204,301,302,307,401,403 -rate "$FRATE" -t 20 -s \
          -o "$D/loot/ffuf/${HOST_SAFE}.json" -of json || {
            EXIT_CODE=$?
            hunt_err "ffuf failed for $URL (exit $EXIT_CODE); stopping remaining scan stages"
            break
          }
      fi
    done < "$LIVE"
    if [ "$EXIT_CODE" -eq 0 ]; then
      hunt_info "ffuf done: $D/loot/ffuf/"
    else
      hunt_err "ffuf stage failed; partial output is in $D/loot/ffuf/"
    fi
  fi
else
  hunt_info "Skipping ffuf"
fi

# --- Stage 3: arjun parameter discovery ---
if [ "$EXIT_CODE" -eq 0 ] && ask "Run arjun parameter discovery on all $COUNT hosts?"; then
  hunt_stop_check
  n=0
  while IFS= read -r URL; do
    n=$((n+1))
    HOST_SAFE=$(echo "$URL" | sed -E 's#https?://##; s#[/:]#_#g')
    echo "---- [$n/$COUNT] $URL ----"
    if [ -n "$COOKIE_HEADER_FILE" ]; then
      REQ_FILE="$AUTH_TMP/arjun-$n.request"
      build_raw_request "$URL" "$REQ_FILE" no >/dev/null
      chmod 600 "$REQ_FILE"
      arjun -i "$REQ_FILE" "${ARJUN_POST_ARGS[@]}" -oT "$D/loot/arjun/${HOST_SAFE}.txt" 2>/dev/null
    else
      arjun -u "$URL" ${SCAN_DATA:+-m POST -d "$SCAN_DATA"} -oT "$D/loot/arjun/${HOST_SAFE}.txt" 2>/dev/null
    fi
  done < "$LIVE"
  hunt_info "arjun done: $D/loot/arjun/"
else
  [ "$EXIT_CODE" -eq 0 ] && hunt_info "Skipping arjun"
fi

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
if [ "$EXIT_CODE" -eq 0 ]; then
  hunt_info "All selected stages complete."
else
  hunt_err "scan stage reported a failure (exit $EXIT_CODE) -- check $D/loot/ for partial output"
fi
echo "  nmap:  $D/loot/nmap/scan.txt"
echo "  ffuf:  $D/loot/ffuf/"
echo "  arjun: $D/loot/arjun/"
echo "Review hits manually in Caido before treating any as a finding."

# --- Follow-up suggestions ---
if grep -q '^https:' "$LIVE" 2>/dev/null; then
  SAMPLE_HTTPS=$(grep '^https:' "$LIVE" | head -n1)
  hunt_recommend "Found HTTPS host(s) in this scan." \
    "tls.sh (TLS/cipher configuration check)" \
    "bash modules/tls.sh ${SAMPLE_HTTPS#https://} $T"
fi
if [ -f "$D/loot/ffuf" ] || [ -d "$D/loot/ffuf" ]; then
  HITS=$(find "$D/loot/ffuf" -name '*.json' 2>/dev/null | wc -l)
  if [ "$HITS" -gt 0 ]; then
    hunt_recommend "ffuf found directory hits worth a closer look." \
      "fingerprint.sh (whatweb/nikto for deeper fingerprinting of what's actually running)" \
      "bash modules/fingerprint.sh $T"
  fi
fi

exit "$EXIT_CODE"
