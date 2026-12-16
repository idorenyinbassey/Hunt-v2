#!/usr/bin/env bash
# modules/scan.sh — V2 wrapper around the original scan.sh (nmap + ffuf + arjun).
# Usage: bash modules/scan.sh <target-name>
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

ARGS=(); AUTHFLAG=0
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1; else ARGS+=("$a"); fi
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: scan.sh <target-name>"; exit 1; }
[ "$AUTHFLAG" = "1" ] && hunt_fatal "Authenticated fuzzing is temporarily disabled because ffuf/arjun expose header values in process arguments."
hunt_validate_label "$T"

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
  hunt_scope_check "$URL" >/dev/null 2>&1 || BAD_HOSTS+=("$URL")
done < "$LIVE"
if [ "${#BAD_HOSTS[@]}" -gt 0 ]; then
  hunt_fatal "Refusing to scan: $LIVE contains host(s) not in the current scope allowlist: ${BAD_HOSTS[*]}"
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" scan)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

echo "=============================================="
echo " Target:       $T"
echo " Live hosts:   $COUNT ($LIVE) -- all re-verified against scope allowlist"
echo " Wordlist:     $WORDLIST"
echo " Auth session: disabled (no credentials passed to scanner processes)"
echo "=============================================="
echo "nmap and ffuf send real traffic and probe beyond passive recon."
hunt_active_gate "port scan + directory/param fuzzing against $COUNT host(s) in $T" \
  || exit 1
[ ! -f "$WORDLIST" ] && hunt_fatal "Wordlist not found: $WORDLIST"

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
    hunt_run_guarded nmap -sT -Pn --top-ports 100 --max-rate "$RATE" -sV \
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
  read -r -p "Rate limit (req/sec, default 20, lower if program has strict limits): " FRATE
  FRATE="${FRATE:-20}"
  hunt_rate_limit_ok "$FRATE" "${MAX_FFUF_RATE:-30}" "ffuf rate" || EXIT_CODE=1
  if [ "$EXIT_CODE" -eq 0 ]; then
    n=0
    while IFS= read -r URL; do
      n=$((n+1))
      HOST_SAFE=$(echo "$URL" | sed -E 's#https?://##; s#[/:]#_#g')
      echo "---- [$n/$COUNT] $URL ----"
      hunt_stop_check
      hunt_run_guarded ffuf -u "${URL%/}/FUZZ" -w "$WORDLIST" -mc 200,204,301,302,307,401,403 -rate "$FRATE" -t 20 -silent -o "$D/loot/ffuf/${HOST_SAFE}.json" -of json || EXIT_CODE=$?
      [ "$EXIT_CODE" -eq 130 ] && break
    done < "$LIVE"
    hunt_info "ffuf done: $D/loot/ffuf/"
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
    hunt_stop_check
    hunt_run_guarded arjun -u "$URL" -oT "$D/loot/arjun/${HOST_SAFE}.txt" -t 5 || EXIT_CODE=$?
    [ "$EXIT_CODE" -eq 130 ] && break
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
