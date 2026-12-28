#!/usr/bin/env bash
# modules/commix.sh — OS command injection testing. A different
# vulnerability class from sqlmap (command injection, not SQL injection),
# so this isn't a "fallback when sqlmap fails" in the literal sense --
# it's the automated tool for a gap sqlmap doesn't cover at all. Feeds
# off recon's gf_rce.txt the same way sqlmap.sh uses gf_sqli.txt.
# Usage: bash modules/commix.sh <target-name> [url-file] [--auth]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

# --- locate commix (never bundled; you supply it) ---
# The real commixproject/commix tool has no official pip package or binary
# install -- it's git-clone-and-run-as-a-python-script, same as XSStrike.
# (A PyPI package named "commix" does exist, but it's an unrelated,
# unofficial, near-empty wrapper from a different author -- installing it
# would silently give you a fake, so this never relies on `pip install
# commix` or a bare `commix` command on PATH.)
COMMIX_PATH="${COMMIX_PATH:-}"
if [ -z "$COMMIX_PATH" ]; then
  for cand in "$HOME/commix/commix.py" "$HOME/tools/commix/commix.py" "$ROOT/third_party/commix/commix.py"; do
    [ -f "$cand" ] && COMMIX_PATH="$cand" && break
  done
fi
[ -z "$COMMIX_PATH" ] && hunt_fatal "commix not found. Clone it yourself (git clone https://github.com/commixproject/commix) and either place it at \$HOME/commix/commix.py or set: export COMMIX_PATH=/path/to/commix.py"
hunt_require_cmd python3

ARGS=(); AUTHFLAG=auto
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1
  elif [ "$a" = "--no-auth" ]; then AUTHFLAG=0
  else ARGS+=("$a"); fi
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: commix.sh <target-name> [url-file] [--auth]"; exit 1; }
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
URLFILE="${ARGS[1]:-$D/recon/gf_rce.txt}"
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE (run modules/recon.sh first, or pass a file)"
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

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" commix)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

COOKIEFLAG=()
COOKIE_FILE=""
COOKIE_TMP=""
if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated commix requires a complete host-bound session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding. Re-authenticate."
  while IFS= read -r URL; do
    [ -z "$URL" ] && continue
    H="$(hunt_url_auth_host "$URL")" || hunt_fatal "Authenticated commix URLs must use HTTPS on the standard port."
    [ "$H" = "$SESSION_HOST" ] || hunt_fatal "Authenticated commix URLs must use the exact session host '$SESSION_HOST'."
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
    COOKIEFLAG=(--live-cookies="$COOKIE_FILE")
fi

echo "=============================================="
echo " Target:    $T"
echo " URL file:  $URLFILE ($COUNT URLs, all re-verified against scope allowlist)"
echo " commix:    $COMMIX_PATH"
echo " Output:    $OUT"
echo "=============================================="
echo "commix actively sends command-injection payloads, including ones that"
echo "execute commands if successful. This is higher-impact than SQLi testing:"
echo "a hit means arbitrary command execution on the target, not just a query."
hunt_active_gate "commix against $COUNT URL(s) in $T" || exit 1;

EXIT_CODE=0
n=0
while IFS= read -r URL; do
  n=$((n+1))
  hunt_stop_check
  echo "---- [$n/$COUNT] $URL ----"
  read -r -p "Test this URL? (y/n/stop): " go
  [ "$go" = "stop" ] && { echo "Stopped by user."; break; }
  [ "$go" != "y" ] && continue
  python3 "$COMMIX_PATH" --url="$URL" --batch "${COOKIEFLAG[@]}" \
    --output-dir="$OUT" | tee -a "$OUT/run_log.txt" || EXIT_CODE=$?
done < "$URLFILE"
unset COOKIEFLAG

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Review $OUT/run_log.txt. A hit here is high-severity -- confirm carefully and report promptly."
exit "$EXIT_CODE"
