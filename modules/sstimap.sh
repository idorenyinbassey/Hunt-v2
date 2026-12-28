#!/usr/bin/env bash
# modules/sstimap.sh — Server-Side Template Injection (SSTI) detection,
# via SSTImap (https://github.com/vladko312/SSTImap). A different
# vulnerability class from sqlmap (SQLi) and commix (OS command
# injection) -- SSTI lets an attacker inject into the template engine
# itself (Jinja2, Mako, Twig, etc.), and several engines let that
# escalate straight to remote code execution.
#
# This is SSTImap, NOT the original tplmap (epinna/tplmap): that project
# is explicitly unmaintained and Python-2-only (its own README says so),
# and its pinned requirements.txt cannot build on current Python at all.
# SSTImap is the actively maintained, Python-3-compatible successor from
# the same lineage, with the same basic -u <url> usage plus more engines
# and an interactive exploitation mode tplmap never had.
#
# This script does NOT vendor or reimplement SSTImap -- it expects you to
# have it already (git clone https://github.com/vladko312/SSTImap && pip
# install -r requirements.txt), and just locates + invokes it, same as
# xsstrike.sh / commix.sh do for their own external tools.
#
# No gf pattern set in this toolkit tags SSTI-specific URLs (recon.sh's
# gf categories are idor/lfi/rce/redirect/sqli/ssrf/xss, not ssti), so
# this defaults to recon's full crawled urls.txt rather than a
# nonexistent gf_ssti.txt. Pass a narrower file yourself if you've
# already identified likely template-driven parameters by hand.
#
# Detection only by default (SSTImap's plain `-u` mode). Its
# `--os-shell`/interactive (`-i`) exploitation modes are NOT wired in
# here -- those drop you into an interactive session on the target,
# which doesn't fit this toolkit's non-interactive per-URL loop, and are
# a deliberate escalation step, not something to fire automatically on
# every URL in a batch. Run SSTImap directly yourself for that, against
# a single confirmed URL.
#
# Usage: bash modules/sstimap.sh <target-name> [url-file] [--auth]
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

# --- locate SSTImap (never bundled; you supply it) ---
SSTIMAP_PATH="${SSTIMAP_PATH:-}"
if [ -z "$SSTIMAP_PATH" ]; then
  for cand in "$HOME/SSTImap/sstimap.py" "$HOME/tools/SSTImap/sstimap.py" "$ROOT/third_party/SSTImap/sstimap.py"; do
    [ -f "$cand" ] && SSTIMAP_PATH="$cand" && break
  done
fi
[ -z "$SSTIMAP_PATH" ] && hunt_fatal "SSTImap not found. Clone it yourself (git clone https://github.com/vladko312/SSTImap) and either place it at \$HOME/SSTImap/sstimap.py or set: export SSTIMAP_PATH=/path/to/sstimap.py"
hunt_require_cmd python3

ARGS=(); AUTHFLAG=auto
for a in "$@"; do
  if [ "$a" = "--auth" ]; then AUTHFLAG=1
  elif [ "$a" = "--no-auth" ]; then AUTHFLAG=0
  else ARGS+=("$a"); fi
done
T="${ARGS[0]:-}"
[ -z "$T" ] && { echo "Usage: sstimap.sh <target-name> [url-file] [--auth]"; exit 1; }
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
URLFILE="${ARGS[1]:-$D/recon/urls.txt}"
[ ! -f "$URLFILE" ] && hunt_fatal "URL file not found: $URLFILE (run modules/recon.sh first, or pass a file)"
COUNT=$(wc -l < "$URLFILE")
[ "$COUNT" -eq 0 ] && hunt_fatal "$URLFILE is empty -- nothing to test."

# Independent, per-URL scope re-check -- same fail-closed pattern as
# every other active module. Does not trust that recon.sh already
# checked these.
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

# SSTImap has no documented cookie-file flag. Keep the cookie in a
# mode-600 private file, then inject it into Python's in-memory sys.argv
# through runpy. The OS process command line contains only file paths.
AUTH_TMP=""
COOKIE_HEADER_FILE=""
AUTH_ENABLED=0
if [ "$AUTHFLAG" = "1" ]; then
  if bash "$ROOT/core/session.sh" show "$T" >/dev/null 2>&1; then
    hunt_log "Auth enabled: decrypting saved session for '$T'"
    umask 077
    AUTH_TMP="$(mktemp -d)"
    chmod 700 "$AUTH_TMP"
    trap 'rm -rf "$AUTH_TMP"' EXIT
    COOKIE_HEADER_FILE="$AUTH_TMP/cookie.header"
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Failed to decrypt session for '$T'"
    printf '%s\n' "$COOKIE_LINE" > "$COOKIE_HEADER_FILE"
    chmod 600 "$COOKIE_HEADER_FILE"
    unset COOKIE_LINE
    AUTH_ENABLED=1
  else
    hunt_fatal "--auth requested but no stored session for '$T'. Authenticate again; refusing unauthenticated fallback."
  fi
fi

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" sstimap)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

echo "=============================================="
echo " Target:    $T"
echo " URL file:  $URLFILE ($COUNT URLs, all re-verified against scope allowlist)"
echo " SSTImap:   $SSTIMAP_PATH"
echo " Output:    $OUT"
echo "=============================================="
echo "SSTImap actively sends template-injection payloads. A confirmed hit on"
echo "several engines (Jinja2, Mako, Python/Ruby eval contexts) means remote"
echo "code execution on the target, not just a detection -- treat it like"
echo "commix's severity, not like a plain reflected-parameter finding."
hunt_active_gate "SSTImap against $COUNT URL(s) in $T" || exit 1

EXIT_CODE=0
n=0
while IFS= read -r URL; do
  n=$((n+1))
  hunt_stop_check
  echo "---- [$n/$COUNT] $URL ----" | tee -a "$OUT/run_log.txt"
  if [ "$AUTH_ENABLED" -eq 1 ]; then
    python3 - "$SSTIMAP_PATH" "$URL" "$COOKIE_HEADER_FILE" <<'PYEOF' >> "$OUT/run_log.txt" 2>&1 || EXIT_CODE=$?
import os, runpy, sys
script, url, cookie_file = sys.argv[1:]
with open(cookie_file, encoding="utf-8") as source:
    cookie = source.read().strip()
if cookie.lower().startswith("cookie:"):
    cookie = cookie.split(":", 1)[1].strip()
sys.path.insert(0, os.path.dirname(os.path.abspath(script)))
sys.argv = [script, "-u", url, "--cookie", cookie]
runpy.run_path(script, run_name="__main__")
PYEOF
  else
    python3 "$SSTIMAP_PATH" -u "$URL" \
      >> "$OUT/run_log.txt" 2>&1 || EXIT_CODE=$?
  fi
done < "$URLFILE"

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Done. Review $OUT/run_log.txt."
echo "A confirmed injection point here still needs manual review before"
echo "deciding whether to go further (SSTImap --os-shell or -i interactive"
echo "mode against that one specific URL, run by hand -- not something"
echo "this wrapper automates)."

exit "$EXIT_CODE"
