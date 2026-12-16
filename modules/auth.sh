#!/usr/bin/env bash
# modules/auth.sh — V2 wrapper around the original auth.sh. The login flow
# itself (fetch page, extract CSRF, POST credentials, verify) is unchanged.
# What changes: the resulting Cookie header goes into the age-encrypted
# session store (core/session.sh), not a plaintext loot/auth/*.txt file,
# and the target host is checked against scope before any request is sent.
# Usage: bash modules/auth.sh <target-name> <login|test|show|clear>
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

T="${1:-}"; ACTION="${2:-login}"
[ -z "$T" ] && { echo "Usage: auth.sh <target-name> <login|test|show|clear>"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T/loot/auth"
mkdir -p "$D"
CONF="$D/config.env"   # non-secret: URLs, field names -- fine as plaintext

case "$ACTION" in
  clear)
    bash "$ROOT/core/session.sh" delete "$T" || true
    rm -f "$CONF"
    echo "Cleared stored session and config for $T"
    exit 0 ;;
  show)
    if bash "$ROOT/core/session.sh" show "$T" 2>/dev/null; then
      :
    else
      echo "No session yet. Run: bash modules/auth.sh $T login"
    fi
    exit 0 ;;
  test)
    [ -f "$CONF" ] || { echo "No saved config; run login first."; exit 1; }
    source "$CONF"
    [ -z "${TEST_URL:-}" ] && { echo "No TEST_URL saved; run login first."; exit 1; }
    hunt_url_require_http "$TEST_URL" || hunt_fatal "Saved TEST_URL must be an absolute HTTP(S) URL"
    hunt_scope_require "$TEST_URL"
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T")" || hunt_fatal "Failed to decrypt session for '$T'"
    TEST_TMP="$(mktemp -d)"
    chmod 700 "$TEST_TMP"
    trap 'rm -rf "$TEST_TMP"' EXIT
    HEADER_FILE="$TEST_TMP/headers.txt"
    printf '%s\n' "$COOKIE_LINE" > "$HEADER_FILE"
    chmod 600 "$HEADER_FILE"
    unset COOKIE_LINE
    CODE=$(curl -s -o "$TEST_TMP/body.html" -w "%{http_code}" -H "@$HEADER_FILE" "$TEST_URL")
    echo "Status: $CODE"
    if [ -n "${SUCCESS_STRING:-}" ]; then
      if grep -q "$SUCCESS_STRING" "$TEST_TMP/body.html"; then
        echo "Session looks valid (success string found)"
      else
        echo "Session may be expired -- rerun: bash modules/auth.sh $T login"
      fi
    fi
    rm -rf "$TEST_TMP"
    exit 0 ;;
  login) ;;
  *) echo "Unknown action: $ACTION"; exit 1 ;;
esac

echo "=============================================="
echo " Session/cookie-aware login — target: $T"
echo "=============================================="
echo "This sends a real login request to the target. Confirm:"
echo "  1. This host and login flow are in written scope"
echo "  2. You're using a test/authorized account, not a real user's credentials"
hunt_confirm "Confirm both of the above" || { echo "Aborted."; exit 1; }

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" auth)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

[ -f "$CONF" ] && source "$CONF"   # reuse previous answers as defaults

read -r -p "Login page URL (GET) [${LOGIN_PAGE:-none}]: " IN
LOGIN_PAGE="${IN:-$LOGIN_PAGE}"
read -r -p "Login POST URL [${LOGIN_POST:-$LOGIN_PAGE}]: " IN
LOGIN_POST="${IN:-${LOGIN_POST:-$LOGIN_PAGE}}"

# Require absolute HTTP(S) URLs and independently check both endpoints.
hunt_url_require_http "$LOGIN_PAGE" || hunt_fatal "Login page must be an absolute HTTP(S) URL"
hunt_url_require_http "$LOGIN_POST" || hunt_fatal "Login POST endpoint must be an absolute HTTP(S) URL"
hunt_scope_require "$LOGIN_PAGE"
hunt_scope_require "$LOGIN_POST"

read -r -p "Username field name [${USER_FIELD:-username}]: " IN
USER_FIELD="${IN:-${USER_FIELD:-username}}"
read -r -p "Password field name [${PASS_FIELD:-password}]: " IN
PASS_FIELD="${IN:-${PASS_FIELD:-password}}"
read -r -p "Username: " USERNAME
read -r -s -p "Password: " PASSWORD; echo
read -r -p "CSRF token field name (blank if none) [${CSRF_FIELD:-}]: " IN
CSRF_FIELD="${IN:-$CSRF_FIELD}"
read -r -p "A URL to verify login against (e.g. /dashboard) [${TEST_URL:-}]: " IN
TEST_URL="${IN:-$TEST_URL}"
if [ -n "$TEST_URL" ]; then
  hunt_url_require_http "$TEST_URL" || hunt_fatal "Verification URL must be an absolute HTTP(S) URL"
  hunt_scope_require "$TEST_URL"
fi
read -r -p "A string only present when logged in (e.g. 'Logout') [${SUCCESS_STRING:-}]: " IN
SUCCESS_STRING="${IN:-$SUCCESS_STRING}"

hunt_stop_check
# Ephemeral cookie jar lives only for the duration of this login flow.
TMPDIR_JAR="$(mktemp -d)"
JAR="$TMPDIR_JAR/cookies.txt"
trap 'code=$?; shred -u "$JAR" 2>/dev/null || rm -f "$JAR"; rm -rf "$TMPDIR_JAR"; runner_mark_done "$STAGE_DIR" "$code"' EXIT

hunt_info "Fetching login page"
curl -s -c "$JAR" -b "$JAR" -A "Mozilla/5.0" "$LOGIN_PAGE" -o "$TMPDIR_JAR/login_page.html"

CSRF_VALUE=""
if [ -n "$CSRF_FIELD" ]; then
  hunt_info "Extracting CSRF token ($CSRF_FIELD)"
  CSRF_VALUE=$(python3 - "$TMPDIR_JAR/login_page.html" "$CSRF_FIELD" << 'PYEOF'
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
field = re.escape(sys.argv[2])
m = re.search(rf'name=["\']{field}["\'][^>]*value=["\']([^"\']+)["\']', html)
if not m:
    m = re.search(rf'value=["\']([^"\']+)["\'][^>]*name=["\']{field}["\']', html)
print(m.group(1) if m else "")
PYEOF
)
  if [ -z "$CSRF_VALUE" ]; then
    hunt_warn "Token not found automatically. Check $TMPDIR_JAR/login_page.html by hand (this directory is deleted when the script exits)."
  else
    echo "Found CSRF token: ${CSRF_VALUE:0:12}..."
  fi
fi

hunt_info "Submitting login"
POSTDATA="${USER_FIELD}=${USERNAME}&${PASS_FIELD}=${PASSWORD}"
[ -n "$CSRF_FIELD" ] && [ -n "$CSRF_VALUE" ] && POSTDATA="${POSTDATA}&${CSRF_FIELD}=${CSRF_VALUE}"

HTTP_CODE=$(curl -s -o "$TMPDIR_JAR/login_response.html" -w "%{http_code}" \
  -c "$JAR" -b "$JAR" -A "Mozilla/5.0" -e "$LOGIN_PAGE" \
  --data "$POSTDATA" "$LOGIN_POST")
unset PASSWORD POSTDATA
echo "Login response status: $HTTP_CODE"

# Save NON-SECRET config for reuse by test/show. Password was never
# written to disk; it's unset above and never touches $CONF.
cat > "$CONF" <<CFG
LOGIN_PAGE="$LOGIN_PAGE"
LOGIN_POST="$LOGIN_POST"
USER_FIELD="$USER_FIELD"
PASS_FIELD="$PASS_FIELD"
CSRF_FIELD="$CSRF_FIELD"
TEST_URL="$TEST_URL"
SUCCESS_STRING="$SUCCESS_STRING"
CFG
chmod 600 "$CONF"

if [ -n "$TEST_URL" ] && [ -n "$SUCCESS_STRING" ]; then
  hunt_info "Verifying session"
  curl -s -b "$JAR" "$TEST_URL" -o "$TMPDIR_JAR/test_page.html"
  grep -q "$SUCCESS_STRING" "$TMPDIR_JAR/test_page.html" \
    && echo "Login verified: success string found." \
    || hunt_warn "Login NOT verified -- check field names, CSRF handling, or cookie jar."
fi

COOKIE_STR=$(awk -F'\t' 'NF==7 {printf "%s=%s; ", $6, $7}' "$JAR" | sed 's/; $//')
if [ -z "$COOKIE_STR" ]; then
  hunt_fatal "No cookies were set -- login likely failed. Nothing stored."
fi
COOKIE_LINE="Cookie: $COOKIE_STR"
unset COOKIE_STR

hunt_info "Encrypting session for storage (you'll be asked for an encryption passphrase)"
printf '%s\n' "$COOKIE_LINE" | bash "$ROOT/core/session.sh" set-stdin "$T"
unset COOKIE_LINE
# trap above wipes the plaintext jar/html files on exit.

hunt_info "Session saved (encrypted)."
echo "Use it with:"
echo "  Authenticated scanner options are temporarily disabled pending protected credential-file support."
echo "  bash modules/auth.sh $T test      # re-verify it's still valid"
echo "  bash core/session.sh get $T       # decrypt and view it directly"
