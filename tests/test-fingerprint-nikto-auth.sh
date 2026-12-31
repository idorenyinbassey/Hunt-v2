#!/usr/bin/env bash
# Verifies Nikto actually receives the saved session's cookie via a
# file-based STATIC-COOKIE config (never on argv), matching WhatWeb's
# existing cookie-jar auto-attach in the same module, and that the
# unauthenticated path is unaffected.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HOST="app.example.com"
LABEL_AUTH="fingerprint-nikto-auth-test-$$"
LABEL_NOAUTH="fingerprint-nikto-noauth-test-$$"
TMP="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP" \
    "$ROOT/targets/$LABEL_AUTH" "$ROOT/runs/$LABEL_AUTH" \
    "$ROOT/targets/$LABEL_NOAUTH" "$ROOT/runs/$LABEL_NOAUTH"
  rm -f "$ROOT/private/sessions/data/$LABEL_AUTH.age" "$ROOT/private/sessions/metadata/$LABEL_AUTH.meta"
}
trap cleanup EXIT

PASS=0; FAIL=0
check() {
  if [ "$1" -eq 0 ]; then echo "PASS: $2"; PASS=$((PASS+1)); else echo "FAIL: $2"; FAIL=$((FAIL+1)); fi
}

mkdir -p "$TMP/bin"
printf '%s\n' "$HOST" > "$TMP/scope.txt"

export FAKE_AGE_STORE="$TMP/age-plaintext"
cat > "$TMP/bin/age" <<'AGE'
#!/usr/bin/env bash
out=""
decrypt=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) decrypt=1; shift ;;
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$decrypt" -eq 1 ]; then
  [ -s "$FAKE_AGE_STORE" ] || exit 1
  cat "$FAKE_AGE_STORE"
  exit 0
fi
[ -n "$out" ] || exit 1
cat > "$FAKE_AGE_STORE"
printf 'fake-age-ciphertext' > "$out"
AGE
chmod 700 "$TMP/bin/age"

export NIKTO_ARGV_LOG="$TMP/nikto-argv.log"
export NIKTO_CONF_CAPTURE="$TMP/nikto-conf-capture.txt"
cat > "$TMP/bin/nikto" <<'NIKTO'
#!/usr/bin/env bash
printf '%s\0' "$@" > "$NIKTO_ARGV_LOG"
config_next=0
for a in "$@"; do
  if [ "$config_next" -eq 1 ]; then
    cp "$a" "$NIKTO_CONF_CAPTURE" 2>/dev/null || true
    config_next=0
  fi
  [ "$a" = "-config" ] && config_next=1
done
exit 0
NIKTO
chmod 700 "$TMP/bin/nikto"

# No whatweb on this fake PATH -- forces CHOICE=2 (nikto only) to isolate it.
export PATH="$TMP/bin:$PATH"
export HUNT_SCOPE_FILE="$TMP/scope.txt"

# --- Authenticated path ---
printf 'Cookie: sessionid=abc123; csrftoken=xyz789\n' \
  | bash "$ROOT/core/session.sh" set-stdin "$LABEL_AUTH" "$HOST"

check $([ -s "$ROOT/private/sessions/data/$LABEL_AUTH.age" ] \
    && [ -s "$ROOT/private/sessions/metadata/$LABEL_AUTH.meta" ] \
    && echo 0 || echo 1) "session fixture created"

mkdir -p "$ROOT/targets/$LABEL_AUTH/recon"
printf 'https://%s/\n' "$HOST" > "$ROOT/targets/$LABEL_AUTH/recon/live.txt"

RUN_CODE=0
printf '2\n' | bash "$ROOT/modules/fingerprint.sh" "$LABEL_AUTH" --auth \
  > "$TMP/run-output.txt" 2>&1 || RUN_CODE=$?
check $([ "$RUN_CODE" -eq 0 ] && echo 0 || echo 1) "authenticated fingerprint run exits 0"

check $([ -s "$NIKTO_ARGV_LOG" ] && echo 0 || echo 1) "nikto was actually invoked"
check $(tr '\0' '\n' < "$NIKTO_ARGV_LOG" | grep -qx -- "-config" && echo 0 || echo 1) \
  "nikto was invoked with -config (file-based auth, not argv)"
check $([ -s "$NIKTO_CONF_CAPTURE" ] && echo 0 || echo 1) "the -config file actually exists and is non-empty"
check $(grep -q 'STATIC-COOKIE=' "$NIKTO_CONF_CAPTURE" 2>/dev/null && echo 0 || echo 1) \
  "the config file sets STATIC-COOKIE"
check $(grep -q '"sessionid=abc123"' "$NIKTO_CONF_CAPTURE" 2>/dev/null && echo 0 || echo 1) \
  "STATIC-COOKIE contains the session's sessionid"
check $(grep -q '"csrftoken=xyz789"' "$NIKTO_CONF_CAPTURE" 2>/dev/null && echo 0 || echo 1) \
  "STATIC-COOKIE contains the session's csrftoken"

if grep -aq 'sessionid=abc123' "$NIKTO_ARGV_LOG" 2>/dev/null; then
  check 1 "the cookie value never appears directly in nikto's argv"
else
  check 0 "the cookie value never appears directly in nikto's argv"
fi

# --- Unauthenticated path: a label with no session at all ---
rm -f "$NIKTO_ARGV_LOG" "$NIKTO_CONF_CAPTURE"
mkdir -p "$ROOT/targets/$LABEL_NOAUTH/recon"
printf 'https://%s/\n' "$HOST" > "$ROOT/targets/$LABEL_NOAUTH/recon/live.txt"

printf '2\n' | bash "$ROOT/modules/fingerprint.sh" "$LABEL_NOAUTH" > /dev/null 2>&1 || true
check $([ -s "$NIKTO_ARGV_LOG" ] && echo 0 || echo 1) "unauthenticated run still invokes nikto"
if tr '\0' '\n' < "$NIKTO_ARGV_LOG" 2>/dev/null | grep -qx -- "-config"; then
  check 1 "unauthenticated run does NOT pass -config (unchanged behavior)"
else
  check 0 "unauthenticated run does NOT pass -config (unchanged behavior)"
fi

echo
echo "fingerprint nikto-auth tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
