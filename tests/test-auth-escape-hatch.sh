#!/usr/bin/env bash
# Verifies the session-removal escape hatch: bash modules/auth.sh <target> clear
# actually removes a saved session (when confirmed), and honestly reports failure
# instead of claiming success when confirmation is declined or unavailable.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
LABEL="auth-escape-hatch-test-$$"
DATA="$ROOT/private/sessions/data/$LABEL.age"
META="$ROOT/private/sessions/metadata/$LABEL.meta"
cleanup() { rm -f "$DATA" "$META"; rm -rf "$ROOT/targets/$LABEL"; }
trap cleanup EXIT

PASS=0; FAIL=0
check() {
  if [ "$1" -eq 0 ]; then echo "PASS: $2"; PASS=$((PASS+1)); else echo "FAIL: $2"; FAIL=$((FAIL+1)); fi
}

make_fixture() {
  mkdir -p "$(dirname "$DATA")" "$(dirname "$META")"
  printf 'placeholder-encrypted-session' > "$DATA"
  printf 'label=%s\nhost=app.example.com\npayload_version=1\n' "$LABEL" > "$META"
}

# --- Declined/no-input case: must NOT delete, must NOT claim success ---
make_fixture
DECLINE_CODE=0
DECLINE_OUTPUT="$(bash "$ROOT/modules/auth.sh" "$LABEL" clear < /dev/null 2>&1)" || DECLINE_CODE=$?
check $([ "$DECLINE_CODE" -ne 0 ] && echo 0 || echo 1) "declined clear exits non-zero instead of claiming success"
check $(echo "$DECLINE_OUTPUT" | grep -q "was not cleared" && echo 0 || echo 1) "declined clear reports it was not cleared"
check $([ -s "$DATA" ] && [ -s "$META" ] && echo 0 || echo 1) "declined clear leaves the session files untouched"

# --- Confirmed case: must actually delete and report success ---
CLEAR_OUTPUT="$(printf 'YES\n' | bash "$ROOT/modules/auth.sh" "$LABEL" clear 2>&1)"
check $(echo "$CLEAR_OUTPUT" | grep -q "Cleared stored session and config for $LABEL" && echo 0 || echo 1) "confirmed clear reports the expected message"
check $([ ! -e "$DATA" ] && [ ! -e "$META" ] && echo 0 || echo 1) "confirmed clear actually removes the session files"

SHOW_OUTPUT="$(bash "$ROOT/modules/auth.sh" "$LABEL" show 2>&1 || true)"
check $(echo "$SHOW_OUTPUT" | grep -q "No session yet" && echo 0 || echo 1) "auth.sh show confirms no session remains (escape hatch is effective)"

echo
echo "auth escape-hatch tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
