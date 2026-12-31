#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
TEST_TMP="$(mktemp -d)"
STOPFILE="$TEST_TMP/STOP"
export HUNT_STOP_FILE="$STOPFILE"
trap 'rm -rf "$TEST_TMP"' EXIT
source "$ROOT/core/safety.sh"

pass=0; fail=0

# With STOP absent, the check should succeed (exit 0, no fatal).
if (hunt_stop_check) 2>/dev/null; then
  echo "PASS: stop check passes when STOP is absent"; pass=$((pass+1))
else
  echo "FAIL: stop check should pass when STOP is absent"; fail=$((fail+1))
fi

# With STOP present, the check must be fatal (subshell exits non-zero).
touch "$STOPFILE"
if (hunt_stop_check) 2>/dev/null; then
  echo "FAIL: stop check should fail when STOP is present"; fail=$((fail+1))
else
  echo "PASS: stop check fails when STOP is present"; pass=$((pass+1))
fi
rm -f "$STOPFILE"

# Rate limit ceiling checks
if (source "$ROOT/core/common.sh"; hunt_rate_limit_ok 20 50 test) >/dev/null 2>&1; then
  echo "PASS: rate within ceiling accepted"; pass=$((pass+1))
else
  echo "FAIL: rate within ceiling should be accepted"; fail=$((fail+1))
fi
if (source "$ROOT/core/common.sh"; hunt_rate_limit_ok 999 50 test) >/dev/null 2>&1; then
  echo "FAIL: rate above ceiling should be rejected"; fail=$((fail+1))
else
  echo "PASS: rate above ceiling rejected"; pass=$((pass+1))
fi


# Autonomous active operations skip repeated confirmation, but still check STOP.
confirm_calls=0
hunt_confirm() {
  confirm_calls=$((confirm_calls + 1))
  return 0
}
export HUNT_AI_AUTONOMOUS=1
if hunt_active_gate "autonomous test" 2>/dev/null; then
  echo "PASS: autonomous active gate proceeds"; pass=$((pass+1))
else
  echo "FAIL: autonomous active gate should proceed"; fail=$((fail+1))
fi
if [ "$confirm_calls" -eq 0 ]; then
  echo "PASS: autonomous active gate skips confirmation"; pass=$((pass+1))
else
  echo "FAIL: autonomous active gate prompted"; fail=$((fail+1))
fi

touch "$STOPFILE"
if (hunt_active_gate "autonomous STOP test") 2>/dev/null; then
  echo "FAIL: autonomous mode must not bypass STOP"; fail=$((fail+1))
else
  echo "PASS: STOP still blocks autonomous active operation"; pass=$((pass+1))
fi
rm -f "$STOPFILE"
unset HUNT_AI_AUTONOMOUS

if hunt_active_gate "manual confirmation test" 2>/dev/null; then
  echo "PASS: manual active gate accepts confirmation"; pass=$((pass+1))
else
  echo "FAIL: manual active gate should accept confirmation"; fail=$((fail+1))
fi
if [ "$confirm_calls" -eq 1 ]; then
  echo "PASS: manual active gate still requires confirmation"; pass=$((pass+1))
else
  echo "FAIL: manual active gate did not request confirmation"; fail=$((fail+1))
fi

echo
echo "safety tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
