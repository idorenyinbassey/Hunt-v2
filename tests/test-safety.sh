#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/safety.sh"

pass=0; fail=0
STOPFILE="$ROOT/STOP"
rm -f "$STOPFILE"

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

# A long-running direct child must be stopped when STOP appears.
( hunt_run_guarded sleep 20 ) &
guard_pid=$!
sleep 1
touch "$STOPFILE"
if wait "$guard_pid"; then
  echo "FAIL: guarded child should return non-zero after STOP"; fail=$((fail+1))
else
  echo "PASS: guarded child interrupted by STOP"; pass=$((pass+1))
fi
rm -f "$STOPFILE"

echo
echo "safety tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
