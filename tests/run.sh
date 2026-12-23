#!/usr/bin/env bash
# Run HUNT V2's offline regression suite. No target traffic is generated.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

pass=0
fail=0
skip=0

run_test() {
  local script="$1"
  echo
  echo "===== $script ====="
  if bash "$ROOT/tests/$script"; then
    pass=$((pass + 1))
  else
    echo "FAILED: $script" >&2
    fail=$((fail + 1))
  fi
}

# Catch syntax errors before executing tests.
while IFS= read -r -d '' script; do
  if ! bash -n "$script"; then
    echo "Syntax check failed: $script" >&2
    fail=$((fail + 1))
  fi
done < <(find "$ROOT" -type f -name '*.sh' -not -path '*/.git/*' -print0)

run_test test-labels.sh
run_test test-scope.sh
run_test test-url-scope-parser.sh
run_test test-safety.sh
run_test test-stop-menu.sh
run_test test-runner.sh
run_test test-report.sh
run_test test-recon-failure-handling.sh
run_test test-nuclei-picker.sh
run_test test-auth-hardening.sh
run_test test-provider-adapter.sh
run_test test-provider-transport.sh
run_test test-gemini-adapter.sh
run_test test-provider-contract.sh
run_test test-provider-manager.sh
run_test test-provider-profiles.sh
run_test test-provider-runtime.sh
run_test test-request-budget.sh
run_test test-persistent-budget.sh
run_test test-provider-secrets.sh
run_test test-provider-policy.sh
run_test test-hybrid-router.sh
run_test test-hybrid-controller.sh
run_test test-routing-preferences.sh
run_test test-cloud-transfer.sh
run_test test-cloud-request-pipeline.sh
run_test test-cloud-consent.sh
run_test test-hunt-ai-controller.sh
run_test test-hunt-ai-intelligence.sh
run_test test-hunt-ai-intelligence-v2.sh
run_test test-hunt-ai-intelligence-v3.sh
run_test test-hunt-ai-intelligence-v4.sh
run_test test-hunt-ai-intelligence-v5.sh
run_test test-hunt-ai-intelligence-v6.sh
run_test test-hunt-ai-intelligence-v7.sh
run_test test-hunt-ai-intelligence-v8.sh
run_test test-hunt-ai-intelligence-v9.sh
run_test test-hunt-ai-intelligence-v10.sh
run_test test-hunt-ai-intelligence-v11.sh
run_test test-hunt-ai-intelligence-v12.sh
run_test test-hunt-ai-intelligence-v13.sh
run_test test-hunt-ai-intelligence-v14.sh
run_test test-hunt-ai-release-readiness-v15.sh
run_test test-hunt-ai-menu.sh

if command -v age >/dev/null 2>&1 && command -v expect >/dev/null 2>&1; then
  run_test test-provider-vault.sh
  run_test test-session.sh
else
  echo
  echo "SKIPPED: encrypted provider-vault and session tests require both age and expect."
  echo "Install them to exercise authenticated encryption and passphrase handling."
  skip=$((skip + 2))
fi

echo
echo "HUNT V2 regression summary: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
