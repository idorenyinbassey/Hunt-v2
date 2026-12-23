#!/usr/bin/env bash
# Verify the operator-facing AI menu routes real workflows without exposing engine versions.
set -Eeuo pipefail
ROOT_REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
sed -n '/^ai_menu_legacy() {/,/^}/p' "$ROOT_REPO/hunt.sh" > "$TMP/ai-menu.sh"
sed -n '/^ai_menu() {/,/^}/p' "$ROOT_REPO/hunt.sh" >> "$TMP/ai-menu.sh"
source "$TMP/ai-menu.sh"
ROOT="$TMP/mock-root"
bash() { printf 'MOCK_BASH'; printf ' <%s>' "$@"; }

output="$(printf 'invalid\n' | ai_menu)"
grep -q 'HUNT AI — Operator Workflows' <<<"$output"
grep -q '1) Assessment' <<<"$output"
grep -q '2) Findings and evidence' <<<"$output"
grep -q '3) Workspace and readiness' <<<"$output"
grep -q '4) AI settings' <<<"$output"
grep -q 'Invalid choice.' <<<"$output"
if grep -Eq 'V[0-9]+|architecture|release-readiness' <<<"$output"; then
  echo "FAIL: internal engine/version diagnostics leaked into operator menu" >&2
  exit 1
fi

output="$(printf '1\n1\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'MOCK_BASH <' <<<"$output"
grep -q 'ai/hunt-ai.sh> <analyze> <workspace-label> <app.example.com>' <<<"$output"

output="$(printf '1\n2\nworkspace-label\napp.example.com\nn\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <plan> <workspace-label> <app.example.com>' <<<"$output"

output="$(printf '1\n3\nPLAN-ID\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <execute> <PLAN-ID>' <<<"$output"
grep -q 'Review plan and approve execution' <<<"$output"

output="$(printf '2\n1\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <evidence-v4> <workspace-label> <app.example.com>' <<<"$output"
output="$(printf '2\n5\nworkspace-label\napp.example.com\nreport\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <case-report-v13> <workspace-label> <app.example.com>' <<<"$output"

output="$(printf '3\n1\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <workspaces-v8>' <<<"$output"
output="$(printf '3\n7\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <workspace-hub-v14> <workspace-label> <app.example.com>' <<<"$output"

output="$(printf '4\n1\n1\n' | ai_menu)"
grep -q 'HUNT AI operating mode' <<<"$output"
grep -q 'ai/hunt-ai.sh> <provider-cloud-consent> <disable>' <<<"$output"
grep -q 'ai/hunt-ai.sh> <configure>' <<<"$output"

output="$(printf '4\n1\n2\n2\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <provider-cloud-profile-set> <groq>' <<<"$output"
grep -q 'ai/hunt-ai.sh> <provider-cloud-key-set> <groq>' <<<"$output"
grep -q 'ai/hunt-ai.sh> <provider-cloud-consent> <enable>' <<<"$output"

output="$(printf '4\n2\ncloud\n' | ai_menu)"
grep -q 'Set routing preference' <<<"$output"
grep -q 'ai/hunt-ai.sh> <routing-preference> <cloud>' <<<"$output"

echo "PASS: HUNT AI operator menu exposes workflows and preserves existing routing"
