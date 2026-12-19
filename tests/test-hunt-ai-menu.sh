#!/usr/bin/env bash
# Verify the HUNT AI menu exposes read-only analysis and routes evidence snapshots.
set -Eeuo pipefail
ROOT_REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
sed -n '/^ai_menu() {/,/^}/p' "$ROOT_REPO/hunt.sh" > "$TMP/ai-menu.sh"
source "$TMP/ai-menu.sh"
ROOT="$TMP/mock-root"
bash() { printf 'MOCK_BASH'; printf ' <%s>' "$@"; }
output="$(printf 'invalid\n' | ai_menu)"
grep -q '1) Analyze recon evidence (read-only)' <<<"$output"
grep -q '2) Configure AI provider' <<<"$output"
grep -q '3) Propose an execution plan' <<<"$output"
grep -q '4) Execute an approved plan' <<<"$output"
grep -q '5) Snapshot local evidence integrity (read-only)' <<<"$output"
grep -q '6) Review evidence lifecycle and links (read-only)' <<<"$output"
grep -q '7) Unified analyst dashboard and task queue (read-only)' <<<"$output"
grep -q '8) Generate structured case dossier (read-only)' <<<"$output"
output="$(printf '5\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'MOCK_BASH <' <<<"$output"
grep -q 'ai/hunt-ai.sh> <evidence-v4> <workspace-label> <app.example.com>' <<<"$output"
output="$(printf '6\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <evidence-v5> <workspace-label> <app.example.com>' <<<"$output"
output="$(printf '7\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <dashboard-v6> <workspace-label> <app.example.com>' <<<"$output"
output="$(printf '8\nworkspace-label\napp.example.com\n' | ai_menu)"
grep -q 'ai/hunt-ai.sh> <case-dossier-v7> <workspace-label> <app.example.com>' <<<"$output"
echo "PASS: HUNT AI menu exposes and routes V4-V7 analyst workflows"
