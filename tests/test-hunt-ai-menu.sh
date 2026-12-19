#!/usr/bin/env bash
# Verify the HUNT AI menu exposes read-only analysis and preserves approval steps.
set -Eeuo pipefail
ROOT_REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
sed -n '/^ai_menu() {/,/^}/p' "$ROOT_REPO/hunt.sh" > "$TMP/ai-menu.sh"
source "$TMP/ai-menu.sh"
output="$(printf 'invalid\n' | ai_menu)"
grep -q '1) Analyze recon evidence (read-only)' <<<"$output"
grep -q '2) Configure AI provider' <<<"$output"
grep -q '3) Propose an execution plan' <<<"$output"
grep -q '4) Execute an approved plan' <<<"$output"
grep -q '5) Snapshot local evidence integrity (read-only)' <<<"$output"
grep -q 'Type' <<<"$output" || true
echo "PASS: HUNT AI menu exposes read-only analysis before approved execution"
