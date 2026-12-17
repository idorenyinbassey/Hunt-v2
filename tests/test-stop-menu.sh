#!/usr/bin/env bash
# Verify menu option 9 toggles the same configured STOP file as modules.
set -Eeuo pipefail
ROOT_REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ROOT="$TMP/hunt-root"
HUNT_STOP_FILE="$TMP/custom/safety.stop"
mkdir -p "$ROOT"
sed -n '/^stop_menu() {/,/^}/p' "$ROOT_REPO/hunt.sh" > "$TMP/stop-menu.sh"
source "$TMP/stop-menu.sh"

stop_menu >/dev/null
[ -f "$HUNT_STOP_FILE" ] || { echo "FAIL: menu did not create configured STOP file"; exit 1; }
[ ! -e "$ROOT/STOP" ] || { echo "FAIL: menu created the wrong STOP file"; exit 1; }

printf 'y\n' | stop_menu >/dev/null
[ ! -e "$HUNT_STOP_FILE" ] || { echo "FAIL: menu did not remove configured STOP file"; exit 1; }
echo "PASS: emergency STOP menu uses HUNT_STOP_FILE for activation and resume"
