#!/usr/bin/env bash
# HUNT AI entry point. The Python controller never receives shell text from
# the model; it dispatches only fixed, allowlisted HUNT module commands.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
export HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"

hunt_stop_check
hunt_require_cmd python3
exec python3 "$ROOT/ai/hunt-ai.py" "$@"
