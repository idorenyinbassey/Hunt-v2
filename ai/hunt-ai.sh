#!/usr/bin/env bash
# HUNT AI entry point. Analysis is local/read-only; execution remains gated.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
export HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"

hunt_require_cmd python3
if [ "${1:-}" = "analyze" ]; then
  shift
  exec python3 "$ROOT/ai/analyze.py" "$@"
fi

hunt_stop_check
exec python3 "$ROOT/ai/hunt-ai.py" "$@"
