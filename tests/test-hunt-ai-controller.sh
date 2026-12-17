#!/usr/bin/env bash
# Offline tests for HUNT AI's non-bypassable action allowlist and scope gate.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HUNT_ROOT="$ROOT"
export HUNT_SCOPE_FILE="$TMP/scope.txt"
printf '%s\n' 'app.example.com' > "$HUNT_SCOPE_FILE"

python3 - "$ROOT/ai/hunt-ai.py" "$TMP" <<'PY'
import importlib.util, pathlib, shutil, sys
script, tmp = sys.argv[1:]
spec = importlib.util.spec_from_file_location("hunt_ai", script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.ROOT = pathlib.Path(tmp)
module.AI_DIR = pathlib.Path(tmp) / "private" / "ai"
module.PLANS = module.AI_DIR / "plans"
module.AUDIT = module.AI_DIR / "audit.jsonl"
(module.ROOT / "core").mkdir(parents=True, exist_ok=True)
shutil.copy(pathlib.Path(script).parent.parent / "core" / "common.sh", module.ROOT / "core" / "common.sh")
shutil.copy(pathlib.Path(script).parent.parent / "core" / "scope.sh", module.ROOT / "core" / "scope.sh")
module.scope_check("app.example.com")
try:
    module.scope_check("outside.example.net")
except SystemExit:
    pass
else:
    raise AssertionError("out-of-scope host passed the scope gate")

context = {"available_actions": [
    {"module": "recon", "auth": False},
    {"module": "dalfox", "auth": False},
    {"module": "sstimap", "auth": False},
]}
good = module.validate_plan({"summary": "Recon", "actions": [
    {"module": "recon", "auth": False, "reason": "Map in-scope hosts."}
]}, context)
assert good["actions"][0]["module"] == "recon"
second = module.validate_plan({"summary": "XSS second opinion", "actions": [
    {"module": "dalfox", "auth": False, "reason": "Independent XSS scanner."}
]}, context)
assert second["actions"][0]["module"] == "dalfox"
ssti = module.validate_plan({"summary": "SSTI detection", "actions": [
    {"module": "sstimap", "auth": False, "reason": "Detection-only check."}
]}, context)
assert ssti["actions"][0]["module"] == "sstimap"

for proposal in (
    {"summary": "bad", "actions": [{"module": "shell", "auth": False}]},
    {"summary": "bad", "actions": [{"module": "recon", "auth": True}]},
    {"summary": "bad", "actions": [{"module": "recon", "auth": "yes"}]},
    {"summary": "bad", "actions": [{"module": "recon", "auth": False, "reason": "x"}] * 4},
):
    try:
        module.validate_plan(proposal, context)
    except SystemExit:
        pass
    else:
        raise AssertionError("unsafe model plan was accepted")
module.validate_label("app.example.com")
for label in ("../escape", "/tmp/x", "bad label"):
    try:
        module.validate_label(label)
    except SystemExit:
        pass
    else:
        raise AssertionError("unsafe label was accepted")
print("HUNT AI controller validation tests passed.")
PY
echo "test-hunt-ai-controller.sh: PASS"
