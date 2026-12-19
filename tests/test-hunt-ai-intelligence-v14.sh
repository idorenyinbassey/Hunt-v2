#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from workspace_hub_v14 import build_workspace_hub_v14, render_workspace_hub_v14, save_workspace_hub_v14
root=pathlib.Path(sys.argv[2])
label,host="hub-workspace","app.example.test"
directory=root/"reports"/label
directory.mkdir(parents=True)
report=build_workspace_hub_v14(root,label,host)
assert report["schema_version"]==14
assert report["stage_summary"]["available"]==0
assert report["stage_summary"]["not_generated"]==12
assert report["authorization_status"]=="not_assessed"
assert report["target_requests"] is False and report["scanner_execution"] is False
assert report["provider_invoked"] is False and report["artifacts_modified"] is False
assert "analyze" in report["recommended_next_step"]
# A matching V1 artifact is recognized; a cross-bound artifact is not.
(directory/"hunt-ai-intelligence-v1.json").write_text(json.dumps({
 "schema_version":1,"workspace":label,"target":host}),encoding="utf-8")
report=build_workspace_hub_v14(root,label,host)
assert report["stages"][0]["status"]=="available"
assert report["stage_summary"]["available"]==1
# Unsafe symlinks and malformed/mismatched artifacts never count as available.
(directory/"hunt-ai-intelligence-v2.json").write_text("{broken",encoding="utf-8")
(directory/"hunt-ai-validation-v3.json").symlink_to(directory/"hunt-ai-intelligence-v1.json")
(directory/"hunt-ai-evidence-v4-manifest.json").write_text(json.dumps({
 "schema_version":4,"workspace":label,"target":"other.example.test"}),encoding="utf-8")
report=build_workspace_hub_v14(root,label,host)
assert report["stages"][1]["status"]=="invalid_json"
assert report["stages"][2]["status"]=="unsafe_symlink"
assert report["stages"][3]["status"]=="binding_or_schema_mismatch"
assert report["stage_summary"]["attention_required"]==3
md=render_workspace_hub_v14(report)
assert "Integrated Workspace Hub" in md and "not assessed" in md
written=save_workspace_hub_v14(root,label,report)
assert len(written)==2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# Saving again is deterministic and does not mutate source artifacts.
before=(directory/"hunt-ai-intelligence-v1.json").read_text()
save_workspace_hub_v14(root,label,report)
assert (directory/"hunt-ai-intelligence-v1.json").read_text()==before
print("HUNT AI Intelligence Engine V14 tests passed")
PY
