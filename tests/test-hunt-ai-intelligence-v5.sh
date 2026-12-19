#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT/ai/intelligence.py" "$ROOT/ai/intelligence_v4.py" "$ROOT/ai/intelligence_v5.py" "$TMP" <<'PY'
import importlib.util, json, pathlib, sys
def load(name, path):
    spec=importlib.util.spec_from_file_location(name,path); mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
base=load("intelligence",sys.argv[1]); v4=load("intelligence_v4",sys.argv[2]); v5=load("intelligence_v5",sys.argv[3])
root=pathlib.Path(sys.argv[4]); label="v5-workspace"; host="app.example.com"
report_dir=root/"reports"/label; evidence=report_dir/"evidence"; evidence.mkdir(parents=True)
(evidence/"response.txt").write_text("redacted response\n")
# A prior snapshot establishes the baseline.
v4.snapshot_evidence_v4(root,label,host)
ledger={"schema_version":3,"target":host,"workspace":label,"history":[
 {"candidate_id":"0123456789abcdef","evidence_references":["response.txt#L1"],"status":"needs_more_evidence"}]}
(report_dir/"hunt-ai-validation-v3-ledger.json").write_text(json.dumps(ledger))
r=v5.build_report_v5(root,label,host)
assert r["v3_ledger_available"] and r["v4_snapshot_available"]
assert r["summary"]["referenced_files"]==1
assert r["evidence"][0]["lifecycle"]=="present_unchanged"
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
(evidence/"response.txt").write_text("changed response\n")
(evidence/"new.txt").write_text("new evidence\n")
r=v5.build_report_v5(root,label,host)
assert r["summary"]["changed_since_snapshot"]==1
assert r["summary"]["not_in_previous_snapshot"]==1
(evidence/"response.txt").unlink()
r=v5.build_report_v5(root,label,host)
assert r["missing_since_snapshot"]==["response.txt"]
assert r["summary"]["unreferenced_files"]==1
md=v5.render_markdown_v5(r); assert "local evidence lifecycle reconciliation" in md
written=v5.save_report_v5(root,label,r)
assert len(written)==2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
try: v5.build_report_v5(root,label,"other.example.com")
except ValueError: pass
else: raise AssertionError("cross-target manifest/ledger reuse accepted")
print("HUNT AI Intelligence Engine V5 tests passed")
PY
