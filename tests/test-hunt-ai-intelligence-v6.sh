#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT/ai/intelligence.py" "$ROOT/ai/intelligence_v6.py" "$TMP" <<'PY'
import importlib.util, json, pathlib, sys
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
base=load("intelligence",sys.argv[1]); v6=load("intelligence_v6",sys.argv[2])
root=pathlib.Path(sys.argv[3]); label="v6-workspace"; host="app.example.com"
d=root/"reports"/label; d.mkdir(parents=True)
def put(name,obj): (d/name).write_text(json.dumps(obj))
put("hunt-ai-intelligence-v1.json",{"schema_version":1,"target":host,"workspace":label,"evidence":{"exact_host_url_count":4}})
put("hunt-ai-intelligence-v2.json",{"schema_version":2,"target":host,"workspace":label,"evidence_quality":{"unique_exact_host_candidates":2,"cross_category_correlations":1},"triage":{"leads":[
 {"candidate_url":"https://app.example.com/a?id=1","evidence_sources":["gf_idor.txt"],"triage_priority":"high","triage_score":65},
 {"candidate_url":"https://app.example.com/b?q=2","evidence_sources":["gf_xss.txt"],"triage_priority":"medium","triage_score":45}]}})
put("hunt-ai-validation-v3.json",{"schema_version":3,"target":host,"workspace":label,"ledger_event_count":1,"leads":[
 {"candidate_id":"0123456789abcdef","candidate_url":"https://app.example.com/a?id=1","evidence_sources":["gf_idor.txt"],"review_status":"needs_more_evidence"}],
 "history":[{"timestamp":"2026-12-01T10:00:00Z","candidate_id":"0123456789abcdef","status":"needs_more_evidence","reviewer":"analyst"}]})
put("hunt-ai-evidence-v4-manifest.json",{"schema_version":4,"target":host,"workspace":label,"created_at":"2026-12-01T09:00:00Z","summary":{"added":1,"changed":2,"missing":0}})
put("hunt-ai-evidence-lifecycle-v5.json",{"schema_version":5,"target":host,"workspace":label,"summary":{"current_evidence_files":3,"unreferenced_files":1}})
r=v6.build_report_v6(root,label,host)
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
assert len(r["task_queue"])==2 and r["task_queue"][0]["task_state"]=="gather_evidence"
assert r["task_queue"][1]["task_state"]=="review_candidate"
assert r["dashboard"]["exact_host_urls"]==4 and r["dashboard"]["evidence_changed_since_snapshot"]==2
assert len(r["timeline"])==2 and r["timeline"][0]["event_type"]=="evidence_integrity_snapshot"
assert "not vulnerability severity" in " ".join(r["limitations"])
md=v6.render_markdown_v6(r); assert "Analyst task queue" in md
written=v6.save_report_v6(root,label,r)
assert len(written)==2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# Missing sources are explicit; target/workspace mismatch fails closed.
(d/"hunt-ai-intelligence-v1.json").unlink()
r=v6.build_report_v6(root,label,host)
assert r["source_status"]["v1"]=="not_available"
put("hunt-ai-intelligence-v2.json",{"schema_version":2,"target":"other.example.com","workspace":label})
try: v6.build_report_v6(root,label,host)
except ValueError: pass
else: raise AssertionError("cross-target report reuse accepted")
print("HUNT AI Intelligence Engine V6 tests passed")
PY
