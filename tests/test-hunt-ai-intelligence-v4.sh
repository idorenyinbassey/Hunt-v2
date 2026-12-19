#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT/ai/intelligence.py" "$ROOT/ai/intelligence_v4.py" "$TMP" <<'PY'
import importlib.util,pathlib,sys
def load(n,p):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);sys.modules[n]=m;s.loader.exec_module(m);return m
base=load("intelligence",sys.argv[1]);v=load("intelligence_v4",sys.argv[2]);root=pathlib.Path(sys.argv[3]);label="v4-workspace";host="app.example.com";d=root/"reports"/label/"evidence";d.mkdir(parents=True)
(d/"a.txt").write_text("redacted sample\n")
r,p=v.snapshot_evidence_v4(root,label,host)
assert not r["previous_snapshot_available"] and r["summary"]["added"]==1 and p.stat().st_mode&0o077==0
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
r,_=v.snapshot_evidence_v4(root,label,host);assert r["summary"]["unchanged"]==1
(d/"a.txt").write_text("changed\n");(d/"b.txt").write_text("new\n")
r,_=v.snapshot_evidence_v4(root,label,host);assert r["summary"]["changed"]==1 and r["summary"]["added"]==1
(d/"b.txt").unlink();r,_=v.snapshot_evidence_v4(root,label,host);assert r["summary"]["missing"]==1
try:v.snapshot_evidence_v4(root,label,"other.example.com")
except ValueError:pass
else:raise AssertionError("cross-target reuse")
(d/"link").symlink_to(d/"a.txt")
try:v.snapshot_evidence_v4(root,label,host)
except ValueError:pass
else:raise AssertionError("symlink accepted")
print("HUNT AI Intelligence Engine V4 tests passed")
PY
