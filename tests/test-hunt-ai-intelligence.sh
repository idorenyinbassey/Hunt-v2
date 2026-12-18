#!/usr/bin/env bash
# Offline regression tests for HUNT AI's read-only Intelligence Engine V1.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$ROOT/ai/intelligence.py" "$TMP" <<'PY'
import importlib.util
import json
import os
import pathlib
import sys

script, tmp = sys.argv[1:]
spec = importlib.util.spec_from_file_location("hunt_ai_intelligence", script)
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)
root = pathlib.Path(tmp)
recon = root / "targets" / "example-workspace" / "recon"
recon.mkdir(parents=True)

(recon / "subs.txt").write_text(
    "app.example.com\napi.example.com\napi.example.com\n", encoding="utf-8"
)
(recon / "live.txt").write_text(
    "https://app.example.com\nhttps://api.example.com\n", encoding="utf-8"
)
(recon / "urls.txt").write_text(
    "https://app.example.com/\n"
    "https://app.example.com/search?q=one\n"
    "https://app.example.com/search?q=one\n"
    "https://other.example.com/search?q=outside\n"
    "https://sub.app.example.com/search?q=subdomain\n"
    "https://user:pass@app.example.com/private?q=secret\n"
    "https://app.example.com:8443/custom?q=port\n"
    "https://app.example.com:/empty-port?q=bad\n",
    encoding="utf-8",
)
(recon / "httpx_full.txt").write_text(
    "https://app.example.com [200] [Example]\n", encoding="utf-8"
)
(recon / "gf_xss.txt").write_text(
    "https://app.example.com/search?q=xss\n"
    "https://outside.example.net/search?q=x\n", encoding="utf-8"
)
(recon / "gf_sqli.txt").write_text(
    "https://app.example.com/item?id=1\n", encoding="utf-8"
)

xs = root / "XSStrike" / "xsstrike.py"
xs.parent.mkdir()
xs.write_text("# test stub\n", encoding="utf-8")
ssti = root / "SSTImap" / "sstimap.py"
ssti.parent.mkdir()
ssti.write_text("# test stub\n", encoding="utf-8")

report = engine.build_report(
    root, "example-workspace", "app.example.com",
    xsstrike_path=str(xs), sstimap_path=str(ssti), dalfox_path="dalfox-test-stub",
)
evidence = report["evidence"]
assert evidence["files"]["subs.txt"]["nonblank_count"] == 3
assert evidence["files"]["subs.txt"]["unique_nonblank_count"] == 2
assert evidence["files"]["subs.txt"]["duplicate_count"] == 1
assert evidence["exact_host_url_count"] == 2
assert evidence["exact_host_query_url_count"] == 1
assert evidence["exact_host_gf_candidate_counts"]["gf_xss.txt"] == 1
assert evidence["exact_host_gf_candidate_counts"]["gf_sqli.txt"] == 1
assert report["tool_readiness"]["xsstrike"]["status"] == "ready"
assert report["tool_readiness"]["dalfox"]["status"] == "ready"
assert report["tool_readiness"]["sstimap"]["status"] == "ready"
assert report["scanner_execution"] is False
assert report["analysis_mode"] == "read_only"

markdown = engine.render_markdown(report, "Counts reviewed.")
assert "No" in markdown and "Scanner execution" in markdown
assert "Ollama commentary (unverified)" in markdown
written = engine.save_report(root, "example-workspace", report, "Counts reviewed.")
assert len(written) == 2
assert all(path.is_file() for path in written)
assert json.loads(written[0].read_text(encoding="utf-8"))["schema_version"] == 1
assert all(path.stat().st_mode & 0o077 == 0 for path in written)

# Missing, unsafe and oversized evidence is reported explicitly, never guessed.
(recon / "gf_rce.txt").write_text("", encoding="utf-8")
(recon / "gf_idor.txt").symlink_to(recon / "gf_sqli.txt")
(recon / "gf_lfi.txt").write_bytes(b"x" * (engine.MAX_FILE_BYTES + 1))
report = engine.build_report(
    root, "example-workspace", "app.example.com",
    xsstrike_path=str(xs), sstimap_path=str(ssti), dalfox_path=None,
)
assert report["evidence"]["files"]["gf_redirect.txt"]["status"] == "missing"
assert report["evidence"]["files"]["gf_idor.txt"]["status"] == "unsafe_symlink"
assert report["evidence"]["files"]["gf_lfi.txt"]["status"] == "too_large"

# Without exact-host query URLs SSTImap is not reported as ready.
(recon / "urls.txt").write_text("https://app.example.com/plain\n", encoding="utf-8")
report = engine.build_report(
    root, "example-workspace", "app.example.com",
    xsstrike_path=str(xs), sstimap_path=str(ssti), dalfox_path="dalfox-test-stub",
)
assert report["tool_readiness"]["sstimap"]["status"] == "no_candidates"
assert report["tool_readiness"]["sstimap"]["candidate_count"] == 0

# Missing required evidence is distinct from an empty, readable candidate file.
(recon / "urls.txt").unlink()
report = engine.build_report(
    root, "example-workspace", "app.example.com",
    xsstrike_path=str(xs), sstimap_path=str(ssti), dalfox_path="dalfox-test-stub",
)
assert report["tool_readiness"]["sstimap"]["status"] == "not_assessed"
assert report["tool_readiness"]["sstimap"]["candidate_count"] is None
(recon / "urls.txt").write_text("https://app.example.com/search?q=restored\\n", encoding="utf-8")

# A symlinked workspace component is rejected before reading.
link_root = root / "targets" / "linked-workspace"
link_root.symlink_to(root / "targets" / "example-workspace", target_is_directory=True)
try:
    engine.build_report(root, "linked-workspace", "app.example.com")
except ValueError:
    pass
else:
    raise AssertionError("symlinked workspace was accepted")

# Report directory symlinks are rejected.
reports = root / "reports"
reports.mkdir(exist_ok=True)
(report_target := reports / "linked-workspace").symlink_to(root / "targets" / "example-workspace", target_is_directory=True)
try:
    engine.save_report(root, "linked-workspace", report)
except ValueError:
    pass
else:
    raise AssertionError("symlinked report directory was accepted")

print("HUNT AI Intelligence Engine V1 tests passed")
PY
