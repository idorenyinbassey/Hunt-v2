#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import pathlib, shutil, sys
source=pathlib.Path(sys.argv[1])
tmp=pathlib.Path(sys.argv[2])
sys.path.insert(0, str(source/"ai"))
from release_readiness_v15 import REQUIRED_FILES, VERSION_TESTS, build_release_readiness_v15, render_release_readiness_v15, save_release_readiness_v15
report=build_release_readiness_v15(source)
assert report["schema_version"] == 15
assert report["summary"]["failed"] == 0, [c for c in report["checks"] if c["status"] != "pass"]
assert report["readiness_state"] == "static_checks_passed_operator_review_required"
assert report["authorization_status"] == "not_assessed"
assert report["active_testing_permitted"] is False
assert report["target_requests"] is False and report["scanner_execution"] is False
assert report["provider_invoked"] is False and report["approval_granted"] is False
md=render_release_readiness_v15(report)
assert "Final Architecture and Release Readiness" in md
outputs=save_release_readiness_v15(tmp, report)
assert len(outputs) == 2 and all(p.exists() for p in outputs)
assert all(p.stat().st_mode & 0o077 == 0 for p in outputs)
# Refuse to write reports through a symlinked reports directory.
symlink_root=tmp/"symlink-root"
symlink_root.mkdir()
external=tmp/"external-reports"
external.mkdir()
(symlink_root/"reports").symlink_to(external, target_is_directory=True)
try:
    save_release_readiness_v15(symlink_root, report)
    raise AssertionError("V15 accepted a symlinked reports directory")
except ValueError:
    pass
# Fail closed when an expected component is absent or replaced with a symlink.
fixture=tmp/"fixture"
fixture.mkdir()
for relative in REQUIRED_FILES + VERSION_TESTS:
    src=source/relative
    dst=fixture/relative
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
(fixture/"ai"/"intelligence_v8.py").write_text("# intentionally absent V8 component\n")
# V8 is workspace_v8.py; remove the actual expected component.
(fixture/"ai"/"workspace_v8.py").unlink()
blocked=build_release_readiness_v15(fixture)
assert blocked["readiness_state"] == "blocked"
assert blocked["summary"]["failed"] >= 1
assert any(c["name"] == "file:ai/workspace_v8.py" and c["status"] == "fail" for c in blocked["checks"])
print("HUNT AI Intelligence Engine V15 tests passed")
PY
