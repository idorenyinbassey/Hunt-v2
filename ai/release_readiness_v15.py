#!/usr/bin/env python3
"""HUNT AI V15: deterministic, local-only architecture and release-readiness audit."""
import json
import os
import tempfile
from pathlib import Path

MAX_SOURCE_BYTES = 2 * 1024 * 1024

REQUIRED_FILES = [
    "ai/intelligence.py", "ai/intelligence_v2.py", "ai/intelligence_v3.py",
    "ai/intelligence_v4.py", "ai/intelligence_v5.py", "ai/intelligence_v6.py",
    "ai/intelligence_v7.py", "ai/workspace_v8.py", "ai/intelligence_v9.py",
    "ai/intelligence_v10.py", "ai/intelligence_v11.py", "ai/intelligence_v12.py",
    "ai/intelligence_v13.py", "ai/workspace_hub_v14.py", "ai/release_readiness_v15.py", "ai/hunt-ai.py",
    "ai/hunt-ai.sh", "hunt.sh", "tests/run.sh", "tests/test-hunt-ai-menu.sh", "tests/test-hunt-ai-release-readiness-v15.sh",
    "ai/README.md", "README.md", "docs/RELEASE_READINESS_V15.md",
]
VERSION_TESTS = ["tests/test-hunt-ai-intelligence.sh"] + [f"tests/test-hunt-ai-intelligence-v{i}.sh" for i in range(2, 15)]
BOUNDARY_MARKERS = {
    "AI controller": ("ai/hunt-ai.py", ("ALLOWED_MODULES", "trusted_bash_path", "configured_stop_file", '"APPROVE"')),
    "V12 non-executable preflight": ("ai/intelligence_v12.py", ('"execution_started": False', '"approval_granted": False', '"target_requests": False')),
    "V14 read-only hub": ("ai/workspace_hub_v14.py", ('"authorization_status": "not_assessed"', '"active_testing_permitted": False', '"target_requests": False')),
}
ROUTES = {
    "CLI command": ("ai/hunt-ai.py", 'elif args[0] == "release-readiness-v15"'),
    "AI menu option": ("hunt.sh", '17)'),
    "menu command route": ("hunt.sh", 'release-readiness-v15'),
    "V15 regression registration": ("tests/run.sh", "test-hunt-ai-release-readiness-v15.sh"),
    "V15 documentation": ("ai/README.md", "HUNT AI V15"),
    "V15 release guide": ("docs/RELEASE_READINESS_V15.md", "Final Architecture and Release Readiness"),
}


def _read(root, relative):
    path = root / relative
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def build_release_readiness_v15(root):
    """Check repository structure and declared integration contracts; no target or provider I/O."""
    root = Path(root).resolve()
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "status": "pass" if ok else "fail", "detail": detail})

    for relative in REQUIRED_FILES + VERSION_TESTS:
        content = _read(root, relative)
        add("file:" + relative, content is not None,
            "present, regular, readable file" if content is not None else "missing, symlinked, unreadable, or oversized")

    for name, (relative, markers) in BOUNDARY_MARKERS.items():
        content = _read(root, relative) or ""
        missing = [marker for marker in markers if marker not in content]
        add("boundary:" + name, not missing,
            "required static markers present" if not missing else "missing static markers: " + ", ".join(missing))

    for name, (relative, marker) in ROUTES.items():
        content = _read(root, relative) or ""
        add("integration:" + name, marker in content,
            "route or registration marker present" if marker in content else "route or registration marker missing")

    suite = _read(root, "tests/run.sh") or ""
    version_tests = ["test-hunt-ai-intelligence.sh"] + [f"test-hunt-ai-intelligence-v{i}.sh" for i in range(2, 15)]
    unregistered = [name for name in version_tests if name not in suite]
    add("integration:V1-V14 suite registration", not unregistered,
        "all V1-V14 test scripts registered" if not unregistered else "unregistered: " + ", ".join(unregistered))

    passed = sum(item["status"] == "pass" for item in checks)
    failed = len(checks) - passed
    return {
        "schema_version": 15,
        "engine": "HUNT AI Intelligence Engine V15",
        "review_mode": "static_local_architecture_and_release_readiness",
        "readiness_state": "static_checks_passed_operator_review_required" if failed == 0 else "blocked",
        "summary": {"total": len(checks), "passed": passed, "failed": failed},
        "checks": checks,
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "target_requests": False,
        "scanner_execution": False,
        "provider_invoked": False,
        "execution_plan_created": False,
        "approval_granted": False,
        "limitations": [
            "Static source-marker checks are regression tripwires, not proof of runtime security.",
            "This audit does not execute the regression suite, inspect the user's Termux environment, or verify GitHub Actions.",
            "A passing report is not a penetration-test authorization or a release certification.",
            "Operator review, full tests, CI, and device verification remain separate release gates.",
        ],
    }


def render_release_readiness_v15(report):
    lines = [
        "# HUNT AI V15 — Final Architecture and Release Readiness",
        "",
        f"- State: **{report['readiness_state']}**",
        f"- Static checks: **{report['summary']['passed']}/{report['summary']['total']} passed**",
        f"- Failed checks: **{report['summary']['failed']}**",
        "- Authorization: **not assessed**",
        "- Active testing permitted: **No**",
        "",
        "| Status | Check | Detail |",
        "|---|---|---|",
    ]
    for item in report["checks"]:
        lines.append(f"| {item['status']} | {item['name']} | {item['detail']} |")
    lines += ["", "## Release limitations", ""]
    lines.extend("- " + item for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_release_readiness_v15(root, report):
    root = Path(root).resolve()
    reports_root = root / "reports"
    directory = reports_root / "hunt-ai-release-readiness-v15"
    if reports_root.is_symlink() or directory.is_symlink():
        raise ValueError("V15 report directories must not be symlinks.")
    reports_root.mkdir(parents=True, exist_ok=True)
    if not reports_root.is_dir() or reports_root.is_symlink():
        raise ValueError("V15 reports path must be a regular directory.")
    directory.mkdir(exist_ok=True)
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError("V15 report output path must be a regular directory.")
    outputs = [
        (directory / "hunt-ai-release-readiness-v15.json", json.dumps(report, indent=2, sort_keys=True) + "\n"),
        (directory / "hunt-ai-release-readiness-v15.md", render_release_readiness_v15(report)),
    ]
    written = []
    for path, content in outputs:
        if path.is_symlink():
            raise ValueError("V15 report output must not be a symlink.")
        fd, temporary = tempfile.mkstemp(prefix=".v15-", dir=directory)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        written.append(path)
    return written
