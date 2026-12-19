#!/usr/bin/env python3
"""HUNT AI V5: local evidence lifecycle register and integrity reconciliation."""
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from intelligence import _report_directory
from intelligence_v4 import MANIFEST

MAX_FILES = 500
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
LEDGER = "hunt-ai-validation-v3-ledger.json"


def _digest(path):
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Evidence entry is not a regular file.")
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise ValueError("Evidence file exceeds 10 MiB.")
            digest.update(chunk)
    return size, digest.hexdigest()


def _inventory(directory):
    items = []
    total = 0
    for current, dirs, names in os.walk(directory, followlinks=False):
        dirs.sort()
        names.sort()
        if any((Path(current) / name).is_symlink() for name in dirs):
            raise ValueError("Symlinked evidence directories are not allowed.")
        for name in names:
            path = Path(current) / name
            if path.is_symlink() or name.startswith("."):
                raise ValueError("Symlinked or hidden evidence files are not allowed.")
            if len(items) >= MAX_FILES:
                raise ValueError("Evidence inventory exceeds 500 files.")
            size, digest = _digest(path)
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ValueError("Evidence inventory exceeds 100 MiB.")
            items.append({"path": path.relative_to(directory).as_posix(),
                          "size_bytes": size, "sha256": digest})
    return items


def _read_json(path, description, max_bytes=2 * 1024 * 1024):
    if path.is_symlink():
        raise ValueError(f"{description} is a symlink.")
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_size > max_bytes:
        raise ValueError(f"{description} is unsafe or too large.")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{description} is invalid JSON.") from exc


def build_report_v5(root, label, hostname):
    report_dir = _report_directory(Path(root).resolve(), label)
    evidence_dir = report_dir / "evidence"
    if evidence_dir.is_symlink():
        raise ValueError("Evidence directory is a symlink.")
    evidence_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(evidence_dir, 0o700)
    if not evidence_dir.resolve().is_relative_to(report_dir.resolve()):
        raise ValueError("Evidence directory escaped the workspace report directory.")

    current = _inventory(evidence_dir)
    manifest = _read_json(report_dir / MANIFEST, "V4 evidence manifest")
    ledger = _read_json(report_dir / LEDGER, "V3 analyst ledger")
    if manifest is not None and (
        not isinstance(manifest, dict) or manifest.get("schema_version") != 4
        or manifest.get("target") != hostname or manifest.get("workspace") != label
        or not isinstance(manifest.get("files"), list)
    ):
        raise ValueError("V4 manifest schema or workspace binding is invalid.")
    if ledger is not None and (
        not isinstance(ledger, dict) or ledger.get("schema_version") != 3
        or ledger.get("target") != hostname or ledger.get("workspace") != label
        or not isinstance(ledger.get("history"), list)
    ):
        raise ValueError("V3 ledger schema or workspace binding is invalid.")

    prior = {item["path"]: item for item in manifest["files"]} if manifest else {}
    live = {item["path"]: item for item in current}
    used_refs = set()
    for event in (ledger or {}).get("history", []):
        if not isinstance(event, dict):
            continue
        for ref in event.get("evidence_references", []):
            if isinstance(ref, str):
                used_refs.add(ref.removeprefix("evidence/"))
    records = []
    for item in current:
        path = item["path"]
        old = prior.get(path)
        if old is None:
            lifecycle = "not_in_previous_snapshot"
        elif old.get("sha256") == item["sha256"]:
            lifecycle = "present_unchanged"
        else:
            lifecycle = "changed_since_snapshot"
        linked = sorted(ref for ref in used_refs
                        if ref == path or ref.startswith(path + "#"))
        records.append({**item, "lifecycle": lifecycle,
                        "analyst_reference_count": len(linked),
                        "referenced_by_analyst_review": bool(linked)})
    missing = sorted(set(prior) - set(live))
    unreferenced = sum(1 for item in records if not item["referenced_by_analyst_review"])
    return {
        "schema_version": 5, "engine": "HUNT AI Intelligence Engine V5",
        "target": hostname, "workspace": label,
        "analysis_mode": "local_evidence_lifecycle_reconciliation",
        "target_requests": False, "scanner_execution": False, "model_invoked": False,
        "v3_ledger_available": ledger is not None,
        "v4_snapshot_available": manifest is not None,
        "summary": {
            "current_evidence_files": len(records),
            "referenced_files": len(records) - unreferenced,
            "unreferenced_files": unreferenced,
            "not_in_previous_snapshot": sum(x["lifecycle"] == "not_in_previous_snapshot" for x in records),
            "changed_since_snapshot": sum(x["lifecycle"] == "changed_since_snapshot" for x in records),
            "unchanged_since_snapshot": sum(x["lifecycle"] == "present_unchanged" for x in records),
            "missing_since_snapshot": len(missing),
            "analyst_review_events": len((ledger or {}).get("history", [])),
        },
        "evidence": records, "missing_since_snapshot": missing,
        "limitations": [
            "A reference match is a path/reference association, not proof that the evidence supports a claim.",
            "V4 SHA-256 comparison detects content changes but does not establish authorship or truth.",
            "A missing prior-snapshot file is reported, never automatically deleted or rewritten.",
            "Only local reports/<workspace>/evidence/ is inventoried; redact secrets before storing evidence.",
            "No target requests, scanner execution, or AI provider calls are made.",
        ],
    }


def render_markdown_v5(report):
    summary = report["summary"]
    lines = [
        "# HUNT AI Intelligence Engine V5", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        "- Mode: local evidence lifecycle reconciliation",
        "- Target requests: **No**", "- Scanner execution: **No**",
        "- Model invocation: **No**",
        f"- V3 analyst ledger: **{'available' if report['v3_ledger_available'] else 'not available'}**",
        f"- V4 integrity snapshot: **{'available' if report['v4_snapshot_available'] else 'not available'}**",
        "", "## Lifecycle summary", "", "| Metric | Count |", "|---|---:|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in summary.items())
    lines.extend(["", "## Evidence register", "",
                  "| Evidence path | Lifecycle | Analyst refs | SHA-256 |",
                  "|---|---|---:|---|"])
    for item in report["evidence"]:
        path = item["path"].replace("|", "%7C")
        lines.append(f"| `{path}` | {item['lifecycle']} | {item['analyst_reference_count']} | `{item['sha256']}` |")
    lines.extend(["", "## Missing since previous snapshot", ""])
    lines.extend(f"- `{path}`" for path in report["missing_since_snapshot"])
    if not report["missing_since_snapshot"]:
        lines.append("- None")
    lines.extend(["", "## Interpretation and limits", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v5(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-evidence-lifecycle-v5.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-evidence-lifecycle-v5.md": render_markdown_v5(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V5 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v5-", dir=str(directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
            os.replace(temporary, destination)
            written.append(destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return written
