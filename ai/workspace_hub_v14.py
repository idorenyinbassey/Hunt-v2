#!/usr/bin/env python3
"""HUNT AI V14: deterministic local workflow hub for analyst usability."""
import json
from pathlib import Path
from intelligence import _report_directory

MAX_BYTES = 5 * 1024 * 1024
STAGES = [
    (1, "Evidence inventory", "hunt-ai-intelligence-v1.json", "analyze"),
    (2, "Evidence correlation", "hunt-ai-intelligence-v2.json", "analyze-v2"),
    (3, "Analyst review register", "hunt-ai-validation-v3.json", "review-v3"),
    (4, "Evidence integrity snapshot", "hunt-ai-evidence-v4-manifest.json", "evidence-v4"),
    (5, "Evidence lifecycle", "hunt-ai-evidence-lifecycle-v5.json", "evidence-v5"),
    (6, "Analyst dashboard", "hunt-ai-dashboard-v6.json", "dashboard-v6"),
    (7, "Case dossier", "hunt-ai-case-dossier-v7.json", "case-dossier-v7"),
    (9, "Assessment readiness", "hunt-ai-assessment-readiness-v9.json", "readiness-v9"),
    (10, "Workflow orchestration", "hunt-ai-analyst-workflow-v10.json", "orchestrate-v10"),
    (11, "Advisory assessment plan", "hunt-ai-assessment-plan-v11.json", "assessment-plan-v11"),
    (12, "Execution preflight", "hunt-ai-execution-preflight-v12.json", "execution-preflight-v12"),
    (13, "Case/remediation report", "hunt-ai-case-remediation-v13.json", "case-report-v13"),
]


def _inspect(path, version, label, hostname):
    if path.is_symlink():
        return "unsafe_symlink"
    if not path.exists():
        return "not_generated"
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        return "unsafe_or_too_large"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return "invalid_json"
    if (not isinstance(data, dict) or data.get("schema_version") != version
            or data.get("workspace") != label or data.get("target") != hostname):
        return "binding_or_schema_mismatch"
    return "available"


def build_workspace_hub_v14(root, label, hostname):
    """Inspect existing local workflow artifacts; never regenerate or execute them."""
    directory = _report_directory(Path(root).resolve(), label)
    stages = []
    for version, title, filename, command in STAGES:
        status = _inspect(directory / filename, version, label, hostname)
        stages.append({
            "version": version, "title": title, "artifact": filename,
            "status": status, "command": f"bash ai/hunt-ai.sh {command} {label} {hostname}",
        })
    first_missing = next((item for item in stages if item["status"] != "available"), None)
    if first_missing:
        next_step = first_missing["command"] if first_missing["status"] == "not_generated" else (
            "Review and repair the local artifact: " + first_missing["artifact"]
        )
    else:
        next_step = "Review the V13 case/remediation report and operator-owned case events."
    return {
        "schema_version": 14,
        "engine": "HUNT AI Intelligence Engine V14",
        "workspace": label,
        "target": hostname,
        "analysis_mode": "local_workflow_integration",
        "stage_summary": {
            "total": len(stages),
            "available": sum(item["status"] == "available" for item in stages),
            "not_generated": sum(item["status"] == "not_generated" for item in stages),
            "attention_required": sum(item["status"] not in {"available", "not_generated"} for item in stages),
        },
        "stages": stages,
        "recommended_next_step": next_step,
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "target_requests": False,
        "scanner_execution": False,
        "provider_invoked": False,
        "artifacts_modified": False,
        "limitations": [
            "V14 reads existing JSON reports only; it does not regenerate upstream reports or modify case records.",
            "A report marked available has matching schema and workspace/hostname bindings; this does not prove its contents are truthful.",
            "Missing reports mean not assessed. Invalid, unsafe, or cross-bound reports require operator attention.",
            "A local scope allowlist is not proof of written authorization.",
            "This workflow hub does not approve, schedule, or execute security testing.",
        ],
    }


def render_workspace_hub_v14(report):
    lines = [
        "# HUNT AI V14 — Integrated Workspace Hub", "",
        f"- Workspace: `{report['workspace']}`",
        f"- Target: `{report['target']}`",
        f"- Artifacts available: **{report['stage_summary']['available']}/{report['stage_summary']['total']}**",
        f"- Not generated: **{report['stage_summary']['not_generated']}**",
        f"- Attention required: **{report['stage_summary']['attention_required']}**",
        "- Authorization: **not assessed**",
        "- Active testing permitted: **No**", "",
        "| Engine | Workflow stage | Artifact status |",
        "|---:|---|---|",
    ]
    lines.extend(f"| V{item['version']} | {item['title']} | {item['status']} |" for item in report["stages"])
    lines.extend(["", "## Recommended next step", "", report["recommended_next_step"],
                  "", "## Safety and interpretation", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_workspace_hub_v14(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-workspace-hub-v14.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-workspace-hub-v14.md": render_workspace_hub_v14(report),
    }
    written = []
    for filename, content in payloads.items():
        destination = directory / filename
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V14 report.")
        temporary = None
        try:
            import os, tempfile
            fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v14-", dir=str(directory))
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
            os.replace(temporary, destination)
            written.append(destination)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)
    return written
