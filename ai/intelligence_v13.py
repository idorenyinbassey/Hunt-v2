#!/usr/bin/env python3
"""HUNT AI V13: append-only case lifecycle, remediation tracking and reporting."""
import fcntl
import json
import os
import re
import tempfile
import time
from pathlib import Path
from intelligence import _report_directory

MAX_SOURCE_BYTES = 5 * 1024 * 1024
CANDIDATE_ID = re.compile(r"^[a-f0-9]{16}$")
STATES = {
    "open", "remediation_planned", "remediation_in_progress",
    "ready_for_verification", "remediated_verified", "accepted_risk",
    "false_positive",
}
TRANSITIONS = {
    "open": {"remediation_planned", "accepted_risk", "false_positive"},
    "remediation_planned": {"remediation_in_progress", "open", "accepted_risk"},
    "remediation_in_progress": {"ready_for_verification", "open"},
    "ready_for_verification": {"remediation_in_progress", "remediated_verified", "open"},
    "remediated_verified": {"remediation_planned"},
    "accepted_risk": {"open"},
    "false_positive": {"open"},
}
SOURCES = {
    "v3": ("hunt-ai-validation-v3.json", 3),
    "v7": ("hunt-ai-case-dossier-v7.json", 7),
    "v10": ("hunt-ai-analyst-workflow-v10.json", 10),
    "v11": ("hunt-ai-assessment-plan-v11.json", 11),
    "v12": ("hunt-ai-execution-preflight-v12.json", 12),
}


def _load(directory, key, label, hostname):
    filename, version = SOURCES[key]
    path = directory / filename
    if path.is_symlink():
        raise ValueError(f"{key.upper()} source report is a symlink.")
    if not path.exists():
        return None, "not_available"
    if not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"{key.upper()} source report is unsafe or exceeds 5 MiB.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{key.upper()} source report is invalid JSON.") from exc
    if (not isinstance(data, dict) or data.get("schema_version") != version
            or data.get("target") != hostname or data.get("workspace") != label):
        raise ValueError(f"{key.upper()} source report schema or workspace binding is invalid.")
    return data, "available"


def _candidate_map(v3):
    leads = v3.get("leads")
    if not isinstance(leads, list):
        raise ValueError("V3 candidate register is malformed.")
    result = {}
    for item in leads:
        if (not isinstance(item, dict)
                or not isinstance(item.get("candidate_id"), str)
                or not CANDIDATE_ID.fullmatch(item["candidate_id"])
                or not isinstance(item.get("candidate_url"), str)
                or not isinstance(item.get("evidence_sources"), list)):
            raise ValueError("V3 candidate register contains a malformed candidate.")
        result[item["candidate_id"]] = item
    return result


def _ledger_paths(directory):
    return directory / "hunt-ai-case-ledger-v13.json", directory / "hunt-ai-case-ledger-v13.lock"


def _read_ledger(path, label, hostname):
    if path.is_symlink():
        raise ValueError("V13 case ledger must not be a symlink.")
    if not path.exists():
        return {"schema_version": 13, "workspace": label, "target": hostname, "events": []}
    if not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError("V13 case ledger is unsafe or exceeds 5 MiB.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("V13 case ledger is invalid JSON.") from exc
    if (not isinstance(data, dict) or data.get("schema_version") != 13
            or data.get("workspace") != label or data.get("target") != hostname
            or not isinstance(data.get("events"), list)):
        raise ValueError("V13 case ledger binding or schema is invalid.")
    for event in data["events"]:
        if (not isinstance(event, dict) or event.get("status") not in STATES
                or not isinstance(event.get("candidate_id"), str)
                or not CANDIDATE_ID.fullmatch(event["candidate_id"])):
            raise ValueError("V13 case ledger contains a malformed event.")
    return data


def _latest_by_candidate(events):
    latest = {}
    for event in events:
        latest[event["candidate_id"]] = event
    return latest


def _safe_text(value, field, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be a non-empty string of at most {limit} characters.")
    if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def record_case_event_v13(root, label, hostname, candidate_id, status, owner, note, evidence_refs):
    """Append one validated analyst case event; never changes upstream evidence."""
    if not CANDIDATE_ID.fullmatch(candidate_id or ""):
        raise ValueError("Candidate ID must be a 16-character V3 ID.")
    if status not in STATES:
        raise ValueError("Unsupported V13 case status.")
    owner = _safe_text(owner, "Owner", 120)
    note = _safe_text(note, "Note", 2000)
    if not isinstance(evidence_refs, list) or len(evidence_refs) > 20:
        raise ValueError("Evidence references must be a list of at most 20 items.")
    refs = [_safe_text(item, "Evidence reference", 500) for item in evidence_refs]
    if status == "remediated_verified" and not refs:
        raise ValueError("Verified remediation requires at least one evidence reference.")
    if status in {"accepted_risk", "false_positive"} and len(note) < 12:
        raise ValueError("Risk acceptance or false-positive disposition requires a meaningful rationale.")

    directory = _report_directory(Path(root).resolve(), label)
    v3, _ = _load(directory, "v3", label, hostname)
    if v3 is None:
        raise ValueError("V3 candidate register is required before case updates.")
    candidates = _candidate_map(v3)
    if candidate_id not in candidates:
        raise ValueError("Candidate ID is not present in the current exact-host V3 register.")
    ledger_path, lock_path = _ledger_paths(directory)
    if lock_path.is_symlink():
        raise ValueError("V13 case ledger lock must not be a symlink.")
    lock_fd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        ledger = _read_ledger(ledger_path, label, hostname)
        latest = _latest_by_candidate(ledger["events"]).get(candidate_id)
        previous = latest["status"] if latest else None
        allowed = TRANSITIONS.get(previous, {"open"})
        if status not in allowed:
            raise ValueError(f"Invalid case transition: {previous or 'new'} -> {status}.")
        event = {
            "event_id": f"{len(ledger['events']) + 1:08d}",
            "candidate_id": candidate_id,
            "status": status,
            "previous_status": previous,
            "owner": owner,
            "note": note,
            "evidence_references": refs,
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "vulnerability_status": "unconfirmed",
        }
        ledger["events"].append(event)
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v13-ledger-", dir=str(directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(ledger, stream, indent=2, sort_keys=True)
                stream.write("\n")
            os.replace(temporary, ledger_path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return event
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def build_report_v13(root, label, hostname):
    directory = _report_directory(Path(root).resolve(), label)
    sources, source_status = {}, {}
    for key in SOURCES:
        try:
            sources[key], source_status[key] = _load(directory, key, label, hostname)
        except ValueError:
            source_status[key] = "invalid_or_unsafe"
            sources[key] = None
    if source_status["v3"] != "available":
        raise ValueError("A valid exact-host V3 candidate register is required for V13 reporting.")
    candidates = _candidate_map(sources["v3"])
    ledger_path, _ = _ledger_paths(directory)
    ledger = _read_ledger(ledger_path, label, hostname)
    latest = _latest_by_candidate(ledger["events"])
    cases = []
    for candidate_id, item in candidates.items():
        event = latest.get(candidate_id)
        cases.append({
            "candidate_id": candidate_id,
            "candidate_url": item["candidate_url"],
            "evidence_sources": item["evidence_sources"],
            "analyst_review_status": item.get("review_status", "unreviewed"),
            "case_status": event["status"] if event else "open",
            "owner": event.get("owner") if event else None,
            "last_updated": event.get("recorded_at") if event else None,
            "remediation_note": event.get("note") if event else None,
            "evidence_references": event.get("evidence_references", []) if event else [],
            "vulnerability_status": "unconfirmed",
        })
    counts = {state: sum(1 for case in cases if case["case_status"] == state) for state in sorted(STATES)}
    return {
        "schema_version": 13,
        "engine": "HUNT AI Intelligence Engine V13",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "local_case_remediation_reporting",
        "source_status": source_status,
        "case_summary": {"total_cases": len(cases), "status_counts": counts,
                         "ledger_events": len(ledger["events"])},
        "cases": cases,
        "workflow_context": {
            key: (sources[key].get("workflow_state") or sources[key].get("preflight_state"))
            if sources.get(key) else None for key in ("v10", "v11", "v12")
        },
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "target_requests": False,
        "scanner_execution": False,
        "model_invoked": False,
        "limitations": [
            "V13 records analyst-managed case and remediation workflow; it does not establish that a candidate is a vulnerability.",
            "Remediation status and evidence references are operator-supplied attestations, not independently verified by HUNT.",
            "A remediation marked verified requires an evidence reference but HUNT does not inspect or authenticate that evidence.",
            "V3 candidate identity must still exist in the current exact-host register before a new event can be recorded.",
            "V10-V12 workflow context is informational; this report does not approve or initiate testing.",
            "No target requests, scanner execution, provider calls, or authorization decisions occur.",
        ],
    }


def render_markdown_v13(report):
    lines = [
        "# HUNT AI V13 — Case Management and Remediation Report", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        f"- Cases: **{report['case_summary']['total_cases']}**",
        f"- Ledger events: **{report['case_summary']['ledger_events']}**",
        "- Authorization: **not assessed**",
        "- Active testing permitted: **No**",
        "", "## Case status summary", "",
        "| Status | Count |", "|---|---:|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in report["case_summary"]["status_counts"].items())
    lines.extend(["", "## Case register", "",
                  "| Candidate ID | Review | Case status | Owner | Evidence refs |",
                  "|---|---|---|---|---:|"])
    for case in report["cases"]:
        lines.append(f"| `{case['candidate_id']}` | {case['analyst_review_status']} | "
                     f"{case['case_status']} | {case['owner'] or 'unassigned'} | "
                     f"{len(case['evidence_references'])} |")
    if not report["cases"]:
        lines.append("| — | — | No candidate cases | — | — |")
    lines.extend(["", "## Upstream workflow context", ""])
    lines.extend(f"- {key.upper()}: {value or 'not available'}" for key, value in report["workflow_context"].items())
    lines.extend(["", "## Interpretation and safety limits", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v13(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-case-remediation-v13.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-case-remediation-v13.md": render_markdown_v13(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V13 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v13-report-", dir=str(directory))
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
