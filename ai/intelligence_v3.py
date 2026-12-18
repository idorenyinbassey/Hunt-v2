#!/usr/bin/env python3
"""HUNT AI Intelligence Engine V3: local analyst review and evidence ledger."""
import fcntl, hashlib, json, os, re, tempfile
from datetime import datetime, timezone
from pathlib import Path
from intelligence import _report_directory
from intelligence_v2 import build_report_v2

STATUSES = {"in_review", "needs_more_evidence", "false_positive", "analyst_validated"}
MAX_NOTE, MAX_REF, MAX_REFS = 1200, 256, 10
MAX_LEDGER_BYTES = 2 * 1024 * 1024
ID_RE = re.compile(r"^[a-f0-9]{16}$")

def candidate_id(target, candidate):
    payload = json.dumps([target, candidate["candidate_url"], candidate["evidence_sources"]],
                         separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()[:16]

def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def _clean_text(value, field, limit):
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text.")
    value = value.strip()
    if not value or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{field} must contain 1 to {limit} printable characters.")
    return value

def _paths(root, label):
    directory = _report_directory(Path(root).resolve(), label)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Report directory is missing or unsafe.")
    return directory, directory / "hunt-ai-validation-v3-ledger.json", directory / ".hunt-ai-validation-v3.lock"

def _empty_ledger(target, workspace):
    return {"schema_version": 3, "engine": "HUNT AI Intelligence Engine V3",
            "target": target, "workspace": workspace, "history": []}

def _read_ledger(path, target, workspace):
    if path.is_symlink():
        raise ValueError("Refusing to read a symlinked V3 evidence ledger.")
    if not path.exists():
        return _empty_ledger(target, workspace)
    if not path.is_file() or path.stat().st_size > MAX_LEDGER_BYTES:
        raise ValueError("V3 evidence ledger is unsafe or exceeds 2 MiB.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("V3 evidence ledger is unreadable or invalid JSON.") from exc
    if (not isinstance(data, dict) or data.get("schema_version") != 3
        or data.get("target") != target or data.get("workspace") != workspace
        or not isinstance(data.get("history"), list) or len(data["history"]) > 10000):
        raise ValueError("V3 evidence ledger schema or target binding is invalid.")
    return data

def _write_ledger(path, ledger):
    payload = (json.dumps(ledger, indent=2, sort_keys=True) + "\\n").encode("utf-8")
    if len(payload) > MAX_LEDGER_BYTES:
        raise ValueError("V3 evidence ledger would exceed the 2 MiB size limit; no changes were saved.")
    fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v3-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def _latest_by_candidate(history):
    latest = {}
    for event in history:
        if isinstance(event, dict):
            cid = event.get("candidate_id")
            if isinstance(cid, str) and ID_RE.fullmatch(cid):
                latest[cid] = event
    return latest

def _decorate_candidates(base_report, ledger):
    latest = _latest_by_candidate(ledger["history"])
    leads = []
    for original in base_report["triage"]["leads"]:
        lead = dict(original)
        cid = candidate_id(base_report["target"], lead)
        event = latest.get(cid)
        lead.update({
            "candidate_id": cid,
            "review_status": event["status"] if event else "unreviewed",
            "reviewer": event.get("reviewer") if event else None,
            "last_reviewed_at": event.get("timestamp") if event else None,
            "review_note": event.get("note") if event else None,
            "evidence_references": list(event.get("evidence_references", [])) if event else [],
            "review_event_count": sum(1 for item in ledger["history"]
                if isinstance(item, dict) and item.get("candidate_id") == cid),
        })
        lead["vulnerability_confidence"] = (
            "analyst_attested_manual_validation"
            if lead["review_status"] == "analyst_validated" else "unconfirmed")
        leads.append(lead)
    counts = {status: sum(1 for lead in leads if lead["review_status"] == status)
              for status in ("unreviewed", *sorted(STATUSES))}
    return leads, counts

def build_report_v3(root, label, hostname, base_report=None):
    root = Path(root).resolve()
    if base_report is None:
        base_report = build_report_v2(root, label, hostname)
    _, ledger_path, _ = _paths(root, label)
    ledger = _read_ledger(ledger_path, hostname, label)
    leads, counts = _decorate_candidates(base_report, ledger)
    return {
        "schema_version": 3, "engine": "HUNT AI Intelligence Engine V3",
        "target": hostname, "workspace": label,
        "analysis_mode": "read_only_manual_evidence_review",
        "target_requests": False, "scanner_execution": False, "model_invoked": False,
        "ledger_event_count": len(ledger["history"]), "review_status_counts": counts,
        "leads": leads, "history": ledger["history"],
        "interpretation": [
            "V3 records analyst-supplied review events and evidence references; it does not independently verify them.",
            "analyst_validated means an analyst attested to manual validation; it is not an independent confirmation by HUNT.",
            "A GF match or triage score alone never establishes a vulnerability.",
            "Evidence references identify locally retained material; raw request/response bodies and secrets are not copied into this ledger.",
            "Only exact-host candidates from the current V2 report are shown. Subdomains require separate authorization.",
            "No target requests, scanners, or AI provider calls are made.",
        ],
    }

def record_review_v3(root, label, hostname, cid, status, reviewer, note, evidence_references):
    if not isinstance(cid, str) or not ID_RE.fullmatch(cid):
        raise ValueError("Candidate ID must be a 16-character lowercase hexadecimal ID.")
    if status not in STATUSES:
        raise ValueError("Unsupported review status.")
    reviewer = _clean_text(reviewer, "Reviewer", 120)
    note = _clean_text(note, "Review note", MAX_NOTE)
    if not isinstance(evidence_references, list) or len(evidence_references) > MAX_REFS:
        raise ValueError(f"Provide no more than {MAX_REFS} evidence references.")
    refs = [_clean_text(item, "Evidence reference", MAX_REF) for item in evidence_references]
    if len(set(refs)) != len(refs):
        raise ValueError("Duplicate evidence references are not allowed.")
    if status == "analyst_validated" and (not refs or len(note) < 20):
        raise ValueError("analyst_validated requires an evidence reference and a review note of 20 or more characters.")
    if status == "false_positive" and len(note) < 8:
        raise ValueError("false_positive requires a reason of at least 8 characters.")
    _, ledger_path, lock_path = _paths(Path(root).resolve(), label)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(lock_fd, 0o600)
        with os.fdopen(os.dup(lock_fd), "r+") as lock_stream:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX)
            ledger = _read_ledger(ledger_path, hostname, label)
            base = build_report_v2(root, label, hostname)
            current = {candidate_id(hostname, lead) for lead in base["triage"]["leads"]}
            if cid not in current:
                raise ValueError("Candidate ID is not present in current exact-host V2 evidence.")
            event = {"timestamp": _utc_now(), "candidate_id": cid, "status": status,
                     "reviewer": reviewer, "note": note, "evidence_references": refs}
            ledger["history"].append(event)
            _write_ledger(ledger_path, ledger)
            return event
    finally:
        os.close(lock_fd)

def render_markdown_v3(report):
    lines = [
        "# HUNT AI Intelligence Engine V3", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        "- Mode: read-only manual evidence review",
        "- Target requests: **No**", "- Scanner execution: **No**",
        "- Model invocation: **No**",
        f"- Ledger events: **{report['ledger_event_count']}**", "",
        "## Review status", "", "| Status | Candidates |", "|---|---:|",
    ]
    for status, count in report["review_status_counts"].items():
        lines.append(f"| {status} | {count} |")
    lines.extend(["", "## Candidate review register", "",
        "| Candidate ID | Category | Status | Reviewer | Evidence refs |",
        "|---|---|---|---|---:|"])
    for lead in report["leads"]:
        categories = ", ".join(n.removeprefix("gf_").removesuffix(".txt")
                               for n in lead["evidence_sources"])
        reviewer = (lead["reviewer"] or "—").replace("|", "%7C")
        lines.append(f"| `{lead['candidate_id']}` | {categories} | {lead['review_status']} | {reviewer} | {len(lead['evidence_references'])} |")
    lines.extend(["", "## Analyst review notes", ""])
    for lead in report["leads"]:
        if lead["review_status"] == "unreviewed":
            continue
        lines.extend([
            f"### `{lead['candidate_id']}` — {lead['review_status']}",
            f"- Reviewer: {lead['reviewer']}",
            f"- Last reviewed: {lead['last_reviewed_at']}",
            f"- Note: {lead['review_note']}",
            f"- Evidence references: {', '.join(lead['evidence_references']) or 'None'}",
            f"- Review events: {lead['review_event_count']}", "",
        ])
    lines.extend(["## Interpretation and limits", ""])
    lines.extend(f"- {item}" for item in report["interpretation"])
    return "\n".join(lines) + "\n"

def save_report_v3(root, label, report):
    directory, _, _ = _paths(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-validation-v3.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-validation-v3.md": render_markdown_v3(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V3 report file.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v3-report-", dir=str(directory))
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
