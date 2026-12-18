#!/usr/bin/env python3
"""Read-only, evidence-grounded recon analysis for HUNT AI Intelligence Engine V1."""
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

MAX_FILE_BYTES = 5 * 1024 * 1024
RECON_FILES = (
    "subs.txt", "live.txt", "urls.txt", "httpx_full.txt",
    "gf_xss.txt", "gf_sqli.txt", "gf_ssrf.txt", "gf_redirect.txt",
    "gf_lfi.txt", "gf_idor.txt", "gf_rce.txt",
)
GF_FILES = ("gf_xss.txt", "gf_sqli.txt", "gf_ssrf.txt", "gf_redirect.txt",
            "gf_lfi.txt", "gf_idor.txt", "gf_rce.txt")


def _safe_file(path):
    """Return a bounded regular file's lines, or a stable diagnostic."""
    if path.is_symlink():
        return None, "unsafe_symlink"
    try:
        info = path.stat()
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    if not stat.S_ISREG(info.st_mode):
        return None, "not_regular_file"
    if info.st_size > MAX_FILE_BYTES:
        return None, "too_large"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode):
                return None, "not_regular_file"
            if opened.st_size > MAX_FILE_BYTES:
                return None, "too_large"
            content = stream.read(MAX_FILE_BYTES + 1)
            if len(content) > MAX_FILE_BYTES:
                return None, "too_large"
        return content.decode("utf-8", errors="replace").splitlines(), "readable"
    except OSError:
        return None, "unreadable"


def _exact_host_urls(lines, hostname):
    selected = []
    seen = set()
    query_count = 0
    for raw in lines or []:
        value = raw.strip()
        if not value or len(value) > 8192 or re.search(r"[\x00-\x20\x7f]", value):
            continue
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                continue
            if parsed.username is not None or parsed.password is not None:
                continue
            authority = parsed.netloc.rsplit("@", 1)[-1]
            if authority.endswith(":"):
                continue
            candidate_host = parsed.hostname.encode("idna").decode("ascii").lower()
            if candidate_host.endswith("."):
                candidate_host = candidate_host[:-1]
            if candidate_host != hostname:
                continue
            port = parsed.port
            if port is not None and port != (443 if parsed.scheme.lower() == "https" else 80):
                continue
            normalized = value
            if normalized in seen:
                continue
            seen.add(normalized)
            selected.append(normalized)
            if parsed.query:
                query_count += 1
        except (ValueError, UnicodeError):
            continue
    return selected, query_count


def _script_available(path_value):
    if not path_value:
        return False
    path = Path(path_value).expanduser()
    try:
        return path.is_file() and not path.is_symlink() and os.access(path, os.R_OK) and path.stat().st_size > 0
    except OSError:
        return False


def _report_directory(root, label):
    root = Path(root).resolve()
    reports = root / "reports"
    target_reports = reports / label
    if reports.is_symlink() or target_reports.is_symlink():
        raise ValueError("Report directory contains a symlink; refusing to write.")
    reports.mkdir(mode=0o700, parents=True, exist_ok=True)
    target_reports.mkdir(mode=0o700, exist_ok=True)
    os.chmod(reports, 0o700)
    os.chmod(target_reports, 0o700)
    if not target_reports.resolve().is_relative_to(reports.resolve()):
        raise ValueError("Report path escaped the reports directory.")
    return target_reports


def build_report(root, label, hostname, xsstrike_path="", sstimap_path="",
                 dalfox_path=None):
    """Collect only local recon metadata and exact-host candidate counts."""
    root = Path(root).resolve()
    workspace = root / "targets" / label
    recon = workspace / "recon"
    for directory in (root / "targets", workspace, recon):
        if directory.is_symlink():
            raise ValueError("Target workspace path contains a symlink; refusing analysis.")
    if not recon.is_dir():
        raise ValueError("Recon directory does not exist for this workspace.")

    files = {}
    loaded = {}
    for name in RECON_FILES:
        lines, status = _safe_file(recon / name)
        if status == "readable":
            nonblank = [line.strip() for line in lines if line.strip()]
            files[name] = {
                "status": status,
                "line_count": len(lines),
                "nonblank_count": len(nonblank),
                "unique_nonblank_count": len(set(nonblank)),
                "duplicate_count": len(nonblank) - len(set(nonblank)),
            }
            loaded[name] = lines
        else:
            files[name] = {
                "status": status, "line_count": None,
                "nonblank_count": None, "unique_nonblank_count": None,
                "duplicate_count": None,
            }
            loaded[name] = []

    scoped_urls, query_urls = _exact_host_urls(loaded["urls.txt"], hostname)
    scoped_gf = {}
    for name in GF_FILES:
        candidates, _ = _exact_host_urls(loaded[name], hostname)
        scoped_gf[name] = len(candidates)

    def tool_state(ready, count, blocker, evidence_name):
        evidence_status = files[evidence_name]["status"]
        if evidence_status != "readable":
            return {"status": "not_assessed", "candidate_count": None,
                    "reason": f"Required evidence file {evidence_name} is {evidence_status}; candidate eligibility cannot be assessed."}
        if not ready:
            return {"status": "blocked", "candidate_count": count, "reason": blocker}
        if count == 0:
            return {"status": "no_candidates", "candidate_count": 0,
                    "reason": "No exact-host candidate URLs were found; no test was run."}
        return {"status": "ready", "candidate_count": count,
                "reason": "Required local tool and exact-host candidates are present; no test was run."}

    dalfox_ready = bool(dalfox_path) if dalfox_path is not None else bool(shutil.which("dalfox"))
    sstimap_ready = _script_available(sstimap_path)
    tools = {
        "xsstrike": tool_state(bool(_script_available(xsstrike_path)), scoped_gf["gf_xss.txt"],
                               "XSStrike script is missing, unreadable, empty, or unsafe.", "gf_xss.txt"),
        "dalfox": tool_state(dalfox_ready, scoped_gf["gf_xss.txt"],
                             "Dalfox executable is not available on PATH.", "gf_xss.txt"),
        "sstimap": tool_state(sstimap_ready, query_urls,
                              "SSTImap script is missing, unreadable, empty, or unsafe.", "urls.txt"),
    }
    return {
        "schema_version": 1,
        "engine": "HUNT AI Intelligence Engine V1",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "read_only",
        "scanner_execution": False,
        "evidence": {
            "files": files,
            "exact_host_url_count": len(scoped_urls),
            "exact_host_query_url_count": query_urls,
            "exact_host_gf_candidate_counts": scoped_gf,
        },
        "tool_readiness": tools,
        "limitations": [
            "Counts describe local files only; they do not prove that a vulnerability exists or does not exist.",
            "Missing or empty candidate files mean the corresponding test was not assessed by this analysis.",
            "Only exact-host URLs are counted for candidate readiness; subdomains require their own scope authorization.",
            "Authenticated candidate readiness is not assessed by this report.",
            "No requests were sent to the target and no security scanners were executed; optional Ollama commentary uses the configured provider endpoint.",
        ],
    }


def render_markdown(report, ai_summary=None):
    evidence = report["evidence"]
    lines = [
        "# HUNT AI Intelligence Engine V1",
        "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        "- Mode: read-only local evidence analysis",
        "- Scanner execution: **No**",
        "",
        "## Recon evidence",
        "",
        "| File | Status | Lines | Unique non-empty | Duplicates |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, item in evidence["files"].items():
        lines.append(
            f"| `{name}` | {item['status']} | {item['line_count'] if item['line_count'] is not None else '—'} "
            f"| {item['unique_nonblank_count'] if item['unique_nonblank_count'] is not None else '—'} "
            f"| {item['duplicate_count'] if item['duplicate_count'] is not None else '—'} |"
        )
    lines.extend([
        "",
        f"- Exact-host URLs: **{evidence['exact_host_url_count']}**",
        f"- Exact-host query-parameter URLs: **{evidence['exact_host_query_url_count']}**",
        "",
        "## Scanner readiness (not execution)",
        "",
        "| Tool | Status | Exact-host candidates | Explanation |",
        "|---|---|---:|---|",
    ])
    for name, item in report["tool_readiness"].items():
        lines.append(f"| {name} | {item['status']} | {item['candidate_count']} | {item['reason']} |")
    if ai_summary:
        lines.extend(["", "## Ollama commentary (unverified)", "", ai_summary,
                      "", "The commentary is advisory only. Deterministic counts above are the evidence record."])
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.extend(["", "**Conclusion:** This report is not a vulnerability assessment. Validate any candidate manually and only within written authorization.", ""])
    return "\n".join(lines)


def save_report(root, label, report, ai_summary=None):
    directory = _report_directory(root, label)
    payloads = {
        "hunt-ai-intelligence-v1.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-intelligence-v1.md": render_markdown(report, ai_summary),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked report file.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-report-", dir=str(directory))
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
