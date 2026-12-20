#!/usr/bin/env python3
"""HUNT AI V8: read-only local workspace, scope, URL and session inventory."""
import json
import ipaddress
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 5 * 1024 * 1024
MAX_LINES = 100000
LABEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
RECON_FILES = (
    "subs.txt", "resolved.txt", "live.txt", "live_this_run.txt",
    "httpx_full.txt", "urls.txt", "gf_xss.txt", "gf_sqli.txt",
    "gf_ssrf.txt", "gf_redirect.txt", "gf_lfi.txt", "gf_idor.txt",
    "gf_rce.txt", "nuclei.txt",
)


def validate_label(label):
    if (not isinstance(label, str) or not LABEL_RE.fullmatch(label)
            or label in {".", ".."} or ".." in label):
        raise ValueError("Invalid workspace label.")
    return label


def safe_dir(path):
    if path.is_symlink():
        raise ValueError("Refusing symlinked directory: " + str(path))
    if not path.exists():
        return False
    if not path.is_dir():
        raise ValueError("Expected a directory: " + str(path))
    return True


def read_lines(path):
    if path.is_symlink() or not path.is_file():
        return None
    if path.stat().st_size > MAX_BYTES:
        return {"error": "over_size_limit"}
    lines = []
    stat = path.stat()
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for index, line in enumerate(stream):
            if index >= MAX_LINES:
                return {"error": "over_line_limit"}
            lines.append(line.rstrip("\r\n"))
    return {"line_count": len(lines), "nonblank_count": sum(bool(x.strip()) for x in lines),
            "modified_at_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
            "age_days": round(max(0, time.time() - stat.st_mtime) / 86400, 2), "lines": lines}


def scope_inventory(root):
    config_dir = root / "config"
    if config_dir.is_symlink():
        raise ValueError("Config directory is a symlink; refusing to read scope.")
    path = config_dir / "scope.txt"
    if path.is_symlink():
        raise ValueError("Scope file is a symlink; refusing to read it.")
    if not path.is_file():
        return {"status": "not_available", "entries": [],
                "note": "Local scope allowlist is missing."}
    if path.stat().st_size > 256 * 1024:
        return {"status": "unavailable", "entries": [],
                "note": "Scope file exceeds 256 KiB."}
    entries = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = raw.split("#", 1)[0].strip().lower()
        if entry and entry not in entries:
            entries.append(entry)
    return {"status": "available", "entries": entries,
            "note": "Local allowlist entries are not proof of written authorization."}


def safe_session_host(value):
    if not isinstance(value, str) or not value or len(value) > 253 or ":" in value:
        return None
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass
    try:
        host = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not host or len(host) > 253 or not all(re.fullmatch(label, part) for part in host.split(".")):
        return None
    return host


def session_inventory(root):
    base = root / "private" / "sessions"
    data_dir, meta_dir = base / "data", base / "metadata"
    for directory in (root / "private", base, data_dir, meta_dir):
        if directory.exists() or directory.is_symlink():
            safe_dir(directory)
    if not data_dir.is_dir():
        return {"status": "not_available", "sessions": []}
    sessions = []
    for path in sorted(data_dir.glob("*.age")):
        if path.is_symlink() or not path.is_file():
            continue
        label = path.stem
        if not LABEL_RE.fullmatch(label) or label in {".", ".."} or ".." in label:
            continue
        item = {"label": label, "encrypted_file_present": True,
                "metadata": "not_available"}
        meta = meta_dir / (label + ".meta")
        if meta.is_symlink():
            item["metadata"] = "unsafe_symlink"
        elif meta.is_file() and meta.stat().st_size <= 16384:
            fields = {}
            for line in meta.read_text(encoding="utf-8", errors="replace").splitlines():
                key, sep, value = line.partition("=")
                if not sep:
                    continue
                if key == "label" and value == label:
                    fields["label"] = label
                elif key == "host":
                    safe_host = safe_session_host(value)
                    if safe_host:
                        fields["host"] = safe_host
                elif key == "payload_version" and value == "1":
                    fields["payload_version"] = "1"
                elif key == "updated_at" and re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value
                ):
                    fields["updated_at"] = value
            item["metadata"] = fields
        sessions.append(item)
    return {"status": "available", "sessions": sessions}


def summarize_url_file(path, selected_host=None):
    record = read_lines(path)
    if record is None:
        return {"status": "not_available"}
    if "error" in record:
        return {"status": "unavailable", "reason": record["error"]}
    hosts = Counter()
    valid = queries = exact = exact_queries = 0
    httpx_format = path.name == "httpx_full.txt"
    for raw in record["lines"]:
        value = raw.strip()
        if httpx_format:
            # httpx -status-code -title -tech emits a URL followed by
            # whitespace-delimited bracket metadata. Parse only the URL token.
            value = value.split(None, 1)[0] if value else ""
        if not value or len(value) > 8192:
            continue
        try:
            parsed = urlsplit(value)
            if (parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password):
                continue
            # Accessing .port validates numeric syntax and the 0-65535 range.
            # Non-default HTTP(S) ports remain valid inventory entries.
            _ = parsed.port
            host = parsed.hostname.lower().rstrip(".")
            if not host or ":" in host:
                continue
            host = host.encode("idna").decode("ascii")
        except (ValueError, UnicodeError):
            continue
        valid += 1
        hosts[host] += 1
        queries += bool(parsed.query)
        exact += bool(selected_host and host == selected_host)
        exact_queries += bool(selected_host and host == selected_host and parsed.query)
    result = {"status": "available", "line_count": record["line_count"],
            "nonblank_count": record["nonblank_count"],
            "modified_at_utc": record["modified_at_utc"], "age_days": record["age_days"],
            "valid_http_urls": valid,
            "query_urls": queries,
            "exact_selected_host_urls": exact if selected_host else None,
            "exact_selected_host_query_urls": exact_queries if selected_host else None,
            "host_counts": dict(sorted(hosts.items()))}
    if path.name in {"live.txt", "live_this_run.txt", "httpx_full.txt",
                     "urls.txt", "gf_xss.txt", "gf_sqli.txt", "gf_ssrf.txt",
                     "gf_redirect.txt", "gf_lfi.txt", "gf_idor.txt", "gf_rce.txt",
                     "nuclei.txt"}:
        if record["nonblank_count"] == 0:
            result["content_state"] = "empty"
        elif valid == 0:
            result["content_state"] = "unparseable"
        else:
            result["content_state"] = "populated"
    return result


def build_workspace_inventory(root):
    root = Path(root).resolve()
    targets = root / "targets"
    if targets.exists() or targets.is_symlink():
        safe_dir(targets)
    workspaces = []
    if targets.is_dir():
        for path in sorted(targets.iterdir(), key=lambda item: item.name):
            if path.is_symlink() or not path.is_dir():
                continue
            if (not LABEL_RE.fullmatch(path.name) or path.name in {".", ".."}
                    or ".." in path.name):
                continue
            recon = path / "recon"
            files = {}
            recon_status = "not_available"
            if recon.exists() or recon.is_symlink():
                safe_dir(recon)
                recon_status = "available"
                for name in RECON_FILES:
                    record = read_lines(recon / name)
                    files[name] = ({"status": "not_available"} if record is None else
                                   {"status": "unavailable", "reason": record["error"]} if "error" in record else
                                   {"status": "available", "line_count": record["line_count"],
                                    "nonblank_count": record["nonblank_count"],
                                    "modified_at_utc": record["modified_at_utc"],
                                    "age_days": record["age_days"]})
            workspaces.append({"label": path.name, "workspace_directory": "present",
                               "recon_directory": recon_status, "recon_files": files})
    return {"schema_version": 8, "engine": "HUNT AI Intelligence Engine V8",
            "mode": "local_workspace_inventory", "target_requests": False,
            "scanner_execution": False, "model_invoked": False,
            "workspace_count": len(workspaces), "workspaces": workspaces,
            "scope": scope_inventory(root), "session_inventory": session_inventory(root),
            "limitations": [
                "Workspace names are local directory labels, not proof of ownership or authorization.",
                "Local scope entries do not establish written authorization.",
                "Session inventory reads only labels and allowlisted plaintext metadata; encrypted payloads are never decrypted.",
                "File age is a review hint only; filesystem modification times do not prove when or how recon evidence was collected.",
                "File counts do not establish completeness, accuracy, or vulnerability status.",
                "No target requests, scanner execution, Ollama/provider calls, or model-controlled actions occur."
            ]}


def build_workspace_detail(root, label, selected_host=None):
    label = validate_label(label)
    root = Path(root).resolve()
    targets = root / "targets"
    if targets.is_symlink() or not targets.is_dir():
        raise ValueError("Targets directory does not exist or is unsafe.")
    workspace = targets / label
    if workspace.is_symlink() or not workspace.is_dir():
        raise ValueError("Workspace does not exist or is unsafe: " + label)
    recon = workspace / "recon"
    if recon.exists() or recon.is_symlink():
        safe_dir(recon)
    else:
        recon = None
    host = None
    if selected_host:
        parsed = urlsplit(selected_host if "://" in selected_host else "https://" + selected_host)
        if (parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.path not in {"", "/"}
                or parsed.query or parsed.fragment):
            raise ValueError("Selected host must be an HTTP(S) hostname or origin only.")
        port = parsed.port
        if port is not None and port != (443 if parsed.scheme.lower() == "https" else 80):
            raise ValueError("Selected host must not use a custom port.")
        host = parsed.hostname.lower().rstrip(".").encode("idna").decode("ascii")
    files = {}
    for name in RECON_FILES:
        files[name] = summarize_url_file(recon / name, host) if recon else {"status": "not_available"}
    sessions = session_inventory(root).get("sessions", [])
    return {"schema_version": 8, "engine": "HUNT AI Intelligence Engine V8",
            "mode": "local_workspace_context", "workspace": label,
            "selected_host": host, "target_requests": False,
            "scanner_execution": False, "model_invoked": False,
            "scope": scope_inventory(root), "recon_files": files,
            "session_inventory": [{"label": item["label"], "metadata": item["metadata"]}
                                  for item in sessions if item["metadata"] != "unsafe_symlink"],
            "context_policy": "Future provider context may use aggregate counts only; never raw URLs or session secrets.",
            "limitations": [
                "A selected host is a report filter, not an authorization decision.",
                "Local allowlist entries do not prove written authorization.",
                "Session labels and metadata do not prove that a session is valid or usable.",
                "No encrypted session payload is decrypted or inspected.",
                "No target requests, scanner execution, or model invocation occur."
            ]}


def render_markdown(report):
    lines = ["# " + report["engine"], "", "- Mode: " + report["mode"],
             "- Target requests: **No**", "- Scanner execution: **No**",
             "- Model invoked: **No**", ""]
    if "workspace_count" in report:
        lines.extend(["## Discovered workspaces", "", "| Label | Workspace | Recon |",
                      "|---|---|---|"])
        for item in report["workspaces"]:
            lines.append("| " + item["label"] + " | present | " + item["recon_directory"] + " |")
        if not report["workspaces"]:
            lines.append("| — | — | No workspaces discovered |")
    else:
        lines.extend(["## Workspace: " + report["workspace"], "",
                      "Selected host filter: " + str(report["selected_host"] or "none"), "",
                      "| Recon file | Status | Content | Lines | Age (days) | Valid URLs | Query URLs |",
                      "|---|---|---|---:|---:|---:|---:|"])
        for name, item in report["recon_files"].items():
            lines.append("| " + name + " | " + item.get("status", "unknown") + " | "
                         + item.get("content_state", "—") + " | "
                         + str(item.get("line_count", "—")) + " | "
                         + str(item.get("age_days", "—")) + " | "
                         + str(item.get("valid_http_urls", "—")) + " | "
                         + str(item.get("query_urls", "—")) + " |")
        lines.extend(["", "### Host counts (no URL paths or query values)", ""])
        for name, item in report["recon_files"].items():
            if item.get("host_counts"):
                lines.append("- **" + name + ":** " + ", ".join(
                    host + " (" + str(count) + ")" for host, count in item["host_counts"].items()))
    lines.extend(["", "## Local scope entries", ""])
    lines.extend("- " + entry for entry in report["scope"]["entries"])
    if not report["scope"]["entries"]:
        lines.append("No local scope entries available.")
    session_data = report.get("session_inventory", [])
    sessions = session_data.get("sessions", []) if isinstance(session_data, dict) else session_data
    lines.extend(["", "## Saved session labels", ""])
    lines.extend("- " + item["label"] + " (encrypted payload not inspected)" for item in sessions)
    if not sessions:
        lines.append("No encrypted sessions discovered.")
    lines.extend(["", "## Limitations", ""])
    lines.extend("- " + item for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report(root, name, report):
    root = Path(root).resolve()
    directory = root / "reports"
    if directory.is_symlink():
        raise ValueError("Reports directory is a symlink.")
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    paths = []
    payloads = (("json", json.dumps(report, indent=2, sort_keys=True) + "\n"),
                ("md", render_markdown(report)))
    for suffix, content in payloads:
        path = directory / (name + "." + suffix)
        if path.is_symlink():
            raise ValueError("Refusing symlinked V8 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v8-", dir=str(directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        paths.append(path)
    return paths
