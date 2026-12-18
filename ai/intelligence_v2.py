#!/usr/bin/env python3
"""Deterministic, read-only evidence correlation for HUNT AI Intelligence Engine V2.

This module ranks investigation leads, never vulnerabilities. It performs no
network requests, scanner execution, model calls, or authorization decisions.
"""
import json
import os
import tempfile
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from intelligence import (
    GF_FILES, _exact_host_urls, _report_directory, _safe_file, build_report,
)

REMEDIATION = {
    "gf_xss.txt": "Validate output encoding and context-aware escaping; use safe DOM APIs and a restrictive Content Security Policy.",
    "gf_sqli.txt": "Use parameterized queries or prepared statements; avoid SQL string concatenation and apply least-privilege database access.",
    "gf_ssrf.txt": "Use destination allowlists, block private/link-local/metadata ranges, validate redirects, and enforce outbound network controls.",
    "gf_redirect.txt": "Allow only relative or explicitly allowlisted redirect destinations; reject untrusted absolute URLs.",
    "gf_lfi.txt": "Use fixed file identifiers, canonicalize paths, enforce a strict base directory, and avoid user-controlled filesystem paths.",
    "gf_idor.txt": "Enforce object-level authorization on every request; derive access from the authenticated principal, not supplied identifiers.",
    "gf_rce.txt": "Avoid shell invocation with user input; use fixed executable/argument arrays, strict validation, and least privilege.",
}


def _candidate_details(url):
    parsed = urlsplit(url)
    keys = sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    return {
        "candidate_url": url,
        "path": parsed.path or "/",
        "query_parameter_names": keys,
        "has_query": bool(parsed.query),
    }


def build_report_v2(root, label, hostname, base_report=None):
    """Correlate exact-host GF leads with urls.txt and other GF categories."""
    root = Path(root).resolve()
    if base_report is None:
        base_report = build_report(root, label, hostname)
    recon = root / "targets" / label / "recon"
    if recon.is_symlink() or not recon.is_dir():
        raise ValueError("Recon directory is missing or unsafe.")

    urls_lines, urls_status = _safe_file(recon / "urls.txt")
    exact_urls, _ = _exact_host_urls(urls_lines or [], hostname)
    url_set = set(exact_urls)

    grouped = defaultdict(set)
    source_stats = {}
    for filename in GF_FILES:
        lines, status = _safe_file(recon / filename)
        if status != "readable":
            source_stats[filename] = {
                "status": status, "raw_candidate_lines": None,
                "exact_host_candidates": None, "duplicate_candidates": None,
            }
            continue
        exact_candidate_lines = []
        for line in lines:
            matched, _ = _exact_host_urls([line], hostname)
            exact_candidate_lines.extend(matched)
        candidates = set(exact_candidate_lines)
        raw_nonblank = [line.strip() for line in lines if line.strip()]
        source_stats[filename] = {
            "status": "readable",
            "raw_candidate_lines": len(raw_nonblank),
            "exact_host_candidates": len(candidates),
            "duplicate_candidates": len(exact_candidate_lines) - len(candidates),
        }
        for candidate in candidates:
            grouped[candidate].add(filename)

    leads = []
    category_counts = {name: 0 for name in GF_FILES}
    for url, sources in grouped.items():
        corroborated = url in url_set
        details = _candidate_details(url)
        signals = []
        score = 25
        if details["has_query"]:
            score += 10
            signals.append("contains_query_parameters")
        if corroborated:
            score += 25
            signals.append("also_present_in_urls_txt")
        if len(sources) > 1:
            score += min(20, (len(sources) - 1) * 10)
            signals.append("matched_multiple_gf_patterns")
        score = min(score, 80)
        if score >= 60:
            priority = "high"
        elif score >= 40:
            priority = "medium"
        else:
            priority = "low"
        categories = sorted(sources)
        for category in categories:
            category_counts[category] += 1
        leads.append({
            **details,
            "evidence_sources": categories,
            "corroborated_by_urls_txt": corroborated,
            "signals": signals,
            "triage_score": score,
            "triage_priority": priority,
            "finding_status": "unvalidated_candidate",
            "vulnerability_confidence": "unconfirmed",
            "recommended_review": "Manual validation required; do not infer exploitability from a GF match.",
            "remediation_guidance": [REMEDIATION[name] for name in categories],
        })

    leads.sort(key=lambda item: (
        -item["triage_score"], item["candidate_url"], item["evidence_sources"]
    ))
    counts = {priority: sum(1 for lead in leads if lead["triage_priority"] == priority)
              for priority in ("high", "medium", "low")}
    cross_category = sum(1 for lead in leads if len(lead["evidence_sources"]) > 1)

    return {
        "schema_version": 2,
        "engine": "HUNT AI Intelligence Engine V2",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "read_only_deterministic_correlation",
        "scanner_execution": False,
        "model_invoked": False,
        "evidence_quality": {
            "urls_txt_status": urls_status,
            "exact_host_urls": len(url_set),
            "gf_sources": source_stats,
            "unique_exact_host_candidates": len(leads),
            "cross_category_correlations": cross_category,
        },
        "triage": {
            "priority_counts": counts,
            "category_candidate_counts": category_counts,
            "leads": leads,
        },
        "interpretation": [
            "Triage priority ranks evidence for manual review; it is not vulnerability severity or probability.",
            "Every lead is unvalidated. A GF pattern match does not prove a vulnerability or exploitability.",
            "Candidate URLs are retained only in this local report; they are not sent to Ollama or another provider.",
            "Only exact-host candidates are included. Subdomains require separate scope authorization.",
            "Missing or empty evidence means not assessed, not secure.",
            "This analysis makes no target requests and executes no scanners.",
        ],
        "base_intelligence_v1": {
            "exact_host_url_count": base_report["evidence"]["exact_host_url_count"],
            "exact_host_query_url_count": base_report["evidence"]["exact_host_query_url_count"],
        },
    }


def render_markdown_v2(report):
    quality = report["evidence_quality"]
    triage = report["triage"]
    lines = [
        "# HUNT AI Intelligence Engine V2",
        "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        "- Mode: read-only deterministic evidence correlation",
        "- Scanner execution: **No**",
        "- Model invocation: **No**",
        "",
        "## Evidence correlation",
        "",
        f"- Exact-host URLs in urls.txt: **{quality['exact_host_urls']}**",
        f"- Unique exact-host candidates: **{quality['unique_exact_host_candidates']}**",
        f"- Cross-category correlations: **{quality['cross_category_correlations']}**",
        "",
        "## Triage overview",
        "",
        "| Priority | Candidate leads |",
        "|---|---:|",
    ]
    for priority in ("high", "medium", "low"):
        lines.append(f"| {priority} | {triage['priority_counts'][priority]} |")
    lines.extend([
        "",
        "## Candidate leads (not confirmed findings)",
        "",
        "| Priority | Category | Candidate URL | Query keys | Corroborated in urls.txt | Score |",
        "|---|---|---|---|---:|---:|",
    ])
    for lead in triage["leads"]:
        url = lead["candidate_url"].replace("|", "%7C").replace("`", "%60")
        category = ", ".join(name.removeprefix("gf_").removesuffix(".txt") for name in lead["evidence_sources"])
        keys = ", ".join(lead["query_parameter_names"]).replace("|", "%7C").replace("`", "%60") or "—"
        lines.append(
            f"| {lead['triage_priority']} | {category} | `{url}` | {keys} | "
            f"{'yes' if lead['corroborated_by_urls_txt'] else 'no'} | {lead['triage_score']} |"
        )
    lines.extend(["", "## Recommended review and remediation", ""])
    for index, lead in enumerate(triage["leads"], 1):
        category = ", ".join(name.removeprefix("gf_").removesuffix(".txt") for name in lead["evidence_sources"])
        lines.append(f"{index}. **{category} — {lead['triage_priority']} priority (unvalidated)**")
        lines.append(f"   - Candidate: `{lead['candidate_url']}`")
        lines.append(f"   - Evidence: {', '.join(lead['signals']) or 'GF pattern match only'}")
        lines.append(f"   - Review: {lead['recommended_review']}")
        for guidance in lead["remediation_guidance"]:
            lines.append(f"   - Remediation: {guidance}")
        lines.append("")
    lines.extend(["## Interpretation and safety limits", ""])
    lines.extend(f"- {item}" for item in report["interpretation"])
    lines.append("")
    lines.append("**Conclusion:** These are investigation leads, not vulnerability findings. Validate only with written authorization.")
    return "\n".join(lines) + "\n"


def save_report_v2(root, label, report):
    directory = _report_directory(root, label)
    payloads = {
        "hunt-ai-intelligence-v2.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-intelligence-v2.md": render_markdown_v2(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked report file.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v2-", dir=str(directory))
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
