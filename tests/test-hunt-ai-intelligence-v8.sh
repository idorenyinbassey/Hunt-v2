#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
python3 - "$ROOT" <<'PY'
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]) / "ai"))
from workspace_v8 import build_workspace_inventory, build_workspace_detail, render_markdown

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    (root / "targets" / "alpha" / "recon").mkdir(parents=True)
    (root / "targets" / "empty").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "config" / "scope.txt").write_text(
        "*.example.test\nexample.test\n# ignored comment\n", encoding="utf-8")
    (root / "targets" / "alpha" / "recon" / "urls.txt").write_text(
        "https://alpha.example.test/a?secret=value\n"
        "https://outside.invalid/path\n"
        "https://alpha.example.test:8443/secure?port=yes\n"
        "http://alpha.example.test:8080/status\n"
        "https://alpha.example.test:99999/invalid-port\n"
        "not-a-url\n", encoding="utf-8")
    (root / "targets" / "alpha" / "recon" / "httpx_full.txt").write_text(
        "https://alpha.example.test [200] [Security Check Required] [Nginx,jsDelivr]\\n"
        "https://www.alpha.example.test/path [301] [Moved] [nginx]\\n"
        "not-a-url [000] [invalid]\\n", encoding="utf-8")
    (root / "targets" / "alpha" / "recon" / "gf_xss.txt").write_text(
        "https://alpha.example.test/search?q=one\n", encoding="utf-8")
    (root / "targets" / "alpha" / "recon" / "gf_sqli.txt").write_text(
        "", encoding="utf-8")
    (root / "targets" / "alpha" / "recon" / "nuclei.txt").write_text(
        "scanner output without a URL\\n", encoding="utf-8")
    (root / "private" / "sessions" / "data").mkdir(parents=True)
    (root / "private" / "sessions" / "metadata").mkdir(parents=True)
    (root / "private" / "sessions" / "data" / "alpha.age").write_text(
        "ciphertext-placeholder", encoding="utf-8")
    (root / "private" / "sessions" / "metadata" / "alpha.meta").write_text(
        "label=alpha\nhost=alpha.example.test\npayload_version=1\nupdated_at=2026-12-19T00:00:00Z\n",
        encoding="utf-8")

    inventory = build_workspace_inventory(root)
    assert inventory["workspace_count"] == 2
    assert [x["label"] for x in inventory["workspaces"]] == ["alpha", "empty"]
    assert inventory["scope"]["entries"] == ["*.example.test", "example.test"]
    session = inventory["session_inventory"]["sessions"][0]
    assert session["label"] == "alpha"
    assert session["metadata"]["host"] == "alpha.example.test"
    assert "ciphertext-placeholder" not in json.dumps(inventory)
    (root / "private" / "sessions" / "metadata" / "alpha.meta").write_text(
        "label=alpha\nhost=secret_token_value\npayload_version=1\n", encoding="utf-8")
    second_inventory = build_workspace_inventory(root)
    unsafe_meta = second_inventory["session_inventory"]["sessions"][0]["metadata"]
    assert "host" not in unsafe_meta, "unvalidated session metadata leaked into the inventory"

    detail = build_workspace_detail(root, "alpha", "alpha.example.test")
    urls = detail["recon_files"]["urls.txt"]
    assert urls["valid_http_urls"] == 4
    assert urls["query_urls"] == 2
    assert urls["exact_selected_host_urls"] == 3
    assert urls["exact_selected_host_query_urls"] == 2
    assert urls["age_days"] >= 0
    assert urls["host_counts"] == {
        "alpha.example.test": 3, "outside.invalid": 1}
    httpx = detail["recon_files"]["httpx_full.txt"]
    assert httpx["valid_http_urls"] == 2
    assert httpx["host_counts"] == {
        "alpha.example.test": 1, "www.alpha.example.test": 1}
    assert httpx["content_state"] == "populated"
    assert detail["recon_files"]["gf_sqli.txt"]["content_state"] == "empty"
    assert detail["recon_files"]["nuclei.txt"]["content_state"] == "unparseable"

    rendered = render_markdown(detail)
    assert "secret=value" not in rendered
    assert "/a?" not in rendered
    assert "| Recon file | Status | Content | Lines |" in rendered
    assert "| httpx_full.txt | available | populated |" in rendered
    assert "Security Check Required" not in rendered
    assert "Nginx" not in rendered
    assert detail["target_requests"] is False
    assert detail["scanner_execution"] is False
    assert detail["model_invoked"] is False

    try:
        build_workspace_detail(root, "../alpha")
    except ValueError:
        pass
    else:
        raise AssertionError("path traversal label was accepted")

    (root / "targets" / "linked").symlink_to(root / "targets" / "alpha",
                                               target_is_directory=True)
    inventory = build_workspace_inventory(root)
    assert all(x["label"] != "linked" for x in inventory["workspaces"])

print("HUNT AI V8 workspace inventory tests passed")
PY
