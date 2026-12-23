#!/usr/bin/env bash
# Offline tests for cloud opt-in, evidence minimization and per-request preview gating.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$ROOT" <<'PY'
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import sys
from unittest import mock

root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "ai"))
from cloud_transfer import build_cloud_evidence, confirm_cloud_transfer
from provider_policy import ProviderPolicyError

config = {
    "mode": "cloud",
    "cloud_opt_in": True,
    "consent_version": "1",
    "provider": "test-provider",
    "model": "test-model",
}
context = {
    "target_hostname": "app.example.com",
    "analysis_only": True,
    "recon_file_line_counts": {"urls.txt": 12, "gf_xss.txt": 3, "private.txt": 999},
    "workspace_context": {
        "workspace_directory_present": True,
        "recon_directory_present": True,
        "written_authorization_verified": False,
        "session_metadata": {"session_label": "private-label", "cookie": "SECRET_COOKIE"},
        "recon_file_summaries": {
            "urls.txt": {"status": "available", "line_count": 12,
                         "exact_host_url_count": 9, "exact_host_query_url_count": 2,
                         "file_age_days": 4, "raw_path": "/private/path"},
            "gf_xss.txt": {"status": "available", "line_count": 3,
                           "exact_host_url_count": 3, "exact_host_query_url_count": 2,
                           "file_age_days": 4},
        },
    },
    "sstimap_candidate_counts": {"unauthenticated": 2, "authenticated": 1},
    "available_actions": [{"module": "xsstrike", "auth": False}],
    "exact_host_url_count": 9,
    "exact_host_query_url_count": 2,
    "exact_host_gf_candidate_counts": {
        "gf_xss.txt": 3, "gf_sqli.txt": 1, "gf_idor.txt": 4,
        "gf_ssrf.txt": 0, "gf_redirect.txt": 0, "gf_lfi.txt": 0, "gf_rce.txt": 0,
    },
    "tool_readiness": {
        "xsstrike": {"status": "ready", "candidate_count": 3,
                     "reason": "/private/tool/path must not be sent"},
        "dalfox": {"status": "blocked", "candidate_count": 3,
                   "reason": "missing /private/binary/path"},
        "sstimap": {"status": "no_candidates", "candidate_count": 0,
                    "reason": "no candidate URLs"},
    },
    "api_key": "SECRET_API_KEY",
    "raw_urls": ["https://app.example.com/?token=SECRET_TOKEN"],
}
evidence = build_cloud_evidence(config, context)
serialized = str(evidence)
for forbidden in ("SECRET_COOKIE", "private-label", "SECRET_API_KEY",
                  "SECRET_TOKEN", "/private/path", "raw_urls",
                  "written_authorization_verified", "session_metadata"):
    assert forbidden not in serialized, f"sensitive or non-allowlisted value leaked: {forbidden}"
assert evidence["target_hostname"] == "app.example.com"
assert evidence["recon_file_line_counts"]["urls.txt"] == 12
assert evidence["available_actions"] == [{"module": "xsstrike", "auth": False}]
aggregates = evidence["analysis_aggregates"]
assert aggregates["exact_host_url_count"] == 9
assert aggregates["exact_host_query_url_count"] == 2
assert aggregates["exact_host_gf_candidate_counts"]["gf_idor.txt"] == 4
assert aggregates["tool_readiness"]["xsstrike"] == {
    "status": "ready", "candidate_count": 3
}
assert aggregates["tool_readiness"]["dalfox"]["status"] == "blocked"
assert "/private/tool/path" not in serialized
assert "/private/binary/path" not in serialized
assert "reason" not in serialized
assert "scope_check_passed_for_selected_host" not in serialized

for bad in (
    {**config, "cloud_opt_in": False},
    {**config, "consent_version": "stale"},
    {**config, "provider": ""},
    {**config, "mode": "local"},
):
    try:
        build_cloud_evidence(bad, context)
    except ProviderPolicyError:
        pass
    else:
        raise AssertionError("invalid cloud consent/configuration was accepted")

shown = []
confirmed_payload = confirm_cloud_transfer(config, evidence, input_fn=lambda _: "SEND",
                                           output_fn=shown.append)
assert confirmed_payload == json.dumps(evidence, ensure_ascii=True,
                                       separators=(",", ":"), sort_keys=True)
preview = "\\n".join(shown)
assert hashlib.sha256(confirmed_payload.encode("utf-8")).hexdigest() in preview
evidence["changed_after_confirmation"] = "MUST_NOT_BE_SENT"
assert "changed_after_confirmation" not in confirmed_payload
assert "changed_after_confirmation" not in preview
assert "test-provider" in preview and "test-model" in preview
assert "app.example.com" in preview
assert "SECRET_COOKIE" not in preview
assert "provider API key" in preview
assert "Authorization header" in preview

for cancelled_input in ("NO", " SEND", "SEND ", "send", "SEND\\n", ""):
    try:
        confirm_cloud_transfer(config, evidence, input_fn=lambda _, value=cancelled_input: value,
                               output_fn=lambda _: None)
    except SystemExit as exc:
        assert "cancelled" in str(exc).lower()
    else:
        raise AssertionError("non-exact cloud confirmation was accepted: " + repr(cancelled_input))

# Gemini's preview must accurately identify its provider-specific API-key header.
gemini_config = {**config, "provider": "gemini", "adapter": "google_gemini"}
gemini_preview = []
confirm_cloud_transfer(gemini_config, evidence, input_fn=lambda _: "SEND",
                       output_fn=gemini_preview.append)
assert "x-goog-api-key header" in "\\n".join(gemini_preview)
assert "Authorization header" not in "\\n".join(gemini_preview)

# Exercise the controller's real saved-profile + versioned-consent route.
# A cancelled preview must stop before budget reservation, vault access or network.
spec = importlib.util.spec_from_file_location("hunt_ai_cloud_test", root / "ai" / "hunt-ai.py")
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)
from provider_profiles import save_cloud_profile
import tempfile

with tempfile.TemporaryDirectory() as state_temp:
    state_dir = pathlib.Path(state_temp)
    state_dir.chmod(0o700)
    controller.AI_DIR = state_dir
    controller.PROFILE_FILE = state_dir / "provider-profiles.json"
    controller.CLOUD_CONSENT_FILE = state_dir / "cloud-consent.json"
    controller.CLOUD_SELECTION_FILE = state_dir / "cloud-selection.json"
    controller.CLOUD_VAULT_FILE = state_dir / "provider-cloud-vault.age"
    controller.CLOUD_BUDGET_FILE = state_dir / "cloud-budget.sqlite3"
    save_cloud_profile(controller.PROFILE_FILE, "groq", "llama-3.3-70b-versatile")
    consent = {
        "version": controller.CONSENT_VERSION, "enabled": True,
        "provider_id": "groq", "model": "llama-3.3-70b-versatile",
    }
    selection = {"provider_id": "groq", "model": "llama-3.3-70b-versatile"}
    controller.CLOUD_CONSENT_FILE.write_text(json.dumps(consent), encoding="utf-8")
    controller.CLOUD_CONSENT_FILE.chmod(0o600)
    controller.CLOUD_SELECTION_FILE.write_text(json.dumps(selection), encoding="utf-8")
    controller.CLOUD_SELECTION_FILE.chmod(0o600)
    assert controller.load_cloud_request_config()["provider"] == "groq"
    controller.local_provider_configured = lambda: True
    controller._read_controlling_tty = lambda prompt: "CANCEL"
    controller._write_controlling_tty = lambda message: None
    try:
        controller.call_model(context, task="model_assisted_classification")
    except SystemExit as exc:
        assert "cancelled" in str(exc).lower()
    else:
        raise AssertionError("saved-consent cloud route did not stop at cancelled preview")
    assert not controller.CLOUD_BUDGET_FILE.exists(), "cancelled preview reserved cloud budget"
    assert not controller.CLOUD_VAULT_FILE.exists(), "cancelled preview accessed/created cloud vault"

    # Revoke consent, then prove legacy remote provider configuration cannot bypass it.
    consent["enabled"] = False
    controller.CLOUD_CONSENT_FILE.write_text(json.dumps(consent), encoding="utf-8")
    controller.CLOUD_CONSENT_FILE.chmod(0o600)
    controller.load_config = lambda: ({**config, "base_url": "https://provider.example/v1",
                                       "api_key": "SECRET_API_KEY"}, "SECRET_API_KEY")
    try:
        controller.call_model(context, task="model_assisted_classification")
    except SystemExit as exc:
        assert "saved cloud profile" in str(exc).lower()
        assert "explicit" in str(exc).lower()
    else:
        raise AssertionError("legacy remote configuration bypassed saved consent route")

# Remote endpoints configured in local/hybrid mode must also fail closed.
for invalid_mode_config in (
    {"mode": "local", "base_url": "https://provider.example/v1", "model": "test-model"},
    {"mode": "hybrid", "base_url": "https://provider.example/v1", "model": "test-model"},
):
    controller.load_config = lambda cfg=invalid_mode_config: (cfg, "")
    try:
        controller.call_model(context, task="model_assisted_classification")
    except SystemExit as exc:
        assert "saved cloud profile" in str(exc).lower()
    else:
        raise AssertionError("remote provider configuration bypassed cloud consent")

print("HUNT AI cloud transfer gate tests passed")
PY
