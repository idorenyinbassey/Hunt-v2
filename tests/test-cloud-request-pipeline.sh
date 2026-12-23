#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT/ai" "$TMP" <<'PY'
import json
import pathlib
import sqlite3
import sys
import weakref

sys.path.insert(0, sys.argv[1])
import cloud_request_pipeline as pipeline
import provider_runtime as runtime
from persistent_budget import PersistentBudgetError
from provider_profiles import save_cloud_profile, get_cloud_profile
from provider_runtime import ProviderRuntimeError
from provider_vault import ProviderVaultError
from provider_transport import ProviderTransportError
from request_budget import RequestBudgetPolicy

root = pathlib.Path(sys.argv[2])
private = root / "private" / "ai"
private.mkdir(parents=True, mode=0o700)
private.chmod(0o700)
profiles = private / "provider-profiles.json"
vault = private / "provider-cloud-vault.age"

for provider, model in (
    ("groq", "llama-3.3-70b-versatile"),
    ("gemini", "gemini-2.5-flash"),
    ("openrouter", "meta-llama/llama-3.3-70b-instruct:free"),
):
    save_cloud_profile(profiles, provider, model)

context = {
    "target_hostname": "app.example.com",
    "analysis_only": True,
    "recon_file_line_counts": {"urls.txt": 12, "gf_xss.txt": 0},
    "workspace_context": {
        "workspace_directory_present": True,
        "recon_directory_present": True,
        "recon_file_summaries": {
            "urls.txt": {"status": "available", "line_count": 12,
                         "exact_host_url_count": 9, "exact_host_query_url_count": 0,
                         "file_age_days": 2},
        },
    },
    "sstimap_candidate_counts": {"unauthenticated": 0, "authenticated": 0},
    "available_actions": [],
}
policy = RequestBudgetPolicy(max_requests=3, max_output_tokens=2048,
                             timeout_seconds=10, max_retries=0)
valid_proposal = {"summary": "Read-only aggregate analysis completed.", "actions": []}
groq_wire = json.dumps({
    "choices": [{"message": {"content": json.dumps(valid_proposal)}}]
}).encode("utf-8")
gemini_wire = json.dumps({
    "candidates": [{"content": {"parts": [{"text": json.dumps(valid_proposal)}]}}]
}).encode("utf-8")

events = []
requests = []
original_get_credential = runtime.get_provider_credential
original_lease_class = runtime.CloudCredentialLease
lease_instances = []

def fake_get_credential(path, provider_id):
    events.append("vault")
    return "TEST_CLOUD_PIPELINE_SECRET"

class TrackingLease(original_lease_class):
    def __init__(self, profile, key):
        super().__init__(profile, key)
        lease_instances.append(self)

runtime.get_provider_credential = fake_get_credential
runtime.CloudCredentialLease = TrackingLease

def make_config(provider):
    profile = get_cloud_profile(profiles, provider)
    return {
        **profile,
        "provider": provider,
        "mode": "cloud",
        "cloud_opt_in": True,
        "consent_version": "1",
    }

def fake_transport(response):
    def run(request, timeout_seconds, max_response_bytes, cancel_check=None):
        events.append("transport")
        if cancel_check is not None and cancel_check():
            raise ProviderTransportError("provider request cancelled by HUNT STOP")
        assert timeout_seconds == 10
        assert max_response_bytes == 1024 * 1024
        assert b"TEST_CLOUD_PIPELINE_SECRET" not in request.data
        requests.append({
            "url": request.full_url,
            "authorization": request.get_header("Authorization"),
            "gemini_key": request.get_header("X-goog-api-key"),
            "data": request.data,
            "request_ref": weakref.ref(request),
            "headers_ref": request.headers,
            "unredirected_headers_ref": request.unredirected_hdrs,
        })
        return response
    return run

def fake_reserve(*args, **kwargs):
    events.append("budget")
    return original_reserve(*args, **kwargs)

original_reserve = pipeline.reserve_persistent_request
pipeline.reserve_persistent_request = fake_reserve

# Successful Groq request: exact SEND precedes budget, vault and transport.
groq_cfg = make_config("groq")
groq_db = private / "groq-budget.sqlite3"
preview = []
events.clear()
result = pipeline.call_cloud_request(
    context, groq_cfg, profiles, vault, groq_db,
    input_fn=lambda _: events.append("send") or "SEND",
    output_fn=preview.append,
    budget_policy=policy,
    period="2026-12",
    transport_fn=fake_transport(groq_wire),
)
assert result == valid_proposal
assert events == ["send", "budget", "vault", "transport"], events
assert "No monetary spending ceiling is configured" in "\n".join(preview)
assert any("Exact evidence payload SHA-256:" in line for line in preview)
body = json.loads(requests[-1]["data"])
assert body["messages"][1]["content"] == json.dumps(
    pipeline.build_cloud_evidence(groq_cfg, context),
    ensure_ascii=True, separators=(",", ":"), sort_keys=True,
)
assert requests[-1]["authorization"] == "Bearer TEST_CLOUD_PIPELINE_SECRET"
assert lease_instances[-1]._closed is True and lease_instances[-1]._headers == {}
assert requests[-1]["request_ref"]() is None, "provider request object was retained after lease close"
assert requests[-1]["headers_ref"] == {}
assert requests[-1]["unredirected_headers_ref"] == {}

# Gemini uses its native adapter and x-goog-api-key header.
gemini_cfg = make_config("gemini")
gemini_db = private / "gemini-budget.sqlite3"
events.clear()
result = pipeline.call_cloud_request(
    context, gemini_cfg, profiles, vault, gemini_db,
    input_fn=lambda _: events.append("send") or "SEND",
    output_fn=lambda _: None,
    budget_policy=policy,
    period="2026-12",
    transport_fn=fake_transport(gemini_wire),
)
assert result == valid_proposal
gemini_request = requests[-1]
assert gemini_request["gemini_key"] == "TEST_CLOUD_PIPELINE_SECRET"
assert gemini_request["authorization"] is None
assert b"TEST_CLOUD_PIPELINE_SECRET" not in gemini_request["data"]
assert lease_instances[-1]._closed is True and lease_instances[-1]._headers == {}
assert requests[-1]["request_ref"]() is None, "Gemini request object was retained after lease close"
assert requests[-1]["headers_ref"] == {}
assert requests[-1]["unredirected_headers_ref"] == {}

# Invalid Gemini model identifiers fail before preview, budget or vault access.
save_cloud_profile(profiles, "gemini", "gemini/invalid")
bad_gemini = make_config("gemini")
events.clear()
bad_gemini_db = private / "bad-gemini-budget.sqlite3"
try:
    pipeline.call_cloud_request(
        context, bad_gemini, profiles, vault, bad_gemini_db,
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None, budget_policy=policy, period="2026-12",
        transport_fn=fake_transport(gemini_wire),
    )
except pipeline.CloudPipelineError as exc:
    assert "Gemini model identifier is invalid" in str(exc)
else:
    raise AssertionError("invalid Gemini model passed profile validation")
assert events == [] and not bad_gemini_db.exists()

# OpenRouter fallback is disabled even before the adapter-level hardening lands.
openrouter_cfg = make_config("openrouter")
openrouter_db = private / "openrouter-budget.sqlite3"
events.clear()
pipeline.call_cloud_request(
    context, openrouter_cfg, profiles, vault, openrouter_db,
    input_fn=lambda _: events.append("send") or "SEND",
    output_fn=lambda _: None,
    budget_policy=policy,
    period="2026-12",
    transport_fn=fake_transport(groq_wire),
)
openrouter_body = json.loads(requests[-1]["data"])
assert openrouter_body["provider"]["allow_fallbacks"] is False
assert "models" not in openrouter_body

# Cancellation is before budget reservation, vault unlock and transport setup.
cancel_db = private / "cancel-budget.sqlite3"
events.clear()
try:
    pipeline.call_cloud_request(
        context, groq_cfg, profiles, vault, cancel_db,
        input_fn=lambda _: events.append("cancel") or " SEND",
        output_fn=lambda _: None,
        budget_policy=policy,
        period="2026-12",
        transport_fn=fake_transport(groq_wire),
    )
except SystemExit as exc:
    assert "cancelled" in str(exc).lower()
else:
    raise AssertionError("non-exact SEND was accepted")
assert events == ["cancel"], events
assert not cancel_db.exists()

# Budget exhaustion occurs after preview but before vault unlock/transport.
one_request = RequestBudgetPolicy(max_requests=1, max_output_tokens=2048,
                                  timeout_seconds=10, max_retries=0)
budget_db = private / "exhausted-budget.sqlite3"
events.clear()
pipeline.call_cloud_request(
    context, groq_cfg, profiles, vault, budget_db,
    input_fn=lambda _: events.append("send") or "SEND",
    output_fn=lambda _: None,
    budget_policy=one_request,
    period="2026-12",
    transport_fn=fake_transport(groq_wire),
)
events.clear()
try:
    pipeline.call_cloud_request(
        context, groq_cfg, profiles, vault, budget_db,
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None,
        budget_policy=one_request,
        period="2026-12",
        transport_fn=fake_transport(groq_wire),
    )
except pipeline.CloudPipelineError as exc:
    assert "quota exhausted" in str(exc)
else:
    raise AssertionError("persistent request quota was exceeded")
assert events == ["send", "budget"], events

# Invalid profile/adapter mismatch is rejected before preview, budget or vault.
bad_config = {**groq_cfg, "adapter": "google_gemini"}
events.clear()
try:
    pipeline.call_cloud_request(
        context, bad_config, profiles, vault, private / "bad-profile.sqlite3",
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None, budget_policy=policy, period="2026-12",
        transport_fn=fake_transport(groq_wire),
    )
except pipeline.CloudPipelineError as exc:
    assert "does not match" in str(exc)
else:
    raise AssertionError("provider adapter mismatch was accepted")
assert events == []

# Vault failure never constructs or sends a provider request.
runtime.get_provider_credential = lambda *_: (_ for _ in ()).throw(
    ProviderVaultError("simulated locked vault")
)
events.clear()
try:
    pipeline.call_cloud_request(
        context, groq_cfg, profiles, vault, private / "vault-failure.sqlite3",
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None, budget_policy=policy, period="2026-12",
        transport_fn=fake_transport(groq_wire),
    )
except ProviderRuntimeError:
    pass
else:
    raise AssertionError("locked vault did not fail closed")
assert events == ["send", "budget"]

# Transport failure still closes the ephemeral lease.
runtime.get_provider_credential = fake_get_credential
def broken_transport(*args, **kwargs):
    events.append("transport-failed")
    raise ProviderTransportError("simulated bounded transport failure")
events.clear()
before = len(lease_instances)
try:
    pipeline.call_cloud_request(
        context, groq_cfg, profiles, vault, private / "transport-failure.sqlite3",
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None, budget_policy=policy, period="2026-12",
        transport_fn=broken_transport,
    )
except pipeline.CloudPipelineError as exc:
    assert "cloud provider request failed safely" in str(exc)
else:
    raise AssertionError("transport failure was not surfaced")
assert lease_instances[-1]._closed is True and lease_instances[-1]._headers == {}
assert len(lease_instances) == before + 1

# STOP blocks the request before preview, budget reservation, vault or transport.
stop_file = private / "STOP"
stop_file.write_text("STOP")
events.clear()
try:
    pipeline.call_cloud_request(
        context, groq_cfg, profiles, vault, private / "stopped-budget.sqlite3",
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None, stop_file=stop_file,
        budget_policy=policy, period="2026-12",
        transport_fn=fake_transport(groq_wire),
    )
except pipeline.CloudPipelineError as exc:
    assert "STOP" in str(exc)
else:
    raise AssertionError("STOP did not block cloud request")
assert events == []
assert not (private / "stopped-budget.sqlite3").exists()

# STOP raised after transport setup still aborts the request and closes the lease.
late_stop = private / "late-STOP"
events.clear()
before = len(lease_instances)
def stop_during_transport(request, timeout_seconds, max_response_bytes, cancel_check=None):
    events.append("transport")
    late_stop.write_text("STOP")
    assert cancel_check is not None and cancel_check() is True
    raise ProviderTransportError("provider request cancelled by HUNT STOP")
try:
    pipeline.call_cloud_request(
        context, groq_cfg, profiles, vault, private / "late-stop-budget.sqlite3",
        input_fn=lambda _: events.append("send") or "SEND",
        output_fn=lambda _: None, stop_file=late_stop,
        budget_policy=policy, period="2026-12",
        transport_fn=stop_during_transport,
    )
except pipeline.CloudPipelineError as exc:
    assert "cancelled by HUNT STOP" in str(exc)
else:
    raise AssertionError("late STOP did not abort provider transport")
assert lease_instances[-1]._closed is True and lease_instances[-1]._headers == {}
assert len(lease_instances) == before + 1
assert events == ["send", "budget", "vault", "transport"], events

# The ledger stores only aggregate counters and never credentials/evidence.
with sqlite3.connect(groq_db) as connection:
    columns = {row[1] for row in connection.execute("PRAGMA table_info(budget_reservations)")}
    assert columns == {"scope", "period", "requests", "estimated_cost"}
    stored = connection.execute("SELECT * FROM budget_reservations").fetchall()
    assert stored and "TEST_CLOUD_PIPELINE_SECRET" not in repr(stored)

runtime.get_provider_credential = original_get_credential
runtime.CloudCredentialLease = original_lease_class
print("HUNT AI guarded cloud request pipeline tests passed")
PY
