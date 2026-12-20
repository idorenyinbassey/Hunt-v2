#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT/ai/provider_policy.py" <<'PY'
import importlib.util
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("provider_policy_test", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

valid = {
    "mode": "cloud",
    "cloud_opt_in": True,
    "consent_version": module.CONSENT_VERSION,
    "provider": "test-provider",
    "model": "test-model",
}
assert module.require_cloud_opt_in(valid) is True

for invalid in (
    None,
    [],
    {},
    {"mode": "local", "cloud_opt_in": True, "consent_version": "1", "provider": "p", "model": "m"},
    {"mode": "cloud", "cloud_opt_in": False, "consent_version": "1", "provider": "p", "model": "m"},
    {"mode": "cloud", "cloud_opt_in": True, "consent_version": "old", "provider": "p", "model": "m"},
    {"mode": "cloud", "cloud_opt_in": True, "consent_version": "1", "model": "m"},
    {"mode": "cloud", "cloud_opt_in": True, "consent_version": "1", "provider": "p"},
):
    try:
        module.require_cloud_opt_in(invalid)
    except module.ProviderPolicyError:
        pass
    else:
        raise AssertionError(f"cloud policy failed open: {invalid!r}")

source = {
    "target_hostname": "app.example.test",
    "counts": {"urls": 12, "query_urls": 3},
    "api_key": "top-secret",
    "nested": {
        "Authorization": "Bearer abc.def.ghi",
        "Cookie": "sid=private",
        "note": "Authorization: Bearer abc.def.ghi",
    },
    "summary": "password=hunter2; public finding",
    "header": "Set-Cookie: session=private; HttpOnly",
}
clean = module.sanitize_cloud_evidence(source)
serialized = str(clean)
for secret in ("top-secret", "abc.def.ghi", "sid=private", "hunter2", "session=private"):
    assert secret not in serialized, f"sensitive value leaked: {secret}"
assert clean["target_hostname"] == "app.example.test"
assert clean["counts"] == {"urls": 12, "query_urls": 3}
assert "api_key" not in clean
assert "Authorization" not in clean["nested"]
assert "Cookie" not in clean["nested"]

for bad in ([], "text", None):
    try:
        module.sanitize_cloud_evidence(bad)
    except module.ProviderPolicyError:
        pass
    else:
        raise AssertionError("non-object evidence accepted")

try:
    module.sanitize_cloud_evidence({"large": "x" * (module.MAX_EVIDENCE_BYTES + 1)})
except module.ProviderPolicyError:
    pass
else:
    raise AssertionError("oversized evidence accepted")

deep = {}
cursor = deep
for _ in range(module.MAX_DEPTH + 2):
    cursor["next"] = {}
    cursor = cursor["next"]
try:
    module.sanitize_cloud_evidence(deep)
except module.ProviderPolicyError:
    pass
else:
    raise AssertionError("over-nested evidence accepted")

print("HUNT AI provider security policy tests passed")
PY
