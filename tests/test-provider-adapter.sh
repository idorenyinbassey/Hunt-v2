#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT/ai/provider_adapter.py" <<'PY'
import importlib.util
import json
import pathlib
import sys
import urllib.request

path = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("provider_adapter_test", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

# Existing provider.json files without an adapter remain compatible.
adapter = module.adapter_for_config({"base_url": "http://127.0.0.1:11434/v1", "model": "qwen"})
assert isinstance(adapter, module.OpenAICompatibleAdapter)
assert adapter.adapter_id == "openai_compatible"

explicit = module.adapter_for_config({"adapter": "openai_compatible"})
assert isinstance(explicit, module.OpenAICompatibleAdapter)

for config in (None, [], {"adapter": ""}, {"adapter": "unknown"}, {"adapter": 7}):
    try:
        module.adapter_for_config(config)
    except module.ProviderAdapterError:
        pass
    else:
        raise AssertionError(f"invalid adapter config accepted: {config!r}")

body = json.dumps({"model": "test-model", "messages": []}).encode()
request = adapter.build_request(
    "https://provider.example/v1/",
    body,
    {"Content-Type": "application/json", "Authorization": "Bearer test-secret"},
)
assert isinstance(request, urllib.request.Request)
assert request.full_url == "https://provider.example/v1/chat/completions"
assert request.get_method() == "POST"
assert request.data == body
assert request.get_header("Authorization") == "Bearer test-secret"

for base_url, request_body, headers in (
    ("", body, {}),
    ("https://provider.example/v1", "not-bytes", {}),
    ("https://provider.example/v1", body, []),
):
    try:
        adapter.build_request(base_url, request_body, headers)
    except module.ProviderAdapterError:
        pass
    else:
        raise AssertionError("invalid request inputs were accepted")

valid = {"summary": "Evidence is incomplete", "actions": []}
wire = json.dumps({"choices": [{"message": {"content": json.dumps(valid)}}]}).encode()
assert adapter.parse_response(wire) == valid

for invalid in (
    b"not-json",
    json.dumps({"choices": []}).encode(),
    json.dumps({"choices": [{"message": {"content": "not-json"}}]}).encode(),
    json.dumps({"choices": [{"message": {"content": "[]"}}]}).encode(),
):
    try:
        adapter.parse_response(invalid)
    except module.ProviderAdapterError:
        pass
    else:
        raise AssertionError("malformed provider response was accepted")

print("HUNT AI provider adapter tests passed")
PY
