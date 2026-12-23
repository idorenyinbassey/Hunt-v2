#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT/ai" <<'PY'
import importlib.util
import json
import pathlib
import sys
import urllib.parse

sys.path.insert(0, sys.argv[1])
from provider_adapter import adapter_for_config, ProviderAdapterError, GeminiDeveloperAdapter

adapter = adapter_for_config({"adapter": "google_gemini"})
assert isinstance(adapter, GeminiDeveloperAdapter)
source = {
    "model": "gemini-3.8-flash",
    "temperature": 0.1,
    "messages": [
        {"role": "system", "content": "Return JSON only."},
        {"role": "user", "content": "Summarize these aggregate counts."},
    ],
    "response_format": {"type": "json_object"},
}
request = adapter.build_request(
    "https://generativelanguage.googleapis.com/v1beta/",
    json.dumps(source).encode(),
    {"Content-Type": "application/json", "Authorization": "Bearer TEST_GEMINI_KEY"},
)
assert request.full_url == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent"
assert request.get_method() == "POST"
assert request.get_header("X-goog-api-key") == "TEST_GEMINI_KEY"
assert request.get_header("Authorization") is None
wire = json.loads(request.data)
assert wire["systemInstruction"]["parts"][0]["text"] == "Return JSON only."
assert wire["contents"] == [
    {"role": "user", "parts": [{"text": "Summarize these aggregate counts."}]}
]
assert wire["generationConfig"]["responseMimeType"] == "application/json"

response = {
    "candidates": [{
        "content": {"parts": [{"text": '{"summary":"Evidence incomplete","actions":[]}'}]}
    }]
}
assert adapter.parse_response(json.dumps(response).encode()) == {
    "summary": "Evidence incomplete", "actions": []
}

for endpoint in (
    "http://generativelanguage.googleapis.com/v1beta",
    "https://evil.example/v1beta",
    "https://user:pass@generativelanguage.googleapis.com/v1beta",
    "https://generativelanguage.googleapis.com/v1beta?key=LEAK",
    "https://generativelanguage.googleapis.com:invalid/v1beta",
    "https://[invalid-ipv6/v1beta",
):
    try:
        adapter.build_request(endpoint, json.dumps(source).encode(),
                              {"Authorization": "Bearer TEST_GEMINI_KEY"})
    except ProviderAdapterError:
        pass
    else:
        raise AssertionError("unsafe Gemini endpoint accepted")

for bad_headers in ({}, {"Authorization": "TEST_GEMINI_KEY"},
                    {"Authorization": "Bearer "}):
    try:
        adapter.build_request("https://generativelanguage.googleapis.com/v1beta",
                              json.dumps(source).encode(), bad_headers)
    except ProviderAdapterError:
        pass
    else:
        raise AssertionError("invalid Gemini auth accepted")

for bad_key in ("Bearer BAD\nInjected: yes", "Bearer " + "X" * 5000):
    try:
        adapter.build_request("https://generativelanguage.googleapis.com/v1beta",
                              json.dumps(source).encode(), {"Authorization": bad_key})
    except ProviderAdapterError:
        pass
    else:
        raise AssertionError("malformed Gemini API key header accepted")

for bad_source in (
    [],
    "not-an-object",
    {"model": "../bad", "messages": [{"role": "user", "content": "x"}]},
    {"model": "gemini-test", "messages": [{"role": "tool", "content": "x"}]},
    {"model": "gemini-test", "messages": [{"role": "user", "content": {"text": "x"}}]},
    {"model": "gemini-test", "messages": []},
):
    try:
        adapter.build_request("https://generativelanguage.googleapis.com/v1beta",
                              json.dumps(bad_source).encode(),
                              {"Authorization": "Bearer TEST_GEMINI_KEY"})
    except ProviderAdapterError:
        pass
    else:
        raise AssertionError("invalid Gemini request accepted")

for malformed in (b"not-json", b'{"candidates":[]}',
                  json.dumps({"candidates":[{"content":{"parts":[{"text":"[]"}]}}]}).encode()):
    try:
        adapter.parse_response(malformed)
    except ProviderAdapterError:
        pass
    else:
        raise AssertionError("malformed Gemini response accepted")

print("HUNT AI Gemini Developer API adapter tests passed")
PY
