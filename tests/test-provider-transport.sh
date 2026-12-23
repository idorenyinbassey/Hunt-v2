#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT/ai" <<'PY'
import io
import socket
import sys
import urllib.error
from types import SimpleNamespace
import urllib.request

sys.path.insert(0, sys.argv[1])
from provider_transport import (
    ProviderTransportError, _NoRedirectHandler, perform_provider_request,
)

class Response:
    status = 200
    def __init__(self, data):
        self.stream = io.BytesIO(data)
        self.read_sizes = []
        self.socket_timeouts = []
        self.fp = SimpleNamespace(raw=SimpleNamespace(_sock=SimpleNamespace(
            settimeout=self.socket_timeouts.append)))
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.stream.read(size)
    def read1(self, size=-1):
        self.read_sizes.append(size)
        return self.stream.read(size)

class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.calls = response, error, []
        self.handlers = [_NoRedirectHandler()]
    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if self.error:
            raise self.error
        return self.response

req = urllib.request.Request(
    "https://api.groq.com/openai/v1/chat/completions",
    data=b"{}",
    headers={"Authorization": "Bearer TEST_TRANSPORT_SECRET"},
    method="POST",
)
response = Response(b'{"ok":true}')
opener = FakeOpener(response)
assert perform_provider_request(req, timeout_seconds=12, max_response_bytes=32,
                                opener=opener) == b'{"ok":true}'
assert opener.calls[0][1] == 12.0
assert max(response.read_sizes) <= 33

# Bounded read stops immediately after detecting an oversized response.
try:
    perform_provider_request(req, max_response_bytes=8,
                             opener=FakeOpener(Response(b"x" * 100)))
except ProviderTransportError as exc:
    assert "byte limit" in str(exc)
else:
    raise AssertionError("oversized response was accepted")

# Redirects are refused by the handler, including dependency-injected openers.
handler = _NoRedirectHandler()
assert handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/") is None
class UnsafeRedirectOpener(FakeOpener):
    def __init__(self):
        super().__init__(Response(b"{}"))
        self.handlers = [urllib.request.HTTPRedirectHandler()]
unsafe_opener = UnsafeRedirectOpener()
try:
    perform_provider_request(req, opener=unsafe_opener)
except ProviderTransportError as exc:
    assert "refuse all redirects" in str(exc)
else:
    raise AssertionError("opener capable of redirects was accepted")
assert unsafe_opener.calls == [], "unsafe opener must be rejected before network activity"

# STOP is checked before opening the provider connection.
cancelled_opener = FakeOpener(Response(b"{}"))
try:
    perform_provider_request(req, opener=cancelled_opener, cancel_check=lambda: True)
except ProviderTransportError as exc:
    assert "cancelled by HUNT STOP" in str(exc)
else:
    raise AssertionError("provider request ignored STOP before connection")
assert cancelled_opener.calls == []

# STOP is checked between single-chunk response reads.
stop_state = [False]
class StopAfterChunk(Response):
    def read1(self, size=-1):
        self.read_sizes.append(size)
        stop_state[0] = True
        return b"x"
stopped_response = StopAfterChunk(b"")
try:
    perform_provider_request(req, opener=FakeOpener(stopped_response),
                             cancel_check=lambda: stop_state[0])
except ProviderTransportError as exc:
    assert "cancelled by HUNT STOP" in str(exc)
else:
    raise AssertionError("provider response ignored STOP during streaming")
assert len(stopped_response.read_sizes) == 1

# URL policy: remote HTTP, nonstandard remote ports and URL credentials fail.
for url in (
    "http://api.groq.com/openai/v1",
    "https://api.groq.com:8443/openai/v1",
    "https://attacker.example/openai/v1",
    "https://user:pass@api.groq.com/openai/v1",
    "https://api.groq.com/openai/v1?token=x",
    "https://api.groq.com/openai/v1#fragment",
):
    bad = urllib.request.Request(url, data=b"{}", method="POST")
    try:
        perform_provider_request(bad, opener=FakeOpener(Response(b"{}")))
    except ProviderTransportError:
        pass
    else:
        raise AssertionError("unsafe provider endpoint accepted: " + url)

# Local HTTP is restricted to the loopback Ollama port.
local = urllib.request.Request("http://127.0.0.1:11434/v1/chat/completions",
                               data=b"{}", method="POST")
assert perform_provider_request(local, opener=FakeOpener(Response(b"{}"))) == b"{}"
for url in ("http://192.168.1.2:11434/v1", "http://localhost:8080/v1"):
    bad = urllib.request.Request(url, data=b"{}", method="POST")
    try:
        perform_provider_request(bad, opener=FakeOpener(Response(b"{}")))
    except ProviderTransportError:
        pass
    else:
        raise AssertionError("non-loopback HTTP endpoint accepted")

# Errors never echo secret-bearing URLs or exception text.
secret_error = urllib.error.URLError("https://api.example/?key=TEST_TRANSPORT_SECRET")
try:
    perform_provider_request(req, opener=FakeOpener(error=secret_error))
except ProviderTransportError as exc:
    assert "TEST_TRANSPORT_SECRET" not in str(exc)
else:
    raise AssertionError("transport error was not normalized")

for timeout, limit in ((0, 10), (121, 10), (10, 0), (10, 4 * 1024 * 1024 + 1)):
    try:
        perform_provider_request(req, timeout_seconds=timeout,
                                 max_response_bytes=limit, opener=FakeOpener(Response(b"{}")))
    except ProviderTransportError:
        pass
    else:
        raise AssertionError("invalid timeout/response bound accepted")

# A slow-drip body cannot extend the overall deadline across multiple reads.
import provider_transport
clock = [100.0]
class SlowDripResponse(Response):
    def read(self, size=-1):
        self.read_sizes.append(size)
        clock[0] += 11.0
        return b"x"
    def read1(self, size=-1):
        self.read_sizes.append(size)
        clock[0] += 11.0
        return b"x"
slow = SlowDripResponse(b"")
provider_transport.time.monotonic = lambda: clock[0]
try:
    perform_provider_request(req, timeout_seconds=10, max_response_bytes=100,
                             opener=FakeOpener(slow))
except ProviderTransportError as exc:
    assert "total deadline" in str(exc)
else:
    raise AssertionError("slow-drip response exceeded total deadline")
assert slow.socket_timeouts and slow.socket_timeouts[0] == 10.0
assert len(slow.read_sizes) == 1, "deadline must be checked between single-chunk reads"

print("HUNT AI bounded provider transport tests passed")
PY
