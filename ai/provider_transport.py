"""Bounded, redirect-resistant provider HTTP transport.

This boundary is for provider inference only. It never performs target or
scanner traffic and does not grant consent or enable cloud inference.
"""
import socket
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse


DEFAULT_TIMEOUT_SECONDS = 20
MAX_TIMEOUT_SECONDS = 120
DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class ProviderTransportError(ValueError):
    """Secret-safe provider transport failure."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_endpoint(url):
    if not isinstance(url, str) or len(url) > 2048:
        raise ProviderTransportError("provider endpoint is missing or invalid")
    try:
        parsed = urlparse(url)
        port = parsed.port
        host = parsed.hostname
    except ValueError:
        raise ProviderTransportError("provider endpoint is malformed") from None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ProviderTransportError("provider endpoint contains forbidden URL components")
    if parsed.scheme == "https":
        if host not in {"api.groq.com", "openrouter.ai", "generativelanguage.googleapis.com"} or port not in (None, 443):
            raise ProviderTransportError("remote provider endpoint is not in the approved HTTPS host catalog")
        return
    if (parsed.scheme == "http" and host in {"127.0.0.1", "::1", "localhost"}
            and port == 11434):
        return
    raise ProviderTransportError("provider endpoint must be HTTPS; HTTP is allowed only for local Ollama")


def perform_provider_request(request, timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
                             max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES,
                             opener=None, cancel_check=None):
    """Perform one bounded provider request without redirects or retry loops.

    The caller owns request lifetime and must not retain auth headers or the
    request object beyond the credential lease. Retries, if allowed, must be
    decided by the caller's request-budget policy and must never be implicit.
    """
    if not isinstance(request, urllib.request.Request):
        raise ProviderTransportError("provider request object is invalid")
    if (type(timeout_seconds) not in (int, float)
            or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS):
        raise ProviderTransportError("provider request timeout is outside the allowed range")
    if (type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES):
        raise ProviderTransportError("provider response limit is outside the allowed range")
    _validate_endpoint(request.full_url)
    if cancel_check is not None and not callable(cancel_check):
        raise ProviderTransportError("provider cancellation check is invalid")

    try:
        if cancel_check is not None and cancel_check():
            raise ProviderTransportError("provider request cancelled by HUNT STOP")
        client = opener if opener is not None else urllib.request.build_opener(_NoRedirectHandler())
        # Dependency-injected openers must enforce the same redirect policy;
        # otherwise a POST could forward credentials to a redirect destination.
        handlers = getattr(client, "handlers", None)
        if not isinstance(handlers, list):
            raise ProviderTransportError("provider opener does not expose a verifiable redirect policy")
        redirect_handlers = [item for item in handlers
                             if isinstance(item, urllib.request.HTTPRedirectHandler)]
        if (len(redirect_handlers) != 1
                or not isinstance(redirect_handlers[0], _NoRedirectHandler)):
            raise ProviderTransportError("provider opener must refuse all redirects")
        deadline = time.monotonic() + float(timeout_seconds)
        with client.open(request, timeout=float(timeout_seconds)) as response:
            status = getattr(response, "status", getattr(response, "code", 200))
            if type(status) is not int or status < 200 or status >= 300:
                raise ProviderTransportError("provider returned a non-success HTTP status")
            # urllib's open timeout does not impose a total deadline on a
            # streaming response. Tighten the underlying socket timeout before
            # every read so slow-drip responses cannot extend the request.
            try:
                response_socket = response.fp.raw._sock
            except AttributeError:
                raise ProviderTransportError("provider response socket is unavailable; refusing unbounded read") from None
            chunks = []
            total = 0
            while True:
                if cancel_check is not None and cancel_check():
                    raise ProviderTransportError("provider request cancelled by HUNT STOP")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ProviderTransportError("provider request exceeded its total deadline")
                response_socket.settimeout(remaining)
                # HTTPResponse.read1 performs at most one buffered/raw read.
                # Do not use read(), which may loop to fill the requested size
                # and allow a slow-drip peer to exceed the total deadline.
                read_once = getattr(response, "read1", None)
                if not callable(read_once):
                    raise ProviderTransportError("provider response cannot be read with bounded single-read operations")
                chunk = read_once(min(16384, max_response_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_response_bytes:
                    raise ProviderTransportError("provider response exceeded the configured byte limit")
                chunks.append(chunk)
            return b"".join(chunks)
    except ProviderTransportError:
        raise
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError,
            socket.timeout, OSError, ValueError) as exc:
        # Never expose exception text: urllib errors can contain request URLs.
        raise ProviderTransportError(
            "provider transport failed (" + type(exc).__name__ + ")"
        ) from None
