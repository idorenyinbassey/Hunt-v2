#!/usr/bin/env bash
# core/url.sh — strict URL/host parsing used by scope enforcement.
# Requires Python 3 (already a core toolkit dependency).
hunt_url_require_http() {
  python3 - "$1" <<'PYHTTP'
import sys
from urllib.parse import urlsplit
try:
    parsed = urlsplit(sys.argv[1].strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("an absolute HTTP(S) URL is required")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing user-info are rejected")
    _ = parsed.port
    if not parsed.hostname:
        raise ValueError("URL has no hostname")
except ValueError as exc:
    print(str(exc), file=sys.stderr)
    raise SystemExit(1)
PYHTTP
}

hunt_url_host() {
  python3 - "$1" <<'PYURL'
import ipaddress
import re
import sys
from urllib.parse import urlsplit

value = sys.argv[1].strip()
if not value or any(ord(c) < 33 or ord(c) == 127 for c in value):
    raise SystemExit("invalid empty/whitespace URL or host")

if "://" in value:
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise SystemExit("only absolute http:// or https:// URLs are accepted")
    if parsed.username is not None or parsed.password is not None:
        raise SystemExit("URLs containing user-info are rejected")
    try:
        _ = parsed.port
        host = parsed.hostname
    except ValueError as exc:
        raise SystemExit(f"invalid URL port: {exc}")
else:
    if any(ch in value for ch in "/?#@"):
        raise SystemExit("expected a hostname or an absolute HTTP(S) URL")
    parsed = urlsplit("//" + value)
    try:
        _ = parsed.port
        host = parsed.hostname
    except ValueError as exc:
        raise SystemExit(f"invalid host/port: {exc}")

if not host:
    raise SystemExit("URL has no hostname")
host = host.rstrip(".").lower()
try:
    host = ipaddress.ip_address(host).compressed
except ValueError:
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise SystemExit("invalid internationalized hostname")
    if len(host) > 253:
        raise SystemExit("hostname is too long")
    labels = host.split(".")
    if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise SystemExit("invalid DNS hostname")
print(host)
PYURL
}
