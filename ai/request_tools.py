"""Scoped HTTP request and HTML form inspection for HUNT AI."""
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, build_opener, HTTPCookieProcessor\nimport subprocess
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path

import policy


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag.lower() == "form":
            self.current = {"action": a.get("action", ""), "method": a.get("method", "get").upper(),
                            "fields": [], "csrf_field": None}
            self.forms.append(self.current)
        elif tag.lower() in ("input", "textarea", "select", "button") and self.current is not None:
            name = a.get("name")
            if name:
                field = {"name": name, "type": a.get("type", tag.lower())}
                self.current["fields"].append(field)
                if a.get("type", "").lower() == "hidden" and ("csrf" in name.lower() or "token" in name.lower()):
                    self.current["csrf_field"] = name

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self.current = None


def _checked_url(url, host):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError("A valid absolute HTTP(S) URL is required.")
    policy.scope_check(parts.hostname)
    if parts.hostname.lower() != host.lower():
        raise ValueError("URL host must match the selected HUNT workspace host.")
    return parts


def _fetch(url, host):
    _checked_url(url, host)
    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))
    req = Request(url, headers={"User-Agent": "HUNT-Toolkit/2 request-inspection"})
    with opener.open(req, timeout=20) as response:
        body = response.read(2_000_000)
        final_url = response.geturl()
        _checked_url(final_url, host)
        headers = {k: v for k, v in response.headers.items()
                   if k.lower() not in ("set-cookie", "authorization", "proxy-authorization")}
    cookies = [{"name": c.name, "value": "[REDACTED]", "domain": c.domain, "path": c.path} for c in jar]
    return {"url": final_url, "method": "GET", "headers": headers,
            "cookies": cookies, "body": "", "html": body.decode("utf-8", "replace")}


def capture_request(url, host, label):
    """Capture a scoped GET request and store a protected raw request template."""
    result = _fetch(url, host, label)
    parts = urlsplit(result["url"])
    request_target = parts.path or "/"
    if parts.query:
        request_target += "?" + parts.query
    directory = policy.ROOT / "private" / "ai" / "requests"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    path = directory / (policy.validate_label(label) + "-captured.request")
    host_header = parts.netloc
    raw = f"GET {request_target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: HUNT-Toolkit/2\r\nConnection: close\r\n\r\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
        stream.write(raw)
    result.pop("html", None)
    result["request_file"] = str(path)
    result["note"] = "Captured GET only. POST bodies must be supplied from the form fields/operator workflow; no browser traffic is intercepted."
    return result


def extract_forms(url, host):
    result = _fetch(url, host)
    parser = _Forms()
    parser.feed(result["html"])
    forms = []
    for form in parser.forms:
        action = urljoin(result["url"], form["action"] or result["url"])
        _checked_url(action, host)
        forms.append({"action": action, "method": form["method"],
                      "fields": form["fields"], "csrf_field": form["csrf_field"]})
    return {"url": result["url"], "forms": forms}
