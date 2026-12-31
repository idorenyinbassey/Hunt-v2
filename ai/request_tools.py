"""Scoped HTTP request and HTML form inspection for HUNT AI."""
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, build_opener, HTTPCookieProcessor
import os
import subprocess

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


def _fetch(url, host, label):
    parts = _checked_url(url, host)
    request_headers = {"User-Agent": "HUNT-Toolkit/2 request-inspection"}
    cookie_names = []
    if policy.session_exists(label, host):
        meta = policy.ROOT / "private" / "sessions" / "metadata" / (label + ".meta")
        bound_host = ""
        try:
            for line in meta.read_text(encoding="utf-8").splitlines():
                if line.startswith("host="):
                    bound_host = line.split("=", 1)[1].strip()
                    break
        except OSError:
            bound_host = ""
        if bound_host != host.lower():
            raise ValueError("Saved session host binding does not match this workspace.")
        result = subprocess.run(
            ["bash", str(Path(__file__).resolve().parent.parent / "core" / "session.sh"),
             "get", label, bound_host],
            cwd=policy.ROOT, capture_output=True, text=True, timeout=20,
            env=policy.module_environment(),
        )
        if result.returncode:
            raise ValueError("Could not decrypt the saved host-bound session.")
        cookie = result.stdout.strip()
        if cookie.lower().startswith("cookie:"):
            cookie = cookie.split(":", 1)[1].strip()
        if "\\r" in cookie or "\\n" in cookie:
            raise ValueError("Saved session contains an invalid cookie header.")
        request_headers["Cookie"] = cookie
        cookie_names = [part.strip().split("=", 1)[0] for part in cookie.split(";") if "=" in part]
    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))
    req = Request(url, headers=request_headers)
    with opener.open(req, timeout=20) as response:
        body = response.read(2_000_000)
        final_url = response.geturl()
        _checked_url(final_url, host)
    safe_headers = {k: ("[REDACTED]" if k.lower() in ("cookie", "authorization") else v)
                    for k, v in request_headers.items()}
    return {"url": final_url, "method": "GET", "headers": safe_headers,
            "cookies": [{"name": name, "value": "[REDACTED]"} for name in cookie_names],
            "body": "", "html": body.decode("utf-8", "replace")}


def capture_request(url, host, label):
    """Capture a scoped GET request and store a protected raw HTTP request template."""
    result = _fetch(url, host, label)
    parts = urlsplit(result["url"])
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    directory = policy.ROOT / "private" / "ai" / "requests"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    path = directory / (policy.validate_label(label) + "-captured.request")
    raw = f"GET {target} HTTP/1.1\\r\\nHost: {parts.netloc}\\r\\nUser-Agent: HUNT-Toolkit/2\\r\\nConnection: close\\r\\n\\r\\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
        stream.write(raw)
    result.pop("html", None)
    result["request_file"] = str(path)
    result["note"] = "Captured GET only. POST bodies must be supplied from extracted form fields; this does not intercept browser traffic."
    return result


def extract_forms(url, host, label):
    result = _fetch(url, host, label)
    parser = _Forms()
    parser.feed(result["html"])
    forms = []
    for form in parser.forms:
        action = urljoin(result["url"], form["action"] or result["url"])
        _checked_url(action, host)
        forms.append({"action": action, "method": form["method"],
                      "fields": form["fields"], "csrf_field": form["csrf_field"]})
    if len(forms) == 1:
        return {"url": result["url"], **forms[0], "forms": forms}
    return {"url": result["url"], "forms": forms}
