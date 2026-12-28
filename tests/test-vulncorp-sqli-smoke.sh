#!/usr/bin/env bash
# Opt-in integration smoke test for the intentionally vulnerable HUNT lab.
set -Eeuo pipefail
BASE_URL="${VULNCORP_BASE_URL:-https://vulncorp-helpdesk.wasmer.app}"
LOGIN_URL="${BASE_URL%/}/index.php"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
HTML="$TMP/login.html"
REQUEST="$TMP/login.request"
LOG="$TMP/sqlmap.log"

curl --fail --silent --show-error --location "$LOGIN_URL" -o "$HTML"
python3 - "$LOGIN_URL" "$HTML" "$REQUEST" <<'PY'
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin, urlencode
import sys

url, html_path, request_path = sys.argv[1:]
class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.form = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.form = {"action": a.get("action", ""), "method": a.get("method", "GET").upper(), "fields": []}
            self.forms.append(self.form)
        elif tag in ("input", "textarea", "select") and self.form is not None and a.get("name"):
            self.form["fields"].append(a["name"])
    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None

parser = Forms()
parser.feed(open(html_path, encoding="utf-8", errors="replace").read())
form = next((f for f in parser.forms if f["method"] == "POST"), None)
if not form or not {"username", "password"}.issubset(set(form["fields"])):
    raise SystemExit("No POST login form with username and password fields was found.")
action = urljoin(url, form["action"] or url)
parts = urlsplit(action)
if parts.scheme != "https" or parts.hostname != urlsplit(url).hostname:
    raise SystemExit("Login form action changed host or is not HTTPS.")
values = {"username": "hunt_smoke_user", "password": "hunt_smoke_pass"}
if "redirect" in form["fields"]:
    values["redirect"] = "/dashboard"
body = urlencode(values)
target = parts.path or "/"
if parts.query:
    target += "?" + parts.query
raw = (f"POST {target} HTTP/1.1\\r\\nHost: {parts.netloc}\\r\\n"
       "User-Agent: HUNT-CI-SQLi-Smoke/1\\r\\n"
       "Content-Type: application/x-www-form-urlencoded\\r\\n"
       f"Content-Length: {len(body.encode())}\\r\\nConnection: close\\r\\n\\r\\n{body}")
open(request_path, "w", encoding="utf-8", newline="").write(raw)
print(f"Extracted POST form: {action}; fields={','.join(form['fields'])}")
PY

sqlmap -r "$REQUEST" -p username,password --level=5 --risk=3 --technique=BEUSTQ --batch \
  --flush-session --output-dir="$TMP/output" 2>&1 | tee "$LOG"
awk '
  /Parameter: (username|password)/ { target=1; lines=0 }
  target && /Type:/ { injectable=1 }
  target { lines++; if (lines > 30) target=0 }
  END { exit injectable ? 0 : 1 }
' "$LOG" || {
  echo "SQLmap did not identify an injectable username/password POST parameter."
  exit 1
}
echo "VulnCorp POST SQLi smoke test passed."
