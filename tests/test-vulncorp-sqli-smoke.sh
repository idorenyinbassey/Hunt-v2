#!/usr/bin/env bash
# Live integration smoke test: exercise the HUNT SQLmap wrapper end-to-end.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
BASE_URL="${VULNCORP_BASE_URL:-https://vulncorp-helpdesk.wasmer.app}"
LOGIN_URL="${BASE_URL%/}/index.php"
HOST="$(python3 - "$LOGIN_URL" <<'PY'
from urllib.parse import urlsplit
import sys
print(urlsplit(sys.argv[1]).hostname or "")
PY
)"
[ -n "$HOST" ] || { echo "Invalid VulnCorp base URL."; exit 1; }
TMP="$(mktemp -d)"
LABEL="vulncorp-ci-smoke-$$"
trap 'rm -rf "$TMP" "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"' EXIT
mkdir -p "$ROOT/targets/$LABEL/recon" "$TMP"
cp "$ROOT/config/scope.txt" "$TMP/scope.txt" 2>/dev/null || : > "$TMP/scope.txt"
grep -Fqx "$HOST" "$TMP/scope.txt" || printf '%s\n' "$HOST" >> "$TMP/scope.txt"
export HUNT_SCOPE_FILE="$TMP/scope.txt"
HTML="$TMP/login.html"
BODY="$TMP/login.body"
curl --fail --silent --show-error --location "$LOGIN_URL" -o "$HTML"

python3 - "$LOGIN_URL" "$HTML" "$BODY" <<'PY'
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin, urlencode
import sys

url, html_path, body_path = sys.argv[1:]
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
with open(html_path, encoding="utf-8", errors="replace") as stream:
    parser.feed(stream.read())
form = next((f for f in parser.forms if f["method"] == "POST"), None)
if not form or not {"username", "password"}.issubset(set(form["fields"])):
    raise SystemExit("No POST login form with username and password fields was found.")
action = urljoin(url, form["action"] or url)
parts = urlsplit(action)
if parts.scheme != "https" or parts.hostname != urlsplit(url).hostname:
    raise SystemExit("Login form action changed host or is not HTTPS.")
values = {"username": "hunt_ci_smoke_user", "password": "hunt_ci_smoke_pass"}
if "redirect" in form["fields"]:
    values["redirect"] = "/dashboard"
with open(body_path, "w", encoding="utf-8") as stream:
    stream.write(urlencode(values))
print(f"Extracted POST login form: {action}; fields={','.join(form['fields'])}")
PY

# Exercise HUNT's wrapper, not the raw SQLmap binary.
bash "$ROOT/modules/sqlmap.sh" "$LABEL" -u "$LOGIN_URL" --data "$(cat "$BODY")" \
  -p username,password --level 5 --risk 3 --technique BEUSTQ --batch --flush-session --no-auth

LOG="$(find "$ROOT/runs/$LABEL" -type f -path '*/sqlmap/output/run_log.txt' -print -quit)"
[ -n "$LOG" ] && [ -f "$LOG" ] || { echo "HUNT SQLmap run log was not created."; exit 1; }
awk '
  /Parameter: (username|password)/ { target=1; lines=0 }
  target && /Type:/ { injectable=1 }
  target { lines++; if (lines > 30) target=0 }
  END { exit injectable ? 0 : 1 }
' "$LOG" || {
  echo "HUNT run log did not confirm an injectable username/password POST parameter."
  echo "Log: $LOG"
  exit 1
}
echo "HUNT SQLmap wrapper POST SQLi smoke test passed."
