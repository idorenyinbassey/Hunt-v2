#!/usr/bin/env bash
# modules/amass.sh — subdomain enumeration fallback. recon.sh's
# subfinder+assetfinder are fast but can come up thin on a domain with
# lots of unlisted subdomains; amass digs deeper (certificate transparency,
# more sources, optional active brute-forcing).
# Usage: bash modules/amass.sh <domain> [target-name]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check
hunt_require_cmd amass

DOM="${1:-}"; T="${2:-$DOM}"
[ -z "$DOM" ] && { echo "Usage: amass.sh <domain> [target-name]"; exit 1; }
hunt_validate_label "$T"
hunt_scope_require "$DOM"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" amass)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

D="$ROOT/targets/$T/recon"
mkdir -p "$D"

read -r -p "Active mode (brute-force + resolution, sends real traffic)? Passive is default. (y/n): " ACTIVE
EXIT_CODE=0
if [ "$ACTIVE" = "y" ]; then
  amass enum -active -d "$DOM" -o "$STAGE_DIR/amass_subs.txt" || EXIT_CODE=$?
else
  hunt_info "Passive enumeration (certificate transparency, public sources)"
  amass enum -passive -d "$DOM" -o "$STAGE_DIR/amass_subs.txt" || EXIT_CODE=$?
fi

runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
if [ -s "$STAGE_DIR/amass_subs.txt" ]; then
  HOSTS_FILE="$STAGE_DIR/amass_hosts.txt"
  python3 - "$DOM" "$STAGE_DIR/amass_subs.txt" "$HOSTS_FILE" <<'PYEOF'
import re, sys
from pathlib import Path
domain = sys.argv[1].lower().rstrip(".")
source, destination = map(Path, sys.argv[2:])
label = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
def valid(raw):
    try:
        host = raw.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(host) > 253 or not all(label.fullmatch(part) for part in host.split(".")):
        return None
    return host if host != domain and host.endswith("." + domain) else None
seen = set()
with source.open(encoding="utf-8", errors="replace") as stream:
    for raw in stream:
        line = raw.strip()
        if valid(line):
            candidates = [valid(line)]
        else:
            candidates = [valid(host) for host in re.findall(
                r"(?i)(?<![A-Za-z0-9.-])([A-Za-z0-9.-]+)\s+\(FQDN\)", line
            )]
        seen.update(host for host in candidates if host)
with destination.open("w", encoding="utf-8") as output:
    for host in sorted(seen):
        output.write(host + "\n")
PYEOF
  SCOPED_HOSTS="$STAGE_DIR/amass_scoped_hosts.txt"
  : > "$SCOPED_HOSTS"
  while IFS= read -r host || [ -n "$host" ]; do
    [ -z "$host" ] && continue
    if hunt_scope_check "$host" >/dev/null 2>&1; then
      printf '%s\n' "$host" >> "$SCOPED_HOSTS"
    else
      hunt_warn "Skipping Amass hostname outside current scope: $host"
    fi
  done < "$HOSTS_FILE"
  sort -u "$SCOPED_HOSTS" -o "$SCOPED_HOSTS"
  if [ -s "$SCOPED_HOSTS" ]; then
    if command -v anew >/dev/null 2>&1; then
      anew "$D/subs.txt" < "$SCOPED_HOSTS" >/dev/null 2>&1 || true
    else
      touch "$D/subs.txt"
      while IFS= read -r host; do
        grep -qxF "$host" "$D/subs.txt" 2>/dev/null || printf '%s\n' "$host" >> "$D/subs.txt"
      done < "$SCOPED_HOSTS"
    fi
  fi
  hunt_info "Found $(wc -l < "$SCOPED_HOSTS") in-scope subdomain(s). Only hostnames were merged into $D/subs.txt"
else
  hunt_warn "amass found nothing. If subfinder/assetfinder also came up empty, the domain may genuinely have few subdomains, or try active mode."
fi
exit "$EXIT_CODE"
