#!/usr/bin/env bash
# HUNT SQLmap wrapper: scoped URL, POST and raw-request testing.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
hunt_stop_check

T="${1:-}"
[ -n "$T" ] || { echo "Usage: sqlmap.sh <target-name> [url-file] [sqlmap options]"; exit 1; }
hunt_validate_label "$T"; shift
AUTHFLAG=auto
URLFILE="$ROOT/targets/$T/recon/gf_sqli.txt"
if [ "${1:-}" ] && [[ "${1:-}" != -* ]]; then URLFILE="$1"; shift; fi
OPTS=()
LEVEL_SET=0; RISK_SET=0; BATCH_SET=0; DATA_SET=0
REQUEST_FILE=""; URL_OVERRIDE=""; REQ_HOST=""
while (($#)); do
  case "$1" in
    --auth) AUTHFLAG=1; shift ;;
    --no-auth) AUTHFLAG=0; shift ;;
    -u|--url) [ "$#" -ge 2 ] || hunt_fatal "$1 requires a value"; URL_OVERRIDE="$2"; shift 2 ;;
    -r|--request) [ "$#" -ge 2 ] || hunt_fatal "$1 requires a request file"; REQUEST_FILE="$2"; shift 2 ;;
    --data|--cookie|--headers|--level|--risk|--technique|--csrf-token|--csrf-url|--tamper|-p|--dbms|--delay|--timeout|--threads|--method|--user-agent|--referer|--proxy|--safe-url|--safe-freq)
      [ "$#" -ge 2 ] || hunt_fatal "$1 requires a value"
      key="$1"; val="$2"; shift 2
      if [ "$key" = "--headers" ] && printf "%s" "$val" | grep -Eiq "(^|[[:space:]])(Cookie|Authorization):"; then hunt_fatal "Cookie/Authorization values must come from the encrypted HUNT session or a protected file, not --headers argv."; fi
      case "$key" in
        --data) DATA_SET=1; OPTS+=("$key" "$val") ;;
        --level) LEVEL_SET=1; OPTS+=("$key" "$val") ;;
        --risk) RISK_SET=1; OPTS+=("$key" "$val") ;;
        --cookie)
          # HUNT never puts a bearer-cookie value in process argv. Here --cookie
          # deliberately means a path to a protected cookie/header file.
          [ -f "$val" ] && [ ! -L "$val" ] || hunt_fatal "--cookie expects a regular cookie file; plaintext cookie values are not accepted in argv."
          OPTS+=(--live-cookies "$val");;
        *) OPTS+=("$key" "$val") ;;
      esac ;;
    --data=*|--headers=*|--csrf-token=*|--csrf-url=*|--tamper=*|-p=*|--dbms=*)
      key="${1%%=*}"; val="${1#*=}"
      [ "$key" = "--data" ] && DATA_SET=1
      if [ "$key" = "--headers" ] && printf "%s" "$val" | grep -Eiq "(^|[[:space:]])(Cookie|Authorization):"; then hunt_fatal "Cookie/Authorization values must come from the encrypted HUNT session or a protected file, not --headers argv."; fi
      OPTS+=("$key" "$val"); shift ;;
    --cookie=*)
      val="${1#*=}"
      [ -f "$val" ] && [ ! -L "$val" ] || hunt_fatal "--cookie expects a regular cookie file; plaintext cookie values are not accepted in argv."
      OPTS+=(--live-cookies "$val"); shift ;;
    --level=*) LEVEL_SET=1; OPTS+=("$1"); shift ;;
    --risk=*) RISK_SET=1; OPTS+=("$1"); shift ;;
    --batch) BATCH_SET=1; OPTS+=(--batch); shift ;;
    --forms|--flush-session|--fresh-queries|--hex|--parse-errors|--keep-alive|--null-connection|--technique=*)
      OPTS+=("$1"); shift ;;
    --) shift; while (($#)); do OPTS+=("$1"); shift; done ;;
    *) hunt_fatal "Unsupported SQLmap argument: $1" ;;
  esac
done
[ "$LEVEL_SET" = 1 ] || OPTS+=(--level=3)
[ "$RISK_SET" = 1 ] || OPTS+=(--risk=2)
[ "$BATCH_SET" = 1 ] || OPTS+=(--batch)
hunt_require_cmd sqlmap

D="$ROOT/targets/$T"
[ -n "$REQUEST_FILE" ] && { [ -f "$REQUEST_FILE" ] && [ ! -L "$REQUEST_FILE" ] || hunt_fatal "Raw request file not found or unsafe."; }
[ -n "$REQUEST_FILE" ] && [ -n "$URL_OVERRIDE" ] && hunt_fatal "Use either -r/--request or -u/--url, not both."
[ -n "$REQUEST_FILE" ] && [ "$DATA_SET" = 1 ] && hunt_fatal "Do not combine -r/--request with --data; the raw request already contains its body."
if [ "${HUNT_AI_EXECUTION:-0}" = "1" ] && [ -n "$REQUEST_FILE" ]; then
  python3 - "$REQUEST_FILE" "$ROOT/private/ai/requests" <<'PYEOF' || hunt_fatal "AI raw requests must be regular files inside private/ai/requests."
import pathlib, sys
request = pathlib.Path(sys.argv[1])
allowed = pathlib.Path(sys.argv[2])
try:
    if request.is_symlink() or not request.is_file():
        raise SystemExit(1)
    resolved = request.resolve(strict=True)
    root = allowed.resolve(strict=True)
    if root not in resolved.parents:
        raise SystemExit(1)
except OSError:
    raise SystemExit(1)
PYEOF
fi
[ -n "$URL_OVERRIDE" ] && URLS=("$URL_OVERRIDE") || URLS=()
if [ -z "$REQUEST_FILE" ] && [ "${#URLS[@]}" -eq 0 ]; then
  [ -f "$URLFILE" ] || hunt_fatal "URL file not found: $URLFILE"
  while IFS= read -r u; do [ -n "$u" ] && URLS+=("$u"); done < "$URLFILE"
fi
[ -n "$REQUEST_FILE" ] || [ "${#URLS[@]}" -gt 0 ] || hunt_fatal "No URL or raw request supplied."
# Scope-check URL arguments and the Host/request target in raw HTTP files.
for u in "${URLS[@]}"; do h="$(hunt_url_host "$u")" || hunt_fatal "Invalid URL: $u"; hunt_scope_check "$h" >/dev/null || hunt_fatal "URL is outside scope: $h"; done
if [ -n "$REQUEST_FILE" ]; then
  REQ_HOST="$(python3 - "$REQUEST_FILE" <<'PY'
import re,sys
raw=open(sys.argv[1],encoding="utf-8",errors="replace").read(65536)
m=re.search(r"(?im)^Host:\s*([^\r\n]+)",raw)
print(m.group(1).split(":")[0].strip().lower() if m else "")
PY
)"
  [ -n "$REQ_HOST" ] || hunt_fatal "Raw request has no valid Host header."
  hunt_scope_check "$REQ_HOST" >/dev/null || hunt_fatal "Raw request host is outside scope: $REQ_HOST"
fi

if [ "$AUTHFLAG" = auto ]; then
  if [ -s "$ROOT/private/sessions/data/$T.age" ] && [ -s "$ROOT/private/sessions/metadata/$T.meta" ]; then AUTHFLAG=1; else AUTHFLAG=0; fi
fi
COOKIE_TMP=""; COOKIE_FILE=""; COOKIEFLAG=()
if [ "$AUTHFLAG" = 1 ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"; SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated SQLmap requires a complete host-bound session."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] || hunt_fatal "Saved session has no host binding."
  for u in "${URLS[@]}"; do h="$(hunt_url_auth_host "$u")" || hunt_fatal "Authenticated SQLmap requires HTTPS on standard port."; [ "$h" = "$SESSION_HOST" ] || hunt_fatal "URL host does not match saved session host."; done
  [ -z "$REQ_HOST" ] || [ "$REQ_HOST" = "$SESSION_HOST" ] || hunt_fatal "Raw request host does not match saved session host."
  umask 077; COOKIE_TMP="$(mktemp -d)"; chmod 700 "$COOKIE_TMP"; trap 'rm -rf "$COOKIE_TMP"' EXIT
  COOKIE_FILE="$COOKIE_TMP/live-cookies.txt"
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$SESSION_HOST")" || hunt_fatal "Could not decrypt saved session."
  printf '%s\n' "${COOKIE_LINE#Cookie: }" > "$COOKIE_FILE"; chmod 600 "$COOKIE_FILE"; unset COOKIE_LINE
  COOKIEFLAG=(--live-cookies "$COOKIE_FILE")
fi
RUN_ID="$(hunt_run_id)"; RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"; STAGE_DIR="$(runner_stage_dir "$RUN_DIR" sqlmap)"
hunt_log_init "$STAGE_DIR/module.log"; runner_mark_start "$STAGE_DIR"; OUT="$STAGE_DIR/output"; mkdir -p "$OUT"
echo "Target: $T | Auth: $([ "$AUTHFLAG" = 1 ] && echo enabled || echo none) | Output: $OUT"
EXIT_CODE=0
if [ -n "$REQUEST_FILE" ]; then
  hunt_stop_check
  sqlmap -r "$REQUEST_FILE" "${OPTS[@]}" "${COOKIEFLAG[@]}" --output-dir="$OUT" 2>&1 | tee "$OUT/run_log.txt" || EXIT_CODE=${PIPESTATUS[0]}
else
  for u in "${URLS[@]}"; do
    hunt_stop_check
    if [[ " ${OPTS[*]} " == *" --data "* ]]; then sqlmap -u "$u" "${OPTS[@]}" "${COOKIEFLAG[@]}" --output-dir="$OUT" 2>&1 | tee -a "$OUT/run_log.txt" || EXIT_CODE=${PIPESTATUS[0]}
    else sqlmap -u "$u" "${OPTS[@]}" "${COOKIEFLAG[@]}" --output-dir="$OUT" 2>&1 | tee -a "$OUT/run_log.txt" || EXIT_CODE=${PIPESTATUS[0]}; fi
  done
fi
runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "SQLmap complete. Review $OUT/run_log.txt and manually validate every result."
exit "$EXIT_CODE"
