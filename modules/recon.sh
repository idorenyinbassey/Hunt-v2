#!/usr/bin/env bash
# modules/recon.sh — V2 wrapper around the original recon.sh logic.
# Usage: bash modules/recon.sh <in-scope-domain> [target-name] [--auth]
#
# Standardized startup sequence: load core, validate label, STOP check,
# scope check, unique run dir, private log, dependency check, THEN the
# original recon workflow -- unchanged in its tool options/arguments.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
case "$HUNT_SCOPE_FILE" in
  /*) ;;
  *) HUNT_SCOPE_FILE="$PWD/$HUNT_SCOPE_FILE" ;;
esac
export HUNT_SCOPE_FILE
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
source "$ROOT/core/recommend.sh"
source "$ROOT/core/nuclei_picker.sh"
[ -f "$ROOT/config/settings.conf" ] && source "$ROOT/config/settings.conf"

hunt_stop_check

ARGS=(); AUTHFLAG=auto; NUCLEI_ARGS=()
while (($#)); do
  case "$1" in
    --auth) AUTHFLAG=1; shift ;;
    --no-auth) AUTHFLAG=0; shift ;;
    -t|--templates|-severity|--severity)
      [ "$#" -ge 2 ] || hunt_fatal "$1 requires a value"
      NUCLEI_ARGS+=("$1" "$2"); shift 2 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
DOM="${ARGS[0]:-}"; T="${ARGS[1]:-$DOM}"
[ -z "$DOM" ] && { echo "Usage: recon.sh <domain> [target-name] [--auth]"; exit 1; }
DOM="$(python3 - "$DOM" <<'PYEOF'
import re, sys
raw = sys.argv[1]
if any(ch in raw for ch in "/\\?#@") or "://" in raw:
    raise SystemExit(1)
try:
    host = raw.rstrip(".").encode("idna").decode("ascii").lower()
except UnicodeError:
    raise SystemExit(1)
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
if len(host) > 253 or not all(re.fullmatch(label, part) for part in host.split(".")):
    raise SystemExit(1)
print(host)
PYEOF
)" || hunt_fatal "Recon target must be a valid hostname only (no scheme, path, query, or port)."

hunt_validate_label "$T"

# Automatically attach the workspace's saved session when one exists.
# Use --no-auth to deliberately run without it, or --auth to require it.
if [ "$AUTHFLAG" = "auto" ]; then
  if [ -s "$ROOT/private/sessions/data/$T.age" ] &&
     [ -s "$ROOT/private/sessions/metadata/$T.meta" ]; then
    AUTHFLAG=1
  else
    AUTHFLAG=0
  fi
fi
# The module validates scope on its own -- it does not trust that
# hunt.sh (or whatever launched it) already checked this.
hunt_scope_require "$DOM"

# Recon writes cumulative workspace files. Hold an OS-backed per-workspace
# lock for the entire run so filtering/append operations cannot race another
# recon process. The helper exits automatically if this shell is killed.
RECON_LOCK_PID=""
RECON_LOCK_STATUS=""
AUTH_TMP=""
recon_cleanup() {
  if [ -n "$RECON_LOCK_PID" ]; then
    kill "$RECON_LOCK_PID" 2>/dev/null || true
    wait "$RECON_LOCK_PID" 2>/dev/null || true
  fi
  [ -z "$RECON_LOCK_STATUS" ] || rm -f "$RECON_LOCK_STATUS"
  [ -z "$AUTH_TMP" ] || rm -rf "$AUTH_TMP"
  termux-wake-unlock 2>/dev/null || true
}
trap recon_cleanup EXIT

LOCK_DIR="$ROOT/private/locks"
[ ! -L "$ROOT/private" ] && [ ! -L "$LOCK_DIR" ] || hunt_fatal "Unsafe symlink in private lock path."
mkdir -p "$LOCK_DIR"
chmod 700 "$ROOT/private" "$LOCK_DIR"
RECON_LOCK_FILE="$LOCK_DIR/recon-$T.lock"
RECON_LOCK_STATUS="$(mktemp "$LOCK_DIR/recon-$T.status.XXXXXX")"
chmod 600 "$RECON_LOCK_STATUS"
python3 - "$RECON_LOCK_FILE" "$BASHPID" "$RECON_LOCK_STATUS" <<'PYEOF' >/dev/null 2>&1 &
import fcntl, os, sys, time
lock_path, parent_pid, status_path = sys.argv[1:]
fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
os.fchmod(fd, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    with open(status_path, "w", encoding="ascii") as status:
        status.write("BUSY")
    raise SystemExit(73)
with open(status_path, "w", encoding="ascii") as status:
    status.write("LOCKED")
parent = int(parent_pid)
while True:
    try:
        os.kill(parent, 0)
    except ProcessLookupError:
        break
    except PermissionError:
        pass
    time.sleep(0.25)
PYEOF
RECON_LOCK_PID=$!
for attempt in {1..50}; do
  [ -s "$RECON_LOCK_STATUS" ] && break
  kill -0 "$RECON_LOCK_PID" 2>/dev/null || break
  sleep 0.02
done
if ! grep -qx "LOCKED" "$RECON_LOCK_STATUS"; then
  wait "$RECON_LOCK_PID" 2>/dev/null || true
  RECON_LOCK_PID=""
  hunt_fatal "Another recon run is active for workspace '$T', or the workspace lock could not be acquired."
fi
if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated recon requires a complete saved session. Run modules/auth.sh $T login again."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ -n "$SESSION_HOST" ] && [ "$SESSION_HOST" = "$DOM" ] || hunt_fatal "Saved session is not bound to recon host '$DOM'. Re-authenticate this exact host."
fi

hunt_require_cmd subfinder assetfinder dnsx httpx gau katana gf nuclei

# ---- V2 paths (this is the "fix the hardcoded paths" step: the
# original used $HOME/hunt/targets/$T, V2 uses the validated root) ----
D="$ROOT/targets/$T/recon"
mkdir -p "$D"

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" recon)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
hunt_log "recon starting: domain=$DOM target=$T run=$RUN_ID"

cd "$D" || exit 1
termux-wake-lock 2>/dev/null || true

HTTPX_AUTH=()
HTTPX_INPUT="resolved.txt"
HTTPX_HTTPS=()
AUTH_HEADER_FILE=""
AUTH_SECRET_FILE=""
if [ "$AUTHFLAG" = "1" ]; then
  if bash "$ROOT/core/session.sh" show "$T" >/dev/null 2>&1; then
    hunt_log "Auth enabled: decrypting saved session for '$T'"
    umask 077
    AUTH_TMP="$(mktemp -d)"
    chmod 700 "$AUTH_TMP"
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$DOM")" || hunt_fatal "Failed to decrypt session for '$T'"
    AUTH_HEADER_FILE="$AUTH_TMP/cookie.header"
    AUTH_SECRET_FILE="$AUTH_TMP/httpx-secrets.yaml"
    printf '%s\n' "$COOKIE_LINE" > "$AUTH_HEADER_FILE"
    chmod 600 "$AUTH_HEADER_FILE"
    python3 - "$DOM" "$AUTH_HEADER_FILE" "$AUTH_SECRET_FILE" <<'PYEOF'
import json, re, sys
domain, header_path, output_path = sys.argv[1:]
with open(header_path, encoding="utf-8") as source:
    raw = source.read().strip()
if raw.lower().startswith("cookie:"):
    raw = raw.split(":", 1)[1].strip()
cookies = []
for item in raw.split(";"):
    item = item.strip()
    if not item:
        continue
    name, sep, value = item.partition("=")
    if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
        raise SystemExit("Stored session contains an invalid cookie entry.")
    if any(ch in value for ch in "\r\n\t"):
        raise SystemExit("Stored session contains an invalid cookie value.")
    cookies.append({"key": name, "value": value})
if not cookies:
    raise SystemExit("Stored session contains no cookies.")
pattern = r"^" + re.escape(domain.rstrip(".")) + r"$"
secret = {
    "id": "hunt-saved-session",
    "info": {"name": "HUNT encrypted session"},
    "static": [{
        "type": "Cookie",
        "domains-regex": [pattern],
        "cookies": cookies
    }]
}
with open(output_path, "w", encoding="utf-8") as target:
    json.dump(secret, target)
PYEOF
    chmod 600 "$AUTH_SECRET_FILE"
    HTTPX_AUTH=(-sf "$AUTH_SECRET_FILE")
    HTTPX_HTTPS=(-nfs)
    # Capture help output before searching it. With pipefail enabled, grep -q
    # can close the pipe early and make the help command appear to fail (SIGPIPE).
    HTTPX_HELP="$(httpx -h 2>&1 || true)"
    if ! grep -Eq '(^|[[:space:],])-sf([[:space:],]|$)' <<<"$HTTPX_HELP"; then
      hunt_fatal "This httpx build lacks -sf secret-file support. Update httpx before running authenticated recon; HUNT will not put the cookie in command arguments."
    fi
    if ! grep -Eq '(^|[[:space:],])-nfs([[:space:],]|$)' <<<"$HTTPX_HELP"; then
      hunt_fatal "This httpx build lacks -nfs (no-fallback-scheme). Update httpx before running authenticated recon so the saved session cannot be sent over cleartext HTTP."
    fi
    unset COOKIE_LINE
  else
    hunt_fatal "--auth requested but no stored session for '$T'. Authenticate again; refusing unauthenticated fallback."
  fi
fi

RL="${MAX_HTTP_RATE:-30}"; NRL="${MAX_NUCLEI_RATE:-15}"
SEV="medium,high,critical"
STDOUT_LOG="$STAGE_DIR/stdout.log"
: > "$STDOUT_LOG"
EXIT_CODE=0
FAILED_STEP=""

# run_step <description> <critical:0|1> -- <command...>
# Explicit per-step exit-code check -- NOT the "{ ...lots of commands... }
# || EXIT_CODE=$?" pattern this replaces. That pattern silently swallowed
# any failure except the very last command in the block, because (a) set -e
# doesn't trigger inside a compound command used as an || operand, and
# (b) the compound command's own exit status is just whatever its last
# command returned. Confirmed with a minimal repro before writing this fix.
# critical=1: a failure here stops the rest of the pipeline (nothing
# downstream can be trusted). critical=0: logged and reported, but later
# steps still run (e.g. gau failing doesn't invalidate recon as a whole).
run_step() {
  local desc="$1" critical="$2"; shift 2
  [ "$1" = "--" ] && shift
  hunt_info "$desc"
  echo "=== $desc ===" >> "$STDOUT_LOG"
  # The command must be protected by || at the exact point it runs -- under
  # set -e, checking $? on a *later* line is too late, because -e aborts
  # the whole script the instant the unprotected command returns non-zero
  # (this is exactly the kind of mistake that caused the original bug, so
  # this function never lets a wrapped command's failure propagate as an
  # unprotected non-zero return/exit; failure is tracked via EXIT_CODE/
  # FAILED_STEP instead, and this always returns 0 itself).
  local code=0
  "$@" >> "$STDOUT_LOG" 2>&1 || code=$?
  LAST_STEP_CODE="$code"
  if [ "$code" -ne 0 ]; then
    hunt_err "$desc failed (exit $code) -- see $STDOUT_LOG"
    EXIT_CODE="$code"
    [ "$critical" = "1" ] && FAILED_STEP="$desc"
  fi
  return 0
}

# For a piped step (tool | anew file), $? after the pipe is anew's exit
# code, not the tool's -- check PIPESTATUS[0] for the tool itself so a
# crashing subfinder/dnsx/httpx doesn't look identical to "ran fine, found
# nothing" just because anew (which almost never fails) exited 0.
run_piped_step() {
  local desc="$1" critical="$2"; shift 2
  [ "$1" = "--" ] && shift
  hunt_info "$desc"
  echo "=== $desc ===" >> "$STDOUT_LOG"
  local code=0
  eval "$* >> \"\$STDOUT_LOG\" 2>&1" || code="${PIPESTATUS[0]}"
  LAST_STEP_CODE="$code"
  if [ "$code" -ne 0 ]; then
    hunt_err "$desc: the tool itself exited $code (anew may still show 0) -- see $STDOUT_LOG"
    EXIT_CODE="$code"
    [ "$critical" = "1" ] && FAILED_STEP="$desc"
  fi
  return 0
}

run_piped_step "Subdomains (subfinder)" 0 -- 'subfinder -d "$DOM" -silent | anew subs.txt'
run_piped_step "Subdomains (assetfinder)" 0 -- 'assetfinder --subs-only "$DOM" | anew subs.txt'
echo "$DOM" | anew subs.txt >/dev/null

# Cumulative workspaces can contain hosts from earlier runs. Filter every
# discovered hostname against the current allowlist before DNS or HTTP traffic.
filter_scoped_hosts() {
  local file="$1" tmp host
  [ -f "$file" ] || return 0
  tmp="$(mktemp "${file}.scope.XXXXXX")"
  chmod 600 "$tmp"
  while IFS= read -r host || [ -n "$host" ]; do
    host="${host%%[[:space:]]*}"
    [ -z "$host" ] && continue
    if hunt_scope_check "$host" >/dev/null 2>&1; then
      printf '%s\n' "$host" >> "$tmp"
    else
      hunt_warn "Skipping discovered host outside current scope: $host"
    fi
  done < "$file"
  mv -f "$tmp" "$file"
}

# Archive and crawl URL lists are cumulative too. Remove stale or out-of-scope
# records before they can poison gf candidate files or cause whole-file rejects.
filter_scoped_urls() {
  local file="$1" tmp url host kept=0 skipped=0
  [ -f "$file" ] || return 0
  tmp="$(mktemp "${file}.url-scope.XXXXXX")"
  chmod 600 "$tmp"
  while IFS= read -r url || [ -n "$url" ]; do
    [ -z "$url" ] && continue
    host="$(hunt_url_host "$url" 2>/dev/null)" || { skipped=$((skipped+1)); continue; }
    if hunt_scope_check "$host" >/dev/null 2>&1; then
      printf '%s\n' "$url" >> "$tmp"
      kept=$((kept+1))
    else
      skipped=$((skipped+1))
    fi
  done < "$file"
  mv -f "$tmp" "$file"
  [ "$skipped" -eq 0 ] || hunt_warn "Removed $skipped invalid/out-of-scope URL(s) from $file; retained $kept in-scope URL(s)."
}
filter_scoped_hosts subs.txt
SUBCOUNT_RUN=$(wc -l < subs.txt 2>/dev/null || echo 0)
echo "subs.txt: $SUBCOUNT_RUN total (cumulative across all runs)" >> "$STDOUT_LOG"

if [ -z "$FAILED_STEP" ]; then
  run_piped_step "Resolving (dnsx)" 1 -- 'dnsx -l subs.txt -silent -rl 50 | anew resolved.txt'
  filter_scoped_hosts resolved.txt
fi

# Build authenticated HTTPX targets only after this run's DNS stage and
# current-scope filtering. Never snapshot a missing or stale resolved.txt.
if [ "$AUTHFLAG" = "1" ] && [ -z "$FAILED_STEP" ] && [ -s resolved.txt ]; then
  HTTPX_INPUT="$AUTH_TMP/https-targets.txt"
  : > "$HTTPX_INPUT"
  while IFS= read -r host || [ -n "$host" ]; do
    [ -z "$host" ] || printf 'https://%s\n' "$host" >> "$HTTPX_INPUT"
  done < resolved.txt
  chmod 600 "$HTTPX_INPUT"
fi

RESOLVED_COUNT=$([ -f resolved.txt ] && wc -l < resolved.txt || echo 0)
if [ -z "$FAILED_STEP" ] && [ "$RESOLVED_COUNT" -eq 0 ]; then
  hunt_warn "resolved.txt is empty -- nothing for httpx to probe. This is a legitimate zero-results case (not a crash), but everything downstream will be skipped."
  FAILED_STEP=""   # not a failure, just nothing to do
  SKIP_REST=1
fi

if [ -z "${SKIP_REST:-}" ] && [ -z "$FAILED_STEP" ]; then
  hunt_stop_check   # re-checked immediately before each active operation
  rm -f httpx_full.txt   # explicit fresh start, not relying on -o to truncate
  run_step "Probing live hosts (httpx)" 1 -- \
    httpx -l "$HTTPX_INPUT" -silent -rl "$RL" -threads 25 "${HTTPX_HTTPS[@]}" "${HTTPX_AUTH[@]}" \
      -status-code -title -tech-detect -o httpx_full.txt
fi

HTTPX_THIS_RUN=$([ -f httpx_full.txt ] && wc -l < httpx_full.txt || echo 0)
echo "httpx_full.txt: $HTTPX_THIS_RUN result(s) THIS run (probed $RESOLVED_COUNT resolved host(s))" >> "$STDOUT_LOG"
if [ -z "$FAILED_STEP" ] && [ -n "${SKIP_REST:-}" ]; then
  : # already warned above
elif [ -z "$FAILED_STEP" ] && [ "$HTTPX_THIS_RUN" -eq 0 ]; then
  hunt_warn "httpx ran cleanly but found 0 live hosts out of $RESOLVED_COUNT probed this run. (live.txt below may still show older results from a previous run -- that's historical, not from this run.)"
  SKIP_REST=1
fi

if [ -z "${SKIP_REST:-}" ] && [ -z "$FAILED_STEP" ]; then
  awk '{print $1}' httpx_full.txt > live_this_run.txt
  anew live.txt < live_this_run.txt >/dev/null

  run_piped_step "URL collection (archives, gau)" 0 -- 'gau --threads 3 --subs "$DOM" 2>/dev/null | anew urls.txt'
  filter_scoped_urls urls.txt

  hunt_stop_check
  # Crawl/scan what THIS run actually verified live, not the cumulative
  # live.txt -- a host from an earlier run that's no longer resolving/live
  # shouldn't still get crawled or nuclei'd today.
  KATANA_SCOPE_FILE="$STAGE_DIR/scope.regex"
  python3 - "$HUNT_SCOPE_FILE" "$KATANA_SCOPE_FILE" <<'PYEOF'
import re, sys
source, destination = sys.argv[1:]
patterns = []
with open(source, encoding="utf-8", errors="replace") as stream:
    for raw in stream:
        entry = raw.split("#", 1)[0].strip().lower()
        if not entry:
            continue
        wildcard = entry.startswith("*.")
        host = entry[2:] if wildcard else entry
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            continue
        labels = host.split(".")
        if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in labels):
            continue
        host_re = (r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" if wildcard else "") + re.escape(host)
        patterns.append(r"^https?://" + host_re + r"(?::[0-9]+)?(?:/|$)")
with open(destination, "w", encoding="utf-8") as output:
    output.write("\n".join(patterns) + ("\n" if patterns else ""))
PYEOF
  chmod 600 "$KATANA_SCOPE_FILE"
  # Avoid grep -q closing katana's help pipe early under pipefail.
  KATANA_HELP="$(katana -h scope 2>&1 || true)"
  KATANA_AUTH_ARG=""
  KATANA_AUTH_SUPPORTED=1
  if [ -n "$AUTH_HEADER_FILE" ]; then
    KATANA_CONFIG_HELP="$(katana -h config 2>&1 || true)"
    if ! grep -q -- '-H' <<<"$KATANA_CONFIG_HELP"; then
      # Do not expose decrypted cookies in argv as a fallback. Authenticated
      # HTTPX probing has already run; skip only Katana and continue the
      # remaining scoped recon stages without authentication.
      hunt_warn "This Katana build lacks file-based -H header support; skipping authenticated crawling. HTTPX results and remaining recon stages will be retained."
      KATANA_AUTH_SUPPORTED=0
    else
      # Katana reads the cookie from a mode-600 file; never place it in argv.
      KATANA_AUTH_ARG="-H \"$AUTH_HEADER_FILE\""
    fi
  fi
  if [ "$KATANA_AUTH_SUPPORTED" = "1" ] && [ -s "$KATANA_SCOPE_FILE" ] && grep -q -- '-cs' <<<"$KATANA_HELP"; then
    run_piped_step "Crawling (katana)" 0 -- \
      "katana -list live_this_run.txt -d 2 -jc -silent -rl \"$RL\" -c 10 -cs \"$KATANA_SCOPE_FILE\" $KATANA_AUTH_ARG | anew urls.txt"
  else
    hunt_warn "Katana lacks usable explicit scope support; skipping crawler rather than risking out-of-scope requests."
  fi
  filter_scoped_urls urls.txt
  sort -u urls.txt -o urls.txt 2>/dev/null || true

  hunt_info "Interesting params (gf)"
  for p in xss sqli ssrf redirect lfi idor rce; do
    gf "$p" < urls.txt 2>/dev/null | anew "gf_$p.txt" >/dev/null
    filter_scoped_urls "gf_$p.txt"
    GF_COUNT=0
    [ ! -f "gf_$p.txt" ] || GF_COUNT="$(wc -l < "gf_$p.txt")"
    printf 'GF (%s): %s cumulative candidate URL(s)\n' "$p" "$GF_COUNT" >> "$STDOUT_LOG"
    hunt_info "GF ($p): $GF_COUNT cumulative candidate URL(s)"
  done

  hunt_stop_check
  # Optional: interactively pick template categories (fzf) instead of the
  # fixed severity filter below. Never required -- no fzf, no tty, no
  # templates dir, ESC, or an empty pick all fall straight back to the
  # exact -severity behavior this module always had.
  NUCLEI_STAGE_DIR="$(runner_stage_dir "$RUN_DIR" nuclei)"
  runner_mark_start "$NUCLEI_STAGE_DIR"
  NUCLEI_TEMPLATE_ARGS=("${NUCLEI_ARGS[@]}")
  if [ "${#NUCLEI_TEMPLATE_ARGS[@]}" -eq 0 ]; then nuclei_template_picker || true; fi
  NUCLEI_AUTH_ARGS=()
  NUCLEI_AUTH_SUPPORTED=1
  if [ -n "$AUTH_HEADER_FILE" ]; then
    NUCLEI_HELP="$(nuclei -h 2>&1 || true)"
    if ! grep -q -- '-header' <<<"$NUCLEI_HELP" && ! grep -q -- '-H' <<<"$NUCLEI_HELP"; then
      # Never expose decrypted cookies in argv as a compatibility fallback.
      # Authenticated HTTPX probing has already completed; skip only Nuclei.
      NUCLEI_AUTH_SUPPORTED=0
      hunt_warn "This Nuclei build lacks file-based custom header support; skipping authenticated template scanning. HTTPX results and remaining recon stages will be retained."
    else
      NUCLEI_AUTH_ARGS=(-H "$AUTH_HEADER_FILE")
    fi
  fi
  if [ "$NUCLEI_AUTH_SUPPORTED" = "1" ]; then
    if [ "${#NUCLEI_TEMPLATE_ARGS[@]}" -gt 0 ]; then
      run_step "Nuclei (custom templates/severity)" 0 -- \
        nuclei -l live_this_run.txt "${NUCLEI_TEMPLATE_ARGS[@]}" "${NUCLEI_AUTH_ARGS[@]}" -rl "$NRL" -c 10 -silent -o nuclei.txt
    else
      run_step "Nuclei ($SEV)" 0 -- \
        nuclei -l live_this_run.txt -severity "$SEV" "${NUCLEI_AUTH_ARGS[@]}" -rl "$NRL" -c 10 -silent -o nuclei.txt
    fi
    NUCLEI_EXIT_CODE="${LAST_STEP_CODE:-0}"
    runner_mark_done "$NUCLEI_STAGE_DIR" "$NUCLEI_EXIT_CODE"
    if [ "$NUCLEI_EXIT_CODE" -ne 0 ]; then
      printf 'Nuclei scanner exited with status %s; see recon/stdout.log for diagnostics.\n' "$NUCLEI_EXIT_CODE" > "$NUCLEI_STAGE_DIR/stage.log"
      hunt_err "Nuclei stage FAILED (exit $NUCLEI_EXIT_CODE). Recon will still report its other successful stages."
    fi
  else
    date -u +%Y-%m-%dT%H:%M:%SZ > "$NUCLEI_STAGE_DIR/.finished"
    echo "SKIPPED" > "$NUCLEI_STAGE_DIR/.status"
    printf '%s\n' "Skipped: installed Nuclei does not support file-based custom headers." > "$NUCLEI_STAGE_DIR/stage.log"
  fi
fi

if [ -n "$FAILED_STEP" ]; then
  runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
  hunt_err "recon FAILED at: $FAILED_STEP (exit $EXIT_CODE) -- see $STDOUT_LOG"
else
  runner_mark_done "$STAGE_DIR" 0
  EXIT_CODE=0
  hunt_log "recon complete: $D (run $RUN_ID)"
fi
cat "$STDOUT_LOG"
echo
echo "This run: $RESOLVED_COUNT resolved -> $HTTPX_THIS_RUN live (see live_this_run.txt)"
echo "Cumulative across all runs:"
wc -l "$D"/*.txt 2>/dev/null || true

# --- Fallback suggestions, based on how this run actually went ---
SUBCOUNT=$([ -f "$D/subs.txt" ] && wc -l < "$D/subs.txt" || echo 0)
if [ "$SUBCOUNT" -le 2 ]; then
  hunt_recommend_offer \
    "subfinder+assetfinder found only $SUBCOUNT subdomain(s) for $DOM -- that's thin for most domains." \
    "amass (passive/active enum, digs into certificate transparency + more sources)" \
    -- "$ROOT/modules/amass.sh" "$DOM" "$T"
fi

if [ -f "$D/httpx_full.txt" ] && command -v awk >/dev/null 2>&1; then
  TOTAL=$(wc -l < "$D/httpx_full.txt")
  BLOCKED=$(awk '{print $2}' "$D/httpx_full.txt" | grep -cE '^\[?(403|406)\]?$' || true)
  if [ "$TOTAL" -gt 0 ] && [ "$BLOCKED" -gt 0 ] && [ "$((BLOCKED * 2))" -ge "$TOTAL" ]; then
    SAMPLE_URL=$(head -n1 "$D/live.txt" 2>/dev/null || true)
    hunt_recommend "Over half of probed hosts ($BLOCKED/$TOTAL) came back 403/406 -- this may be a WAF, not a dead endpoint." \
      "wafw00f (identifies which WAF, if any)" \
      "bash modules/wafw00f.sh ${SAMPLE_URL:-<url>} $T"
  fi
fi

exit "$EXIT_CODE"
