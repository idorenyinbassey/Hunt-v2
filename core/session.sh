#!/usr/bin/env bash
# core/session.sh — encrypted session/token storage using `age` (passphrase
# mode, authenticated encryption), replacing the original toolkit's
# plaintext loot/auth/*.txt files and the flawed OpenSSL flow from the
# earlier Stage 2 package. Secrets are never accepted as CLI arguments,
# never logged, and never placed in a command line that could land in
# shell history.

: "${HUNT_SESSION_LABEL_RE:=^[A-Za-z0-9._-]+$}"

_hunt_session_paths() {
  local label="$1"
  SESSION_DATA="$HUNT_ROOT/private/sessions/data/$label.age"
  SESSION_META="$HUNT_ROOT/private/sessions/metadata/$label.meta"
}

_hunt_session_validate_label() {
  local label="$1"
  [ -n "$label" ] || hunt_fatal "Session label must not be empty"
  [[ "$label" =~ $HUNT_SESSION_LABEL_RE ]] || hunt_fatal "Session label may only contain letters, digits, '.', '_', '-'"
}

# session_set <label>
# Prompts for the secret with hidden input, then hands it to `age -p`,
# which itself prompts for (and confirms) an encryption passphrase via
# the controlling terminal. The plaintext only ever exists in a shell
# variable and in age's own memory during encryption; it is unset
# immediately after.
session_set() {
  local label="$1"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  hunt_require_cmd age

  mkdir -p "$(dirname -- "$SESSION_DATA")" "$(dirname -- "$SESSION_META")"
  chmod 700 "$(dirname -- "$SESSION_DATA")" "$(dirname -- "$SESSION_META")"

  echo "Enter the secret to store for session '$label'."
  echo "Input is hidden and is never passed as a command-line argument."
  local secret=""
  read -r -s -p "Secret: " secret
  echo
  if [ -z "$secret" ]; then
    hunt_fatal "Refusing to store an empty secret."
  fi

  echo "Now choose an ENCRYPTION PASSPHRASE (different from the secret above)."
  echo "age will ask you to type it twice to confirm."
  local tmp
  tmp="$(mktemp)"
  if printf '%s' "$secret" | age -p -o "$tmp"; then
    mv -f "$tmp" "$SESSION_DATA"
    chmod 600 "$SESSION_DATA"
  else
    rm -f "$tmp"
    unset secret
    hunt_fatal "age encryption failed; nothing was stored."
  fi
  unset secret

  cat > "$SESSION_META" <<EOF
label=$label
updated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
  chmod 600 "$SESSION_META"
  hunt_log "session stored: $label"
  echo "Stored. Metadata: $SESSION_META"
}

# session_set_from_stdin <label> [host]
# Same as session_set, but the secret comes from stdin instead of an
# interactive hidden prompt -- for a caller (like auth.sh) that just
# obtained the secret programmatically and wants to hand it straight to
# encrypted storage without the operator re-typing it, and without ever
# writing it to a plaintext file or passing it as a CLI argument. The
# encryption passphrase is still entered interactively via age -p.
session_set_from_stdin() {
  local label="$1" host="${2:-}"
  _hunt_session_validate_label "$label"
  if [ -n "$host" ]; then
    host="$(python3 - "$host" <<'PYEOF'
import sys
from urllib.parse import urlsplit
u=urlsplit(sys.argv[1] if "://" in sys.argv[1] else "https://"+sys.argv[1])
if not u.hostname or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
    raise SystemExit(1)
print(u.hostname.encode("idna").decode("ascii").lower().rstrip("."))
PYEOF
)" || hunt_fatal "Invalid session host binding."
  fi
  _hunt_session_paths "$label"
  hunt_require_cmd age

  mkdir -p "$(dirname -- "$SESSION_DATA")" "$(dirname -- "$SESSION_META")"
  chmod 700 "$(dirname -- "$SESSION_DATA")" "$(dirname -- "$SESSION_META")"

  local secret
  IFS= read -r secret
  if [ -z "$secret" ]; then
    hunt_fatal "Refusing to store an empty secret."
  fi

  echo "Choose an ENCRYPTION PASSPHRASE for session '$label' (typed twice to confirm)."
  local tmp; tmp="$(mktemp)"
  if printf '%s' "$secret" | age -p -o "$tmp"; then
    mv -f "$tmp" "$SESSION_DATA"
    chmod 600 "$SESSION_DATA"
  else
    rm -f "$tmp"; unset secret
    hunt_fatal "age encryption failed; nothing was stored."
  fi
  unset secret

  cat > "$SESSION_META" <<EOF
label=$label
host=$host
updated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
  chmod 600 "$SESSION_META"
  hunt_log "session stored: $label"
}

# session_list -- labels only, never secrets.
session_list() {
  local dir="$HUNT_ROOT/private/sessions/data"
  local f label found=0
  shopt -s nullglob
  for f in "$dir"/*.age; do
    label="$(basename -- "$f" .age)"
    echo "$label"
    found=1
  done
  shopt -u nullglob
  [ "$found" -eq 1 ] || echo "(no stored sessions)"
}

# session_show <label> -- metadata only, never the secret.
session_show() {
  local label="$1"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  [ -f "$SESSION_META" ] || hunt_fatal "No session metadata for '$label'"
  cat "$SESSION_META"
}

# session_get <label>
# Decrypts to stdout only. age itself prompts for the passphrase via the
# controlling terminal and rejects a wrong one with a non-zero exit code
# and no partial output.
session_get() {
  local label="$1"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  [ -f "$SESSION_DATA" ] || hunt_fatal "No stored session for '$label'"
  hunt_require_cmd age
  hunt_warn "Decrypting '$label' to this terminal. Do not paste the result into a log, chat, or anywhere it could be recorded."
  age -d -o - "$SESSION_DATA"
}

# session_delete <label>
session_delete() {
  local label="$1"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  if [ ! -f "$SESSION_DATA" ] && [ ! -f "$SESSION_META" ]; then
    hunt_fatal "No stored session for '$label'"
  fi
  hunt_confirm "Delete stored session '$label'? This cannot be undone here" \
    || { echo "Aborted."; return 1; }
  rm -f "$SESSION_DATA" "$SESSION_META"
  hunt_log "session deleted: $label"
  hunt_warn "Reminder: deleting a file does not guarantee every physical copy on flash storage is erased, and a decrypted secret may still be cached in memory or scrollback."
}

# Allow this file to be run directly as a small CLI, not just sourced.
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
  set -Eeuo pipefail
  ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
  HUNT_ROOT="$ROOT"
  source "$ROOT/core/common.sh"
  source "$ROOT/core/logging.sh"
  cmd="${1:-}"; label="${2:-}"
  case "$cmd" in
    set)        session_set "$label" ;;
    set-stdin)  session_set_from_stdin "$label" "${3:-}" ;;  # internal use by modules/auth.sh
    list)   session_list ;;
    show)   session_show "$label" ;;
    get)    session_get "$label" ;;
    delete) session_delete "$label" ;;
    *) echo "Usage: session.sh <set|list|show|get|delete> [label]"; exit 1 ;;
  esac
fi
