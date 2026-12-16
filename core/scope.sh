#!/usr/bin/env bash
# core/scope.sh — authorization boundary. Every module must call
# hunt_scope_check on every hostname it is about to touch, independently
# of whether hunt.sh already checked it.

: "${HUNT_SCOPE_FILE:=$HUNT_ROOT/config/scope.txt}"

# hunt_scope_check <host>
# Returns 0 (authorized) or 1 (not authorized). Prints nothing on success;
# prints a reason on failure so a human can see why a host was rejected.
hunt_scope_check() {
  local host="$1"
  local line pattern base

  if [ -z "$host" ]; then
    hunt_err "scope check called with an empty host"
    return 1
  fi
  if [ ! -f "$HUNT_SCOPE_FILE" ]; then
    hunt_err "scope allowlist not found: $HUNT_SCOPE_FILE (refusing by default)"
    return 1
  fi

  # lowercase + strip any stray scheme/path/port the caller passed by mistake
  host="${host,,}"
  host="${host#http://}"
  host="${host#https://}"
  host="${host%%/*}"
  host="${host%%:*}"

  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"              # strip comments
    line="$(printf '%s' "$line" | tr -d '[:space:]')"
    [ -z "$line" ] && continue
    pattern="${line,,}"

    if [[ "$pattern" == \** ]]; then
      # Wildcard entry: "*.example.com" authorizes SUBDOMAINS of
      # example.com, i.e. anything ending in ".example.com". It does
      # NOT authorize the bare base domain "example.com" itself -- that
      # must be listed separately if the program actually allows it.
      # (This is the exact bug the V2 plan calls out: a wildcard must not
      # silently also match its own base domain.)
      base="${pattern#\*.}"
      if [ -n "$base" ] && [ "$host" != "$base" ] && [[ "$host" == *".$base" ]]; then
        return 0
      fi
    else
      # Exact match only -- no implicit subdomain authorization for a
      # bare entry. If the program allows subdomains, the allowlist must
      # say so explicitly with a "*." entry.
      if [ "$host" = "$pattern" ]; then
        return 0
      fi
    fi
  done < "$HUNT_SCOPE_FILE"

  hunt_err "host NOT in scope allowlist ($HUNT_SCOPE_FILE): $host"
  return 1
}

# hunt_scope_require <host>  -- same check, but fatal. Modules call this.
hunt_scope_require() {
  hunt_scope_check "$1" || hunt_fatal "Refusing to proceed: '$1' is not in the authorized scope allowlist."
}

# hunt_url_host <absolute-http(s)-url>
# Print a normalized hostname only after strict parsing. Reject user-info,
# malformed ports, missing hosts and non-HTTP schemes so strings such as
# https://in-scope.example:443@outside.invalid cannot pass scope checks.
hunt_url_host() {
  python3 - "$1" <<'PYEOF'
import sys
from urllib.parse import urlsplit

try:
    parsed = urlsplit(sys.argv[1])
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("invalid scheme or host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL user-info is not allowed")
    _ = parsed.port
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        raise ValueError("IPv6 literals are not supported by the current hostname allowlist parser")
    print(host)
except Exception:
    raise SystemExit(1)
PYEOF
}
