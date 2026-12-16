#!/usr/bin/env bash
# core/scope.sh — authorization boundary. Every module must call
# hunt_scope_check on every hostname it is about to touch, independently
# of whether hunt.sh already checked it.

: "${HUNT_SCOPE_FILE:=$HUNT_ROOT/config/scope.txt}"
source "$HUNT_ROOT/core/url.sh"

hunt_scope_check() {
  local host="$1"
  local line pattern base parsed

  if [ -z "$host" ]; then
    hunt_err "scope check called with an empty host"
    return 1
  fi
  if [ ! -f "$HUNT_SCOPE_FILE" ]; then
    hunt_err "scope allowlist not found: $HUNT_SCOPE_FILE (refusing by default)"
    return 1
  fi
  if ! parsed="$(hunt_url_host "$host" 2>/dev/null)"; then
    hunt_err "invalid host/URL supplied to scope check"
    return 1
  fi
  host="${parsed,,}"

  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"
    line="$(printf '%s' "$line" | tr -d '[:space:]')"
    [ -z "$line" ] && continue
    pattern="${line,,}"

    if [[ "$pattern" == \** ]]; then
      base="${pattern#\*.}"
      if [ -n "$base" ] && [ "$host" != "$base" ] && [[ "$host" == *".$base" ]]; then
        return 0
      fi
    elif [ "$host" = "$pattern" ]; then
      return 0
    fi
  done < "$HUNT_SCOPE_FILE"

  hunt_err "host NOT in scope allowlist ($HUNT_SCOPE_FILE): $host"
  return 1
}

hunt_scope_require() {
  hunt_scope_check "$1" || hunt_fatal "Refusing to proceed: '$1' is not in the authorized scope allowlist."
}
