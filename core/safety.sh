#!/usr/bin/env bash
# core/safety.sh — emergency halt and active-operation gating.
: "${HUNT_STOP_FILE:=$HUNT_ROOT/STOP}"

hunt_stop_check() {
  if [ -f "$HUNT_STOP_FILE" ]; then
    hunt_fatal "STOP switch is active ($HUNT_STOP_FILE exists). Remove it to resume."
  fi
}

hunt_active_gate() {
  local description="$1"
  hunt_stop_check
  hunt_confirm "About to run an ACTIVE operation: $description." ||
    hunt_fatal "Active operation declined by operator: $description"
}

# Run one foreground tool as a monitored child. If STOP appears, terminate
# the child and return 130 so callers can mark the stage interrupted.
# This is best-effort for the direct child; tools that daemonize or spawn
# detached descendants must be configured not to do so.
hunt_run_guarded() {
  local child rc=0 i
  hunt_stop_check
  "$@" &
  child=$!
  while kill -0 "$child" 2>/dev/null; do
    if [ -f "$HUNT_STOP_FILE" ]; then
      hunt_warn "STOP detected; terminating active process (PID $child)"
      kill -TERM "$child" 2>/dev/null || true
      for i in 1 2 3 4 5; do
        kill -0 "$child" 2>/dev/null || break
        sleep 1
      done
      kill -KILL "$child" 2>/dev/null || true
      wait "$child" 2>/dev/null || true
      return 130
    fi
    sleep 1
  done
  wait "$child" || rc=$?
  return "$rc"
}

hunt_rate_limit_ok() {
  local requested="$1" max_allowed="$2" label="${3:-rate}"
  if ! [[ "$requested" =~ ^[0-9]+$ ]]; then
    hunt_err "$label: '$requested' is not a number"
    return 1
  fi
  if [ "$requested" -gt "$max_allowed" ]; then
    hunt_err "$label: $requested exceeds the configured ceiling of $max_allowed"
    return 1
  fi
  return 0
}
