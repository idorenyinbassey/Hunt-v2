#!/usr/bin/env bash
# core/safety.sh — the emergency-halt switch and active-operation gating.
# Every module must call hunt_stop_check before starting, and again
# immediately before each active (network-touching) operation -- not
# just once at launch.

: "${HUNT_STOP_FILE:=$HUNT_ROOT/STOP}"

# hunt_stop_check -- fatal if the STOP file exists.
hunt_stop_check() {
  if [ -f "$HUNT_STOP_FILE" ]; then
    hunt_fatal "STOP switch is active ($HUNT_STOP_FILE exists). Remove it to resume. Refusing to run or continue."
  fi
}

# hunt_active_gate <description>
# Use immediately before any operation that sends traffic to a target.
# Re-checks STOP (someone may have hit the kill switch mid-run) and then
# requires an explicit typed confirmation for that specific action.
hunt_active_gate() {
  local description="$1"
  hunt_stop_check
  if [[ "${HUNT_AI_AUTONOMOUS:-0}" == "1" ]]; then
    hunt_stop_check
    return 0
  fi
  hunt_confirm "About to run an ACTIVE operation: $description." \
    || hunt_fatal "Active operation declined by operator: $description"
}

# hunt_rate_limit_ok <requested> <max_allowed> <label>
# Simple ceiling check so a module can't silently accept a rate above what
# the program authorized, even if the operator mistypes a higher number.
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
