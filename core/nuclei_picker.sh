#!/usr/bin/env bash
# core/nuclei_picker.sh — interactive nuclei template-category picker.
#
# Sourced by modules that run nuclei (currently recon.sh). Never executed
# directly, and never the only path through a module -- callers must treat
# a non-zero return as "fall back to the existing severity-based default",
# not as a fatal error. This is a convenience layer on top of the fixed
# -severity filter, not a replacement for it: an operator who doesn't have
# fzf installed, isn't at an interactive terminal, or just presses ESC gets
# the exact same behavior this module had before the picker existed.
#
# Depends on: core/common.sh (hunt_info/hunt_warn) already sourced by the
# caller. Does not source it itself, to avoid double-sourcing guards.

# _nuclei_picker_categories <templates_dir>
# Echoes one usable category name per line (sorted). Single source of
# truth for "what's a valid plain -t category" -- both the real picker
# and its test harness call this, specifically so the exclusion list
# below can't silently drift between a real fix and a test that forgot
# to apply it (exactly what happened the first time this was patched).
#
# Directories that exist in nuclei-templates but are NOT plain -t
# template sets, confirmed via a real failure: selecting "workflows"
# reproduced "[FTL] Could not run nuclei: no templates provided for
# scan" -- it holds workflow *definitions* (nuclei's -w flag), not
# scannable templates. "profiles" is the same failure mode (predefined
# scan profiles, a different flag). "code" templates are silently
# filtered out by -t unless -code is explicitly passed (a real trust
# boundary -- it lets templates execute local code snippets as part of
# matching, not something to enable implicitly from a picker).
# "headless" needs a working browser engine this environment doesn't
# reliably have. All four produce an empty/failed scan if picked alone,
# so they're excluded here rather than offered and silently broken.
_nuclei_picker_categories() {
  local templates_dir="$1"
  local skip_dirs=" workflows profiles code headless "
  local d name
  # Portable directory listing -- no -printf/-exec reliance, since Termux's
  # toybox/busybox find does not reliably support GNU find extensions.
  for d in "$templates_dir"/*/; do
    [ -d "$d" ] || continue
    name="$(basename "$d")"
    case "$skip_dirs" in
      *" $name "*) continue ;;
    esac
    printf '%s\n' "$name"
  done | sort
}

# nuclei_template_picker
# Looks for category subdirectories under $NUCLEI_TEMPLATES_DIR (default
# $HOME/nuclei-templates), lets the operator multi-select some via fzf,
# and on success sets the global array NUCLEI_TEMPLATE_ARGS to the matching
# "-t <path>" pairs. Returns 1 (without touching NUCLEI_TEMPLATE_ARGS'
# caller-side meaning) on anything short of a real selection: missing
# fzf, missing templates dir, no categories found, ESC, or an empty pick.
nuclei_template_picker() {
  if ! command -v fzf >/dev/null 2>&1; then
    hunt_warn "fzf not installed -- skipping template picker, using default severity filter. (pkg install fzf)"
    return 1
  fi

  if [ ! -t 0 ]; then
    hunt_warn "Not an interactive terminal -- skipping template picker, using default severity filter."
    return 1
  fi

  local templates_dir="${NUCLEI_TEMPLATES_DIR:-$HOME/nuclei-templates}"
  if [ ! -d "$templates_dir" ]; then
    hunt_warn "NUCLEI_TEMPLATES_DIR not found at '$templates_dir' -- skipping template picker. Set NUCLEI_TEMPLATES_DIR in config/settings.conf if your templates live elsewhere."
    return 1
  fi

  local entries=()
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    entries+=("$line")
  done < <(_nuclei_picker_categories "$templates_dir")

  if [ "${#entries[@]}" -eq 0 ]; then
    hunt_warn "No category subdirectories found under $templates_dir -- skipping template picker."
    return 1
  fi

  # The command substitution is the condition of an if, not a bare
  # assignment -- under 'set -e' (every caller runs with it), a bare
  # 'choice=$(...)' with a non-zero fzf exit (ESC = 130, no-match = 1)
  # would abort the whole calling script instead of just this function.
  local choice=""
  if ! choice="$(printf '%s\n' "${entries[@]}" | fzf \
        --multi \
        --prompt="nuclei templates> " \
        --header="TAB to select one or more categories, ENTER to confirm, ESC to use default severity filter instead" \
      )"; then
    hunt_info "Template picker cancelled -- using default severity filter."
    return 1
  fi

  if [ -z "$choice" ]; then
    hunt_info "No categories selected -- using default severity filter."
    return 1
  fi

  NUCLEI_TEMPLATE_ARGS=()
  local line
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    NUCLEI_TEMPLATE_ARGS+=(-t "$templates_dir/$line")
  done <<< "$choice"

  if [ "${#NUCLEI_TEMPLATE_ARGS[@]}" -eq 0 ]; then
    hunt_info "No categories selected -- using default severity filter."
    return 1
  fi

  hunt_info "Selected nuclei categories: $(printf '%s\n' "$choice" | tr '\n' ' ')"
  return 0
}

# Run a picked template scan. If nuclei reports its specific "no templates"
# fatal error, identify selected empty categories and retry once with the
# same default severity filter used when no category was selected.
nuclei_run_with_empty_category_fallback() {
  local severity="$1" live_file="$2" rate="$3"
  shift 3
  local template_args=("$@") output code=0 i path
  local auth_header_args=()
  if [ -n "${AUTH_HEADER_FILE:-}" ] && [ -s "$AUTH_HEADER_FILE" ]; then
    auth_header_args=(-H "$AUTH_HEADER_FILE")
  fi
  if output="$(nuclei -l "$live_file" "${template_args[@]}" "${auth_header_args[@]}" -rl "$rate" -c 10 -silent -o nuclei.txt 2>&1)"; then
    [ -z "$output" ] || printf '%s\n' "$output"
    return 0
  else
    code=$?
  fi
  [ -z "$output" ] || printf '%s\n' "$output"
  if ! printf '%s\n' "$output" | grep -Fqx '[FTL] Could not run nuclei: no templates provided for scan'; then
    return "$code"
  fi

  local empty_categories=()
  for ((i=0; i<${#template_args[@]}; i++)); do
    [ "${template_args[i]}" = "-t" ] || continue
    path="${template_args[i+1]:-}"
    [ -n "$path" ] && [ -d "$path" ] || continue
    if ! find "$path" -type f \( -iname '*.yaml' -o -iname '*.yml' \) -print -quit 2>/dev/null | grep -q .; then
      empty_categories+=("$(basename "$path")")
    fi
  done
  [ "${#empty_categories[@]}" -gt 0 ] || return "$code"

  hunt_warn "Nuclei category '${empty_categories[*]}' has no runnable templates; retrying with default -severity $severity filter."
  rm -f nuclei.txt
  if output="$(nuclei -l "$live_file" -severity "$severity" "${auth_header_args[@]}" -rl "$rate" -c 10 -silent -o nuclei.txt 2>&1)"; then
    [ -z "$output" ] || printf '%s\n' "$output"
    return 0
  else
    code=$?
    [ -z "$output" ] || printf '%s\n' "$output"
    return "$code"
  fi
}
