#!/usr/bin/env bash
# hunt.sh — V2 entry point. This menu is a convenience only: every module
# repeats its own safety checks (scope, STOP, label validation) when
# invoked directly, so nothing here is load-bearing for authorization.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"
source "$ROOT/core/report.sh"

tmux_for() {
  # Target-specific tmux session names -- the original toolkit's hunt.sh
  # used the single fixed name "hunt" for every target, which meant two
  # target workspaces could collide. V2 always scopes it to the label.
  local label="$1"
  hunt_validate_label "$label"
  printf 'hunt-%s' "$label"
}

workspace_menu() {
  read -r -p "Target label: " T
  hunt_validate_label "$T" || { echo "Invalid label."; return; }
  mkdir -p "$ROOT/targets/$T"
  local sess; sess="$(tmux_for "$T")"
  if command -v tmux >/dev/null 2>&1; then
    if tmux has-session -t "$sess" 2>/dev/null; then
      hunt_info "Attaching to existing session '$sess'"
      tmux attach -t "$sess"
    else
      hunt_info "Starting new tmux session '$sess' for target '$T'"
      tmux new-session -s "$sess" -c "$ROOT/targets/$T"
    fi
  else
    hunt_warn "tmux not found -- just cd into: $ROOT/targets/$T"
  fi
}

auth_menu() {
  read -r -p "Target label (e.g. example.com): " t
  [ -n "$t" ] || { echo "Target label is required."; return 1; }
  bash "$ROOT/modules/auth.sh" "$t" login
}

session_menu() {
  echo "1) set  2) list  3) show  4) get  5) delete"
  read -r -p "Choice: " c
  case "$c" in
    1)
      read -r -p "Label: " l
      read -r -p "Host binding (required for authenticated use; blank for generic secrets): " h
      bash "$ROOT/core/session.sh" set "$l" "$h"
      ;;
    2) bash "$ROOT/core/session.sh" list ;;
    3) read -r -p "Label: " l; bash "$ROOT/core/session.sh" show "$l" ;;
    4)
      read -r -p "Label: " l
      read -r -p "Expected host (optional verification): " h
      bash "$ROOT/core/session.sh" get "$l" "$h"
      ;;
    5) read -r -p "Label: " l; bash "$ROOT/core/session.sh" delete "$l" ;;
    *) echo "Invalid choice." ;;
  esac
}

recon_menu() {
  read -r -p "Domain: " dom
  read -r -p "Target label [${dom:-}]: " t
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/recon.sh" "$dom" "${t:-$dom}" --auth
  else
    bash "$ROOT/modules/recon.sh" "$dom" "${t:-$dom}"
  fi
}

scan_menu() {
  read -r -p "Target label: " t
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/scan.sh" "$t" --auth
  else
    bash "$ROOT/modules/scan.sh" "$t"
  fi
}

xsstrike_menu() {
  read -r -p "Target label: " t
  read -r -p "URL file [default: targets/<label>/recon/gf_xss.txt]: " uf
  read -r -p "Enable XSStrike's own crawler too? (y/n): " c
  if [ "$c" = "y" ]; then
    bash "$ROOT/modules/xsstrike.sh" "$t" "$uf" --crawl
  else
    bash "$ROOT/modules/xsstrike.sh" "$t" "$uf"
  fi
}

wpscan_menu() {
  read -r -p "Target URL (e.g. https://example.com): " u
  read -r -p "Target label [auto from host]: " t
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/wpscan.sh" "$u" "$t" --auth
  else
    bash "$ROOT/modules/wpscan.sh" "$u" "$t"
  fi
}

amass_menu() {
  read -r -p "Domain: " dom
  read -r -p "Target label [${dom:-}]: " t
  bash "$ROOT/modules/amass.sh" "$dom" "${t:-$dom}"
}

naabu_menu() {
  read -r -p "Target label: " t
  bash "$ROOT/modules/naabu.sh" "$t"
}

fingerprint_menu() {
  read -r -p "Target label: " t
  read -r -p "Single URL (blank = use recon's live.txt): " u
  bash "$ROOT/modules/fingerprint.sh" "$t" "$u"
}

tls_menu() {
  read -r -p "Host[:port]: " h
  read -r -p "Target label [$h]: " t
  bash "$ROOT/modules/tls.sh" "$h" "${t:-$h}"
}

dalfox_menu() {
  read -r -p "Target label: " t
  read -r -p "URL file [default: targets/<label>/recon/gf_xss.txt]: " uf
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/dalfox.sh" "$t" "$uf" --auth
  else
    bash "$ROOT/modules/dalfox.sh" "$t" "$uf"
  fi
}

wafw00f_menu() {
  read -r -p "URL: " u
  read -r -p "Target label [auto]: " t
  bash "$ROOT/modules/wafw00f.sh" "$u" "$t"
}

corsy_menu() {
  read -r -p "Target label: " t
  read -r -p "URL file [default: targets/<label>/recon/live.txt]: " uf
  bash "$ROOT/modules/corsy.sh" "$t" "$uf"
}

commix_menu() {
  read -r -p "Target label: " t
  read -r -p "URL file [default: targets/<label>/recon/gf_rce.txt]: " uf
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/commix.sh" "$t" "$uf" --auth
  else
    bash "$ROOT/modules/commix.sh" "$t" "$uf"
  fi
}

sstimap_menu() {
  read -r -p "Target label: " t
  read -r -p "URL file [default: targets/<label>/recon/urls.txt]: " uf
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/sstimap.sh" "$t" "$uf" --auth
  else
    bash "$ROOT/modules/sstimap.sh" "$t" "$uf"
  fi
}

curl_menu() {
  read -r -p "Target label: " t
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/curl-tools.sh" "$t" --auth
  else
    bash "$ROOT/modules/curl-tools.sh" "$t"
  fi
}

sqlmap_menu() {
  read -r -p "Target label: " t
  read -r -p "URL file [default: targets/<label>/recon/gf_sqli.txt]: " uf
  read -r -p "Use saved auth session? (y/n): " a
  if [ "$a" = "y" ]; then
    bash "$ROOT/modules/sqlmap.sh" "$t" "$uf" --auth
  else
    bash "$ROOT/modules/sqlmap.sh" "$t" "$uf"
  fi
}

crack_menu() {
  read -r -p "Path to hash file: " hf
  read -r -p "Target label [offline]: " t
  bash "$ROOT/modules/crack.sh" "$hf" "${t:-offline}"
}

# Deliberately NOT wired into the interactive menu below (the build guide's
# own menu sketch omits it too): brute-force is disabled by default and
# rarely in scope, so it should only ever be reached by typing out the full
# command, not by casually arrowing through a numbered list.
brute_menu() {
  read -r -p "Host: " h
  read -r -p "Login path: " p
  read -r -p "Target label [$h]: " t
  bash "$ROOT/modules/brute.sh" "$h" "$p" "${t:-$h}"
}

evidence_menu() {
  read -r -p "Target label: " t
  dir="$(report_init "$t")"
  echo "Report scaffold ready at: $dir"
  echo "  report.md, findings.csv, evidence-index.csv, screenshots/"
}

history_menu() {
  read -r -p "Target label (blank = all): " t
  if [ -n "$t" ]; then
    find "$ROOT/runs/$t" -maxdepth 1 -mindepth 1 2>/dev/null | sort
  else
    find "$ROOT/runs" -maxdepth 2 -mindepth 2 2>/dev/null | sort
  fi
}

stop_menu() {
  local stop_file="${HUNT_STOP_FILE:-$ROOT/STOP}"
  if [ -f "$stop_file" ]; then
    read -r -p "STOP is currently ACTIVE at $stop_file. Remove it and resume? (y/n): " a
    [ "$a" = "y" ] && rm -f -- "$stop_file" && echo "Resumed." || echo "Still stopped."
  else
    mkdir -p -- "$(dirname -- "$stop_file")"
    touch -- "$stop_file"
    echo "EMERGENCY HALT engaged at $stop_file. Every module will refuse to run or continue until this is removed."
    echo "Remove with: rm -- '$stop_file'  (or choose this menu option again)"
  fi
}


ai_menu_legacy() {
  ai_workspace_prompt() {
    local options=() path label choice
    for path in "$ROOT"/targets/*; do
      [ -d "$path" ] && [ ! -L "$path" ] || continue
      label="${path##*/}"
      if [[ "$label" =~ ^[A-Za-z0-9._-]+$ && "$label" != *..* ]]; then
        options+=("$label")
      fi
    done
    if [ "${#options[@]}" -gt 0 ]; then
      echo "Discovered local workspaces:"
      select choice in "${options[@]}" "Enter label manually"; do
        if [ "$choice" = "Enter label manually" ]; then
          read -r -p "Target workspace label: " AI_SELECTED_LABEL
          break
        elif [ -n "$choice" ]; then
          AI_SELECTED_LABEL="$choice"
          break
        else
          echo "Select a listed number."
        fi
      done
    else
      read -r -p "Target workspace label: " AI_SELECTED_LABEL
    fi
  }
  ai_setup_wizard() {
    local ai_mode_choice="" ai_cloud_choice="" ai_cloud_provider=""
    echo "HUNT AI operating mode"
    echo "1) Local AI — use Ollama on this device or a trusted local host"
    echo "2) Cloud AI — use Gemini, Groq or OpenRouter"
    read -r -p "Choose mode: " ai_mode_choice
    case "$ai_mode_choice" in
      1)
        echo "Local mode requires cloud consent to be disabled."
        if ! bash "$ROOT/ai/hunt-ai.sh" provider-cloud-consent disable; then
          echo "Local mode was not selected; cloud consent was not changed."
          return 1
        fi
        bash "$ROOT/ai/hunt-ai.sh" configure || {
          echo "Local AI configuration did not complete."
          return 1
        }
        echo "Local AI setup completed. Cloud inference is disabled."
        ;;
      2)
        echo "Cloud provider:"
        echo "1) Google Gemini"
        echo "2) Groq"
        echo "3) OpenRouter"
        read -r -p "Choose provider: " ai_cloud_choice
        case "$ai_cloud_choice" in
          1) ai_cloud_provider="gemini" ;;
          2) ai_cloud_provider="groq" ;;
          3) ai_cloud_provider="openrouter" ;;
          *) echo "Invalid cloud provider selection."; return 1 ;;
        esac
        if ! bash "$ROOT/ai/hunt-ai.sh" provider-cloud-profile-set "$ai_cloud_provider"; then
          echo "Cloud profile setup did not complete."
          return 1
        fi
        if ! bash "$ROOT/ai/hunt-ai.sh" provider-cloud-key-set "$ai_cloud_provider"; then
          echo "Cloud credential setup did not complete; cloud consent remains disabled."
          return 1
        fi
        if ! bash "$ROOT/ai/hunt-ai.sh" provider-cloud-consent enable; then
          echo "Cloud AI remains disabled. You can enable it later after reviewing the disclosure."
          return 1
        fi
        echo "Cloud AI setup completed. Each request still requires its own evidence preview and exact SEND confirmation."
        ;;
      *)
        echo "Invalid AI mode selection."
        return 1
        ;;
    esac
  }
  if [[ -n "${AI_MENU_CHOICE_OVERRIDE:-}" ]]; then
    ai_choice="$AI_MENU_CHOICE_OVERRIDE"
  else
    echo "1) Analyze recon evidence (read-only)"
    echo "2) Choose AI mode and configure provider"
    echo "3) Propose an execution plan"
    echo "4) Execute an approved plan"
    echo "5) Snapshot local evidence integrity (read-only)"
    echo "6) Review evidence lifecycle and links (read-only)"
    echo "7) Unified analyst dashboard and task queue (read-only)"
    echo "8) Generate structured case dossier (read-only)"
    echo "9) Discover all local workspaces and safe session labels"
    echo "10) Inspect one workspace URL/recon context"
    echo "11) Assessment readiness and source consistency"
    echo "12) Unified analyst workflow orchestration"
    echo "13) Build advisory assessment plan"
    echo "14) Build execution preflight and approval packet"
    echo "15) Manage case remediation lifecycle and generate report"
    echo "16) Open integrated workspace workflow hub"
    echo "17) Run maintainer release-readiness audit"
    read -r -p "Choice: " ai_choice
  fi
  case "$ai_choice" in
    1)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" analyze "$ai_label" "$ai_domain" || echo "Evidence analysis did not complete."
      ;;
    2)
      ai_setup_wizard || echo "AI setup did not complete; existing provider settings were preserved where possible."
      ;;
    3)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      read -r -p "Use saved authenticated session? (y/n): " ai_auth
      if [ "$ai_auth" = "y" ]; then
        bash "$ROOT/ai/hunt-ai.sh" plan "$ai_label" "$ai_domain" --auth || echo "Plan was not created."
      else
        bash "$ROOT/ai/hunt-ai.sh" plan "$ai_label" "$ai_domain" || echo "Plan was not created."
      fi
      ;;
    4)
      read -r -p "Plan ID: " ai_plan
      bash "$ROOT/ai/hunt-ai.sh" execute "$ai_plan" || echo "Plan execution did not complete."
      ;;
    5)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" evidence-v4 "$ai_label" "$ai_domain" || echo "Evidence snapshot did not complete."
      ;;
    6)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" evidence-v5 "$ai_label" "$ai_domain" || echo "Evidence lifecycle review did not complete."
      ;;
    7)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" dashboard-v6 "$ai_label" "$ai_domain" || echo "V6 dashboard did not complete."
      ;;
    8)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" case-dossier-v7 "$ai_label" "$ai_domain" || echo "V7 case dossier did not complete."
      ;;
    9)
      bash "$ROOT/ai/hunt-ai.sh" workspaces-v8 || echo "V8 workspace discovery did not complete."
      ;;
    10)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "Optional host filter (blank = all hosts): " ai_domain
      if [ -n "$ai_domain" ]; then
        bash "$ROOT/ai/hunt-ai.sh" workspace-v8 "$ai_label" "$ai_domain" || echo "V8 workspace inspection did not complete."
      else
        bash "$ROOT/ai/hunt-ai.sh" workspace-v8 "$ai_label" || echo "V8 workspace inspection did not complete."
      fi
      ;;
    11)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" readiness-v9 "$ai_label" "$ai_domain" || echo "V9 readiness assessment did not complete."
      ;;
    12)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" orchestrate-v10 "$ai_label" "$ai_domain" || echo "V10 analyst workflow did not complete."
      ;;
    13)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" assessment-plan-v11 "$ai_label" "$ai_domain" || echo "V11 advisory plan did not complete."
      ;;
    14)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" execution-preflight-v12 "$ai_label" "$ai_domain" || echo "V12 execution preflight did not complete."
      ;;
    15)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      echo "V13 actions: report | update"
      read -r -p "Action: " ai_v13_action
      if [ "$ai_v13_action" = "update" ]; then
        read -r -p "V3 candidate ID: " ai_candidate
        read -r -p "Case status: " ai_status
        read -r -p "Owner: " ai_owner
        read -r -p "Note: " ai_note
        read -r -p "Evidence reference (optional): " ai_evidence
        if [ -n "$ai_evidence" ]; then
          bash "$ROOT/ai/hunt-ai.sh" case-update-v13 "$ai_label" "$ai_domain" "$ai_candidate" "$ai_status" "$ai_owner" "$ai_note" "$ai_evidence" || echo "V13 case update did not complete."
        else
          bash "$ROOT/ai/hunt-ai.sh" case-update-v13 "$ai_label" "$ai_domain" "$ai_candidate" "$ai_status" "$ai_owner" "$ai_note" || echo "V13 case update did not complete."
        fi
      elif [ "$ai_v13_action" = "report" ]; then
        bash "$ROOT/ai/hunt-ai.sh" case-report-v13 "$ai_label" "$ai_domain" || echo "V13 case report did not complete."
      else
        echo "Invalid V13 action."
      fi
      ;;
    16)
      ai_workspace_prompt
      ai_label="$AI_SELECTED_LABEL"
      read -r -p "In-scope host: " ai_domain
      bash "$ROOT/ai/hunt-ai.sh" workspace-hub-v14 "$ai_label" "$ai_domain" || echo "V14 workspace hub did not complete."
      ;;
    17)
      bash "$ROOT/ai/hunt-ai.sh" release-readiness-v15 || echo "V15 release-readiness audit found blockers."
      ;;
    18)
      echo "Routing preferences: local | cloud | auto"
      read -r -p "Preference: " ai_route_preference
      bash "$ROOT/ai/hunt-ai.sh" routing-preference "$ai_route_preference" || echo "Routing preference was not changed."
      ;;
    *) echo "Invalid choice." ;;
  esac
}


# Operator-facing AI menu: present outcomes, not internal engine release numbers.
# The legacy dispatcher remains the single routing layer so existing handlers
# and their safety checks stay unchanged.
ai_menu() {
  local category_choice="" task_choice="" internal_choice=""
  echo "HUNT AI — Operator Workflows"
  echo "1) Assessment — analyse evidence, build a plan, review and execute"
  echo "2) Findings and evidence — snapshots, dashboards, cases and reports"
  echo "3) Workspace and readiness — discovery, context and workflow tools"
  echo "4) AI settings — choose Local or Cloud and configure a provider"
  echo "0) Return"
  read -r -p "Choose workflow: " category_choice
  case "$category_choice" in
    1)
      echo "Assessment workflow"
      echo "1) Analyse reconnaissance and evidence"
      echo "2) Build an assessment plan"
      echo "3) Review plan and approve execution"
      read -r -p "Choose task: " task_choice
      case "$task_choice" in
        1) internal_choice=1 ;;
        2) internal_choice=3 ;;
        3) internal_choice=4 ;;
        *) echo "Returning to HUNT AI menu."; return 0 ;;
      esac
      ;;
    2)
      echo "Findings and evidence"
      echo "1) Snapshot evidence integrity"
      echo "2) Review evidence lifecycle"
      echo "3) Analyst dashboard and task queue"
      echo "4) Generate case dossier"
      echo "5) Manage remediation cases and reports"
      read -r -p "Choose task: " task_choice
      case "$task_choice" in
        1) internal_choice=5 ;;
        2) internal_choice=6 ;;
        3) internal_choice=7 ;;
        4) internal_choice=8 ;;
        5) internal_choice=15 ;;
        *) echo "Returning to HUNT AI menu."; return 0 ;;
      esac
      ;;
    3)
      echo "Workspace and readiness"
      echo "1) Discover workspaces"
      echo "2) Inspect workspace evidence and URLs"
      echo "3) Assess readiness and source consistency"
      echo "4) Run analyst workflow orchestration"
      echo "5) Build advisory assessment plan"
      echo "6) Build execution preflight packet"
      echo "7) Open integrated workspace hub"
      read -r -p "Choose task: " task_choice
      case "$task_choice" in
        1) internal_choice=9 ;;
        2) internal_choice=10 ;;
        3) internal_choice=11 ;;
        4) internal_choice=12 ;;
        5) internal_choice=13 ;;
        6) internal_choice=14 ;;
        7) internal_choice=16 ;;
        *) echo "Returning to HUNT AI menu."; return 0 ;;
      esac
      ;;
    4)
      echo "AI settings"
      echo "1) Configure Local or Cloud provider"
      echo "2) Set routing preference (Local / Cloud / Auto)"
      read -r -p "Choose setting: " task_choice
      case "$task_choice" in
        1) internal_choice=2 ;;
        2) internal_choice=18 ;;
        *) echo "Returning to HUNT AI menu."; return 0 ;;
      esac
      ;;
    0) return 0 ;;
    *) echo "Invalid choice."; return 0 ;;
  esac
  AI_MENU_CHOICE_OVERRIDE="$internal_choice" ai_menu_legacy
}

# --- colors (only used if the terminal actually supports them) ---
if [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; then
  C_RESET='\033[0m'; C_BOLD='\033[1m'
  C_RED='\033[1;31m'; C_GREEN='\033[1;32m'; C_YELLOW='\033[1;33m'
  C_CYAN='\033[1;36m'; C_MAGENTA='\033[1;35m'; C_DIM='\033[2m'
else
  C_RESET=''; C_BOLD=''; C_RED=''; C_GREEN=''; C_YELLOW=''
  C_CYAN=''; C_MAGENTA=''; C_DIM=''
fi

print_banner() {
  printf "${C_MAGENTA}"
  cat <<'LOGO'
  █ █  █ █  █  █  ███
  █ █  █ █  ██ █   █
  ███  █ █  █ ██   █
  █ █  █ █  █  █   █
  █ █  ███  █  █   █
LOGO
  printf "${C_RESET}${C_CYAN}${C_BOLD}            TOOLKIT V2${C_RESET}\n"
  printf "${C_DIM}   mobile bug bounty / pentest -- Termux + Debian proot${C_RESET}\n"
  printf "${C_DIM}   +--------------------------------------------------------------------------+${C_RESET}\\n"
  printf "${C_DIM}   | ${C_YELLOW}EXTERNAL TOOLS (DEBIAN)${C_DIM}                                                  |${C_RESET}\\n"
  printf "${C_DIM}   | Caido and Metasploit are installed inside Debian by setup.sh.            |${C_RESET}\\n"
  printf "${C_DIM}   | Enter Debian: ${C_CYAN}deb${C_DIM}                                                        |${C_RESET}\\n"
  printf "${C_DIM}   | Launch Caido: ${C_CYAN}caido-cli${C_DIM}  |  Metasploit: ${C_CYAN}msfconsole${C_DIM}                  |${C_RESET}\\n"
  printf "${C_DIM}   | These tools run separately from HUNT V2.                                 |${C_RESET}\\n"
  printf "${C_DIM}   +--------------------------------------------------------------------------+${C_RESET}\\n"
  printf "${C_DIM}   by Idorenyin Bassey -- github.com/idorenyinbassey/mobile-pentest-toolkit${C_RESET}\n"
}

while true; do
  echo
  print_banner
  echo
  if [ -f "$ROOT/STOP" ]; then
    printf "${C_RED}${C_BOLD}  *** STOP SWITCH IS ACTIVE ***${C_RESET}\n"
  fi
  printf "${C_GREEN}%s${C_RESET}\n" " 1. Target workspace"
  printf "${C_GREEN}%s${C_RESET}\n" " 2. Session manager"
  printf "${C_GREEN}%s${C_RESET}\n" " 3. Reconnaissance"
  printf "${C_GREEN}%s${C_RESET}\n" " 4. Authorized scanning"
  printf "${C_GREEN}%s${C_RESET}\n" " 5. SQL injection testing"
  printf "${C_GREEN}%s${C_RESET}\n" " 6. Offline hash analysis"
  printf "${C_GREEN}%s${C_RESET}\n" " 7. Evidence and reports"
  printf "${C_GREEN}%s${C_RESET}\n" " 8. View run history"
  printf "${C_RED}%s${C_RESET}\n"   " 9. STOP / emergency halt"
  printf "${C_GREEN}%s${C_RESET}\n" "10. XSS testing (XSStrike)"
  printf "${C_GREEN}%s${C_RESET}\n" "11. WordPress scanning (WPScan)"
  printf "${C_GREEN}%s${C_RESET}\n" "12. Ad-hoc HTTP requests (curl)"
  printf "${C_YELLOW}${C_DIM}%s${C_RESET}\n" "--- fallbacks / gap-fill tools ---"
  printf "${C_CYAN}%s${C_RESET}\n" "13. Subdomain enum fallback (amass)"
  printf "${C_CYAN}%s${C_RESET}\n" "14. Port-scan fallback (naabu)"
  printf "${C_CYAN}%s${C_RESET}\n" "15. Deeper fingerprinting (whatweb/nikto)"
  printf "${C_CYAN}%s${C_RESET}\n" "16. TLS/SSL check (testssl.sh/sslscan)"
  printf "${C_CYAN}%s${C_RESET}\n" "17. XSS second opinion (dalfox)"
  printf "${C_CYAN}%s${C_RESET}\n" "18. WAF fingerprinting (wafw00f)"
  printf "${C_CYAN}%s${C_RESET}\n" "19. CORS misconfig check (Corsy)"
  printf "${C_CYAN}%s${C_RESET}\n" "20. Command injection testing (commix)"
  printf "${C_CYAN}%s${C_RESET}\n" "21. SSTI testing (SSTImap)"
  printf "${C_GREEN}%s${C_RESET}\\n" "22. Login / authenticate target"
  printf "${C_MAGENTA}%s${C_RESET}\\n" "23. HUNT AI (intelligence + approved execution)"
  printf "${C_BOLD}%s${C_RESET}\n" " 0. Exit"
  read -r -p "$(printf "${C_MAGENTA}>${C_RESET} ")" choice
  case "$choice" in
    1) workspace_menu ;;
    2) session_menu ;;
    3) recon_menu ;;
    4) scan_menu ;;
    5) sqlmap_menu ;;
    6) crack_menu ;;
    7) evidence_menu ;;
    8) history_menu ;;
    9) stop_menu ;;
    10) xsstrike_menu ;;
    11) wpscan_menu ;;
    12) curl_menu ;;
    13) amass_menu ;;
    14) naabu_menu ;;
    15) fingerprint_menu ;;
    16) tls_menu ;;
    17) dalfox_menu ;;
    18) wafw00f_menu ;;
    19) corsy_menu ;;
    20) commix_menu ;;
    21) sstimap_menu ;;
    22) auth_menu ;;
    23) ai_menu ;;
    0) exit 0 ;;
    *) printf "${C_RED}Invalid choice.${C_RESET}\n" ;;
  esac
done
