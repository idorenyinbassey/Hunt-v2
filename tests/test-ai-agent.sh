#!/usr/bin/env bash
set -euo pipefail
python3 "$(dirname -- "${BASH_SOURCE[0]}")/test-ai-agent.py"
python3 "$(dirname -- "${BASH_SOURCE[0]}")/test-ai-agent-mode-prompt.py"
python3 "$(dirname -- "${BASH_SOURCE[0]}")/test-ai-citations.py"
python3 "$(dirname -- "${BASH_SOURCE[0]}")/test-ai-auth-execution.py"
python3 "$(dirname -- "${BASH_SOURCE[0]}")/test-ai-report-draft.py"
bash "$(dirname -- "${BASH_SOURCE[0]}")/test-ai-menu.sh"
