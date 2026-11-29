#!/usr/bin/env bash
# Local runner for the security agent with a free LLM.
# Usage: ./run-local.sh [ollama|gemini|openrouter|groq] [dry|fix]
# Run it from agent/. Use a COPY of your project for "fix" mode (it creates git branches).
set -euo pipefail
cd "$(dirname "$0")"

PROVIDER="${1:-ollama}"
MODE="${2:-dry}"

export LLM_PROVIDER="$PROVIDER"
export TARGET_DIR="${TARGET_DIR:-..}"
export SCAN_DIRS="${SCAN_DIRS:-server,client/src}"
export DEP_DIRS="${DEP_DIRS:-server,client}"
export VERIFY_CMDS="${VERIFY_CMDS:-node --check server/server.js ;; npm --prefix client run lint ;; npm --prefix client run build}"
unset PUSH   # never push from a local run

case "$PROVIDER" in
  ollama)
    if ! curl -fs http://localhost:11434/api/tags >/dev/null; then
      echo "Ollama is not running. Start it in another terminal with a bigger context window:"
      echo "  OLLAMA_CONTEXT_LENGTH=16384 ollama serve"
      echo "and pull a tool-capable model, e.g.:  ollama pull qwen3:8b   (set LLM_MODEL to use another one)"
      exit 1
    fi ;;
  gemini)
    : "${GEMINI_API_KEY:?Set GEMINI_API_KEY (Google AI Studio key)}" ;;
  openrouter)
    : "${OPENROUTER_API_KEY:?Set OPENROUTER_API_KEY}"
    : "${LLM_MODEL:?Set LLM_MODEL to a tool-capable model ending in :free}" ;;
  groq)
    : "${GROQ_API_KEY:?Set GROQ_API_KEY}"
    : "${LLM_MODEL:?Set LLM_MODEL to a tool-capable Groq model}" ;;
  *)
    echo "Unknown provider: $PROVIDER (use ollama, gemini, openrouter or groq)"; exit 1 ;;
esac

if [ "$MODE" = "dry" ]; then
  export DRY_RUN=1
else
  unset DRY_RUN
  export MAX_FIXES="${MAX_FIXES:-1}"
fi

# Optional: Semgrep results, if semgrep is installed (pipx install semgrep)
if command -v semgrep >/dev/null && [ ! -f "$TARGET_DIR/scanner-results/semgrep.json" ]; then
  mkdir -p "$TARGET_DIR/scanner-results"
  (cd "$TARGET_DIR" && semgrep scan --config p/security-audit --config p/owasp-top-ten --config p/secrets \
    --config p/javascript --exclude node_modules --exclude agent --exclude scanner-results \
    --exclude security-reports --json --output scanner-results/semgrep.json || true)
fi

[ -d node_modules ] || npm install
npx tsx security-agent.ts
echo
echo "Report: $TARGET_DIR/security-reports/$(date -u +%F)/report.md"
