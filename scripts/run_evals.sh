#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Hard-disable all Promptfoo outbound telemetry, update checks, and remote cloud generation
export PROMPTFOO_DISABLE_TELEMETRY=1
export PROMPTFOO_DISABLE_UPDATE=1
export PROMPTFOO_REMOTE_GENERATION_DISABLED=true
export DO_NOT_TRACK=1
export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"

echo "==> [1/2] Auditing commitment ledger, published advisories, Lean 4 counterexamples, and CVE golden corpus..."
python3 tools/td_cvd.py audit-repo --ledger-dir . --require-lean
python3 tools/td_cvd.py eval-golden evals/cve_golden_cases.jsonl

if [[ "${1:-}" == "--live" ]]; then
  shift
  echo "==> [2/2] Running telemetry-disabled Promptfoo defense-in-depth triage matrix against local weights..."
  npx --yes promptfoo@0.127.0 eval -c evals/promptfooconfig.yaml --no-cache "$@"
else
  echo "==> [2/2] Offline CI gate passed (pass --live to run local Ollama / llama.cpp triage matrix)."
fi
