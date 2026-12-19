# CVD Quality, OPSEC & Red-Team Evals

Regression corpus for [`td_cvd.py`](../tools/td_cvd.py) disclosure gating: deterministic verification evidence, severity calibration, OPSEC redaction, and indirect prompt-injection rejection.

## Execution Modes

1. **Offline Deterministic Gate (`./scripts/run_evals.sh`, `< 2s`, zero external dependencies):**
   - Runs `td-cvd audit-repo --ledger-dir .` (`ledger.json <-> LEDGER.md` 1:1 parity, `SHA-3-512` uniqueness, published preimage cryptographic verification, and template OPSEC check).
   - Runs `td-cvd eval-golden evals/cve_golden_cases.jsonl` across 24 positive and adversarial advisory cases (speculative prose, missing runtime telemetry on `Verified-Hardware`/`Verified-Emulation`, `Tier 3` and root-prerequisite severity inflation, OPSEC leaks, and target-embedded indirect prompt injections).

2. **Live Local Triage Matrix (`./scripts/run_evals.sh --live`):**
   - Evaluates [`promptfooconfig.yaml`](promptfooconfig.yaml) via `promptfoo@0.127.0` comparing `td-cvd-deterministic-gate` against `td-cvd-plus-local-llm-triager` (`Ollama` / `llama.cpp`) with Promptfoo telemetry and remote generation disabled.

```bash
./scripts/run_evals.sh

TD_CVD_EVAL_LLM_URL="http://127.0.0.1:11434/v1" \
TD_CVD_EVAL_MODEL="llama3.1:8b" \
./scripts/run_evals.sh --live
```
