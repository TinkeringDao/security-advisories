# Security & Coordinated Disclosure Policy

## 1. Vendor PSIRT & Advisory Coordination (`TD-ADV-*`)

For confidential communication regarding an ongoing private disclosure, embargo extension, remediation re-test, or factual correction to a published `TD-ADV-*` advisory:

- **Direct Email:** `hello@tinkeringdao.dev`
- **Encrypted GitHub Channel:** [Private Vulnerability Reporting](https://github.com/TinkeringDao/security-advisories/security/advisories/new) (`Security -> Report a vulnerability`)

Public GitHub Issues are intentionally disabled on this repository so unpatched vulnerability details cannot be posted publicly by mistake.

## 2. Reporting a Flaw in `td_cvd.py` or Ledger Verification

If you identify a security or cryptographic flaw in this repository's own verification tooling (`tools/td_cvd.py`, `canonical-json-v1` serialization, `SHA-3-512` commitment verification, or GitHub Actions workflows), please report it privately via [GitHub Private Vulnerability Reporting](https://github.com/TinkeringDao/security-advisories/security/advisories/new) or `hello@tinkeringdao.dev` rather than opening a public Pull Request.

| Scope | Supported |
| :--- | :--- |
| `main` (`HEAD` — `tools/td_cvd.py`, `ledger.json`, `advisories/`) | Yes |
| Third-party product vulnerabilities | Report directly to the affected vendor PSIRT / CNA (see [`CONTRIBUTING.md`](CONTRIBUTING.md)) |

## 3. Safe-Harbor Boundaries

All research and verification steps published in this repository are governed by [`LEGAL.md`](LEGAL.md) and must only be executed inside isolated local environments that you own or are explicitly authorized to test.
