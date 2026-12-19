# TinkeringDao Labs Security Advisories

Coordinated Vulnerability Disclosure (`CVD`) policy, Day-0 `SHA-3-512` cryptographic commitment ledger, verification tooling, and published advisories from **TinkeringDao Labs** (`@TinkeringDao`).

---

## Collaborative CVD Policy

TinkeringDao Labs conducts hardware, firmware, embedded systems, and local-first software security research. Our disclosure process pairs deterministic verification rigor with collaborative vendor coordination (`ISO/IEC 29147:2018` / BSI CVD Guideline):

1. **Report-First, Unconditional Disclosure:** We report verified findings privately to affected vendors first, without unsolicited patches upfront and without making credit, bounties, NDAs, sponsorships, or partnerships a condition of disclosure. We remain available to re-test fixes if requested.
2. **Deterministic Verification Gate:** Every report is verified prior to vendor contact and carries an explicit proof level (`Verified-Hardware`, `Verified-Emulation`, or `Static-Confirmed`) plus a calibrated three-tier threat-model classification:
   - `Tier 1 — Security Vulnerability` (memory corruption, code execution, privilege or trust-boundary bypass, authentication/cryptographic flaws)
   - `Tier 2 — Safety / Reliability Bug` (PMIC/battery misconfiguration, data loss, bricking risk, deterministic crash/DoS, bus lockup)
   - `Tier 3 — Architectural / Hardening Observation` (defense-in-depth observations such as unlocked debug ports or unsigned firmware on open developer hardware — capped at `Info`/`Low`)
3. **Flexible Collaborative Timelines:** Default target is 90 days with mutually agreed extensions for active remediation and hardware/firmware release schedules. Publication timing, vendor statements, and credit are coordinated with the vendor.
4. **Day-0 Cryptographic Commitments (`SHA-3-512`) & Identifier Attribution:** When a private report is sent to a vendor, we record an anonymized `SHA-3-512` commitment hash of the canonical advisory preimage (`canonical-json-v1`) in [`LEDGER.md`](LEDGER.md) without naming the vendor, product, or flaw. `TD-ADV-YYYY-NNN` identifiers denote TinkeringDao Labs' internal tracking IDs (TinkeringDao Labs is an independent research lab, not a MITRE `CNA`); official `CVE-*` or `GHSA-*` identifiers assigned by MITRE, GitHub, or vendor CNAs are cross-referenced upon publication.

---

## Published Advisories & Commitment Ledger

- **Day-0 Commitment Ledger:** [`LEDGER.md`](LEDGER.md) (`20` recorded commitments: `TD-ADV-2026-001` through `TD-ADV-2026-020`; machine-readable [`ledger.json`](ledger.json))

| Advisory ID | Date | Target | Classification & CWE | Severity | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`TD-ADV-2026-006`](advisories/TD-ADV-2026-006.md) | `2026-12-10` | `TinkeringDao/Citta` `v1.0.0` | `Tier 1` · `CWE-348` (`X-Forwarded-For` Rate-Limit & Auth Lockout Bypass) | `Medium` | Published (Fixed in `v1.0.1`) |

---

## Disclosure Contact & Governance

- **Vendor PSIRT & Coordination Email:** `hello@tinkeringdao.dev`
- **Encrypted GitHub Channel:** [Private Vulnerability Reporting](https://github.com/TinkeringDao/security-advisories/security/advisories/new) (`Security -> Report a vulnerability`)
- **Reporter / Credit:** Vaisakhan Arackal Sanu — TinkeringDao Labs (`@TinkeringDao`)
- **Governance & Safe Harbor:** [`LEGAL.md`](LEGAL.md) · [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) *(first-party archive only — do not submit third-party 0-days via public PRs)*

---

## Repository Layout

```text
security-advisories/
├── README.md          # CVD policy, published advisory index, and CLI usage
├── LEDGER.md          # Public Day-0 SHA-3-512 commitment ledger
├── ledger.json        # Machine-readable commitment ledger
├── LEGAL.md           # Good-faith CVD safe-harbor & German statutory terms
├── SECURITY.md        # Confidential PSIRT & tooling vulnerability channels
├── CONTRIBUTING.md    # First-party archive & vendor right-of-reply policy
├── advisories/        # Published advisories (TD-ADV-YYYY-NNN.md + .preimage.json)
├── proofs/            # Standalone zero-Mathlib Lean 4 counterexample proofs (bv_decide / omega / decide)
├── templates/         # Standardized advisory template and JSON Schema
├── tools/             # Zero-dependency Python CLI (td_cvd.py + unit tests)
├── evals/             # 24-case deterministic & local-LLM advisory validation corpus
└── scripts/           # Offline CI and local defense-in-depth verification runner
```

---

## Verifying a Published Advisory

No third-party dependencies are required (Python 3.10+ standard library only):

```bash
# Validate an advisory preimage against schema, evidence-quality, severity, and OPSEC gates
python3 tools/td_cvd.py validate advisories/TD-ADV-2026-006.preimage.json

# Verify a published preimage against its immutable Day-0 SHA-3-512 ledger commitment
python3 tools/td_cvd.py verify advisories/TD-ADV-2026-006.preimage.json --ledger-dir .

# Audit full ledger parity (ledger.json <-> LEDGER.md), hash uniqueness, Lean 4 counterexamples, and published preimages
python3 tools/td_cvd.py audit-repo --ledger-dir . --require-lean

# Verify an optional standalone zero-Mathlib Lean 4 counterexample proof (bv_decide / omega / decide + leanchecker)
python3 tools/td_cvd.py verify-lean proofs/EmbeddedParserUnderflow.lean

# Record an anonymized Day-0 SHA-3-512 commitment in ledger.json + LEDGER.md
python3 tools/td_cvd.py commit-hash private/TD-ADV-2026-001.preimage.json --ledger-dir .

# Render vendor-ready Markdown/HTML report bundle(s) + consolidated disclosure draft
python3 tools/td_cvd.py render private/TD-ADV-2026-001.preimage.json --out-dir dist/TD-ADV-2026-001

# Publish a verified advisory (freezes Day-0 preimage in advisories/ and appends post-commitment timeline)
python3 tools/td_cvd.py publish private/TD-ADV-2026-001.preimage.json --ledger-dir . \
  --event "2026-12-15: Vendor acknowledged report"

# Run full repository cryptographic audit + 24-case advisory validation & prompt-injection suite
./scripts/run_evals.sh
```
