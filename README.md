# TinkeringDao Labs Security Advisories

Coordinated Vulnerability Disclosure (CVD) policy, cryptographic commitment ledger, and published advisories from **TinkeringDao Labs** (`@TinkeringDao`).

---

## Collaborative CVD Policy

TinkeringDao Labs conducts hardware, firmware, and embedded systems security research. Our disclosure process combines deterministic verification rigor with collaborative vendor relationships:

1. **Report-First, Unconditional Disclosure:** We share verified findings privately with vendors first, without unsolicited patches upfront and without making credit, bounties, or partnerships a condition of sharing. We remain available to help verify fixes if requested.
2. **Deterministic Verification Gate:** Every report is deterministically verified prior to disclosure. Findings carry an explicit proof level (`Verified-Hardware`, `Verified-Emulation`, or `Static-Confirmed`) and a three-tier threat-model classification:
   - `Tier 1 — Security Vulnerability` (memory corruption, code execution, privilege or boundary bypass, network/authentication flaws)
   - `Tier 2 — Safety / Reliability Bug` (PMIC/battery misconfiguration, data loss, bricking risk, crash/DoS, bus lockup)
   - `Tier 3 — Architectural / Hardening Observation` (informational observations such as unlocked debug ports or unsigned firmware on open developer hardware — capped at `Info`/`Low`)
3. **Flexible Collaborative Timelines:** Default target is 90 days with mutually agreed extensions for active remediation and hardware/firmware release cycles. Publication timing and credit are coordinated with the vendor.
4. **Day-0 Cryptographic Commitments (`SHA-3-512`):** When a private report is sent to a vendor, we publish an anonymized `SHA-3-512` commitment hash of the canonical advisory preimage in [`LEDGER.md`](LEDGER.md) without naming the vendor, product, or issue. Upon coordinated publication, the full advisory and preimage are published under `advisories/` and can be cryptographically verified against the Day-0 hash.

---

## Disclosure Contact

- **Email:** `hello@tinkeringdao.dev`
- **Reporter / Credit:** Vaisakhan Arackal Sanu — TinkeringDao Labs (`@TinkeringDao`)

---

## Repository Layout

```text
security-advisories/
├── README.md          # CVD policy and verification instructions
├── LEDGER.md          # Public Day-0 SHA-3-512 commitment ledger
├── ledger.json        # Machine-readable commitment ledger
├── advisories/        # Published advisories (TD-ADV-YYYY-NNN.md + .preimage.json)
├── templates/         # Standardized advisory template and JSON Schema
└── tools/             # Zero-dependency Python CLI (validate, commit-hash, verify, render)
```

---

## Verifying a Published Advisory

No third-party dependencies are required (Python 3.10+ standard library only):

```bash
# Validate an advisory preimage against verification and threat-model gates
python3 tools/td_cvd.py validate advisories/TD-ADV-2026-001.preimage.json

# Record an anonymized Day-0 SHA-3-512 commitment in ledger.json + LEDGER.md
python3 tools/td_cvd.py commit-hash private/TD-ADV-2026-001.preimage.json --ledger-dir .

# Verify a published preimage against the Day-0 SHA-3-512 commitment
python3 tools/td_cvd.py verify advisories/TD-ADV-2026-001.preimage.json --ledger-dir .

# Render one or more vendor-ready Markdown report bundles + consolidated email draft
python3 tools/td_cvd.py render private/TD-ADV-2026-001.preimage.json --out-dir dist/TD-ADV-2026-001

# Publish a verified advisory (freezes Day-0 preimage in advisories/ and appends post-commitment timeline to .md)
python3 tools/td_cvd.py publish private/TD-ADV-2026-001.preimage.json --ledger-dir . \
  --event "2026-12-15: Vendor acknowledged report"

# Audit repository ledger parity, published SHA-3-512 commitments, and 24-case anti-slop / OPSEC eval suite
./scripts/run_evals.sh
```
