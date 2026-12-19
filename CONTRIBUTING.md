# Contributing & External Submissions Policy

`security-advisories` is a **first-party Coordinated Vulnerability Disclosure (CVD) archive and cryptographic commitment ledger** operated solely by **TinkeringDao Labs**. Unlike general open-source software repositories, this repository **does not accept external vulnerability submissions or guest advisories**.

## 1. No Third-Party Vulnerability or Exploit Pull Requests

- **Do not** open Pull Requests, forks, or comments containing unpatched third-party vulnerabilities, proof-of-concept payloads, proprietary firmware excerpts, or uncoordinated disclosures.
- Any unsolicited Pull Request containing third-party vulnerability details will be closed immediately without review to protect affected end users.
- Independent researchers who discover vulnerabilities in third-party products should report them directly to the affected vendor's PSIRT, `BSI / CERT-Bund CVD` (`vulnerability@bsi.bund.de`), or an authorized `CVE` Numbering Authority (`CNA`).

## 2. Affected Vendor Coordination & Right of Reply

Vendors or maintainers referenced in a `TD-ADV-*` advisory or Day-0 commitment who wish to:

- coordinate remediation timelines or request patch verification,
- share official release links or `CNA`-assigned `CVE-*` / `GHSA-*` identifiers for cross-referencing, or
- submit an official vendor statement or factual erratum on a published `TD-ADV-*` record

should contact **`hello@tinkeringdao.dev`** or use **[GitHub Private Vulnerability Reporting](https://github.com/TinkeringDao/security-advisories/security/advisories/new)** (`Security -> Report a vulnerability`). Verified post-disclosure updates and vendor statements are appended promptly to the advisory's `Post-Commitment Timeline` while preserving the immutable Day-0 `SHA-3-512` preimage for auditability.

## 3. Verification Tooling Fixes Only (`tools/td_cvd.py`)

External Pull Requests are restricted strictly to deterministic bug fixes in the `MIT`-licensed verification CLI (`tools/td_cvd.py`) or schema (`templates/advisory.schema.json`) and must:

1. contain **zero** real-world vendor, target, or personal data (`./scripts/run_evals.sh` and unit tests must pass),
2. comply with [`LEGAL.md`](LEGAL.md) and [`CODE_OF_CONDUCT.md`](https://github.com/TinkeringDao/.github/blob/main/CODE_OF_CONDUCT.md), and
3. carry a verified cryptographic commit signature (`git config commit.gpgsign true`).
