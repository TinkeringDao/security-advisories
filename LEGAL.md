# Legal Notices, Good-Faith CVD Safe Harbor & Statutory Terms

`security-advisories` hosts **TinkeringDao Labs**' Coordinated Vulnerability Disclosure (`CVD`) policy, Day-0 `SHA-3-512` cryptographic commitment ledger, verification CLI (`tools/td_cvd.py`), and published security advisories under [`LICENSE`](LICENSE).

---

## 1. Authorized Research Scope & Good-Faith CVD Standard

All security research documented in this repository is conducted strictly in good faith (`ISO/IEC 29147:2018` and the **BSI Coordinated Vulnerability Disclosure Guideline**) and is restricted exclusively to:

1. **Isolated Local Open-Source Targets:** Open-source software packages executed locally inside isolated laboratory environments owned and operated by TinkeringDao Labs;
2. **Lawfully Owned First-Party Hardware (`§ 903 BGB`):** Physical embedded or consumer devices lawfully acquired and owned by TinkeringDao Labs, analyzed locally without accessing vendor cloud infrastructure, third-party networks, or other users' data; or
3. **Authorized VDP Targets:** Systems explicitly covered by an affected vendor's published Vulnerability Disclosure Policy (`VDP`) safe harbor (aligned with the US DOJ 2022 `18 U.S.C. § 1030` CFAA Good-Faith Security Research Policy and `37 C.F.R. § 201.40(b)` DMCA security-research exemption).

No unauthorized access to third-party production servers, multi-tenant cloud accounts, or personal data is ever performed.

## 2. Unconditional, Non-Commercial Disclosure (Zero Quid Pro Quo)

Private vulnerability reports are shared with affected vendors **free of charge and unconditionally**. Disclosure, remediation assistance, and coordinated timelines are never conditioned on bug bounties, consulting fees, non-disclosure agreements, sponsorships, or commercial partnerships. Repository funding links are intentionally disabled on `security-advisories`.

## 3. Clean-Room Analysis, Defensive Minimal Verification & Zero Proprietary Redistribution

- **Post-Remediation Publication Only:** Technical advisories are published only after coordinated vendor remediation, upstream patch availability, or mutually agreed CVD timelines. Day-0 ledger commitments record **only** an anonymized `SHA-3-512` hash (`LEDGER.md`) with zero vendor, product, or flaw identifiers.
- **Minimal Defensive Verification (`No Weaponization`):** Published reproduction steps are strictly minimal diagnostic checks necessary for administrators and developers to verify exposure and confirm patch efficacy — never automated attack tooling or weaponized exploit payloads.
- **No Proprietary Code or Keys:** Published advisories and JSON preimages contain strictly factual behavioral analysis, symbol/line locators, and `SHA-256` artifact digests. Zero proprietary OEM firmware binaries, extracted secret keys, or third-party confidential datasets are stored or redistributed (`EU Dir. 2009/24/EC` Arts. 1(2), 5(3), 6; `EU Dir. (EU) 2016/943` Arts. 3(1)(b), 5(b); `EU Cyber Resilience Act, Reg. (EU) 2024/2847` Recital 67 & Art. 14; `17 U.S.C. §§ 1201(f), 1201(j)`).

## 4. Advisory Identifiers (`TD-ADV-*` vs. `CVE-*`) & Nominative Attribution

- **`TD-ADV-YYYY-NNN` vs. `CVE` Identifiers:** TinkeringDao Labs is an independent research lab, not a MITRE `CVE` Numbering Authority (`CNA`). `TD-ADV-*` identifiers denote TinkeringDao Labs' internal advisory and Day-0 commitment records; official `CVE-*` or `GHSA-*` identifiers assigned by MITRE, GitHub, or vendor CNAs are cross-referenced upon assignment.
- **Nominative Identification:** Vendor, product, and package names are referenced solely for accurate technical identification of affected software/firmware versions (`Art. 14(1)(c) Reg. (EU) 2017/1001 — EUTMR`; `15 U.S.C. § 1115(b)(4)`). TinkeringDao Labs is independent of and unaffiliated with any referenced third-party vendor.
- **Baseline Terms:** Account-wide statutory terms in [`TinkeringDao/.github/LEGAL.md`](https://github.com/TinkeringDao/.github/blob/main/LEGAL.md) apply supplementally where consistent with this CVD policy.

---

## Addendum: German Statutory References

For users, vendors, and rights-holders under German law (`Deutsches Recht`), the following mandatory statutory provisions apply:

- **Defensive Dual-Use Intent (`§§ 202a–202c, 303a, 303b StGB`; *BVerfG, Beschl. v. 18.05.2009 — 2 BvR 2233/07*):** In accordance with the German Federal Constitutional Court's restrictive construction of `§ 202c StGB`, minimal verification steps in published advisories are authored and published solely for defensive vulnerability verification, patch validation, and IT-security hardening on systems owned or authorized by the operator (*eigene Daten*, `§ 303a StGB`), never to facilitate unauthorized access (*Zugangssicherungsüberwindung*) or service disruption.
- **Program Observation, Interoperability & Trade-Secret Safe Harbor (`§§ 69d Abs. 2–3, 69e, 69g Abs. 2 UrhG`; `§ 3 Abs. 1 Nr. 2` & `§ 5 Nr. 2 GeschGehG`):** Analysis of lawfully acquired hardware and software is conducted within the statutory bounds of `§§ 69d, 69e UrhG` and Section 3(1) No. 2 of the German Trade Secrets Act (*Geschäftsgeheimnisgesetz*). Coordinated public-interest vulnerability advisories serve general IT security protection within the framework of `§ 5 Nr. 2 GeschGehG` and BSI CVD guidance.
- **Nominative Identification & Verifiable Technical Facts (`§ 23 Abs. 1 Nr. 3 MarkenG`; `Art. 5 Abs. 1 & 3 GG`; `§ 193 StGB`):** Advisories state strictly verifiable, cryptographically anchored technical observations (*Tatsachenbehauptungen*) grounded in reproducible test artifacts for legitimate public-safety and engineering information interests.
- **Gratuitous Provision & Liability Standard (`§§ 521, 523, 524, 599, 600 BGB`):** All tooling, schemas, and advisory documentation are provided gratuitously (*unentgeltlich*) `AS IS` under [`LICENSE`](LICENSE); statutory liability is limited to intent (*Vorsatz*) and gross negligence (*grobe Fahrlässigkeit*). Users executing any verification steps remain solely responsible for testing exclusively inside their own authorized, isolated environments.
