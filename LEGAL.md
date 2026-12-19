# Legal Notices, Good-Faith CVD Safe Harbor & Statutory Terms

`security-advisories` hosts **TinkeringDao Labs**' Coordinated Vulnerability Disclosure (`CVD`) policy, Day-0 `SHA-3-512` cryptographic commitment ledger, verification CLI (`tools/td_cvd.py`), and published security advisories under [`LICENSE`](LICENSE).

---

## 1. Authorized Research Scope & Good-Faith CVD Standard

All security research documented in this repository is conducted in good faith (`ISO/IEC 29147:2018`, the **BSI Coordinated Vulnerability Disclosure Guideline**, `Regulation (EU) 2024/2847` Recitals 75–76, Art. 13(6) & Annex I Part II point (5), and `Article 12(1)–(2) Directive (EU) 2022/2555 — NIS 2`) and is restricted exclusively to:

1. **Open-Source Targets Under License Permission (`§ 69c UrhG`):** Open-source software packages analyzed under their applicable open-source licenses inside isolated local laboratory environments operated by TinkeringDao Labs;
2. **Lawfully Owned First-Party Hardware & Black-Box Observation (`§ 903 BGB`, `§ 69d Abs. 3 UrhG`, `§ 3 Abs. 1 Nr. 1–2 GeschGehG`):** Physical devices lawfully acquired and owned by TinkeringDao Labs (where subject to no contractual restriction on acquiring trade secrets), examined locally via external runtime/bus observation during authorized use without accessing vendor cloud infrastructure, third-party networks, or other users' data; or
3. **Authorized VDP Targets (`§ 3 Abs. 2 GeschGehG`):** Systems explicitly covered by an affected vendor's published Vulnerability Disclosure Policy (`VDP`) safe harbor (aligned with the US DOJ 2022 `18 U.S.C. § 1030` CFAA Good-Faith Security Research Policy, `17 U.S.C. § 1201(j)`, and `37 C.F.R. § 201.40(b)(18)` for good-faith security-research acts under `17 U.S.C. § 1201(a)(1)(A)` in controlled environments avoiding harm; this repository distributes zero circumvention tools within the meaning of `17 U.S.C. § 1201(a)(2)`).

No unauthorized access to third-party production servers, multi-tenant cloud accounts, or personal data is ever performed, and proprietary closed-source binaries are not decompiled under `§ 69e UrhG` for public third-party vulnerability disclosure.

## 2. Gratuitous & Unconditional Disclosure (Zero Quid Pro Quo)

All vulnerability reports and repository artifacts in `security-advisories` are provided **gratuitously (*unentgeltlich*) and unconditionally**. Private vendor notification, remediation verification, and coordinated timelines are never conditioned on bug bounties, consulting fees, non-disclosure agreements, sponsorships, or commercial contracts. Repository sponsorship links are disabled on `security-advisories`.

## 3. Post-Remediation Publication, Minimal Defensive Verification & Zero Trade-Secret Disclosure

- **Post-Remediation Publication Only:** Technical advisories are published only after coordinated vendor remediation, upstream patch availability, or mutually agreed CVD timelines. Day-0 ledger commitments record **only** an anonymized `SHA-3-512` hash (`LEDGER.md`) with zero vendor, product, or flaw identifiers.
- **Minimal Defensive Verification (`No Weaponization`):** Published reproduction steps are strictly minimal diagnostic checks necessary for administrators and developers to verify exposure and confirm patch efficacy — never automated attack tooling or weaponized exploit payloads.
- **Zero Proprietary Code, Keys, or Trade Secrets:** Published advisories and JSON preimages contain strictly external behavioral observations, version/file locators, and `SHA-256` artifact digests (`§ 69a Abs. 2 UrhG`; `Art. 1(2) & Art. 5(3) Directive 2009/24/EC`; `Art. 3(1)(a)–(b) Directive (EU) 2016/943`). Zero proprietary OEM firmware binaries, extracted cryptographic keys, vendor trade secrets, or personal data are stored or redistributed.

## 4. Advisory Identifiers (`TD-ADV-*` vs. `CVE-*`) & Nominative Attribution

- **`TD-ADV-YYYY-NNN` vs. `CVE` Identifiers:** TinkeringDao Labs is an independent research lab, not a MITRE `CVE` Numbering Authority (`CNA`). `TD-ADV-*` identifiers denote TinkeringDao Labs' internal advisory and Day-0 commitment records; official `CVE-*` or `GHSA-*` identifiers assigned by MITRE, GitHub, or vendor CNAs are cross-referenced upon assignment.
- **Nominative Identification:** Vendor, product, and package names are referenced solely for accurate technical identification of affected software/firmware versions (`Art. 14(1)(c) Reg. (EU) 2017/1001 — EUTMR`; `15 U.S.C. § 1115(b)(4)`). TinkeringDao Labs is independent of and unaffiliated with any referenced third-party vendor.

---

## Addendum: German Statutory References

For users, vendors, and rights-holders under German law (`Deutsches Recht`), the following mandatory statutory provisions apply:

- **Defensive Dual-Use Intent (`§§ 202a–202c, 303a, 303b StGB`; *BVerfG, Beschl. v. 18.05.2009 — 2 BvR 2233/07*):** In accordance with the German Federal Constitutional Court's restrictive construction of `§ 202c StGB`, minimal verification steps in published advisories are authored and published solely for defensive vulnerability verification, patch validation, and IT-security hardening on systems owned or authorized by the operator (*eigene Daten*, `§ 303a StGB`), never to facilitate unauthorized access (*Zugangssicherungsüberwindung*) or service disruption.
- **Program Observation & Lawful Product Testing (`§§ 69a Abs. 2, 69c, 69d Abs. 3, 69g Abs. 2 UrhG`; `§ 3 Abs. 1 Nr. 1–2` & `§ 3 Abs. 2 GeschGehG`):** Analysis is restricted to licensed open-source software, vendor-VDP-authorized targets (`§ 3 Abs. 2 GeschGehG`), and lawful observation/testing of publicly available or lawfully possessed products (`§ 69d Abs. 3 UrhG`, `§ 3 Abs. 1 Nr. 2 GeschGehG`) without disclosing protected vendor trade secrets (reserving `§ 5 Nr. 1–2 GeschGehG` strictly where its statutory prerequisites apply).
- **Nominative Identification & Verifiable Technical Facts (`§ 23 Abs. 1 Nr. 3 MarkenG`; `Art. 5 Abs. 1 & 3 GG`; `§ 193 StGB`):** Advisories state strictly verifiable, cryptographically anchored technical observations (*Tatsachenbehauptungen*) grounded in reproducible test artifacts for legitimate IT-security and engineering information interests.
- **Gratuitous Repository Supply & Liability Standard (`§§ 521, 523, 524, 599, 600 BGB`):** All tooling, schemas, and advisory documentation in this repository are supplied gratuitously (*unentgeltlich*) `AS IS` under [`LICENSE`](LICENSE); statutory liability for gratuitous supply is limited to intent (*Vorsatz*) and gross negligence (*grobe Fahrlässigkeit*). Users executing any verification steps remain solely responsible for testing exclusively inside their own authorized, isolated environments.
