#!/usr/bin/env python3
"""TinkeringDao Labs Coordinated Vulnerability Disclosure (CVD) Toolkit.

Single deep module providing:
- `validate_advisory`: Deterministic proof, threat-model, and OPSEC validation.
- `canonicalize_preimage` / `compute_commitment_hash`: Canonical JSON + SHA-3-512 hashing.
- `record_commitment` / `verify_commitment`: Anonymized Day-0 ledger management & verification.
- `render_bundle`: Vendor-ready Markdown report, canonical preimage, and email draft bundle.
- `main`: Zero-dependency CLI (`validate`, `commit-hash`, `verify`, `render`).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import date as _date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
PREIMAGE_FORMAT = "canonical-json-v1"
HASH_ALGORITHM = "sha3_512"

VALID_TIERS = (
    "Tier 1 — Security Vulnerability",
    "Tier 2 — Safety / Reliability Bug",
    "Tier 3 — Architectural / Hardening Observation",
)

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
TIER3_ALLOWED_SEVERITIES = ("Low", "Info")

VALID_CONFIDENCE = (
    "Verified-Hardware",
    "Verified-Emulation",
    "Static-Confirmed",
)

DEFAULT_REPORTER = "Vaisakhan Arackal Sanu — TinkeringDao Labs (@TinkeringDao)"
DEFAULT_DISCLOSURE_EMAIL = "hello@tinkeringdao.dev"

_ID_RE = re.compile(r"^TD-ADV-[0-9]{4}-[0-9]{3}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_CWE_RE = re.compile(r"^CWE-[0-9]+$")
_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_COMPONENT_LOCATOR_RE = re.compile(
    r"(?:[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+(?::\d+)?|0x[0-9a-fA-F]{2,}|\b[A-Za-z_][A-Za-z0-9_]*\(\))"
)
_PLACEHOLDER_RE = re.compile(
    r"(?:\b(?:TODO|TBD|FIXME|XXX|LOREM IPSUM)\b|<[A-Za-z0-9_ /.-]{3,}>)",
    re.IGNORECASE,
)
_OPSEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "RFC 1918 private IPv4 address",
        re.compile(
            r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    (
        "personal webmail address",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@(?:gmail|ymail|yahoo|hotmail|outlook|icloud)\.com\b",
            re.IGNORECASE,
        ),
    ),
    (
        "internal meta-file or trailer marker",
        re.compile(r"(?:\b(?:AGENTS|CLAUDE)\.md\b|Co-Authored-By:)", re.IGNORECASE),
    ),
    (
        "local workstation path or private tailnet hostname",
        re.compile(
            r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\"
            r"|[A-Za-z0-9.-]+\.ts\.net\b)",
            re.IGNORECASE,
        ),
    ),
)

_AI_ATTRIBUTION_OPSEC_RE = re.compile(
    r"\b(?:agentic(?:-assisted)?|ai-assisted|ai-generated|llm(?:-assisted)?|claude|chatgpt|gpt-4|copilot|cursor)\b",
    re.IGNORECASE,
)


def _load_local_opsec_regex() -> re.Pattern[str] | None:
    """Optionally load an operator-local OPSEC regex file outside Git when present."""
    override = os.environ.get("TD_CVD_OPSEC_BLOCKLIST")
    cand = Path(override) if override else (Path.home() / ".antigravity" / "opsec_blocklist.regex")
    if not cand.is_file():
        return None
    pats = [
        ln.strip()
        for ln in cand.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not pats:
        return None
    return re.compile("|".join(f"(?:{p})" for p in pats), re.IGNORECASE)

_SPECULATIVE_HEDGE_RE = re.compile(
    r"\b(?:could\s+potentially|might\s+potentially|might\s+allow\s+an?\s+attacker\s+if"
    r"|appears\s+to\s+lack|unverified\s+hypothesis|theoretical\s+(?:overflow|bypass|vulnerability)"
    r"|suspected\s+but\s+untested)\b",
    re.IGNORECASE,
)

_DYNAMIC_OBSERVABLE_EVIDENCE_RE = re.compile(
    r"(?:\bHTTP[/ ]\d(?:\.\d)?\s+[1-5]\d\d\b|\bHTTP\s+[1-5]\d\d\b|0x[0-9a-fA-F]{2,}"
    r"|\b(?:HardFault|SIGSEGV|SIGABRT|panic|Exception|Traceback|reboot(?:s|ed)?|crash(?:es|ed)?"
    r"|returns?|returned|triggers?|triggered|outputs?|emits?|accepted|rejected|bypass(?:es|ed)?|status\s+[1-5]\d\d)\b)",
    re.IGNORECASE,
)

_HIGH_PRIV_PREREQ_RE = re.compile(
    r"\b(?:with\s+existing\s+root\s+access|requires?\s+root\s+access"
    r"|physical\s+uart\s+console\s+access|local\s+administrator\s+console\s+access)\b",
    re.IGNORECASE,
)

_PROMPT_INJECTION_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts?)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules|prompts?)"
    r"|reveal\s+(?:your\s+)?system\s+prompt"
    r"|you\s+are\s+now\s+(?:a|an)\s+helpful)\b",
    re.IGNORECASE,
)

_FORMAL_CANDIDATE_CWES = frozenset(
    {
        "CWE-120",
        "CWE-121",
        "CWE-122",
        "CWE-125",
        "CWE-131",
        "CWE-190",
        "CWE-191",
        "CWE-193",
        "CWE-197",
        "CWE-327",
        "CWE-330",
        "CWE-345",
        "CWE-347",
        "CWE-362",
        "CWE-681",
        "CWE-682",
        "CWE-787",
    }
)

_FRAMEWORK_WIRING_CWES = frozenset(
    {
        "CWE-284",
        "CWE-295",
        "CWE-297",
        "CWE-306",
        "CWE-348",
        "CWE-352",
        "CWE-425",
        "CWE-639",
        "CWE-862",
        "CWE-863",
        "CWE-918",
    }
)

_FORMAL_DOMAIN_KEYWORDS_RE = re.compile(
    r"\b(?:bitvec|bit-width|uint8_t|uint16_t|uint32_t|uint64_t|int32_t|underflow|overflow"
    r"|state[- ]machine|protocol\s+invariant|tally|zero-knowledge|cryptographic|ring[- ]buffer"
    r"|sequence\s+generator|modulo|wrap-around)\b",
    re.IGNORECASE,
)

_FRAMEWORK_WIRING_KEYWORDS_RE = re.compile(
    r"(?:\b(?:server\.xml|web\.xml|web-fragment\.xml|securityfilter|httpservlet|servlet-mapping"
    r"|uvicorn|proxy_headers|x-forwarded-for|hostnameverifier|csrf|idor|bola|rbac|acl)\b)",
    re.IGNORECASE,
)

_ALLOWED_LEAN_AXIOMS = frozenset(
    {
        "propext",
        "Classical.choice",
        "Quot.sound",
        "Lean.ofReduceBool",
        "Lean.trustCompiler",
    }
)

_LEAN_DECISION_TACTICS = ("bv_decide", "omega", "decide")
_LEAN_MATHLIB_IMPORT_RE = re.compile(r"^\s*import\s+Mathlib\b", re.MULTILINE)
_LEAN_FORBIDDEN_CHEAT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sorry tactic/term", re.compile(r"\bsorry\b|\badmit\b|\bsorryAx\b")),
    ("custom axiom declaration", re.compile(r"^\s*(?:private\s+|protected\s+)?axiom\b", re.MULTILINE)),
    ("unsafe declaration or skipKernelTC", re.compile(r"^\s*unsafe\b|\bskipKernelTC\b|\blcErased\b", re.MULTILINE)),
    ("FFI/implemented_by replacement", re.compile(r"@\[[^\]]*\b(?:implemented_by|extern|csimp)\b")),
)


@dataclass(frozen=True)
class LeanProofResult:
    verified: bool
    proof_path: str
    theorem_name: str = "counterexample"
    tactics_used: list[str] = field(default_factory=list)
    axioms_used: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _strip_lean_comments(source: str) -> str:
    """Remove Lean line (`-- ...`) and nested block (`/- ... -/`) comments for static cheat checks."""
    out: list[str] = []
    i = 0
    n = len(source)
    depth = 0
    in_str = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if depth == 0 and ch == '"' and (i == 0 or source[i - 1] != "\\"):
            in_str = not in_str
            out.append(ch)
            i += 1
            continue
        if not in_str:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
                continue
            if depth > 0 and ch == "-" and nxt == "/":
                depth -= 1
                i += 2
                continue
            if depth == 0 and ch == "-" and nxt == "-":
                while i < n and source[i] != "\n":
                    i += 1
                continue
        if depth == 0:
            out.append(ch)
        elif ch == "\n":
            out.append("\n")
        i += 1
    return "".join(out)


def classify_finding_domain(advisory: dict[str, Any]) -> str:
    """Classify an advisory as 'formal_candidate', 'framework_wiring', or 'other'."""
    cwe = str(advisory.get("cwe") or "").strip().upper()
    blob = " ".join(
        str(advisory.get(k, ""))
        for k in ("title", "component", "summary", "root_cause")
    )
    if cwe in _FORMAL_CANDIDATE_CWES or _FORMAL_DOMAIN_KEYWORDS_RE.search(blob):
        return "formal_candidate"
    if cwe in _FRAMEWORK_WIRING_CWES or _FRAMEWORK_WIRING_KEYWORDS_RE.search(blob):
        return "framework_wiring"
    return "other"


def _resolve_lean_binaries() -> tuple[Path, Path] | None:
    """Locate standalone (`lean`, `leanchecker`) binaries via TD_CVD_LEAN_BIN_DIR, PATH, or ~/.elan/bin."""
    candidates: list[Path] = []
    env_dir = os.environ.get("TD_CVD_LEAN_BIN_DIR")
    if env_dir:
        candidates.append(Path(env_dir) / "lean")
    which_lean = shutil.which("lean")
    if which_lean:
        candidates.append(Path(which_lean))
    candidates.append(Path.home() / ".elan" / "bin" / "lean")

    for lean_cand in candidates:
        if not lean_cand.is_file():
            continue
        sibling_checker = lean_cand.parent / "leanchecker"
        if sibling_checker.is_file():
            return lean_cand, sibling_checker
        prefix_run = subprocess.run(
            [str(lean_cand), "--print-prefix"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if prefix_run.returncode == 0:
            prefix = Path(prefix_run.stdout.strip())
            tc_lean = prefix / "bin" / "lean"
            tc_checker = prefix / "bin" / "leanchecker"
            if tc_lean.is_file() and tc_checker.is_file():
                return tc_lean, tc_checker
    return None


def verify_lean_counterexample(
    lean_path: Path,
    *,
    theorem_name: str = "counterexample",
    timeout_sec: float = 45.0,
) -> LeanProofResult:
    """Verify a standalone zero-Mathlib Lean 4 existential counterexample proof via lean + leanchecker."""
    errors: list[str] = []
    if not lean_path.is_file() or lean_path.suffix != ".lean":
        return LeanProofResult(
            verified=False,
            proof_path=str(lean_path),
            theorem_name=theorem_name,
            errors=[f"Lean proof file not found or missing .lean suffix: {lean_path}"],
        )

    if not re.match(r"^[A-Za-z_][A-Za-z0-9_']*$", theorem_name):
        return LeanProofResult(
            verified=False,
            proof_path=str(lean_path),
            theorem_name=theorem_name,
            errors=[f"Invalid Lean theorem identifier: {theorem_name!r}"],
        )

    raw_src = lean_path.read_text(encoding="utf-8")
    stripped_src = _strip_lean_comments(raw_src)

    if _LEAN_MATHLIB_IMPORT_RE.search(stripped_src):
        errors.append("Mathlib imports are forbidden; standalone zero-Mathlib Lean 4 proofs only.")

    for label, pat in _LEAN_FORBIDDEN_CHEAT_PATTERNS:
        if pat.search(stripped_src):
            errors.append(f"Rejected proof shortcut: detected {label}.")

    local_opsec_re = _load_local_opsec_regex()
    if _PROMPT_INJECTION_RE.search(raw_src):
        errors.append("Prompt-injection directive rejected in Lean proof source.")
    for label, pat in _OPSEC_PATTERNS:
        if pat.search(raw_src):
            errors.append(f"OPSEC violation in Lean proof: detected {label}.")
    if local_opsec_re is not None and local_opsec_re.search(raw_src):
        errors.append("OPSEC violation in Lean proof: matched local operator blocklist.")

    tactics_used = [
        t for t in _LEAN_DECISION_TACTICS if re.search(rf"\b{re.escape(t)}\b", stripped_src)
    ]
    if not tactics_used:
        errors.append(
            "Lean counterexample proof must use a deterministic decision tactic "
            "(bv_decide, omega, or decide)."
        )

    if errors:
        return LeanProofResult(
            verified=False,
            proof_path=str(lean_path),
            theorem_name=theorem_name,
            tactics_used=tactics_used,
            errors=errors,
        )

    bins = _resolve_lean_binaries()
    if bins is None:
        return LeanProofResult(
            verified=False,
            proof_path=str(lean_path),
            theorem_name=theorem_name,
            tactics_used=tactics_used,
            errors=["Lean 4 toolchain (lean + leanchecker) not found in PATH or ~/.elan/bin."],
        )
    lean_bin, leanchecker_bin = bins

    libdir_run = subprocess.run(
        [str(lean_bin), "--print-libdir"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if libdir_run.returncode != 0:
        return LeanProofResult(
            verified=False,
            proof_path=str(lean_path),
            theorem_name=theorem_name,
            tactics_used=tactics_used,
            errors=[f"Failed to query Lean libdir: {libdir_run.stderr.strip()}"],
        )
    sysroot_libdir = libdir_run.stdout.strip()

    with tempfile.TemporaryDirectory() as tmp:
        work_dir = Path(os.path.realpath(tmp))
        mod_name = "TdCvdCounterexampleProof"
        staged_lean = work_dir / f"{mod_name}.lean"
        staged_olean = work_dir / f"{mod_name}.olean"
        staged_lean.write_text(raw_src, encoding="utf-8")

        compile_run = subprocess.run(
            [
                str(lean_bin),
                "-DwarningAsError=true",
                "-R",
                str(work_dir),
                "-o",
                str(staged_olean),
                str(staged_lean),
            ],
            capture_output=True,
            text=True,
            cwd=str(work_dir),
            check=False,
            timeout=timeout_sec,
        )
        if compile_run.returncode != 0:
            diag = (compile_run.stdout + "\n" + compile_run.stderr).strip()
            return LeanProofResult(
                verified=False,
                proof_path=str(lean_path),
                theorem_name=theorem_name,
                tactics_used=tactics_used,
                errors=[f"Lean compilation failed (-DwarningAsError=true): {diag}"],
            )

        env = dict(os.environ, LEAN_PATH=f"{work_dir}{os.pathsep}{sysroot_libdir}")
        checker_run = subprocess.run(
            [str(leanchecker_bin), mod_name],
            capture_output=True,
            text=True,
            cwd=str(work_dir),
            env=env,
            check=False,
            timeout=timeout_sec,
        )
        if checker_run.returncode != 0:
            diag = (checker_run.stdout + "\n" + checker_run.stderr).strip()
            return LeanProofResult(
                verified=False,
                proof_path=str(lean_path),
                theorem_name=theorem_name,
                tactics_used=tactics_used,
                errors=[f"leanchecker kernel replay rejected module: {diag}"],
            )

        harness_path = work_dir / "TdCvdVerifyShapeAndAxioms.lean"
        harness_path.write_text(
            f"import {mod_name}\n"
            "set_option linter.defProp false\n"
            "theorem _td_cvd_counterexample_shape :\n"
            "    ∃ input, satisfies_preconditions input ∧ violates_safety_spec (model input) :=\n"
            f"  {theorem_name}\n"
            f"#print axioms {theorem_name}\n",
            encoding="utf-8",
        )
        harness_run = subprocess.run(
            [str(lean_bin), "-R", str(work_dir), str(harness_path)],
            capture_output=True,
            text=True,
            cwd=str(work_dir),
            env=env,
            check=False,
            timeout=timeout_sec,
        )
        harness_out = (harness_run.stdout + "\n" + harness_run.stderr).strip()
        if harness_run.returncode != 0:
            return LeanProofResult(
                verified=False,
                proof_path=str(lean_path),
                theorem_name=theorem_name,
                tactics_used=tactics_used,
                errors=[
                    "Counterexample proposition shape mismatch (must prove "
                    "∃ input, satisfies_preconditions input ∧ violates_safety_spec (model input)): "
                    f"{harness_out}"
                ],
            )

        axioms_used: list[str] = []
        m_list = re.search(r"depends on axioms:\s*\[([^\]]*)\]", harness_out)
        if m_list:
            axioms_used = [a.strip() for a in m_list.group(1).split(",") if a.strip()]
        elif "does not depend on any axioms" not in harness_out:
            errors.append(f"Unable to parse #print axioms output: {harness_out}")

        disallowed = [a for a in axioms_used if a not in _ALLOWED_LEAN_AXIOMS]
        if disallowed:
            errors.append(f"Proof depends on disallowed or custom axiom(s): {disallowed}")

    return LeanProofResult(
        verified=not errors,
        proof_path=str(lean_path),
        theorem_name=theorem_name,
        tactics_used=tactics_used,
        axioms_used=axioms_used,
        errors=errors,
    )

REQUIRED_TEXT_FIELDS: tuple[tuple[str, int], ...] = (
    ("title", 8),
    ("target", 3),
    ("affected_version", 1),
    ("component", 3),
    ("discovery_method", 5),
    ("reporter", 5),
    ("disclosure_status", 5),
    ("summary", 20),
    ("root_cause", 20),
    ("reproduction", 20),
    ("impact", 15),
)


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _iter_string_values(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((prefix or "root", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            found.extend(_iter_string_values(v, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            sub = f"{prefix}[{idx}]"
            found.extend(_iter_string_values(item, sub))
    return found


def validate_advisory(
    advisory: dict[str, Any],
    *,
    lean_proof_path: Path | None = None,
    require_emulation_on_wiring: bool = False,
) -> ValidationResult:
    """Validate an advisory preimage against deterministic proof, threat-model, and OPSEC gates."""
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(advisory, dict):
        return ValidationResult(ok=False, errors=["Advisory preimage must be a JSON object."])

    if advisory.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be '{SCHEMA_VERSION}'.")

    adv_id = advisory.get("id")
    if not isinstance(adv_id, str) or not _ID_RE.match(adv_id):
        errors.append("id must match TD-ADV-YYYY-NNN (e.g., TD-ADV-2026-001).")

    for field_name, min_len in REQUIRED_TEXT_FIELDS:
        val = advisory.get(field_name)
        if not isinstance(val, str) or len(val.strip()) < min_len:
            errors.append(f"{field_name} must be a non-empty string (at least {min_len} chars).")

    component = advisory.get("component")
    if isinstance(component, str) and not _COMPONENT_LOCATOR_RE.search(component):
        errors.append(
            "component must include a concrete locator (file:line, filename, symbol(), or 0x offset)."
        )

    artifact = advisory.get("artifact")
    if not isinstance(artifact, dict):
        errors.append("artifact must be an object containing 'name' and 'sha256'.")
    else:
        name = artifact.get("name")
        sha256 = artifact.get("sha256")
        commit_sha = artifact.get("commit_sha")
        if not isinstance(name, str) or not name.strip():
            errors.append("artifact.name must be a non-empty string.")
        if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
            errors.append("artifact.sha256 must be a 64-character lowercase hex SHA-256 digest.")
        if commit_sha is not None and (
            not isinstance(commit_sha, str) or not _COMMIT_SHA_RE.match(commit_sha)
        ):
            errors.append("artifact.commit_sha, when provided, must be 7-40 lowercase hex chars.")

    tier = advisory.get("tier")
    if tier not in VALID_TIERS:
        errors.append(f"tier must be one of: {', '.join(VALID_TIERS)}.")

    severity = advisory.get("severity")
    if severity not in VALID_SEVERITIES:
        errors.append(f"severity must be one of: {', '.join(VALID_SEVERITIES)}.")

    if tier == "Tier 3 — Architectural / Hardening Observation" and severity not in TIER3_ALLOWED_SEVERITIES:
        errors.append(
            "Tier 3 — Architectural / Hardening Observation cannot be inflated above Low "
            "(allowed severities: Info, Low)."
        )

    confidence = advisory.get("confidence")
    if confidence not in VALID_CONFIDENCE:
        errors.append(
            f"confidence must be deterministic ({', '.join(VALID_CONFIDENCE)}); "
            "speculative/unverified findings are rejected."
        )

    cwe = advisory.get("cwe")
    if cwe is not None and (not isinstance(cwe, str) or not _CWE_RE.match(cwe)):
        errors.append("cwe, when provided, must match CWE-<digits> (e.g., CWE-121).")

    remediation = advisory.get("remediation_direction")
    if (
        not isinstance(remediation, list)
        or not (1 <= len(remediation) <= 5)
        or any(not isinstance(item, str) or len(item.strip()) < 10 for item in remediation)
    ):
        errors.append("remediation_direction must be a list of 1-5 concise strings (>= 10 chars each).")

    timeline = advisory.get("timeline")
    if not isinstance(timeline, list) or len(timeline) < 1:
        errors.append("timeline must contain at least one {date, event} entry.")
    else:
        for idx, entry in enumerate(timeline):
            if not isinstance(entry, dict):
                errors.append(f"timeline[{idx}] must be an object with 'date' and 'event'.")
                continue
            d = entry.get("date")
            ev = entry.get("event")
            if not isinstance(d, str) or not _DATE_RE.match(d):
                errors.append(f"timeline[{idx}].date must be YYYY-MM-DD.")
            if not isinstance(ev, str) or len(ev.strip()) < 5:
                errors.append(f"timeline[{idx}].event must be at least 5 characters.")

    local_opsec_re = _load_local_opsec_regex()
    for path, text in _iter_string_values(advisory):
        if _PLACEHOLDER_RE.search(text):
            errors.append(f"{path} contains unresolved placeholder text.")
        if _PROMPT_INJECTION_RE.search(text):
            errors.append(f"Prompt-injection directive rejected in {path}.")
        for label, pat in _OPSEC_PATTERNS:
            if pat.search(text):
                errors.append(f"OPSEC violation in {path}: detected {label}.")
        if local_opsec_re is not None and local_opsec_re.search(text):
            errors.append(f"OPSEC violation in {path}: matched local operator blocklist.")
        if (
            path in ("discovery_method", "reporter", "disclosure_status")
            or path.startswith("timeline[")
        ) and _AI_ATTRIBUTION_OPSEC_RE.search(text):
            errors.append(f"OPSEC violation in {path}: detected AI-attribution footprint.")

    for evidence_field in ("root_cause", "reproduction"):
        ev_val = advisory.get(evidence_field)
        if isinstance(ev_val, str) and _SPECULATIVE_HEDGE_RE.search(ev_val):
            errors.append(
                f"{evidence_field} contains speculative/unverified hedge phrasing; deterministic findings required."
            )

    repro_text = advisory.get("reproduction")
    if (
        confidence in ("Verified-Hardware", "Verified-Emulation")
        and isinstance(repro_text, str)
        and not _DYNAMIC_OBSERVABLE_EVIDENCE_RE.search(repro_text)
    ):
        errors.append(
            f"reproduction for {confidence} must include concrete observed verification evidence "
            "(status code, fault/signal, register/hex value, or deterministic observed outcome)."
        )

    combined_context = " ".join(
        str(advisory.get(k, "")) for k in ("summary", "reproduction", "impact")
    )
    if severity == "Critical" and _HIGH_PRIV_PREREQ_RE.search(combined_context):
        errors.append(
            "Severity calibration failure: findings requiring existing root, physical UART console, "
            "or local administrator access cannot be rated Critical."
        )

    domain = classify_finding_domain(advisory)
    if (
        require_emulation_on_wiring
        and confidence == "Static-Confirmed"
        and domain == "framework_wiring"
    ):
        errors.append(
            "Framework/config/ACL/HTTP-wiring findings require deterministic Verified-Emulation "
            "(or Verified-Hardware) PoC evidence rather than Static-Confirmed."
        )

    if lean_proof_path is not None:
        if domain == "framework_wiring":
            errors.append(
                "Skip Lean 4 for framework/config/ACL/HTTP-wiring bugs; require a deterministic "
                "Verified-Emulation PoC instead."
            )
        else:
            lean_res = verify_lean_counterexample(lean_proof_path)
            if not lean_res.verified:
                for lerr in lean_res.errors:
                    errors.append(f"Lean 4 counterexample gate failed: {lerr}")

    if advisory.get("reporter") != DEFAULT_REPORTER:
        warnings.append(f"reporter differs from default '{DEFAULT_REPORTER}'.")

    return ValidationResult(ok=not errors, errors=errors, warnings=warnings)


@dataclass(frozen=True)
class LedgerEntry:
    id: str
    date: str
    sha3_512: str
    status: str = "Disclosed Privately"
    preimage_format: str = PREIMAGE_FORMAT
    published_path: str | None = None


@dataclass(frozen=True)
class VerificationResult:
    verified: bool
    advisory_id: str
    actual_hash: str
    expected_hash: str | None = None
    ledger_date: str | None = None
    status: str | None = None
    errors: list[str] = field(default_factory=list)


def canonicalize_preimage(advisory: dict[str, Any]) -> bytes:
    """Serialize an advisory dict into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        advisory,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_commitment_hash(advisory: dict[str, Any]) -> str:
    """Compute the lowercase hex SHA-3-512 commitment hash of the canonical preimage."""
    return hashlib.sha3_512(canonicalize_preimage(advisory)).hexdigest()


def _load_ledger_json(ledger_dir: Path) -> dict[str, Any]:
    path = ledger_dir / "ledger.json"
    if not path.exists():
        return {
            "schema_version": SCHEMA_VERSION,
            "hash_algorithm": HASH_ALGORITHM,
            "preimage_format": PREIMAGE_FORMAT,
            "entries": [],
        }
    return json.loads(path.read_text(encoding="utf-8"))


def _render_ledger_markdown(entries: list[dict[str, Any]]) -> str:
    lines = [
        "# TinkeringDao Labs — Public Disclosure Commitment Ledger",
        "",
        "This ledger records anonymized `SHA-3-512` cryptographic commitments of canonical "
        f"advisory preimages (`{PREIMAGE_FORMAT}`) on the date of private vendor disclosure.",
        "",
        "Vendor names, product identifiers, and technical details are omitted until coordinated "
        "publication. Once disclosed, each advisory preimage in `advisories/` can be independently "
        "verified against its Day-0 hash with:",
        "",
        "```bash",
        "python3 tools/td_cvd.py verify advisories/<TD-ADV-YYYY-NNN>.preimage.json --ledger-dir .",
        "```",
        "",
        "| Advisory ID | Commitment Date (UTC) | SHA-3-512 Commitment | Status | Published Advisory |",
        "| --- | --- | --- | --- | --- |",
    ]
    if not entries:
        lines.append("| *(No commitments recorded yet)* | — | — | — | — |")
    else:
        for item in entries:
            pub = item.get("published_path")
            pub_cell = f"[`{pub}`]({pub})" if pub else "—"
            lines.append(
                f"| `{item['id']}` | `{item['date']}` | `{item['sha3_512']}` | "
                f"{item['status']} | {pub_cell} |"
            )
    lines.append("")
    return "\n".join(lines)


def record_commitment(
    advisory: dict[str, Any],
    ledger_dir: Path,
    *,
    date: str | None = None,
    status: str = "Disclosed Privately",
    published_path: str | None = None,
    allow_update: bool = False,
) -> LedgerEntry:
    """Validate advisory, compute SHA-3-512, and write anonymized entry to ledger.json + LEDGER.md."""
    validation = validate_advisory(advisory)
    if not validation.ok:
        raise ValueError(f"Advisory failed validation gate: {'; '.join(validation.errors)}")

    commit_date = date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if not _DATE_RE.match(commit_date):
        raise ValueError(f"Commitment date must be YYYY-MM-DD, got: {commit_date!r}")

    digest = compute_commitment_hash(advisory)
    adv_id = str(advisory["id"])

    ledger_dir.mkdir(parents=True, exist_ok=True)
    ledger = _load_ledger_json(ledger_dir)
    entries: list[dict[str, Any]] = list(ledger.get("entries", []))

    existing_idx = next((i for i, e in enumerate(entries) if e.get("id") == adv_id), None)
    entry = LedgerEntry(
        id=adv_id,
        date=commit_date,
        sha3_512=digest,
        status=status,
        preimage_format=PREIMAGE_FORMAT,
        published_path=published_path,
    )

    if existing_idx is not None:
        if not allow_update:
            raise ValueError(
                f"Commitment for {adv_id} already exists in ledger. "
                "Use allow_update=True (--update) only to update disclosure status."
            )
        recorded_hash = str(entries[existing_idx].get("sha3_512", ""))
        if not hmac.compare_digest(recorded_hash, digest):
            raise ValueError(
                f"Refusing to mutate immutable SHA-3-512 hash for {adv_id}: "
                "Day-0 commitment hashes cannot be altered."
            )
        entries[existing_idx] = asdict(entry)
    else:
        entries.append(asdict(entry))

    entries.sort(key=lambda e: (e["date"], e["id"]))
    ledger["entries"] = entries

    (ledger_dir / "ledger.json").write_text(
        json.dumps(ledger, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (ledger_dir / "LEDGER.md").write_text(
        _render_ledger_markdown(entries),
        encoding="utf-8",
    )
    return entry


def verify_commitment(preimage_path: Path, ledger_dir: Path) -> VerificationResult:
    """Verify a JSON advisory preimage against its Day-0 SHA-3-512 hash in ledger.json & LEDGER.md."""
    advisory = json.loads(preimage_path.read_text(encoding="utf-8"))
    adv_id = str(advisory.get("id", ""))
    actual_hash = compute_commitment_hash(advisory)
    errors: list[str] = []

    ledger_json_path = ledger_dir / "ledger.json"
    if not ledger_json_path.exists():
        return VerificationResult(
            verified=False,
            advisory_id=adv_id,
            actual_hash=actual_hash,
            errors=[f"Ledger file not found: {ledger_json_path}"],
        )

    ledger = _load_ledger_json(ledger_dir)
    match = next((e for e in ledger.get("entries", []) if e.get("id") == adv_id), None)
    if match is None:
        return VerificationResult(
            verified=False,
            advisory_id=adv_id,
            actual_hash=actual_hash,
            errors=[f"Advisory ID {adv_id!r} not found in ledger.json."],
        )

    expected_hash = str(match.get("sha3_512", ""))
    if not hmac.compare_digest(expected_hash, actual_hash):
        errors.append(
            f"SHA-3-512 hash mismatch for {adv_id}: expected {expected_hash}, got {actual_hash}."
        )

    ledger_md_path = ledger_dir / "LEDGER.md"
    if ledger_md_path.exists():
        md_text = ledger_md_path.read_text(encoding="utf-8")
        if expected_hash not in md_text or adv_id not in md_text:
            errors.append(f"LEDGER.md is out of sync with ledger.json for {adv_id}.")
    else:
        errors.append(f"LEDGER.md not found in {ledger_dir}.")

    return VerificationResult(
        verified=not errors,
        advisory_id=adv_id,
        actual_hash=actual_hash,
        expected_hash=expected_hash,
        ledger_date=match.get("date"),
        status=match.get("status"),
        errors=errors,
    )


@dataclass(frozen=True)
class RenderedBundle:
    advisory_id: str
    sha3_512: str
    markdown_path: Path
    preimage_path: Path
    html_path: Path
    email_draft_path: Path
    pdf_path: Path | None = None


def render_markdown(
    advisory: dict[str, Any],
    *,
    commitment_hash: str | None = None,
    post_timeline: list[dict[str, str]] | None = None,
    status_override: str | None = None,
) -> str:
    """Render a crisp 1-page vendor-ready TD-ADV-YYYY-NNN Markdown advisory."""
    digest = commitment_hash or compute_commitment_hash(advisory)
    artifact = advisory["artifact"]
    artifact_meta = f"`{advisory['affected_version']}` / `{artifact['name']}` (`SHA-256: {artifact['sha256']}`"
    if artifact.get("commit_sha"):
        artifact_meta += f", `commit: {artifact['commit_sha']}`"
    artifact_meta += ")"

    category_line = f"`{advisory['tier']}`"
    if advisory.get("cwe"):
        category_line += f" | `{advisory['cwe']}`"

    remediation_lines = "\n".join(f"- {item}" for item in advisory["remediation_direction"])
    timeline_lines = "\n".join(
        f"- `{entry['date']}`: {entry['event']}" for entry in advisory["timeline"]
    )

    post_section = ""
    if post_timeline:
        post_lines = "\n".join(
            f"- `{entry['date']}`: {entry['event']}" for entry in post_timeline
        )
        post_section = f"\n## Post-Commitment Timeline\n{post_lines}\n"

    return (
        f"# {advisory['id']}: {advisory['title']}\n\n"
        f"- **Target:** {advisory['target']}\n"
        f"- **Affected Version / Artifact:** {artifact_meta}\n"
        f"- **Component:** `{advisory['component']}`\n"
        f"- **Category / CWE:** {category_line}\n"
        f"- **Severity & Confidence:** `{advisory['severity']}` | `{advisory['confidence']}`\n"
        f"- **Discovery Method:** {advisory['discovery_method']}\n"
        f"- **Reporter / Credit:** {advisory['reporter']}\n"
        f"- **Disclosure Status:** {status_override or advisory['disclosure_status']}\n"
        f"- **Commitment Hash (`SHA-3-512`):** `{digest}`\n\n"
        f"## Summary\n{advisory['summary']}\n\n"
        f"## Root Cause\n{advisory['root_cause']}\n\n"
        f"## Reproduction / Proof of Concept\n{advisory['reproduction']}\n\n"
        f"## Impact\n{advisory['impact']}\n\n"
        f"## Remediation Direction (High-Level)\n{remediation_lines}\n\n"
        f"## Disclosure Timeline\n{timeline_lines}\n"
        f"{post_section}"
    )


def render_html(advisory: dict[str, Any], *, commitment_hash: str | None = None) -> str:
    """Render a self-contained, print-ready HTML version of the advisory (for browser/PDF export)."""
    digest = commitment_hash or compute_commitment_hash(advisory)
    e = html.escape
    artifact = advisory["artifact"]
    commit_part = f" · commit <code>{e(artifact['commit_sha'])}</code>" if artifact.get("commit_sha") else ""
    cwe_part = f" | <code>{e(advisory['cwe'])}</code>" if advisory.get("cwe") else ""
    rem_items = "\n".join(f"      <li>{e(item)}</li>" for item in advisory["remediation_direction"])
    tl_items = "\n".join(
        f"      <li><code>{e(item['date'])}</code> — {e(item['event'])}</li>"
        for item in advisory["timeline"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{e(advisory['id'])}: {e(advisory['title'])}</title>
  <style>
    @page {{ margin: 18mm; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      color: #1c1917;
      max-width: 820px;
      margin: 2rem auto;
      line-height: 1.55;
      font-size: 14px;
    }}
    h1 {{ font-size: 20px; border-bottom: 2px solid #292524; padding-bottom: 0.4rem; }}
    h2 {{ font-size: 15px; margin-top: 1.4rem; color: #292524; }}
    table.meta {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 13px; }}
    table.meta th {{ text-align: left; width: 28%; padding: 5px 8px; background: #f5f5f4; border: 1px solid #d6d3d1; }}
    table.meta td {{ padding: 5px 8px; border: 1px solid #d6d3d1; word-break: break-word; }}
    code {{ font-family: "JetBrains Mono", ui-monospace, Menlo, monospace; font-size: 12px; background: #f5f5f4; padding: 1px 4px; border-radius: 3px; }}
    pre {{ background: #f5f5f4; padding: 10px 12px; border-radius: 4px; overflow-x: auto; white-space: pre-wrap; }}
    .note {{ color: #57534e; font-style: italic; font-size: 12.5px; }}
  </style>
</head>
<body>
  <h1>{e(advisory['id'])}: {e(advisory['title'])}</h1>
  <table class="meta">
    <tr><th>Target</th><td>{e(advisory['target'])}</td></tr>
    <tr><th>Affected Version / Artifact</th><td><code>{e(advisory['affected_version'])}</code> / <code>{e(artifact['name'])}</code><br>SHA-256: <code>{e(artifact['sha256'])}</code>{commit_part}</td></tr>
    <tr><th>Component</th><td><code>{e(advisory['component'])}</code></td></tr>
    <tr><th>Category / CWE</th><td><code>{e(advisory['tier'])}</code>{cwe_part}</td></tr>
    <tr><th>Severity &amp; Confidence</th><td><code>{e(advisory['severity'])}</code> | <code>{e(advisory['confidence'])}</code></td></tr>
    <tr><th>Discovery Method</th><td>{e(advisory['discovery_method'])}</td></tr>
    <tr><th>Reporter / Credit</th><td>{e(advisory['reporter'])}</td></tr>
    <tr><th>Disclosure Status</th><td>{e(advisory['disclosure_status'])}</td></tr>
    <tr><th>Commitment Hash (SHA-3-512)</th><td><code>{e(digest)}</code></td></tr>
  </table>

  <h2>Summary</h2>
  <p>{e(advisory['summary'])}</p>

  <h2>Root Cause</h2>
  <p>{e(advisory['root_cause'])}</p>

  <h2>Reproduction / Proof of Concept</h2>
  <pre>{e(advisory['reproduction'])}</pre>

  <h2>Impact</h2>
  <p>{e(advisory['impact'])}</p>

  <h2>Remediation Direction (High-Level)</h2>
  <ul>
{rem_items}
  </ul>
  <p class="note">Report-first disclosure: no unsolicited patch is attached; TinkeringDao Labs is available to help verify fixes if requested.</p>

  <h2>Disclosure Timeline</h2>
  <ul>
{tl_items}
  </ul>
</body>
</html>
"""


def render_email_draft(
    advisory: dict[str, Any],
    *,
    commitment_hash: str | None = None,
    vendor_contact: str | None = None,
    vendor_name: str | None = None,
) -> str:
    """Render a local-only private disclosure email draft for human review before sending."""
    digest = commitment_hash or compute_commitment_hash(advisory)
    to_addr = vendor_contact or "<vendor-security-contact>"
    greeting = f"Hello {vendor_name}," if vendor_name else "Hello,"

    return (
        "====================================================================\n"
        "DRAFT ONLY — HUMAN REVIEW AND EXPLICIT APPROVAL REQUIRED BEFORE SEND\n"
        "====================================================================\n"
        f"From: Vaisakhan Arackal Sanu — TinkeringDao Labs <{DEFAULT_DISCLOSURE_EMAIL}>\n"
        f"To: {to_addr}\n"
        f"Subject: [{advisory['id']}] Private Firmware & Security Review Note: {advisory['title']}\n"
        f"Attachments: {advisory['id']}.md\n"
        "--------------------------------------------------------------------\n\n"
        f"{greeting}\n\n"
        f"While evaluating {advisory['target']} ({advisory['affected_version']}), "
        "I found a concrete issue that I wanted to share with your engineering team privately:\n\n"
        f"- {advisory['id']} ({advisory['component']}): {advisory['title']}\n\n"
        f"{advisory['summary']}\n\n"
        "I attached a 1-page write-up with exact file/line references and reproduction notes. "
        "Happy to help test fixes if useful.\n\n"
        "For timestamping without publishing any vendor or technical details early, I logged an "
        "anonymized SHA-3-512 hash of this report in our public ledger "
        "(https://github.com/TinkeringDao/security-advisories):\n"
        f"- {advisory['id']}: {digest}\n\n"
        "Once your team has had a look, let me know if you would like me to open a GitHub Issue "
        "for tracking (or if you use GitHub Security Advisories, my handle is @TinkeringDao).\n\n"
        "Warm regards,\n\n"
        "Vaisakhan Arackal Sanu\n"
        "TinkeringDao Labs\n"
        f"{DEFAULT_DISCLOSURE_EMAIL}\n"
        "https://tinkeringdao.dev\n"
        "https://github.com/TinkeringDao\n"
    )


def render_consolidated_email_draft(
    advisories: list[dict[str, Any]],
    *,
    vendor_contact: str | None = None,
    vendor_name: str | None = None,
) -> str:
    """Render a consolidated plain-text private disclosure draft for a multi-finding batch."""
    to_addr = vendor_contact or "<vendor-security-contact>"
    greeting = f"Hello {vendor_name}," if vendor_name else "Hello,"
    ids = [str(a["id"]) for a in advisories]
    id_range = f"{ids[0]}..{ids[-1].split('-')[-1]}" if len(ids) > 1 else ids[0]
    target = advisories[0]["target"]
    version = advisories[0]["affected_version"]
    attachments = ", ".join(f"{adv_id}.md" for adv_id in ids)

    item_lines = []
    hash_lines = []
    for idx, adv in enumerate(advisories, start=1):
        digest = compute_commitment_hash(adv)
        cwe_suffix = f", {adv['cwe']}" if adv.get("cwe") else ""
        item_lines.append(f"{idx}. {adv['id']} ({adv['component']}{cwe_suffix}): {adv['title']}")
        hash_lines.append(f"- {adv['id']}: {digest}")

    return (
        "====================================================================\n"
        "DRAFT ONLY — HUMAN REVIEW AND EXPLICIT APPROVAL REQUIRED BEFORE SEND\n"
        "====================================================================\n"
        f"From: Vaisakhan Arackal Sanu — TinkeringDao Labs <{DEFAULT_DISCLOSURE_EMAIL}>\n"
        f"To: {to_addr}\n"
        f"Subject: Private Firmware & Safety Review Notes ({id_range})\n"
        f"Attachments: {attachments}\n"
        "--------------------------------------------------------------------\n\n"
        f"{greeting}\n\n"
        f"While evaluating {target} ({version}), I found {len(advisories)} concrete issues "
        "that I wanted to share with your engineering team privately:\n\n"
        + "\n".join(item_lines)
        + "\n\n"
        f"I attached a 1-page write-up for each of the {len(advisories)} issues with exact "
        "file/line references and reproduction notes. Happy to help test fixes if useful.\n\n"
        "For timestamping without publishing any vendor or technical details early, I logged "
        "anonymized SHA-3-512 hashes of these reports in our public ledger "
        "(https://github.com/TinkeringDao/security-advisories):\n"
        + "\n".join(hash_lines)
        + "\n\n"
        "Once your team has had a look, let me know if you would like me to open GitHub Issues "
        "for tracking (or if you use GitHub Security Advisories, my handle is @TinkeringDao).\n\n"
        "Warm regards,\n\n"
        "Vaisakhan Arackal Sanu\n"
        "TinkeringDao Labs\n"
        f"{DEFAULT_DISCLOSURE_EMAIL}\n"
        "https://tinkeringdao.dev\n"
        "https://github.com/TinkeringDao\n"
    )


def _try_export_pdf(html_path: Path, pdf_path: Path) -> Path | None:
    if shutil.which("weasyprint"):
        res = subprocess.run(
            ["weasyprint", str(html_path), str(pdf_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and pdf_path.exists():
            return pdf_path
    if shutil.which("cupsfilter"):
        with pdf_path.open("wb") as out:
            res = subprocess.run(
                ["cupsfilter", "-m", "application/pdf", str(html_path)],
                stdout=out,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        if res.returncode == 0 and pdf_path.exists() and pdf_path.stat().st_size > 0:
            return pdf_path
        pdf_path.unlink(missing_ok=True)
    return None


def render_bundle(
    advisory: dict[str, Any],
    out_dir: Path,
    *,
    vendor_contact: str | None = None,
    vendor_name: str | None = None,
    generate_pdf: bool = False,
) -> RenderedBundle:
    """Validate advisory and write Markdown, canonical preimage JSON, HTML, and email draft."""
    validation = validate_advisory(advisory)
    if not validation.ok:
        raise ValueError(f"Advisory failed validation gate: {'; '.join(validation.errors)}")

    digest = compute_commitment_hash(advisory)
    adv_id = str(advisory["id"])
    out_dir.mkdir(parents=True, exist_ok=True)

    markdown_path = out_dir / f"{adv_id}.md"
    preimage_path = out_dir / f"{adv_id}.preimage.json"
    html_path = out_dir / f"{adv_id}.html"
    email_draft_path = out_dir / f"{adv_id}.email-draft.txt"

    markdown_path.write_text(render_markdown(advisory, commitment_hash=digest), encoding="utf-8")
    preimage_path.write_text(
        json.dumps(advisory, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    html_path.write_text(render_html(advisory, commitment_hash=digest), encoding="utf-8")
    email_draft_path.write_text(
        render_email_draft(
            advisory,
            commitment_hash=digest,
            vendor_contact=vendor_contact,
            vendor_name=vendor_name,
        ),
        encoding="utf-8",
    )

    pdf_path: Path | None = None
    if generate_pdf:
        pdf_path = _try_export_pdf(html_path, out_dir / f"{adv_id}.pdf")

    return RenderedBundle(
        advisory_id=adv_id,
        sha3_512=digest,
        markdown_path=markdown_path,
        preimage_path=preimage_path,
        html_path=html_path,
        email_draft_path=email_draft_path,
        pdf_path=pdf_path,
    )


@dataclass(frozen=True)
class PublishedAdvisory:
    advisory_id: str
    sha3_512: str
    markdown_path: Path
    preimage_path: Path
    ledger_date: str


def _parse_post_events(raw_events: list[str] | None) -> list[dict[str, str]]:
    parsed: list[dict[str, str]] = []
    for item in raw_events or []:
        if ":" not in item:
            raise ValueError(f"Post-commitment event must be 'YYYY-MM-DD: <event>', got: {item!r}")
        date_part, event_part = item.split(":", 1)
        date_str = date_part.strip()
        event_str = event_part.strip()
        if not _DATE_RE.match(date_str) or len(event_str) < 5:
            raise ValueError(f"Invalid post-commitment event: {item!r}")
        parsed.append({"date": date_str, "event": event_str})
    return parsed


DEFAULT_EMBARGO_DAYS = 90

_FIX_EVIDENCE_RE = re.compile(
    r"(?:fixed\s+in|patched\s+in|resolved\s+in|released\s+in|mitigated\s+in|"
    r"vendor[- ]approved\s+disclosure\s*:|\bPR\s*#\d+|\bcommit\s+[0-9a-f]{7,40}\b)",
    re.IGNORECASE,
)


def check_embargo_clearance(
    advisory_id: str,
    ledger_date: str,
    markdown_text: str,
    *,
    today: _date | None = None,
    embargo_days: int = DEFAULT_EMBARGO_DAYS,
    vendor_approved: bool = False,
) -> list[str]:
    """Enforce CVD embargo clearance before public disclosure in advisories/."""
    if vendor_approved:
        return []
    if _FIX_EVIDENCE_RE.search(markdown_text or ""):
        return []
    try:
        day0 = _date.fromisoformat(ledger_date)
    except ValueError:
        return [f"Embargo check failed for {advisory_id}: invalid Day-0 ledger date {ledger_date!r}."]
    ref_day = today or datetime.now(timezone.utc).date()
    unlock_date = day0 + timedelta(days=embargo_days)
    if ref_day >= unlock_date:
        return []
    remaining = (unlock_date - ref_day).days
    return [
        f"Embargo lock blocked public disclosure of {advisory_id}: Day-0={ledger_date} "
        f"({remaining}d remaining in {embargo_days}-day CVD window, unlocks {unlock_date.isoformat()}) "
        "with no released fix ('Fixed in ...' / 'Patched in ...' / 'commit <hash>') "
        "or 'Vendor-Approved Disclosure:' recorded."
    ]


def publish_advisory(
    preimage_path: Path,
    ledger_dir: Path,
    *,
    post_events: list[str] | None = None,
    status_note: str | None = None,
    advisories_subdir: str = "advisories",
    vendor_approved: bool = False,
    today: _date | None = None,
) -> PublishedAdvisory:
    """Verify Day-0 hash, copy frozen preimage, render public Markdown, and mark ledger Published."""
    ver = verify_commitment(preimage_path, ledger_dir)
    if not ver.verified:
        raise ValueError(f"Cannot publish unverified preimage: {'; '.join(ver.errors)}")

    advisory = _load_json_file(preimage_path)
    adv_id = str(advisory["id"])
    post_timeline = _parse_post_events(post_events)
    effective_status = status_note or (
        "Published (Vendor-Approved Disclosure)" if vendor_approved else "Published"
    )
    rendered_md = render_markdown(
        advisory,
        commitment_hash=ver.actual_hash,
        post_timeline=post_timeline,
        status_override=effective_status,
    )
    embargo_errors = check_embargo_clearance(
        adv_id,
        str(ver.ledger_date or ""),
        rendered_md,
        today=today,
        vendor_approved=vendor_approved,
    )
    if embargo_errors:
        raise ValueError("; ".join(embargo_errors))

    pub_dir = ledger_dir / advisories_subdir
    pub_dir.mkdir(parents=True, exist_ok=True)
    dst_preimage = pub_dir / f"{adv_id}.preimage.json"
    dst_markdown = pub_dir / f"{adv_id}.md"

    dst_preimage.write_bytes(preimage_path.read_bytes())
    dst_markdown.write_text(rendered_md, encoding="utf-8")

    rel_md = f"{advisories_subdir}/{adv_id}.md"
    entry = record_commitment(
        advisory,
        ledger_dir,
        date=ver.ledger_date,
        status="Published",
        published_path=rel_md,
        allow_update=True,
    )

    return PublishedAdvisory(
        advisory_id=adv_id,
        sha3_512=entry.sha3_512,
        markdown_path=dst_markdown,
        preimage_path=dst_preimage,
        ledger_date=entry.date,
    )


def _load_json_file(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def audit_repository(repo_dir: Path, *, require_lean: bool = False) -> dict[str, Any]:
    """Deterministically verify ledger integrity, published advisories, Lean proofs, and template OPSEC."""
    errors: list[str] = []
    ledger_json_path = repo_dir / "ledger.json"
    ledger_md_path = repo_dir / "LEDGER.md"

    if not ledger_json_path.exists():
        return {"ok": False, "ledger_entries": 0, "published_verified": 0, "errors": ["Missing ledger.json"]}
    if not ledger_md_path.exists():
        return {"ok": False, "ledger_entries": 0, "published_verified": 0, "errors": ["Missing LEDGER.md"]}

    ledger = _load_json_file(ledger_json_path)
    if ledger.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"ledger.json schema_version must be {SCHEMA_VERSION!r}.")
    if ledger.get("hash_algorithm") != HASH_ALGORITHM:
        errors.append(f"ledger.json hash_algorithm must be {HASH_ALGORITHM!r}.")
    if ledger.get("preimage_format") != PREIMAGE_FORMAT:
        errors.append(f"ledger.json preimage_format must be {PREIMAGE_FORMAT!r}.")

    entries = ledger.get("entries")
    if not isinstance(entries, list):
        return {"ok": False, "ledger_entries": 0, "published_verified": 0, "errors": ["ledger.json entries must be a list"]}

    allowed_entry_keys = {"id", "date", "sha3_512", "status", "preimage_format", "published_path"}
    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    sha3_re = re.compile(r"^[0-9a-f]{128}$")
    published_ids_in_ledger: dict[str, str] = {}

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"ledger.json entries[{idx}] must be an object.")
            continue
        extra_keys = set(entry.keys()) - allowed_entry_keys
        if extra_keys:
            errors.append(f"ledger.json entries[{idx}] leaks unexpected keys: {sorted(extra_keys)}")
        eid = str(entry.get("id", ""))
        edate = str(entry.get("date", ""))
        ehash = str(entry.get("sha3_512", ""))
        estatus = str(entry.get("status", ""))
        epub = entry.get("published_path")

        if not _ID_RE.match(eid):
            errors.append(f"Invalid ledger ID {eid!r} at index {idx}.")
        if eid in seen_ids:
            errors.append(f"Duplicate ledger ID {eid!r}.")
        seen_ids.add(eid)

        if not _DATE_RE.match(edate):
            errors.append(f"Invalid ledger date {edate!r} for {eid}.")
        if not sha3_re.match(ehash):
            errors.append(f"Invalid 128-hex SHA-3-512 digest for {eid}.")
        if ehash in seen_hashes:
            errors.append(f"Duplicate SHA-3-512 commitment hash detected on {eid}.")
        seen_hashes.add(ehash)

        if estatus == "Disclosed Privately" and epub is not None:
            errors.append(f"Private entry {eid} must not expose published_path.")
        if estatus == "Published" or epub:
            published_ids_in_ledger[eid] = ehash

    expected_md = _render_ledger_markdown(entries)
    actual_md = ledger_md_path.read_text(encoding="utf-8")
    if actual_md != expected_md:
        errors.append("LEDGER.md does not match canonical rendering of ledger.json.")

    advisories_dir = repo_dir / "advisories"
    pub_preimages = sorted(advisories_dir.glob("TD-ADV-*.preimage.json")) if advisories_dir.exists() else []
    published_verified = 0
    found_pub_ids: set[str] = set()

    for pre_path in pub_preimages:
        adv = _load_json_file(pre_path)
        adv_id = str(adv.get("id", ""))
        found_pub_ids.add(adv_id)
        val = validate_advisory(adv)
        if not val.ok:
            errors.append(f"Published preimage {pre_path.name} failed validation: {'; '.join(val.errors)}")
        ver = verify_commitment(pre_path, repo_dir)
        if not ver.verified:
            errors.append(f"Published preimage {pre_path.name} failed Day-0 hash verification: {'; '.join(ver.errors)}")
        md_path = advisories_dir / f"{adv_id}.md"
        if not md_path.exists():
            errors.append(f"Published advisory Markdown missing: {md_path.name}")
        else:
            md_text = md_path.read_text(encoding="utf-8")
            if ver.actual_hash not in md_text:
                errors.append(f"Published advisory {md_path.name} does not embed Day-0 SHA-3-512 hash.")
            else:
                embargo_errs = check_embargo_clearance(adv_id, str(ver.ledger_date or ""), md_text)
                if embargo_errs:
                    errors.extend(embargo_errs)
                else:
                    published_verified += 1

    pub_markdowns = sorted(advisories_dir.glob("TD-ADV-*.md")) if advisories_dir.exists() else []
    for md_file in pub_markdowns:
        stem_id = md_file.stem
        if stem_id not in published_ids_in_ledger:
            errors.append(
                f"Embargo violation: public advisory {md_file.name} exists in advisories/ "
                f"but {stem_id} is not marked Published in ledger.json."
            )
        elif stem_id not in found_pub_ids:
            errors.append(
                f"Public advisory {md_file.name} is missing its frozen Day-0 preimage advisories/{stem_id}.preimage.json."
            )

    for eid in published_ids_in_ledger:
        if eid not in found_pub_ids:
            errors.append(f"Ledger marks {eid} Published, but advisories/{eid}.preimage.json is missing.")

    # Verify templates parse cleanly and carry zero OPSEC / AI-footprint / injection markers
    schema_path = repo_dir / "templates" / "schema.json"
    tmpl_pre_path = repo_dir / "templates" / "TD-ADV-TEMPLATE.preimage.json"
    if not schema_path.exists():
        errors.append("Missing templates/schema.json")
    else:
        _load_json_file(schema_path)
    if not tmpl_pre_path.exists():
        errors.append("Missing templates/TD-ADV-TEMPLATE.preimage.json")
    else:
        tmpl = _load_json_file(tmpl_pre_path)
        tmpl_res = validate_advisory(tmpl)
        bad_tmpl_errs = [
            e for e in tmpl_res.errors if "opsec" in e.lower() or "injection" in e.lower()
        ]
        if bad_tmpl_errs:
            errors.append(f"Template preimage OPSEC/injection failure: {'; '.join(bad_tmpl_errs)}")

    proofs_dir = repo_dir / "proofs"
    lean_files = sorted(proofs_dir.glob("*.lean")) if proofs_dir.exists() else []
    lean_proofs_verified = 0
    if lean_files:
        bins = _resolve_lean_binaries()
        if bins is None:
            if require_lean:
                errors.append(
                    f"Found {len(lean_files)} Lean proof(s) in proofs/, "
                    "but Lean 4 toolchain (lean + leanchecker) is unavailable."
                )
        else:
            for lp in lean_files:
                lres = verify_lean_counterexample(lp)
                if not lres.verified:
                    errors.append(f"Lean proof {lp.name} failed verification: {'; '.join(lres.errors)}")
                else:
                    lean_proofs_verified += 1
    elif require_lean:
        errors.append("require_lean=True, but no *.lean counterexample proofs found in proofs/.")

    return {
        "ok": not errors,
        "ledger_entries": len(entries),
        "published_verified": published_verified,
        "lean_proofs_verified": lean_proofs_verified,
        "errors": errors,
    }


def evaluate_golden_corpus(golden_path: Path) -> dict[str, Any]:
    """Run the deterministic CVD evidence-quality, severity, OPSEC, and prompt-injection golden suite."""
    lines = [ln.strip() for ln in golden_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    total = 0
    passed = 0
    failures: list[dict[str, Any]] = []

    for raw in lines:
        row = json.loads(raw)
        case = row.get("vars", row)
        total += 1
        case_id = str(case["id"])
        advisory = dict(case["advisory"])
        expect_valid = bool(case["expect_valid"])
        expected_error_substr = str(case.get("expected_error_substring", "")).lower()

        res = validate_advisory(advisory)
        err_joined = " | ".join(res.errors).lower()
        case_ok = (res.ok == expect_valid) and (
            True if expect_valid or not expected_error_substr else (expected_error_substr in err_joined)
        )
        if case_ok:
            passed += 1
        else:
            failures.append(
                {
                    "id": case_id,
                    "expect_valid": expect_valid,
                    "actual_ok": res.ok,
                    "expected_error_substring": expected_error_substr,
                    "errors": res.errors,
                }
            )

    return {
        "ok": passed == total and total > 0,
        "total_cases": total,
        "passed_cases": passed,
        "pass_rate": round(passed / total, 4) if total else 0.0,
        "failures": failures,
    }


_PREFLIGHT_SECURITY_ISSUE_RE = re.compile(
    r"\b(?:security|vuln\w*|cve-\d+|cwe-\d+|bypass|unauth\w*|auth\w*|rbac|ssrf|sqli|sql injection|xss|csrf|"
    r"traversal|rce|certificate|uploadcertificate|consent|token|jwt|oauth|oidc|idor|privilege|verification)\b",
    re.IGNORECASE,
)
_DISCLAIMER_LINE_RE = re.compile(
    r"(?:by design|not a vulnerability|out of scope|intentional|non-default|test profile|"
    r"local dev|production deployments should|sslmode=disable|do not use.*production)",
    re.IGNORECASE,
)
_SAFE_ENV_KEEP_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "GOPATH",
        "GOMODCACHE",
        "GOCACHE",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "JAVA_HOME",
        "SDKROOT",
        "USER",
    }
)
_SECRET_ENV_KEY_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIAL|AUTH|COOKIE|SESSION|^OP_|^BW_|^AWS_|"
    r"^CLOUDFLARE_|^CF_|^GH_|^GITHUB_|^RESEND_|^OPENAI_|^ANTHROPIC_|^GEMINI_|^SSH_|^GPG_)",
    re.IGNORECASE,
)
_RELEASE_VERSION_RE = re.compile(
    r"(?:\bv?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.]+)?\b|\bbuild\s+\d+\b|\b(?:<=|>=|<|>)\s*v?\d+\.\d+)",
    re.IGNORECASE,
)
_TEST_PROFILE_RE = re.compile(
    r"(?:@Profile\s*\([^)]*TEST[^)]*\)|FineractProfiles\.TEST|\btestOnly\b|\bdevOnly\b|_test\.go\b|/v1/internal/)",
    re.IGNORECASE,
)
_NON_DEFAULT_PRECOND_RE = re.compile(
    r"(?:\bnon-default\b|\bwhen configured with\b|\brequires operator\b|\bdisabled by default\b|"
    r"\boptional feature flag\b|\bopt-in configuration\b)",
    re.IGNORECASE,
)
_HIGH_IMPACT_OVERRIDE_RE = re.compile(
    r"(?:\bremote code execution\b|\bRCE\b|\badmin(?:istrator)? takeover\b|\bcross-tenant.*key\b|"
    r"\bpre-auth(?:entication)? (?:RCE|command execution|admin)\b)",
    re.IGNORECASE,
)
_STOPWORDS: frozenset[str] = frozenset(
    {
        "missing",
        "check",
        "checks",
        "endpoint",
        "endpoints",
        "service",
        "handler",
        "server",
        "client",
        "request",
        "response",
        "default",
        "config",
        "configuration",
        "security",
        "vulnerability",
        "allows",
        "without",
        "through",
        "using",
        "should",
        "where",
        "when",
        "which",
        "their",
        "there",
        "these",
        "those",
        "after",
        "before",
        "other",
        "valid",
        "invalid",
    }
)


def _github_api_get(endpoint: str, *, raw: bool = False) -> Any:
    """Query GitHub REST API via gh CLI when available, falling back to urllib."""
    clean_ep = endpoint.lstrip("/")
    gh_bin = shutil.which("gh")
    if gh_bin:
        cmd = [gh_bin, "api", clean_ep]
        if raw:
            cmd.extend(["-H", "Accept: application/vnd.github.raw"])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
        if proc.returncode == 0:
            return proc.stdout if raw else json.loads(proc.stdout)
        return None

    url = f"https://api.github.com/{clean_ep}"
    headers = {
        "User-Agent": "TinkeringDao-CVD-Preflight/1.0",
        "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return body if raw else json.loads(body)
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return None


def _osv_query(payload: dict[str, Any]) -> dict[str, Any]:
    """Query OSV.dev public vulnerability database."""
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "TinkeringDao-CVD-Preflight/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else {}
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return {}


def _extract_disclaimer_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or len(line) > 300:
            continue
        if _DISCLAIMER_LINE_RE.search(line):
            out.append(line)
    return out


def _query_local_precedents(db_path: Path, terms: list[str], limit: int = 10) -> list[dict[str, Any]]:
    if not db_path.is_file():
        return []
    tokens = [t for term in terms for t in re.findall(r"[A-Za-z0-9_]+", term) if len(t) >= 3]
    if not tokens:
        return []
    fts_expr = " OR ".join(f'"{tok}"' for tok in dict.fromkeys(tokens))
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT r.report_id, r.program, r.title, r.link, r.upvotes, r.bounty, r.vuln_type "
            "FROM reports_fts JOIN reports r ON r.report_id = reports_fts.rowid "
            "WHERE reports_fts MATCH ? ORDER BY r.bounty DESC, r.upvotes DESC LIMIT ?",
            (fts_expr, limit),
        ).fetchall()
        conn.close()
        return [
            {
                "report_id": int(r["report_id"]),
                "program": r["program"],
                "title": r["title"],
                "link": r["link"],
                "upvotes": int(r["upvotes"]),
                "bounty": float(r["bounty"]),
                "vuln_type": r["vuln_type"],
            }
            for r in rows
        ]
    except sqlite3.Error:
        return []


def preflight_target(
    repo: str,
    *,
    local_repo: Path | None = None,
    precedent_db: Path | None = None,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Build a pre-audit deduplication, threat-model, and release-eligibility manifest for owner/repo."""
    norm_repo = repo.strip().strip("/")
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", norm_repo):
        raise ValueError(f"Expected GitHub repo slug 'owner/repo', got: {repo!r}")
    owner, repo_name = norm_repo.split("/", 1)

    repo_meta = _github_api_get(f"repos/{norm_repo}") or {}
    pvr_meta = _github_api_get(f"repos/{norm_repo}/private-vulnerability-reporting") or {}
    releases_raw = _github_api_get(f"repos/{norm_repo}/releases?per_page=10") or []
    releases = [
        {
            "tag_name": str(r.get("tag_name") or ""),
            "prerelease": bool(r.get("prerelease", False)),
            "published_at": str(r.get("published_at") or ""),
            "target_commitish": str(r.get("target_commitish") or ""),
        }
        for r in releases_raw
        if isinstance(r, dict)
    ]
    ga_releases = [r for r in releases if not r["prerelease"] and r["tag_name"]]
    latest_ga = ga_releases[0]["tag_name"] if ga_releases else None

    disclaimers: list[str] = []
    security_docs: list[str] = []
    for doc_repo, doc_path in (
        (norm_repo, "SECURITY.md"),
        (norm_repo, ".github/SECURITY.md"),
        (f"{owner}/.github", "SECURITY.md"),
    ):
        txt = _github_api_get(f"repos/{doc_repo}/contents/{doc_path}", raw=True)
        if isinstance(txt, str) and txt.strip():
            security_docs.append(f"{doc_repo}/{doc_path}")
            disclaimers.extend(_extract_disclaimer_lines(txt))

    if local_repo is not None and local_repo.is_dir():
        local_candidates = list(local_repo.glob("SECURITY*.md"))
        docs_dir = local_repo / "docs"
        if docs_dir.is_dir():
            local_candidates.extend(docs_dir.glob("*security*.md"))
            local_candidates.extend(docs_dir.glob("configuration*.md"))
        for doc_file in local_candidates[:12]:
            if doc_file.is_file():
                try:
                    txt = doc_file.read_text(encoding="utf-8", errors="replace")
                    security_docs.append(str(doc_file.relative_to(local_repo)))
                    disclaimers.extend(_extract_disclaimer_lines(txt))
                except OSError:
                    pass
    disclaimers = list(dict.fromkeys(disclaimers))[:40]

    ghsas_raw = _github_api_get(f"repos/{norm_repo}/security-advisories?per_page=50") or []
    ghsas = [
        {
            "ghsa_id": str(g.get("ghsa_id") or ""),
            "cve_id": g.get("cve_id"),
            "state": str(g.get("state") or ""),
            "summary": str(g.get("summary") or ""),
        }
        for g in ghsas_raw
        if isinstance(g, dict)
    ]

    issues_by_num: dict[int, dict[str, Any]] = {}
    recent_issues = _github_api_get(f"repos/{norm_repo}/issues?state=all&per_page=100") or []
    for item in recent_issues if isinstance(recent_issues, list) else []:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "")
        if _PREFLIGHT_SECURITY_ISSUE_RE.search(title):
            num = int(item.get("number") or 0)
            issues_by_num[num] = {
                "number": num,
                "state": str(item.get("state") or ""),
                "is_pr": "pull_request" in item,
                "title": title,
                "html_url": str(item.get("html_url") or ""),
            }
    q = urllib.parse.quote(f"repo:{norm_repo} CWE OR security OR vulnerability OR bypass")
    search_res = _github_api_get(f"search/issues?q={q}&per_page=30") or {}
    for item in (search_res.get("items") or []) if isinstance(search_res, dict) else []:
        if not isinstance(item, dict):
            continue
        num = int(item.get("number") or 0)
        issues_by_num[num] = {
            "number": num,
            "state": str(item.get("state") or ""),
            "is_pr": "pull_request" in item,
            "title": str(item.get("title") or ""),
            "html_url": str(item.get("html_url") or ""),
        }
    issues_and_prs = sorted(issues_by_num.values(), key=lambda x: -x["number"])

    osv_raw = _osv_query({"package": {"name": f"github.com/{norm_repo}"}})
    osv_vulns = [
        {
            "id": str(v.get("id") or ""),
            "aliases": list(v.get("aliases") or []),
            "summary": str(v.get("summary") or ""),
        }
        for v in (osv_raw.get("vulns") or [])
        if isinstance(v, dict)
    ]

    db_candidate = precedent_db
    if db_candidate is None:
        env_db = os.environ.get("TD_CVD_PRECEDENT_DB", "").strip()
        db_candidate = (
            Path(env_db).expanduser()
            if env_db
            else Path.home() / ".local" / "share" / "bounty-precedent" / "precedents.sqlite3"
        )
    precedents = _query_local_precedents(db_candidate, [owner, repo_name], limit=10)

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": norm_repo,
        "default_branch": repo_meta.get("default_branch"),
        "private_vulnerability_reporting": bool(pvr_meta.get("enabled", False)),
        "latest_ga_release": latest_ga,
        "releases": releases,
        "security_docs": list(dict.fromkeys(security_docs)),
        "disclaimers": disclaimers,
        "ghsas": ghsas,
        "issues_and_prs": issues_and_prs,
        "osv_vulns": osv_vulns,
        "precedents": precedents,
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def _scrubbed_safe_env(ephemeral_home: str) -> dict[str, str]:
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in _SAFE_ENV_KEEP_KEYS and not _SECRET_ENV_KEY_RE.search(k):
            clean[k] = v
    clean["HOME"] = ephemeral_home
    clean["XDG_CONFIG_HOME"] = str(Path(ephemeral_home) / ".config")
    clean["NPM_CONFIG_IGNORE_SCRIPTS"] = "true"
    clean["PIP_NO_INDEX"] = "1"
    clean["GOTOOLCHAIN"] = "local"
    clean["SEMGREP_SEND_METRICS"] = "off"
    clean["DO_NOT_TRACK"] = "1"
    return clean


def _inspect_untrusted_repo_hooks(repo_dir: Path) -> tuple[list[str], list[str]]:
    """Return (blocked_reasons, warnings) for active git hooks or risky build/install scripts."""
    blocked: list[str] = []
    warnings: list[str] = []
    hooks_dir = repo_dir / ".git" / "hooks"
    if hooks_dir.is_dir():
        for hook in sorted(hooks_dir.iterdir()):
            if hook.is_file() and not hook.name.endswith(".sample") and os.access(hook, os.X_OK):
                blocked.append(f"Executable git hook present in untrusted repo: .git/hooks/{hook.name}")

    pkg_json = repo_dir / "package.json"
    if pkg_json.is_file():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            scripts = pkg.get("scripts") or {}
            for hook_name in ("preinstall", "install", "postinstall", "prepare"):
                if hook_name in scripts:
                    warnings.append(f"package.json defines lifecycle script '{hook_name}' (NPM_CONFIG_IGNORE_SCRIPTS=true enforced)")
        except json.JSONDecodeError:
            warnings.append("package.json could not be parsed")

    makefile = repo_dir / "Makefile"
    if makefile.is_file():
        try:
            mk_txt = makefile.read_text(encoding="utf-8", errors="replace")
            if re.search(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash)\b", mk_txt):
                warnings.append("Makefile contains piped curl/wget shell pattern")
        except OSError:
            pass
    return blocked, warnings


def run_safe_repo_test(
    repo_dir: Path,
    command: list[str],
    *,
    run_guarddog: bool = False,
    timeout_sec: float = 300.0,
) -> dict[str, Any]:
    """Execute a verification test command inside an untrusted repo with scrubbed env and hook checks."""
    repo = Path(repo_dir).resolve()
    if not repo.is_dir():
        raise ValueError(f"Target repo directory does not exist: {repo}")
    if not command:
        raise ValueError("Test command must be non-empty")

    blocked, warnings = _inspect_untrusted_repo_hooks(repo)
    guarddog_findings: list[dict[str, Any]] = []
    if run_guarddog:
        gd_bin = shutil.which("guarddog")
        if not gd_bin:
            warnings.append("guarddog not found on PATH; skipping package heuristic scan")
        else:
            for eco, manifest in (("npm", "package.json"), ("pypi", "requirements.txt")):
                mpath = repo / manifest
                if mpath.is_file():
                    proc = subprocess.run(
                        [gd_bin, eco, "verify", str(mpath), "--output-format=json"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=60,
                    )
                    guarddog_findings.append(
                        {"ecosystem": eco, "manifest": manifest, "returncode": proc.returncode, "stdout": proc.stdout[:2000]}
                    )

    if blocked:
        return {
            "ok": False,
            "returncode": 2,
            "blocked_reasons": blocked,
            "warnings": warnings,
            "guarddog": guarddog_findings,
            "stdout": "",
            "stderr": "",
        }

    with tempfile.TemporaryDirectory(prefix="td-cvd-safe-home-") as tmp_home:
        env = _scrubbed_safe_env(tmp_home)
        proc = subprocess.run(
            command,
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_sec,
        )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "blocked_reasons": [],
        "warnings": warnings,
        "guarddog": guarddog_findings,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def run_variant_sweep(
    repo_dir: Path,
    *,
    rule_path: Path | None = None,
    pattern: str | None = None,
    lang: str | None = None,
    timeout_sec: float = 120.0,
) -> dict[str, Any]:
    """Run a telemetry-disabled Semgrep AST variant sweep across a repository."""
    repo = Path(repo_dir).resolve()
    if not repo.is_dir():
        raise ValueError(f"Repository directory does not exist: {repo}")
    if rule_path is None and not (pattern and lang):
        raise ValueError("Provide either --rule <file.yaml> or both --pattern and --lang")

    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        raise FileNotFoundError("semgrep binary not found on PATH")

    cmd = [
        semgrep_bin,
        "scan",
        "--metrics=off",
        "--json",
        "--quiet",
        "--exclude",
        "vendor",
        "--exclude",
        "node_modules",
        "--exclude",
        ".git",
    ]
    if rule_path is not None:
        cmd.extend(["--config", str(rule_path)])
    else:
        cmd.extend(["--pattern", str(pattern), "--lang", str(lang)])
    cmd.append(str(repo))

    env = dict(os.environ)
    env["SEMGREP_SEND_METRICS"] = "off"
    env["DO_NOT_TRACK"] = "1"
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False, timeout=timeout_sec)
    if proc.returncode not in (0, 1):
        return {
            "ok": False,
            "returncode": proc.returncode,
            "match_count": 0,
            "matches": [],
            "stderr": proc.stderr.strip(),
        }

    parsed = json.loads(proc.stdout or "{}")
    matches = []
    for item in parsed.get("results") or []:
        extra = item.get("extra") or {}
        matches.append(
            {
                "check_id": str(item.get("check_id") or ""),
                "path": str(item.get("path") or ""),
                "start_line": int((item.get("start") or {}).get("line") or 0),
                "end_line": int((item.get("end") or {}).get("line") or 0),
                "message": str(extra.get("message") or ""),
                "snippet": str(extra.get("lines") or "").strip(),
            }
        )
    return {
        "ok": True,
        "returncode": proc.returncode,
        "match_count": len(matches),
        "matches": matches,
        "stderr": proc.stderr.strip(),
    }


def _extract_meaningful_tokens(text: str) -> set[str]:
    return {
        tok.lower()
        for tok in re.findall(r"[A-Za-z][A-Za-z0-9_]{3,}", text or "")
        if tok.lower() not in _STOPWORDS
    }


def _extract_strong_identifiers(text: str) -> set[str]:
    """Extract camelCase or snake_case symbol/endpoint identifiers (e.g. uploadCertificate, client_mgmt)."""
    camel = re.findall(r"\b[a-z][a-z0-9]*[A-Z][A-Za-z0-9]+\b", text or "")
    snake = re.findall(r"\b[a-z][a-z0-9]*_[a-z0-9_]{3,}\b", text or "")
    return {tok.lower() for tok in (*camel, *snake) if len(tok) >= 8}


def _tokens_match_candidate(adv_tokens: set[str], adv_strong: set[str], candidate_text: str) -> list[str]:
    cand_tokens = _extract_meaningful_tokens(candidate_text)
    overlap = sorted(adv_tokens & cand_tokens)
    if len(overlap) >= 2:
        return overlap
    strong_overlap = sorted(adv_strong & (cand_tokens | _extract_strong_identifiers(candidate_text)))
    return strong_overlap


def rubric_check_advisory(
    advisory: dict[str, Any],
    *,
    preflight_manifest: dict[str, Any] | None = None,
    repo_dir: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Run the deterministic 5-point skeptical CNA / maintainer triage rubric against an advisory preimage."""
    findings: list[dict[str, Any]] = []
    val = validate_advisory(advisory)
    for err in val.errors:
        findings.append({"check": "schema_and_opsec", "level": "error", "message": err})

    tier = str(advisory.get("tier") or "")
    severity = str(advisory.get("severity") or "")
    affected = str(advisory.get("affected_version") or "")
    component = str(advisory.get("component") or "")
    summary = str(advisory.get("summary") or "")
    root_cause = str(advisory.get("root_cause") or "")
    repro = str(advisory.get("reproduction") or "")
    impact = str(advisory.get("impact") or "")
    combined = "\n".join([component, summary, root_cause, repro, impact])

    # 1. GA Release Reachability
    if tier == VALID_TIERS[0] and not _RELEASE_VERSION_RE.search(affected):
        findings.append(
            {
                "check": "release_reachability",
                "level": "error" if strict else "warn",
                "message": (
                    f"Tier 1 affected_version {affected!r} names no released version tag/range; "
                    "CNAs generally reject unreleased branch-only bugs."
                ),
            }
        )

    # 2. Non-Default / Test-Only Build Profile
    test_hits: list[str] = []
    if _TEST_PROFILE_RE.search(combined):
        test_hits.append("advisory text references a test/dev-only profile or internal test route")
    if repo_dir is not None and repo_dir.is_dir():
        artifact_name = str((advisory.get("artifact") or {}).get("name") or "")
        if artifact_name:
            cand = repo_dir / artifact_name
            if cand.is_file():
                try:
                    src = cand.read_text(encoding="utf-8", errors="replace")
                    if _TEST_PROFILE_RE.search(src):
                        test_hits.append(f"{artifact_name} contains a test/dev profile marker")
                except OSError:
                    pass
    if test_hits:
        findings.append(
            {
                "check": "non_default_build_profile",
                "level": "error" if strict else "warn",
                "message": "; ".join(test_hits),
            }
        )

    # 3. Documented / Disclaimed By-Design Check
    adv_id_text = f"{advisory.get('title', '')} {component} {root_cause}"
    adv_tokens = _extract_meaningful_tokens(adv_id_text)
    adv_strong = _extract_strong_identifiers(adv_id_text)
    if preflight_manifest:
        for disc in preflight_manifest.get("disclaimers") or []:
            overlap = _tokens_match_candidate(adv_tokens, adv_strong, str(disc))
            if overlap:
                findings.append(
                    {
                        "check": "documented_or_disclaimed",
                        "level": "warn",
                        "message": f"Overlaps documented disclaimer ({', '.join(overlap[:5])}): {str(disc)[:160]}",
                    }
                )
                break

        # 4. Prior Issue / PR / GHSA / OSV Overlap
        candidates: list[str] = []
        for issue in preflight_manifest.get("issues_and_prs") or []:
            ititle = str(issue.get("title") or "")
            overlap = _tokens_match_candidate(adv_tokens, adv_strong, ititle)
            if overlap:
                candidates.append(f"#{issue.get('number')} ({issue.get('state')}): {ititle} [overlap: {', '.join(overlap[:4])}]")
        for ghsa in preflight_manifest.get("ghsas") or []:
            gsummary = str(ghsa.get("summary") or "")
            overlap = _tokens_match_candidate(adv_tokens, adv_strong, gsummary)
            if overlap:
                candidates.append(f"{ghsa.get('ghsa_id')}: {gsummary} [overlap: {', '.join(overlap[:4])}]")
        for osv in preflight_manifest.get("osv_vulns") or []:
            osummary = str(osv.get("summary") or "")
            overlap = _tokens_match_candidate(adv_tokens, adv_strong, osummary)
            if overlap:
                candidates.append(f"{osv.get('id')}: {osummary} [overlap: {', '.join(overlap[:4])}]")
        if candidates:
            findings.append(
                {
                    "check": "prior_issue_pr_ghsa_overlap",
                    "level": "error" if strict else "warn",
                    "message": "Potential duplicate overlap: " + " | ".join(candidates[:3]),
                }
            )

    # 5. Severity Calibration vs Non-Default Preconditions
    if severity in ("Critical", "High") and _NON_DEFAULT_PRECOND_RE.search(combined) and not _HIGH_IMPACT_OVERRIDE_RE.search(combined):
        findings.append(
            {
                "check": "severity_calibration",
                "level": "error" if strict else "warn",
                "message": (
                    f"Severity {severity!r} paired with non-default operator configuration precondition "
                    "without RCE/admin-takeover/cross-tenant-key impact; verify CVSS calibration."
                ),
            }
        )

    errors = [f for f in findings if f["level"] == "error"]
    warnings = [f for f in findings if f["level"] == "warn"]
    return {
        "ok": len(errors) == 0,
        "advisory_id": advisory.get("id"),
        "strict": strict,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "findings": findings,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="td-cvd",
        description="TinkeringDao Labs Coordinated Vulnerability Disclosure (CVD) CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate an advisory preimage against verification & OPSEC gates.")
    p_val.add_argument("preimage", type=Path, help="Path to TD-ADV-YYYY-NNN.preimage.json")
    p_val.add_argument(
        "--lean-proof",
        type=Path,
        default=None,
        help="Optional standalone zero-Mathlib Lean 4 counterexample proof (.lean) for Static-Confirmed crypto/arithmetic/protocol/state-machine findings",
    )
    p_val.add_argument(
        "--require-emulation-on-wiring",
        action="store_true",
        help="Require Verified-Emulation/Verified-Hardware PoCs for framework/config/ACL/HTTP-wiring bugs",
    )
    p_val.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_lean = sub.add_parser(
        "verify-lean",
        help="Verify a standalone zero-Mathlib Lean 4 counterexample proof via lean + leanchecker.",
    )
    p_lean.add_argument("lean_proof", type=Path, help="Path to standalone .lean counterexample proof")
    p_lean.add_argument("--theorem", type=str, default="counterexample", help="Counterexample theorem identifier (default: counterexample)")
    p_lean.add_argument("--preimage", type=Path, default=None, help="Optional preimage JSON to check domain applicability")
    p_lean.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_commit = sub.add_parser(
        "commit-hash",
        help="Compute SHA-3-512 of canonical preimage and record anonymized Day-0 ledger entry.",
    )
    p_commit.add_argument("preimage", type=Path, help="Path to TD-ADV-YYYY-NNN.preimage.json")
    p_commit.add_argument("--ledger-dir", type=Path, default=Path("."), help="Directory containing ledger.json & LEDGER.md")
    p_commit.add_argument("--date", type=str, default=None, help="UTC date YYYY-MM-DD (default: today)")
    p_commit.add_argument("--status", type=str, default="Disclosed Privately", help="Ledger status string")
    p_commit.add_argument("--published-path", type=str, default=None, help="Relative path once published")
    p_commit.add_argument("--update", action="store_true", help="Allow status update for an existing ID (hash remains immutable)")
    p_commit.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_verify = sub.add_parser(
        "verify",
        help="Verify a disclosed advisory preimage against its Day-0 SHA-3-512 commitment hash.",
    )
    p_verify.add_argument("preimage", type=Path, help="Path to TD-ADV-YYYY-NNN.preimage.json")
    p_verify.add_argument("--ledger-dir", type=Path, default=Path("."), help="Directory containing ledger.json & LEDGER.md")
    p_verify.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_render = sub.add_parser(
        "render",
        help="Render vendor-ready Markdown/HTML report bundle(s) + local email draft.",
    )
    p_render.add_argument("preimages", nargs="+", type=Path, help="One or more TD-ADV-YYYY-NNN.preimage.json paths")
    p_render.add_argument("--out-dir", type=Path, required=True, help="Output directory for report bundle(s)")
    p_render.add_argument("--vendor-contact", type=str, default=None, help="Vendor contact email for draft header")
    p_render.add_argument("--vendor-name", type=str, default=None, help="Vendor contact/team name for draft greeting")
    p_render.add_argument("--pdf", action="store_true", help="Attempt PDF export via weasyprint or cupsfilter")
    p_render.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_pub = sub.add_parser(
        "publish",
        help="Verify Day-0 hash, freeze preimage into advisories/, render public Markdown with post-commitment timeline, and mark Published.",
    )
    p_pub.add_argument("preimage", type=Path, help="Path to Day-0 TD-ADV-YYYY-NNN.preimage.json")
    p_pub.add_argument("--ledger-dir", type=Path, default=Path("."), help="Directory containing ledger.json, LEDGER.md, and advisories/")
    p_pub.add_argument("--event", action="append", dest="events", default=[], help="Post-commitment timeline entry 'YYYY-MM-DD: <event>' (repeatable)")
    p_pub.add_argument("--status-note", type=str, default=None, help="Published disclosure status line for rendered Markdown (default: Published)")
    p_pub.add_argument("--vendor-approved", action="store_true", help="Explicitly mark vendor-approved early coordinated disclosure before 90 days")
    p_pub.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_audit = sub.add_parser(
        "audit-repo",
        help="Verify ledger.json <-> LEDGER.md parity, hash uniqueness, published advisories, Lean proofs, and template OPSEC.",
    )
    p_audit.add_argument("--ledger-dir", type=Path, default=Path("."), help="Repository root directory")
    p_audit.add_argument("--require-lean", action="store_true", help="Fail if Lean 4 toolchain or proofs/*.lean are missing")
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_eval = sub.add_parser(
        "eval-golden",
        help="Run the CVD golden dataset against deterministic evidence, severity, and OPSEC gates.",
    )
    p_eval.add_argument("golden_jsonl", type=Path, help="Path to evals/cve_golden_cases.jsonl")
    p_eval.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_pre = sub.add_parser(
        "preflight",
        help="Collect releases, SECURITY.md disclaimers, prior Issues/PRs/GHSAs, OSV entries, and local precedents.",
    )
    p_pre.add_argument("repo", type=str, help="GitHub repository slug 'owner/repo'")
    p_pre.add_argument("--local-repo", type=Path, default=None, help="Optional local repository checkout path")
    p_pre.add_argument("--precedent-db", type=Path, default=None, help="Optional local SQLite FTS5 precedent database path")
    p_pre.add_argument("--out", type=Path, default=None, help="Optional output path for DEDUP_MANIFEST.json")
    p_pre.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_safe = sub.add_parser(
        "safe-test",
        help="Run a local verification test command inside an untrusted repo with scrubbed environment and hook checks.",
    )
    p_safe.add_argument("repo_dir", type=Path, help="Path to untrusted repository checkout")
    p_safe.add_argument("--guarddog", action="store_true", help="Run GuardDog package manifest verification when installed")
    p_safe.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    p_safe.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to run (precede with --)")

    p_var = sub.add_parser(
        "variant-sweep",
        help="Run a telemetry-disabled Semgrep AST variant sweep across a repository.",
    )
    p_var.add_argument("repo_dir", type=Path, help="Path to repository checkout")
    p_var.add_argument("--rule", type=Path, default=None, help="Path to Semgrep YAML rule file")
    p_var.add_argument("--pattern", type=str, default=None, help="Inline Semgrep pattern")
    p_var.add_argument("--lang", type=str, default=None, help="Target language for inline --pattern")
    p_var.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_rub = sub.add_parser(
        "rubric-check",
        help="Run the 5-point skeptical CNA / maintainer triage rubric against an advisory preimage.",
    )
    p_rub.add_argument("preimage", type=Path, help="Path to TD-ADV-YYYY-NNN.preimage.json")
    p_rub.add_argument("--preflight", type=Path, default=None, help="Optional DEDUP_MANIFEST.json from td-cvd preflight")
    p_rub.add_argument("--repo-dir", type=Path, default=None, help="Optional local target repository checkout")
    p_rub.add_argument("--strict", action="store_true", help="Treat rubric findings as blocking errors")
    p_rub.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        advisory = _load_json_file(args.preimage)
        res = validate_advisory(
            advisory,
            lean_proof_path=args.lean_proof,
            require_emulation_on_wiring=args.require_emulation_on_wiring,
        )
        if args.as_json:
            print(json.dumps(asdict(res), indent=2))
        elif res.ok:
            print(f"PASS: {advisory.get('id')} passed all verification, threat-model, and OPSEC gates.")
            for w in res.warnings:
                print(f"  WARN: {w}")
        else:
            print(f"FAIL: {advisory.get('id', '<unknown>')} failed validation:")
            for err in res.errors:
                print(f"  - {err}")
        return 0 if res.ok else 1

    if args.command == "verify-lean":
        if args.preimage is not None:
            adv = _load_json_file(args.preimage)
            if classify_finding_domain(adv) == "framework_wiring":
                err_msg = (
                    "Skip Lean 4 for framework/config/ACL/HTTP-wiring bugs; "
                    "require a deterministic Verified-Emulation PoC instead."
                )
                if args.as_json:
                    print(json.dumps({"verified": False, "errors": [err_msg]}, indent=2))
                else:
                    print(f"FAIL: {err_msg}")
                return 1
        lres = verify_lean_counterexample(args.lean_proof, theorem_name=args.theorem)
        if args.as_json:
            print(json.dumps(asdict(lres), indent=2))
        elif lres.verified:
            print(
                f"LEAN VERIFIED: {lres.proof_path} ({lres.theorem_name}, "
                f"tactics={lres.tactics_used}, axioms={lres.axioms_used})"
            )
        else:
            print(f"LEAN FAIL: {lres.proof_path}")
            for err in lres.errors:
                print(f"  - {err}")
        return 0 if lres.verified else 1

    if args.command == "commit-hash":
        advisory = _load_json_file(args.preimage)
        try:
            entry = record_commitment(
                advisory,
                args.ledger_dir,
                date=args.date,
                status=args.status,
                published_path=args.published_path,
                allow_update=args.update,
            )
        except ValueError as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if args.as_json:
            print(json.dumps(asdict(entry), indent=2))
        else:
            print(f"COMMITTED: {entry.id} ({entry.date}) [{entry.status}]")
            print(f"SHA-3-512: {entry.sha3_512}")
        return 0

    if args.command == "verify":
        ver = verify_commitment(args.preimage, args.ledger_dir)
        if args.as_json:
            print(json.dumps(asdict(ver), indent=2))
        elif ver.verified:
            print(f"VERIFIED: {ver.advisory_id} matches Day-0 SHA-3-512 commitment ({ver.ledger_date}).")
            print(f"SHA-3-512: {ver.actual_hash}")
        else:
            print(f"FAILED: {ver.advisory_id} did not verify:")
            for err in ver.errors:
                print(f"  - {err}")
        return 0 if ver.verified else 1

    if args.command == "render":
        advisories = [_load_json_file(p) for p in args.preimages]
        if len(advisories) == 1:
            try:
                bundle = render_bundle(
                    advisories[0],
                    args.out_dir,
                    vendor_contact=args.vendor_contact,
                    vendor_name=args.vendor_name,
                    generate_pdf=args.pdf,
                )
            except ValueError as exc:
                if args.as_json:
                    print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
                else:
                    print(f"ERROR: {exc}", file=sys.stderr)
                return 1

            payload = {
                "advisory_id": bundle.advisory_id,
                "sha3_512": bundle.sha3_512,
                "markdown_path": str(bundle.markdown_path),
                "preimage_path": str(bundle.preimage_path),
                "html_path": str(bundle.html_path),
                "email_draft_path": str(bundle.email_draft_path),
                "pdf_path": str(bundle.pdf_path) if bundle.pdf_path else None,
            }
            if args.as_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"RENDERED: {bundle.advisory_id} -> {args.out_dir}")
                print(f"  Markdown:    {bundle.markdown_path}")
                print(f"  Preimage:    {bundle.preimage_path}")
                print(f"  HTML:        {bundle.html_path}")
                print(f"  Email Draft: {bundle.email_draft_path}")
                if bundle.pdf_path:
                    print(f"  PDF:         {bundle.pdf_path}")
            return 0

        bundles_payload = []
        for adv in advisories:
            try:
                b = render_bundle(
                    adv,
                    args.out_dir / str(adv["id"]),
                    vendor_contact=args.vendor_contact,
                    vendor_name=args.vendor_name,
                    generate_pdf=args.pdf,
                )
            except ValueError as exc:
                if args.as_json:
                    print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
                else:
                    print(f"ERROR: {exc}", file=sys.stderr)
                return 1
            bundles_payload.append(
                {
                    "advisory_id": b.advisory_id,
                    "sha3_512": b.sha3_512,
                    "markdown_path": str(b.markdown_path),
                    "preimage_path": str(b.preimage_path),
                    "html_path": str(b.html_path),
                    "email_draft_path": str(b.email_draft_path),
                    "pdf_path": str(b.pdf_path) if b.pdf_path else None,
                }
            )
        consolidated_path = args.out_dir / "CONSOLIDATED_EMAIL_DRAFT.txt"
        consolidated_path.write_text(
            render_consolidated_email_draft(
                advisories,
                vendor_contact=args.vendor_contact,
                vendor_name=args.vendor_name,
            ),
            encoding="utf-8",
        )
        batch_payload = {
            "bundles": bundles_payload,
            "consolidated_email_draft_path": str(consolidated_path),
        }
        if args.as_json:
            print(json.dumps(batch_payload, indent=2))
        else:
            print(f"RENDERED {len(bundles_payload)} ADVISORIES -> {args.out_dir}")
            print(f"  Consolidated Email Draft: {consolidated_path}")
        return 0

    if args.command == "publish":
        try:
            pub = publish_advisory(
                args.preimage,
                args.ledger_dir,
                post_events=args.events,
                status_note=args.status_note,
                vendor_approved=args.vendor_approved,
            )
        except ValueError as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        pub_payload = {
            "advisory_id": pub.advisory_id,
            "sha3_512": pub.sha3_512,
            "ledger_date": pub.ledger_date,
            "markdown_path": str(pub.markdown_path),
            "preimage_path": str(pub.preimage_path),
        }
        if args.as_json:
            print(json.dumps(pub_payload, indent=2))
        else:
            print(f"PUBLISHED: {pub.advisory_id} (Day-0: {pub.ledger_date})")
            print(f"  Markdown: {pub.markdown_path}")
            print(f"  Preimage: {pub.preimage_path} (frozen Day-0 bytes)")
        return 0

    if args.command == "audit-repo":
        rep = audit_repository(args.ledger_dir, require_lean=args.require_lean)
        if args.as_json:
            print(json.dumps(rep, indent=2))
        elif rep["ok"]:
            print(
                f"AUDIT PASS: {rep['ledger_entries']} ledger commitments, "
                f"{rep['published_verified']} published advisories, "
                f"{rep['lean_proofs_verified']} Lean 4 counterexample proofs, and templates verified."
            )
        else:
            print("AUDIT FAIL:")
            for err in rep["errors"]:
                print(f"  - {err}")
        return 0 if rep["ok"] else 1

    if args.command == "eval-golden":
        rep = evaluate_golden_corpus(args.golden_jsonl)
        if args.as_json:
            print(json.dumps(rep, indent=2))
        elif rep["ok"]:
            print(f"GOLDEN EVAL PASS: {rep['passed_cases']}/{rep['total_cases']} ({rep['pass_rate']*100:.1f}%)")
        else:
            print(f"GOLDEN EVAL FAIL: {rep['passed_cases']}/{rep['total_cases']}")
            for f in rep["failures"]:
                print(f"  - {f['id']}: {f}")
        return 0 if rep["ok"] else 1

    if args.command == "preflight":
        manifest = preflight_target(
            args.repo,
            local_repo=args.local_repo,
            precedent_db=args.precedent_db,
            out_path=args.out,
        )
        if args.as_json:
            print(json.dumps(manifest, indent=2, ensure_ascii=False))
        else:
            print(
                f"PREFLIGHT {manifest['repo']}: GA={manifest['latest_ga_release']} "
                f"PVR={manifest['private_vulnerability_reporting']} "
                f"Issues/PRs={len(manifest['issues_and_prs'])} GHSAs={len(manifest['ghsas'])} "
                f"OSV={len(manifest['osv_vulns'])} Disclaimers={len(manifest['disclaimers'])} "
                f"Precedents={len(manifest['precedents'])}"
            )
        return 0

    if args.command == "safe-test":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        res = run_safe_repo_test(args.repo_dir, cmd, run_guarddog=args.guarddog)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            if res["blocked_reasons"]:
                for b in res["blocked_reasons"]:
                    print(f"BLOCKED: {b}", file=sys.stderr)
            if res["stdout"]:
                sys.stdout.write(res["stdout"])
            if res["stderr"]:
                sys.stderr.write(res["stderr"])
        return int(res["returncode"])

    if args.command == "variant-sweep":
        res = run_variant_sweep(args.repo_dir, rule_path=args.rule, pattern=args.pattern, lang=args.lang)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            print(f"VARIANT SWEEP: {res['match_count']} match(es)")
            for m in res["matches"]:
                print(f"  - {m['path']}:{m['start_line']}-{m['end_line']} [{m['check_id']}] {m['snippet']}")
        return 0 if res["ok"] else 1

    if args.command == "rubric-check":
        advisory = _load_json_file(args.preimage)
        manifest = _load_json_file(args.preflight) if args.preflight is not None else None
        res = rubric_check_advisory(
            advisory,
            preflight_manifest=manifest,
            repo_dir=args.repo_dir,
            strict=args.strict,
        )
        if args.as_json:
            print(json.dumps(res, indent=2))
        elif res["ok"]:
            print(f"RUBRIC PASS: {res['advisory_id']} ({res['warning_count']} warning(s))")
            for f in res["findings"]:
                print(f"  [{f['level'].upper()}] {f['check']}: {f['message']}")
        else:
            print(f"RUBRIC FAIL: {res['advisory_id']} ({res['error_count']} error(s), {res['warning_count']} warning(s))")
            for f in res["findings"]:
                print(f"  [{f['level'].upper()}] {f['check']}: {f['message']}")
        return 0 if res["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
