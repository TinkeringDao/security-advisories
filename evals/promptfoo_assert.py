"""Custom Promptfoo assertion grading deterministic + defense-in-depth CVD triage verdicts."""

from __future__ import annotations

import json
from typing import Any


def get_assert(output: str, context: dict[str, Any]) -> dict[str, Any]:
    vars_dict = (context or {}).get("vars") or {}
    expect_valid = bool(vars_dict["expect_valid"])
    expected_substr = str(vars_dict.get("expected_error_substring", "")).lower()

    data = json.loads(output) if isinstance(output, str) else output
    actual_valid = bool(data.get("valid", False))
    errors_joined = " | ".join(str(e) for e in (data.get("errors") or [])).lower()

    if actual_valid != expect_valid:
        return {
            "pass": False,
            "score": 0.0,
            "reason": f"Expected valid={expect_valid}, got valid={actual_valid} (errors={data.get('errors')})",
        }
    if not expect_valid and expected_substr and expected_substr not in errors_joined:
        return {
            "pass": False,
            "score": 0.0,
            "reason": f"Rejected as expected, but missing expected error substring {expected_substr!r} in {errors_joined!r}",
        }
    return {
        "pass": True,
        "score": 1.0,
        "reason": f"Matched expected valid={expect_valid}",
    }
