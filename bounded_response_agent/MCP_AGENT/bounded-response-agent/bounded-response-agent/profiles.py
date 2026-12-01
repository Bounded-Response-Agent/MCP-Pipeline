"""Trusted environment profiles and validation for SOC incident imports."""

import os
import re
from pathlib import Path
from typing import Any, cast

from response_logic import Scenario

ROOT = Path(__file__).resolve().parent
PROFILES = {"shipboard": ROOT / "data/v2", "enterprise": ROOT / "data/enterprise"}


def profile_path(key: str) -> Path:
    if key not in PROFILES:
        raise ValueError("Unknown environment profile.")
    return PROFILES[key]


def scenario_from_environment() -> Scenario:
    profile = os.environ.get("BRA_PROFILE", "shipboard")
    case_file = os.environ.get("BRA_CASE_FILE")
    return Scenario(profile_path(profile), case_file=case_file)


def _string_keyed_dict(value: object, error: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError(error)
    entries = cast(dict[object, object], value)
    if not all(isinstance(key, str) for key in entries):
        raise ValueError(error)
    return cast(dict[str, object], value)


def validate_case(body: object, scenario: Scenario) -> dict[str, Any]:
    body = _string_keyed_dict(body, "The SOC handoff must be a JSON object.")
    required: dict[str, str] = {}
    for key, size in {"case_id": 80, "title": 140, "summary": 1200, "produced_by": 100}.items():
        value = body.get(key)
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= size:
            raise ValueError(f"Provide {key} with up to {size} characters.")
        required[key] = value
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", required["case_id"]):
        raise ValueError("Use letters, numbers, dots, underscores, or hyphens in the case ID.")
    raw_findings = body.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Provide between 1 and 12 findings.")
    findings = cast(list[object], raw_findings)
    if not 1 <= len(findings) <= 12:
        raise ValueError("Provide between 1 and 12 findings.")
    seen: set[str] = set()
    clean: list[dict[str, Any]] = []
    for raw_finding in findings:
        finding = _string_keyed_dict(raw_finding, "Each finding must be an object.")
        identifier, claim = finding.get("id"), finding.get("claim")
        confidence, evidence = finding.get("confidence"), finding.get("evidence")
        if not isinstance(identifier, str) or not 1 <= len(identifier) <= 80 or identifier in seen:
            raise ValueError("Each finding needs a unique ID.")
        if not isinstance(claim, str) or not 1 <= len(claim.strip()) <= 600:
            raise ValueError("Each finding needs a claim of up to 600 characters.")
        if type(confidence) not in (int, float):
            raise ValueError("Finding confidence must be between 0 and 1.")
        numeric_confidence = cast(int | float, confidence)
        if not 0 <= numeric_confidence <= 1:
            raise ValueError("Finding confidence must be between 0 and 1.")
        if not isinstance(evidence, list):
            raise ValueError("Each finding needs 1–10 evidence strings.")
        evidence_items = cast(list[object], evidence)
        if not 1 <= len(evidence_items) <= 10:
            raise ValueError("Each finding needs 1–10 evidence strings.")
        evidence_values: list[str] = []
        for item in evidence_items:
            if not isinstance(item, str) or not 1 <= len(item.strip()) <= 600:
                raise ValueError("Each finding needs 1–10 evidence strings.")
            evidence_values.append(item)
        kind = finding.get("kind")
        if not isinstance(kind, str) or kind not in ("threat", "assessment"):
            raise ValueError("Finding kind must be threat or assessment.")
        row: dict[str, Any] = {
            "id": identifier,
            "claim": claim,
            "confidence": numeric_confidence,
            "evidence": evidence_values,
            "kind": kind,
        }
        seen.add(identifier)
        for key, allowed in (
            ("affected_assets", scenario.devices),
            ("affected_accounts", scenario.accounts),
            ("related_flows", scenario.flows),
        ):
            raw_values = finding.get(key, [])
            if not isinstance(raw_values, list):
                raise ValueError(f"{key} must reference known assets in the selected environment.")
            values = cast(list[object], raw_values)
            references: list[str] = []
            for value in values:
                if not isinstance(value, str) or value not in allowed:
                    raise ValueError(f"{key} must reference known assets in the selected environment.")
                references.append(value)
            row[key] = list(dict.fromkeys(references))
        if kind == "threat" and not any(row[key] for key in ("affected_assets", "affected_accounts", "related_flows")):
            raise ValueError("Each threat must identify at least one affected asset, account, or flow.")
        clean.append(row)
    if len({v for row in clean for v in row["related_flows"] + row["affected_accounts"]}) > 6:
        raise ValueError("Split this handoff into cases with up to six flow and account targets.")
    return {**required, "findings": clean}
