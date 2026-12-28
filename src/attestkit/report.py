"""Auditor-readable report formatting (text and canonical JSON)."""

from __future__ import annotations

from typing import Any, Mapping

from .core import TRUST_BOUNDARY, VerificationResult, canonical_json

__all__ = [
    "CONTROL_MAPPING",
    "VERDICT_SEMANTICS",
    "format_json",
    "format_text",
]

CONTROL_MAPPING: dict[str, str] = {
    "SOC 2 CC7.2": (
        "supports evidence for system monitoring by giving reproducible, "
        "tamper-evident telemetry anchors across publication cycles"
    ),
    "NIST SP 800-53 AU-9": (
        "supports evidence for protection of audit information once written to "
        "an off-host, Object-Locked anchor bucket"
    ),
    "ISO/IEC 27001:2022 A.8.15": (
        "supports evidence for logging integrity via cycle-slug pairing, "
        "Merkle roots, and per-check verdicts"
    ),
}

VERDICT_SEMANTICS: dict[str, str] = {
    "PASS": "All required checks completed successfully.",
    "WARN": "Partial verification: at least one check was skipped or incomplete; never a pass.",
    "FAIL": "Verifiable inconsistency: slug mismatch, altered leaf, broken chain, or missing anchor.",
}

TRUST_BOUNDARY_DETAIL = (
    "Trust boundary: " + TRUST_BOUNDARY
)


def result_to_dict(result: VerificationResult) -> dict[str, Any]:
    """Build a stable, auditor-facing JSON payload."""
    return {
        "schema": "attestkit/report-v2",
        "cycle_slug": result.cycle_slug,
        "score": result.score,
        "verdict": result.verdict,
        "cursor_state": result.cursor_state,
        "reason_codes": list(result.reason_codes),
        "anchor_key": result.anchor_key,
        "leaves_key": result.leaves_key,
        "prior_head_hash": result.prior_head_hash,
        "expected_head_hash": result.expected_head_hash,
        "checks": [
            {
                "name": c.name,
                "status": c.status,
                "passed": c.passed,
                "partial": c.partial,
                "skip": c.skip,
                "detail": c.detail,
            }
            for c in result.checks
        ],
        "verdict_semantics": VERDICT_SEMANTICS,
        "trust_boundary": TRUST_BOUNDARY,
        "control_mapping_hints": {
            k: v + "; does not grant certification or compliance guarantees."
            for k, v in CONTROL_MAPPING.items()
        },
        "replay_hint": (
            "attestkit verify --bucket <YOUR_BUCKET> --region <YOUR_REGION> "
            "--cycle " + (result.cycle_slug or "<YOUR_CYCLE_SLUG>")
        ),
    }


def format_json(result: VerificationResult, *, indent: int | None = None) -> str:
    """Return canonical JSON suitable for reproducibility bundles."""
    payload = result_to_dict(result)
    if indent is None:
        return canonical_json(payload)
    return json_dumps_pretty(payload, indent)


def json_dumps_pretty(payload: Mapping[str, Any], indent: int) -> str:
    import json

    return json.dumps(payload, sort_keys=True, indent=indent, ensure_ascii=False)


def format_text(result: VerificationResult) -> str:
    """Return a human-readable report with explicit PASS/WARN/FAIL semantics."""
    lines: list[str] = []
    lines.append("AttestKit verification report")
    lines.append("=" * 60)
    lines.append(f"cycle_slug : {result.cycle_slug or '<unknown>'}")
    lines.append(f"score      : {result.score}/100")
    verdict_label = "WARN / partial" if result.verdict == "WARN" else result.verdict
    lines.append(f"verdict    : {verdict_label}")
    lines.append(f"cursor     : {result.cursor_state}")
    if result.anchor_key:
        lines.append(f"anchor_key : {result.anchor_key}")
    if result.leaves_key:
        lines.append(f"leaves_key : {result.leaves_key}")
    if result.reason_codes:
        lines.append("reasons    : " + ", ".join(result.reason_codes))
    lines.append("")
    lines.append("Checks")
    lines.append("-" * 60)
    for check in result.checks:
        label = check.status
        if check.partial:
            label += " (partial)"
        lines.append(f"  {check.name:<26} {label:<14} {check.detail}")
    lines.append("")
    lines.append("Verdict semantics")
    lines.append("-" * 60)
    for status, meaning in VERDICT_SEMANTICS.items():
        lines.append(f"  {status:<6} {meaning}")
    lines.append("")
    lines.append(TRUST_BOUNDARY_DETAIL)
    lines.append("")
    lines.append("Control mapping hints (supports evidence for; no certification claims)")
    lines.append("-" * 60)
    for control, hint in CONTROL_MAPPING.items():
        lines.append(f"  {control}: {hint}.")
    lines.append("")
    lines.append("Replay (off-host, read-only GetObject)")
    lines.append(
        "  attestkit verify --bucket <YOUR_BUCKET> --region <YOUR_REGION> "
        f"--cycle {result.cycle_slug or '<YOUR_CYCLE_SLUG>'}"
    )
    return "\n".join(lines)
