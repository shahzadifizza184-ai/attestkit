"""Auditor report formatting and trust-boundary statement tests."""

from __future__ import annotations

import json

from attestkit import core, report
from conftest import load_v1, prior_for


def _result():
    anchor, leaves = load_v1("cyc-003")
    return core.verify(anchor, leaves, prior_head_hash=prior_for("cyc-003"))


def test_report_text_contains_trust_boundary_statements():
    text = report.format_text(_result())
    for phrase in (
        "once written to the off-host S3 anchor",
        "does NOT prove the host was uncompromised before writing telemetry",
        "does NOT prove a canary fired if no telemetry was generated",
        "complements rather than replaces CloudTrail",
        "SOC 2 CC7.2",
        "NIST SP 800-53 AU-9",
        "ISO/IEC 27001:2022 A.8.15",
        "supports evidence for",
    ):
        assert phrase in text
    assert "certification or compliance guarantees" in text
    assert "score      : 100" in text
    assert "verdict    : PASS" in text


def test_report_text_verdict_semantics_and_partial_label():
    anchor, leaves = load_v1("cyc-003")
    partial = core.verify(anchor, leaves, require_freshness=True)
    text = report.format_text(partial)
    assert "WARN / partial" in text
    assert "never a pass" in text
    assert "freshness" in text
    assert "(partial)" in text


def test_report_json_is_canonical_and_complete():
    result = _result()
    text = report.format_json(result)
    assert text == core.canonical_json(json.loads(text))
    payload = json.loads(text)
    assert payload["score"] == 100
    assert payload["verdict"] == "PASS"
    assert payload["trust_boundary"] == core.TRUST_BOUNDARY
    assert {c["name"] for c in payload["checks"]} == {
        "cycle-pairing", "leaf-set-integrity", "merkle-root",
        "head-hash-chain", "telemetry-chain",
    }
    assert all({"name", "status", "passed", "partial", "skip", "detail"} <= set(c) for c in payload["checks"])
    assert set(payload["control_mapping_hints"]) == {
        "SOC 2 CC7.2", "NIST SP 800-53 AU-9", "ISO/IEC 27001:2022 A.8.15"
    }
    assert all("supports evidence for" in v for v in payload["control_mapping_hints"].values())
    assert "<YOUR_BUCKET>" in payload["replay_hint"]


def test_report_json_flags_drift_as_partial_not_passed():
    anchor, leaves = load_v1("cyc-003")
    result = core.verify(anchor, leaves, cursor_drift=True)
    payload = json.loads(report.format_json(result))
    chain = next(c for c in payload["checks"] if c["name"] == "telemetry-chain")
    assert chain["status"] == "WARN"
    assert chain["passed"] is False
    assert chain["partial"] is True
    assert chain["skip"] is True
    assert payload["score"] < 100
