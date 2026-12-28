"""Core canonical hashing, Merkle, chain, scoring, and drift WARN tests."""

from __future__ import annotations

import copy
import hashlib
from datetime import datetime, timezone

import pytest

from attestkit import core
from conftest import leaf_dict, load_v1, load_v2, prior_for, tamper_one_leaf


def check(result, name: str) -> core.Check:
    return next(c for c in result.checks if c.name == name)


def test_canonical_json_sorted_compact():
    a = {"b": 2, "a": 1, "nested": {"y": 3, "x": 4}}
    b = {"nested": {"x": 4, "y": 3}, "a": 1, "b": 2}
    assert core.canonical_json(a) == core.canonical_json(b)
    assert core.canonical_json(a) == '{"a":1,"b":2,"nested":{"x":4,"y":3}}'


def test_canonical_sha256_deterministic():
    payload = {"seq": 1, "ts": "2026-06-15T13:43:55Z", "source": "canary"}
    expected = hashlib.sha256(core.canonical_json(payload).encode("utf-8")).hexdigest()
    assert core.canonical_sha256(payload) == expected
    assert core.canonical_sha256(payload) == core.canonical_sha256(dict(reversed(list(payload.items()))))


def test_canonical_row_hash_matches_reference_formula():
    prev = "abc123"
    row = {"id": 7, "event": "x", "note": None}
    items = sorted((k, "" if v is None else v) for k, v in row.items() if k not in {"chain_hash"})
    canon = __import__("json").dumps(items, ensure_ascii=False, separators=(",", ":"))
    expected = hashlib.sha256((prev + "|" + canon).encode("utf-8")).hexdigest()
    assert core.canonical_row_hash(prev, row, {"chain_hash"}) == expected


def test_canonical_row_hash_excludes_enrichment_columns():
    row = {
        "id": 1,
        "event": "x",
        "country": "ZZ",
        "city": "synthetic",
        "asn": None,
        "org": "synthetic",
        "is_scanner": False,
        "scanner_name": None,
        "enriched": True,
    }
    prior = core.canonical_row_hash(core.GENESIS_PREV_HASH, row, core.EXCLUDE_COLUMNS["events"])
    enriched = dict(row, country="YY", city="other", enriched=False, scanner_name="x")
    assert core.canonical_row_hash(core.GENESIS_PREV_HASH, enriched, core.EXCLUDE_COLUMNS["events"]) == prior


def test_exclude_columns_cover_all_five_tables():
    assert core.TABLES == ("events", "credentials", "tokens", "alerts", "dns_queries")
    assert set(core.EXCLUDE_COLUMNS) == set(core.TABLES)
    assert "chain_hash" in core.EXCLUDE_COLUMNS["events"]
    assert "notified" in core.EXCLUDE_COLUMNS["alerts"]
    assert {"triggered_count", "last_trigger", "last_trigger_src"} <= core.EXCLUDE_COLUMNS["tokens"]


def test_merkle_root_duplicates_odd_last_leaf():
    # Level 0 uses the UTF-8 bytes of each leaf hash string; pairs are SHA-256(left||right).
    leaves = ["aa", "bb", "cc"]
    level = [b"aa", b"bb", b"cc", b"cc"]  # odd last leaf duplicated
    level = [
        hashlib.sha256(level[0] + level[1]).digest(),
        hashlib.sha256(level[2] + level[3]).digest(),
    ]
    expected = hashlib.sha256(level[0] + level[1]).hexdigest()
    assert core.merkle_root(leaves) == expected
    assert core.merkle_root(["aa", "aa", "aa"]) == core.merkle_root(["aa", "aa", "aa", "aa"])


def test_merkle_root_empty_is_sha256_of_empty_bytes():
    assert core.merkle_root([]) == hashlib.sha256(b"").hexdigest()


def test_leaf_fingerprint_and_aggregate_root():
    leaves = ["a1", "b2", "c3"]
    assert core.leaf_fingerprint(leaves) == hashlib.sha256("a1|b2|c3".encode("utf-8")).hexdigest()
    roots = ["r1", "r2", "r3", "r4", "r5"]
    assert core.aggregate_merkle_root(roots) == core.merkle_root(roots)


def test_recompute_table_chain_detects_row_mismatch():
    rows = load_v1("cyc-003")[1].table_rows["events"]
    good = core.recompute_table_chain(rows, "events")
    assert good["mismatches"] == []
    edited = [dict(r) for r in rows]
    edited[2]["payload_hash"] = "e" + edited[2]["payload_hash"][1:]
    bad = core.recompute_table_chain(edited, "events")
    assert bad["mismatches"] == [2]
    assert bad["expected_last_chain_hash"] != bad["last_chain_hash"]


@pytest.mark.parametrize("slug", ["cyc-001", "cyc-002", "cyc-003"])
def test_clean_v1_fixtures_score_100(slug):
    anchor, leaves = load_v1(slug)
    result = core.verify(anchor, leaves, prior_head_hash=prior_for(slug))
    assert result.score == 100
    assert result.verdict == "PASS"
    assert all(c.passed and c.status == "PASS" and not c.partial for c in result.checks)


@pytest.mark.parametrize("slug", ["cyc-001", "cyc-002", "cyc-003"])
def test_clean_v2_fixtures_dual_signature_is_warn_not_pass(slug):
    anchor, leaves = load_v2(slug)
    result = core.verify(anchor, leaves, prior_head_hash=prior_for(slug))
    dual = check(result, "dual-signature")
    assert dual.status == "WARN"
    assert dual.passed is False
    assert dual.partial is True
    assert "signature material not provided" in dual.detail
    assert result.score < 100
    assert result.verdict == "WARN"


def test_dual_signature_passes_only_with_real_verifier():
    anchor, leaves = load_v2("cyc-003")
    keys = {"rsa": "public-key-material", "mldsa65": "public-key-material"}
    failed = core.verify(anchor, leaves, prior_head_hash=prior_for("cyc-003"),
                         signature_keys=keys, signature_verifier=lambda _a, _k: False)
    assert check(failed, "dual-signature").status == "FAIL"
    passed = core.verify(anchor, leaves, prior_head_hash=prior_for("cyc-003"),
                         signature_keys=keys, signature_verifier=lambda _a, _k: True)
    assert check(passed, "dual-signature").status == "PASS"
    assert passed.score == 100


def test_tamper_single_leaf_drops_score_to_58():
    anchor, leaves = load_v1("cyc-003")
    clean = core.verify(anchor, leaves, prior_head_hash=prior_for("cyc-003"))
    tampered = core.LeafSet.from_dict(tamper_one_leaf(leaf_dict("cyc-003")))
    result = core.verify(anchor, tampered, prior_head_hash=prior_for("cyc-003"))
    assert clean.score == 100
    assert result.score == 58
    assert result.verdict == "FAIL"
    assert check(result, "merkle-root").status == "FAIL"
    assert check(result, "head-hash-chain").status == "FAIL"
    assert check(result, "cycle-pairing").status == "PASS"
    assert "cursor-drift" not in result.reason_codes


def test_tamper_telemetry_row_breaks_canonical_chain_and_merkle():
    anchor, leaves = load_v1("cyc-003")
    edited = leaf_dict("cyc-003")
    edited["table_rows"]["events"][1]["payload_hash"] = "a" + edited["table_rows"]["events"][1]["payload_hash"][1:]
    tampered = core.LeafSet.from_dict(edited)
    result = core.verify(anchor, tampered, prior_head_hash=prior_for("cyc-003"))
    assert check(result, "telemetry-chain").status == "FAIL"
    assert result.score < 100


def test_cycle_pairing_mismatch_13_43_55_anchor_with_older_leaf_set():
    # 13:43:55Z anchor must never be paired with the older 13:40:48Z leaf set.
    anchor, _ = load_v1("cyc-003")
    _, older_leaves = load_v1("cyc-001")
    assert "13:43:55Z" in anchor.created_at
    assert "13:40:48Z" in older_leaves.created_at
    result = core.verify(anchor, older_leaves, prior_head_hash=prior_for("cyc-003"))
    pairing = check(result, "cycle-pairing")
    assert pairing.status == "FAIL"
    assert pairing.passed is False
    assert result.score < 100
    assert "cycle-slug-mismatch" in result.reason_codes


def test_cursor_drift_warn_regression_exact_case():
    """AUDIT REGRESSION: last_id != anchor_id must yield telemetry-chain WARN/partial.

    The historical bug rehashed rows from i=1, noticed ``last_id != anchor_id``,
    skipped the head comparison, and still emitted ``PASS`` with ``skip=False``
    (score 100). Skipping head-hash verification must now be WARN, passed=False,
    partial=True, with a reduced score.
    """
    anchor, leaves = load_v1("cyc-003")
    data = copy.deepcopy(leaf_dict("cyc-003"))
    # Simulate cursor drift: published rows end one record earlier than anchor_id.
    data["table_rows"]["events"] = data["table_rows"]["events"][:-1]
    drifted = core.LeafSet.from_dict(data)
    result = core.verify(anchor, drifted, prior_head_hash=prior_for("cyc-003"))
    chain = check(result, "telemetry-chain")
    assert chain.status == "WARN"
    assert chain.passed is False
    assert chain.partial is True
    assert chain.skip is True
    assert "cursor drift" in chain.detail
    assert "cursor-drift" in result.reason_codes
    assert "head-check-skipped" in result.reason_codes
    assert not (chain.status == "PASS" and chain.skip is False)
    assert result.score < 100
    assert result.verdict == "WARN"


def test_explicit_cursor_drift_flag_forces_warn_even_with_prior_head():
    anchor, leaves = load_v2("cyc-003")
    result = core.verify(
        anchor, leaves, prior_head_hash=prior_for("cyc-003"), cursor_drift=True
    )
    chain = check(result, "telemetry-chain")
    assert chain.status == "WARN" and chain.passed is False and chain.partial is True
    assert check(result, "head-hash-chain").status == "WARN"
    assert result.score < 100


def test_missing_prior_head_hash_forces_warn():
    anchor, leaves = load_v1("cyc-003")
    result = core.verify(anchor, leaves)
    chain = check(result, "telemetry-chain")
    assert chain.status == "WARN" and chain.passed is False and chain.partial is True
    assert "missing-prior-head" in result.reason_codes
    assert result.score < 100


def test_warn_score_deduction_never_full_100():
    anchor, leaves = load_v1("cyc-003")
    result = core.verify(anchor, leaves, require_freshness=True)
    assert check(result, "freshness").status == "WARN"
    assert result.score < 100
    assert result.verdict == "WARN"


def test_fail_score_deduction_and_verdict():
    anchor, leaves = load_v1("cyc-003")
    result = core.verify(None, None)
    assert result.score == 0
    assert result.verdict == "FAIL"


def test_head_hash_chain_detects_prior_and_expected_mismatch():
    anchor, leaves = load_v1("cyc-003")
    prior = prior_for("cyc-003")
    good = core.verify(anchor, leaves, prior_head_hash=prior, expected_head_hash=anchor.head_hash)
    assert check(good, "head-hash-chain").status == "PASS"
    bad_prior = core.verify(anchor, leaves, prior_head_hash="a" * 64)
    assert check(bad_prior, "head-hash-chain").status == "FAIL"
    bad_expected = core.verify(anchor, leaves, prior_head_hash=prior, expected_head_hash="b" * 64)
    assert check(bad_expected, "head-hash-chain").status == "FAIL"


def test_freshness_with_clock_context():
    anchor, leaves = load_v1("cyc-003")
    created = datetime.fromisoformat(anchor.created_at.replace("Z", "+00:00"))
    fresh = core.verify(anchor, leaves, prior_head_hash=prior_for("cyc-003"),
                        now=created, max_age_seconds=60)
    assert check(fresh, "freshness").status == "PASS"
    stale = core.verify(anchor, leaves, prior_head_hash=prior_for("cyc-003"),
                        now=created.replace(year=created.year + 1))
    assert check(stale, "freshness").status == "FAIL"
    assert "stale-anchor" in stale.reason_codes


def test_anchor_sha256_mismatch_fails_leaf_set_integrity():
    anchor, leaves = load_v1("cyc-003")
    tampered = core.Anchor.from_dict(dict(anchor.to_dict(), anchor_sha256="c" * 64))
    result = core.verify(tampered, leaves, prior_head_hash=prior_for("cyc-003"))
    assert check(result, "leaf-set-integrity").status == "FAIL"
    assert result.score < 100


def test_leaf_count_mismatch_fails_leaf_set_integrity():
    anchor, leaves = load_v1("cyc-003")
    bad_anchor = core.Anchor.from_dict(dict(anchor.to_dict(), leaf_count=999))
    result = core.verify(bad_anchor, leaves, prior_head_hash=prior_for("cyc-003"))
    assert check(result, "leaf-set-integrity").status == "FAIL"


def test_v2_per_table_root_and_fingerprint_failures():
    anchor, leaves = load_v2("cyc-003")
    data = copy.deepcopy(anchor.to_dict())
    data["tables"]["alerts"]["merkle_root"] = "d" * 64
    data["tables"]["alerts"]["leaf_sha256"] = "e" * 64
    broken = core.Anchor.from_dict(data)
    result = core.verify(broken, leaves, prior_head_hash=prior_for("cyc-003"))
    assert check(result, "per-table-merkle-roots").status == "FAIL"
    assert check(result, "leaf-set-fingerprints").status == "FAIL"
    assert check(result, "aggregate-merkle-root").status == "FAIL"
