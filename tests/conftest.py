"""Shared synthetic fixture helpers for the AttestKit test suite."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "demo" / "fixtures"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from attestkit import core, s3_store  # noqa: E402


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


def load_v1(slug: str) -> tuple[core.Anchor, core.LeafSet]:
    anchor = core.Anchor.from_dict(s3_store.load_json_file(FIXTURES / f"chain-head-{slug}.json"))
    leaves = core.LeafSet.from_dict(
        s3_store.load_json_file(FIXTURES / f"merkle-v2-leaves-{slug}.json")
    )
    return anchor, leaves


def load_v2(slug: str) -> tuple[core.Anchor, core.LeafSet]:
    anchor = core.Anchor.from_dict(s3_store.load_json_file(FIXTURES / f"merkle-v2-{slug}.json"))
    leaves = core.LeafSet.from_dict(
        s3_store.load_json_file(FIXTURES / f"merkle-v2-leaves-{slug}.json")
    )
    return anchor, leaves


def prior_for(slug: str) -> str:
    """Deterministic prior head hash for a clean fixture cycle."""
    if slug == "cyc-001":
        return core.GENESIS_PREV_HASH
    return load_v1(f"cyc-{int(slug[-3:]) - 1:03d}")[0].head_hash


def leaf_dict(slug: str) -> dict:
    return s3_store.load_json_file(FIXTURES / f"merkle-v2-leaves-{slug}.json")


def tamper_one_leaf(leaves: dict, index: int = 4) -> dict:
    edited = copy.deepcopy(leaves)
    first = edited["leaves"][index][0]
    edited["leaves"][index] = ("e" if first != "e" else "f") + edited["leaves"][index][1:]
    return edited
