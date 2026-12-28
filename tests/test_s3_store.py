"""S3 transport tests (lazy boto3, strict cycle-slug pairing, gzip JSON)."""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

from attestkit import s3_store
from conftest import SRC


def _anchor_key(slug: str) -> str:
    return f"merkle-v2-{slug}.json"


def _leaves_key(slug: str, *, compressed: bool = False) -> str:
    suffix = ".json.gz" if compressed else ".json"
    return f"merkle-v2-leaves-{slug}{suffix}"


def _head_key(slug: str) -> str:
    return f"chain-head-{slug}.json"


def test_extract_cycle_slug_from_anchor_and_leaves_keys():
    assert s3_store.extract_cycle_slug(f"anchors/2026/06/15/{_anchor_key('cyc-002')}") == "cyc-002"
    assert (
        s3_store.extract_cycle_slug(f"anchors/2026/06/15/{_leaves_key('cyc-002', compressed=True)}")
        == "cyc-002"
    )
    assert s3_store.extract_cycle_slug(f"anchors/2026/06/15/{_head_key('cyc-001')}") == "cyc-001"
    slug = "cyc-001"
    assert s3_store.extract_cycle_slug(f"telemetry/events-{slug}.jsonl.gz") is None
    assert s3_store.extract_cycle_slug(_leaves_key("cyc-003")) == "cyc-003"


def test_pair_by_cycle_matches_exact_slug_only():
    anchor = f"anchors/2026/06/15/{_anchor_key('cyc-003')}"
    leaves = [f"anchors/2026/06/15/{_leaves_key(s, compressed=True)}" for s in ("cyc-001", "cyc-002", "cyc-003")]
    assert s3_store.pair_by_cycle(anchor, leaves) == leaves[2]
    assert s3_store.pair_by_cycle(anchor, leaves[:2]) is None
    assert s3_store.pair_by_cycle("unrelated.json", leaves) is None


def test_pair_by_cycle_never_picks_newest_by_timestamp():
    # Newer leaf set is listed first; exact slug must still win.
    anchor = f"anchors/2026/06/15/13:43:55Z/{_anchor_key('cyc-001')}"
    leaves = [
        f"anchors/2026/06/15/13:43:55Z/{_leaves_key('cyc-003', compressed=True)}",
        f"anchors/2026/06/15/13:40:48Z/{_leaves_key('cyc-001', compressed=True)}",
    ]
    assert s3_store.pair_by_cycle(anchor, leaves) == leaves[1]


def test_pair_by_cycle_accepts_plain_json_local_fixtures(fixtures_dir: Path):
    anchor_key = _anchor_key("cyc-002")
    leaf_keys = [_leaves_key(s) for s in ("cyc-001", "cyc-002", "cyc-003")]
    assert s3_store.pair_by_cycle(anchor_key, leaf_keys) == _leaves_key("cyc-002")


def test_s3_store_module_import_does_not_import_boto3():
    script = (
        "import sys; sys.path.insert(0, r'" + str(SRC) + "'); "
        "import attestkit.s3_store; "
        "assert 'boto3' not in sys.modules; print('CLEAN')"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "CLEAN" in proc.stdout


def test_load_gzip_json_and_plain_json_local(fixtures_dir: Path):
    plain = s3_store.load_json_file(fixtures_dir / _head_key("cyc-001"))
    assert plain["cycle_slug"] == "cyc-001"
    gz_path = fixtures_dir / _leaves_key("cyc-001", compressed=True)
    gz_path.write_bytes(gzip.compress(json.dumps({"cycle_slug": "cyc-001"}).encode("utf-8")))
    try:
        loaded = s3_store.load_json_file(gz_path)
        assert loaded == {"cycle_slug": "cyc-001"}
    finally:
        gz_path.unlink()


def test_list_and_load_via_fake_boto3_client(monkeypatch):
    payload = json.dumps({"cycle_slug": "cyc-003", "head_hash": "a" * 64}).encode("utf-8")
    gz_payload = gzip.compress(payload)
    anchor_key = "anchors/" + _anchor_key("cyc-003")
    leaves_key = "anchors/" + _leaves_key("cyc-003", compressed=True)

    class FakePaginator:
        def paginate(self, **_kwargs):
            return [{"Contents": [
                {"Key": anchor_key},
                {"Key": leaves_key},
                {"Key": "anchors/other.txt"},
            ]}]

    class FakeBody:
        def __init__(self, data: bytes):
            self._data = data

        def read(self) -> bytes:
            return self._data

    class FakeClient:
        def get_paginator(self, _op):
            return FakePaginator()

        def get_object(self, **kwargs):
            raw = gz_payload if kwargs["Key"].endswith(".gz") else payload
            return {"Body": FakeBody(raw)}

    monkeypatch.setattr(s3_store, "_client", lambda _region: FakeClient())
    anchors = s3_store.list_anchor_keys("verify-bucket", "verify-region", "anchors/")
    leaves = s3_store.list_leaf_keys("verify-bucket", "verify-region", "anchors/")
    assert anchors == [anchor_key]
    assert leaves == [leaves_key]
    assert s3_store.load_anchor("verify-bucket", "verify-region", anchors[0]).cycle_slug == "cyc-003"
    assert s3_store.load_leaves("verify-bucket", "verify-region", leaves[0]).cycle_slug == "cyc-003"
