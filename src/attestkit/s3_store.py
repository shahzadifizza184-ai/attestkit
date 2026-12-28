"""S3 transport for anchors and leaf sets.

``boto3`` is imported lazily inside functions only, so ``core``, ``report``, and
the CLI can run offline with zero AWS SDK installed. All bucket, region, and
prefix arguments are required: no real environment values are embedded.
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any

from .core import Anchor, LeafSet

__all__ = [
    "ANCHOR_KEY_RE",
    "LEAVES_KEY_RE",
    "extract_cycle_slug",
    "list_anchor_keys",
    "load_anchor",
    "load_leaves",
    "load_gzip_json",
    "load_json_file",
    "pair_by_cycle",
]

# Generic key layout (date segments optional for flat local fixtures):
#   anchors/YYYY/MM/DD/chain-head-<slug>.json
#   anchors/YYYY/MM/DD/merkle-v2-<slug>.json
#   anchors/YYYY/MM/DD/merkle-v2-leaves-<slug>.json.gz
#   telemetry/YYYY/MM/DD/<table>-<slug>.jsonl.gz
_ANCHOR_KEY_RE = re.compile(
    r"(?:^|/)(?:merkle-v2|chain-head)-(?!leaves-)(?P<slug>[A-Za-z0-9][A-Za-z0-9_-]*)\.json$"
)
_LEAVES_KEY_RE = re.compile(
    r"(?:^|/)merkle-v2-leaves-(?P<slug>[A-Za-z0-9][A-Za-z0-9_-]*)\.json(?:\.gz)?$"
)
ANCHOR_KEY_RE = _ANCHOR_KEY_RE
LEAVES_KEY_RE = _LEAVES_KEY_RE


def extract_cycle_slug(key: str) -> str | None:
    """Extract <slug> from an anchor or leaves key, or return None."""
    for pattern in (_ANCHOR_KEY_RE, _LEAVES_KEY_RE):
        match = pattern.search(key)
        if match:
            return match.group("slug")
    return None


def _client(region: str) -> Any:
    # Lazy import: core/offline mode must work without boto3 installed.
    import boto3  # type: ignore[import-not-found]

    return boto3.client("s3", region_name=region)


def list_anchor_keys(bucket: str, region: str, prefix: str) -> list[str]:
    """List anchor object keys under ``prefix``, sorted lexicographically."""
    client = _client(region)
    paginator = client.get_paginator("list_objects_v2")
    keys: list[str] = []
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", ()):
            key = obj["Key"]
            if _ANCHOR_KEY_RE.search(key):
                keys.append(key)
    return sorted(keys)


def list_leaf_keys(bucket: str, region: str, prefix: str) -> list[str]:
    """List leaf-set object keys under ``prefix`` (supports .json.gz and .json)."""
    client = _client(region)
    paginator = client.get_paginator("list_objects_v2")
    keys: list[str] = []
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", ()):
            key = obj["Key"]
            if _LEAVES_KEY_RE.search(key):
                keys.append(key)
    return sorted(keys)


def _decode_json_bytes(raw: bytes, key: str) -> dict[str, Any]:
    if key.endswith(".gz") or raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def load_json_file(path: str | Path) -> dict[str, Any]:
    """Read a local JSON (or gzipped JSON) fixture without importing boto3."""
    file_path = Path(path)
    return _decode_json_bytes(file_path.read_bytes(), file_path.name)


def load_gzip_json(bucket: str, region: str, key: str) -> dict[str, Any]:
    """Fetch a JSON object, transparently decompressing gzip payloads."""
    response = _client(region).get_object(Bucket=bucket, Key=key)
    raw = response["Body"].read()
    return _decode_json_bytes(raw, key)


def load_anchor(bucket: str, region: str, key: str) -> Anchor:
    """Load and parse one anchor object (v1 chain-head or v2 merkle-v2)."""
    data = load_gzip_json(bucket, region, key)
    return Anchor.from_dict(data, source_key=key)


def load_leaves(bucket: str, region: str, key: str) -> LeafSet:
    """Load and parse a leaf-set object (gzip JSON or plain JSON)."""
    data = load_gzip_json(bucket, region, key)
    return LeafSet.from_dict(data, source_key=key)


def pair_by_cycle(anchor_key: str, all_leaf_keys: list[str] | tuple[str, ...]) -> str | None:
    """Return the leaf key whose exact <slug> equals the anchor's <slug>.

    Pairing by cycle slug (never "newest object by timestamp") is essential:
    Object Lock makes partial publications permanent, and timestamp pairing can
    silently bind a newer anchor to an older leaf set.
    """
    anchor_match = _ANCHOR_KEY_RE.search(anchor_key)
    if anchor_match is None:
        return None
    slug = anchor_match.group("slug")
    for leaf_key in all_leaf_keys:
        leaf_match = _LEAVES_KEY_RE.search(leaf_key)
        if leaf_match and leaf_match.group("slug") == slug:
            return leaf_key
    return None
