"""Command-line entrypoint for AttestKit (offline-first, no top-level boto3)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Sequence

from . import core, report, s3_store
from .core import Anchor, LeafSet, VerificationResult

__all__ = ["main", "build_parser", "run_local", "run_s3"]

PLACEHOLDER_BUCKET = "<YOUR_BUCKET>"
PLACEHOLDER_REGION = "<YOUR_REGION>"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="attestkit",
        description="Off-host Merkle integrity verifier for anchored telemetry.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="Verify anchors against cycle-paired leaf sets.")
    verify.add_argument("--bucket", default=PLACEHOLDER_BUCKET, help="Anchor bucket name.")
    verify.add_argument("--region", default=PLACEHOLDER_REGION, help="Anchor bucket region.")
    verify.add_argument("--prefix", default="", help="S3 key prefix to scan.")
    verify.add_argument("--cycle", default=None, help="Verify only this exact cycle slug.")
    verify.add_argument(
        "--local-fixtures",
        default=None,
        help="Offline fixture directory; no AWS calls, credentials, or boto3 required.",
    )
    verify.add_argument("--format", choices=("text", "json"), default="text")
    verify.add_argument("--output", default=None, help="Write the report to PATH.")
    verify.add_argument("--prior-head", default=None, help="Explicit prior head hash.")
    verify.add_argument("--expected-head", default=None, help="Explicit expected head hash.")
    verify.add_argument(
        "--anchor-kind",
        choices=("auto", "v1", "v2"),
        default="auto",
        help="Which anchor shape to use when both exist for a cycle (default: auto -> v2).",
    )
    verify.add_argument(
        "--require-freshness",
        action="store_true",
        help="Report a WARN/partial freshness check when no clock context is supplied.",
    )
    verify.add_argument(
        "--signature-keys",
        default=None,
        help="Optional JSON file with public signature keys (never fabricated).",
    )
    return parser


def _load_local(fixture_dir: Path, key: str) -> dict[str, Any]:
    # Local loader never touches boto3, so --local-fixtures works fully offline.
    return s3_store.load_json_file(fixture_dir / Path(key).name)


def _collect_local_keys(fixture_dir: Path) -> tuple[list[str], list[str]]:
    anchor_keys: list[str] = []
    leaf_keys: list[str] = []
    for path in sorted(fixture_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(fixture_dir).as_posix()
        if s3_store.ANCHOR_KEY_RE.search(rel):
            anchor_keys.append(rel)
        elif s3_store.LEAVES_KEY_RE.search(rel):
            leaf_keys.append(rel)
    return anchor_keys, leaf_keys


def _select_anchor_keys(anchor_keys: list[str], kind: str) -> list[str]:
    """Keep one anchor per cycle slug, preferring v2 unless v1 is requested."""
    by_slug: dict[str, str] = {}
    for key in anchor_keys:
        slug = s3_store.extract_cycle_slug(key)
        if slug is None:
            continue
        is_v2 = "merkle-v2-" in Path(key).name
        desired_v2 = kind != "v1"
        existing = by_slug.get(slug)
        if existing is None:
            by_slug[slug] = key
        elif desired_v2 and is_v2 and "merkle-v2-" not in Path(existing).name:
            by_slug[slug] = key
        elif not desired_v2 and not is_v2 and "merkle-v2-" in Path(existing).name:
            by_slug[slug] = key
    return [by_slug[slug] for slug in sorted(by_slug)]


def _verify_pairs(
    pairs: list[tuple[Anchor, LeafSet | None, str | None]],
    *,
    expected_head: str | None,
    require_freshness: bool,
    signature_keys: dict[str, Any] | None,
) -> list[VerificationResult]:
    return [
        core.verify(
            anchor,
            leaf_set,
            prior_head_hash=prior,
            expected_head_hash=expected_head,
            require_freshness=require_freshness,
            signature_keys=signature_keys,
        )
        for anchor, leaf_set, prior in pairs
    ]


def _derive_prior(
    anchor_by_slug: dict[str, Anchor],
    slug: str,
    explicit_prior: str | None,
) -> str:
    """Find the prior head hash in slug order, even when --cycle selects one cycle."""
    if explicit_prior is not None:
        return explicit_prior
    ordered = sorted(anchor_by_slug)
    index = ordered.index(slug)
    # The first cycle in a chain uses the deterministic genesis sentinel.
    if index == 0:
        return core.GENESIS_PREV_HASH
    return anchor_by_slug[ordered[index - 1]].head_hash


def run_local(
    fixture_dir: str | Path,
    *,
    cycle: str | None = None,
    prior_head: str | None = None,
    expected_head: str | None = None,
    anchor_kind: str = "auto",
    require_freshness: bool = False,
    signature_keys_path: str | None = None,
) -> list[VerificationResult]:
    """Verify local fixtures with no AWS SDK and no credentials."""
    directory = Path(fixture_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"fixture directory not found: {directory}")
    anchor_keys, leaf_keys = _collect_local_keys(directory)
    anchor_keys = _select_anchor_keys(anchor_keys, anchor_kind)
    anchor_by_slug = {
        s3_store.extract_cycle_slug(k): Anchor.from_dict(
            _load_local(directory, k), source_key=k
        )
        for k in anchor_keys
        if s3_store.extract_cycle_slug(k)
    }
    selected = [
        k for k in anchor_keys
        if cycle is None or s3_store.extract_cycle_slug(k) == cycle
    ]

    signature_keys: dict[str, Any] | None = None
    if signature_keys_path:
        import json

        signature_keys = json.loads(Path(signature_keys_path).read_text(encoding="utf-8"))

    pairs: list[tuple[Anchor, LeafSet | None, str | None]] = []
    for anchor_key in selected:
        anchor = anchor_by_slug[s3_store.extract_cycle_slug(anchor_key)]
        leaves_key = s3_store.pair_by_cycle(anchor_key, leaf_keys)
        leaf_set = (
            LeafSet.from_dict(_load_local(directory, leaves_key), source_key=leaves_key)
            if leaves_key is not None
            else None
        )
        prior = _derive_prior(anchor_by_slug, anchor.cycle_slug, prior_head)
        pairs.append((anchor, leaf_set, prior))
    return _verify_pairs(
        pairs,
        expected_head=expected_head,
        require_freshness=require_freshness,
        signature_keys=signature_keys,
    )


def run_s3(
    bucket: str,
    region: str,
    prefix: str,
    *,
    cycle: str | None = None,
    prior_head: str | None = None,
    expected_head: str | None = None,
    require_freshness: bool = False,
    signature_keys_path: str | None = None,
) -> list[VerificationResult]:
    """Verify anchors/leaves fetched via the lazy S3 transport."""
    anchor_keys = s3_store.list_anchor_keys(bucket, region, prefix)
    leaf_keys = s3_store.list_leaf_keys(bucket, region, prefix)
    anchor_keys = _select_anchor_keys(anchor_keys, "auto")
    anchor_by_slug = {
        s3_store.extract_cycle_slug(k): s3_store.load_anchor(bucket, region, k)
        for k in anchor_keys
        if s3_store.extract_cycle_slug(k)
    }
    selected = [
        k for k in anchor_keys
        if cycle is None or s3_store.extract_cycle_slug(k) == cycle
    ]

    signature_keys: dict[str, Any] | None = None
    if signature_keys_path:
        import json

        signature_keys = json.loads(Path(signature_keys_path).read_text(encoding="utf-8"))

    pairs: list[tuple[Anchor, LeafSet | None, str | None]] = []
    for anchor_key in selected:
        anchor = anchor_by_slug[s3_store.extract_cycle_slug(anchor_key)]
        leaves_key = s3_store.pair_by_cycle(anchor_key, leaf_keys)
        leaf_set = (
            s3_store.load_leaves(bucket, region, leaves_key)
            if leaves_key is not None
            else None
        )
        prior = _derive_prior(anchor_by_slug, anchor.cycle_slug, prior_head)
        pairs.append((anchor, leaf_set, prior))
    return _verify_pairs(
        pairs,
        expected_head=expected_head,
        require_freshness=require_freshness,
        signature_keys=signature_keys,
    )


def _render(results: list[VerificationResult], fmt: str) -> str:
    if fmt == "json":
        payload = [report.result_to_dict(r) for r in results]
        return report.canonical_json(payload) if len(payload) != 1 else report.format_json(results[0])
    return "\n\n".join(report.format_text(r) for r in results)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "verify":
        return 2
    try:
        if args.local_fixtures is not None:
            results = run_local(
                args.local_fixtures,
                cycle=args.cycle,
                prior_head=args.prior_head,
                expected_head=args.expected_head,
                anchor_kind=args.anchor_kind,
                require_freshness=args.require_freshness,
                signature_keys_path=args.signature_keys,
            )
        else:
            results = run_s3(
                args.bucket,
                args.region,
                args.prefix,
                cycle=args.cycle,
                prior_head=args.prior_head,
                expected_head=args.expected_head,
                require_freshness=args.require_freshness,
                signature_keys_path=args.signature_keys,
            )
    except (OSError, ValueError) as exc:
        print(f"attestkit error: {exc}", file=sys.stderr)
        return 3

    if not results:
        print("attestkit error: no anchors found for the requested scope", file=sys.stderr)
        return 3

    rendered = _render(results, args.format)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if any(r.verdict == "FAIL" for r in results):
        return 1
    if any(r.verdict == "WARN" for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
