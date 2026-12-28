"""Separate AWS Lambda adapter.

This module owns its own ``aws()`` and ``upload()`` helpers and imports boto3
only at call time. It delegates all verification logic to ``core`` and ``s3_store``
and never patches or redefines CLI functions.
"""

from __future__ import annotations

import os
from typing import Any, Mapping

from . import core, report, s3_store

__all__ = ["aws", "upload", "validate_env", "handler", "lambda_handler"]

_PLACEHOLDER_MARKERS = ("<YOUR_", "<", ">")


def aws(service_name: str, region: str) -> Any:
    """Create a boto3 client lazily (adapter-owned helper)."""
    import boto3  # type: ignore[import-not-found]

    return boto3.client(service_name, region_name=region)


def upload(
    bucket: str,
    region: str,
    key: str,
    payload: bytes | str,
    content_type: str = "application/json",
) -> dict[str, Any]:
    """Adapter-owned upload helper used only when a report key is requested."""
    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    return aws("s3", region).put_object(
        Bucket=bucket,
        Key=key,
        Body=body,
        ContentType=content_type,
    )


def validate_env(env: Mapping[str, str]) -> dict[str, str]:
    """Require BUCKET, REGION, PREFIX, CANARY_USER and reject unresolved placeholders."""
    required = ("BUCKET", "REGION", "PREFIX", "CANARY_USER")
    values: dict[str, str] = {}
    for name in required:
        raw = env.get(name)
        if raw is None or not raw.strip():
            raise ValueError(f"missing required environment variable {name}")
        value = raw.strip()
        if any(marker in value for marker in _PLACEHOLDER_MARKERS):
            raise ValueError(f"environment variable {name} still contains a placeholder")
        values[name] = value
    return values


def handler(event: dict[str, Any] | None, context: Any = None) -> dict[str, Any]:
    """Lambda entrypoint: verify cycle-paired anchors from the configured bucket."""
    event = event or {}
    try:
        cfg = validate_env(os.environ)
    except ValueError as exc:
        return {
            "statusCode": 400,
            "body": core.canonical_json({"error": str(exc)}),
        }

    try:
        cycle = event.get("cycle") or event.get("cycle_slug")
        anchor_keys = s3_store.list_anchor_keys(
            cfg["BUCKET"], cfg["REGION"], cfg["PREFIX"]
        )
        leaf_keys = s3_store.list_leaf_keys(
            cfg["BUCKET"], cfg["REGION"], cfg["PREFIX"]
        )
        anchor_by_slug = {
            s3_store.extract_cycle_slug(k): s3_store.load_anchor(
                cfg["BUCKET"], cfg["REGION"], k
            )
            for k in anchor_keys
            if s3_store.extract_cycle_slug(k)
        }
        selected = [
            k for k in anchor_keys
            if cycle is None or s3_store.extract_cycle_slug(k) == cycle
        ]
        if not selected:
            return {
                "statusCode": 404,
                "body": core.canonical_json({"error": "no matching anchor found"}),
            }

        ordered = sorted(anchor_by_slug)
        explicit_prior = event.get("prior_head_hash")
        results = []
        for anchor_key in selected:
            anchor = anchor_by_slug[s3_store.extract_cycle_slug(anchor_key)]
            leaves_key = s3_store.pair_by_cycle(anchor_key, leaf_keys)
            leaf_set = (
                s3_store.load_leaves(cfg["BUCKET"], cfg["REGION"], leaves_key)
                if leaves_key is not None
                else None
            )
            index = ordered.index(anchor.cycle_slug)
            prior = (
                explicit_prior
                if explicit_prior is not None
                else (
                    core.GENESIS_PREV_HASH
                    if index == 0
                    else anchor_by_slug[ordered[index - 1]].head_hash
                )
            )
            results.append(
                core.verify(
                    anchor,
                    leaf_set,
                    prior_head_hash=prior,
                    expected_head_hash=event.get("expected_head_hash"),
                    signature_keys=event.get("signature_keys"),
                    require_freshness=bool(event.get("require_freshness", False)),
                )
            )

        primary = results[-1]
        body = {
            "canary_user": cfg["CANARY_USER"],
            "prefix": cfg["PREFIX"],
            "result": report.result_to_dict(primary),
            "results": [report.result_to_dict(r) for r in results],
        }
        report_key = event.get("report_key")
        if report_key:
            upload(cfg["BUCKET"], cfg["REGION"], report_key, core.canonical_json(body))
        status = {"PASS": 200, "WARN": 206, "FAIL": 409}[primary.verdict]
        return {"statusCode": status, "body": core.canonical_json(body)}
    except (OSError, ValueError, KeyError) as exc:
        return {
            "statusCode": 500,
            "body": core.canonical_json({"error": str(exc)}),
        }


# AWS Lambda handler alias (module: lambda_handler.lambda_handler).
lambda_handler = handler
