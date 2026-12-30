"""Pre-publish sanitization checks for every file in the attestkit package tree."""

from __future__ import annotations

import json
import re
from pathlib import Path

from conftest import ROOT

# Patterns are assembled from fragments so this test file itself never contains
# a literal forbidden identifier.
_HEX17 = "[0-9a-f]" + "{17}"
_DIGITS12 = "[0-9]" + "{12}"
_HEX_8_17 = "[0-9a-f]" + "{8,17}"

FORBIDDEN = {
    "ec2-instance-id": re.compile(r"i-" + _HEX17),
    "aws-account-id": re.compile(r"(^|[^0-9])" + _DIGITS12 + r"([^0-9]|$)"),
    "arn-with-account": re.compile(
        r"arn:aws(-us-gov|-cn)?:[a-z0-9-]+:[a-z0-9-]*:" + _DIGITS12 + ":"
    ),
    "s3-uri": re.compile(r"s3://[a-z0-9][a-z0-9.-]{2,}"),
    "network-resource-id": re.compile(r"(vpc|subnet|sg)-" + _HEX_8_17),
    "real-region-code": re.compile(r"[a-z]{2}(-gov|-cn)?-[a-z]+-[0-9]"),
    "email-address": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
}

SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git", ".venv", "venv", ".mypy_cache", ".ruff_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".egg-info"}


def _package_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        # SANITIZATION.md documents the forbidden patterns as literal examples and
        # is excluded from the pre-publish rg check for the same reason.
        if path.relative_to(ROOT).as_posix() == "SANITIZATION.md":
            continue
        if path.is_file() and path.suffix not in SKIP_SUFFIXES:
            files.append(path)
    return files


def test_package_tree_exists_and_has_expected_deliverables():
    files = _package_files()
    assert len(files) >= 20
    relative = {p.relative_to(ROOT).as_posix() for p in files}
    for expected in (
        "pyproject.toml",
        "README.md",
        ".gitignore",
        "src/attestkit/core.py",
        "src/attestkit/s3_store.py",
        "src/attestkit/cli.py",
        "src/attestkit/lambda_handler.py",
        "src/attestkit/report.py",
        "infra/iam.json",
        "infra/template.yaml",
        "demo/demo_tamper.py",
    ):
        assert expected in relative


def test_no_forbidden_identifiers_in_attestkit_tree():
    hits: list[str] = []
    for path in _package_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for label, pattern in FORBIDDEN.items():
            for match in pattern.finditer(text):
                hits.append(
                    f"{path.relative_to(ROOT).as_posix()}: {label}: {match.group(0)!r}"
                )
    assert hits == [], "forbidden identifiers found: " + "; ".join(hits)


def test_iam_policy_has_no_wildcard_resource_and_uses_placeholders():
    policy = json.loads((ROOT / "infra" / "iam.json").read_text(encoding="utf-8"))
    actions = set()
    for stmt in policy["Statement"]:
        resources = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
        # Only the scoped object-prefix wildcard is allowed; no wildcard resource.
        assert all(
            r in {"arn:aws:s3:::<YOUR_BUCKET>/<YOUR_PREFIX>/*", "arn:aws:s3:::<YOUR_BUCKET>"}
            for r in resources
        )
        actions.update(stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]])
    assert actions == {"s3:GetObject", "s3:ListBucket"}
    list_stmt = next(s for s in policy["Statement"] if "s3:ListBucket" in s["Action"])
    assert "s3:prefix" in list_stmt["Condition"]["StringLike"]


def test_sam_template_parameters_and_object_lock(monkeypatch):
    text = (ROOT / "infra" / "template.yaml").read_text(encoding="utf-8")
    for param in ("BucketName", "Region", "Prefix", "CanaryUser", "RetentionDays"):
        assert param + ":" in text
    assert "VersioningConfiguration" in text
    assert "ObjectLockConfiguration" in text
    assert "ObjectLockEnabled: Enabled" in text
    assert "s3:GetObject" in text
    assert "s3:ListBucket" in text
