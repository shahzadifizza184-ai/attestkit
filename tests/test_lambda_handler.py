"""Lambda adapter isolation and placeholder-safe env validation tests."""

from __future__ import annotations

import ast
import json
import subprocess
import sys

import pytest

from attestkit import cli, core, lambda_handler, report, s3_store
from conftest import SRC, load_v1, prior_for


def _concrete_env(monkeypatch):
    monkeypatch.setenv("BUCKET", "verify-bucket")
    monkeypatch.setenv("REGION", "verify-region")
    monkeypatch.setenv("PREFIX", "anchors/")
    monkeypatch.setenv("CANARY_USER", "verify-canary")


def test_lambda_does_not_patch_cli_or_core_functions():
    before = {
        "verify": core.verify,
        "merkle_root": core.merkle_root,
        "canonical_row_hash": core.canonical_row_hash,
        "cli_main": cli.main,
        "cli_run_local": cli.run_local,
    }
    import importlib

    importlib.reload(lambda_handler)
    assert core.verify is before["verify"]
    assert core.merkle_root is before["merkle_root"]
    assert core.canonical_row_hash is before["canonical_row_hash"]
    assert cli.main is before["cli_main"]
    assert cli.run_local is before["cli_run_local"]
    assert not hasattr(cli, "aws") and not hasattr(cli, "upload")
    assert lambda_handler.aws is not getattr(cli, "aws", None)


def test_lambda_module_imports_boto3_only_inside_functions():
    source = (SRC / "attestkit" / "lambda_handler.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    top_level_boto3 = [
        node
        for node in tree.body
        if isinstance(node, ast.Import)
        and any(a.name == "boto3" for a in node.names)
    ]
    assert top_level_boto3 == []
    nested = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for child in ast.walk(node)
        if isinstance(child, ast.Import) and any(a.name == "boto3" for a in child.names)
    ]
    assert nested
    assert lambda_handler.lambda_handler is lambda_handler.handler


def test_lambda_module_import_does_not_load_boto3():
    script = (
        "import sys; sys.path.insert(0, r'" + str(SRC) + "'); "
        "import attestkit.lambda_handler; "
        "assert 'boto3' not in sys.modules; print('LAZY_OK')"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "LAZY_OK" in proc.stdout


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"BUCKET": "<YOUR_BUCKET>", "REGION": "verify-region", "PREFIX": "anchors/", "CANARY_USER": "verify-canary"},
        {"BUCKET": "verify-bucket", "REGION": "<YOUR_REGION>", "PREFIX": "anchors/", "CANARY_USER": "verify-canary"},
        {"BUCKET": "verify-bucket", "REGION": "verify-region", "PREFIX": "<YOUR_PREFIX>", "CANARY_USER": "verify-canary"},
        {"BUCKET": "verify-bucket", "REGION": "verify-region", "PREFIX": "anchors/", "CANARY_USER": "<YOUR_CANARY_USER>"},
    ],
)
def test_validate_env_rejects_missing_or_placeholder_values(env):
    with pytest.raises(ValueError):
        lambda_handler.validate_env(env)


def test_validate_env_accepts_concrete_values(monkeypatch):
    _concrete_env(monkeypatch)
    import os

    cfg = lambda_handler.validate_env(os.environ)
    assert cfg == {
        "BUCKET": "verify-bucket",
        "REGION": "verify-region",
        "PREFIX": "anchors/",
        "CANARY_USER": "verify-canary",
    }


def test_handler_returns_400_on_placeholder_env(monkeypatch):
    monkeypatch.setenv("BUCKET", "<YOUR_BUCKET>")
    monkeypatch.setenv("REGION", "<YOUR_REGION>")
    monkeypatch.setenv("PREFIX", "<YOUR_PREFIX>")
    monkeypatch.setenv("CANARY_USER", "<YOUR_CANARY_USER>")
    response = lambda_handler.handler({}, None)
    assert response["statusCode"] == 400
    assert "placeholder" in json.loads(response["body"])["error"]


def test_handler_delegates_to_core_and_s3_store(monkeypatch):
    _concrete_env(monkeypatch)
    anchor, leaves = load_v1("cyc-003")
    prior = prior_for("cyc-003")
    slug = "cyc-003"
    anchor_key = f"anchors/merkle-v2-{slug}.json"
    leaves_key = f"anchors/merkle-v2-leaves-{slug}.json.gz"

    monkeypatch.setattr(s3_store, "list_anchor_keys", lambda b, r, p: [anchor_key])
    monkeypatch.setattr(s3_store, "list_leaf_keys", lambda b, r, p: [leaves_key])
    monkeypatch.setattr(s3_store, "load_anchor", lambda b, r, k: anchor)
    monkeypatch.setattr(s3_store, "load_leaves", lambda b, r, k: leaves)

    response = lambda_handler.handler({"cycle": "cyc-003", "prior_head_hash": prior}, None)
    assert response["statusCode"] == 200
    body = json.loads(response["body"])
    assert body["result"]["score"] == 100
    assert body["result"]["verdict"] == "PASS"
    assert body["canary_user"] == "verify-canary"
    assert core.verify is not lambda_handler.verify if hasattr(lambda_handler, "verify") else True


def test_handler_warn_status_for_partial_verification(monkeypatch):
    _concrete_env(monkeypatch)
    anchor, leaves = load_v1("cyc-003")
    slug = "cyc-003"
    anchor_key = f"anchors/merkle-v2-{slug}.json"
    leaves_key = f"anchors/merkle-v2-leaves-{slug}.json.gz"

    monkeypatch.setattr(s3_store, "list_anchor_keys", lambda b, r, p: [anchor_key])
    monkeypatch.setattr(s3_store, "list_leaf_keys", lambda b, r, p: [leaves_key])
    monkeypatch.setattr(s3_store, "load_anchor", lambda b, r, k: anchor)
    monkeypatch.setattr(s3_store, "load_leaves", lambda b, r, k: leaves)

    response = lambda_handler.handler(
        {"prior_head_hash": prior_for("cyc-003"), "require_freshness": True}, None
    )
    assert response["statusCode"] == 206
    body = json.loads(response["body"])
    assert body["result"]["verdict"] == "WARN"
    assert body["result"]["score"] < 100
    assert report.TRUST_BOUNDARY in body["result"]["trust_boundary"]
