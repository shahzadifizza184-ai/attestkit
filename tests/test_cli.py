"""CLI offline mode and isolation tests (no boto3, no aws()/upload() patches)."""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

from attestkit import cli
from conftest import FIXTURES, SRC


def test_cli_offline_text_with_boto3_blocked():
    """Offline mode must work with zero boto3 installed and zero AWS credentials."""
    script = (
        "import sys; sys.modules['boto3'] = None; "
        "sys.path.insert(0, r'" + str(SRC) + "'); "
        "from attestkit.cli import main; "
        "rc = main(['verify', '--local-fixtures', r'" + str(FIXTURES) + "', "
        "'--anchor-kind', 'v1', '--cycle', 'cyc-003', '--format', 'text']); "
        "assert rc == 0, rc; print('OFFLINE_OK')"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "OFFLINE_OK" in proc.stdout
    assert "score      : 100" in proc.stdout
    assert "verdict    : PASS" in proc.stdout
    assert "trust boundary" in proc.stdout.lower()


def test_cli_offline_json_output():
    rc = cli.main([
        "verify", "--local-fixtures", str(FIXTURES), "--anchor-kind", "v1",
        "--cycle", "cyc-003", "--format", "json",
    ])
    assert rc == 0


def test_cli_offline_json_captured_contains_score_and_checks(capsys):
    rc = cli.main([
        "verify", "--local-fixtures", str(FIXTURES), "--anchor-kind", "v1",
        "--cycle", "cyc-003", "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] == 100
    assert payload["verdict"] == "PASS"
    assert any(c["name"] == "telemetry-chain" and c["status"] == "PASS" for c in payload["checks"])
    assert "does NOT prove the host was uncompromised" in payload["trust_boundary"]


def test_cli_output_path(tmp_path: Path, capsys):
    out = tmp_path / "report.json"
    rc = cli.main([
        "verify", "--local-fixtures", str(FIXTURES), "--anchor-kind", "v1",
        "--cycle", "cyc-003", "--format", "json", "--output", str(out),
    ])
    assert rc == 0
    assert capsys.readouterr().out == ""
    assert json.loads(out.read_text(encoding="utf-8"))["score"] == 100


def test_cli_offline_cycle_pairing_mismatch(tmp_path: Path, capsys):
    """Misnamed leaf set gives FAIL cycle-pairing and a reduced score."""
    target, older = "cyc-003", "cyc-001"
    shutil.copy(FIXTURES / f"chain-head-{target}.json", tmp_path / f"chain-head-{target}.json")
    shutil.copy(
        FIXTURES / f"merkle-v2-leaves-{older}.json",
        tmp_path / f"merkle-v2-leaves-{target}.json",
    )
    rc = cli.main([
        "verify", "--local-fixtures", str(tmp_path), "--anchor-kind", "v1",
        "--cycle", "cyc-003", "--format", "json",
    ])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "FAIL"
    assert payload["score"] < 100
    pairing = next(c for c in payload["checks"] if c["name"] == "cycle-pairing")
    assert pairing["status"] == "FAIL"


def test_cli_offline_v2_dual_signature_warn():
    rc = cli.main([
        "verify", "--local-fixtures", str(FIXTURES), "--anchor-kind", "v2",
        "--cycle", "cyc-003", "--format", "json",
    ])
    assert rc == 1  # WARN / partial never returns success


def test_cli_has_no_aws_or_upload_redefinitions_or_top_level_boto3():
    source = (SRC / "attestkit" / "cli.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    defs = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert "aws" not in defs
    assert "upload" not in defs
    top_level_imports = [
        alias.name
        for node in tree.body
        if isinstance(node, ast.Import)
        for alias in node.names
    ] + [
        node.module
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module
    ]
    assert not any(name == "boto3" or name.startswith("boto3.") for name in top_level_imports)
    assert not hasattr(cli, "aws") and not hasattr(cli, "upload")
