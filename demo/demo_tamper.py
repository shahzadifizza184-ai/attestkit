"""Offline, silent-demo simulator for AttestKit (synthetic fixtures only).

No AWS calls, no credentials, no boto3. Shows:
  1. clean verification of cyc-001..cyc-003 -> score 100,
  2. a single-leaf host-root edit while the host console still reports "clean",
  3. independent verification against the untouched off-host anchor -> score 58.

Frames are timestamped with short captions suitable for a 90-second silent
screen recording; ``--transcript PATH`` writes the plain-text fallback.
"""

from __future__ import annotations

import argparse
import copy
import sys
from pathlib import Path

# Allow running `python3 demo/demo_tamper.py` directly from a source checkout
# without installing the package or setting PYTHONPATH.
_SRC = Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from attestkit import core, report, s3_store  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SLUGS = ("cyc-001", "cyc-002", "cyc-003")

FRAMES: list[tuple[str, str, str]] = []


def frame(at: str, caption: str, body: str) -> str:
    """Render one timestamped frame with a short (<= 48 char) caption."""
    FRAMES.append((at, caption, body))
    width = 62
    out = [
        f"[{at}] FRAME",
        "+" + "-" * width + "+",
        "|" + "ATTESTKIT  ·  OFFLINE SIMULATOR  ·  SYNTHETIC FIXTURES".center(width) + "|",
        "+" + "-" * width + "+",
    ]
    for line in body.splitlines():
        out.append("| " + line.ljust(width - 2) + " |")
    out.append("+" + "-" * width + "+")
    out.append(f"CAPTION: {caption}")
    return "\n".join(out)


def load_cycle(slug: str) -> tuple[core.Anchor, core.LeafSet]:
    anchor = core.Anchor.from_dict(
        s3_store.load_json_file(FIXTURES / f"chain-head-{slug}.json")
    )
    leaves = core.LeafSet.from_dict(
        s3_store.load_json_file(FIXTURES / f"merkle-v2-leaves-{slug}.json")
    )
    return anchor, leaves


def host_console_view(leaf_dict: dict) -> str:
    """Simulated host-local view: only checks local shape, never the off-host anchor."""
    leaves = leaf_dict.get("leaves", [])
    slug = leaf_dict.get("cycle_slug", "?")
    ok = len(leaves) == leaf_dict.get("leaf_count") and all(
        isinstance(h, str) and len(h) == 64 for h in leaves
    )
    return (
        f"host console | cycle={slug} | leaves={len(leaves)} | "
        + ("status=OK (clean)" if ok else "status=ERROR")
    )


def tamper_single_leaf(leaf_dict: dict) -> dict:
    """Host-root edit: flip one character in one leaf hash (off-host anchor untouched)."""
    edited = copy.deepcopy(leaf_dict)
    idx = 4
    first = edited["leaves"][idx][0]
    edited["leaves"][idx] = ("e" if first != "e" else "f") + edited["leaves"][idx][1:]
    return edited


def run(fixtures: Path = FIXTURES) -> tuple[int, int]:
    global FIXTURES
    FIXTURES = fixtures
    FRAMES.clear()

    print(frame(
        "00:00",
        "Off-host integrity for canary telemetry",
        "AttestKit\nOff-host Merkle verifier\nOffline simulator · synthetic fixtures",
    ))
    print(frame(
        "00:05",
        "Host writes. Independent verifier checks.",
        "Host / canary  ->  Off-host S3 anchor (<YOUR_BUCKET>)\n"
        "              ->  Independent verifier (read-only GetObject)",
    ))
    print(frame(
        "00:12",
        "Proves anchored integrity. Nothing more.",
        "Proves integrity after anchoring\n"
        "Does not prove host was clean\n"
        "Does not prove a canary fired",
    ))

    prior = core.GENESIS_PREV_HASH
    loaded = []
    boot_lines = ["attestkit demo --offline --fixtures ./fixtures"]
    for slug in SLUGS:
        anchor, leaves = load_cycle(slug)
        result = core.verify(anchor, leaves, prior_head_hash=prior)
        loaded.append((anchor, leaves, result))
        boot_lines.append(f"  {slug}: {len(leaves.leaves)} leaves | score {result.score} | {result.verdict}")
        prior = anchor.head_hash
    print(frame("00:20", "Local offline fixtures. No AWS access.", "\n".join(boot_lines)))

    anchor, leaves, clean_result = loaded[-1]
    print(frame(
        "00:30",
        "Leaves roll up into a Merkle root.",
        f"cycle-slug: {anchor.cycle_slug}\n"
        f"Merkle root: {anchor.merkle_root[:24]}...\n"
        f"Head hash  : {anchor.head_hash[:24]}...\n"
        f"anchor key : <YOUR_BUCKET>/anchors/merkle-v2-{anchor.cycle_slug}.json",
    ))

    clean_checks = "\n".join(
        f"  {c.name:<22} {c.status}" for c in clean_result.checks
    )
    print(frame(
        "00:40",
        "Anchor paired by cycle slug, not by time.",
        f"cycle-slug pairing ... PASS\n{clean_checks}\n"
        f"SCORE {clean_result.score} | VERDICT {clean_result.verdict}",
    ))

    original_dict = s3_store.load_json_file(FIXTURES / f"merkle-v2-leaves-{anchor.cycle_slug}.json")
    tampered_dict = tamper_single_leaf(original_dict)
    host_view = host_console_view(tampered_dict)
    print(frame(
        "00:50",
        "Host console sees no change after local edit.",
        "host-root edit: single leaf hash altered in local leaf set\n"
        f"{host_view}\n"
        "local structure check: PASS (no anchor comparison on host)",
    ))

    tampered_leaves = core.LeafSet.from_dict(tampered_dict, source_key=leaves.source_key)
    prior_head = loaded[-2][0].head_hash
    tampered_result = core.verify(anchor, tampered_leaves, prior_head_hash=prior_head)
    failed = [f"  {c.name:<22} {c.status}  {c.detail}" for c in tampered_result.checks if c.status == "FAIL"]
    print(frame(
        "00:58",
        "Off-host anchor detects the single-leaf edit.",
        "Re-verify from untouched off-host anchor:\n" + "\n".join(failed),
    ))

    print(frame(
        "01:08",
        "100 to 58. Partial is not a pass.",
        "  cycle-slug pairing .............. PASS\n"
        "  leaf-set-integrity .............. PASS\n"
        "  merkle-root recompute ........... FAIL\n"
        "  head-hash-chain ................. FAIL\n"
        "  telemetry-chain ................. PASS\n"
        "\n"
        f"     INTEGRITY SCORE    {clean_result.score}  -->  {tampered_result.score}\n"
        f"     VERDICT            {tampered_result.verdict}\n"
        '\n  "Skipped checks are WARN, never PASS."',
    ))

    counts = {"PASS": 0, "WARN": 0, "FAIL": 0}
    for c in tampered_result.checks:
        counts[c.status] += 1
    summary = (
        f"PASS {counts['PASS']} · WARN {counts['WARN']} · FAIL {counts['FAIL']}\n"
        "Re-run from S3 alone: read-only GetObject\n"
        + report.TRUST_BOUNDARY
    )
    print(frame("01:18", "Re-run from S3 alone. No vendor access.", summary))
    print(frame(
        "01:25",
        "Verify your own anchor. Links in README.",
        "AttestKit · MIT open core\n"
        "Deployment Kit + Assessment links in README\n"
        "Synthetic demo · no live systems",
    ))

    print("\n=== TEXT TRANSCRIPT FALLBACK ===")
    for at, caption, body in FRAMES:
        print(f"{at} | {caption}")
        for line in body.splitlines():
            print(f"    {line}")
    print(f"clean score: {clean_result.score}; tampered score: {tampered_result.score}")
    print("trust boundary: " + core.TRUST_BOUNDARY)
    return clean_result.score, tampered_result.score


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline AttestKit tamper simulation.")
    parser.add_argument("--fixtures", default=str(FIXTURES), help="Synthetic fixtures directory.")
    parser.add_argument("--transcript", default=None, help="Write text transcript fallback to PATH.")
    args = parser.parse_args(argv)
    clean_score, tampered_score = run(Path(args.fixtures))
    if args.transcript:
        lines = [f"{at} | {caption}" for at, caption, _ in FRAMES]
        lines += [
            "",
            f"clean score: {clean_score}",
            f"tampered score: {tampered_score}",
            "trust boundary: " + core.TRUST_BOUNDARY,
        ]
        Path(args.transcript).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
