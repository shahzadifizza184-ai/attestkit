# AttestKit — 90-Second Silent Screen Demo Script

> **SYNTHETIC LOCAL FIXTURES ONLY.** This script matches the actual offline simulator `attestkit/demo/demo_tamper.py` against generated fixture files under `demo/fixtures/`. **No AWS calls, no credentials, no live lab, no production telemetry, and no real customer identifiers.** All bucket/region/user names shown are placeholders: `<YOUR_BUCKET>`, `<YOUR_REGION>`, `<YOUR_CANARY_USER>`.

## Recording specification

- **Duration:** 90 s (simulator prints 01:25 of frames; pad with held end card). **Canvas:** 1280×720, 30 fps, dark terminal theme, 2× crisp text.
- **Audio:** **SILENT** — no voiceover, no music, no sound effects, no audio track in the export. All information is carried by on-screen text and motion.
- **Layout:** top status bar (fixed), main terminal pane (left 68%), verification pane (right 32%), bottom caption band (height 76 px, centered, 28 px bold sans-serif, max 48 characters per line, 1–2 lines, hold every caption ≥ 2.0 s).
- **Cursor:** hide system cursor during recording. **Transitions:** hard cut or 150 ms fade; no bounces, no confetti.
- **Capture:** run `python3 demo/demo_tamper.py --transcript demo-transcript.txt` from the repo root and screen-record the terminal; trim dead air; pad to 90 s with held final frame.

## Beat sheet (simulator frames, exact caption text)

| Simulator timestamp | On screen | Exact caption text |
| --- | --- | --- |
| **00:00** | Title card: `AttestKit` / `Off-host Merkle verifier` / `Offline simulator · synthetic fixtures` | `Off-host integrity for canary telemetry` |
| **00:10** | Static two-box diagram: `Host / canary` → `Off-host S3 anchor (<YOUR_BUCKET>)` → `Independent verifier (read-only GetObject)` | `Host writes. Independent verifier checks.` |
| **00:20** | Trust boundary box: `Proves integrity after anchoring` / `Does not prove host was clean` / `Does not prove a canary fired` | `Proves anchored integrity. Nothing more.` |
| **00:30** | Simulator prints clean runs: `cyc-001: 15 leaves | score 100 | PASS`, `cyc-002`, `cyc-003`, and the five tables `events`, `credentials`, `tokens`, `alerts`, `dns_queries` | `Five tables. Slug pairing. One root.` |
| **00:40** | Merkle root, head hash and anchor key `<YOUR_BUCKET>/anchors/merkle-v2-cyc-003.json` appear; `Anchor paired by cycle slug, not by time.` | `Anchor paired by cycle slug, not by time.` |
| **00:50** | Host-root local edit: `cycle=cyc-003 | leaves=15 | status=OK (clean)`; structure check PASS (no anchor comparison on host) | `Host console sees no change after local edit.` |
| **00:58** | Off-host re-verification: `merkle-root FAIL` (recomputed root != anchor root) and `head-hash-chain FAIL` | `Off-host anchor detects the single-leaf edit.` |
| **01:08** | Final score-drop frame: `INTEGRITY SCORE 100 --> 58`, `VERDICT FAIL`, line `"Skipped checks are WARN, never PASS."` | `100 to 58. Partial is not a pass.` |
| **01:18** | Report summary: `PASS 3 · WARN 0 · FAIL 2`; `Re-run from S3 alone: read-only GetObject`; trust-boundary paragraph | `Re-run from S3 alone. No vendor access.` |
| **01:25** | End card: `AttestKit · MIT open core` / `Deployment Kit + Assessment links in README` / `Synthetic demo · no live systems` | `Verify your own anchor. Links in README.` |

## Final score-drop frame (01:08–01:25, held)

Freeze on this exact composition (actual simulator output), with the score counter finishing its drop at **01:08**:

```text
      cycle-slug pairing .............. PASS
      leaf-set-integrity .............. PASS
      merkle-root recompute ........... FAIL
      head-hash-chain ................. FAIL
      telemetry-chain ................. PASS

         INTEGRITY SCORE    100  -->  58
         VERDICT            FAIL

      "Skipped checks are WARN, never PASS."
```

> Arithmetic: `CHECK_WEIGHTS` are normalized to 100 over the checks actually run (`cycle-pairing 20`, `leaf-set-integrity 16`, `merkle-root 26`, `head-hash-chain 16`, `telemetry-chain 22` = 100). The single-leaf edit fails `merkle-root` (−26) and `head-hash-chain` (−16) → **58**, `PASS 3 · WARN 0 · FAIL 2`. `PASS` requires >= 85 with no error. This is an illustrative output of the **offline simulator**, not a security or compliance score. Keep the `Synthetic demo · no live systems` line visible on the end card.

## Text fallback (no video)

Produce both of the following for viewers who cannot or prefer not to watch video:

1. **Animated GIF** (`demo-silent.gif`, 1280×720 scaled to 960×540, 6 fps, loop forever, no audio): export one frame per beat from the simulator and assemble with `convert -delay 100 frames/*.png -loop 0 demo-silent.gif` (or `python -m PIL` equivalent). Every caption must remain legible at 960 px width; keep caption text identical to the table above.
2. **Terminal asciinema cast** (`demo.cast`, asciinema v2 format, ~90 s, synthetic output only): record the local offline simulator with `asciinema rec demo.cast --title "AttestKit offline synthetic demo"` and include the plain-text transcript `demo-transcript.txt` written by `demo_tamper.py --transcript demo-transcript.txt`. Publish the transcript as accessible text alongside the GIF so the content does not depend on animated visuals.

## Pre-publish checks

- [ ] `ffprobe` reports **no audio stream**.
- [ ] Duration is 90 s ± 0.2 s.
- [ ] Every caption is readable at mobile width; no caption shorter than 2.0 s on screen.
- [ ] No real EC2 IDs, account IDs, bucket names, ARNs, or region-specific identifiers appear in any frame, terminal scrollback, or cast file; S3 keys use only generic `<YOUR_BUCKET>/...<slug>` paths.
- [ ] Final frame reads `100 --> 58`, `FAIL`, `PASS 3 · WARN 0 · FAIL 2` (matches `demo_tamper.py` output).
- [ ] In cursor-drift and no-keys scenarios, `telemetry-chain` and `dual-signature` report `WARN`, never `PASS` (regression-tested in `tests/`).
- [ ] Synthetic fixtures disclaimer appears at start and end.
