# AttestKit

**Open-core, off-host Merkle verifier for AWS canary / application telemetry.**
MIT licensed. No SaaS dependency. No vendor access to your production AWS account.

![AttestKit 90-second silent tamper demo (synthetic fixtures)](demo/demo-silent.gif)

> Silent 90-second offline demo: a single-leaf host-root edit leaves the host console "clean", while the independent off-host verifier drops from 100 to 58 (`FAIL`). Synthetic local fixtures only — no live systems.

## The problem

CloudTrail log validation authenticates files delivered by AWS — it says nothing about whether the application or canary telemetry you report to auditors is the telemetry that was actually produced on the host. If telemetry passes through a host you control before it is reported, a compromised host, a partial publication, or a misordered batch can silently change the record. Auditors need a way to check telemetry integrity **without trusting the publisher and without granting a third party production access**.

## How it works

1. **Anchor.** Each publication cycle covers five telemetry tables — `events`, `credentials`, `tokens`, `alerts`, `dns_queries`. Per table, rows are folded with a canonical SHA-256 row chain `canonical_row_hash(prev_hash, row, exclude_cols)`, then into a per-table SHA-256 Merkle root and leaf-set fingerprint; per-table roots aggregate into `merkle_root_all`. Anchors and leaf sets are written to an off-host S3 bucket under generic, slug-keyed paths (below). v2 anchors optionally carry dual **RSA + ML-DSA-65** signatures. Anchor immutability comes from **S3 Object Lock in an independent AWS account**.
2. **Verify independently.** The AttestKit verifier holds **read-only `s3:GetObject` access to the anchor bucket only**. It pairs anchors to leaf sets **strictly by cycle slug**, recomputes per-table and aggregate roots, checks chain/head-hash continuity, and reports per-check verdicts and a score. Pairing by slug (not by "newest object") is essential: Object Lock makes partial publications permanent, and timestamp-based pairing has been observed to mispair a `13:43:55Z` anchor with a `13:40:48Z` leaf set.
3. **Report.** Output is a human-readable summary plus JSON with check-level verdicts, weights, score, reason codes, cursor state, and the exact replay command.

**Generic S3 key layout** (under `<YOUR_BUCKET>/`; `<slug>` is the cycle slug, `<table>` one of the five tables):

```text
anchors/YYYY/MM/DD/chain-head-<slug>.json
anchors/YYYY/MM/DD/merkle-v2-<slug>.json
anchors/YYYY/MM/DD/merkle-v2-leaves-<slug>.json.gz
telemetry/YYYY/MM/DD/<table>-<slug>.jsonl.gz
signatures/anchors/YYYY/MM/DD/merkle-v2-<slug>.json.sig.json
```

AttestKit **complements — it does not replace — AWS CloudTrail log validation**, which authenticates AWS-delivered files only.

## Trust boundary (read this first)

> AttestKit proves the **integrity of telemetry once written to the off-host S3 anchor**.
>
> - It does **NOT** prove the host was uncompromised before writing telemetry.
> - It does **NOT** prove a canary fired if no telemetry was generated.
> - It does **NOT** enforce immutability itself; S3 Object Lock in an independent account is assumed.
> - It does **NOT** assert dual RSA + ML-DSA-65 signature validity without public verification keys.
> - It does **NOT** grant certification or compliance guarantees. It maps to and supports evidence for SOC 2 CC7.2, NIST SP 800-53 AU-9, and ISO/IEC 27001:2022 A.8.15 — see [auditor-brief.md](auditor-brief.md).

### Checks, score, and verdict semantics

Score starts at **100**, normalized across the checks actually run; each `WARN` or `FAIL` check deducts its normalized weight. Overall **PASS requires score >= 85 with no error**.

| Check | Relative weight |
| --- | --- |
| `anchors-present` | 30 |
| `v2-version` | 10 |
| `cycle-pairing` | 20 |
| `leaf-set-integrity` | 16 |
| `per-table-merkle-roots` | 30 |
| `leaf-set-fingerprints` | 10 |
| `aggregate-merkle-root` | 20 |
| `merkle-root` | 26 |
| `head-hash-chain` | 16 |
| `telemetry-chain` | 22 |
| `dual-signature` | 20 |
| `freshness` (optional) | 10 |

| Verdict | Meaning |
| --- | --- |
| `PASS` | Score >= 85 with no error; all required integrity checks completed. |
| `WARN` / partial | A check could not be completed in full. **Never a pass**; its weight is deducted. |
| `FAIL` | Verifiable inconsistency: slug mismatch, altered leaf, broken row chain, missing anchor. |

Two explicit honesty rules:

- **Cursor drift:** `telemetry-chain` reports `WARN` / partial (head-hash comparison skipped), never `PASS`, and its normalized weight is deducted. A prior audit found `telemetry-chain` reporting `PASS` while skipping head-hash verification on cursor drift; that behavior is fixed.
- **Signatures:** when public verification keys are not provided, `dual-signature` reports `WARN` / partial with reason `"integrity verified from S3 anchor only"`, never `PASS`. v2 anchors may carry dual RSA + ML-DSA-65 signatures, but S3-only verification does not assert signature validity without keys.

## Quickstart — local offline demo (no AWS credentials)

```bash
# No AWS account, no credentials, no network required.
git clone https://github.com/shahzadifizza184-ai/attestkit
cd <REPO>/attestkit
python3 -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
attestkit verify --local-fixtures ./demo/fixtures --anchor-kind v1 --cycle cyc-003 --format text
python3 demo/demo_tamper.py --transcript demo/demo-transcript.txt
```

The offline simulator uses synthetic local fixtures (three cycle slugs, five telemetry tables, canonical row chains, Merkle roots) to show a clean verification (score 100), a single-leaf host-root edit while the host console stays "clean", and off-host detection (score 58, `FAIL`). Its score display illustrates the verifier's scoring, not a compliance score. See [demo-script.md](demo-script.md) for the 90-second silent screen demo and its GIF / terminal-asciinema text fallback.

## Deploying in your own account

You need: an **independent AWS account** for the anchor bucket, S3 Object Lock enabled on that bucket, a publisher on the host that emits cycle slugs and leaf sets, and a **read-only `s3:GetObject`** policy for the verifier. Replace every placeholder with your own values.

```bash
attestkit verify \
  --bucket <YOUR_BUCKET> \
  --region <YOUR_REGION> \
  --prefix <YOUR_PREFIX> \
  --format json --output ./attestkit-report.json
```

The verifier never calls AWS services other than `s3:GetObject` on `<YOUR_BUCKET>` and needs no production account credentials. To let an auditor reproduce the result, hand them the report JSON, the read-only policy excerpt, the Object Lock configuration, and the replay command above.

## Commercial add-ons (self-serve, no contact required)

- **[AttestKit Deployment Kit — $299](https://parasbutt.gumroad.com/l/attestkit-deployment-kit)** — self-serve deployment package: anchor-bucket/Object Lock templates, publisher wiring guide, verifier configuration, and an auditor replay bundle template.
- **[AttestKit Evidence Quick-Check — $29](https://parasbutt.gumroad.com/l/khysub)** — 10-point trust-boundary & control readiness self-assessment plus an evidence index.

All purchases and engagement intake happen on those external marketplaces. **No contact forms, no outbound messaging, and no unsolicited outreach.**

## Security & sanitization policy

- Report vulnerabilities privately via a **GitHub private security advisory**; see [SECURITY.md](SECURITY.md). We never ask for live lab, production, or credential access to investigate a report.
- Public material must contain **zero** real host identifiers, account IDs, bucket names, ARNs, or region-specific identifiers. See [SANITIZATION.md](SANITIZATION.md) for the forbidden-identifier checklist and the `rg` pre-publish check.
- Repository license: [MIT](LICENSE). Copyright 2026 AttestKit Contributors.

## Security, governance and roadmap

- [SECURITY.md](SECURITY.md) — supported versions, private vulnerability reporting (7-day initial response), disclosure policy, no real keys in reports.
- [THREAT_MODEL.md](THREAT_MODEL.md) — trust boundaries, dual RSA + ML-DSA-65 key handling, honest `WARN` semantics, explicit non-claims, control mapping only.
- [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) — severity, containment and coordinated-disclosure runbook.
- [GOVERNANCE.md](GOVERNANCE.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — maintainer roles, review process, release signing policy, community standards.
- [docs/SBOM.md](docs/SBOM.md) — CycloneDX SBOM generation and signed-release / checksum verification.
- [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md) — security-baseline readiness roadmap and documented lab defects (roadmap, not completion claims).
