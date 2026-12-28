# AttestKit — Auditor Brief

**One-page technical overview | Open-core, off-host Merkle verifier for application/canary telemetry**

## What AttestKit is

AttestKit is an independent integrity verifier for host-generated application/canary telemetry anchored to an immutable, off-host Amazon S3 bucket. It lets an auditor check that reported telemetry matches what was committed at publication time, without trusting the host, publisher, or any SaaS. The verifier holds **read-only `s3:GetObject` on the anchor bucket only**; the vendor has no production AWS access. AttestKit **complements — does not replace — AWS CloudTrail log validation**, which authenticates AWS-delivered files only.

## Mechanism

1. **Anchoring (customer side).** Each cycle covers five tables: `events`, `credentials`, `tokens`, `alerts`, `dns_queries`. Per table, rows fold via canonical SHA-256 row chain `canonical_row_hash(prev_hash, row, exclude_cols)` into a per-table SHA-256 Merkle root and leaf-set fingerprint; per-table roots aggregate to `merkle_root_all`. Anchor and leaf set are paired **strictly by cycle slug**. v2 anchors optionally carry dual **RSA + ML-DSA-65** signatures. Immutability is assumed from **S3 Object Lock** in an **independent AWS account**.
2. **Verification (off-host).** The verifier reads anchor, leaf-set, and optional signature objects, recomputes roots, and checks chain/head-hash continuity. **Cursor drift** (expected vs. published cursor disagreement) is never silently skipped.

**Generic S3 key layout** (under `<YOUR_BUCKET>/`; `<slug>` is the cycle slug, `<table>` one of the five tables):

```text
anchors/YYYY/MM/DD/chain-head-<slug>.json
anchors/YYYY/MM/DD/merkle-v2-<slug>.json
anchors/YYYY/MM/DD/merkle-v2-leaves-<slug>.json.gz
telemetry/YYYY/MM/DD/<table>-<slug>.jsonl.gz
signatures/anchors/YYYY/MM/DD/merkle-v2-<slug>.json.sig.json
```

**Why slug pairing matters.** Object Lock makes partial publications permanent; "newest anchor with newest leaves" mispaired a `13:43:55Z` anchor with a `13:40:48Z` leaf set in an earlier audit. Strict slug pairing surfaces such mismatches as `FAIL`.

## Trust boundary and limitations

> **SCOPE OF THE ASSERTION**
> AttestKit proves the **integrity of telemetry once written to the off-host S3 anchor**: that the leaves match the committed Merkle root/head hash and that the chain is continuous.
>
> It does **NOT** prove the host was uncompromised before writing, or that a canary fired if no telemetry was generated.
> It does **NOT** enforce immutability (S3 Object Lock in an independent account is assumed) or assert dual signature validity without public keys.
> It does **NOT** substitute for CloudTrail log validation or a complete logging/monitoring program.

## Control mapping

AttestKit **maps to** and **supports evidence for** the controls below; it does **not** confer certification or compliance guarantees, and control ownership remains with the entity.

| Control | Exact ID | How AttestKit evidence supports it |
| --- | --- | --- |
| SOC 2 Trust Services Criteria — System Monitoring / Detection | **CC7.2** | Tamper-evident anchors give reproducible evidence of anomalies in monitored telemetry chains across cycles. |
| NIST SP 800-53 — Protection of Audit Information | **AU-9** | Object-Locked off-host anchors plus root verification support evidence that audit information is protected from modification once written. |
| ISO/IEC 27001:2022 — Logging | **A.8.15** | Slug pairing, Merkle roots, and verdicts support evidence that logs are timestamped and verifiable within the anchored scope. |

## Artifacts an auditor receives

- Summary and JSON report: **per-check verdicts**, reason codes, score, cursor state, verifier commit, UTC timestamp.
- Anchor keys, cycle slug, publication timestamp, head hash, per-table Merkle roots, leaf-set fingerprints, `merkle_root_all`, recomputed digests.
- Read-only IAM / bucket-policy excerpt (`GetObject`-only), S3 Object Lock configuration, and exact sanitized replay command; public keys and signature sidecars only if signature verification was requested.

## Score and verdict semantics

The score starts at **100**, normalized across the checks actually run; each `WARN` or `FAIL` check deducts its normalized weight. Overall **PASS requires score >= 85 with no error**.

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
| **PASS** | Score >= 85 with no error; all required integrity checks completed. |
| **WARN / partial** | A check could **not** complete in full — never a pass; its weight is deducted. Examples: cursor drift skips head-hash comparison in `telemetry-chain`; missing public keys leave `dual-signature` at `"integrity verified from S3 anchor only"`. |
| **FAIL** | Verifiable inconsistency: slug mismatch, altered leaf, broken row chain, or missing/unreadable anchor. |

**Honest signature and drift semantics.** v2 anchors may carry dual RSA + ML-DSA-65 signatures, but without public verification keys `dual-signature` reports **`WARN` / partial** (`"integrity verified from S3 anchor only"`), **never PASS**; S3-only verification does not assert signature validity. Likewise, on cursor drift `telemetry-chain` is **`WARN` / partial** (head-hash comparison skipped), never `PASS`, and deducts its normalized weight. A prior audit found `telemetry-chain: PASS` under cursor drift; such a report is defective.

## Independent re-run from S3 alone

1. Obtain a read-only principal scoped to `s3:GetObject` on the anchor bucket (no production access).
2. Run the open-core verifier with `<YOUR_BUCKET>`, `<YOUR_REGION>`, and the reporting window.
3. Confirm anchor keys, cycle slugs, head hashes, and verdicts match the submitted artifacts; optionally recompute one Merkle root with a standalone SHA-256 script.

No vendor account, SaaS service, or production credential is involved.
