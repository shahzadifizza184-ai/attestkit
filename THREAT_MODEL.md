# AttestKit Threat Model

**Status:** baseline threat model for the public open-core verifier; roadmap items are tracked in [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md). This document states the trust boundary precisely so that users and auditors do not over-claim what AttestKit proves. It complements — and does not replace — [README.md](README.md), [auditor-brief.md](auditor-brief.md), [SECURITY.md](SECURITY.md), and [SANITIZATION.md](SANITIZATION.md).

## 1. System description and scope

AttestKit is an **off-host Merkle integrity verifier** for host-generated application/canary telemetry. It does not collect telemetry itself and does not run in the customer's production account.

- **Publisher (customer side, on or near the host):** for each publication cycle covering five telemetry tables (`events`, `credentials`, `tokens`, `alerts`, `dns_queries`), folds rows with canonical SHA-256 row chaining `canonical_row_hash(prev_hash, row, exclude_cols)`, computes per-table SHA-256 Merkle roots and leaf-set fingerprints, and aggregates them into `merkle_root_all`. It writes anchors and leaf sets to the off-host anchor bucket under generic, cycle-slug-keyed paths. v2 anchors may carry **dual RSA + ML-DSA-65** signatures.
- **Off-host anchor (independent AWS account):** S3 bucket with Object Lock enabled, assumed immutable once objects are written. Anchors, leaf sets, telemetry objects, and optional signature sidecars live here.
- **Verifier (read-only, off-host):** holds only **`s3:GetObject`** on the anchor bucket (`<YOUR_BUCKET>`), optionally with a scoped `s3:ListBucket` prefix condition as shown in `infra/iam.json`; no `Put`/`Delete`, no other AWS services, no outbound calls beyond those objects. It pairs anchors to leaf sets **strictly by cycle slug**, recomputes canonical row chains, per-table and aggregate Merkle roots, checks head-hash continuity, and emits per-check verdicts (`PASS` / `WARN` / `FAIL`), reason codes, cursor state, and a score. Offline mode reads synthetic local fixtures only.
- **Auditor / report consumer:** receives the JSON report, sanitized replay command, read-only policy excerpt, Object Lock configuration, and (if requested) public verification keys and signature sidecars.

**Trust anchor:** the integrity assertion is rooted in (a) S3 Object Lock in an **independent AWS account** so the publisher/host cannot retroactively alter or delete committed objects, and (b) out-of-band public verification keys when dual-signature verification is requested. The verifier is intentionally unprivileged so a verifier compromise cannot rewrite the evidence.

## 2. Assets and trust boundaries

| Boundary | What crosses it | Trust assumption | Controls |
| --- | --- | --- | --- |
| **B1: Host / telemetry producer → publisher** | Raw rows from application/canary code and host-local files | **Not trusted** for pre-write integrity or completeness | Canonical row hashing; `exclude_cols` normalization; explicit non-claim on pre-write host state |
| **B2: Publisher → off-host anchor bucket** | Canonical leaves, Merkle roots, head hashes, cycle slugs, optional dual signatures | Publisher is untrusted *after* commit; Object Lock prevents retroactive mutation | Independent-account S3 Object Lock, versioning, strict cycle-slug key layout |
| **B3: Anchor bucket → verifier** | `GetObject` reads of anchors, leaf sets, signature sidecars | Authenticity of S3 transport; immutability of locked objects | Least-privilege `s3:GetObject` policy; no production-account access; slug-based pairing |
| **B4: Public verification keys → verifier** | RSA and ML-DSA-65 public keys and fingerprints | Keys obtained out-of-band and authenticated by the operator | Dual-signature verification; missing keys ⇒ `WARN` / partial, never `PASS` |
| **B5: Verifier → auditor report** | Per-check verdicts, score, reason codes, replay command | Report correctness depends on verifier code integrity | Verdict-correctness test suite, SHA-pinned CI, signed releases, CycloneDX SBOM, sanitization policy |
| **B6: Repository / CI → published artifacts** | Source, workflows, dependencies, release assets | Supply-chain integrity | Branch protection, CodeQL, secret scanning + push protection, Dependabot, SHA-pinned actions with least-privilege `permissions:`, signed releases |

## 3. Threats, mitigations, and residual risk

| ID | Threat | Mitigation in AttestKit | Residual risk / status |
| --- | --- | --- | --- |
| T1 | Compromised host edits a leaf in the host copy while leaving the host console "clean" | Off-host verifier recomputes canonical row chains and Merkle roots against the locked anchor; single-leaf edit is detected (offline demo: score 100 → 58, `FAIL`) | **Out of scope for pre-write**: a host that fabricates rows *before* the first anchor write produces a self-consistent but false chain |
| T2 | Partial publication followed by timestamp/"newest object" mispairing (Object Lock makes partial runs permanent) | Anchors paired to leaf sets **strictly by cycle slug**, never by timestamp; mismatch is `FAIL` | Correctly handles observed mispairing; slug generation remains publisher's responsibility |
| T3 | Cursor drift causes head-hash comparison to be skipped | `telemetry-chain` reports `WARN` / partial and deducts its normalized weight; **never `PASS`** (prior defective `PASS` behavior documented in [README.md](README.md)) | Operator must investigate drift; AttestKit does not auto-heal cursors |
| T4 | Anchor/leaf tampering or deletion by a host-level principal | Object Lock + versioning in an independent AWS account; separate account boundary from the host | Depends on independent-account administration and correct Object Lock configuration; not enforced by AttestKit code |
| T5 | Verifier compromised or granted excessive AWS permissions | `s3:GetObject` only (no `List*`/`Put*`/`Delete*`), no other AWS services, offline fixtures mode | Least privilege limits blast radius; running the verifier on an untrusted machine can forge *reports*, not locked anchors |
| T6 | Signature verification skipped silently or only one algorithm checked | `dual-signature` reports `WARN` / partial (`"integrity verified from S3 anchor only"`) when public keys are absent; **never `PASS`** | **Roadmap defect (not fixed):** secondary verifier historically checked RSA only; must enforce dual RSA + ML-DSA-65 verification per [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md) |
| T7 | Canonicalization / actor-salt divergence across implementations breaks reproducible hashes | Single canonical row-hash specification, canonical JSON, `exclude_cols`, regression tests against synthetic fixtures | **Roadmap defect (not fixed):** 3 incompatible actor-salt algorithms observed in the internal lab; salt versioning must be specified and tested |
| T8 | Alert-delivery loss / unprocessed queue messages hidden behind a clean report | Explicit `WARN`/`FAIL` semantics for missing anchors and chain breaks | **Roadmap defect (not fixed):** DLQ silent loss (internal lab baseline: 252 unprocessed, 137 DLQ messages); AttestKit does not currently prove alarm delivery |
| T9 | Missing correlation across pipeline stages impedes incident replay | Report includes reason codes, cursor state, slug, UTC timestamp, replay command | **Roadmap defect (not fixed):** 0 end-to-end correlation IDs in internal lab baseline |
| T10 | Secret or real-identifier leakage into public repo, reports, or advisories | [SANITIZATION.md](SANITIZATION.md) forbidden-identifier list and `rg` check, pytest sanitization test, GitHub secret scanning + push protection, SECURITY.md "no real keys in reports" | Requires ongoing discipline; on exposure, rotate/revoke first and never rewrite public history |
| T11 | Malicious dependency or compromised CI/release pipeline | Dependabot, CodeQL, SHA-pinned third-party actions, `permissions: contents: read` default, signed releases + checksums + SBOM | Third-party action pins must be updated deliberately; verify release signatures before use |
| T12 | Absence of telemetry / canary never fired | Not detectable by hashing; explicitly declared a non-claim | Use independent alerting/monitoring outside AttestKit |

## 4. Dual RSA + ML-DSA-65 key handling

v2 anchors may carry dual signatures using **RSA** (classical assurance) and **ML-DSA-65** (FIPS 204 post-quantum assurance). Key-handling rules:

1. **Private keys** are generated and held by the operator's publisher/signing environment. They are never stored in this repository, synthetic fixtures, CI secrets, or release artifacts. No real keys appear in reports or advisories.
2. **Public verification keys** (and their fingerprints) are distributed to verifiers/auditors out-of-band; the verifier does not fetch keys from the anchor bucket it is verifying (that would let an attacker who can write to the bucket substitute keys).
3. **Verification semantics:** when both public keys and both signature sidecars are supplied, both algorithms must verify for `dual-signature` to `PASS`. If either key or sidecar is absent or invalid, the check is `WARN` / partial or `FAIL` as appropriate — never a silent `PASS` on RSA alone. Without public keys, `dual-signature` is `WARN` / partial with reason `"integrity verified from S3 anchor only"`.
4. **Rotation / compromise:** rotate signing keys on suspicion of exposure; publish new public key fingerprints with a signed release note; re-anchor affected cycles from clean synthetic/lab data where possible; see [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md). Do not reuse AttestKit release-signing keys as publisher signing keys.
5. **Current status:** the open-core S3-only verifier path does not assert dual-signature validity without keys; enforcing dual verification in the secondary verifier is a tracked roadmap milestone.

## 5. Honest `WARN` semantics and scoring

Score starts at **100**, normalized across checks actually run; each `WARN` or `FAIL` deducts its normalized weight. **Overall `PASS` requires score >= 85 with no error and all required checks completed.** Relative weights from [README.md](README.md): `anchors-present` 30, `v2-version` 10, `cycle-pairing` 20, `leaf-set-integrity` 16, `per-table-merkle-roots` 30, `leaf-set-fingerprints` 10, `aggregate-merkle-root` 20, `merkle-root` 26, `head-hash-chain` 16, `telemetry-chain` 22, `dual-signature` 20, `freshness` (optional) 10.

| Verdict | Meaning |
| --- | --- |
| `PASS` | Score >= 85 with no error; all required integrity checks completed. |
| `WARN` / partial | A check could **not** complete in full; **never a pass**; its weight is deducted. Examples: cursor drift in `telemetry-chain`, missing public keys in `dual-signature`. |
| `FAIL` | Verifiable inconsistency: slug mismatch, altered leaf, broken row chain, missing/unreadable anchor. |

The score is a verifier diagnostic, **not** a compliance score or a certification result.

## 6. Explicit non-claims

AttestKit **does NOT**:

- prove the host was uncompromised **before** telemetry was written;
- prove a canary fired or an alert was delivered when no telemetry exists or no telemetry reached the anchor;
- enforce S3 Object Lock immutability itself (assumes independent-account Object Lock is correctly configured);
- assert dual RSA + ML-DSA-65 signature validity without authenticated public verification keys;
- replace AWS CloudTrail log validation, which authenticates AWS-delivered files only;
- provide confidentiality for telemetry payloads, a full logging/monitoring program, or detection of silent DLQ/alert-delivery loss;
- grant SOC 2, NIST, or ISO/IEC certification, attestation, or compliance guarantees;
- defend against colluding administrators of the independent anchor AWS account or compromised root trust on the auditor's machine.

## 7. Control mapping (mapping only — not certification)

AttestKit evidence **maps to** and **supports** the following controls; control ownership and compliance conclusions remain with the entity.

| Control | Exact ID | How AttestKit evidence supports it |
| --- | --- | --- |
| SOC 2 Trust Services Criteria — System Monitoring / Detection | **CC7.2** | Tamper-evident anchors give reproducible evidence of anomalies in monitored telemetry chains across cycles. |
| NIST SP 800-53 — Protection of Audit Information | **AU-9** | Object-Locked off-host anchors plus root verification support evidence that audit information is protected from modification once written. |
| ISO/IEC 27001:2022 — Logging | **A.8.15** | Slug pairing, Merkle roots, and verdicts support evidence that logs are timestamped and verifiable within the anchored scope. |

See [auditor-brief.md](auditor-brief.md) for the one-page auditor view and replay instructions.

## 8. Related documents

[SECURITY.md](SECURITY.md) · [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [GOVERNANCE.md](GOVERNANCE.md) · [SANITIZATION.md](SANITIZATION.md) · [docs/SBOM.md](docs/SBOM.md) · [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md)
