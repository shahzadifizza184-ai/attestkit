# Security Policy

## Private vulnerability reporting

**Report vulnerabilities privately via GitHub Private Vulnerability Reporting:**
<https://github.com/shahzadifizza184-ai/attestkit/security/advisories/new>
(`Security` tab → `Report a vulnerability` on [shahzadifizza184-ai/attestkit](https://github.com/shahzadifizza184-ai/attestkit)).

Do **not** open a public issue, discussion, or pull request for an unreported vulnerability, and do **not** post proof-of-concept identifiers, customer data, or real environment details publicly.

**Response commitment:** We will send an initial acknowledgement within **7 calendar days** of a private advisory, provide triage status updates at least weekly until resolution, and coordinate the disclosure timeline with the reporter. Our target is a fix or documented mitigation within 30 days for High/Critical verdict-correctness or key-handling issues; if we cannot meet that target, we will say so explicitly in the advisory.

**Disclosure policy:** Coordinated disclosure with a default **90-day** embargo from acknowledgement, or earlier if the reporter and maintainers agree. On publication we credit the reporter (unless they request anonymity), publish a GitHub Security Advisory (GHSA) with affected versions, impact, mitigation, and remediation commit, and update [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) and [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md) with the verified outcome. No bug bounty program is currently offered.

**Do not include real keys or live identifiers in reports.** Never attach AWS access keys, secret keys, session tokens, private signing keys (RSA or ML-DSA-65), account IDs, real bucket names or ARNs, host/instance IDs, IAM principal names, real region codes, internal hostnames/IPs, or unredacted customer telemetry. Reproduce against **synthetic or public fixtures** under `demo/fixtures/` and use the approved placeholders in [SANITIZATION.md](SANITIZATION.md). If a real secret or identifier was exposed anywhere, state only *that* it was exposed and where; we will coordinate rotation/revocation out-of-band and never request the secret value itself.

**Access policy:** We **never** request access to your live lab, production AWS account, buckets, credentials, or telemetry. Investigation is performed on synthetic local fixtures or sanitized artifacts you choose to provide. Likewise, the vendor is never granted production AWS access to run or verify AttestKit.

**In scope:** canonical row-hashing canonicalization defects, cycle-slug pairing errors, chain/head-hash continuity errors, dual RSA + ML-DSA-65 signature-verification defects, `WARN`/`PASS` verdict-correctness defects (a skipped check reported as `PASS`), verifier privilege escalation, and supply-chain/CI or release-integrity issues.

Include in your report: affected version or commit, reproduction steps against synthetic fixtures, expected vs. actual verdict, relevant synthetic hash/digest values, and whether the issue is security-relevant or verdict-correctness.

## Supported versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes — security fixes and verdict-correctness fixes |
| `< 1.0` | No — upgrade to `1.0.x` before reporting a reproduction |

Verdict-correctness defects (for example, a skipped check reported as `PASS` instead of `WARN` / partial) are treated as security-relevant and patched in supported versions.

## What the verifier reads

The AttestKit verifier's only AWS permission is **`s3:GetObject`** on the customer-controlled off-host anchor bucket (`<YOUR_BUCKET>`) in `<YOUR_REGION>`. Specifically it reads:

- Anchor objects containing committed Merkle roots / head hashes, cycle slugs, and publication timestamps.
- Leaf-set objects (or leaf manifests) for the cycles under verification.
- Bucket/Object Lock configuration metadata only if supplied by the operator as static configuration or a read-only policy excerpt — the verifier does not require `s3:GetObjectLockConfiguration` or any `s3:List*`, `s3:Put*`, or `s3:Delete*` permission to perform verification.

It does **not** read application payloads outside the hashed leaf records, AWS CloudTrail logs, IAM credentials, or any other AWS service. It makes **no outbound network calls** beyond the `s3:GetObject` requests for the specified anchor bucket. The offline demo reads local synthetic fixture files only.

## Trust boundary reminder

Verification proves the integrity of telemetry **once written to the off-host S3 anchor**, assuming S3 Object Lock in an independent account. It does not prove the host was uncompromised before writing, and it does not prove a canary fired if no telemetry was generated. See [THREAT_MODEL.md](THREAT_MODEL.md) for the full boundary and non-claims.

## Related project policies

[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [GOVERNANCE.md](GOVERNANCE.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) · [SANITIZATION.md](SANITIZATION.md) · [docs/SBOM.md](docs/SBOM.md)
