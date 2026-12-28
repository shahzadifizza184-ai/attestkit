# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes — security fixes and verdict-correctness fixes |
| `< 1.0` | No — upgrade to `1.0.x` before reporting a reproduction |

Verdict-correctness defects (for example, a skipped check reported as `PASS` instead of `WARN` / partial) are treated as security-relevant and patched in supported versions.

## Reporting a vulnerability

**Use a GitHub private security advisory** on the open-core repository (`Security` tab → `Report a vulnerability`). Do **not** open a public issue for an unreported vulnerability, and do **not** post proof-of-concept identifiers or customer data publicly.

Include: affected version/commit, reproduction steps against **synthetic or public fixtures**, expected vs. actual verdict, and any relevant hash/digest values (with real identifiers redacted per [SANITIZATION.md](SANITIZATION.md)).

**Access policy:** We **never** request access to your live lab, production AWS account, buckets, credentials, or telemetry. Investigation is performed on synthetic local fixtures or sanitized artifacts you choose to provide. Likewise, the vendor is never granted production AWS access to run or verify AttestKit.

We will acknowledge private advisories and coordinate disclosure with the reporter; no bounty program is offered.

## What the verifier reads

The AttestKit verifier's only AWS permission is **`s3:GetObject`** on the customer-controlled off-host anchor bucket (`<YOUR_BUCKET>`) in `<YOUR_REGION>`. Specifically it reads:

- Anchor objects containing committed Merkle roots / head hashes, cycle slugs, and publication timestamps.
- Leaf-set objects (or leaf manifests) for the cycles under verification.
- Bucket/Object Lock configuration metadata only if supplied by the operator as static configuration or a read-only policy excerpt — the verifier does not require `s3:GetObjectLockConfiguration` or any `s3:List*`, `s3:Put*`, or `s3:Delete*` permission to perform verification.

It does **not** read application payloads outside the hashed leaf records, AWS CloudTrail logs, IAM credentials, or any other AWS service. It makes **no outbound network calls** beyond the `s3:GetObject` requests for the specified anchor bucket. The offline demo reads local synthetic fixture files only.

## Trust boundary reminder

Verification proves the integrity of telemetry **once written to the off-host S3 anchor**, assuming S3 Object Lock in an independent account. It does not prove the host was uncompromised before writing, and it does not prove a canary fired if no telemetry was generated.
