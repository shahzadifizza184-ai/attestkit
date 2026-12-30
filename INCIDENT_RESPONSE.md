# AttestKit Incident Response Plan

This runbook covers security vulnerabilities in AttestKit, compromised CI or release artifacts, verdict-correctness defects that could mislead an auditor, and accidental exposure of real keys or environment identifiers in public artifacts. It implements the response commitment in [SECURITY.md](SECURITY.md) and the roles in [GOVERNANCE.md](GOVERNANCE.md).

## 1. Contact and reporting channel

- **Primary (private):** <https://github.com/shahzadifizza184-ai/attestkit/security/advisories/new> (GitHub Private Vulnerability Reporting).
- **Escalation for conduct or urgent maintainer contact:** GitHub private messaging to the lead maintainer at <https://github.com/shahzadifizza184-ai>.
- **No email addresses, live lab access, production AWS access, or credentials** are requested or accepted. No bug bounty is offered.
- **No real keys or identifiers in reports:** never paste AWS keys, private RSA / ML-DSA-65 keys, tokens, account IDs, real bucket names/ARNs, host IDs, region codes, or customer telemetry into advisories, issues, or commits. State *where* an exposure occurred; remediation happens out-of-band.

## 2. Roles

| Role | Duty during an incident |
| --- | --- |
| **Incident Commander (Lead Maintainer)** | Owns severity decision, containment authorization, timeline, and final sign-off. |
| **Security Response Lead** | Acknowledges within 7 calendar days, reproduces on synthetic fixtures, maintains the private advisory, coordinates disclosure. |
| **Reviewer / Fix Owner** | Implements the fix and regression tests; second maintainer reviews code affecting `src/attestkit/`. |
| **Communications / Reporter Liaison** | Sends status updates at least weekly, drafts the GHSA and release notes, credits the reporter unless anonymity requested. |

## 3. Severity matrix

| Severity | Criteria (AttestKit-specific) | Initial response |
| --- | --- | --- |
| **Critical** | Verified false `PASS` on altered leaves or broken chain; dual-signature bypass; exposed private signing key or CI token; malicious released artifact; real AWS credential or live identifier published in the repo | Acknowledge within 7 calendar days (best effort 24-48h for Critical); immediate containment (revoke/rotate, unpublish or mark release compromised), fix before disclosure |
| **High** | Slug-mispairing or canonical-hash defect producing incorrect verdicts; verifier privilege escalation; dependency compromise with exploitable path | Acknowledge within 7 calendar days; fix or documented mitigation targeted within 30 days |
| **Medium** | Missing `WARN` deduction on cursor drift; incomplete signature-key validation; DoS on large synthetic fixtures; misleading report reason codes | Acknowledge within 7 calendar days; fix in next patch/minor release |
| **Low** | Documentation/threat-model inaccuracies, non-security test fragility, cosmetic report formatting | Acknowledge within 7 calendar days; fix in regular maintenance |

## 4. Runbook

1. **Detect & acknowledge (T+0 to T+7 days).** Record the private advisory ID, reporter, affected version/commit, and severity. Send the initial acknowledgement within 7 calendar days confirming the 90-day coordinated-disclosure default and the no-live-access / no-real-keys policy.
2. **Contain.** For exposed credentials or keys: **rotate/revoke first**, then remove from public artifacts. Never rewrite public git history to "fix" a leak; rotate the exposed resource instead and publish a GHSA. For a compromised release: mark the tag/release as compromised, remove download links, publish checksums of the clean rebuild, and revoke signing certificates/keys as needed. For a compromised workflow: disable the affected workflow, rotate repository secrets and OIDC trust configuration, and review recent runs.
3. **Investigate.** Reproduce on synthetic fixtures under `demo/fixtures/` or sanitized artifacts only. Classify against [THREAT_MODEL.md](THREAT_MODEL.md) boundaries: is this an integrity-verification defect, an out-of-scope pre-write host issue, or an operational/alerting gap? Record affected checks, weights, and verdicts.
4. **Remediate & verify.** Write a failing pytest regression case first, then fix. Confirm `ruff check --isolated --select E4,E7,E9,F .`, `python3 -m pytest -q`, build, and the sanitization `rg` check from [SANITIZATION.md](SANITIZATION.md) (`CLEAN`). Have a second maintainer review any change to hashing, pairing, scoring, or signature handling. Cut a patched release following [GOVERNANCE.md](GOVERNANCE.md) (signed tag, checksums, cosign signatures, SBOM).
5. **Coordinated disclosure.** Default embargo: 90 days from acknowledgement, or earlier with reporter agreement. Publish a GitHub Security Advisory with affected/fixed versions, impact bounded by the trust boundary, mitigation, remediation commit, and reporter credit (unless anonymous). If a fix cannot ship before the deadline, publish the advisory with interim mitigations and an updated timeline.
6. **Post-incident.** Within 5 business days of closure, record root cause, detection signal, timeline, and follow-up actions in a closed postmortem comment on the advisory; update [THREAT_MODEL.md](THREAT_MODEL.md), [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md) milestone status, and CI guards where relevant.

## 5. Advisory templates

**Initial acknowledgement (within 7 days):**
> Thank you for reporting this privately. We have recorded it as <GHSA-ID> and classified it as <severity> under our [SECURITY.md](SECURITY.md) policy. Our initial response target is met; we will reproduce against synthetic fixtures and provide status updates at least weekly. Please do not include real keys, credentials, account/bucket identifiers, or customer telemetry; our default coordinated disclosure window is 90 days from acknowledgement.

**Disclosure notice:**
> Fixed in <version>/<commit>. Impact applies within the trust boundary described in [THREAT_MODEL.md](THREAT_MODEL.md): AttestKit proves integrity of telemetry once written to the off-host S3 anchor and does not prove pre-write host integrity or canary execution. Reporter: <credit or anonymous>. Verification artifacts: checksums, cosign signatures, and CycloneDX SBOM per [docs/SBOM.md](docs/SBOM.md).

## 6. Related documents

[SECURITY.md](SECURITY.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [GOVERNANCE.md](GOVERNANCE.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SANITIZATION.md](SANITIZATION.md) · [docs/SBOM.md](docs/SBOM.md) · [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md)
