# AttestKit Governance

AttestKit is an MIT-licensed, open-core project for independent, off-host Merkle integrity verification of anchored telemetry. This document defines maintainer roles, contribution and review flow, release signing policy, and security decision-making. It is a governance baseline for the GitHub Secure Open Source Fund / LFX readiness effort; see [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md) for milestone status.

## Roles

| Role | Responsibilities | Appointment / removal |
| --- | --- | --- |
| **Lead Maintainer** | Final arbiter for release approval, security response coordination, branch-protection and repository settings, community moderation escalation. | Appointed by consensus of existing maintainers; removal by majority maintainer vote after documented review. |
| **Maintainer** | Reviews pull requests and private advisories, merges approved changes, cuts and signs releases, maintains CI and security tooling. | Nominated by a maintainer after sustained contribution; confirmed by majority vote of current maintainers. |
| **Security Response Lead** | Triages private vulnerability reports, owns the 7-day acknowledgement commitment, coordinates GHSA publication and [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md). | Designated by the Lead Maintainer from among maintainers. |
| **Contributor** | Submits issues, fixes, tests, documentation, and threat-model improvements. | Self-declared by participating; recognition via commit co-authorship and release notes. |

Minimum review quorum for code affecting `src/attestkit/` (canonical hashing, cycle pairing, verdict scoring, signature handling) is **one maintainer other than the author**, plus green CI. Security fixes may be developed in a private fork or security advisory draft and merged via a reviewed PR without pre-disclosure.

## Decision-making

- Routine changes: lazy consensus — a PR may merge after review and CI checks pass with no unresolved objection.
- Design changes affecting the trust boundary, verdict semantics, key handling, or public API: explicit approval from maintainers (recorded in the PR/issue), with a written note on backwards compatibility and threat-model impact.
- Conflicts of interest: a maintainer with a financial or personal stake in a change recuses themselves from the approval decision.
- Community standards are enforced per [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md); public identifiers and secrets are prohibited per [SANITIZATION.md](SANITIZATION.md).

## Contribution and review process

1. Open an issue first for behavior or design changes; use a private advisory from <https://github.com/shahzadifizza184-ai/attestkit/security/advisories/new> for vulnerabilities or any suspected real-identifier exposure.
2. Fork and work on a topic branch. Add or update pytest coverage for every behavioral change, especially verdict-correctness cases (`PASS` / `WARN` / `FAIL` and score deductions).
3. Run locally before opening a PR:
   ```bash
   python3 -m pip install -e ".[dev]" "ruff==0.17.8"
   ruff check --isolated --select E4,E7,E9,F .
   python3 -m pytest -q
   ```
   plus the pre-publish sanitization `rg` check from [SANITIZATION.md](SANITIZATION.md) (must report `CLEAN`).
4. Open a pull request describing the threat-model impact, test evidence, and any sanitization or dependency changes. Use `squash` merge to `main`; never force-push to `main`.
5. Branch protection on `main` requires CI status checks, conversation resolution, and disallows force pushes and branch deletion. Direct pushes to `main` are reserved for maintainers for security-sensitive emergency fixes and repository automation.

## Security governance

- Private vulnerability reporting, response commitments, and disclosure policy: [SECURITY.md](SECURITY.md).
- Threats, trust boundary, key handling, and non-claims: [THREAT_MODEL.md](THREAT_MODEL.md).
- Triage, severity, containment, and coordinated-disclosure runbook: [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md).
- We never request live lab, production AWS, or credential access from reporters or auditors.

## Release and signing policy

Releases are cut from `main` at a signed tag `vX.Y.Z` (semantic versioning) by a maintainer.

1. **Verify the baseline:** CI green on the release commit, sanitization `rg` check `CLEAN`, dependency review clean, and no open Critical/High advisories affecting the release.
2. **Build reproducibly from CI:** `.github/workflows/release.yml` builds the wheel and sdist, generates a CycloneDX JSON SBOM with pinned tooling, and writes `SHA256SUMS.txt` for all release artifacts.
3. **Sign artifacts:** release CI signs each release artifact, the SBOM, and `SHA256SUMS.txt` using [Sigstore cosign keyless signing](https://docs.sigstore.dev/signing/quickstart/) with GitHub OIDC (`id-token: write`, least-privilege), producing detached `.sig` and `.pem` certificate bundles. If keyless signing is unavailable, a maintainer signs with GPG and publishes the public key fingerprint in the release notes and [docs/SBOM.md](docs/SBOM.md); never commit private keys to the repository or CI secrets files.
4. **Sign the tag:** maintainers sign git tags locally (`git tag -s vX.Y.Z`) with their GPG key and publish the key fingerprint in [docs/SBOM.md](docs/SBOM.md). Verify with `git verify-tag vX.Y.Z`.
5. **Verify before use:** download the release artifacts, run `sha256sum -c SHA256SUMS.txt`, verify cosign signatures and the signing identity, and confirm the signed tag. Full commands are in [docs/SBOM.md](docs/SBOM.md).
6. **Key handling:** RSA and ML-DSA-65 *verification* keys used by the off-host verifier are supplied by the operator out-of-band; AttestKit's own release signing keys are never used as canary/signing keys and are never placed in public fixtures or CI caches.

A release is **unsigned / unverified** if checksums, signatures, or a verifiable signing identity are missing; consumers must treat it as untrusted and may file a private advisory.

## Related documents

[README.md](README.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) · [SANITIZATION.md](SANITIZATION.md) · [docs/SBOM.md](docs/SBOM.md) · [SOSS-FUND-PLAN.md](SOSS-FUND-PLAN.md)
