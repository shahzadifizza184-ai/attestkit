# GitHub Secure Open Source Fund / LFX Readiness Plan

**Document type:** roadmap and evidence plan, **not a completion claim**. Prepared 2026-12-30 for the public `shahzadifizza184-ai/attestkit` repository.

**Honest eligibility note:** The GitHub Secure Open Source Fund ($10,000; ~20h total: 15h over 3 weeks + 2.5h at each of two check-ins) is paid via GitHub Sponsors and requires a Sponsors-supported region (or GitHub-confirmed fiscal-host acceptance), an eligible OSS license, governance, Code of Conduct, and a Privacy Statement. The project's MIT license, CoC, and governance baseline are in place, but **regional eligibility for payout is unverified and must be confirmed with GitHub before relying on funding**. LFX / OpenSSF mentorship stipends are country-tiered and fund contributions to a host foundation project, not AttestKit directly. This plan is useful for either track as a concrete security-maturity roadmap.

## The 6 core GitHub security features + required artifacts

| # | Requirement | Repository implementation | Status |
| --- | --- | --- | --- |
| 1 | Private vulnerability reporting | [SECURITY.md](SECURITY.md) → <https://github.com/shahzadifizza184-ai/attestkit/security/advisories/new>, 7-day initial response, 90-day coordinated disclosure, no real keys in reports | **Enabled** — `PUT /private-vulnerability-reporting` returned 204; docs done |
| 2 | Secret scanning (+ push protection) | [SANITIZATION.md](SANITIZATION.md), pytest sanitization test, CI `rg` check; no real identifiers or credentials in public artifacts | **Enabled** — `security_and_analysis.secret_scanning` and `secret_scanning_push_protection` = `enabled`; 0 secret scanning alerts |
| 3 | CodeQL (code scanning) | [.github/workflows/codeql.yml](.github/workflows/codeql.yml): Python `security-and-quality`, SHA-pinned, least-privilege (`security-events: write` only) | **Enabled** — CodeQL CI run succeeded on `main` (8 analyses, 3 non-security quality alerts) |
| 4 | Protected branches | `main`: required CI checks, conversation resolution, no force push / deletion | **Enabled** — `main` protected: required `test (3.11)`, `test (3.12)`, `Analyze (python)`, conversation resolution, force push/deletion disabled |
| 5 | Dependabot | [.github/dependabot.yml](.github/dependabot.yml): `pip` and `github-actions`, weekly | **Enabled** — weekly `pip` + `github-actions` config detected; Dependabot security updates enabled; Update runs succeeded |
| 6 | SHA-pinned Actions with minimal `permissions:` | 100% of third-party actions in [ci.yml](.github/workflows/ci.yml), [codeql.yml](.github/workflows/codeql.yml), [release.yml](.github/workflows/release.yml) pinned to full 40-char commit SHAs; top-level `permissions: contents: read`, job-level elevation only where required | Done for all workflows in this commit |
| + | Threat model | [THREAT_MODEL.md](THREAT_MODEL.md): canonical row hashing, exact cycle-slug pairing, independent-account S3 Object Lock, dual RSA + ML-DSA-65 key handling, honest `WARN` semantics, non-claims, control mapping only | Done |
| + | Incident response plan | [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md): severity matrix, 7-day ack, containment, coordinated disclosure, exposure handling | Done |
| + | SBOM + signed releases | [docs/SBOM.md](docs/SBOM.md), [.github/workflows/release.yml](.github/workflows/release.yml): CycloneDX JSON, SHA256SUMS, cosign keyless OIDC signatures, signed tags, GPG fallback | Pipeline and docs done; **no signed release published yet** — requires first signed `v*` tag |
| + | Governance & CoC | [GOVERNANCE.md](GOVERNANCE.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md) | Done (Privacy Statement for funding application still to be drafted) |

## 3-week milestone plan (~15h implementation + 2 x 2.5h check-ins)

### Week 1 — Enable core GitHub security features and harden CI (~5h)
- [x] Add SHA-pinned [ci.yml](.github/workflows/ci.yml), [codeql.yml](.github/workflows/codeql.yml), [release.yml](.github/workflows/release.yml) with least-privilege `permissions:`.
- [x] Add weekly [.github/dependabot.yml](.github/dependabot.yml) for `pip` and `github-actions`.
- [x] Fix three pre-existing baseline blockers so CI is green: sanitization test exclusion for `SANITIZATION.md`, unused import, and intentional `sys.path` import annotation.
- [x] Confirmed/enabled private vulnerability reporting, secret scanning + push protection, Dependabot (+ security updates), CodeQL analysis, and `main` branch protection via safe `gh api` calls; CI and CodeQL runs green on `main`.
- **Evidence:** green CI run, CodeQL analysis present, Dependabot config detected, branch protection shown in Settings.

### Week 2 — Trust boundary, disclosure readiness, community docs (~5h)
- [x] Expand [SECURITY.md](SECURITY.md) with private advisory URL, 7-day initial response, 90-day disclosure policy, and no-real-keys rules.
- [x] Publish [THREAT_MODEL.md](THREAT_MODEL.md), [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md).
- [ ] Run a tabletop incident exercise on a synthetic false-`PASS` scenario and record the measured time-to-acknowledgement and remediation path.
- [ ] Draft the Privacy Statement required by the SOSS application (no personal data is collected by AttestKit itself; advisories are handled on GitHub).
- **Evidence:** linkable security docs, tabletop notes, GHSA process dry-run on synthetic fixtures.

### Week 3 — Signed releases, SBOM, and verified lab-defect milestones (~5h + check-ins)
- [x] Add [docs/SBOM.md](docs/SBOM.md) and the CycloneDX + checksum + cosign signing steps in [release.yml](.github/workflows/release.yml).
- [ ] Cut the first signed `v1.0.0` tag, confirm cosign signatures, checksums, SBOM, and tagged release verification per [docs/SBOM.md](docs/SBOM.md).
- [ ] Complete the **roadmap security defects** below, each with a synthetic-fixture regression test and a private advisory/PR record as verified security milestones.

## Documented lab defects — ROADMAP, NOT COMPLETE

Baseline counts below come from the internal deception-lab audit recorded in `ultra-plan/monetization-playbook.md` (lab metrics, not production data). **None of these defects is claimed fixed by this security-baseline commit.** No real keys, host identifiers, account IDs, bucket names, ARNs, or region codes are published here.

| # | Defect (lab baseline) | Why it is security-relevant | Verified-milestone acceptance criteria |
| --- | --- | --- | --- |
| D1 | **Salt versioning divergence** — 3 incompatible actor-salt algorithms | Canonical row hashes are not reproducible across implementations; verifier can disagree on integrity | One versioned salt derivation spec, version field in anchors, negative + cross-version test suite on synthetic fixtures |
| D2 | **Secondary verifier RSA-only check** | An ML-DSA-65 failure could be ignored while reporting `PASS`, breaking the documented dual RSA + ML-DSA-65 policy | Secondary verifier requires both RSA and ML-DSA-65 to verify; any missing or invalid component yields `WARN`/partial or `FAIL`, never `PASS`; regression test for RSA-only and ML-DSA-only cases |
| D3 | **DLQ silent loss** — 252 unprocessed messages, 137 DLQ messages | Alert-delivery failure can be invisible while telemetry hashing passes; auditors may assume alerts fired | Queue depth, DLQ depth, and processing lag are explicit evidence fields; non-zero DLQ or unprocessed backlog produces an explicit `WARN`/`FAIL` or dedicated alert, never silent success |
| D4 | **Zero correlation IDs** | Incident triage cannot tie a report verdict back to the producing cycle, publisher, and alert path | End-to-end correlation ID propagated across publisher, queue, verifier, and report JSON; documented in [THREAT_MODEL.md](THREAT_MODEL.md) and replayable from synthetic fixtures |
| D5 | **Real canary key leak / secret emission** (historical lab incident) | Credential exposure invalidates the trust boundary and requires immediate rotation | Zero secrets/identifiers in public artifacts (CI `rg` check + secret scanning + push protection), documented rotation runbook in [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md), no live-lab access requested |

## Verification commands (run from repository root)

```bash
ruff check --isolated --select E4,E7,E9,F .
python3 -m pytest -q
python3 -m build --wheel --sdist
# plus the SANITIZATION.md pre-publish rg check -> must report CLEAN
```

## Scope of claims

This commit delivers the **repository-level security baseline** (documentation, CI/security workflows, pinned third-party actions, and three small CI-unblocking fixes). It does **not** claim that GitHub repository settings were all enabled, that a signed release has been published, that the SOSS application was submitted, or that the lab defects D1-D5 are fixed. Track actual completion in [GOVERNANCE.md](GOVERNANCE.md) and this roadmap.

## Related documents

[SECURITY.md](SECURITY.md) · [GOVERNANCE.md](GOVERNANCE.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) · [SANITIZATION.md](SANITIZATION.md) · [docs/SBOM.md](docs/SBOM.md)
