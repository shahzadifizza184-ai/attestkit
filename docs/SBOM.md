# SBOM and Signed Release Verification

AttestKit release artifacts are built, inventoried, checksummed, and signed by `.github/workflows/release.yml` when a signed `vX.Y.Z` tag is pushed to `main`. This document explains how to generate the SBOM locally and how to verify a published release. See [GOVERNANCE.md](../GOVERNANCE.md) for the release signing policy and [THREAT_MODEL.md](../THREAT_MODEL.md) T11 for the supply-chain threat.

## What is published per release

| Artifact | Purpose |
| --- | --- |
| `dist/attestkit-<version>-py3-none-any.whl` / `dist/attestkit-<version>.tar.gz` | Wheel and source distribution |
| `sbom.cdx.json` | CycloneDX 1.5 JSON SBOM of the release build environment, with `attestkit` as root component |
| `SHA256SUMS.txt` | SHA-256 digests of `dist/*` and `sbom.cdx.json` |
| `<artifact>.sig` and `<artifact>.pem` | Detached Sigstore cosign signature and Fulcio certificate for each artifact above |
| Signed git tag `vX.Y.Z` | Maintainer-signed release tag (`git tag -s`) |

Runtime dependencies in `pyproject.toml` are currently empty (`dependencies = []`); `dev` adds `pytest`, `aws` adds `boto3`. Because the SBOM is generated with `cyclonedx-py environment` from the release build environment (which installs `.[dev,aws]` plus pinned build/SBOM tooling), it includes the build and test tooling as components. Treat it as a **build-environment SBOM**, not a minimal runtime-only SBOM; the root component version and PURL identify AttestKit itself.

## Generate the SBOM locally

```bash
python3 -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install --upgrade "pip==25.3"
python -m pip install -e ".[dev,aws]" "build==1.2.2.post1" "cyclonedx-bom==5.5.0"
python -m pytest -q
python -m build --wheel --sdist
cyclonedx-py environment --pyproject pyproject.toml \
  --output-reproducible --output-format json --output-file sbom.cdx.json
sha256sum dist/* sbom.cdx.json > SHA256SUMS.txt
```

`cyclonedx-bom` is pinned to `5.5.0` in CI so SBOM output is reproducible. Running the same pinned versions locally should produce the same component set for a given tag.

## Verify a published release

1. **Verify the signed tag** (requires the maintainer's public GPG key; fingerprints are published in the release notes):
   ```bash
   git fetch --tags
   git verify-tag vX.Y.Z
   ```
2. **Verify SHA-256 checksums** from the release directory containing `dist/`, `sbom.cdx.json`, and `SHA256SUMS.txt`:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```
3. **Verify cosign keyless signatures** (install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):
   ```bash
   cosign verify-blob \
     --certificate dist/<artifact>.pem \
     --signature dist/<artifact>.sig \
     --certificate-identity-regexp '^https://github\.com/shahzadifizza184-ai/attestkit/\.github/workflows/release\.yml@refs/tags/v.*$' \
     --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
     dist/<artifact>
   ```
   Repeat for `sbom.cdx.json` and `SHA256SUMS.txt`. The certificate identity binds the signature to this repository's release workflow at a `v*` tag, and the OIDC issuer binds it to GitHub Actions.

4. **GPG fallback** (only if keyless signing was unavailable and a maintainer signed out-of-band, as allowed by [GOVERNANCE.md](../GOVERNANCE.md)):
   ```bash
   gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
   sha256sum -c SHA256SUMS.txt
   ```
   Confirm the key fingerprint against the maintainer's published fingerprint in the release notes before trusting it.

## What the SBOM and signatures do and do not prove

- **Do prove:** the component inventory of the release build environment, that the downloaded bytes match the checksums, and that the artifacts were signed by the repository's release workflow OIDC identity (or a published maintainer GPG key).
- **Do not prove:** absence of all vulnerabilities, cryptographic safety of any downstream operator's canary signing keys, or the integrity of telemetry anchored by a customer's deployment. That boundary is defined in [THREAT_MODEL.md](../THREAT_MODEL.md).

## Pre-publish hygiene

Before cutting a tag or attaching artifacts, run the forbidden-identifier check in [SANITIZATION.md](../SANITIZATION.md) and confirm `CLEAN` output; release notes and SBOM metadata must contain zero real keys, account IDs, bucket names, ARNs, host IDs, or region codes.

## Related documents

[GOVERNANCE.md](../GOVERNANCE.md) · [SECURITY.md](../SECURITY.md) · [INCIDENT_RESPONSE.md](../INCIDENT_RESPONSE.md) · [SANITIZATION.md](../SANITIZATION.md) · [SOSS-FUND-PLAN.md](../SOSS-FUND-PLAN.md)
