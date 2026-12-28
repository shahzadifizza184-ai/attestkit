# Sanitization Policy

Every public file (repo source, README, docs, demo frames, GIF/asciinema cast, terminal scrollback, report samples, commit messages, issue templates) must be **free of real environment identifiers**. The public distribution is a generic, reusable open-core project — not a dump of a lab or customer environment.

## Never publish

- [ ] **EC2 instance IDs** — any `i-[0-9a-f]{17}` ID, including the specific source-lab instance ID kept only in your local, untracked denylist. Never include that literal value in public files, patterns, or commit messages.
- [ ] **AWS account IDs** — any 12-digit account ID, including in ARNs, policy examples, bucket names, or screenshots.
- [ ] **S3 bucket names** — any real bucket name, including `s3://` URIs and anchor/leaf prefixes derived from a real bucket.
- [ ] **ARNs** — any `arn:aws:...`, `arn:aws-us-gov:...`, or `arn:aws-cn:...` string.
- [ ] **Region-specific identifiers** — real region codes (`us-east-1`, `ap-south-1`, etc.), AZ names, VPC/subnet IDs (`vpc-`, `subnet-`), security group IDs (`sg-`), EC2 hostnames/IPs, CloudWatch log group names, or account-aliased endpoints.
- [ ] **IAM principal names** — real IAM users, roles, instance profiles, or canary/execution role names.
- [ ] **Other leakage** — real email addresses, private keys/tokens, internal hostnames, exact customer or lab timestamps tied to a real incident, and unredacted CloudTrail or telemetry payloads.

## Approved placeholders

Use these instead of real values everywhere: `<YOUR_BUCKET>`, `<YOUR_REGION>`, `<YOUR_CANARY_USER>`, `<YOUR_ACCOUNT_ID>`, `<YOUR_OPEN_CORE_REPO_URL>`, `[DEPLOYMENT_KIT_URL]`, `[ASSESSMENT_URL]`. Synthetic demo fixtures should use clearly fictional slugs such as `cyc-001`, `cyc-002`, `cyc-003`.

## Pre-publish verification

Run from the repository root before every push, release, demo upload, or marketplace asset upload. **Exit 0 with `CLEAN` is required.**

```bash
rg -n --hidden --glob '!.git/**' --glob '!SANITIZATION.md' \
  -e 'i-[0-9a-f]{17}' \
  -e '(^|[^0-9])[0-9]{12}([^0-9]|$)' \
  -e 'arn:aws(-us-gov|-cn)?:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:' \
  -e 's3://[a-z0-9][a-z0-9.-]{2,}' \
  -e '(vpc|subnet|sg)-[0-9a-f]{8,17}' \
  -e '[a-z]{2}(-gov|-cn)?-[a-z]+-[0-9]' \
  -e '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' \
  . || echo "CLEAN: no forbidden identifiers found"
```

Also run the same check against **binary/media exports and text transcripts** before attaching them to a listing:

```bash
# Text-based demo artifacts
rg -n -e 'i-[0-9a-f]{17}' -e '[0-9]{12}' -e 'arn:aws' demo.cast demo-transcript.txt \
  || echo "CLEAN: demo text artifacts"

# OCR/image spot-check for PNG/GIF frames, then inspect visually for hostnames and IPs
strings demo-silent.gif | rg -n -e 'i-[0-9a-f]{17}' -e '[0-9]{12}' -e 'arn:aws' \
  || echo "CLEAN: demo image strings"
```

If any match is found, replace it with the approved placeholder, re-run the check, and review the final diff before publishing. Never "fix" a leak by deleting the history of an already-public repo — rotate/remediate the exposed resource instead.
