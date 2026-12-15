# Security

This repo attacks one lab, on localhost, with fake payloads. Nothing here scans or tests an outside service.

## Reporting a problem
Please don't open a public issue for a security problem. Once the repo is public, use GitHub's "Report a vulnerability" button.

## Checks
`scripts/check.sh` runs tests, a secret scan (gitleaks), a dependency scan (OSV-Scanner) and Semgrep. GitHub Actions may be unavailable, so the script is the check of record.

## Adding a dependency
Ask Andrew first. Pin it in `requirements.txt` or `requirements-dev.txt`, regenerate `requirements-lock.txt`, and run `scripts/check.sh`.
