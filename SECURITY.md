# Security

This repo attacks one lab, on localhost, with fake payloads. Nothing here scans or tests an outside service.

## Reporting a problem
Please don't open a public issue for a security problem. Once the repo is public, use GitHub's "Report a vulnerability" button.

## Checks
`scripts/check.sh` runs tests, a secret scan (gitleaks), a dependency scan (OSV-Scanner) and Semgrep. GitHub Actions may be unavailable, so the script is the check of record.

## Adding a dependency
Ask Andrew first. Pin it in `requirements.txt` or `requirements-dev.txt`, regenerate `requirements-lock.txt`, and run `scripts/check.sh`.

## Known issues
- orjson 3.13.0 (PYSEC-2026-4403, 4404, 4405, 4406): no severity, no fixed release yet. It comes in through the lab's `mcp` dependency, and this repo does not call it. OSV-Scanner checked `requirements-lock.txt` on 2026-12-15. Non-blocking.

## Sandbox note
In the cloud sandbox where this was built, Semgrep's container could not download rules until the session's proxy CA was mounted into it. That was done with a throwaway `docker` wrapper outside the repo. Nothing in the repo changed for it.
