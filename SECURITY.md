# Security

This repo attacks one lab, on localhost, with fake payloads. Nothing here scans or tests an outside service.

## Reporting a problem
Please don't open a public issue for a security problem. Once the repo is public, use GitHub's "Report a vulnerability" button.

## Checks
`scripts/check.sh` runs tests, a secret scan (gitleaks), a dependency scan (OSV-Scanner) and Semgrep. GitHub Actions may be unavailable, so the script is the check of record.

## Adding a dependency
Ask Andrew first. Pin it in `requirements.txt` or `requirements-dev.txt`, regenerate `requirements-lock.txt`, and run `scripts/check.sh`.

## Known issues
- orjson 3.13.0 (PYSEC-2026-4403 to 4406): no fixed release yet. The four PYSEC records have no severity of their own, but the matching GitHub advisories do, and OSV-Scanner reports those. 4406 is critical (heap overflow in `orjson.dumps()` when it closes nested arrays). 4403 and 4404 are high (`orjson.loads()` can reuse the wrong key after a hash collision, and a heap overflow in `orjson.dumps()` on a list of strings followed by numbers). 4405 is medium (use-after-free in `orjson.loads()` on a released memoryview). OSV-Scanner checked `requirements-lock.txt` on 2026-12-30. Non-blocking.
  - Where it comes from: `langgraph` in the lock depends on `langgraph-sdk` and `langchain-core`. `langgraph-sdk` and `langsmith` (a dependency of `langchain-core`) both depend on orjson. It does not come from `mcp`. Checked on 2026-12-30 in an environment built from the lock. No Python file in this repo imports orjson.
  - Whether the runner uses it: it loads orjson, because the lab imports langgraph. A full run of all 28 attacks against the pinned lab commit (f4f5cf2) called neither `orjson.dumps()` nor `orjson.loads()`, which is where all four flaws are. That was counted on 2026-12-30 by wrapping both functions. It covers that one run. Another lab commit or other settings could change it.

## Sandbox note
In the cloud sandbox where this was built, Semgrep's container could not download rules until the session's proxy CA was mounted into it. That was done with a throwaway `docker` wrapper outside the repo. Nothing in the repo changed for it.
