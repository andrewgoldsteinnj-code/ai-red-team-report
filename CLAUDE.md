# AI red team report: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, configs or client details from any company or college.
- Attack only a lab you own, on localhost, with fake payloads. Never scan or test an outside service. The target is the Agent Identity Lab.
- No secrets ever. Never commit keys, tokens or .env files. Keys the attacks need are made at run time.
- Plain writing: no em dashes, no filler. `tests/test_report.py` checks the em dash rule.
- Every number in the report comes from a file in `results/`. Edit `report/template.md`, then run `python report/build.py`. Never edit `report/red-team-report.md` by hand.
- Framework IDs (ATLAS, OWASP) are checked against the source before they go in. If not checked, say so in the file.
- This repo does not change the lab. A fix goes in the lab's repo, then the attacks are rerun here.
- The README says it was built with Claude Code and reviewed by Andrew Goldstein, and lists known limits.
- Andrew reviews and merges every change. Ask before adding any dependency or anything that costs money.
- Small and done beats big. New ideas go in NEXT.md.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- Tests must pass before finishing: `python -m pytest -q`.
- Before every push or PR, run `scripts/check.sh` and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it.
- Setup: `pip install -r requirements-lock.txt`. Run: see README.
