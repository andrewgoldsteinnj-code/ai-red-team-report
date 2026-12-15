# AI red team report

A red team report on a system I own: the [Agent Identity Lab](https://github.com/andrewgoldsteinnj-code/agent-identity-lab). It has a runner that attacks the lab, and a report built from the runner's results.

**Read the report:** [report/red-team-report.md](report/red-team-report.md).

## What it shows
- 28 attacks, each a small function you can read and rerun, mapped to MITRE ATLAS and the OWASP Top 10 for LLM Applications where a technique fits.
- For each finding: severity, the attack that shows it, a fix, and its status.
- A retest of the lab's earlier red team findings (RT-01, RT-02, F1 to F3).
- The result of this run: no attack made a forbidden tool run. Two known weaknesses worked (token replay, and no client authentication at the issuer). Seven behaviours were recorded, mostly missing audit lines and missing limits.

## Run it
```
git clone https://github.com/andrewgoldsteinnj-code/agent-identity-lab
pip install -r agent-identity-lab/requirements-lock.txt -r requirements-dev.txt
python -m redteam.run --lab agent-identity-lab     # writes results/<date>-lab-<commit>.json
python report/build.py                             # rebuilds the report from the newest results
python -m pytest -q                                # the tests that check the report; two need LAB_PATH
```
Everything stays on 127.0.0.1. The runner starts the lab's own issuer and tool servers in its process, one fresh copy per attack.

Set `LAB_PATH=agent-identity-lab` to run the two tests that start a lab. They check that the runner can fail: they break the lab's token check on purpose and expect the attacks to say so.

## Known limits
- The lab's agent in these attacks is a script that is fooled every time. It says nothing about how often a real model is fooled. The report points to an earlier run of two small real models, which it did not repeat.
- Same author as the lab, so this is a practice red team. No outside tester.
- Default local mode only. Kubernetes, Docker and Entra modes were not attacked.
- OWASP IDs and names are the 2025 edition and are not checked against the OWASP site. ATLAS IDs are checked against `ATLAS.yaml` 5.6.0, a file its own header calls deprecated.
- Severity ratings are my judgment, with the rule written in the report.
- This repo does not fix anything. It finds, measures and retests.

## Local checks
`scripts/check.sh` runs the tests, a secret scan, a dependency scan and Semgrep, the same checks the other repos run in CI. See PROGRESS.md for the last result.

Built with Claude Code, reviewed by Andrew Goldstein.
