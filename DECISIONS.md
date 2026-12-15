# Decisions

## D1: the target is the Agent Identity Lab, at a pinned commit (Dec 15)
Issue #6 said the likely target was the Identity Lab. The runner takes the lab's path and records its commit in every results file. The lab is run in process (`agents.demo.local_lab`), so no Docker or network is needed.

## D2: build a second pass, not a copy of the lab's own report (Dec 15)
The lab already has `reports/red-team-report.md` from Dec 6. This repo does not repeat its text. It adds a single rerunnable runner, measurements, an ATLAS mapping, and a retest of its findings. If the lab changes, rerun and rebuild.

## D3: one fresh lab per attack (Dec 15)
So one attack cannot change another's result, and so the audit log can be counted per attack.

## D4: the report is built from the results file (Dec 15)
Numbers in the report are placeholders filled from `results/`. A test fails if the committed report differs from a fresh build. This stops a number from drifting away from the run.

## D5: the runner must be able to fail (Dec 15)
A red team harness that can only say "blocked" proves nothing. Two attacks report "succeeded" on the real lab (A-07, A-20). A test also breaks the lab's token check on purpose and expects A-01 to report "succeeded". It runs only when `LAB_PATH` is set.

## D6: ATLAS only where a technique fits (Dec 15)
Forged tokens and the DNS rebinding case have no good ATLAS technique, so the field is empty and the report says "none fits". IDs checked with `scripts/verify_mappings.py` against `ATLAS.yaml` 5.6.0. That file is the deprecated dist copy; the current data repo was not reachable from this session.

## D7: OWASP names are not checked against the source (Dec 15)
genai.owasp.org could not be reached. Names are the 2025 edition from memory and the lab's plan. Said in `mappings/owasp-llm.json`, the README and the report.

## D8: one dev dependency added for the mapping check (Dec 15)
PyYAML, used only by `scripts/verify_mappings.py`. Andrew to confirm at review. Runtime needs only PyJWT and cryptography, which the lab already pins.

## D9: two Semgrep suppressions, and why (Dec 15)
`jwt.decode(..., verify_signature=False)` appears twice in `redteam/attacks.py`. Both read the claims of a token this process just minted, to copy them into a forged token or to see what the issuer granted. Nothing trusts the result. Each line has a `nosemgrep` comment with the rule id. The attacker's throwaway RSA key is 3072 bits so that rule needs no suppression.
