# Progress

## v0.1 draft (Dec 15, 2026)
- Runner with 28 attacks in 6 groups, a results file for lab commit f4f5cf2, a report built from it, and tests.
- Results: 19 blocked, 2 succeeded (A-07 replay, A-20 issuer has no client authentication), 7 observed.

## Dec 29, 2026: wording before going public
- Cut the "reviewed by" line from the README and from the matching rule in `CLAUDE.md`. The README says "Built with Claude Code." and still lists known limits.
- No change to the attacks, results or report.

## Dec 30, 2026: Tester row
- The Tester row said Andrew Goldstein reviews the report. It now says only that Claude Code planned and ran the attacks and wrote the report, and that no outside tester took part. Changed in `report/template.md` and the report rebuilt with `python report/build.py`.
- No change to the attacks, results, numbers or findings.
