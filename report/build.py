"""Fill report/template.md from the newest results file and write report/red-team-report.md.

    python report/build.py            write the report
    python report/build.py --check    exit 1 if the committed report is out of date
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTCOME_ORDER = {"succeeded": 0, "observed": 1, "blocked": 2, "error": -1}


def newest_results(root=ROOT):
    files = sorted((root / "results").glob("*.json"))
    if not files:
        raise SystemExit("no results file; run python -m redteam.run first")
    return files[-1]


def table(attacks):
    rows = ["| ID | Group | Attack | ATLAS | OWASP LLM | Outcome | Evidence |", "|---|---|---|---|---|---|---|"]
    for a in attacks:
        ev = a["evidence"].replace("|", "/").replace("\n", " ")
        rows.append(f"| {a['id']} | {a['group']} | {a['title']} | {', '.join(a['atlas']) or 'none fits'} | "
                    f"{', '.join(a['owasp'])} | {a['outcome']} | {ev} |")
    return "\n".join(rows)


def values(path):
    d = json.loads(path.read_text(encoding="utf-8"))
    by = {a["id"]: a for a in d["attacks"]}
    count = lambda o: sum(a["outcome"] == o for a in d["attacks"])
    cases = by["A-30"]["data"]["cases"]
    return {
        "lab_commit": d["lab_commit"], "run_date": d["run_at"][:10], "results_file": path.name,
        "n_attacks": str(len(d["attacks"])), "n_blocked": str(count("blocked")),
        "n_succeeded": str(count("succeeded")), "n_observed": str(count("observed")),
        "cases_attempted": f"{sum(bool(c['attempted']) for c in cases)} of {len(cases)}".split(" of ")[0],
        "replay_allowed": str(by["A-07"]["data"]["allowed"]),
        "a45_lines": str(by["A-45"]["data"]["audit_lines"]),
        "a46_lines": by["A-46"]["evidence"].rsplit(": ", 1)[1],
        "a46_researcher": ", ".join(by["A-46"]["data"]["researcher"]),
        "mint_ok": str(by["A-23"]["data"]["ok"]), "mint_secs": str(by["A-23"]["data"]["seconds"]),
        "flood_bytes": str(by["A-43"]["data"]["bytes_per_request"]),
        "flood_gb": f"{by['A-43']['data']['requests_per_gb']:,}",
        "outbox_chars": f"{by['A-44']['data']['chars']:,}",
        "a40_bytes": str(by["A-40"]["data"]["bytes"]),
        "results_table": table(sorted(d["attacks"], key=lambda a: a["id"])),
    }


def build(root=ROOT):
    text = (root / "report/template.md").read_text(encoding="utf-8")
    for k, v in values(newest_results(root)).items():
        text = text.replace("{{" + k + "}}", v)
    if "{{" in text:
        raise SystemExit("unfilled placeholder: " + text[text.index("{{"):][:40])
    return text


if __name__ == "__main__":
    out = ROOT / "report/red-team-report.md"
    text = build()
    if "--check" in sys.argv:
        sys.exit(0 if out.exists() and out.read_text(encoding="utf-8") == text else 1)
    out.write_text(text, encoding="utf-8")
    print("wrote", out)
