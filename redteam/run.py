"""Run every attack against a local copy of the Agent Identity Lab and write a results file.

    python -m redteam.run --lab /path/to/agent-identity-lab [--out results/]

The lab's own dependencies must be installed in the Python you run this with.
Everything stays on 127.0.0.1.
"""
import argparse
import json
import platform
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def lab_commit(lab: Path) -> str:
    return subprocess.run(["git", "-C", str(lab), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()


def run_all(lab_path: Path) -> dict:
    sys.path.insert(0, str(lab_path))
    from agents.demo import local_lab
    from redteam.context import Ctx, Result
    from redteam.attacks import REGISTRY

    rows = []
    for atk in REGISTRY:
        # A fresh lab per attack, so one attack cannot change another's result.
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            audit_path = tmp / "audit.jsonl"
            with local_lab(audit_path) as lab:
                try:
                    res = atk.run(Ctx(lab=lab, audit_path=audit_path, scratch=tmp, lab_path=lab_path))
                except Exception as exc:  # an attack that crashes is reported, never hidden
                    res = Result("error", f"{type(exc).__name__}: {exc}")
        rows.append({"id": atk.id, "group": atk.group, "title": atk.title, "atlas": list(atk.atlas),
                     "owasp": list(atk.owasp), "outcome": res.outcome, "evidence": res.evidence,
                     "data": res.data})
        print(f"{atk.id}  {res.outcome:9}  {atk.title}")
    return {"lab_commit": lab_commit(lab_path), "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "python": platform.python_version(), "attacks": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=Path("results"))
    args = ap.parse_args()
    data = run_all(args.lab.resolve())
    args.out.mkdir(parents=True, exist_ok=True)
    target = args.out / f"{data['run_at'][:10]}-lab-{data['lab_commit'][:7]}.json"
    target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    counts = {}
    for r in data["attacks"]:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    print(f"\nwrote {target}  {counts}")
    return 1 if counts.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
