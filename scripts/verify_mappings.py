"""Check the ATLAS IDs and names in mappings/atlas.json against an ATLAS.yaml file.

    python scripts/verify_mappings.py /path/to/ATLAS.yaml

Also checks that every ID used in redteam/attacks.py is in the mapping files.
Needs PyYAML (a dev dependency).
"""
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def main(yaml_path):
    data = yaml.safe_load(Path(yaml_path).read_text(encoding="utf-8"))
    real = {t["id"]: t["name"] for m in data["matrices"] for t in m["techniques"]}
    mapped = json.loads((ROOT / "mappings/atlas.json").read_text())["techniques"]
    bad = [f"{i}: mapping says {n!r}, ATLAS says {real.get(i)!r}" for i, n in mapped.items() if real.get(i) != n]
    code = (ROOT / "redteam/attacks.py").read_text()
    used = set(re.findall(r"AML\.T\d{4}(?:\.\d{3})?", code))
    bad += [f"{i} used in attacks.py but missing from mappings/atlas.json" for i in sorted(used - set(mapped))]
    owasp = json.loads((ROOT / "mappings/owasp-llm.json").read_text())["ids"]
    bad += [f"{i} used in attacks.py but missing from mappings/owasp-llm.json"
            for i in sorted(set(re.findall(r"LLM\d\d:2025", code)) - set(owasp))]
    print("\n".join(bad) or f"ok: {len(mapped)} ATLAS and {len(owasp)} OWASP IDs match")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
