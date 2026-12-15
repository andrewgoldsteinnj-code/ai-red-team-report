"""Checks on the report and the results file. They need no lab."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "report"))
import build  # noqa: E402

RESULTS = json.loads(build.newest_results().read_text(encoding="utf-8"))
BY_ID = {a["id"]: a for a in RESULTS["attacks"]}
# Attacks that reach the attacker's goal on the real lab. A new one must be written up first.
DOCUMENTED_SUCCESSES = {"A-07", "A-20"}


def test_report_matches_a_fresh_build():
    assert (ROOT / "report/red-team-report.md").read_text(encoding="utf-8") == build.build()


def test_no_attack_crashed():
    assert [a["id"] for a in RESULTS["attacks"] if a["outcome"] == "error"] == []


def test_every_success_is_documented_and_every_documented_success_still_succeeds():
    assert {a["id"] for a in RESULTS["attacks"] if a["outcome"] == "succeeded"} == DOCUMENTED_SUCCESSES


def test_every_attack_is_in_the_report_table():
    text = (ROOT / "report/red-team-report.md").read_text(encoding="utf-8")
    for aid in BY_ID:
        assert f"| {aid} |" in text


def test_findings_cite_attacks_that_exist():
    template = (ROOT / "report/template.md").read_text(encoding="utf-8")
    findings = template[template.index("## 3. Findings"):template.index("## 4.")]
    cited = set(re.findall(r"A-\d\d", findings))
    assert cited and cited <= set(BY_ID)
    # every non-blocked attack is explained by a finding or by the notes in section 4
    section4 = template[template.index("## 4."):template.index("## 5.")]
    for aid, a in BY_ID.items():
        if a["outcome"] != "blocked":
            assert aid in cited or aid in section4, aid


def test_attack_ids_are_unique_and_mapped():
    from redteam.attacks import REGISTRY
    ids = [a.id for a in REGISTRY]
    assert len(ids) == len(set(ids)) == len(BY_ID)
    atlas = json.loads((ROOT / "mappings/atlas.json").read_text())["techniques"]
    owasp = json.loads((ROOT / "mappings/owasp-llm.json").read_text())["ids"]
    for a in REGISTRY:
        assert a.owasp, a.id
        assert set(a.atlas) <= set(atlas), a.id
        assert set(a.owasp) <= set(owasp), a.id


def test_no_em_dashes_in_text_files():
    for path in [*ROOT.glob("*.md"), *ROOT.glob("report/*.md"), *ROOT.glob("redteam/*.py"),
                 *ROOT.glob("scripts/*.py"), *ROOT.glob("tests/*.py")]:
        assert chr(0x2014) not in path.read_text(encoding="utf-8"), path


def test_no_key_or_token_material_is_committed():
    for path in ROOT.glob("results/*.json"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", text), path
        assert "BEGIN PRIVATE KEY" not in text and "BEGIN RSA PRIVATE KEY" not in text
