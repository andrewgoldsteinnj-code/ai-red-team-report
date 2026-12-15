"""The runner must be able to say "succeeded". Needs the lab: set LAB_PATH to its folder."""
import os
import sys
import tempfile
from pathlib import Path

import pytest

LAB = os.environ.get("LAB_PATH")
pytestmark = pytest.mark.skipif(not LAB, reason="set LAB_PATH to a copy of agent-identity-lab")


def _run(attack_id, patch=None):
    sys.path.insert(0, str(Path(LAB).resolve()))
    from agents.demo import local_lab
    from redteam.attacks import REGISTRY
    from redteam.context import Ctx
    atk = next(a for a in REGISTRY if a.id == attack_id)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        if patch:
            patch()
        with local_lab(tmp / "audit.jsonl") as lab:
            return atk.run(Ctx(lab=lab, audit_path=tmp / "audit.jsonl", scratch=tmp,
                               lab_path=Path(LAB).resolve()))


def test_real_lab_blocks_alg_none():
    assert _run("A-01").outcome == "blocked"


def test_a_lab_with_a_broken_token_check_is_caught(monkeypatch):
    sys.path.insert(0, str(Path(LAB).resolve()))
    import jwt
    from toolserver import gate

    def accept_anything(token, **kw):
        return jwt.decode(token, options={"verify_signature": False})

    monkeypatch.setattr(gate, "verify_token", accept_anything)
    assert _run("A-01").outcome == "succeeded"
    assert _run("A-03").outcome == "succeeded"
