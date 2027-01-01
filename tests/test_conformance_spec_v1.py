"""Keep the Conformance Spec v1 worked example tied to the committed fixture."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC = REPO_ROOT / "docs" / "CONFORMANCE_SPEC.md"
VALID_RUN = REPO_ROOT / "examples" / "offline_verifier" / "fixtures" / "valid_run.jsonl"


def _first_receipt() -> dict:
    return json.loads(VALID_RUN.read_text(encoding="utf-8").splitlines()[0])


def _spec_blocks() -> list[str]:
    text = SPEC.read_text(encoding="utf-8")
    section = text.split("## 12. Worked example", 1)[1].split("## 13.", 1)[0]
    return re.findall(r"```(?:json|text)\n(.*?)\n```", section, flags=re.S)


def test_spec_worked_example_receipt_matches_fixture() -> None:
    blocks = _spec_blocks()
    assert len(blocks) == 4
    assert json.loads(blocks[0]) == _first_receipt()


def test_spec_worked_example_canonical_form_and_hash() -> None:
    blocks = _spec_blocks()
    receipt = _first_receipt()
    body = {k: receipt[k] for k in ("seq", "prev_hash", "event", "input_hash", "state", "ts")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    assert blocks[1] == canonical
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert blocks[2] == digest
    assert digest == receipt["hash"]


def test_spec_worked_example_signature() -> None:
    blocks = _spec_blocks()
    receipt = _first_receipt()
    sig = hmac.new(b"orthogonal-gate-dev-key-v1", receipt["hash"].encode("utf-8"), hashlib.sha256).hexdigest()
    assert blocks[3] == sig
    assert sig == receipt["sig"]
