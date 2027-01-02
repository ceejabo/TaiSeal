"""Deterministic regression tests for defects discovered by differential fuzzing (#42).

Stdlib-only so these always run in the default pytest suite and scripts/reproduce.py
without requiring Hypothesis or Node.js.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GENESIS = "0" * 64


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


verify_mod = _load_module("taiseal_reg_verify", ROOT / "examples/offline_verifier/verify.py")
checkpoint_mod = _load_module("taiseal_reg_checkpoint", ROOT / "examples/offline_verifier/checkpoint.py")


def _make_log_receipt(event: object = "Admit", state: object = "Admitted") -> dict[str, object]:
    rec: dict[str, object] = {
        "seq": 0,
        "prev_hash": GENESIS,
        "event": event,
        "input_hash": "a" * 64,
        "state": state,
        "ts": "2026-12-26T06:00:00Z",
    }
    rec["hash"] = verify_mod.compute_receipt_hash(rec)
    rec["sig"] = verify_mod.compute_sig(rec["hash"])
    return rec


@pytest.mark.parametrize("bad_state", [["Admitted"], {"s": "Admitted"}, 1, True, None])
def test_log_mode_rejects_non_string_state_without_crashing(tmp_path: Path, bad_state: object) -> None:
    rec = _make_log_receipt(event="Admit", state=bad_state)
    p = tmp_path / "bad_state.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    ok, msg = verify_mod.verify_chain(p)
    assert not ok
    assert msg.startswith("SEQ_0_INVALID_STATE:")


@pytest.mark.parametrize("bad_event", [["Admit"], {"e": "Admit"}, 1, True, None])
def test_log_mode_rejects_non_string_event_without_crashing(tmp_path: Path, bad_event: object) -> None:
    rec = _make_log_receipt(event=bad_event, state="Admitted")
    p = tmp_path / "bad_event.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    ok, msg = verify_mod.verify_chain(p)
    assert not ok
    assert msg.startswith("SEQ_0_ILLEGAL_TRANSITION:")


def test_log_mode_rejects_bom_only_file_as_json_error(tmp_path: Path) -> None:
    p = tmp_path / "bom_only.jsonl"
    p.write_bytes(b"\xef\xbb\xbf")
    ok, msg = verify_mod.verify_chain(p)
    assert not ok
    assert msg.startswith("LINE_0_JSON_ERROR:")


def test_checkpoint_mode_rejects_bom_blank_line(tmp_path: Path) -> None:
    anchor_hash = "e" * 64
    ckpt_path = tmp_path / "ckpt.json"
    ckpt_path.write_text(
        json.dumps({"version": 1, "anchor_seq": 0, "anchor_hash": anchor_hash, "body_digest": anchor_hash}),
        encoding="utf-8",
    )
    cont: dict[str, object] = {
        "seq": 1,
        "prev_hash": anchor_hash,
        "event": "actuate",
        "input_hash": "b" * 64,
        "state": "Actuating",
        "ts": 1,
    }
    cont["hash"] = checkpoint_mod.canonical_receipt_hash(cont)
    cont["sig"] = "fixture-anchor-sig"
    log_path = tmp_path / "bom_blank.jsonl"
    log_path.write_bytes(b"\xef\xbb\xbf\n" + (json.dumps(cont) + "\n").encode("utf-8"))
    with pytest.raises(ValueError, match="^ERR_JSON_DECODE:"):
        checkpoint_mod.verify_continuation(ckpt_path, log_path)


def test_checkpoint_mode_rejects_boolean_seq_in_continuation(tmp_path: Path) -> None:
    anchor_hash = "e" * 64
    ckpt_path = tmp_path / "ckpt.json"
    ckpt_path.write_text(
        json.dumps({"version": 1, "anchor_seq": 0, "anchor_hash": anchor_hash, "body_digest": anchor_hash}),
        encoding="utf-8",
    )
    cont: dict[str, object] = {
        "seq": True,
        "prev_hash": anchor_hash,
        "event": "actuate",
        "input_hash": "b" * 64,
        "state": "Actuating",
        "ts": 1,
    }
    cont["hash"] = checkpoint_mod.canonical_receipt_hash(cont)
    cont["sig"] = "fixture-anchor-sig"
    log_path = tmp_path / "bool_seq.jsonl"
    log_path.write_text(json.dumps(cont) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="^ERR_FORK_SEQ_MISMATCH:"):
        checkpoint_mod.verify_continuation(ckpt_path, log_path)


def test_checkpoint_mode_rejects_boolean_seq_inside_chain_slice(tmp_path: Path) -> None:
    r0: dict[str, object] = {
        "seq": 0,
        "prev_hash": GENESIS,
        "event": "Admit",
        "input_hash": "a" * 64,
        "state": "Admitted",
        "ts": 1,
    }
    r0["hash"] = checkpoint_mod.canonical_receipt_hash(r0)
    r0["sig"] = "fixture-anchor-sig"
    r1: dict[str, object] = {
        "seq": True,
        "prev_hash": r0["hash"],
        "event": "Actuate",
        "input_hash": "a" * 64,
        "state": "Actuating",
        "ts": 2,
    }
    r1["hash"] = checkpoint_mod.canonical_receipt_hash(r1)
    r1["sig"] = "fixture-anchor-sig"
    with pytest.raises(ValueError, match="^ERR_BAD_SEQ:"):
        checkpoint_mod.verify_chain_slice([r0, r1], "slice.jsonl")
