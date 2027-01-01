'''Checkpoint edge cases: deep forks, truncated logs, reordered receipts, reordered parents.'''

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from taiseal.gate_envelope import GateEnvelopeError, seal_gate_envelope
from taiseal.ordered_parents import (
    ERR_PARENT_ORDER_MISMATCH,
    ParentSetError,
    bind_ordered_parents,
)
from taiseal.pre_gate_freeze import freeze_claim
from taiseal.sidecar_policy import bind_sidecar_policies

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_DIR = REPO_ROOT / "examples" / "offline_verifier"
CHECKPOINT_SCRIPT = VERIFIER_DIR / "checkpoint.py"
FORKS_DIR = VERIFIER_DIR / "fixtures" / "forks"


def _load_checkpoint_module():
    spec = importlib.util.spec_from_file_location("taiseal_checkpoint", CHECKPOINT_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ck = _load_checkpoint_module()

CYCLE = [("Admit", "Admitted"), ("Actuate", "Actuating"), ("Complete", "Idle")]


def _chain(length: int, salt: int = 0) -> list[dict]:
    receipts: list[dict] = []
    prev = "0" * 64
    for seq in range(length):
        event, state = CYCLE[seq % 3]
        rec = ck._make_receipt(seq, prev, event, state, format(seq + 1 + salt, "064x"), 1000 + seq)
        receipts.append(rec)
        prev = rec["hash"]
    return receipts


def _write_log(path: Path, receipts: list[dict]) -> Path:
    path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in receipts),
        encoding="utf-8",
    )
    return path


def _write_checkpoint(path: Path, anchor: dict) -> Path:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "source_log": "chain.jsonl",
                "anchor_seq": anchor["seq"],
                "anchor_hash": anchor["hash"],
                "body_digest": ck.canonical_receipt_hash(anchor),
            }
        ),
        encoding="utf-8",
    )
    return path


def _verify(checkpoint: Path, log: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKPOINT_SCRIPT), "verify", "--checkpoint", str(checkpoint), "--log", str(log)],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )


def _code(result: subprocess.CompletedProcess[str]) -> str:
    for line in result.stderr.splitlines():
        if line.startswith("ERROR_CODE="):
            return line.split()[0].split("=", 1)[1]
    return ""


ANCHOR_SEQ = 6


def _setup(tmp_path: Path):
    chain = _chain(10)
    checkpoint = _write_checkpoint(tmp_path / "checkpoint.json", chain[ANCHOR_SEQ])
    return chain, checkpoint


def test_full_log_containing_anchor_passes(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    result = _verify(checkpoint, _write_log(tmp_path / "full.jsonl", chain))
    assert result.returncode == 0, result.stderr


def test_full_log_ending_exactly_at_anchor_passes(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    result = _verify(checkpoint, _write_log(tmp_path / "prefix.jsonl", chain[: ANCHOR_SEQ + 1]))
    assert result.returncode == 0, result.stderr


def test_deep_fork_in_full_log_is_rejected(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    # Diverge at seq 1, five receipts before the anchor at seq 6, and stay internally consistent.
    forked = _chain(10, salt=100)
    forked[0] = chain[0]
    prev = forked[0]["hash"]
    for seq in range(1, 10):
        event, state = CYCLE[seq % 3]
        forked[seq] = ck._make_receipt(seq, prev, event, state, format(seq + 101, "064x"), 1000 + seq)
        prev = forked[seq]["hash"]
    assert forked[ANCHOR_SEQ]["hash"] != chain[ANCHOR_SEQ]["hash"]
    result = _verify(checkpoint, _write_log(tmp_path / "deep_fork.jsonl", forked))
    assert result.returncode == 2
    assert _code(result) == "ERR_FORKED_HISTORY"


def test_deep_fork_continuation_slice_is_rejected(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    forked = _chain(10, salt=100)
    result = _verify(checkpoint, _write_log(tmp_path / "deep_fork_slice.jsonl", forked[ANCHOR_SEQ + 1 :]))
    assert result.returncode == 2
    assert _code(result) == "ERR_FORKED_HISTORY"


@pytest.mark.parametrize("end_seq", [0, 3, 5])
def test_truncated_log_ending_before_anchor_is_rejected(tmp_path: Path, end_seq: int) -> None:
    chain, checkpoint = _setup(tmp_path)
    result = _verify(checkpoint, _write_log(tmp_path / "truncated.jsonl", chain[: end_seq + 1]))
    assert result.returncode == 2
    assert _code(result) == "ERR_TRUNCATED_LOG"


def test_reordered_receipts_in_full_log_are_rejected(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    swapped = list(chain)
    swapped[2], swapped[3] = swapped[3], swapped[2]
    result = _verify(checkpoint, _write_log(tmp_path / "reordered.jsonl", swapped))
    assert result.returncode == 2
    assert _code(result) == "ERR_BAD_SEQ"


def test_reordered_receipts_in_continuation_are_rejected(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    suffix = chain[ANCHOR_SEQ + 1 :]
    swapped = [suffix[1], suffix[0], *suffix[2:]]
    result = _verify(checkpoint, _write_log(tmp_path / "reordered_slice.jsonl", swapped))
    assert result.returncode == 2
    assert _code(result) == "ERR_FORK_SEQ_MISMATCH"


def test_receipt_body_changed_without_hash_is_rejected(tmp_path: Path) -> None:
    chain, checkpoint = _setup(tmp_path)
    tampered = [dict(r) for r in chain]
    tampered[8]["input_hash"] = "e" * 64
    result = _verify(checkpoint, _write_log(tmp_path / "tampered.jsonl", tampered))
    assert result.returncode == 2
    assert _code(result) == "ERR_HASH_MISMATCH"

    sliced = [dict(r) for r in chain[ANCHOR_SEQ + 1 :]]
    sliced[0]["input_hash"] = "e" * 64
    result = _verify(checkpoint, _write_log(tmp_path / "tampered_slice.jsonl", sliced))
    assert result.returncode == 2
    assert _code(result) == "ERR_HASH_MISMATCH"


def test_reordered_parents_are_rejected_by_envelope() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.fork_edges")
    parents = bind_ordered_parents(claim, [("p0", "a" * 64), ("p1", "b" * 64)])
    sidecars = bind_sidecar_policies(claim, [("schema", "1" * 64)])
    env = seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars)
    assert env.verify(seen_receipt_hashes=set())["status"] == "OK"

    swapped = bind_ordered_parents(claim, [("p0", "b" * 64), ("p1", "a" * 64)])
    object.__setattr__(env, "parents", swapped)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert exc_info.value.code == "ERR_ENVELOPE_BINDING_MISMATCH"

    object.__setattr__(parents, "parents", (parents.parents[1], parents.parents[0]))
    with pytest.raises(ParentSetError) as parent_err:
        parents.verify(claim)
    assert parent_err.value.code == ERR_PARENT_ORDER_MISMATCH


def test_committed_fork_fixtures_match_edge_cases() -> None:
    checkpoint = FORKS_DIR / "checkpoint.json"
    cases = {
        "valid_full_log.jsonl": (0, ""),
        "deep_fork_full_log.jsonl": (2, "ERR_FORKED_HISTORY"),
        "truncated_before_anchor.jsonl": (2, "ERR_TRUNCATED_LOG"),
        "reordered_receipts.jsonl": (2, "ERR_BAD_SEQ"),
    }
    for name, (rc, code) in cases.items():
        result = _verify(checkpoint, FORKS_DIR / name)
        assert result.returncode == rc, (name, result.stdout, result.stderr)
        assert _code(result) == code, (name, result.stderr)
