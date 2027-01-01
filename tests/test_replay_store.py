'''Durable replay store: replay across restarts, torn writes, malformed files.'''

from __future__ import annotations

import pytest

from taiseal.gate_envelope import GateEnvelopeError, seal_gate_envelope
from taiseal.ordered_parents import bind_ordered_parents
from taiseal.pre_gate_freeze import freeze_claim
from taiseal.replay_store import ERR_REPLAY_STORE_CORRUPT, FileReplayStore, ReplayStoreError
from taiseal.sidecar_policy import bind_sidecar_policies

GENESIS = "0" * 64


def _envelope():
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.replay_store")
    parents = bind_ordered_parents(claim, [("p0", "a" * 64), ("p1", "b" * 64)])
    sidecars = bind_sidecar_policies(claim, [("schema", "1" * 64)])
    return seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars)


def test_store_is_a_set_and_records_one_hash_per_line(tmp_path) -> None:
    path = tmp_path / "seen.log"
    store = FileReplayStore(path)
    assert isinstance(store, set)
    assert len(store) == 0
    receipt = _envelope().verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=store)
    assert receipt["status"] == "OK"
    assert path.read_bytes() == (GENESIS + "\n").encode("ascii")
    assert GENESIS in store


def test_replay_after_restart_is_rejected(tmp_path) -> None:
    path = tmp_path / "seen.log"
    env = _envelope()
    first = env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=FileReplayStore(path))
    assert first["status"] == "OK"

    reopened = FileReplayStore(path)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=reopened)
    assert exc_info.value.code == "ERR_STALE_RECEIPT_REPLAY"

    fresh = first["receipt_hash"]
    assert env.verify(prev_receipt_hash=fresh, seen_receipt_hashes=reopened)["status"] == "OK"
    again = FileReplayStore(path)
    assert again == {GENESIS, fresh}
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(prev_receipt_hash=fresh, seen_receipt_hashes=again)
    assert exc_info.value.code == "ERR_STALE_RECEIPT_REPLAY"


def test_in_memory_set_loses_replay_state_but_store_does_not(tmp_path) -> None:
    env = _envelope()
    env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=set())
    assert env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=set())["status"] == "OK"

    path = tmp_path / "seen.log"
    env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=FileReplayStore(path))
    with pytest.raises(GateEnvelopeError):
        env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=FileReplayStore(path))


def test_failed_verification_does_not_record_parent(tmp_path) -> None:
    path = tmp_path / "seen.log"
    store = FileReplayStore(path)
    env = _envelope()
    object.__setattr__(env, "envelope_digest", "f" * 64)
    with pytest.raises(GateEnvelopeError):
        env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=store)
    assert not path.exists() or path.read_bytes() == b""
    assert GENESIS not in store


def test_add_is_idempotent_on_disk(tmp_path) -> None:
    path = tmp_path / "seen.log"
    store = FileReplayStore(path)
    store.add("a" * 64)
    store.add("a" * 64)
    assert path.read_text(encoding="ascii") == "a" * 64 + "\n"


def test_add_refuses_non_hash_values(tmp_path) -> None:
    path = tmp_path / "seen.log"
    store = FileReplayStore(path)
    for bad in ("A" * 64, "abc", "a" * 63 + "\n"):
        with pytest.raises(ReplayStoreError) as exc_info:
            store.add(bad)
        assert exc_info.value.code == ERR_REPLAY_STORE_CORRUPT
    assert not path.exists()


def test_crlf_line_endings_load(tmp_path) -> None:
    path = tmp_path / "seen.log"
    path.write_bytes(("a" * 64 + "\r\n" + "b" * 64 + "\r\n").encode("ascii"))
    assert FileReplayStore(path) == {"a" * 64, "b" * 64}


PARTIAL_TAILS = [
    b"b" * 10,
    b"b" * 64,
    ("a" * 64 + "\n" + "b" * 30).encode("ascii"),
]


@pytest.mark.parametrize("tail", PARTIAL_TAILS)
def test_torn_final_line_is_rejected_until_repaired(tmp_path, tail: bytes) -> None:
    path = tmp_path / "seen.log"
    path.write_bytes(tail)
    with pytest.raises(ReplayStoreError) as exc_info:
        FileReplayStore(path)
    assert exc_info.value.code == ERR_REPLAY_STORE_CORRUPT
    assert "torn final line" in str(exc_info.value)

    # Operator repair: drop the incomplete tail. Complete earlier lines survive.
    keep = tail.rfind(b"\n") + 1
    path.write_bytes(tail[:keep])
    store = FileReplayStore(path)
    assert store == ({"a" * 64} if keep else set())


def test_torn_tail_after_committed_hash_does_not_silently_drop_it(tmp_path) -> None:
    path = tmp_path / "seen.log"
    env = _envelope()
    env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=FileReplayStore(path))
    data = path.read_bytes()
    path.write_bytes(data[:-1])
    with pytest.raises(ReplayStoreError) as exc_info:
        FileReplayStore(path)
    assert exc_info.value.code == ERR_REPLAY_STORE_CORRUPT


MALFORMED = [
    b"not-a-hash\n",
    ("A" * 64 + "\n").encode("ascii"),
    ("a" * 63 + "\n").encode("ascii"),
    ("a" * 64 + "\n\n").encode("ascii"),
    ("a" * 64 + " \n").encode("ascii"),
    ("a" * 64 + "\n" + "zz" + "\n").encode("ascii"),
    b"\xff" * 65,
]


@pytest.mark.parametrize("content", MALFORMED)
def test_malformed_store_file_is_rejected(tmp_path, content: bytes) -> None:
    path = tmp_path / "seen.log"
    path.write_bytes(content)
    with pytest.raises(ReplayStoreError) as exc_info:
        FileReplayStore(path)
    assert exc_info.value.code == ERR_REPLAY_STORE_CORRUPT


def test_non_set_replay_guard_is_still_rejected(tmp_path) -> None:
    env = _envelope()
    for bad in (frozenset(), [], None, {}):
        with pytest.raises(GateEnvelopeError) as exc_info:
            env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=bad)
        assert exc_info.value.code == "ERR_REPLAY_GUARD_REQUIRED"
