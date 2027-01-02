"""Property-based tests for TaiSeal gate inputs, encoding, receipt chains, and replay store.

Uses Hypothesis with deterministic settings (derandomize=True) so failures are
reproducible by default and any seed can be re-run via 'pytest tests_fuzz/ --hypothesis-seed=<N>'.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import math
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from taiseal.gate_envelope import (
    ERR_ENVELOPE_BINDING_MISMATCH,
    ERR_REPLAY_GUARD_REQUIRED,
    ERR_STALE_RECEIPT_REPLAY,
    GateEnvelope,
    GateEnvelopeError,
    seal_gate_envelope,
)
from taiseal.hardening_contract import (
    ERR_CANONICAL_MISMATCH,
    ERR_DUPLICATE_KEY,
    ERR_NON_IMMUTABLE_BYTES,
    ERR_RAW_DECODE,
    QUARANTINE,
    evaluate_obs_ttl,
    pre_decode_canonical_gate,
)
from taiseal.ordered_parents import bind_ordered_parents
from taiseal.pre_gate_freeze import (
    ERR_INVALID_CLAIM_TYPE,
    ERR_POST_FREEZE_MUTATE,
    ClaimTypeError,
    FrozenClaim,
    PostFreezeMutationError,
    canonical_claim_digest,
    freeze_claim,
)
from taiseal.replay_store import ERR_REPLAY_STORE_CORRUPT, FileReplayStore, ReplayStoreError
from taiseal.sidecar_policy import bind_sidecar_policies

ROOT = Path(__file__).resolve().parent.parent
GENESIS = "0" * 64
DEV_SECRET = b"orthogonal-gate-dev-key-v1"
MAX_SAFE_INT = 2**53 - 1


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


verify_mod = _load_module("taiseal_fuzz_verify", ROOT / "examples/offline_verifier/verify.py")
checkpoint_mod = _load_module("taiseal_fuzz_checkpoint", ROOT / "examples/offline_verifier/checkpoint.py")

# ---------------- Reusable strategies ----------------

HEX64_ST = st.text(alphabet="0123456789abcdef", min_size=64, max_size=64)
NON_EMPTY_KEY_ST = st.text(min_size=1, max_size=16)

# Valid pre_gate_freeze values: strict int, str, nested dicts (non-empty str keys), lists
CLAIM_SCALAR_ST = st.one_of(
    st.integers(min_value=-(10**12), max_value=10**12),
    st.text(max_size=32),
)
CLAIM_VALUE_ST = st.recursive(
    CLAIM_SCALAR_ST,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(NON_EMPTY_KEY_ST, children, max_size=4),
    ),
    max_leaves=12,
)
CLAIM_DICT_ST = st.dictionaries(NON_EMPTY_KEY_ST, CLAIM_VALUE_ST, min_size=1, max_size=5)

# Valid JCS-compatible JSON values for pre_decode_canonical_gate
JCS_SCALAR_ST = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-MAX_SAFE_INT, max_value=MAX_SAFE_INT),
    st.floats(allow_nan=False, allow_infinity=False, width=64),
    st.text(max_size=24),
)
JCS_VALUE_ST = st.recursive(
    JCS_SCALAR_ST,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=10,
)

PROP_SETTINGS = settings(
    derandomize=True,
    max_examples=50,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)

# ---------------- 1. Gate inputs & freeze/envelope ----------------


@PROP_SETTINGS
@given(ceiling=CLAIM_DICT_ST, envelope=CLAIM_DICT_ST, policy_id=NON_EMPTY_KEY_ST)
def test_freeze_claim_deterministic_and_key_order_invariant(
    ceiling: dict[str, Any], envelope: dict[str, Any], policy_id: str
) -> None:
    fc1 = freeze_claim(ceiling, envelope, policy_id)
    rev_ceiling = dict(reversed(list(ceiling.items())))
    rev_envelope = dict(reversed(list(envelope.items())))
    fc2 = freeze_claim(rev_ceiling, rev_envelope, policy_id)
    assert fc1.digest == fc2.digest
    assert fc1.verify() == fc1.digest


@PROP_SETTINGS
@given(
    bad_val=st.one_of(
        st.none(),
        st.booleans(),
        st.floats(allow_nan=True, allow_infinity=True),
        st.binary(min_size=0, max_size=8),
    ),
    policy_id=NON_EMPTY_KEY_ST,
)
def test_freeze_claim_rejects_forbidden_types(bad_val: Any, policy_id: str) -> None:
    with pytest.raises(ClaimTypeError) as exc:
        freeze_claim({"k": bad_val}, {"a": 1}, policy_id)
    assert exc.value.code == ERR_INVALID_CLAIM_TYPE


@PROP_SETTINGS
@given(
    bad_policy=st.one_of(st.just(""), st.none(), st.integers(), st.booleans()),
)
def test_freeze_claim_rejects_invalid_policy_id(bad_policy: Any) -> None:
    with pytest.raises(ClaimTypeError) as exc:
        freeze_claim({"a": 1}, {"b": 2}, bad_policy)  # type: ignore[arg-type]
    assert exc.value.code == ERR_INVALID_CLAIM_TYPE


@PROP_SETTINGS
@given(
    ceiling=CLAIM_DICT_ST,
    envelope=CLAIM_DICT_ST,
    policy_id=NON_EMPTY_KEY_ST,
    parent_hashes=st.lists(HEX64_ST, min_size=1, max_size=3, unique=True),
    sidecar_digest=HEX64_ST,
    prev_hash=HEX64_ST,
    tampered_digest=HEX64_ST,
)
def test_gate_envelope_replay_guard_and_tamper_fail_closed(
    ceiling: dict[str, Any],
    envelope: dict[str, Any],
    policy_id: str,
    parent_hashes: list[str],
    sidecar_digest: str,
    prev_hash: str,
    tampered_digest: str,
) -> None:
    claim = freeze_claim(ceiling, envelope, policy_id)
    parents = bind_ordered_parents(claim, [(f"slot-{i}", h) for i, h in enumerate(parent_hashes)], prev_receipt_hash=prev_hash)
    sidecars = bind_sidecar_policies(claim, [("policy-a", sidecar_digest)], prev_receipt_hash=prev_hash)
    env = seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars, prev_receipt_hash=prev_hash)

    # Non-set replay guard always rejected
    for bad_guard in (None, [], {}, frozenset()):
        with pytest.raises(GateEnvelopeError) as exc:
            env.verify(seen_receipt_hashes=bad_guard, prev_receipt_hash=prev_hash)  # type: ignore[arg-type]
        assert exc.value.code == ERR_REPLAY_GUARD_REQUIRED

    # Tampered envelope digest fails without consuming prev_hash
    seen: set[str] = set()
    if tampered_digest != env.envelope_digest:
        bad_env = GateEnvelope(
            claim=env.claim,
            parents=env.parents,
            sidecars=env.sidecars,
            envelope_digest=tampered_digest,
        )
        with pytest.raises(GateEnvelopeError) as exc:
            bad_env.verify(seen_receipt_hashes=seen, prev_receipt_hash=prev_hash)
        assert exc.value.code == ERR_ENVELOPE_BINDING_MISMATCH
        assert prev_hash not in seen

    # First valid verify succeeds and consumes prev_hash; second verify is rejected as replay
    receipt = env.verify(seen_receipt_hashes=seen, prev_receipt_hash=prev_hash)
    assert receipt["status"] == "OK"
    assert prev_hash in seen
    with pytest.raises(GateEnvelopeError) as exc:
        env.verify(seen_receipt_hashes=seen, prev_receipt_hash=prev_hash)
    assert exc.value.code == ERR_STALE_RECEIPT_REPLAY


@PROP_SETTINGS
@given(
    freeze_ts=st.integers(min_value=-10**9, max_value=10**9),
    obs_ts=st.one_of(st.none(), st.integers(min_value=-10**9, max_value=10**9)),
    ttl=st.integers(min_value=-1000, max_value=10000),
    skew=st.integers(min_value=-1000, max_value=10000),
)
def test_evaluate_obs_ttl_boundaries(
    freeze_ts: int, obs_ts: int | None, ttl: int, skew: int
) -> None:
    res = evaluate_obs_ttl(freeze_ts_ms=freeze_ts, obs_ts_ms=obs_ts, ttl_ms=ttl, max_skew_ms=skew)
    if obs_ts is None or ttl < 0 or skew < 0:
        assert res["status"] == QUARANTINE
    else:
        age = freeze_ts - obs_ts
        if age < -skew or age > ttl:
            assert res["status"] == QUARANTINE
        else:
            assert res["status"] == "OK"


# ---------------- 2. Encoding / serialization ----------------


@PROP_SETTINGS
@given(obj=JCS_VALUE_ST)
def test_pre_decode_canonical_gate_accepts_canonical_and_rejects_non_canonical(obj: Any) -> None:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    exact, digest = pre_decode_canonical_gate(canonical)
    assert exact == canonical
    assert digest == hashlib.sha256(canonical).hexdigest()

    # Adding leading/trailing whitespace breaks canonical equality
    with pytest.raises(ValueError, match=ERR_CANONICAL_MISMATCH):
        pre_decode_canonical_gate(b" " + canonical)

    # Leading UTF-8 BOM is always rejected
    with pytest.raises(ValueError, match=ERR_RAW_DECODE):
        pre_decode_canonical_gate(b"\xef\xbb\xbf" + canonical)

    # Mutable bytes containers are rejected
    with pytest.raises(TypeError, match=ERR_NON_IMMUTABLE_BYTES):
        pre_decode_canonical_gate(bytearray(canonical))


@PROP_SETTINGS
@given(
    key=st.text(alphabet="abcdef", min_size=1, max_size=6),
    v1=st.integers(min_value=-100, max_value=100),
    v2=st.integers(min_value=-100, max_value=100),
)
def test_pre_decode_rejects_duplicate_keys(key: str, v1: int, v2: int) -> None:
    raw = ('{"' + key + '":' + str(v1) + ',"' + key + '":' + str(v2) + "}").encode("utf-8")
    with pytest.raises(ValueError, match=ERR_DUPLICATE_KEY):
        pre_decode_canonical_gate(raw)


@PROP_SETTINGS
@given(
    oversized=st.one_of(
        st.integers(min_value=MAX_SAFE_INT + 1, max_value=MAX_SAFE_INT + 10**9),
        st.integers(min_value=-(MAX_SAFE_INT + 10**9), max_value=-(MAX_SAFE_INT + 1)),
    )
)
def test_pre_decode_rejects_unsafe_integers(oversized: int) -> None:
    raw = json.dumps({"n": oversized}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    with pytest.raises(ValueError, match=ERR_RAW_DECODE):
        pre_decode_canonical_gate(raw)


@PROP_SETTINGS
@given(raw=st.binary(min_size=1, max_size=64))
def test_pre_decode_never_crashes_unexpectedly_on_arbitrary_bytes(raw: bytes) -> None:
    try:
        exact, digest = pre_decode_canonical_gate(raw)
        assert exact == raw
        assert len(digest) == 64
    except (ValueError, json.JSONDecodeError):
        pass


# ---------------- 3. Receipt chains (log & checkpoint modes) ----------------


def _build_valid_chain(steps: list[int], input_hashes: list[str]) -> list[dict[str, Any]]:
    transitions = {
        "Idle": [("Admit", "Admitted"), ("Abort", "Abort")],
        "Admitted": [("Actuate", "Actuating"), ("Abort", "Abort")],
        "Actuating": [("Complete", "Idle"), ("Abort", "Abort")],
    }
    state = "Idle"
    prev = GENESIS
    recs: list[dict[str, Any]] = []
    seen_admits: set[str] = set()
    for seq, choice in enumerate(steps):
        if state == "Abort":
            break
        opts = transitions[state]
        ev, nxt = opts[choice % len(opts)]
        ih = input_hashes[seq % len(input_hashes)]
        if ev == "Admit" and ih in seen_admits:
            ih = hashlib.sha256(f"unique-{seq}-{ih}".encode()).hexdigest()
        if ev == "Admit":
            seen_admits.add(ih)
        rec: dict[str, Any] = {
            "seq": seq,
            "prev_hash": prev,
            "event": ev,
            "input_hash": ih,
            "state": nxt,
            "ts": 1700000000 + seq,
        }
        rec["hash"] = verify_mod.compute_receipt_hash(rec)
        rec["sig"] = verify_mod.compute_sig(rec["hash"], DEV_SECRET)
        recs.append(rec)
        prev = rec["hash"]
        state = nxt
    return recs


@PROP_SETTINGS
@given(
    steps=st.lists(st.integers(min_value=0, max_value=10), min_size=1, max_size=8),
    input_hashes=st.lists(HEX64_ST, min_size=1, max_size=8, unique=True),
)
def test_valid_receipt_chains_verify_and_checkpoint_roundtrip(
    steps: list[int], input_hashes: list[str]
) -> None:
    recs = _build_valid_chain(steps, input_hashes)
    with tempfile.TemporaryDirectory() as td:
        log_path = Path(td) / "valid.jsonl"
        log_path.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
        ok, msg = verify_mod.verify_chain(log_path)
        assert ok, msg

        # Pin at middle or start and verify full log + continuation (if non-empty)
        anchor_seq = recs[len(recs) // 2]["seq"]
        ckpt = checkpoint_mod.create_checkpoint(log_path, seq=anchor_seq)
        ckpt_path = Path(td) / "ckpt.json"
        ckpt_path.write_text(json.dumps(ckpt), encoding="utf-8")
        checkpoint_mod.verify_continuation(ckpt_path, log_path)

        cont = [r for r in recs if r["seq"] > anchor_seq]
        if cont:
            cont_path = Path(td) / "cont.jsonl"
            cont_path.write_text("\n".join(json.dumps(r) for r in cont) + "\n", encoding="utf-8")
            checkpoint_mod.verify_continuation(ckpt_path, cont_path)


@PROP_SETTINGS
@given(
    ih=HEX64_ST,
    bad_event=st.one_of(st.text(min_size=0, max_size=12), st.integers(), st.lists(st.text(max_size=6), max_size=2)),
    bad_state=st.one_of(st.text(min_size=0, max_size=12), st.integers(), st.dictionaries(st.text(max_size=4), st.integers(), max_size=2)),
)
def test_invalid_transitions_and_states_fail_closed(ih: str, bad_event: Any, bad_state: Any) -> None:
    # Skip the two legal transitions from Idle
    if (bad_event == "Admit" and bad_state == "Admitted") or (bad_event == "Abort" and bad_state == "Abort"):
        return
    rec: dict[str, Any] = {
        "seq": 0,
        "prev_hash": GENESIS,
        "event": bad_event,
        "input_hash": ih,
        "state": bad_state,
        "ts": 0,
    }
    rec["hash"] = verify_mod.compute_receipt_hash(rec)
    rec["sig"] = verify_mod.compute_sig(rec["hash"], DEV_SECRET)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "bad.jsonl"
        p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
        ok, msg = verify_mod.verify_chain(p)
        assert not ok
        assert msg.startswith("SEQ_0_INVALID_STATE:") or msg.startswith("SEQ_0_ILLEGAL_TRANSITION:")


@PROP_SETTINGS
@given(ih=HEX64_ST)
def test_admit_replay_always_rejected(ih: str) -> None:
    r0 = {"seq": 0, "prev_hash": GENESIS, "event": "Admit", "input_hash": ih, "state": "Admitted", "ts": 1}
    r0["hash"] = verify_mod.compute_receipt_hash(r0)
    r0["sig"] = verify_mod.compute_sig(r0["hash"])
    r1 = {"seq": 1, "prev_hash": r0["hash"], "event": "Actuate", "input_hash": ih, "state": "Actuating", "ts": 2}
    r1["hash"] = verify_mod.compute_receipt_hash(r1)
    r1["sig"] = verify_mod.compute_sig(r1["hash"])
    r2 = {"seq": 2, "prev_hash": r1["hash"], "event": "Complete", "input_hash": ih, "state": "Idle", "ts": 3}
    r2["hash"] = verify_mod.compute_receipt_hash(r2)
    r2["sig"] = verify_mod.compute_sig(r2["hash"])
    r3 = {"seq": 3, "prev_hash": r2["hash"], "event": "Admit", "input_hash": ih, "state": "Admitted", "ts": 4}
    r3["hash"] = verify_mod.compute_receipt_hash(r3)
    r3["sig"] = verify_mod.compute_sig(r3["hash"])
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "replay.jsonl"
        p.write_text("\n".join(json.dumps(r) for r in (r0, r1, r2, r3)) + "\n", encoding="utf-8")
        ok, msg = verify_mod.verify_chain(p)
        assert not ok
        assert msg.startswith("SEQ_3_REPLAY_DETECTED:")


# ---------------- 4. Replay-store behavior ----------------


@PROP_SETTINGS
@given(hashes=st.lists(HEX64_ST, min_size=1, max_size=12))
def test_file_replay_store_persistence_and_idempotency(hashes: list[str]) -> None:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "replay.store"
        store = FileReplayStore(path)
        for h in hashes:
            store.add(h)
        size_after_first = path.stat().st_size
        # Re-adding already-recorded hashes must not grow the file
        for h in hashes:
            store.add(h)
        assert path.stat().st_size == size_after_first
        # Reopening restores exact unique set
        reopened = FileReplayStore(path)
        assert set(reopened) == set(hashes)


@PROP_SETTINGS
@given(
    bad_hash=st.text(min_size=0, max_size=80).filter(
        lambda s: not (len(s) == 64 and all(c in "0123456789abcdef" for c in s))
    )
)
def test_file_replay_store_rejects_invalid_hashes(bad_hash: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "replay.store"
        store = FileReplayStore(path)
        with pytest.raises(ReplayStoreError) as exc:
            store.add(bad_hash)
        assert exc.value.code == ERR_REPLAY_STORE_CORRUPT
        assert len(store) == 0


@PROP_SETTINGS
@given(
    valid_prefix=st.lists(HEX64_ST, min_size=0, max_size=3),
    corrupt_tail=st.one_of(
        st.just(b"a" * 64),  # torn line missing newline
        st.just(b"A" * 64 + b"\n"),  # uppercase hex
        st.just(b"\n"),  # empty line
        st.just(b"\xef\xbb\xbf" + b"a" * 64 + b"\n"),  # UTF-8 BOM
        st.just(b"short\n"),
    ),
)
def test_file_replay_store_rejects_corrupt_files(valid_prefix: list[str], corrupt_tail: bytes) -> None:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "corrupt.store"
        content = b"".join(h.encode("ascii") + b"\n" for h in valid_prefix) + corrupt_tail
        path.write_bytes(content)
        with pytest.raises(ReplayStoreError) as exc:
            FileReplayStore(path)
        assert exc.value.code == ERR_REPLAY_STORE_CORRUPT


@PROP_SETTINGS
@given(
    ceiling=CLAIM_DICT_ST,
    envelope=CLAIM_DICT_ST,
    policy_id=NON_EMPTY_KEY_ST,
    parent_hash=HEX64_ST,
    sidecar_digest=HEX64_ST,
    prev_hash=HEX64_ST,
)
def test_gate_envelope_replay_rejected_across_store_restart(
    ceiling: dict[str, Any],
    envelope: dict[str, Any],
    policy_id: str,
    parent_hash: str,
    sidecar_digest: str,
    prev_hash: str,
) -> None:
    claim = freeze_claim(ceiling, envelope, policy_id)
    parents = bind_ordered_parents(claim, [("slot-0", parent_hash)], prev_receipt_hash=prev_hash)
    sidecars = bind_sidecar_policies(claim, [("policy-a", sidecar_digest)], prev_receipt_hash=prev_hash)
    env = seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars, prev_receipt_hash=prev_hash)

    with tempfile.TemporaryDirectory() as td:
        store_path = Path(td) / "replay.store"
        store1 = FileReplayStore(store_path)
        receipt = env.verify(seen_receipt_hashes=store1, prev_receipt_hash=prev_hash)
        assert receipt["status"] == "OK"

        # Simulate process restart with a fresh FileReplayStore
        store2 = FileReplayStore(store_path)
        with pytest.raises(GateEnvelopeError) as exc:
            env.verify(seen_receipt_hashes=store2, prev_receipt_hash=prev_hash)
        assert exc.value.code == ERR_STALE_RECEIPT_REPLAY
