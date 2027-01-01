from __future__ import annotations

import pytest

from taiseal.gate_envelope import (
    ERR_ENVELOPE_BINDING_MISMATCH,
    ERR_REPLAY_GUARD_REQUIRED,
    ERR_STALE_RECEIPT_REPLAY,
    GateEnvelopeError,
    seal_gate_envelope,
)
from taiseal.ordered_parents import (
    ERR_PARENT_ORDER_MISMATCH,
    ParentSetError,
    bind_ordered_parents,
)
from taiseal.pre_gate_freeze import (
    ERR_POST_FREEZE_MUTATE,
    PostFreezeMutationError,
    freeze_claim,
)
from taiseal.sidecar_policy import (
    ERR_SIDECAR_MISMATCH,
    SidecarPolicyError,
    SidecarRef,
    bind_sidecar_policies,
)


def _make_envelope(policy_id: str = "policy.v0_2_5"):
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, policy_id)
    parents = bind_ordered_parents(claim, [("p0", "a" * 64), ("p1", "b" * 64)])
    sidecars = bind_sidecar_policies(claim, [("schema", "1" * 64)])
    env = seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars)
    return claim, parents, sidecars, env


def test_atomic_envelope_verify_and_replay_guard() -> None:
    _, _, _, env = _make_envelope()
    seen: set[str] = set()

    r1 = env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=seen)
    assert r1["status"] == "OK"

    with pytest.raises(GateEnvelopeError) as replay_err:
        env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=seen)
    assert replay_err.value.code == ERR_STALE_RECEIPT_REPLAY


def test_chain_extension_is_allowed_once() -> None:
    _, _, _, env = _make_envelope()
    seen: set[str] = set()
    r1 = env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=seen)
    r2 = env.verify(prev_receipt_hash=r1["receipt_hash"], seen_receipt_hashes=seen)
    assert r2["status"] == "OK"
    assert r2["prev_receipt_hash"] == r1["receipt_hash"]

    with pytest.raises(GateEnvelopeError) as fork_err:
        env.verify(prev_receipt_hash=r1["receipt_hash"], seen_receipt_hashes=seen)
    assert fork_err.value.code == ERR_STALE_RECEIPT_REPLAY


def test_replay_guard_is_mandatory() -> None:
    _, _, _, env = _make_envelope()
    with pytest.raises(TypeError):
        env.verify(prev_receipt_hash="0" * 64)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=None)
    assert exc_info.value.code == ERR_REPLAY_GUARD_REQUIRED
    with pytest.raises(GateEnvelopeError):
        env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=frozenset())


def test_failed_verification_does_not_consume_parent() -> None:
    claim, _, _, env = _make_envelope()
    seen: set[str] = set()
    original = claim.envelope_claim
    object.__setattr__(claim, "envelope_claim", {"residual_bp": 999})
    with pytest.raises(PostFreezeMutationError):
        env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=seen)
    assert seen == set()
    object.__setattr__(claim, "envelope_claim", original)
    assert env.verify(prev_receipt_hash="0" * 64, seen_receipt_hashes=seen)["status"] == "OK"


def test_cross_seam_claim_drift_halts_with_receipt() -> None:
    claim, _, _, env = _make_envelope()
    object.__setattr__(claim, "envelope_claim", {"residual_bp": 999})

    with pytest.raises(PostFreezeMutationError) as exc_info:
        env.verify(prev_receipt_hash="f" * 64, seen_receipt_hashes=set())
    assert exc_info.value.code == ERR_POST_FREEZE_MUTATE
    assert exc_info.value.receipt["prev_receipt_hash"] == "f" * 64


def test_parent_reorder_after_seal_fails_closed() -> None:
    _, parents, _, env = _make_envelope()
    reordered = (parents.parents[1], parents.parents[0])
    object.__setattr__(parents, "parents", reordered)

    with pytest.raises(ParentSetError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert exc_info.value.code == ERR_PARENT_ORDER_MISMATCH


def test_sidecar_tamper_after_seal_fails_closed() -> None:
    _, _, sidecars, env = _make_envelope()
    object.__setattr__(sidecars, "sidecars", (SidecarRef(name="schema", digest="9" * 64),))

    with pytest.raises(SidecarPolicyError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert exc_info.value.code == ERR_SIDECAR_MISMATCH


def test_mismatched_claim_binding_across_seams_fails_closed() -> None:
    claim, parents, sidecars, _ = _make_envelope("policy.v0_2_5")
    other_claim = freeze_claim({"max_steps": 128}, {"residual_bp": 20}, "policy.v0_2_5")
    other_parents = bind_ordered_parents(other_claim, [("p0", "a" * 64), ("p1", "b" * 64)])
    env = seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars)
    object.__setattr__(env, "parents", other_parents)

    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert exc_info.value.code == ERR_ENVELOPE_BINDING_MISMATCH
