from __future__ import annotations

import pytest

from taiseal.ordered_parents import (
    ERR_INVALID_PARENT_SET,
    ERR_PARENT_ORDER_MISMATCH,
    ParentSetError,
    bind_ordered_parents,
)
from taiseal.pre_gate_freeze import ERR_POST_FREEZE_MUTATE, PostFreezeMutationError, freeze_claim

H_A = "a" * 64
H_B = "b" * 64
H_C = "c" * 64


def test_order_is_binding_not_set_equivalent() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_2")
    b1 = bind_ordered_parents(claim, [("p0", H_A), ("p1", H_B)])
    b2 = bind_ordered_parents(claim, [("p0", H_B), ("p1", H_A)])

    assert b1.parents_digest != b2.parents_digest
    assert b1.bound_digest != b2.bound_digest
    assert b1.verify(claim) == b1.bound_digest


def test_rejects_empty_duplicate_and_malformed_parents() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_2")

    with pytest.raises(ParentSetError) as empty_err:
        bind_ordered_parents(claim, [])
    assert empty_err.value.code == ERR_INVALID_PARENT_SET

    with pytest.raises(ParentSetError) as dup_err:
        bind_ordered_parents(claim, [("p0", H_A), ("p1", H_A)])
    assert dup_err.value.code == ERR_INVALID_PARENT_SET

    with pytest.raises(ParentSetError) as bad_hex_err:
        bind_ordered_parents(claim, [("p0", "deadbeef")])
    assert bad_hex_err.value.code == ERR_INVALID_PARENT_SET


def test_parent_reordering_after_bind_fails_closed() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_2")
    binding = bind_ordered_parents(claim, [("p0", H_A), ("p1", H_B), ("p2", H_C)])

    reordered = (binding.parents[1], binding.parents[0], binding.parents[2])
    object.__setattr__(binding, "parents", reordered)

    with pytest.raises(ParentSetError) as exc_info:
        binding.verify(claim)
    assert exc_info.value.code == ERR_PARENT_ORDER_MISMATCH


def test_post_freeze_claim_drift_halts_parent_binding() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_2")
    binding = bind_ordered_parents(claim, [("p0", H_A), ("p1", H_B)])

    object.__setattr__(claim, "gate_ceiling", {"max_steps": 256})

    with pytest.raises(PostFreezeMutationError) as exc_info:
        binding.verify(claim, prev_receipt_hash="1" * 64)
    assert exc_info.value.code == ERR_POST_FREEZE_MUTATE
    assert exc_info.value.receipt["prev_receipt_hash"] == "1" * 64