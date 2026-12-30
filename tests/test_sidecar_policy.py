from __future__ import annotations

import pytest

from taiseal.pre_gate_freeze import ERR_POST_FREEZE_MUTATE, PostFreezeMutationError, freeze_claim
from taiseal.sidecar_policy import (
    ERR_INVALID_SIDECAR_SET,
    ERR_SIDECAR_MISMATCH,
    SidecarPolicyError,
    SidecarRef,
    bind_sidecar_policies,
)

D_A = "1" * 64
D_B = "2" * 64


def test_sidecar_order_invariant_and_digest_binding() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_3")
    b1 = bind_sidecar_policies(claim, [("allowlist", D_A), ("schema", D_B)])
    b2 = bind_sidecar_policies(claim, [("schema", D_B), ("allowlist", D_A)])

    assert b1.sidecars_digest == b2.sidecars_digest
    assert b1.bound_digest == b2.bound_digest
    assert b1.verify(claim) == b1.bound_digest


def test_rejects_empty_duplicate_and_malformed_sidecars() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_3")

    with pytest.raises(SidecarPolicyError) as empty_err:
        bind_sidecar_policies(claim, [])
    assert empty_err.value.code == ERR_INVALID_SIDECAR_SET

    with pytest.raises(SidecarPolicyError) as dup_err:
        bind_sidecar_policies(claim, [("schema", D_A), ("schema", D_B)])
    assert dup_err.value.code == ERR_INVALID_SIDECAR_SET

    with pytest.raises(SidecarPolicyError) as bad_hex_err:
        bind_sidecar_policies(claim, [("schema", "abc")])
    assert bad_hex_err.value.code == ERR_INVALID_SIDECAR_SET


def test_sidecar_digest_tamper_fails_closed() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_3")
    binding = bind_sidecar_policies(claim, [("schema", D_A)])

    object.__setattr__(binding, "sidecars", (SidecarRef(name="schema", digest=D_B),))
    with pytest.raises(SidecarPolicyError) as exc_info:
        binding.verify(claim)
    assert exc_info.value.code == ERR_SIDECAR_MISMATCH


def test_post_freeze_claim_drift_halts_sidecar_binding() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_3")
    binding = bind_sidecar_policies(claim, [("schema", D_A)])

    object.__setattr__(claim, "envelope_claim", {"residual_bp": 999})
    with pytest.raises(PostFreezeMutationError) as exc_info:
        binding.verify(claim, prev_receipt_hash="9" * 64)
    assert exc_info.value.code == ERR_POST_FREEZE_MUTATE
    assert exc_info.value.receipt["prev_receipt_hash"] == "9" * 64