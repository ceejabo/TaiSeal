from __future__ import annotations

import pytest

from taiseal.boundary_attestation import (
    BOUNDARY_UNCLOSED,
    ERR_CANONICAL_MISMATCH,
    BoundaryAttestationError,
    attest_boundary,
    canonical_utf8_bytes,
)
from taiseal.hardening_contract import ERR_NON_IMMUTABLE_BYTES, QUARANTINE
from taiseal.pre_gate_freeze import freeze_claim


def test_isolated_boundary_verifies_canonical_bytes() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_9")
    raw = canonical_utf8_bytes({"policy_id": "policy.v0_2_9", "residual_bp": 10})
    att = attest_boundary(
        claim,
        raw,
        freeze_backend="os_mprotect_ro",
        boundary_handle="region:0x7f00",
        os_isolated=True,
    )
    receipt = att.verify(claim, raw, enforce_pre_decode_gate=True)
    assert receipt["status"] == "OK"


def test_unisolated_boundary_fails_closed_with_boundary_unclosed() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_9")
    raw = canonical_utf8_bytes({"policy_id": "policy.v0_2_9", "residual_bp": 10})
    att = attest_boundary(
        claim,
        raw,
        freeze_backend="mmap_shared",
        boundary_handle="",
        os_isolated=False,
    )
    with pytest.raises(BoundaryAttestationError) as exc:
        att.verify(claim, raw)
    assert exc.value.code == BOUNDARY_UNCLOSED
    assert exc.value.receipt["status"] == "DENY"


def test_mutated_canonical_bytes_fail_closed_with_canonical_mismatch() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_9")
    raw = canonical_utf8_bytes({"policy_id": "policy.v0_2_9", "residual_bp": 10})
    att = attest_boundary(
        claim,
        raw,
        freeze_backend="os_cow_fork",
        boundary_handle="pid:4242",
        os_isolated=True,
    )
    tampered = canonical_utf8_bytes({"policy_id": "policy.v0_2_9", "residual_bp": 11})
    with pytest.raises(BoundaryAttestationError) as exc:
        att.verify(claim, tampered)
    assert exc.value.code == ERR_CANONICAL_MISMATCH
    assert exc.value.receipt["code"] == ERR_CANONICAL_MISMATCH


def test_verify_rejects_mutable_buffers_and_quarantines_stale_obs() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.v0_2_9")
    raw = canonical_utf8_bytes({"policy_id": "policy.v0_2_9", "residual_bp": 10})
    att = attest_boundary(
        claim,
        raw,
        freeze_backend="os_mprotect_ro",
        boundary_handle="region:0x7f00",
        os_isolated=True,
    )
    with pytest.raises(TypeError, match=ERR_NON_IMMUTABLE_BYTES):
        att.verify(claim, bytearray(raw))  # type: ignore[arg-type]

    quarantined = att.verify(
        claim,
        raw,
        enforce_pre_decode_gate=True,
        freeze_ts_ms=1000,
        obs_ts_ms=500,
        ttl_ms=250,
    )
    assert quarantined["status"] == QUARANTINE