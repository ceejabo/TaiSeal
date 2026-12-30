from __future__ import annotations

import hashlib
import json
import pytest

from taiseal.pre_gate_freeze import (
    ERR_POST_FREEZE_MUTATE,
    ClaimTypeError,
    PostFreezeMutationError,
    freeze_claim,
)


def _hash_receipt(receipt: dict[str, str]) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize(
    "ceiling,claim,policy_id",
    [
        (None, {"bound": 5}, "p.1"),
        ({"max": 128}, None, "p.1"),
        ({"enabled": True}, {"bound": 5}, "p.1"),
        ({"max": 128}, {"strict": False}, "p.1"),
        ({"max": 128.0}, {"bound": 5}, "p.1"),
        ({"max": 128}, {"nested": [1, 2.5]}, "p.1"),
        ({"max": 128}, {"bound": 5}, ""),
        ({"max": 128}, {"bound": 5}, 123),
    ],
)
def test_ingestion_rejects_none_bool_float_and_bad_policy_id(ceiling, claim, policy_id) -> None:
    with pytest.raises(ClaimTypeError):
        freeze_claim(ceiling, claim, policy_id)


def test_source_mutation_does_not_affect_frozen_claim() -> None:
    nested = {"limit": 10}
    claim_src = {"nested": nested, "tags": ["a", "b"]}
    frozen = freeze_claim({"max_steps": 128}, claim_src, "policy.v0_2_1")

    nested["limit"] = 999
    claim_src["tags"].append("c")

    assert frozen.verify() == frozen.digest
    assert frozen.envelope_claim["nested"]["limit"] == 10
    assert frozen.envelope_claim["tags"] == ("a", "b")


def test_post_freeze_nested_mutation_halts_with_chained_receipt() -> None:
    frozen = freeze_claim(
        gate_ceiling={"max_steps": 128, "mode": "strict"},
        envelope_claim={"nested": {"residual_bp": 50}, "units": ["mJ", "us"]},
        policy_id="policy.v0_2_1",
    )

    ok_receipt = frozen.bind_receipt("OK", "pre-parent")
    assert ok_receipt["receipt_hash"] == _hash_receipt(ok_receipt)

    object.__setattr__(
        frozen,
        "envelope_claim",
        {"nested": {"residual_bp": 999}, "units": ["mJ", "us"]},
    )

    with pytest.raises(PostFreezeMutationError) as exc_info:
        frozen.bind_receipt("OK", "downstream-parent", prev_receipt_hash=ok_receipt["receipt_hash"])

    err = exc_info.value
    assert err.code == ERR_POST_FREEZE_MUTATE
    assert err.policy_id == "policy.v0_2_1"
    assert err.expected_digest != err.observed_digest

    r = err.receipt
    assert r["status"] == "DENY"
    assert r["code"] == ERR_POST_FREEZE_MUTATE
    assert r["prev_receipt_hash"] == ok_receipt["receipt_hash"]
    assert r["expected_digest"] == err.expected_digest
    assert r["observed_digest"] == err.observed_digest
    assert r["receipt_hash"] == _hash_receipt(r)

def test_ingestion_rejects_buffer_and_ctypes_objects() -> None:
    import ctypes

    buf = bytearray(b"abc")
    c_val = ctypes.c_int(7)
    for bad in (buf, memoryview(buf), b"abc", c_val, ctypes.pointer(c_val)):
        with pytest.raises(ClaimTypeError):
            freeze_claim({"max_steps": 128}, {"raw": bad}, "policy.v0_2_5")

def test_canonical_digest_is_key_order_invariant_and_rejects_nan() -> None:
    import math
    from taiseal.pre_gate_freeze import canonical_claim_digest

    d1 = canonical_claim_digest({"max": 128, "mode": "strict"}, {"b": 2, "a": 1}, "policy.v0_2_6")
    d2 = canonical_claim_digest({"mode": "strict", "max": 128}, {"a": 1, "b": 2}, "policy.v0_2_6")
    assert d1 == d2

    with pytest.raises(ValueError):
        canonical_claim_digest({"max": math.nan}, {"a": 1}, "policy.v0_2_6")