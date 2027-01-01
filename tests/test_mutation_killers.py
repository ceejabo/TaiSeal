'''Mutation-killing tests for hardening_contract, pre_gate_freeze, and gate_envelope.

These pin exact error messages, receipt contents, canonical encodings, and boundary
values so that mutmut survivors in docs/MUTATION.md are caught. Private helpers are
used only where no public path reaches the branch (_validate_jcs_values unsupported
types, _make_receipt defaults).
'''

from __future__ import annotations

import hashlib
import json

import pytest

from taiseal.gate_envelope import (
    GateEnvelopeError,
    compute_envelope_digest,
    seal_gate_envelope,
)
from taiseal.hardening_contract import (
    QUARANTINE,
    _validate_jcs_values,
    evaluate_obs_ttl,
    pre_decode_canonical_gate,
    require_exact_bytes,
)
from taiseal.ordered_parents import bind_ordered_parents
from taiseal.pre_gate_freeze import (
    ClaimTypeError,
    FrozenClaim,
    PostFreezeMutationError,
    _make_receipt,
    canonical_claim_digest,
    freeze_claim,
)
from taiseal.sidecar_policy import bind_sidecar_policies

SAFE_MAX = 2**53 - 1


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _receipt_hash(receipt: dict[str, str]) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return _sha(raw)


def _envelope(policy_id: str = "policy.mutation"):
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, policy_id)
    parents = bind_ordered_parents(claim, [("p0", "a" * 64), ("p1", "b" * 64)])
    sidecars = bind_sidecar_policies(claim, [("schema", "1" * 64)])
    return claim, parents, sidecars, seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars)


# --- hardening_contract ----------------------------------------------------


def test_require_exact_bytes_default_field_name_in_message() -> None:
    with pytest.raises(TypeError) as exc_info:
        require_exact_bytes(bytearray(b"{}"))
    assert str(exc_info.value) == "ERR_NON_IMMUTABLE_BYTES: raw_canonical_bytes must be exact bytes, got bytearray"
    with pytest.raises(TypeError) as exc_info:
        require_exact_bytes(memoryview(b"{}"), "payload")
    assert str(exc_info.value) == "ERR_NON_IMMUTABLE_BYTES: payload must be exact bytes, got memoryview"


def test_jcs_null_bool_and_string_are_accepted() -> None:
    assert pre_decode_canonical_gate(b'{"a":null,"b":true,"c":"x"}')[0] == b'{"a":null,"b":true,"c":"x"}'
    _validate_jcs_values(None)


def test_safe_integer_boundaries() -> None:
    for ok in (SAFE_MAX, -SAFE_MAX):
        _validate_jcs_values(ok)
    for bad in (SAFE_MAX + 1, -(SAFE_MAX + 1), SAFE_MAX + 2):
        with pytest.raises(ValueError) as exc_info:
            _validate_jcs_values(bad)
        assert str(exc_info.value) == "ERR_RAW_DECODE: integer outside IEEE-754 safe range"


def test_non_finite_float_message() -> None:
    for bad in (float("inf"), float("-inf"), float("nan")):
        with pytest.raises(ValueError) as exc_info:
            _validate_jcs_values(bad)
        assert str(exc_info.value) == "ERR_RAW_DECODE: non-finite float"
    _validate_jcs_values(1.5)


def test_nested_non_finite_values_are_rejected() -> None:
    with pytest.raises(ValueError, match="non-finite float"):
        pre_decode_canonical_gate(b"[1,1e999]")
    with pytest.raises(ValueError, match="non-finite float"):
        pre_decode_canonical_gate(b'{"a":{"b":-1e999}}')
    with pytest.raises(ValueError) as exc_info:
        pre_decode_canonical_gate(b'{"a":NaN}')
    assert str(exc_info.value) == "ERR_RAW_DECODE: non-standard JSON constant 'NaN'"


def test_unsupported_json_value_message() -> None:
    with pytest.raises(ValueError) as exc_info:
        _validate_jcs_values((1, 2))
    assert str(exc_info.value) == "ERR_RAW_DECODE: unsupported JSON value tuple"


def test_invalid_utf8_message() -> None:
    with pytest.raises(ValueError) as exc_info:
        pre_decode_canonical_gate(b'{"a":"\xff"}')
    assert str(exc_info.value) == "ERR_RAW_DECODE: invalid UTF-8"


def test_canonical_gate_returns_exact_digest_and_accepts_non_ascii_escape() -> None:
    raw = b'{"a":1,"b":[1,2]}'
    exact, digest = pre_decode_canonical_gate(raw)
    assert exact == raw
    assert digest == _sha(raw)
    escaped = b'{"x":"\\u0394"}'
    assert pre_decode_canonical_gate(escaped)[1] == _sha(escaped)


def test_ttl_boundaries_and_exact_verdicts() -> None:
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=1000, ttl_ms=0) == {
        "status": "OK", "reason": "fresh_observation", "age_ms": 0,
    }
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=750, ttl_ms=250) == {
        "status": "OK", "reason": "fresh_observation", "age_ms": 250,
    }
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=749, ttl_ms=250) == {
        "status": QUARANTINE, "reason": "stale_observation", "age_ms": 251,
    }
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=1100, ttl_ms=250, max_skew_ms=100) == {
        "status": "OK", "reason": "fresh_observation", "age_ms": -100,
    }
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=1101, ttl_ms=250, max_skew_ms=100) == {
        "status": QUARANTINE, "reason": "clock_skew_exceeded", "age_ms": -101,
    }
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=1100, ttl_ms=250) == {
        "status": QUARANTINE, "reason": "clock_skew_exceeded", "age_ms": -100,
    }
    for kwargs in (
        {"obs_ts_ms": None, "ttl_ms": 250, "max_skew_ms": 0},
        {"obs_ts_ms": 1000, "ttl_ms": -1, "max_skew_ms": 0},
        {"obs_ts_ms": 1000, "ttl_ms": 250, "max_skew_ms": -1},
    ):
        assert evaluate_obs_ttl(freeze_ts_ms=1000, **kwargs) == {
            "status": QUARANTINE, "reason": "missing_or_invalid_ttl",
        }


# --- pre_gate_freeze -------------------------------------------------------


def test_claim_type_error_messages_name_the_field() -> None:
    cases = [
        (({"a": None}, {"x": 1}, "p"), "ERR_INVALID_CLAIM_TYPE: gate_ceiling.a: None is rejected (no None->null path)"),
        (({"a": True}, {"x": 1}, "p"), "ERR_INVALID_CLAIM_TYPE: gate_ceiling.a: bool is rejected (non-int subclass)"),
        (({"a": 1.5}, {"x": 1}, "p"), "ERR_INVALID_CLAIM_TYPE: gate_ceiling.a: float is rejected"),
        (({"x": 1}, {"": 1}, "p"), "ERR_INVALID_CLAIM_TYPE: envelope_claim: mapping key must be non-empty str, got str"),
        (({"x": 1}, {1: "v"}, "p"), "ERR_INVALID_CLAIM_TYPE: envelope_claim: mapping key must be non-empty str, got int"),
        (({"x": 1}, {"a": [b"z"]}, "p"), "ERR_INVALID_CLAIM_TYPE: envelope_claim.a[]: unsupported type bytes"),
        (({"x": 1}, {"x": 1}, ""), "ERR_INVALID_CLAIM_TYPE: policy_id: must be a non-empty str"),
    ]
    for args, message in cases:
        with pytest.raises(ClaimTypeError) as exc_info:
            freeze_claim(*args)
        assert str(exc_info.value) == message


def test_frozen_mapping_is_sorted_by_key_even_with_mixed_value_types() -> None:
    claim = freeze_claim({"b": "a", "a": "z"}, {"k": 1}, "p")
    assert list(claim.gate_ceiling.keys()) == ["a", "b"]


def test_canonical_claim_digest_matches_independent_encoding() -> None:
    delta, eacute, omega = chr(0x394), chr(0xE9), chr(0x3A9)
    canonical = json.dumps(
        {"envelope_claim": {"n": {delta: [1, eacute]}}, "gate_ceiling": {"max": 128}, "policy_id": "p." + omega},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    expected = _sha(canonical)
    assert b"\\u0394" in canonical
    assert canonical_claim_digest({"max": 128}, {"n": {delta: [1, eacute]}}, "p." + omega) == expected
    claim = freeze_claim({"max": 128}, {"n": {delta: [1, eacute]}}, "p." + omega)
    assert claim.digest == expected


def test_post_freeze_error_message_and_receipt_contents() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.mutation")
    original = claim.digest
    object.__setattr__(claim, "envelope_claim", {"residual_bp": 999})
    with pytest.raises(PostFreezeMutationError) as exc_info:
        claim.verify(prev_receipt_hash="c" * 64)
    err = exc_info.value
    observed = canonical_claim_digest({"max_steps": 128}, {"residual_bp": 999}, "policy.mutation")
    assert str(err) == (
        f"ERR_POST_FREEZE_MUTATE: policy_id=policy.mutation expected={original} observed={observed}"
    )
    receipt = err.receipt
    assert {k: v for k, v in receipt.items() if k != "receipt_hash"} == {
        "code": "ERR_POST_FREEZE_MUTATE",
        "detail": "post-freeze digest mismatch",
        "expected_digest": original,
        "observed_digest": observed,
        "policy_id": "policy.mutation",
        "prev_receipt_hash": "c" * 64,
        "status": "DENY",
    }
    assert receipt["receipt_hash"] == _receipt_hash(receipt)


def test_bind_receipt_contents_for_ok_and_deny_codes() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.mutation")
    ok = claim.bind_receipt()
    assert {k: v for k, v in ok.items() if k != "receipt_hash"} == {
        "code": "OK",
        "detail": "",
        "expected_digest": claim.digest,
        "observed_digest": claim.digest,
        "policy_id": "policy.mutation",
        "prev_receipt_hash": "0" * 64,
        "status": "OK",
    }
    assert ok["receipt_hash"] == _receipt_hash(ok)
    deny = claim.bind_receipt("ERR_EXAMPLE", "why", prev_receipt_hash="d" * 64)
    assert deny["status"] == "DENY"
    assert deny["code"] == "ERR_EXAMPLE"
    assert deny["detail"] == "why"
    assert deny["prev_receipt_hash"] == "d" * 64
    assert deny["receipt_hash"] == _receipt_hash(deny)


def test_make_receipt_default_detail_is_empty() -> None:
    receipt = _make_receipt(
        status="OK",
        code="OK",
        policy_id="p",
        expected_digest="a" * 64,
        observed_digest="a" * 64,
        prev_receipt_hash="0" * 64,
    )
    assert receipt["detail"] == ""
    assert receipt["receipt_hash"] == _receipt_hash(receipt)


# --- gate_envelope ---------------------------------------------------------


def test_gate_envelope_error_messages_are_exact() -> None:
    _, _, _, env = _envelope()
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=None)
    assert str(exc_info.value) == "ERR_REPLAY_GUARD_REQUIRED: seen_receipt_hashes must be a set, got NoneType"
    assert exc_info.value.code == "ERR_REPLAY_GUARD_REQUIRED"

    seen: set[str] = set()
    env.verify(seen_receipt_hashes=seen)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=seen)
    assert str(exc_info.value) == "ERR_STALE_RECEIPT_REPLAY: parent already extended prev_receipt_hash=" + "0" * 64


def test_binding_mismatch_messages_are_exact() -> None:
    claim, parents, sidecars, env = _envelope()
    other = freeze_claim({"max_steps": 128}, {"residual_bp": 20}, "policy.mutation")
    other_parents = bind_ordered_parents(other, [("p0", "a" * 64), ("p1", "b" * 64)])
    object.__setattr__(env, "parents", other_parents)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert str(exc_info.value) == (
        "ERR_ENVELOPE_BINDING_MISMATCH: ordered parents claim_digest mismatch "
        f"expected={claim.digest} observed={other.digest}"
    )

    claim, parents, sidecars, env = _envelope()
    other_sidecars = bind_sidecar_policies(other, [("schema", "1" * 64)])
    object.__setattr__(env, "sidecars", other_sidecars)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert str(exc_info.value) == (
        "ERR_ENVELOPE_BINDING_MISMATCH: sidecar policy claim_digest mismatch "
        f"expected={claim.digest} observed={other.digest}"
    )

    claim, parents, sidecars, env = _envelope()
    object.__setattr__(env, "envelope_digest", "f" * 64)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert str(exc_info.value) == f"ERR_ENVELOPE_BINDING_MISMATCH: expected={'f' * 64} observed={env_digest(claim, parents, sidecars)}"


def env_digest(claim, parents, sidecars) -> str:
    return compute_envelope_digest(
        claim_digest=claim.digest,
        parents_bound_digest=parents.bound_digest,
        sidecars_bound_digest=sidecars.bound_digest,
    )


def test_success_receipt_contents_are_exact() -> None:
    claim, parents, sidecars, env = _envelope()
    receipt = env.verify(prev_receipt_hash="e" * 64, seen_receipt_hashes=set())
    digest = env_digest(claim, parents, sidecars)
    assert {k: v for k, v in receipt.items() if k != "receipt_hash"} == {
        "code": "OK",
        "detail": "gate_envelope_verified",
        "expected_digest": digest,
        "observed_digest": digest,
        "policy_id": "policy.mutation",
        "prev_receipt_hash": "e" * 64,
        "status": "OK",
    }
    assert receipt["receipt_hash"] == _receipt_hash(receipt)
    assert env.envelope_digest == digest


def test_envelope_digest_matches_independent_encoding() -> None:
    payload = {"claim_digest": "1" * 64, "parents_bound_digest": "2" * 64, "sidecars_bound_digest": "3" * 64}
    expected = _sha(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    assert compute_envelope_digest(
        claim_digest="1" * 64, parents_bound_digest="2" * 64, sidecars_bound_digest="3" * 64
    ) == expected

def test_replay_guard_message_reports_actual_type() -> None:
    _, _, _, env = _envelope()
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=[])
    assert str(exc_info.value) == "ERR_REPLAY_GUARD_REQUIRED: seen_receipt_hashes must be a set, got list"


def test_ttl_default_skew_is_zero() -> None:
    verdict = evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=1001, ttl_ms=250)
    assert verdict == {"status": QUARANTINE, "reason": "clock_skew_exceeded", "age_ms": -1}


def test_receipt_hash_escapes_non_ascii_detail() -> None:
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.mutation")
    receipt = claim.bind_receipt("OK", "delta " + chr(0x394))
    assert receipt["receipt_hash"] == _receipt_hash(receipt)


def test_seal_failure_receipt_keeps_prev_receipt_hash() -> None:
    claim, parents, sidecars, _ = _envelope()
    object.__setattr__(claim, "envelope_claim", {"residual_bp": 999})
    with pytest.raises(PostFreezeMutationError) as exc_info:
        seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars, prev_receipt_hash="b" * 64)
    assert exc_info.value.receipt["prev_receipt_hash"] == "b" * 64

def test_canonical_gate_rejects_unsorted_keys() -> None:
    with pytest.raises(ValueError) as exc_info:
        pre_decode_canonical_gate(b'{"b":1,"a":2}')
    assert str(exc_info.value) == "ERR_CANONICAL_MISMATCH: raw bytes differ from canonical form"
    assert pre_decode_canonical_gate(b'{"a":2,"b":1}')[0] == b'{"a":2,"b":1}'
