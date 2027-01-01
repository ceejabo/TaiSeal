from __future__ import annotations

import pytest

from taiseal.hardening_contract import (
    ERR_CANONICAL_MISMATCH,
    ERR_DUPLICATE_KEY,
    ERR_NON_IMMUTABLE_BYTES,
    ERR_RAW_DECODE,
    QUARANTINE,
    evaluate_obs_ttl,
    pre_decode_canonical_gate,
)


def test_rejects_mutable_buffers_and_bom() -> None:
    with pytest.raises(TypeError, match=ERR_NON_IMMUTABLE_BYTES):
        pre_decode_canonical_gate(bytearray(b'{"a":1}'))
    with pytest.raises(TypeError, match=ERR_NON_IMMUTABLE_BYTES):
        pre_decode_canonical_gate(memoryview(b'{"a":1}'))
    with pytest.raises(ValueError, match=ERR_RAW_DECODE):
        pre_decode_canonical_gate(b'\xef\xbb\xbf{"a":1}')


def test_rejects_duplicate_keys_non_finite_and_non_canonical() -> None:
    with pytest.raises(ValueError, match=ERR_DUPLICATE_KEY):
        pre_decode_canonical_gate(b'{"a":1,"a":2}')
    with pytest.raises(ValueError, match=ERR_RAW_DECODE):
        pre_decode_canonical_gate(b'{"a":NaN}')
    with pytest.raises(ValueError, match=ERR_CANONICAL_MISMATCH):
        pre_decode_canonical_gate(b'{"a": 1}')


def test_quarantines_missing_or_stale_obs() -> None:
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=None, ttl_ms=250)["status"] == QUARANTINE
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=500, ttl_ms=250)["status"] == QUARANTINE
    assert evaluate_obs_ttl(freeze_ts_ms=1000, obs_ts_ms=900, ttl_ms=250)["status"] == "OK"

def test_gate_accepts_encoder_output_for_non_ascii():
    from taiseal.boundary_attestation import canonical_utf8_bytes
    from taiseal.hardening_contract import pre_decode_canonical_gate
    raw = canonical_utf8_bytes({"x": "\u0394"})
    exact, _ = pre_decode_canonical_gate(raw)
    assert exact == raw


def test_gate_rejects_literal_non_ascii_form():
    import pytest
    from taiseal.hardening_contract import pre_decode_canonical_gate
    with pytest.raises(ValueError, match="ERR_CANONICAL_MISMATCH"):
        pre_decode_canonical_gate('{"x":"\u0394"}'.encode("utf-8"))
