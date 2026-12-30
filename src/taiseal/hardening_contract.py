from __future__ import annotations

import hashlib
import hmac
import json
import math
from typing import Any

QUARANTINE = "QUARANTINE"
ERR_RAW_DECODE = "ERR_RAW_DECODE"
ERR_DUPLICATE_KEY = "ERR_DUPLICATE_KEY"
ERR_NON_IMMUTABLE_BYTES = "ERR_NON_IMMUTABLE_BYTES"
ERR_CANONICAL_MISMATCH = "ERR_CANONICAL_MISMATCH"


def require_exact_bytes(data: Any, field: str = "raw_canonical_bytes") -> bytes:
    if type(data) is not bytes:
        raise TypeError(f"{ERR_NON_IMMUTABLE_BYTES}: {field} must be exact bytes, got {type(data).__name__}")
    return data


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"{ERR_DUPLICATE_KEY}: duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"{ERR_RAW_DECODE}: non-standard JSON constant {token!r}")


def _validate_jcs_values(value: Any) -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > (2**53 - 1):
            raise ValueError(f"{ERR_RAW_DECODE}: integer outside IEEE-754 safe range")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{ERR_RAW_DECODE}: non-finite float")
        return
    if isinstance(value, list):
        for item in value:
            _validate_jcs_values(item)
        return
    if isinstance(value, dict):
        for v in value.values():
            _validate_jcs_values(v)
        return
    raise ValueError(f"{ERR_RAW_DECODE}: unsupported JSON value {type(value).__name__}")


def pre_decode_canonical_gate(raw: Any) -> tuple[bytes, str]:
    exact = require_exact_bytes(raw)
    if exact.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{ERR_RAW_DECODE}: UTF-8 BOM forbidden")
    try:
        text = exact.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{ERR_RAW_DECODE}: invalid UTF-8") from exc

    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )
    _validate_jcs_values(parsed)
    canonical = json.dumps(
        parsed,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    digest = hashlib.sha256(exact).hexdigest()
    if not hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), digest):
        raise ValueError(f"{ERR_CANONICAL_MISMATCH}: raw bytes differ from canonical form")
    return exact, digest


def evaluate_obs_ttl(
    *,
    freeze_ts_ms: int,
    obs_ts_ms: int | None,
    ttl_ms: int,
    max_skew_ms: int = 0,
) -> dict[str, Any]:
    if obs_ts_ms is None or ttl_ms < 0 or max_skew_ms < 0:
        return {"status": QUARANTINE, "reason": "missing_or_invalid_ttl"}
    age_ms = freeze_ts_ms - obs_ts_ms
    if age_ms < -max_skew_ms:
        return {"status": QUARANTINE, "reason": "clock_skew_exceeded", "age_ms": age_ms}
    if age_ms > ttl_ms:
        return {"status": QUARANTINE, "reason": "stale_observation", "age_ms": age_ms}
    return {"status": "OK", "reason": "fresh_observation", "age_ms": age_ms}