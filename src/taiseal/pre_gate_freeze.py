from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from types import MappingProxyType
from typing import Any

ERR_POST_FREEZE_MUTATE = "ERR_POST_FREEZE_MUTATE"
ERR_INVALID_CLAIM_TYPE = "ERR_INVALID_CLAIM_TYPE"


class ClaimTypeError(TypeError):
    """Raised when ingestion encounters None, bool, float, or non-canonical types."""

    def __init__(self, field: str, detail: str) -> None:
        self.code = ERR_INVALID_CLAIM_TYPE
        super().__init__(f"{ERR_INVALID_CLAIM_TYPE}: {field}: {detail}")


class PostFreezeMutationError(ValueError):
    """Raised when a frozen pre-gate claim fails canonical digest verification."""

    def __init__(
        self,
        expected_digest: str,
        observed_digest: str,
        policy_id: str,
        receipt: dict[str, str],
    ) -> None:
        self.code = ERR_POST_FREEZE_MUTATE
        self.expected_digest = expected_digest
        self.observed_digest = observed_digest
        self.policy_id = policy_id
        self.receipt = receipt
        super().__init__(
            f"{ERR_POST_FREEZE_MUTATE}: policy_id={policy_id} "
            f"expected={expected_digest} observed={observed_digest}"
        )


def _validate_and_freeze(value: Any, field: str) -> Any:
    if value is None:
        raise ClaimTypeError(field, "None is rejected (no None->null path)")
    if isinstance(value, bool):
        raise ClaimTypeError(field, "bool is rejected (non-int subclass)")
    if isinstance(value, float):
        raise ClaimTypeError(field, "float is rejected")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, MappingProxyType)):
        frozen_map: dict[str, Any] = {}
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
            if not isinstance(k, str) or not k:
                raise ClaimTypeError(field, f"mapping key must be non-empty str, got {type(k).__name__}")
            frozen_map[k] = _validate_and_freeze(v, f"{field}.{k}")
        return MappingProxyType(frozen_map)
    if isinstance(value, (list, tuple)):
        return tuple(_validate_and_freeze(item, f"{field}[]") for item in value)
    raise ClaimTypeError(field, f"unsupported type {type(value).__name__}")


def _to_canonical_obj(value: Any) -> Any:
    if isinstance(value, (dict, MappingProxyType)):
        return {k: _to_canonical_obj(v) for k, v in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_to_canonical_obj(item) for item in value]
    return value


def canonical_claim_digest(
    gate_ceiling: Any,
    envelope_claim: Any,
    policy_id: str,
) -> str:
    payload = {
        "envelope_claim": _to_canonical_obj(envelope_claim),
        "gate_ceiling": _to_canonical_obj(gate_ceiling),
        "policy_id": policy_id,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _make_receipt(
    *,
    status: str,
    code: str,
    policy_id: str,
    expected_digest: str,
    observed_digest: str,
    prev_receipt_hash: str,
    detail: str = "",
) -> dict[str, str]:
    body = {
        "code": code,
        "detail": detail,
        "expected_digest": expected_digest,
        "observed_digest": observed_digest,
        "policy_id": policy_id,
        "prev_receipt_hash": prev_receipt_hash,
        "status": status,
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    body["receipt_hash"] = hashlib.sha256(raw).hexdigest()
    return body


@dataclass(frozen=True, slots=True)
class FrozenClaim:
    gate_ceiling: Any
    envelope_claim: Any
    policy_id: str
    digest: str

    def verify(self, prev_receipt_hash: str = "0" * 64) -> str:
        observed = canonical_claim_digest(
            self.gate_ceiling,
            self.envelope_claim,
            self.policy_id,
        )
        if not hmac.compare_digest(self.digest, observed):
            receipt = _make_receipt(
                status="DENY",
                code=ERR_POST_FREEZE_MUTATE,
                policy_id=self.policy_id,
                expected_digest=self.digest,
                observed_digest=observed,
                prev_receipt_hash=prev_receipt_hash,
                detail="post-freeze digest mismatch",
            )
            raise PostFreezeMutationError(
                expected_digest=self.digest,
                observed_digest=observed,
                policy_id=self.policy_id,
                receipt=receipt,
            )
        return observed

    def bind_receipt(
        self,
        code: str = "OK",
        detail: str = "",
        prev_receipt_hash: str = "0" * 64,
    ) -> dict[str, str]:
        observed = self.verify(prev_receipt_hash=prev_receipt_hash)
        return _make_receipt(
            status="OK" if code == "OK" else "DENY",
            code=code,
            policy_id=self.policy_id,
            expected_digest=self.digest,
            observed_digest=observed,
            prev_receipt_hash=prev_receipt_hash,
            detail=detail,
        )


def freeze_claim(
    gate_ceiling: Any,
    envelope_claim: Any,
    policy_id: str,
) -> FrozenClaim:
    if not isinstance(policy_id, str) or not policy_id:
        raise ClaimTypeError("policy_id", "must be a non-empty str")
    frozen_ceiling = _validate_and_freeze(gate_ceiling, "gate_ceiling")
    frozen_envelope = _validate_and_freeze(envelope_claim, "envelope_claim")
    digest = canonical_claim_digest(frozen_ceiling, frozen_envelope, policy_id)
    return FrozenClaim(
        gate_ceiling=frozen_ceiling,
        envelope_claim=frozen_envelope,
        policy_id=policy_id,
        digest=digest,
    )