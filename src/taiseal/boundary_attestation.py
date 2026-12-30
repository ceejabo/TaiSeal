from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any

from taiseal.hardening_contract import (
    QUARANTINE,
    evaluate_obs_ttl,
    pre_decode_canonical_gate,
    require_exact_bytes,
)
from taiseal.pre_gate_freeze import FrozenClaim, _make_receipt

BOUNDARY_UNCLOSED = "BOUNDARY_UNCLOSED"
ERR_CANONICAL_MISMATCH = "ERR_CANONICAL_MISMATCH"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class BoundaryAttestationError(ValueError):
    """Raised when boundary attestation or raw canonical byte checks fail."""

    def __init__(self, code: str, detail: str, receipt: dict[str, str]) -> None:
        self.code = code
        self.receipt = receipt
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class BoundaryAttestation:
    policy_id: str
    claim_digest: str
    freeze_backend: str
    boundary_handle: str
    os_isolated: bool
    raw_canonical_sha256: str

    def verify(
        self,
        claim: FrozenClaim,
        raw_canonical_bytes: bytes,
        *,
        prev_receipt_hash: str = "0" * 64,
        enforce_pre_decode_gate: bool = False,
        freeze_ts_ms: int | None = None,
        obs_ts_ms: int | None = None,
        ttl_ms: int | None = None,
        max_skew_ms: int = 0,
    ) -> dict[str, str]:
        exact_raw = require_exact_bytes(raw_canonical_bytes, "raw_canonical_bytes")

        observed_claim = claim.verify(prev_receipt_hash=prev_receipt_hash)
        if not hmac.compare_digest(self.claim_digest, observed_claim):
            receipt = _make_receipt(
                status="DENY",
                code=ERR_CANONICAL_MISMATCH,
                policy_id=self.policy_id,
                expected_digest=self.claim_digest,
                observed_digest=observed_claim,
                prev_receipt_hash=prev_receipt_hash,
                detail="claim digest drifted from attestation",
            )
            raise BoundaryAttestationError(ERR_CANONICAL_MISMATCH, "claim digest mismatch", receipt)

        if not self.os_isolated or not self.freeze_backend or not self.boundary_handle:
            receipt = _make_receipt(
                status="DENY",
                code=BOUNDARY_UNCLOSED,
                policy_id=self.policy_id,
                expected_digest=self.raw_canonical_sha256,
                observed_digest=hashlib.sha256(exact_raw).hexdigest(),
                prev_receipt_hash=prev_receipt_hash,
                detail="missing OS isolation or freeze handle",
            )
            raise BoundaryAttestationError(BOUNDARY_UNCLOSED, "boundary unclosed", receipt)

        if enforce_pre_decode_gate:
            _, observed_raw_sha = pre_decode_canonical_gate(exact_raw)
        else:
            observed_raw_sha = hashlib.sha256(exact_raw).hexdigest()

        if not hmac.compare_digest(self.raw_canonical_sha256, observed_raw_sha):
            receipt = _make_receipt(
                status="DENY",
                code=ERR_CANONICAL_MISMATCH,
                policy_id=self.policy_id,
                expected_digest=self.raw_canonical_sha256,
                observed_digest=observed_raw_sha,
                prev_receipt_hash=prev_receipt_hash,
                detail="raw canonical byte digest mismatch",
            )
            raise BoundaryAttestationError(ERR_CANONICAL_MISMATCH, "canonical byte mismatch", receipt)

        if freeze_ts_ms is not None or ttl_ms is not None:
            ttl_verdict = evaluate_obs_ttl(
                freeze_ts_ms=0 if freeze_ts_ms is None else freeze_ts_ms,
                obs_ts_ms=obs_ts_ms,
                ttl_ms=-1 if ttl_ms is None else ttl_ms,
                max_skew_ms=max_skew_ms,
            )
            if ttl_verdict["status"] != "OK":
                return _make_receipt(
                    status=QUARANTINE,
                    code=str(ttl_verdict["reason"]).upper(),
                    policy_id=self.policy_id,
                    expected_digest=self.raw_canonical_sha256,
                    observed_digest=observed_raw_sha,
                    prev_receipt_hash=prev_receipt_hash,
                    detail=f"attested:{self.freeze_backend};ttl={ttl_verdict['reason']}",
                )

        return _make_receipt(
            status="OK",
            code="OK",
            policy_id=self.policy_id,
            expected_digest=self.raw_canonical_sha256,
            observed_digest=observed_raw_sha,
            prev_receipt_hash=prev_receipt_hash,
            detail=f"attested:{self.freeze_backend}",
        )


def canonical_utf8_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def attest_boundary(
    claim: FrozenClaim,
    raw_canonical_bytes: bytes,
    *,
    freeze_backend: str,
    boundary_handle: str,
    os_isolated: bool,
) -> BoundaryAttestation:
    exact_raw = require_exact_bytes(raw_canonical_bytes, "raw_canonical_bytes")
    raw_sha = hashlib.sha256(exact_raw).hexdigest()
    if not _SHA256_HEX_RE.match(raw_sha):
        raise ValueError("invalid raw sha256")
    return BoundaryAttestation(
        policy_id=claim.policy_id,
        claim_digest=claim.digest,
        freeze_backend=freeze_backend.strip(),
        boundary_handle=boundary_handle.strip(),
        os_isolated=bool(os_isolated),
        raw_canonical_sha256=raw_sha,
    )