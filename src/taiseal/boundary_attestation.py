from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any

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
    ) -> dict[str, str]:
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
                observed_digest=hashlib.sha256(raw_canonical_bytes).hexdigest(),
                prev_receipt_hash=prev_receipt_hash,
                detail="missing OS isolation or freeze handle",
            )
            raise BoundaryAttestationError(BOUNDARY_UNCLOSED, "boundary unclosed", receipt)

        observed_raw_sha = hashlib.sha256(raw_canonical_bytes).hexdigest()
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
    if not isinstance(raw_canonical_bytes, (bytes, bytearray)) or isinstance(raw_canonical_bytes, bytearray):
        raise TypeError("raw_canonical_bytes must be immutable bytes")
    raw_sha = hashlib.sha256(raw_canonical_bytes).hexdigest()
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