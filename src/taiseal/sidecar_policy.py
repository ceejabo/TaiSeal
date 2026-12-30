from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Iterable

from taiseal.pre_gate_freeze import (
    ERR_POST_FREEZE_MUTATE,
    FrozenClaim,
    PostFreezeMutationError,
    _make_receipt,
)

ERR_INVALID_SIDECAR_SET = "ERR_INVALID_SIDECAR_SET"
ERR_SIDECAR_MISMATCH = "ERR_SIDECAR_MISMATCH"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class SidecarPolicyError(ValueError):
    """Raised when sidecar policy entries fail validation or digest verification."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class SidecarRef:
    name: str
    digest: str


@dataclass(frozen=True, slots=True)
class BoundSidecarPolicy:
    claim_digest: str
    policy_id: str
    sidecars: tuple[SidecarRef, ...]
    sidecars_digest: str
    bound_digest: str

    def verify(self, claim: FrozenClaim, prev_receipt_hash: str = "0" * 64) -> str:
        observed_claim = claim.verify(prev_receipt_hash=prev_receipt_hash)
        if not hmac.compare_digest(self.claim_digest, observed_claim):
            receipt = _make_receipt(
                status="DENY",
                code=ERR_POST_FREEZE_MUTATE,
                policy_id=self.policy_id,
                expected_digest=self.claim_digest,
                observed_digest=observed_claim,
                prev_receipt_hash=prev_receipt_hash,
                detail="claim digest drifted from sidecar binding",
            )
            raise PostFreezeMutationError(
                expected_digest=self.claim_digest,
                observed_digest=observed_claim,
                policy_id=self.policy_id,
                receipt=receipt,
            )

        observed_sidecars = compute_sidecars_digest(self.sidecars)
        if not hmac.compare_digest(self.sidecars_digest, observed_sidecars):
            raise SidecarPolicyError(
                ERR_SIDECAR_MISMATCH,
                f"expected={self.sidecars_digest} observed={observed_sidecars}",
            )

        observed_bound = compute_sidecar_bound_digest(self.claim_digest, observed_sidecars)
        if not hmac.compare_digest(self.bound_digest, observed_bound):
            raise SidecarPolicyError(
                ERR_SIDECAR_MISMATCH,
                f"bound digest mismatch expected={self.bound_digest} observed={observed_bound}",
            )
        return observed_bound


def _normalize_sidecars(sidecars: Iterable[tuple[str, str]]) -> tuple[SidecarRef, ...]:
    items = list(sidecars)
    if not items:
        raise SidecarPolicyError(ERR_INVALID_SIDECAR_SET, "sidecars sequence must be non-empty")

    normalized: list[SidecarRef] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(items):
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise SidecarPolicyError(ERR_INVALID_SIDECAR_SET, f"sidecar[{idx}] must be (name, sha256_hex)")
        name, digest = entry
        if not isinstance(name, str) or not name:
            raise SidecarPolicyError(ERR_INVALID_SIDECAR_SET, f"sidecar[{idx}] name must be non-empty str")
        if name in seen_names:
            raise SidecarPolicyError(ERR_INVALID_SIDECAR_SET, f"duplicate sidecar name: {name}")
        if not isinstance(digest, str) or not _HEX64_RE.match(digest):
            raise SidecarPolicyError(ERR_INVALID_SIDECAR_SET, f"sidecar[{idx}] digest must be 64-char lowercase hex")
        seen_names.add(name)
        normalized.append(SidecarRef(name=name, digest=digest))

    normalized.sort(key=lambda s: s.name)
    return tuple(normalized)


def compute_sidecars_digest(sidecars: Iterable[SidecarRef]) -> str:
    canonical = [{"name": s.name, "digest": s.digest} for s in sorted(sidecars, key=lambda s: s.name)]
    raw = json.dumps(canonical, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_sidecar_bound_digest(claim_digest: str, sidecars_digest: str) -> str:
    payload = {
        "claim_digest": claim_digest,
        "sidecars_digest": sidecars_digest,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def bind_sidecar_policies(
    claim: FrozenClaim,
    sidecars: Iterable[tuple[str, str]],
    prev_receipt_hash: str = "0" * 64,
) -> BoundSidecarPolicy:
    claim_digest = claim.verify(prev_receipt_hash=prev_receipt_hash)
    frozen_sidecars = _normalize_sidecars(sidecars)
    sidecars_digest = compute_sidecars_digest(frozen_sidecars)
    bound_digest = compute_sidecar_bound_digest(claim_digest, sidecars_digest)
    return BoundSidecarPolicy(
        claim_digest=claim_digest,
        policy_id=claim.policy_id,
        sidecars=frozen_sidecars,
        sidecars_digest=sidecars_digest,
        bound_digest=bound_digest,
    )