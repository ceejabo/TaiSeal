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

ERR_INVALID_PARENT_SET = "ERR_INVALID_PARENT_SET"
ERR_PARENT_ORDER_MISMATCH = "ERR_PARENT_ORDER_MISMATCH"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ParentSetError(ValueError):
    """Raised when parent entries fail structural or ordering validation."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class ParentRef:
    index: int
    slot: str
    digest: str


@dataclass(frozen=True, slots=True)
class OrderedParentBinding:
    claim_digest: str
    policy_id: str
    parents: tuple[ParentRef, ...]
    parents_digest: str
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
                detail="claim digest drifted from parent binding",
            )
            raise PostFreezeMutationError(
                expected_digest=self.claim_digest,
                observed_digest=observed_claim,
                policy_id=self.policy_id,
                receipt=receipt,
            )

        observed_parents = compute_ordered_parents_digest(self.parents)
        if not hmac.compare_digest(self.parents_digest, observed_parents):
            raise ParentSetError(
                ERR_PARENT_ORDER_MISMATCH,
                f"expected={self.parents_digest} observed={observed_parents}",
            )

        observed_bound = compute_bound_digest(self.claim_digest, observed_parents)
        if not hmac.compare_digest(self.bound_digest, observed_bound):
            raise ParentSetError(
                ERR_PARENT_ORDER_MISMATCH,
                f"bound digest mismatch expected={self.bound_digest} observed={observed_bound}",
            )
        return observed_bound


def _normalize_parents(parents: Iterable[tuple[str, str]]) -> tuple[ParentRef, ...]:
    items = list(parents)
    if not items:
        raise ParentSetError(ERR_INVALID_PARENT_SET, "parents sequence must be non-empty")

    normalized: list[ParentRef] = []
    seen_digests: set[str] = set()
    for idx, entry in enumerate(items):
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise ParentSetError(ERR_INVALID_PARENT_SET, f"parent[{idx}] must be (slot, sha256_hex)")
        slot, digest = entry
        if not isinstance(slot, str) or not slot:
            raise ParentSetError(ERR_INVALID_PARENT_SET, f"parent[{idx}] slot must be non-empty str")
        if not isinstance(digest, str) or not _HEX64_RE.match(digest):
            raise ParentSetError(ERR_INVALID_PARENT_SET, f"parent[{idx}] digest must be 64-char lowercase hex")
        if digest in seen_digests:
            raise ParentSetError(ERR_INVALID_PARENT_SET, f"duplicate parent digest at index {idx}")
        seen_digests.add(digest)
        normalized.append(ParentRef(index=idx, slot=slot, digest=digest))
    return tuple(normalized)


def compute_ordered_parents_digest(parents: Iterable[ParentRef]) -> str:
    seq = [
        {"index": p.index, "slot": p.slot, "digest": p.digest}
        for p in parents
    ]
    raw = json.dumps(seq, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_bound_digest(claim_digest: str, parents_digest: str) -> str:
    payload = {
        "claim_digest": claim_digest,
        "parents_digest": parents_digest,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def bind_ordered_parents(
    claim: FrozenClaim,
    parents: Iterable[tuple[str, str]],
    prev_receipt_hash: str = "0" * 64,
) -> OrderedParentBinding:
    claim_digest = claim.verify(prev_receipt_hash=prev_receipt_hash)
    frozen_parents = _normalize_parents(parents)
    parents_digest = compute_ordered_parents_digest(frozen_parents)
    bound_digest = compute_bound_digest(claim_digest, parents_digest)
    return OrderedParentBinding(
        claim_digest=claim_digest,
        policy_id=claim.policy_id,
        parents=frozen_parents,
        parents_digest=parents_digest,
        bound_digest=bound_digest,
    )