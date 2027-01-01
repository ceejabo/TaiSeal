from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json

from taiseal.ordered_parents import OrderedParentBinding
from taiseal.pre_gate_freeze import (
    ERR_POST_FREEZE_MUTATE,
    FrozenClaim,
    PostFreezeMutationError,
    _make_receipt,
)
from taiseal.sidecar_policy import BoundSidecarPolicy

ERR_ENVELOPE_BINDING_MISMATCH = "ERR_ENVELOPE_BINDING_MISMATCH"
ERR_STALE_RECEIPT_REPLAY = "ERR_STALE_RECEIPT_REPLAY"
ERR_REPLAY_GUARD_REQUIRED = "ERR_REPLAY_GUARD_REQUIRED"


class GateEnvelopeError(ValueError):
    """Raised when cross-module claim, parent, sidecar, or receipt bindings fail."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class GateEnvelope:
    claim: FrozenClaim
    parents: OrderedParentBinding
    sidecars: BoundSidecarPolicy
    envelope_digest: str

    def verify(
        self,
        *,
        seen_receipt_hashes: set[str],
        prev_receipt_hash: str = "0" * 64,
    ) -> dict[str, str]:
        """Verify the envelope and consume ``prev_receipt_hash`` exactly once.

        ``seen_receipt_hashes`` is the caller's durable set of parent receipt hashes that
        have already been extended. It is required: there is no unguarded mode. Reusing a
        parent (including the genesis hash) is rejected as a replay or fork, while
        extending a fresh receipt is allowed. The parent is recorded only after every
        check passes, so a failed verification does not burn it.
        """
        if not isinstance(seen_receipt_hashes, set):
            raise GateEnvelopeError(
                ERR_REPLAY_GUARD_REQUIRED,
                f"seen_receipt_hashes must be a set, got {type(seen_receipt_hashes).__name__}",
            )
        if prev_receipt_hash in seen_receipt_hashes:
            raise GateEnvelopeError(
                ERR_STALE_RECEIPT_REPLAY,
                f"parent already extended prev_receipt_hash={prev_receipt_hash}",
            )

        claim_digest = self.claim.verify(prev_receipt_hash=prev_receipt_hash)

        if not hmac.compare_digest(self.parents.claim_digest, claim_digest):
            raise GateEnvelopeError(
                ERR_ENVELOPE_BINDING_MISMATCH,
                f"ordered parents claim_digest mismatch expected={claim_digest} observed={self.parents.claim_digest}",
            )

        if not hmac.compare_digest(self.sidecars.claim_digest, claim_digest):
            raise GateEnvelopeError(
                ERR_ENVELOPE_BINDING_MISMATCH,
                f"sidecar policy claim_digest mismatch expected={claim_digest} observed={self.sidecars.claim_digest}",
            )

        parents_bound = self.parents.verify(self.claim, prev_receipt_hash=prev_receipt_hash)
        sidecars_bound = self.sidecars.verify(self.claim, prev_receipt_hash=prev_receipt_hash)

        observed_envelope = compute_envelope_digest(
            claim_digest=claim_digest,
            parents_bound_digest=parents_bound,
            sidecars_bound_digest=sidecars_bound,
        )
        if not hmac.compare_digest(self.envelope_digest, observed_envelope):
            raise GateEnvelopeError(
                ERR_ENVELOPE_BINDING_MISMATCH,
                f"expected={self.envelope_digest} observed={observed_envelope}",
            )

        receipt = _make_receipt(
            status="OK",
            code="OK",
            policy_id=self.claim.policy_id,
            expected_digest=self.envelope_digest,
            observed_digest=observed_envelope,
            prev_receipt_hash=prev_receipt_hash,
            detail="gate_envelope_verified",
        )
        seen_receipt_hashes.add(prev_receipt_hash)
        return receipt


def compute_envelope_digest(
    *,
    claim_digest: str,
    parents_bound_digest: str,
    sidecars_bound_digest: str,
) -> str:
    payload = {
        "claim_digest": claim_digest,
        "parents_bound_digest": parents_bound_digest,
        "sidecars_bound_digest": sidecars_bound_digest,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def seal_gate_envelope(
    *,
    claim: FrozenClaim,
    parents: OrderedParentBinding,
    sidecars: BoundSidecarPolicy,
    prev_receipt_hash: str = "0" * 64,
) -> GateEnvelope:
    claim_digest = claim.verify(prev_receipt_hash=prev_receipt_hash)
    parents_bound = parents.verify(claim, prev_receipt_hash=prev_receipt_hash)
    sidecars_bound = sidecars.verify(claim, prev_receipt_hash=prev_receipt_hash)
    envelope_digest = compute_envelope_digest(
        claim_digest=claim_digest,
        parents_bound_digest=parents_bound,
        sidecars_bound_digest=sidecars_bound,
    )
    return GateEnvelope(
        claim=claim,
        parents=parents,
        sidecars=sidecars,
        envelope_digest=envelope_digest,
    )
