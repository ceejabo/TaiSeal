from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import math
from typing import Any


class RefusalReason(str, Enum):
    MALFORMED_PAYLOAD = "MALFORMED_PAYLOAD"
    NON_FINITE_MASS_DELTA = "NON_FINITE_MASS_DELTA"
    MASS_DELTA_EXCEEDED = "MASS_DELTA_EXCEEDED"
    STALE_PREV_HASH = "STALE_PREV_HASH"
    CONTAMINATED_BASELINE = "CONTAMINATED_BASELINE"


@dataclass(frozen=True)
class AttestedEntry:
    seq: int
    prev_hash: str
    payload: dict[str, Any]
    entry_hash: str


@dataclass(frozen=True)
class ReadOnlyHeadView:
    seq: int
    state_hash: str
    entry_count: int


@dataclass(frozen=True)
class GateDecision:
    status: str
    state_hash: str
    seq: int
    reason_code: RefusalReason | None = None
    entry_hash: str | None = None


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _compute_entry_hash(seq: int, prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = _canonical_json({"seq": seq, "prev_hash": prev_hash, "payload": payload})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class _PrivateLedgerStore:
    genesis_hash: str = field(
        default_factory=lambda: hashlib.sha256(b"ghost_ledger:genesis:v1").hexdigest()
    )
    entries: list[AttestedEntry] = field(default_factory=list)
    quarantine_log: list[dict[str, Any]] = field(default_factory=list)

    @property
    def current_hash(self) -> str:
        return self.entries[-1].entry_hash if self.entries else self.genesis_hash

    @property
    def current_seq(self) -> int:
        return self.entries[-1].seq if self.entries else 0

    def snapshot(self) -> ReadOnlyHeadView:
        return ReadOnlyHeadView(
            seq=self.current_seq,
            state_hash=self.current_hash,
            entry_count=len(self.entries),
        )

    def append_attested(self, payload: dict[str, Any]) -> AttestedEntry:
        next_seq = self.current_seq + 1
        prev_hash = self.current_hash
        entry_hash = _compute_entry_hash(next_seq, prev_hash, payload)
        entry = AttestedEntry(
            seq=next_seq,
            prev_hash=prev_hash,
            payload=dict(payload),
            entry_hash=entry_hash,
        )
        self.entries.append(entry)
        return entry

    def record_quarantine(self, raw_bytes: bytes, reason: RefusalReason) -> None:
        self.quarantine_log.append(
            {
                "seq_at_rejection": self.current_seq,
                "head_hash_at_rejection": self.current_hash,
                "reason_code": reason.value,
                "payload_sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "raw_preview": raw_bytes.decode("utf-8", errors="replace")[:256],
            }
        )


class ProposalGate:
    """One-way commit gate for a single invariant: mass_delta <= 0.0 and valid prev_hash."""

    def __init__(self, attested_baseline_hash: str | None = None) -> None:
        self._store = _PrivateLedgerStore()
        self._attested_baseline_hash = (
            attested_baseline_hash
            if attested_baseline_hash is not None
            else self._store.current_hash
        )

    def read_head(self) -> ReadOnlyHeadView:
        return self._store.snapshot()

    def quarantine_count(self) -> int:
        return len(self._store.quarantine_log)

    def submit_proposal(
        self,
        proposal_bytes: bytes,
        attested_head_hash: str | None = None,
    ) -> GateDecision:
        current_hash = self._store.current_hash

        def _refuse(reason: RefusalReason) -> GateDecision:
            self._store.record_quarantine(proposal_bytes, reason)
            return GateDecision(
                status="REFUSED",
                state_hash=self._store.current_hash,
                seq=self._store.current_seq,
                reason_code=reason,
                entry_hash=None,
            )

        effective_baseline = (
            attested_head_hash
            if attested_head_hash is not None
            else self._attested_baseline_hash
        )
        if effective_baseline != self._attested_baseline_hash or effective_baseline != current_hash:
            return _refuse(RefusalReason.CONTAMINATED_BASELINE)

        if not isinstance(proposal_bytes, (bytes, bytearray)):
            return _refuse(RefusalReason.MALFORMED_PAYLOAD)
        try:
            decoded = json.loads(bytes(proposal_bytes).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _refuse(RefusalReason.MALFORMED_PAYLOAD)

        if not isinstance(decoded, dict):
            return _refuse(RefusalReason.MALFORMED_PAYLOAD)

        prev_hash = decoded.get("prev_state_hash")
        if not isinstance(prev_hash, str) or prev_hash != current_hash:
            return _refuse(RefusalReason.STALE_PREV_HASH)

        if "mass_delta" not in decoded or isinstance(decoded["mass_delta"], bool):
            return _refuse(RefusalReason.MALFORMED_PAYLOAD)
        try:
            mass_delta = float(decoded["mass_delta"])
        except (TypeError, ValueError):
            return _refuse(RefusalReason.MALFORMED_PAYLOAD)

        if not math.isfinite(mass_delta):
            return _refuse(RefusalReason.NON_FINITE_MASS_DELTA)

        if mass_delta > 0.0:
            return _refuse(RefusalReason.MASS_DELTA_EXCEEDED)

        committed = self._store.append_attested(
            {
                "prev_state_hash": prev_hash,
                "mass_delta": mass_delta,
                "label": str(decoded.get("label", "")),
            }
        )
        return GateDecision(
            status="COMMITTED",
            state_hash=committed.entry_hash,
            seq=committed.seq,
            reason_code=None,
            entry_hash=committed.entry_hash,
        )