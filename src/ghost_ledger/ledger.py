from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Iterable

from ghost_ledger.models import (
    AuditRecord,
    EnvelopeGate,
    GateEvaluation,
    GateStatus,
    require_finite_number,
    require_non_negative_number,
)


def canonical_json(payload: dict) -> str:
    """Serialize a dictionary deterministically for hashing."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def compute_record_hash(
    step_index: int,
    event_type: str,
    payload: dict,
    prev_hash: str,
) -> str:
    """Compute a deterministic SHA-256 digest chaining this record to prev_hash."""
    body = {
        "step_index": step_index,
        "event_type": event_type,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    return digest


@dataclass(frozen=True)
class ConservationResult:
    """Result of checking a conservation law or residual bound."""

    check_id: str
    residual: float
    tolerance: float
    passed: bool


def evaluate_conservation_residual(
    check_id: str,
    expected_total: float,
    actual_total: float,
    tolerance: float,
) -> ConservationResult:
    """Check |actual_total - expected_total| <= tolerance fail-closed."""
    if not check_id or not check_id.strip():
        raise ValueError("check_id must be a non-empty string")
    expected_clean = require_finite_number(expected_total, "expected_total")
    actual_clean = require_finite_number(actual_total, "actual_total")
    tol_clean = require_non_negative_number(tolerance, "tolerance")

    residual = abs(actual_clean - expected_clean)
    passed = residual <= tol_clean
    return ConservationResult(
        check_id=check_id,
        residual=residual,
        tolerance=tol_clean,
        passed=passed,
    )


class VerificationLedger:
    """Non-compensatory gate runner with a tamper-evident SHA-256 chain."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []
        self._last_tampered_index: int | None = None

    @property
    def records(self) -> list[AuditRecord]:
        return list(self._records)

    @property
    def head_hash(self) -> str:
        if not self._records:
            return "GENESIS"
        return self._records[-1].record_hash

    def append_event(self, event_type: str, payload: dict) -> AuditRecord:
        step_index = len(self._records)
        prev_hash = self.head_hash
        record_hash = compute_record_hash(step_index, event_type, payload, prev_hash)
        record = AuditRecord(
            step_index=step_index,
            event_type=event_type,
            payload=payload,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )
        self._records.append(record)
        self._last_tampered_index = None
        return record

    def evaluate_gates(self, gates: Iterable[EnvelopeGate]) -> tuple[GateStatus, list[GateEvaluation]]:
        """Evaluate all gates non-compensatorily: any FAIL makes overall status FAIL."""
        evaluations: list[GateEvaluation] = []
        overall = GateStatus.PASS

        for gate in gates:
            ev = gate.evaluate()
            evaluations.append(ev)
            if ev.status == GateStatus.FAIL:
                overall = GateStatus.FAIL

        self.append_event(
            "GATE_BATCH_EVALUATED",
            {
                "overall_status": overall.value,
                "evaluations": [
                    {
                        "gate_id": e.gate_id,
                        "metric_id": e.metric_id,
                        "provenance": e.provenance.value,
                        "status": e.status.value,
                        "detail": e.detail,
                    }
                    for e in evaluations
                ],
            },
        )
        return overall, evaluations

    def verify_chain(self) -> bool:
        """Replay the chain and report whether every record is intact."""
        expected_prev = "GENESIS"
        for idx, rec in enumerate(self._records):
            if rec.step_index != idx or rec.prev_hash != expected_prev:
                self._last_tampered_index = idx
                return False
            recomputed = compute_record_hash(rec.step_index, rec.event_type, rec.payload, rec.prev_hash)
            if recomputed != rec.record_hash:
                self._last_tampered_index = idx
                return False
            expected_prev = rec.record_hash
        self._last_tampered_index = None
        return True

    @property
    def tampered_index(self) -> int | None:
        """Index of the first record that fails replay, or None when the chain is valid."""
        return self._last_tampered_index

    def verify_chain_at_index(self) -> int | None:
        """Replay the chain and return the first tampered index, or None if valid."""
        if self.verify_chain():
            return None
        return self._last_tampered_index

    def to_json(self) -> str:
        """Export the ledger as canonical JSON."""
        export = {
            "head_hash": self.head_hash,
            "records": [
                {
                    "step_index": record.step_index,
                    "event_type": record.event_type,
                    "payload": record.payload,
                    "prev_hash": record.prev_hash,
                    "record_hash": record.record_hash,
                }
                for record in self._records
            ],
        }
        return canonical_json(export)
