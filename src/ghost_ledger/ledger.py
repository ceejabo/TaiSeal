from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any, Iterable

from ghost_ledger.models import (
    AuditRecord,
    EnvelopeGate,
    GateEvaluation,
    GateStatus,
    require_finite_number,
    require_non_negative_number,
)

REQUIRED_RECORD_KEYS = frozenset(
    {"step_index", "event_type", "payload", "prev_hash", "record_hash"}
)


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a dictionary deterministically for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_record_hash(
    step_index: int,
    event_type: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    """Compute a deterministic SHA-256 digest chaining this record to prev_hash."""
    body = {
        "step_index": step_index,
        "event_type": event_type,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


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
    if not isinstance(check_id, str) or not check_id.strip():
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


def _parse_audit_record(item: Any) -> AuditRecord:
    """Validate and construct an AuditRecord from a decoded JSON dictionary."""
    if not isinstance(item, dict):
        raise ValueError("Each ledger record must be a JSON object")

    missing_keys = REQUIRED_RECORD_KEYS - set(item.keys())
    if missing_keys:
        raise ValueError(f"Record missing required keys: {sorted(missing_keys)}")

    step_index = item["step_index"]
    if not isinstance(step_index, int) or isinstance(step_index, bool) or step_index < 0:
        raise ValueError("step_index must be a non-negative integer")

    event_type = item["event_type"]
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_type must be a non-empty string")

    payload = item["payload"]
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")

    prev_hash = item["prev_hash"]
    record_hash = item["record_hash"]
    if not isinstance(prev_hash, str) or not isinstance(record_hash, str):
        raise ValueError("prev_hash and record_hash must be strings")

    return AuditRecord(
        step_index=step_index,
        event_type=event_type,
        payload=payload,
        prev_hash=prev_hash,
        record_hash=record_hash,
    )


class VerificationLedger:
    """Non-compensatory gate runner with a tamper-evident SHA-256 chain."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    @property
    def records(self) -> list[AuditRecord]:
        return list(self._records)

    @property
    def head_hash(self) -> str:
        if not self._records:
            return "GENESIS"
        return self._records[-1].record_hash

    def append_event(self, event_type: str, payload: dict[str, Any]) -> AuditRecord:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a dictionary")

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
        return record

    def evaluate_gates(
        self, gates: Iterable[EnvelopeGate]
    ) -> tuple[GateStatus, list[GateEvaluation]]:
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

    def to_json(self, indent: int | None = 2) -> str:
        """Export the ledger records and chain metadata as JSON."""
        data = {
            "record_count": len(self._records),
            "head_hash": self.head_hash,
            "records": [
                {
                    "step_index": r.step_index,
                    "event_type": r.event_type,
                    "payload": r.payload,
                    "prev_hash": r.prev_hash,
                    "record_hash": r.record_hash,
                }
                for r in self._records
            ],
        }
        return json.dumps(data, indent=indent, sort_keys=True, default=str)

    @classmethod
    def from_json(cls, raw_json: str) -> VerificationLedger:
        """Reconstruct a VerificationLedger from JSON and fail closed if invalid or tampered."""
        if not isinstance(raw_json, str) or not raw_json.strip():
            raise ValueError("raw_json must be a non-empty JSON string")

        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON format") from exc

        if (
            not isinstance(data, dict)
            or "records" not in data
            or not isinstance(data["records"], list)
        ):
            raise ValueError("Ledger JSON must contain a 'records' list")

        ledger = cls()
        ledger._records = [_parse_audit_record(item) for item in data["records"]]

        if "record_count" in data and data["record_count"] != len(ledger._records):
            raise ValueError("record_count mismatch in ledger JSON")
        if "head_hash" in data and data["head_hash"] != ledger.head_hash:
            raise ValueError("head_hash mismatch in ledger JSON")
        if not ledger.verify_chain():
            raise ValueError("Ledger chain integrity check failed on replay")

        return ledger

    def verify_chain(self) -> bool:
        """Recompute hashes across the chain to verify integrity."""
        expected_prev = "GENESIS"
        for idx, rec in enumerate(self._records):
            if rec.step_index != idx or rec.prev_hash != expected_prev:
                return False
            recomputed = compute_record_hash(
                rec.step_index, rec.event_type, rec.payload, rec.prev_hash
            )
            if recomputed != rec.record_hash:
                return False
            expected_prev = rec.record_hash
        return True
