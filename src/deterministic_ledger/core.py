from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Any


class Provenance(str, Enum):
    """Explicit epistemic status of a numeric claim."""

    VERIFIED = "VERIFIED"
    ASSUMED = "ASSUMED"


class GateStatus(str, Enum):
    """Outcome of a non-compensatory verification check."""

    PASS = "PASS"
    FAIL = "FAIL"


def require_finite_number(value: Any, name: str) -> float:
    """Reject booleans, NaNs, infinities, and non-numeric values fail-closed."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite real number (got {type(value).__name__})")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be finite (got {number})")
    return number


def require_positive_number(value: Any, name: str) -> float:
    """Reject non-positive or non-finite values fail-closed."""
    number = require_finite_number(value, name)
    if number <= 0.0:
        raise ValueError(f"{name} must be > 0 (got {number})")
    return number


def require_non_negative_number(value: Any, name: str) -> float:
    """Reject negative or non-finite values fail-closed."""
    number = require_finite_number(value, name)
    if number < 0.0:
        raise ValueError(f"{name} must be >= 0 (got {number})")
    return number


@dataclass(frozen=True)
class Claim:
    """A single numeric measurement or assumption with explicit provenance."""

    metric_id: str
    value: float
    unit: str
    provenance: Provenance
    source: str
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.metric_id or not self.metric_id.strip():
            raise ValueError("metric_id must be a non-empty string")
        if not self.unit or not self.unit.strip():
            raise ValueError("unit must be a non-empty string")
        if not self.source or not self.source.strip():
            raise ValueError("source must be a non-empty string")
        if not isinstance(self.provenance, Provenance):
            raise ValueError(f"provenance must be Provenance enum (got {self.provenance!r})")
        clean_val = require_finite_number(self.value, "value")
        object.__setattr__(self, "value", clean_val)


@dataclass(frozen=True)
class EnvelopeGate:
    """Bounds check for a claim: optional inclusive min_value and max_value."""

    gate_id: str
    claim: Claim
    min_value: float | None = None
    max_value: float | None = None

    def __post_init__(self) -> None:
        if not self.gate_id or not self.gate_id.strip():
            raise ValueError("gate_id must be a non-empty string")
        if self.min_value is None and self.max_value is None:
            raise ValueError("EnvelopeGate requires at least min_value or max_value")
        min_clean = require_finite_number(self.min_value, "min_value") if self.min_value is not None else None
        max_clean = require_finite_number(self.max_value, "max_value") if self.max_value is not None else None
        if min_clean is not None and max_clean is not None and min_clean > max_clean:
            raise ValueError(f"min_value ({min_clean}) cannot exceed max_value ({max_clean})")
        object.__setattr__(self, "min_value", min_clean)
        object.__setattr__(self, "max_value", max_clean)

    def evaluate(self) -> GateEvaluation:
        val = self.claim.value
        reasons: list[str] = []

        if self.min_value is not None and val < self.min_value:
            reasons.append(f"{val} < min_value ({self.min_value})")
        if self.max_value is not None and val > self.max_value:
            reasons.append(f"{val} > max_value ({self.max_value})")

        status = GateStatus.FAIL if reasons else GateStatus.PASS
        reason_str = "within bounds" if not reasons else "; ".join(reasons)
        return GateEvaluation(
            gate_id=self.gate_id,
            metric_id=self.claim.metric_id,
            provenance=self.claim.provenance,
            status=status,
            detail=f"{reason_str} [{self.claim.unit}]",
        )


@dataclass(frozen=True)
class GateEvaluation:
    """Result of evaluating a single EnvelopeGate."""

    gate_id: str
    metric_id: str
    provenance: Provenance
    status: GateStatus
    detail: str


@dataclass(frozen=True)
class AuditRecord:
    """Deterministic, tamper-evident step record."""

    step_index: int
    event_type: str
    payload: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = "GENESIS"
    record_hash: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.step_index, bool) or not isinstance(self.step_index, int) or self.step_index < 0:
            raise ValueError("step_index must be a non-negative integer")
        if not self.event_type or not self.event_type.strip():
            raise ValueError("event_type must be a non-empty string")
