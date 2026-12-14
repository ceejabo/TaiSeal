"""Space telemetry adapter for deterministic-ledger-v1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ghost_ledger.ledger import ConservationResult, VerificationLedger, evaluate_conservation_residual
from ghost_ledger.models import Claim, EnvelopeGate, GateEvaluation, GateStatus, Provenance


@dataclass(frozen=True)
class SpaceTelemetryReport:
    """Result of evaluating space telemetry through VerificationLedger."""

    overall_status: GateStatus
    evaluations: list[GateEvaluation]
    conservation_results: list[ConservationResult]
    chain_valid: bool
    head_hash: str


def evaluate_space_telemetry(
    ledger: VerificationLedger,
    *,
    mass_kg: Any,
    power_w: Any,
    temp_k: Any,
    max_mass_kg: float,
    max_power_w: float,
    min_temp_k: float,
    max_temp_k: float,
    provenance: Provenance = Provenance.VERIFIED,
    source: str = "space_telemetry",
    expected_power_w: Any | None = None,
    actual_power_w: Any | None = None,
    power_tolerance_w: float = 0.0,
) -> SpaceTelemetryReport:
    """Validate space telemetry fail-closed and record results on ledger."""
    claims = [
        Claim(metric_id="mass_kg", value=mass_kg, unit="kg", provenance=provenance, source=source),
        Claim(metric_id="power_w", value=power_w, unit="W", provenance=provenance, source=source),
        Claim(metric_id="temp_k", value=temp_k, unit="K", provenance=provenance, source=source),
    ]
    gates = [
        EnvelopeGate(gate_id="GATE-MASS", claim=claims[0], max_value=max_mass_kg),
        EnvelopeGate(gate_id="GATE-POWER", claim=claims[1], max_value=max_power_w),
        EnvelopeGate(gate_id="GATE-TEMP", claim=claims[2], min_value=min_temp_k, max_value=max_temp_k),
    ]

    overall, evaluations = ledger.evaluate_gates(gates)
    conservation_results: list[ConservationResult] = []

    if expected_power_w is not None or actual_power_w is not None:
        if expected_power_w is None or actual_power_w is None:
            raise ValueError("expected_power_w and actual_power_w must both be provided")
        res = evaluate_conservation_residual(
            check_id="CONS-POWER",
            expected_total=expected_power_w,
            actual_total=actual_power_w,
            tolerance=power_tolerance_w,
        )
        conservation_results.append(res)
        ledger.append_event(
            "CONSERVATION_CHECK_EVALUATED",
            {
                "check_id": res.check_id,
                "residual": res.residual,
                "tolerance": res.tolerance,
                "passed": res.passed,
            },
        )
        if not res.passed:
            overall = GateStatus.FAIL

    return SpaceTelemetryReport(
        overall_status=overall,
        evaluations=evaluations,
        conservation_results=conservation_results,
        chain_valid=ledger.verify_chain(),
        head_hash=ledger.head_hash,
    )
