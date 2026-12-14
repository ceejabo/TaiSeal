import pytest

from ghost_ledger.adapters.space_telemetry import evaluate_space_telemetry
from ghost_ledger.ledger import VerificationLedger
from ghost_ledger.models import GateStatus, Provenance


def test_space_telemetry_passes_within_bounds_and_conservation() -> None:
    ledger = VerificationLedger()
    report = evaluate_space_telemetry(
        ledger,
        mass_kg=6.80,
        power_w=15.0,
        temp_k=295.0,
        max_mass_kg=7.50,
        max_power_w=15.0,
        min_temp_k=250.0,
        max_temp_k=320.0,
        provenance=Provenance.VERIFIED,
        source="FG-PGES-BUDGET",
        expected_power_w=15.0,
        actual_power_w=15.1,
        power_tolerance_w=0.25,
    )
    assert report.overall_status == GateStatus.PASS
    assert len(report.evaluations) == 3
    assert len(report.conservation_results) == 1
    assert report.conservation_results[0].passed is True
    assert report.chain_valid is True
    assert len(report.head_hash) == 64


def test_space_telemetry_fails_when_gate_or_conservation_exceeded() -> None:
    ledger = VerificationLedger()
    report = evaluate_space_telemetry(
        ledger,
        mass_kg=6.80,
        power_w=16.5,
        temp_k=295.0,
        max_mass_kg=7.50,
        max_power_w=15.0,
        min_temp_k=250.0,
        max_temp_k=320.0,
        expected_power_w=15.0,
        actual_power_w=16.5,
        power_tolerance_w=0.25,
    )
    assert report.overall_status == GateStatus.FAIL
    assert report.conservation_results[0].passed is False
    assert report.chain_valid is True


@pytest.mark.parametrize("bad_val", [True, False, float("nan"), float("inf"), float("-inf"), "15.0", None])
def test_space_telemetry_rejects_invalid_telemetry_fail_closed(bad_val) -> None:
    ledger = VerificationLedger()
    with pytest.raises(ValueError):
        evaluate_space_telemetry(
            ledger,
            mass_kg=bad_val,
            power_w=15.0,
            temp_k=295.0,
            max_mass_kg=7.50,
            max_power_w=15.0,
            min_temp_k=250.0,
            max_temp_k=320.0,
        )
