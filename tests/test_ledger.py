import json
import math
import pytest

from ghost_ledger.ledger import (
    VerificationLedger,
    evaluate_conservation_residual,
)
from ghost_ledger.models import (
    Claim,
    EnvelopeGate,
    GateStatus,
    Provenance,
)


@pytest.mark.parametrize("bad_value", [True, False, float("nan"), float("inf"), float("-inf"), "10", None])
def test_claim_rejects_invalid_numbers_fail_closed(bad_value) -> None:
    with pytest.raises(ValueError):
        Claim(
            metric_id="M-01",
            value=bad_value,  # type: ignore[arg-type]
            unit="kg",
            provenance=Provenance.ASSUMED,
            source="unit-test",
        )


def test_non_compensatory_gate_fails_when_one_metric_fails() -> None:
    ledger = VerificationLedger()

    passing_claim = Claim(
        metric_id="MASS-TOTAL",
        value=6.80,
        unit="kg",
        provenance=Provenance.ASSUMED,
        source="FG-PGES-BoM",
    )
    failing_claim = Claim(
        metric_id="DISCHARGE-TIME",
        value=34.5,
        unit="s",
        provenance=Provenance.ASSUMED,
        source="worst-case-RC",
    )

    gates = [
        EnvelopeGate(gate_id="G-MASS", claim=passing_claim, min_value=0.0, max_value=10.0),
        EnvelopeGate(gate_id="G-TIME", claim=failing_claim, min_value=0.0, max_value=30.0),
    ]

    overall, evaluations = ledger.evaluate_gates(gates)
    assert overall == GateStatus.FAIL
    assert [e.status for e in evaluations] == [GateStatus.PASS, GateStatus.FAIL]
    assert evaluations[0].provenance == Provenance.ASSUMED
    assert ledger.verify_chain() is True


def test_conservation_residual_and_tamper_detection() -> None:
    res = evaluate_conservation_residual(
        check_id="RESIDUAL-CHECK-1",
        expected_total=100.0,
        actual_total=100.25,
        tolerance=0.5,
    )
    assert res.passed is True
    assert math.isclose(res.residual, 0.25)

    ledger = VerificationLedger()
    ledger.append_event("INIT", {"mode": "offline"})
    ledger.append_event("CHECK", {"residual": res.residual, "passed": res.passed})
    assert ledger.verify_chain() is True

    # Mutate a stored record payload and confirm chain verification catches it
    ledger._records[0].payload["mode"] = "tampered"
    assert ledger.verify_chain() is False


def test_to_json_export_and_chain_integrity() -> None:
    ledger = VerificationLedger()
    ledger.append_event("INIT", {"mode": "offline"})
    ledger.append_event("STEP", {"residual": 0.1})

    parsed = json.loads(ledger.to_json())
    assert parsed["record_count"] == 2
    assert parsed["head_hash"] == ledger.head_hash
    assert len(parsed["records"]) == 2
    assert ledger.verify_chain() is True
