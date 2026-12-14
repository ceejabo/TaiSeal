from __future__ import annotations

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


def test_non_compensatory_gate_failure() -> None:
    ledger = VerificationLedger()
    good_claim = Claim(
        metric_id="MASS",
        value=5.0,
        unit="kg",
        provenance=Provenance.MEASURED,
        source="scale-1",
    )
    bad_claim = Claim(
        metric_id="TAU",
        value=35.0,
        unit="s",
        provenance=Provenance.ASSUMED,
        source="rc-model",
    )
    gates = [
        EnvelopeGate(gate_id="G1", claim=good_claim, min_value=0.0, max_value=10.0),
        EnvelopeGate(gate_id="G2", claim=bad_claim, min_value=0.0, max_value=30.0),
    ]
    overall, evaluations = ledger.evaluate_gates(gates)
    assert overall == GateStatus.FAIL
    assert [e.status for e in evaluations] == [GateStatus.PASS, GateStatus.FAIL]
    assert ledger.verify_chain() is True


def test_conservation_residual_check() -> None:
    res = evaluate_conservation_residual(
        check_id="MASS-BAL",
        expected_total=100.0,
        actual_total=99.8,
        tolerance=0.5,
    )
    assert res.passed is True
    assert math.isclose(res.residual, 0.2, rel_tol=1e-9)


def test_fail_closed_invalid_numeric_inputs() -> None:
    with pytest.raises(ValueError):
        Claim(
            metric_id="BAD",
            value=float("nan"),
            unit="kg",
            provenance=Provenance.ASSUMED,
            source="test",
        )
    with pytest.raises(ValueError):
        evaluate_conservation_residual("BAD-TOL", 10.0, 10.0, -0.1)


def test_tamper_detection_on_chain() -> None:
    ledger = VerificationLedger()
    ledger.append_event("INIT", {"state": "nominal"})
    ledger.append_event("STEP", {"value": 42})
    assert ledger.verify_chain() is True

    ledger._records[1].payload["value"] = 999
    assert ledger.verify_chain() is False


def test_to_json_export_and_chain_integrity() -> None:
    ledger = VerificationLedger()
    ledger.append_event("BOOT", {"mode": "safe"})
    raw_json = ledger.to_json()
    parsed = json.loads(raw_json)
    assert parsed["record_count"] == 1
    assert parsed["head_hash"] == ledger.head_hash
    assert ledger.verify_chain() is True


def test_from_json_roundtrip_and_tamper_rejection() -> None:
    ledger = VerificationLedger()
    ledger.append_event("BOOT", {"mode": "safe"})
    ledger.append_event("CHECK", {"residual": 0.05, "passed": True})

    exported = ledger.to_json()
    replayed = VerificationLedger.from_json(exported)
    assert replayed.verify_chain() is True
    assert len(replayed.records) == 2
    assert replayed.head_hash == ledger.head_hash

    tampered_data = json.loads(exported)
    tampered_data["records"][1]["payload"]["passed"] = False
    with pytest.raises(ValueError):
        VerificationLedger.from_json(json.dumps(tampered_data))
