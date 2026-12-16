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


def test_claim_provenance_and_envelope_boundaries() -> None:
    measured_claim = Claim(
        metric_id="BUS-VOLT",
        value=28.0,
        unit="V",
        provenance=Provenance.VERIFIED,
        source="telemetry-bus-1",
    )
    gate = EnvelopeGate(gate_id="GATE-VOLT", claim=measured_claim, min_value=24.0, max_value=32.0)
    ev = gate.evaluate()
    assert ev.status == GateStatus.PASS
    assert ev.provenance == Provenance.VERIFIED

    out_of_bounds_claim = Claim(
        metric_id="TEMP-C",
        value=105.0,
        unit="C",
        provenance=Provenance.ASSUMED,
        source="thermal-model",
    )
    high_gate = EnvelopeGate(gate_id="GATE-TEMP", claim=out_of_bounds_claim, min_value=-40.0, max_value=85.0)
    assert high_gate.evaluate().status == GateStatus.FAIL


def test_non_compensatory_gate_failure() -> None:
    ledger = VerificationLedger()
    good_claim = Claim(
        metric_id="MASS",
        value=5.0,
        unit="kg",
        provenance=Provenance.VERIFIED,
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

    fail_res = evaluate_conservation_residual(
        check_id="ENERGY-BAL",
        expected_total=100.0,
        actual_total=95.0,
        tolerance=1.0,
    )
    assert fail_res.passed is False


def test_fail_closed_invalid_numeric_and_ledger_inputs() -> None:
    for bad_val in (float("nan"), float("inf"), float("-inf"), True):
        with pytest.raises(ValueError):
            Claim(
                metric_id="BAD-NUM",
                value=bad_val,  # type: ignore[arg-type]
                unit="kg",
                provenance=Provenance.ASSUMED,
                source="test",
            )

    with pytest.raises(ValueError):
        evaluate_conservation_residual("BAD-TOL", 10.0, 10.0, -0.1)

    ledger = VerificationLedger()
    with pytest.raises(ValueError):
        ledger.append_event("", {"ok": True})


def test_tamper_detection_on_chain() -> None:
    ledger = VerificationLedger()
    ledger.append_event("INIT", {"state": "nominal"})
    ledger.append_event("STEP", {"value": 42})
    assert ledger.verify_chain() is True

    ledger._records[1].payload["value"] = 999
    assert ledger.verify_chain() is False


def test_to_json_and_from_json_roundtrip_and_failures() -> None:
    ledger = VerificationLedger()
    ledger.append_event("BOOT", {"mode": "safe"})
    ledger.append_event("CHECK", {"residual": 0.05, "passed": True})

    exported = ledger.to_json()
    parsed = json.loads(exported)
    assert parsed["record_count"] == 2
    assert parsed["head_hash"] == ledger.head_hash

    replayed = VerificationLedger.from_json(exported)
    assert replayed.verify_chain() is True
    assert len(replayed.records) == 2
    assert replayed.head_hash == ledger.head_hash

    # Tampered payload must fail closed on replay
    tampered_data = json.loads(exported)
    tampered_data["records"][1]["payload"]["passed"] = False
    with pytest.raises(ValueError):
        VerificationLedger.from_json(json.dumps(tampered_data))

    # Malformed JSON or empty string must fail closed
    for bad_raw in ("", "   ", "{not-json", json.dumps({"records": "not-a-list"})):
        with pytest.raises(ValueError):
            VerificationLedger.from_json(bad_raw)


def test_mutually_referential_payload_cycles_in_ledger_chain() -> None:
    ledger = VerificationLedger()
    ledger.append_event("INIT", {"state": "nominal"})

    dict_a: dict[str, object] = {"node": "cycle_a"}
    dict_b: dict[str, object] = {"node": "cycle_b", "parent": dict_a}
    dict_a["child"] = dict_b

    with pytest.raises(ValueError, match="Circular reference"):
        ledger.append_event("MUTUAL_DICT_CYCLE", {"cycle": dict_a})

    list_a: list[object] = ["cycle_list_a"]
    list_b: list[object] = ["cycle_list_b", list_a]
    list_a.append(list_b)

    with pytest.raises(ValueError, match="Circular reference"):
        ledger.append_event("MUTUAL_LIST_CYCLE", {"cycle": list_a})

    assert ledger.verify_chain() is True


def test_deeply_nested_mixed_invalid_payload_values_in_chain() -> None:
    ledger = VerificationLedger()
    ledger.append_event("INIT", {"state": "nominal"})

    nested_bad: dict[str, object] = {
        "level_1": [
            {"valid_flag": True, "unserializable_set": {"item"}},
            [None, {"deeper": [float("nan"), float("inf"), object()]}],
        ]
    }
    ledger.append_event("NESTED_INVALID", nested_bad)

    assert ledger.verify_chain() is True
    assert isinstance(ledger.to_json(), str)
