from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ghost_ledger.ledger import (  # noqa: E402
    VerificationLedger,
    evaluate_conservation_residual,
)
from ghost_ledger.models import (  # noqa: E402
    Claim,
    EnvelopeGate,
    Provenance,
)


def main() -> None:
    ledger = VerificationLedger()

    mass_claim = Claim(
        metric_id="SYS-MASS",
        value=6.80,
        unit="kg",
        provenance=Provenance.ASSUMED,
        source="synthetic-baseline-v1",
        notes="Sample mass claim for offline demonstration",
    )
    discharge_claim = Claim(
        metric_id="DISCHARGE-TAU",
        value=32.4,
        unit="s",
        provenance=Provenance.ASSUMED,
        source="synthetic-rc-model",
        notes="Exceeds 30.0 s ceiling to demonstrate non-compensatory failure",
    )

    gates = [
        EnvelopeGate(gate_id="GATE-MASS", claim=mass_claim, min_value=0.0, max_value=10.0),
        EnvelopeGate(gate_id="GATE-TAU", claim=discharge_claim, min_value=0.0, max_value=30.0),
    ]

    overall, evaluations = ledger.evaluate_gates(gates)
    print(f"Overall Batch Status: {overall.value}")
    for ev in evaluations:
        print(f"  - {ev.gate_id} [{ev.provenance.value}]: {ev.status.value} ({ev.detail})")

    conservation = evaluate_conservation_residual(
        check_id="ENERGY-BALANCE-DEMO",
        expected_total=15.0,
        actual_total=14.85,
        tolerance=0.25,
    )
    ledger.append_event(
        "CONSERVATION_CHECK",
        {
            "check_id": conservation.check_id,
            "residual": conservation.residual,
            "tolerance": conservation.tolerance,
            "passed": conservation.passed,
        },
    )
    print(
        f"Conservation {conservation.check_id}: "
        f"passed={conservation.passed}, residual={conservation.residual} <= {conservation.tolerance}"
    )

    chain_ok = ledger.verify_chain()
    print(f"Audit Chain Valid: {chain_ok} (records={len(ledger.records)}, head={ledger.head_hash[:16]}...)")
    print(ledger.to_json())


if __name__ == "__main__":
    main()
