from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ghost_ledger.ledger import (  # noqa: E402
    VerificationLedger,
    evaluate_conservation_residual,
)


def main() -> int:
    ledger = VerificationLedger()
    ledger.append_event("BOOT", {"mode": "nominal", "mass_kg": 10.0})
    ledger.append_event("VALVE_CHECK", {"mass_kg": 10.0, "seq": 1})

    # Inject a conservation violation without mutating prior chain links
    cons = evaluate_conservation_residual("mass_balance", 10.0, 99.0, 0.001)
    ledger.append_event(
        "CONSERVATION_TRIP",
        {
            "check_id": cons.check_id,
            "residual": cons.residual,
            "tolerance": cons.tolerance,
            "passed": cons.passed,
        },
    )

    exported = ledger.to_json()
    replayed = VerificationLedger.from_json(exported)

    # Simulate post-export tampering on record 0
    tampered_obj = json.loads(exported)
    tampered_obj["records"][0]["payload"]["mass_kg"] = 999.0
    tamper_caught = False
    try:
        VerificationLedger.from_json(json.dumps(tampered_obj))
    except ValueError:
        tamper_caught = True

    out_path = ROOT / "examples" / "fault_replay_report.json"
    report = {
        "chain_verified_on_replay": replayed.verify_chain(),
        "record_count": len(replayed.records),
        "conservation_passed": cons.passed,
        "tamper_caught_fail_closed": tamper_caught,
        "head_hash": replayed.head_hash,
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report))
    return 0 if (replayed.verify_chain() and not cons.passed and tamper_caught) else 1


if __name__ == "__main__":
    raise SystemExit(main())
