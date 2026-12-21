from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ghost_ledger.ledger import (  # noqa: E402
    VerificationLedger,
    canonical_json,
    evaluate_conservation_residual,
)


def correlated_agent_vote(agent_name: str, shared_prior_ok: bool) -> str:
    return "PASS" if shared_prior_ok else "FAIL"


def main() -> int:
    expected_payload = {"step": "valve_check", "mass_kg": 10.0}
    poisoned_payload = {"step": "valve_check", "mass_kg": 99.0}
    expected_digest = hashlib.sha256(
        canonical_json(expected_payload).encode("utf-8")
    ).hexdigest()

    # 1. Correlated agents (both share the same blind spot -> fail-open)
    votes = [
        correlated_agent_vote("agent_a", True),
        correlated_agent_vote("agent_b", True),
    ]
    majority_pass = votes.count("PASS") > len(votes) / 2

    # 2. Deterministic ledger + conservation check (fail-closed)
    ledger = VerificationLedger()
    rec = ledger.append_event("VALVE_CHECK", poisoned_payload)
    actual_digest = hashlib.sha256(
        canonical_json(rec.payload).encode("utf-8")
    ).hexdigest()

    digest_ok = actual_digest == expected_digest
    conservation = evaluate_conservation_residual(
        check_id="mass_balance",
        expected_total=expected_payload["mass_kg"],
        actual_total=poisoned_payload["mass_kg"],
        tolerance=0.001,
    )
    chain_ok = ledger.verify_chain()
    gate_pass = chain_ok and digest_ok and conservation.passed

    print("=== Correlated Majority Vote vs. ghost_ledger Gate ===")
    print(f"Majority vote (2/2 PASS) : {'PASS (FAIL-OPEN)' if majority_pass else 'FAIL'}")
    print(
        f"VerificationLedger       : {'PASS' if gate_pass else 'FAIL (FAIL-CLOSED)'} "
        f"(chain_ok={chain_ok}, digest_ok={digest_ok}, "
        f"residual={conservation.residual}, tol={conservation.tolerance}, "
        f"head={ledger.head_hash[:12]}...)"
    )
    print(json.dumps({"head_hash": ledger.head_hash, "records": len(ledger.records)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
