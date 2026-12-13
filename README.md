# deterministic-ledger-v1

`deterministic-ledger-v1` is a lightweight, offline verification harness for deterministic state promotion and tamper-evident resource accounting in cyber-physical and AI-assisted systems.

It provides three fail-closed systems-engineering gates:

- **Numeric validation:** Rejects non-finite values, negative constraints, and invalid numeric types before state or resource values enter the ledger.
- **Non-compensatory conservation:** Evaluates each envelope and conservation constraint independently, so strong margin in one parameter cannot compensate for a violation in another.
- **Cryptographic audit trail:** Records accepted and rejected transitions in a sequential SHA-256 hash chain that supports post-hoc replay and tamper detection.

The package does not solve physical models or act as a controller. It verifies that supplied values satisfy explicit, deterministic rules and preserves an auditable decision record.

## Quickstart

```bash
python -m pip install pytest
pytest
python examples/demo_envelope.py
```
