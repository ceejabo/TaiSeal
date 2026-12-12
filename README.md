# deterministic-ledger-v1

A lightweight, offline Python verification kernel for tracking claim provenance (`VERIFIED` vs. `ASSUMED`), evaluating non-compensatory safety/envelope gates, checking conservation residuals, and recording tamper-evident hash chains.

## Scope & Non-Goals

- **What it does:** Validates numeric inputs fail-closed, enforces explicit pass/fail thresholds without score averaging, checks conservation residuals, and generates SHA-256 hash-chained audit logs.
- **What it does not do:** It is not a physics solver, flight controller, or certification authority. Passing a software gate only confirms the supplied numbers satisfied the stated rule.

## Quickstart

```bash
python -m pip install pytest
pytest
python examples/demo_envelope.py
```
