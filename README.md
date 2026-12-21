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

## Benchmarks

Baseline microbenchmarks on Windows (Python 3.14.4, zero external dependencies):

```powershell
$env:PYTHONPATH="src"; python .\examples\bench_ledger.py
@'

## Benchmarks

Baseline microbenchmarks on Windows (Python 3.14.4, zero external dependencies):

~~~powershell
$env:PYTHONPATH="src"; python .\examples\bench_ledger.py
~~~

| Operation | p50 | p95 | p99 | Mean |
|---|---:|---:|---:|---:|
| `canonical_json` | 0.0056 ms | 0.0062 ms | 0.0095 ms | 0.0059 ms |
| `compute_record_hash` | 0.0100 ms | 0.0112 ms | 0.0200 ms | 0.0105 ms |
| `conservation_check` | 0.0034 ms | 0.0037 ms | 0.0084 ms | 0.0036 ms |
| `verify_chain(200)` | 1.7803 ms | 2.6090 ms | 2.7291 ms | 1.8331 ms |
