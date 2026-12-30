# Changelog

## v0.1.0 — 2026-12-30
- Zero-dependency Python standard-library verification harness (pytest: 27 passed in 0.10s on Python 3.14.4).
- Renamed examples/orthogonal_gate and workflow to offline_verifier (589bb67, cleaned stray artifact in 7e758d7).
- Offline receipt verifier (erify.py) and local checkpoint fork trap (checkpoint.py, ERR_FORKED_HISTORY exit 2).
- Residual & capacity benchmark (enchmarks/run_residual_bench.py: 1,000 iters, 50.0 µs ceiling, queue cap 128).
- Added pyproject.toml with zero runtime dependencies and pythonpath = ["src"] for pytest.