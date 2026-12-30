# TaiSeal Repository Rules
- Zero runtime dependencies: Python 3.14 standard library only (no third-party imports in src/ or examples/offline_verifier/).
- Do not modify gate invariants, examples/offline_verifier/verify.py, checkpoint.py, or pyproject.toml without explicit human review.
- Every change must pass python -m pytest -q (27+ tests) and examples/offline_verifier fixture verification.