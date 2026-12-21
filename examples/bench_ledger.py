from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ghost_ledger.ledger import (  # noqa: E402
    VerificationLedger,
    canonical_json,
    compute_record_hash,
    evaluate_conservation_residual,
)


def pct(samples: list[float], p: float) -> float:
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, int(len(ordered) * p))
    return ordered[idx] * 1000.0


def main() -> int:
    payload = {"step": "valve_check", "mass_kg": 10.0, "seq": 1}
    canon_times, hash_times, cons_times = [], [], []

    for i in range(500):
        t0 = time.perf_counter()
        raw = canonical_json(payload)
        canon_times.append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        compute_record_hash(i, "VALVE_CHECK", payload, "GENESIS")
        hash_times.append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        evaluate_conservation_residual("mass", 10.0, 10.0, 0.001)
        cons_times.append(time.perf_counter() - t0)

    ledger = VerificationLedger()
    for i in range(200):
        ledger.append_event("VALVE_CHECK", {**payload, "seq": i})

    chain_times = []
    for _ in range(100):
        t0 = time.perf_counter()
        assert ledger.verify_chain()
        chain_times.append(time.perf_counter() - t0)

    for name, samples in [
        ("canonical_json", canon_times),
        ("compute_record_hash", hash_times),
        ("conservation_check", cons_times),
        ("verify_chain(200)", chain_times),
    ]:
        print(
            f"{name:20s} p50={pct(samples, 0.50):.4f}ms "
            f"p95={pct(samples, 0.95):.4f}ms "
            f"p99={pct(samples, 0.99):.4f}ms "
            f"mean={statistics.mean(samples)*1000.0:.4f}ms"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
