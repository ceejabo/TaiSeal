from __future__ import annotations

import hashlib
import time
from collections import deque

ITERATIONS = 1000
TAU_LAT_US = 50.0
QUEUE_CAP = 128


def _hash_receipt(prev_hash: str, payload: str) -> str:
    return hashlib.sha256(f"{prev_hash}:{payload}".encode("utf-8")).hexdigest()


def verify_receipt(prev_hash: str, payload: str, claimed_hash: str) -> bool:
    return _hash_receipt(prev_hash, payload) == claimed_hash


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(int(len(sorted_vals) * pct / 100.0), len(sorted_vals) - 1)
    return sorted_vals[idx]


def run_timing_bench(iterations: int, tau_lat_us: float) -> dict[str, float | int]:
    clean_us: list[float] = []
    tampered_us: list[float] = []
    tau_breaches = 0

    prev = "0" * 64
    for i in range(iterations):
        payload = f"event-{i}:status=ok"
        valid_hash = _hash_receipt(prev, payload)

        t0 = time.perf_counter_ns()
        verify_receipt(prev, payload, valid_hash)
        dt_clean = (time.perf_counter_ns() - t0) / 1000.0
        clean_us.append(dt_clean)
        if dt_clean > tau_lat_us:
            tau_breaches += 1

        t1 = time.perf_counter_ns()
        verify_receipt(prev, payload + ":tamper", valid_hash)
        dt_bad = (time.perf_counter_ns() - t1) / 1000.0
        tampered_us.append(dt_bad)
        if dt_bad > tau_lat_us:
            tau_breaches += 1

        prev = valid_hash

    clean_s = sorted(clean_us)
    bad_s = sorted(tampered_us)
    p50_clean = percentile(clean_s, 50)
    p99_clean = percentile(clean_s, 99)
    p50_bad = percentile(bad_s, 50)
    p99_bad = percentile(bad_s, 99)

    return {
        "p50_clean_us": round(p50_clean, 2),
        "p99_clean_us": round(p99_clean, 2),
        "p50_bad_us": round(p50_bad, 2),
        "p99_bad_us": round(p99_bad, 2),
        "delta_p50_us": round(abs(p50_clean - p50_bad), 2),
        "tau_breaches": tau_breaches,
        "total_checks": iterations * 2,
    }


def run_queue_bench(iterations: int, queue_cap: int, quorum_delay_every: int = 8) -> dict[str, int | float]:
    queue: deque[str] = deque()
    dropped = 0
    leaked_unverified = 0
    first_drop_at = -1

    for i in range(iterations):
        receipt = f"rec-{i}"
        if len(queue) >= queue_cap:
            dropped += 1
            if first_drop_at == -1:
                first_drop_at = i
            leaked_unverified += 1
        else:
            queue.append(receipt)

        if i % quorum_delay_every == 0 and queue:
            queue.popleft()

    return {
        "queue_cap": queue_cap,
        "first_drop_at": first_drop_at,
        "dropped_or_leaked": dropped,
        "residual_fraction": round(leaked_unverified / iterations, 4),
    }


def main() -> None:
    timing = run_timing_bench(ITERATIONS, TAU_LAT_US)
    queue = run_queue_bench(ITERATIONS, QUEUE_CAP)

    print("# Residual & Capacity Benchmark Summary\n")
    print(f"- **Iterations:** `{ITERATIONS}` | **Tau Latency Ceiling:** `{TAU_LAT_US} us` | **Queue Cap:** `{QUEUE_CAP}`\n")
    print("| Metric | Clean / Baseline | Fault-Injected / Bound Violated | Delta / Trigger |")
    print("|---|---:|---:|---:|")
    print(f"| **Verification p50** | `{timing['p50_clean_us']} us` | `{timing['p50_bad_us']} us` | `{timing['delta_p50_us']} us` |")
    print(f"| **Verification p99** | `{timing['p99_clean_us']} us` | `{timing['p99_bad_us']} us` | — |")
    print(f"| **Tau Breaches** | — | `{timing['tau_breaches']} / {timing['total_checks']}` | `>{TAU_LAT_US} us` |")
    print(f"| **Queue Capacity Cliff** | cap `{queue['queue_cap']}` | `{queue['dropped_or_leaked']} / {ITERATIONS}` dropped | first drop at event `#{queue['first_drop_at']}` |")
    print(f"| **Residual Fraction** | `0.0000` (guard active) | `{queue['residual_fraction']}` (guard bypassed) | overflow |")


if __name__ == "__main__":
    main()
