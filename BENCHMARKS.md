# Residual & Capacity Benchmark Summary

- **Iterations:** `1000` | **Tau Latency Ceiling:** `50.0 us` | **Queue Cap:** `128`

| Metric | Clean / Baseline | Fault-Injected / Bound Violated | Delta / Trigger |
|---|---:|---:|---:|
| **Verification p50** | `1.4 us` | `1.4 us` | `0.0 us` |
| **Verification p99** | `4.3 us` | `4.6 us` | - |
| **Tau Breaches** | - | `0 / 2000` | `>50.0 us` |
| **Queue Capacity Cliff** | cap `128` | `747 / 1000` dropped | first drop at event `#147` |
| **Residual Fraction** | `0.0000` (guard active) | `0.747` (guard bypassed) | overflow |
