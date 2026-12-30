# TaiSeal

TaiSeal enforces an architectural inversion: a deterministic, out-of-band boundary—not model competence or self-reported telemetry—governs permission.

Unlike conventional agent frameworks that rely on model self-enforcement and self-reported logs, TaiSeal removes execution authority from the model and routes every action through deterministic, fail-closed boundaries.

TaiSeal decouples capability from permission: unlike systems that equate high accuracy with authority, models only propose actions and non-compensatory gates enforce hard constraints without score trade-offs.

A zero-dependency Python 3.14 stdlib verifier shrinks the attack surface for offline audits and runs inline at 1.4 µs p50, enabling per-transition verification instead of post-hoc sampling.

SHA-256 hash-chained ledgers, an offline JSONL receipt verifier, and negative tamper fixtures replace trust with cryptographically verifiable receipts that fail closed on any single-bit mutation or fork.

The core invariant—enforcing hard interface bounds on unverified upstream inputs—maps directly across three domains:
- **AI Agents & MCP:** Tool-call gating blocks silent privilege escalation.
- **Defense / Cyber Assurance:** Out-of-band receipts let auditors verify execution without inspecting model internals.
- **Cyber-Physical & Aerospace:** Deterministic fault containment and bounded real-time telemetry replace probabilistic safety assumptions.

TaiSeal passes 27 zero-dependency pytest tests across ledger integrity, proposal gating, reflex envelope containment, air-gap isolation, invariant suites, and space telemetry.

CI separately runs the standalone verifier against valid JSONL receipts and tamper/fork fixtures to verify fail-closed detection.

- **Performance (proxy)**: `1.4 us` p50 (`1.5 us` fault-injected), `2.4 us` p99 (`3.4 us` fault-injected) over 1,000 iterations; `0 / 2000` tau breaches (`50.0 us` ceiling); queue cliff at cap `128` (`747 / 1000` dropped, first drop at `#147`; residual fraction `0.0000` guarded vs `0.747` bypassed). See `BENCHMARKS.md` for scope limits.
