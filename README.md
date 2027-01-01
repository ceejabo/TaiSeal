# TaiSeal

TaiSeal enforces an architectural inversion: a deterministic, out-of-band boundaryâ€”not model competence or self-reported telemetryâ€”governs permission.

Unlike conventional agent frameworks that rely on model self-enforcement or self-reported logs, TaiSeal removes execution authority from the model and routes every state transition through fail-closed gates. Capability stays separate from permission: models propose actions, and non-compensatory checks enforce hard invariants with no score trade-offs.

A zero-dependency Python 3.14 standard-library harness (`pyproject.toml`, `CHANGELOG.md`) shrinks the supply-chain surface for offline audits and air-gapped environments. Accepted transitions append SHA-256 hash-chained receipts, and `examples/offline_verifier` (`verify.py`, `checkpoint.py`, negative tamper fixtures) fails closed on replays, sequence gaps, payload mutations, post-abort continuations, or divergent histories (`ERR_FORKED_HISTORY`, exit `2`).

## Domains
- **AI Agents & MCP:** Tool-call gating blocks silent privilege escalation.
- **Defense / Cyber Assurance:** Out-of-band receipts allow verification without inspecting model internals.
- **Cyber-Physical & Aerospace:** Deterministic fault containment and bounded telemetry replace probabilistic safety assumptions.

## Verification & Benchmarks
- **Attack demo:** `python examples/attack_demo/demo_mcp_escalation.py` shows an MCP-style tool agent try three privilege escalations that a naive check accepts; TaiSeal rejects each with an exact error code and a hash-chained receipt.
- **Unit suite:** 258 `pytest` tests passing (ledger integrity, proposal gating, reflex envelope containment, air-gap isolation, invariants, space telemetry, and fuzz regressions).
- **CI:** Runs `pytest` and the standalone `examples/offline_verifier` checks against valid and tamper/fork fixtures.
- **Durable replay store:** `taiseal.replay_store.FileReplayStore` keeps consumed parent hashes in an append-only file, so a replay is still rejected after a restart. See [docs/REPLAY_STORE.md](docs/REPLAY_STORE.md).
- **Mutation testing:** mutmut results for `hardening_contract`, `pre_gate_freeze`, and `gate_envelope` are in [docs/MUTATION.md](docs/MUTATION.md).
- **Fuzzing & property-based testing:** Hypothesis property tests (`tests_fuzz/`) and a deterministic Python/JS differential fuzzer with minimized corpus are documented in [docs/FUZZING.md](docs/FUZZING.md).
- **Clean-room verifier:** `clean_room/js/verify.mjs` is a zero-dependency JavaScript (Node 18+) verifier built from the spec and fixtures alone; `python clean_room/cross_check.py` confirms it agrees with the Python verifier on all 17 offline fixtures. See [docs/INDEPENDENT_VERIFICATION.md](docs/INDEPENDENT_VERIFICATION.md).
- **Reproducible verification:** `sh scripts/reproduce.sh` (or `scripts/reproduce.ps1` on Windows) runs the test suite, both verifiers, and the cross-check, and prints one summary hash. See the Reproduce section of [docs/INDEPENDENT_VERIFICATION.md](docs/INDEPENDENT_VERIFICATION.md).
- **Performance (proxy):** `1.4 us` clean / `1.5 us` fault-injected p50 (`2.4 us` / `3.4 us` p99) over 1,000 iterations; `0 / 2000` tau breaches (`50.0 us` ceiling); queue cliff at cap `128` (`747 / 1000` dropped, first drop at `#147`; residual fraction `0.0000` guarded vs `0.747` bypassed). See `BENCHMARKS.md` for scope limits and run variance.

Local checkpoints do not confer external finality without an independent witness, and passing internal verification does not substitute for semantic truth or physical safety qualification. See [LIMITATIONS.md](LIMITATIONS.md) for what TaiSeal does not do.