# TaiSeal v0.1 Conformance Specification

## Scope
Zero-dependency, fail-closed verification contract for decoupled proposal/authority systems.

## Required Invariants
1. **Three-State Gating**: Every proposal resolves deterministically to NOMINAL_BOUNDED, HOLD_CONTAINED, or REJECT.
2. **Hash-Chained Receipts**: Append-only SHA-256 receipt chain; any mutation or reorder invalidates downstream verification.
3. **Fork & Sequence Detection**: Pinned checkpoints must reject divergent continuations (ERR_FORKED_HISTORY) and non-monotonic sequence numbers.
4. **Residual & Envelope Bounds**: Non-compensatory envelope checks must fail closed on missing, malformed, or out-of-bounds inputs.
5. **Fail-Closed Hook Contract**: Malformed JSON, non-object payloads, traversal-normalized protected paths, and hook-bypass flags exit non-zero (2).

## Minimum Conformance Fixtures
- Valid bounded run + checkpoint continuation (pass)
- Receipt payload tamper (fail)
- Forked continuation against pinned checkpoint (fail)
- Sequence gap / replay (fail)
- Post-abort continuation attempt (fail)