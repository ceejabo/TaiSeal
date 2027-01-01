# TaiSeal Threat Model (v0.3.0)

## In scope
- Receipt tampering, reordering, sequence gaps, replays, post-abort continuation, forked history
- Post-freeze mutation of claims
- Non-canonical ingestion (BOM, duplicate keys, non-finite values, mutable buffers)
- Binding mismatches across claim / parents / sidecars
- Stale observations when TTL is supplied
- AST path traversal, forbidden imports/calls, and node-delta ceiling violations

## Explicit non-goals
- Hostile in-process C-extension / FFI pointer aliasing (requires OS/process/MMU isolation)
- Local checkpoints conferring external finality without an independent witness
- Semantic correctness of policy or physical safety of admitted actions
- Measurement of residual mutual information or physical coupling
- The os_isolated flag is a claim, not an enforcement mechanism

## Verification
All in-scope rejects are covered by pytest and the offline verifier negative fixtures.

## Coverage
- TTL quarantine: `tests/test_ttl_quarantine.py` (stale observation and missing timestamp)
- AST node-delta ceiling: `tests/test_ast_node_delta.py`
