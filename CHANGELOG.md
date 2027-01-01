# Changelog

All notable changes to TaiSeal. Test counts are from the README at each release.

## v0.4.0 - 2027-01-01
- Breaking: `GateEnvelope.verify` now requires the keyword-only `seen_receipt_hashes` set. Leaving it out raises `TypeError`, and a non-set raises `ERR_REPLAY_GUARD_REQUIRED`. Each parent receipt can be extended once; reuse raises `ERR_STALE_RECEIPT_REPLAY` (#31).
- Added: `FileReplayStore`, an append-only, fsync-backed replay store that survives restarts and fails closed on corrupt or torn files with `ERR_REPLAY_STORE_CORRUPT` (#28).
- Fixed: the offline `checkpoint.py` verifier now recomputes receipt hashes (`ERR_HASH_MISMATCH`), accepts full logs, and reports deep forks as `ERR_FORKED_HISTORY` and logs ending before the anchor as `ERR_TRUNCATED_LOG` (#28).
- Fixed: `ast_bounds` now rejects aliasing of forbidden names through any binding form, lookups through `globals`, `locals`, `vars` and the builtins namespace, and protected paths written in a different letter case (#34).
- Added: adversarial suite with one attack test per `ERR_*` code, plus a guard that fails CI when a new code has no attack test (#26).
- Added: mutation testing with mutmut (dev-only) for the three core gate modules; 455 of 494 mutants killed and 39 justified as equivalent in `docs/MUTATION.md` (#27).
- Added: clean-room JavaScript verifier and a CI cross-check against the Python verifiers on all 17 fixtures, plus Conformance Spec v1 (#29, external review still pending).
- Added: MCP privilege-escalation attack-to-rejection demo (#25) and `LIMITATIONS.md` (#30).
- 244 tests.

## v0.3.1 - 2027-01-01
- Fixed: `pre_decode_canonical_gate` now canonicalizes with `ensure_ascii=True`, matching `canonical_utf8_bytes` and the other hashing paths, so the gate no longer rejects the encoder's own output for non-ASCII payloads with `ERR_CANONICAL_MISMATCH`. Existing hashes are unchanged (#22).
- Added: fail-closed `independent_witness` stub; every receipt head is rejected until a signature scheme is chosen (#23).
- Added: `docs/THREAT_MODEL.md` and tests for TTL quarantine and AST node-delta rejection.
- CI: offline verifier now requires exit code 1 for tamper fixtures instead of any nonzero code.
- 99 tests.

## v0.3.0 - 2026-12-30
- Boundary attestation enforces exact bytes, the pre-decode gate, and TTL quarantine (#21). 92 tests.

## v0.2.9 - 2026-12-30
- Hardening contract: strict bytes, pre-decode canonical gate, and TTL quarantine (#20). 91 tests.

## v0.2.8 - 2026-12-30
- Boundary attestation with `BOUNDARY_UNCLOSED` and `ERR_CANONICAL_MISMATCH` checks (#19). 88 tests.

## v0.2.7 - 2026-12-30
- Canonical digest invariance and NaN rejection fixture (#18). 85 tests.

## v0.2.6 - 2026-12-30
- Reject buffer and ctypes objects at ingestion (#17). 84 tests.

## v0.2.5 - 2026-12-30
- Atomic gate envelope verification and replay guard (#16). 83 tests.

## v0.2.4 - 2026-12-30
- Sidecar policy digest binding to `FrozenClaim` (#15). 78 tests.

## v0.2.3 - 2026-12-30
- Ordered multi-parent hash binding to `FrozenClaim` (#14). 74 tests.

## v0.2.2 - 2026-12-30
- Canonical pre-gate claim freeze and `ERR_POST_FREEZE_MUTATE` (#13). 70 tests.

## v0.2.1 - 2026-12-30
- AST bounds: track `AnnAssign` and `ImportFrom` aliases (#12). 60 tests.

## v0.2.0 - 2026-12-30
- AST bounds: enforce pre-gate envelope freeze digest in admission (#11). 59 tests.

## v0.1.9 - 2026-12-30
- AST bounds: canonical pre-gate envelope freeze digest (#10). 58 tests.

## v0.1.8 - 2026-12-30
- AST bounds: reject alias binds and os/system execution (#9). 57 tests.

## v0.1.7 - 2026-12-30
- AST bounds: collapse traversal paths and reject dynamic resolve (#8). 54 tests.

## v0.1.6 - 2026-12-30
- Stdlib AST bounds verifier with adversarial REJECT suite (#7) and zero-dependency conformance `demo_server.py` (#6). 52 tests.

## v0.1.5 - 2026-12-30
- TaiSeal v0.1 conformance specification and regression suite. 46 tests.

## v0.1.4 - 2026-12-30
- Expanded Copilot preToolUse guard regression suite. 41 tests.

## v0.1.3 - 2026-12-30
- Regression suite for the hardened Copilot preToolUse guard.

## v0.1.2 - 2026-12-29
- Hardened Copilot preToolUse guard with structured path and command parsing.

## v0.1.1 - 2026-12-29
- README tightened with `offline_verifier` path and scope guardrails.

## v0.1.0 - 2026-12-29
- Zero-dependency Python standard-library verification harness (27 tests on Python 3.14.4).
- Renamed `examples/orthogonal_gate` and its workflow to `offline_verifier` (589bb67; stray artifact removed in 7e758d7).
- Offline receipt verifier (`verify.py`) and local checkpoint fork trap (`checkpoint.py`, `ERR_FORKED_HISTORY`, exit 2).
- Residual and capacity benchmark (`benchmarks/run_residual_bench.py`: 1,000 iterations, 50.0 us ceiling, queue cap 128).
- Added `pyproject.toml` with zero runtime dependencies and `pythonpath = ["src"]` for pytest.
