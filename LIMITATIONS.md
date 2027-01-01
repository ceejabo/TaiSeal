# TaiSeal Limitations

This file lists what TaiSeal does not do, so nobody mistakes it for more than it is.
It complements `docs/THREAT_MODEL.md`, which lists in-scope attacks and explicit non-goals.
If a claim is not listed in the threat model or tested in `tests/`, assume TaiSeal does not make it.

## Enforcement boundaries

- **`os_isolated` is a claim, not enforcement.** `BoundaryAttestation` checks that the caller set `os_isolated=True`; it does not verify process, container, or MMU isolation.
- **No in-process FFI protection.** A hostile C extension or ctypes code in the same process can alias memory and bypass freezing. Ingestion rejects buffer and ctypes objects, but real protection needs OS/process isolation.
- **AST bounds are static.** `ast_bounds` rejects forbidden imports, calls, and path traversal in source it is shown. It does not sandbox execution or catch behaviour assembled at runtime.
- **AST bounds are a denylist.** `ast_bounds` rejects known forbidden names, imports, and lookup patterns in the source it is shown. It is not a sandbox: novel indirection, string-built names, or lookups it does not recognize may still escape, so it does not prove proposed code is safe.

## Integrity and finality

- **Local receipts are not external finality.** The SHA-256 receipt chain proves local consistency only. Anyone who controls the whole log can rewrite it from genesis.
- **The independent witness is a stub.** `verify_independent_witness` always returns `False` until a signature scheme is chosen. No third-party anchoring exists yet.
- **Replay state survives restarts only with the file store.** `GateEnvelope.verify` accepts a plain `seen_receipt_hashes` set, which lives in memory: after a restart with an empty set, previously consumed parents can be replayed. `FileReplayStore` (`src/taiseal/replay_store.py`) persists consumed parents to an append-only file and rejects replay after reopening. It is single-writer, has no cross-process lock, and cannot protect against an attacker who deletes or replaces the store file (#28).
- **Replay and fork edge cases (#28) are covered for the local verifier.** `tests/test_fork_edge_cases.py` covers deep forks, logs truncated before the pinned checkpoint, and reordered receipts or parents. `checkpoint.py verify` accepts a full log as well as a post-anchor continuation: a full log that ends before the anchor fails with `ERR_TRUNCATED_LOG`, and a full log whose receipt at the anchor sequence differs from the anchor fails with `ERR_FORKED_HISTORY`. Checkpoints are still local and are not external finality.

## Semantics and safety

- **No semantic correctness.** TaiSeal checks structure, canonical encoding, bindings, and chain integrity. It does not judge whether a policy is right or an admitted action is wise.
- **No physical safety qualification.** Passing verification is not evidence of hardware, electrical, or operational safety.
- **No side-channel measurement.** Residual information leakage and physical coupling are not measured.

## Evidence and testing

- **Benchmarks are proxies.** Timings in `BENCHMARKS.md` come from single-machine microbenchmarks and vary between runs.
- **CI is Ubuntu-only.** Tests run on `ubuntu-latest` with Python 3.12 and 3.13. Windows is exercised only by the author's local runs; macOS is not tested.
- **Python version claims differ.** `pyproject.toml` declares `>=3.11`; the README mentions 3.14; CI runs 3.12 and 3.13. 3.11 is not tested in CI.
- **Fuzzing is bounded and not coverage-guided (#42).** Property-based tests (`tests_fuzz/`) and the Python/JS differential fuzzer run with fixed deterministic budgets over safe-integer/JSON domains; float/unsafe-integer JS canonicalization, concurrency/crash-recovery, and dynamic `ast_bounds` indirection are not covered. See [docs/FUZZING.md](docs/FUZZING.md).
- **Mutation testing covers three modules only (#27).** mutmut was run on `hardening_contract`, `pre_gate_freeze`, and `gate_envelope`: 455 of 494 mutants killed, and the 39 survivors are justified as equivalent in `docs/MUTATION.md`. Test strength for the other modules is not measured by mutation. The adversarial suite covers every `ERR_*` code in `src/taiseal` (#26).
- **No external human review yet (#29).** A clean-room JavaScript verifier (`clean_room/js/verify.mjs`) built from the spec and fixtures agrees with the Python verifier on all 17 offline fixtures (`clean_room/cross_check.py`), but no outside engineer has run or reviewed it yet. See `docs/INDEPENDENT_VERIFICATION.md`.
- **The attack demo uses a private helper.** `examples/attack_demo` imports `_make_receipt`, which is not a stable public API.

## Reporting

If you find a way around a documented guarantee, open an issue at https://github.com/ceejabo/TaiSeal/issues.
