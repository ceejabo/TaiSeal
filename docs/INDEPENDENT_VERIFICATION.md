# Independent Verification (#29)

This document tracks independent verification of TaiSeal's offline receipt-chain and checkpoint verification contract.

It has two parts:

1. **Clean-room second implementation (done):** `clean_room/js/verify.mjs`, a zero-dependency JavaScript (Node 18+) verifier written without reading the Python verifier or `src/taiseal/` source code, cross-checked against the Python reference verifier on every fixture via `clean_room/cross_check.py` and CI (`.github/workflows/clean-room.yml`).
2. **External engineer run (pending):** an outside engineer cloning the repository, running the verifiers on their own machine, and recording their results below or on issue #29. **This step has not been completed yet.**

## Clean-Room Rules and Files Read

To test whether `docs/CONFORMANCE_SPEC.md` and the published fixtures are sufficient to build a conforming verifier independently, `clean_room/js/verify.mjs` was written under the following rules:

- **Allowed inputs (read):**
  - `docs/CONFORMANCE_SPEC.md`
  - `docs/THREAT_MODEL.md`
  - `examples/offline_verifier/README.md`
  - `examples/offline_verifier/fixtures/valid_run.jsonl`
  - `examples/offline_verifier/fixtures/tamper_replay.jsonl`
  - `examples/offline_verifier/fixtures/tamper_bad_seq.jsonl`
  - `examples/offline_verifier/fixtures/tamper_input_hash.jsonl`
  - `examples/offline_verifier/fixtures/tamper_post_abort_exit.jsonl`
  - `examples/offline_verifier/fixtures/forks/checkpoint.json`
  - `examples/offline_verifier/fixtures/forks/valid_continuation.jsonl`
  - `examples/offline_verifier/fixtures/forks/tamper_forked_history.jsonl`
  - `examples/offline_verifier/fixtures/forks/valid_full_log.jsonl`
  - `examples/offline_verifier/fixtures/forks/deep_fork_full_log.jsonl`
  - `examples/offline_verifier/fixtures/forks/truncated_before_anchor.jsonl`
  - `examples/offline_verifier/fixtures/forks/reordered_receipts.jsonl`
  - Repo metadata for integration only: `.github/workflows/offline-verifier.yml`, `.gitattributes`, `README.md`, `LIMITATIONS.md`
- **Forbidden inputs (NOT read):**
  - `examples/offline_verifier/verify.py`
  - `examples/offline_verifier/checkpoint.py`
  - `examples/offline_verifier/generate_fixtures.py`
  - `src/taiseal/*.py` and `src/ghost_ledger/*.py`
  - `tests/*.py`
- **Black-box CLI runs:** `verify.py` and `checkpoint.py` were executed only as black-box CLI commands to obtain their exit codes and error codes for cross-checking.

## Cross-Check Results

Command: `python clean_room/cross_check.py`

| Fixture | Mode | Python (`verify.py` / `checkpoint.py`) | JS (`clean_room/js/verify.mjs`) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `tamper_bad_seq.jsonl` | log | `rc=1` `SEQ_3_BAD_SEQ` | `rc=1` `SEQ_3_BAD_SEQ` | OK |
| `tamper_input_hash.jsonl` | log | `rc=1` `SEQ_1_HASH_MISMATCH` | `rc=1` `SEQ_1_HASH_MISMATCH` | OK |
| `tamper_post_abort_exit.jsonl` | log | `rc=1` `SEQ_2_POST_ABORT_EXIT` | `rc=1` `SEQ_2_POST_ABORT_EXIT` | OK |
| `tamper_replay.jsonl` | log | `rc=1` `SEQ_3_REPLAY_DETECTED` | `rc=1` `SEQ_3_REPLAY_DETECTED` | OK |
| `valid_run.jsonl` | log | `rc=0` `PASS` | `rc=0` `PASS` | OK |
| `forks/deep_fork_full_log.jsonl` | checkpoint | `rc=2` `ERR_FORKED_HISTORY` | `rc=2` `ERR_FORKED_HISTORY` | OK |
| `forks/reordered_receipts.jsonl` | checkpoint | `rc=2` `ERR_BAD_SEQ` | `rc=2` `ERR_BAD_SEQ` | OK |
| `forks/tamper_forked_history.jsonl` | checkpoint | `rc=2` `ERR_FORKED_HISTORY` | `rc=2` `ERR_FORKED_HISTORY` | OK |
| `forks/truncated_before_anchor.jsonl` | checkpoint | `rc=2` `ERR_TRUNCATED_LOG` | `rc=2` `ERR_TRUNCATED_LOG` | OK |
| `forks/valid_continuation.jsonl` | checkpoint | `rc=0` `PASS` | `rc=0` `PASS` | OK |
| `forks/valid_full_log.jsonl` | checkpoint | `rc=0` `PASS` | `rc=0` `PASS` | OK |

All 11 published fixtures agree on verdict, exit code, and error code.

### Synthetic Edge-Case Probes

Beyond the 11 published fixtures, four synthetic inputs were run against both CLIs as black boxes:

| Synthetic Input | Mode | Python | JS (clean-room) | Note |
| :--- | :--- | :--- | :--- | :--- |
| Continuation with mutated `input_hash` (hash unchanged) | checkpoint | `rc=2` `ERR_HASH_MISMATCH` | `rc=2` `ERR_HASH_MISMATCH` | Agreed |
| Valid log prefixed with UTF-8 BOM | log | `rc=1` `LINE_0_JSON_ERROR` | `rc=1` `PARSE_ERROR` | Both fail closed (rc=1); error code not specified |
| Empty file (0 bytes) | log | `rc=1` `EMPTY_CHAIN` | `rc=1` `EMPTY_LOG` | Both fail closed (rc=1); error code not specified |
| Empty file (0 bytes) | checkpoint | `rc=2` `ERR_EMPTY_LOG` | `rc=2` `ERR_TRUNCATED_LOG` | Disagreement on error code (both exit 2); see Gap 7 below |

The empty-log checkpoint discrepancy was intentionally left unaligned because `ERR_EMPTY_LOG` is not documented in `docs/CONFORMANCE_SPEC.md` or `examples/offline_verifier/README.md`; from the spec alone, an empty log ends before the pinned anchor (`ERR_TRUNCATED_LOG`).

## Specification Gaps Found

Writing the verifier strictly from `docs/CONFORMANCE_SPEC.md` (18 lines) revealed that the spec alone is not sufficient to implement a compatible verifier without reverse-engineering the fixtures and black-box CLI output. Each gap below is concrete evidence for tightening `docs/CONFORMANCE_SPEC.md`:

1. **Receipt JSON schema is omitted.** `CONFORMANCE_SPEC.md` does not define required receipt fields (`seq`, `prev_hash`, `event`, `input_hash`, `state`, `ts`, `hash`, `sig`) or their types. Moreover, the fixtures themselves mix formats: `valid_run.jsonl` uses PascalCase events (`"Admit"`, `"Actuate"`, `"Complete"`), ISO-8601 string `ts`, and post-complete state `"Idle"`, while `forks/valid_continuation.jsonl` uses lowercase events (`"actuate"`, `"complete"`), integer Unix `ts`, and state `"Complete"`.
2. **Hash preimage and canonicalization are omitted.** The spec does not state that `hash` is `SHA-256` over UTF-8 canonical JSON (lexicographically sorted keys, compact separators `","` and `":"`) of the receipt object with `"hash"` and `"sig"` removed, nor that genesis `prev_hash` is 64 lowercase `"0"` characters.
3. **Replay rule is underspecified.** `valid_run.jsonl` reuses the same `input_hash` across `Admit`, `Actuate`, and `Complete` within one cycle and passes; `tamper_replay.jsonl` fails only when a later `Admit` reuses that `input_hash`. The spec should state explicitly that replay uniqueness applies to `Admit` events (new admissions), not intra-cycle transitions.
4. **State machine mismatch.** `CONFORMANCE_SPEC.md` names three gating verdicts (`NOMINAL_BOUNDED`, `HOLD_CONTAINED`, `REJECT`), whereas the offline verifier fixtures use a separate lifecycle state machine (`Idle -> Admitted -> Actuating -> Idle`, plus absorbing `Abort`). The valid `(state, event) -> next_state` table is not documented.
5. **Signature field (`sig`) semantics are omitted.** Every fixture carries a `"sig"` field (`64-hex` in `valid_run.jsonl`, `"fixture-anchor-sig"` in `forks/*.jsonl`), but the spec never defines how `sig` is generated or whether offline verifiers ignore or validate it.
6. **Checkpoint schema and dual-mode semantics are omitted from the spec.** `checkpoint.json` (`version`, `source_log`, `anchor_seq`, `anchor_hash`, `body_digest`) and the distinction between post-anchor continuation slices (`first.seq == anchor_seq + 1`) and full-log verification (`first.seq <= anchor_seq`) are not in `docs/CONFORMANCE_SPEC.md`.
7. **CLI contract, exit codes, and error-code registry are incomplete.** Log mode exits `1` with `SEQ_<n>_<REASON>` on stdout; checkpoint mode exits `2` with `ERROR_CODE=ERR_*` on stderr. Error codes for empty logs (`ERR_EMPTY_LOG` vs `ERR_TRUNCATED_LOG`), BOM/parse failures, and `ERR_HASH_MISMATCH` / `ERR_BAD_SEQ` / `ERR_TRUNCATED_LOG` are not enumerated in `docs/CONFORMANCE_SPEC.md`.

### Proposed Spec Additions (for a follow-up PR)

Add a **Wire Format & Hashing** section to `docs/CONFORMANCE_SPEC.md` specifying:
- Canonical JSON encoding (UTF-8 without BOM, sorted keys, compact `,`/`:` separators, finite numbers only).
- Receipt schema, genesis `prev_hash` (`"0" * 64`), hash preimage (all fields except `hash` and `sig`), and whether `sig` is informational in offline mode.
- The exact `deterministic-ledger-v1` transition table and the rule that `input_hash` replay checks apply to `Admit` events.
- The `checkpoint.json` v1 schema, continuation vs. full-log rules, and a complete table of exit codes and `ERR_*` / `SEQ_*` error codes (including `ERR_EMPTY_LOG`).

## External Run (Pending)

No engineer outside the project has run this verification yet. Issue #29 remains open until at least one external run is documented.

### Checklist for an External Engineer

Prerequisites: Git, Python 3.11+, Node.js 18+.

**macOS / Linux (bash/zsh):**
```bash
git clone https://github.com/ceejabo/TaiSeal.git
cd TaiSeal
git rev-parse --short HEAD
python3 --version && node --version
python3 -m pytest -q
python3 clean_room/cross_check.py
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/ceejabo/TaiSeal.git
Set-Location TaiSeal
git rev-parse --short HEAD
python --version; node --version
python -m pytest -q
python clean_room/cross_check.py
```

**Expected output:**
- `pytest` passes (241+ tests, 0 failures).
- `clean_room/cross_check.py` prints `Checked 11 fixtures: 11 agreed, 0 mismatched.` and exits `0`.

### Report Template

Post your results on [issue #29](https://github.com/ceejabo/TaiSeal/issues/29) (or open a PR adding an entry below):

```markdown
- **Reviewer:** <name or GitHub handle>
- **Date:** <YYYY-MM-DD>
- **Commit:** <short SHA from git rev-parse --short HEAD>
- **Environment:** <OS, Python version, Node version>
- **pytest result:** <e.g. 241 passed>
- **cross_check.py result:** <e.g. 11 agreed, 0 mismatched, exit 0>
- **Notes / findings:** <any discrepancies, spec ambiguities, or edge cases tried>
```
