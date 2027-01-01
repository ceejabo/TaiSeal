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

The cross-check now compares both implementations with each other and with the expected result in `docs/CONFORMANCE_SPEC.md` section 13. Six fixtures were added after the spec was completed: empty logs, UTF-8 BOM logs, a bad development signature, and a continuation whose payload was changed without updating its hash.

| Fixture | Mode | Python (`verify.py` / `checkpoint.py`) | JS (`clean_room/js/verify.mjs`) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `bom_valid_run.jsonl` | log | `rc=1` `LINE_0_JSON_ERROR` | `rc=1` `LINE_0_JSON_ERROR` | OK |
| `empty_log.jsonl` | log | `rc=1` `EMPTY_CHAIN` | `rc=1` `EMPTY_CHAIN` | OK |
| `tamper_bad_seq.jsonl` | log | `rc=1` `SEQ_3_BAD_SEQ` | `rc=1` `SEQ_3_BAD_SEQ` | OK |
| `tamper_bad_sig.jsonl` | log | `rc=1` `SEQ_0_BAD_SIG` | `rc=1` `SEQ_0_BAD_SIG` | OK |
| `tamper_input_hash.jsonl` | log | `rc=1` `SEQ_1_HASH_MISMATCH` | `rc=1` `SEQ_1_HASH_MISMATCH` | OK |
| `tamper_post_abort_exit.jsonl` | log | `rc=1` `SEQ_2_POST_ABORT_EXIT` | `rc=1` `SEQ_2_POST_ABORT_EXIT` | OK |
| `tamper_replay.jsonl` | log | `rc=1` `SEQ_3_REPLAY_DETECTED` | `rc=1` `SEQ_3_REPLAY_DETECTED` | OK |
| `valid_run.jsonl` | log | `rc=0` `PASS` | `rc=0` `PASS` | OK |
| `forks/bom_valid_full_log.jsonl` | checkpoint | `rc=2` `ERR_JSON_DECODE` | `rc=2` `ERR_JSON_DECODE` | OK |
| `forks/deep_fork_full_log.jsonl` | checkpoint | `rc=2` `ERR_FORKED_HISTORY` | `rc=2` `ERR_FORKED_HISTORY` | OK |
| `forks/empty_log.jsonl` | checkpoint | `rc=2` `ERR_EMPTY_LOG` | `rc=2` `ERR_EMPTY_LOG` | OK |
| `forks/reordered_receipts.jsonl` | checkpoint | `rc=2` `ERR_BAD_SEQ` | `rc=2` `ERR_BAD_SEQ` | OK |
| `forks/tamper_continuation_payload.jsonl` | checkpoint | `rc=2` `ERR_HASH_MISMATCH` | `rc=2` `ERR_HASH_MISMATCH` | OK |
| `forks/tamper_forked_history.jsonl` | checkpoint | `rc=2` `ERR_FORKED_HISTORY` | `rc=2` `ERR_FORKED_HISTORY` | OK |
| `forks/truncated_before_anchor.jsonl` | checkpoint | `rc=2` `ERR_TRUNCATED_LOG` | `rc=2` `ERR_TRUNCATED_LOG` | OK |
| `forks/valid_continuation.jsonl` | checkpoint | `rc=0` `PASS` | `rc=0` `PASS` | OK |
| `forks/valid_full_log.jsonl` | checkpoint | `rc=0` `PASS` | `rc=0` `PASS` | OK |

All 17 fixtures agree on verdict, exit code, and error code, and match the spec.

### Earlier Synthetic Probes

During the clean-room phase, four synthetic inputs were run as black boxes. They are now covered by committed fixtures, except that the checkpoint empty-log disagreement was resolved by the spec:

| Synthetic Input | Earlier result | Now |
| :--- | :--- | :--- |
| Continuation with mutated `input_hash` | Both `ERR_HASH_MISMATCH` | `forks/tamper_continuation_payload.jsonl` |
| Valid log prefixed with UTF-8 BOM | Python `LINE_0_JSON_ERROR`, JS `PARSE_ERROR` | `bom_valid_run.jsonl`; both `LINE_0_JSON_ERROR` |
| Empty file, log mode | Python `EMPTY_CHAIN`, JS `EMPTY_LOG` | `empty_log.jsonl`; both `EMPTY_CHAIN` |
| Empty file, checkpoint mode | Python `ERR_EMPTY_LOG`, JS `ERR_TRUNCATED_LOG` | `forks/empty_log.jsonl`; both `ERR_EMPTY_LOG` |

## Specification Gaps Found

The clean-room phase found that the earlier 18-line `docs/CONFORMANCE_SPEC.md` was not sufficient to implement a compatible verifier. Conformance Spec v1 resolves each gap. After the clean-room phase, the Python sources (`verify.py`, `checkpoint.py`, `generate_fixtures.py`) were read so the spec could match actual behavior.

1. **Receipt JSON schema is omitted.** Resolved by spec sections 3.1, 3.2, and 3.3, which list the fields and types and explain the two fixture dialects.
2. **Hash preimage and canonicalization are omitted.** Resolved by section 4, including sorted keys, compact separators, `ensure_ascii`, the two preimages (log mode hashes exactly six fields; checkpoint mode hashes every field except `hash` and `sig`), and the genesis `prev_hash`. Section 12 is a worked example.
3. **Replay rule is underspecified.** Resolved by section 7: only `Admit` events are recorded and checked.
4. **State machine mismatch.** Resolved by sections 1 and 6: gate verdicts (`NOMINAL_BOUNDED`, `HOLD_CONTAINED`, `REJECT`) are separated from ledger states, and the lifecycle table is given.
5. **Signature field (`sig`) semantics are omitted.** Resolved by section 8. Correction to the clean-room assumption: log mode does verify `sig`, as an HMAC-SHA256 with the published development key `orthogonal-gate-dev-key-v1`. Checkpoint mode does not verify `sig`. The independent witness remains a stub.
6. **Checkpoint schema and dual-mode semantics are omitted.** Resolved by section 9.
7. **CLI contract, exit codes, and error-code registry are incomplete.** Resolved by sections 10 and 11. The empty-log discrepancy is resolved by making `ERR_EMPTY_LOG` normative for checkpoint mode (section 11.2) and `EMPTY_CHAIN` normative for log mode (section 11.1).

### Changes to the JavaScript verifier after the spec

Each change follows the completed spec:

- Checkpoint empty log returns `ERR_EMPTY_LOG` (section 11.2).
- Log-mode empty log returns `EMPTY_CHAIN` (section 11.1).
- A leading UTF-8 BOM returns `LINE_0_JSON_ERROR` in log mode and `ERR_JSON_DECODE` in checkpoint mode (sections 2 and 11). Node's `JSON.parse` accepts a leading BOM, so the verifier checks for it explicitly.
- Log mode verifies the development HMAC and reports `SEQ_<n>_BAD_SIG` (section 8).
- Log mode hashes exactly the six body fields (section 4.2) and uses the check order and code names in section 11.1, including `ILLEGAL_TRANSITION` and `INVALID_STATE`.
- Checkpoint mode follows section 9: continuation `seq` mismatch is `ERR_FORK_SEQ_MISMATCH`, a broken link inside the log is `ERR_BROKEN_CHAIN`, and the first receipt of a full log is not checked against genesis directly.
- Canonical JSON escapes non-ASCII characters as Python does (section 4.1).
- Wrong argument counts in log mode exit 2, as section 10.1 says.

Known limits of the JavaScript canonical form: it reproduces integers within the safe integer range and does not reproduce Python's float formatting. No committed fixture uses floats or integers outside that range.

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
- `pytest` passes (244 tests, 0 failures).
- `clean_room/cross_check.py` prints `Checked 17 fixtures: 17 agreed, 0 mismatched.` and exits `0`.

### Report Template

Post your results on [issue #29](https://github.com/ceejabo/TaiSeal/issues/29) (or open a PR adding an entry below):

```markdown
- **Reviewer:** <name or GitHub handle>
- **Date:** <YYYY-MM-DD>
- **Commit:** <short SHA from git rev-parse --short HEAD>
- **Environment:** <OS, Python version, Node version>
- **pytest result:** <e.g. 244 passed>
- **cross_check.py result:** <e.g. 17 agreed, 0 mismatched, exit 0>
- **Notes / findings:** <any discrepancies, spec ambiguities, or edge cases tried>
```
