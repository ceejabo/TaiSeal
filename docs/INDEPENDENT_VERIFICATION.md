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

## Reproduce

`scripts/reproduce.py` runs the whole verification from a clean checkout and prints one summary hash. `scripts/reproduce.sh` and `scripts/reproduce.ps1` are thin wrappers around it.

It checks that Python is 3.11 or newer, that Node.js 18 or newer is on PATH, and that pytest is installed. It then:

- hashes the raw bytes of every file under `examples/offline_verifier/fixtures/` and of `docs/CONFORMANCE_SPEC.md`;
- runs pytest and records the pass, fail, error, and skip counts;
- runs the Python verifier and the JavaScript verifier on every log fixture, and both checkpoint verifiers on every fixture in `fixtures/forks/`;
- runs `clean_room/cross_check.py`.

The summary hash is the SHA-256 of a canonical JSON document (sorted keys, compact separators) containing only deterministic fields: the format name `taiseal-reproduce-v1`, the spec hash, the fixture hashes, each fixture's mode, exit code and result code from both verifiers, the pytest counts, and the cross-check counts. Python and Node versions, the git commit, and the operating system are printed and saved in `reproduce_result.json`, but they are excluded from the hash, so different machines can produce the same hash. `reproduce_result.json` is gitignored.

The command exits 0 when everything passes and the verifiers agree, 1 when a check fails or the verifiers disagree, and 2 when Python, Node, or pytest is missing or too old.

### One command

Install pytest first if needed (`python -m pip install pytest`). The tested versions are Python 3.12 and Node 20, recorded in `.python-version` and `.nvmrc`. Other supported versions should give the same summary hash, because versions are not hashed.

**Linux / macOS:**

```bash
sh scripts/reproduce.sh
```

**Windows (PowerShell):**

```powershell
powershell -ExecutionPolicy Bypass -File scripts/reproduce.ps1
```

### Expected summary hash

For the current main-line suite (258 default pytest tests, including #42 fuzz regression tests), the expected line is:

```text
SUMMARY_SHA256=1b2d089396110537d848701408d42e6319aa8356e35f233ab93aa6b05991b0ba
```

This hash was computed on Linux. The `reproduce` workflow runs the script on `ubuntu-latest` and `windows-latest` in the required `reproduce` job, and on `macos-latest` in a separate `reproduce-macos` job. The final `compare summary hashes` job checks the results and writes a per-platform table to the run summary, under the policy described below. Those CI results are the record of which machines were checked and whether they match; check the workflow run for this commit.

The hash changes whenever the spec, any fixture, a verifier verdict, the pytest count, or the cross-check result changes. A change to the test count, including adding tests, changes it. When that happens, update the value above in the same pull request. CI does not compare against the value written here; it compares the available operating system results with each other.

#### CI platform policy

- **Linux and Windows are required.** The comparison fails if either result is missing, if either verification failed, or if their summary hashes differ.
- **macOS is a separate check.** The `reproduce-macos` job has its own result. If it is cancelled, unavailable, or otherwise ends without uploading a result, the summary marks macOS as `NOT EXECUTED` and the final line says `macOS not executed`. This does not fail the comparison, so a pull request can merge when its required checks pass, but macOS verification remains outstanding. It is never counted as a pass.
- **A macOS result that exists is still checked.** If the macOS verification failed or its summary hash differs, the comparison fails, just as it would for Linux or Windows.
- **The summary names only the platforms that were verified.** Each platform is marked `MATCH`, `NOT EXECUTED`, `MISMATCH`, or `FAILED`. When macOS did not run and Linux and Windows match, the final line is `Cross-platform verification: ubuntu, windows (macOS not executed)`.
- **macOS can be rerun.** Use `gh run rerun <run-id> --failed` to rerun the failed or cancelled jobs, or start the `reproduce` workflow manually with `gh workflow run reproduce.yml --ref <branch>` (a manual run uses the branch's current commit). A rerun or manual dispatch of a different commit does not verify an earlier one.

Before a release or the README claims that reproduction works on macOS, a macOS reproduce run for that commit must have succeeded and produced the matching summary hash. Until then, make no macOS reproduction claim.

### Line endings

Fixture hashes use the raw checked-out bytes. `.gitattributes` sets `*.jsonl text eol=lf` and `*.json text eol=lf`, so a Windows checkout with `core.autocrlf=true` keeps LF. The empty fixtures stay empty, and the UTF-8 BOM fixtures keep their BOM. If a fixture does contain CRLF, the script warns and explains the fix. Without those attributes, a CRLF checkout produces a different summary hash.

## External Run (Pending)

No engineer outside the project has run this verification yet. Issue #29 remains open until at least one external run is documented.

### Checklist for an External Engineer

Prerequisites: Git, Python 3.11+, Node.js 18+, and pytest (`python -m pip install pytest`).

**Linux / macOS:**
```bash
git clone https://github.com/ceejabo/TaiSeal.git
cd TaiSeal
git rev-parse --short HEAD
sh scripts/reproduce.sh
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/ceejabo/TaiSeal.git
Set-Location TaiSeal
git rev-parse --short HEAD
powershell -ExecutionPolicy Bypass -File scripts/reproduce.ps1
```

**Expected output:**
- The script ends with `RESULT=OK` and exits `0`.
- It prints `SUMMARY_SHA256=1b2d089396110537d848701408d42e6319aa8356e35f233ab93aa6b05991b0ba` for the current suite. If the commit is later, compare with the value in the Reproduce section of that commit, or with the CI run.
- pytest reports 258 passed, and the cross-check reports 17 agreed and 0 mismatched.

### Report Template

Post your results on [issue #29](https://github.com/ceejabo/TaiSeal/issues/29) (or open a PR adding an entry below):

```markdown
- **Reviewer:** <name or GitHub handle>
- **Date:** <YYYY-MM-DD>
- **Commit:** <short SHA from git rev-parse --short HEAD>
- **Environment:** <OS, Python version, Node version>
- **pytest result:** <e.g. 258 passed>
- **cross_check.py result:** <e.g. 17 agreed, 0 mismatched, exit 0>
- **Summary hash:** <SUMMARY_SHA256 printed by the script>
- **Notes / findings:** <any discrepancies, spec ambiguities, or edge cases tried>
```
