# Orthogonal Gate

Standalone offline verifier (`verify.py`), fixture generator (`generate_fixtures.py`), and checkpoint anchor/fork checker (`checkpoint.py`) for `deterministic-ledger-v1`.

## Fixtures

| Artifact | Purpose | Expected Check |
| :--- | :--- | :--- |
| `fixtures/valid_run.jsonl` | Baseline receipt chain | Pass (`verify.py`) |
| `fixtures/tamper_replay.jsonl` | Replayed input hash | Fail (`verify.py`) |
| `fixtures/tamper_bad_seq.jsonl` | Non-monotonic sequence | Fail (`verify.py`) |
| `fixtures/tamper_input_hash.jsonl` | Input-hash mismatch | Fail (`verify.py`) |
| `fixtures/tamper_post_abort_exit.jsonl` | Continuation after `Abort` | Fail (`verify.py`) |
| `fixtures/forks/checkpoint.json` | Pinned anchor from `valid_run.jsonl` | Anchor input |
| `fixtures/forks/valid_continuation.jsonl` | Valid post-anchor slice | Pass (`checkpoint.py verify`) |
| `fixtures/forks/tamper_forked_history.jsonl` | Divergent chain after anchor | Fail (`ERR_FORKED_HISTORY`, exit `2`) |
| `fixtures/forks/valid_full_log.jsonl` | Full log that contains the pinned anchor | Pass (`checkpoint.py verify`) |
| `fixtures/forks/deep_fork_full_log.jsonl` | Full log that diverges before the anchor | Fail (`ERR_FORKED_HISTORY`, exit `2`) |
| `fixtures/forks/truncated_before_anchor.jsonl` | Full log that ends before the anchor | Fail (`ERR_TRUNCATED_LOG`, exit `2`) |
| `fixtures/forks/reordered_receipts.jsonl` | Full log with two receipts swapped | Fail (`ERR_BAD_SEQ`, exit `2`) |
| `fixtures/empty_log.jsonl` | Empty log (0 bytes) | Fail (`EMPTY_CHAIN`, exit `1`, `verify.py`) |
| `fixtures/bom_valid_run.jsonl` | `valid_run.jsonl` prefixed with a UTF-8 BOM | Fail (`LINE_0_JSON_ERROR`, exit `1`, `verify.py`) |
| `fixtures/tamper_bad_sig.jsonl` | `valid_run.jsonl` with the first `sig` replaced | Fail (`SEQ_0_BAD_SIG`, exit `1`, `verify.py`) |
| `fixtures/forks/empty_log.jsonl` | Empty log (0 bytes) | Fail (`ERR_EMPTY_LOG`, exit `2`) |
| `fixtures/forks/bom_valid_full_log.jsonl` | `valid_full_log.jsonl` prefixed with a UTF-8 BOM | Fail (`ERR_JSON_DECODE`, exit `2`) |
| `fixtures/forks/tamper_continuation_payload.jsonl` | Continuation with `input_hash` changed and `hash` left as stored | Fail (`ERR_HASH_MISMATCH`, exit `2`) |

## Trust Boundaries & Non-Goals

- **Local anchor only:** `checkpoint.json` does not confer external finality until published to an independent witness.
- **Not semantic truth or physical safety:** Verifies internal log, sequence, hash, and state-machine consistency.