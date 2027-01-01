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

## Trust Boundaries & Non-Goals

- **Local anchor only:** `checkpoint.json` does not confer external finality until published to an independent witness.
- **Not semantic truth or physical safety:** Verifies internal log, sequence, hash, and state-machine consistency.