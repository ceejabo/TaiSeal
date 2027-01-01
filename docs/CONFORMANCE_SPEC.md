# TaiSeal Conformance Spec v1

Status: Conformance Spec v1. This document replaces the earlier 18-line draft. It describes the offline receipt-log verifier (`examples/offline_verifier/verify.py`, "log mode") and the checkpoint verifier (`examples/offline_verifier/checkpoint.py verify`, "checkpoint mode") as they behave in this repository, so that an independent implementation can reproduce their verdicts, exit codes, and error codes.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in RFC 2119.

## 1. Scope and the two kinds of state

TaiSeal has two separate state vocabularies. They MUST NOT be confused.

1. **Gate verdicts** (proposal gating): every proposal resolves to exactly one of `NOMINAL_BOUNDED`, `HOLD_CONTAINED`, or `REJECT`. These are decisions about a proposal. They are not written as receipt `state` values and are not checked by the offline verifiers.
2. **Ledger lifecycle states** (receipt logs): the `state` field of a receipt is one of `Idle`, `Admitted`, `Actuating`, or `Abort` (section 6). The offline verifiers check these.

The offline verifiers check structure, canonical encoding, hash chaining, sequence, the ledger lifecycle, replay of admissions, and (in log mode) the development signature. They do not judge semantic correctness or physical safety, and a local checkpoint is not external finality.

## 2. Files and encoding

- A receipt log is a JSON Lines file: one JSON value per line, UTF-8.
- Lines are split as Python `str.splitlines()` does (LF, CRLF, and CR are line breaks). Each line is stripped of leading and trailing whitespace. Empty lines are ignored.
- A leading UTF-8 byte order mark (bytes `EF BB BF`) is NOT stripped. It makes the first record fail to parse (section 10).
- A log with no non-empty lines (zero bytes, or only whitespace) is empty (section 10).

## 3. Receipt schema

Every receipt is a JSON object.

### 3.1 Fields

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `seq` | integer, not boolean | Position in the log, starting at 0. |
| `prev_hash` | string | `hash` of the previous receipt, or 64 ASCII `0` characters for `seq` 0. |
| `event` | string | Event name (section 6). |
| `input_hash` | string | SHA-256 hex digest of the input or payload. |
| `state` | string | Ledger lifecycle state after the event. |
| `ts` | string or integer | Timestamp. Not interpreted by either verifier. |
| `hash` | string | Receipt hash (section 4). |
| `sig` | string | Signature field (section 7). |

### 3.2 Two fixture dialects

The committed fixtures use two dialects. Both are valid inputs; they differ only in values, not in field names.

| | Ledger dialect | Checkpoint-fixture dialect |
| :--- | :--- | :--- |
| Files | `fixtures/valid_run.jsonl` and `fixtures/tamper_*.jsonl`, `fixtures/forks/valid_full_log.jsonl`, `deep_fork_full_log.jsonl`, `truncated_before_anchor.jsonl`, `reordered_receipts.jsonl` | `fixtures/forks/valid_continuation.jsonl`, `tamper_forked_history.jsonl`, `tamper_continuation_payload.jsonl` |
| `event` | PascalCase: `Admit`, `Actuate`, `Complete`, `Abort` | lowercase: `actuate`, `complete` |
| `state` | `Admitted`, `Actuating`, `Idle`, `Abort` | `Actuating`, `Complete` |
| `ts` | ISO-8601 UTC string, e.g. `"2026-12-26T06:00:00Z"` | integer Unix seconds, e.g. `1798264803` |
| `sig` | HMAC-SHA256 hex (section 7) | literal `"fixture-anchor-sig"` |
| Line spacing | `", "` and `": "` between members | compact `",` and `":"` |

The ledger dialect is normative for log mode, because log mode enforces the lifecycle table and the HMAC. The checkpoint-fixture dialect is accepted only because checkpoint mode does not check `event`, `state`, `ts`, or `sig`. A producer SHOULD emit the ledger dialect. Line spacing does not matter, because the hash is computed over the canonical form, not over the stored text.

### 3.3 Required fields by mode

- Log mode: all eight fields in 3.1 MUST be present. Extra fields MAY be present and are ignored by the log-mode hash.
- Checkpoint mode: no field presence check is performed except that `hash` MUST be a string of length 64. Extra fields are included in the checkpoint-mode hash.

## 4. Canonical JSON and receipt hash

### 4.1 Canonical JSON

The canonical encoding is exactly the output of Python `json.dumps(value, sort_keys=True, separators=(",", ":"))`, encoded as UTF-8:

- Object keys are sorted in ascending Unicode code point order.
- No whitespace: members are separated by `,` and keys from values by `:`.
- `ensure_ascii` is on: every character outside U+0020..U+007E, and U+007F, is escaped as `\uXXXX` (a non-BMP character becomes a UTF-16 surrogate pair of two `\uXXXX` escapes). `\"` and `\\` are escaped; `/` is not. The short escapes `\b`, `\t`, `\n`, `\f`, `\r` are used for those control characters.
- Integers are written in decimal. A float is written with Python's `repr` (for example `2.0`, `1e+16`). `NaN`, `Infinity`, and `-Infinity` are written literally, as Python does by default.
- `true`, `false`, and `null` are written literally.
- Arrays keep their order.

The bytes that are stored in the file are not the hash input; only the canonical form is.

### 4.2 Log-mode preimage

In log mode the preimage is the object consisting of exactly these six fields, taken from the receipt: `seq`, `prev_hash`, `event`, `input_hash`, `state`, `ts`. `hash` and `sig` are excluded, and so is any other field.

`hash = lowercase_hex(SHA-256(canonical_json(preimage)))`

### 4.3 Checkpoint-mode preimage

In checkpoint mode the preimage is the receipt object with the keys `hash` and `sig` removed. Every other field, including unknown extra fields, is included.

For receipts that contain exactly the eight fields of 3.1, 4.2 and 4.3 give the same result. They differ only when a receipt has extra fields.

### 4.4 Genesis

The `prev_hash` of the receipt with `seq` 0 MUST be `"0"` repeated 64 times. Log mode checks this. Checkpoint mode does not check the `prev_hash` of the first receipt of a full log directly; a wrong value there changes that receipt's hash and is caught by the hash or anchor checks.

## 5. Sequence rules

- Log mode: the first receipt MUST have `seq` 0, and each following receipt MUST have `seq` equal to the previous `seq` plus 1. `seq` MUST be a JSON integer (a boolean or a float is rejected).
- Checkpoint mode: the receipts MUST have consecutive `seq` values starting from the `seq` of the first receipt in the file. The first receipt's `seq` is not required to be 0, because a continuation starts after the anchor. `seq` values are compared with Python equality.

## 6. Ledger lifecycle (log mode only)

Verification starts in state `Idle`. For each receipt, the pair (current state, `event`) MUST map to the receipt's `state`:

| Current state | `event` | Resulting `state` |
| :--- | :--- | :--- |
| `Idle` | `Admit` | `Admitted` |
| `Admitted` | `Actuate` | `Actuating` |
| `Actuating` | `Complete` | `Idle` |
| `Idle` | `Abort` | `Abort` |
| `Admitted` | `Abort` | `Abort` |
| `Actuating` | `Abort` | `Abort` |

- The only valid `state` values are `Idle`, `Admitted`, `Actuating`, and `Abort`.
- `Abort` is absorbing: once a receipt has left the ledger in `Abort`, any later receipt is rejected with `POST_ABORT_EXIT`, whatever its event.
- Event names are case-sensitive. The lowercase events of the checkpoint-fixture dialect are not valid in log mode.
- Checkpoint mode does NOT check the lifecycle.

## 7. Replay (log mode only)

- An `input_hash` is recorded when a receipt has `event` exactly `"Admit"` and passes the lifecycle check.
- A later `Admit` whose `input_hash` was already recorded is a replay (`REPLAY_DETECTED`).
- Reusing the same `input_hash` in `Actuate` and `Complete` receipts of the same cycle is normal and is not a replay, as in `valid_run.jsonl`.
- The replay set lives only for one verification run. Persistence across restarts is a separate concern (`docs/REPLAY_STORE.md`).
- Checkpoint mode does NOT check replay.

## 8. The `sig` field

- Log mode verifies `sig`. It MUST equal the lowercase hex HMAC-SHA256, keyed with the development key `orthogonal-gate-dev-key-v1` (UTF-8 bytes), over the UTF-8 bytes of the recomputed receipt hash in hex. The comparison is constant time. A non-string `sig` is compared through its string form.
- This HMAC uses a published development key. It detects accidental change only; it is not an independent witness and gives no external finality.
- Checkpoint mode does NOT verify `sig`. The checkpoint fixtures carry the placeholder `"fixture-anchor-sig"`.
- `verify_independent_witness` in `src/taiseal/independent_witness.py` is a stub that always returns `False`. No witness signature scheme is defined by this spec.

## 9. Checkpoints

### 9.1 `checkpoint.json` version 1

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `version` | integer | `1`. Not checked by `verify`. |
| `source_log` | string | File name of the log the anchor was taken from. Informational. |
| `anchor_seq` | integer | `seq` of the pinned receipt. |
| `anchor_hash` | string | `hash` of the pinned receipt. |
| `body_digest` | string | Checkpoint-mode hash (4.3) of the pinned receipt. Equal to `anchor_hash` for an untampered anchor. |

`verify` requires `anchor_seq` and `anchor_hash`. `anchor_seq` is converted with integer conversion.

### 9.2 Mode selection

Let `first` be the first receipt of the log.

- If `first.seq` equals `anchor_seq + 1`, the log is a **continuation**: a slice that starts right after the anchor.
- Else if `first.seq` is an integer (not boolean) and `first.seq <= anchor_seq`, the log is a **full log**: it starts at or before the anchor.
- Otherwise the log is treated as a continuation and fails the continuation `seq` check.

### 9.3 Continuation rules

1. `first.seq` MUST equal `anchor_seq + 1`, else `ERR_FORK_SEQ_MISMATCH`.
2. `first.prev_hash` MUST equal `anchor_hash`, else `ERR_FORKED_HISTORY`.
3. The slice MUST pass the chain-slice checks (9.5).

### 9.4 Full-log rules

1. The log MUST pass the chain-slice checks (9.5).
2. If no receipt has `seq == anchor_seq`: if the last receipt's `seq` is less than `anchor_seq`, the result is `ERR_TRUNCATED_LOG`; otherwise `ERR_CHECKPOINT_SEQ_MISSING`.
3. The receipt at `anchor_seq` MUST have `hash == anchor_hash`, else `ERR_FORKED_HISTORY`. A different hash means the history diverged at or before the anchor.
4. If the checkpoint has `body_digest`, the checkpoint-mode hash of the receipt at `anchor_seq` MUST equal it, else `ERR_FORKED_HISTORY`.

### 9.5 Chain-slice checks

For each receipt at index `i`, in order:

1. `seq` MUST equal `first.seq + i`, else `ERR_BAD_SEQ`.
2. `hash` MUST be a string of length 64, else `ERR_HASH_FORMAT`.
3. For `i > 0`, `prev_hash` MUST equal the `hash` of the previous receipt, else `ERR_BROKEN_CHAIN`.
4. The checkpoint-mode hash (4.3) MUST equal `hash`, else `ERR_HASH_MISMATCH`.

## 10. Command lines and exit codes

### 10.1 Log mode

`python examples/offline_verifier/verify.py <log.jsonl>`

| Outcome | Stream | Exit code |
| :--- | :--- | :--- |
| Verified | stdout: `PASS: <n> receipts verified \| final_state=<state> \| head=<first 12 hex of head>...` | 0 |
| Rejected | stdout: `<CODE>: <detail>` | 1 |
| Wrong number of arguments | stderr: usage | 2 |

The JavaScript verifier accepts the same single positional argument.

### 10.2 Checkpoint mode

`python examples/offline_verifier/checkpoint.py verify --checkpoint <checkpoint.json> --log <log.jsonl>`

| Outcome | Stream | Exit code |
| :--- | :--- | :--- |
| Verified | stdout: `OK: continuation extends pinned checkpoint` | 0 |
| Rejected with a verification error | stderr: `ERROR_CODE=<CODE> detail=<CODE>:<detail>` | 2 |
| Missing file, or checkpoint missing a required key | traceback | 1 |

The JavaScript verifier accepts `verify --checkpoint <checkpoint.json> --log <log.jsonl>`.

## 11. Error-code registry

### 11.1 Log mode (exit 1). `<n>` is a sequence number, `<i>` is a zero-based non-empty line index.

| Code | Meaning |
| :--- | :--- |
| `MISSING_FILE` | The path is not a file. |
| `EMPTY_CHAIN` | The log has no non-empty lines. |
| `LINE_<i>_JSON_ERROR` | Line `<i>` is not valid JSON, including a leading UTF-8 BOM on the first line. |
| `LINE_<i>_SCHEMA_ERROR` | Line `<i>` is valid JSON but not an object. |
| `SEQ_<n>_SCHEMA_ERROR` | A required field is missing; `<n>` is the expected seq. |
| `LINE_<i>_SEQ_TYPE_ERROR` | `seq` is not an integer, or is a boolean. |
| `SEQ_<n>_BAD_SEQ` | `seq` is not the expected next sequence number. |
| `SEQ_<n>_BROKEN_CHAIN` | `prev_hash` does not equal the previous receipt's `hash` (or genesis for seq 0). |
| `SEQ_<n>_INVALID_STATE` | `state` is not one of the four ledger states. |
| `SEQ_<n>_POST_ABORT_EXIT` | A receipt follows an `Abort` state. |
| `SEQ_<n>_ILLEGAL_TRANSITION` | The (state, event, next state) triple is not in the table in section 6. |
| `SEQ_<n>_INVALID_INPUT_HASH` | `input_hash` is not a string of length 64. |
| `SEQ_<n>_REPLAY_DETECTED` | An `Admit` reuses an earlier `Admit` `input_hash`. |
| `SEQ_<n>_HASH_MISMATCH` | The stored `hash` differs from the recomputed log-mode hash. |
| `SEQ_<n>_BAD_SIG` | `sig` differs from the development HMAC. |

Checks run in the order listed above, per receipt, after parsing: required fields, seq type, seq value, prev_hash, state validity, post-abort, transition, input_hash form, replay, hash, sig.

### 11.2 Checkpoint mode (exit 2)

| Code | Meaning |
| :--- | :--- |
| `ERR_EMPTY_LOG` | The log has no non-empty lines (zero bytes or only whitespace). This is the normative code for an empty log in checkpoint mode. |
| `ERR_JSON_DECODE` | A line is not valid JSON, including a leading UTF-8 BOM. |
| `ERR_SCHEMA_TYPE` | A line is valid JSON but not an object. |
| `ERR_BAD_SEQ` | A receipt's `seq` is not consecutive within the log. |
| `ERR_HASH_FORMAT` | `hash` is missing or not a string of length 64. |
| `ERR_BROKEN_CHAIN` | `prev_hash` does not equal the previous receipt's `hash` within the log. |
| `ERR_HASH_MISMATCH` | The stored `hash` differs from the recomputed checkpoint-mode hash. |
| `ERR_FORK_SEQ_MISMATCH` | A continuation does not start at `anchor_seq + 1`, and is not a full log. |
| `ERR_FORKED_HISTORY` | A continuation's first `prev_hash` is not the anchor hash, or the full log's receipt at `anchor_seq` has a different hash or body digest. |
| `ERR_TRUNCATED_LOG` | A full log ends before `anchor_seq`. |
| `ERR_CHECKPOINT_SEQ_MISSING` | The anchor seq is absent although the log extends past it, or `pin` cannot find the requested seq. |

A malformed checkpoint file produces an `ERROR_CODE` taken from the JSON parser message and is not a stable code.

## 12. Worked example

First receipt of `examples/offline_verifier/fixtures/valid_run.jsonl`:

```json
{"seq": 0, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "event": "Admit", "input_hash": "34ce64b0b8b7cbabacf68fe0116815f7ebc6b9c7777db81bc557dd3d962acdaa", "state": "Admitted", "ts": "2026-12-26T06:00:00Z", "hash": "e552c1d8a4e5495876e6dd5fbecb2a6df88319af1b119e6e053acf6ca660f374", "sig": "c83792f3573514770214c22db83af7fa62d1b90f69755ed1c430350af06462cc"}
```

Step 1. Build the preimage with the six fields of 4.2.

Step 2. Sort the keys: `event`, `input_hash`, `prev_hash`, `seq`, `state`, `ts`.

Step 3. Serialize canonically (231 UTF-8 bytes):

```text
{"event":"Admit","input_hash":"34ce64b0b8b7cbabacf68fe0116815f7ebc6b9c7777db81bc557dd3d962acdaa","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":0,"state":"Admitted","ts":"2026-12-26T06:00:00Z"}
```

Step 4. SHA-256 of those bytes, lowercase hex:

```text
e552c1d8a4e5495876e6dd5fbecb2a6df88319af1b119e6e053acf6ca660f374
```

This equals the stored `hash`.

Step 5. `sig` is HMAC-SHA256 with key `orthogonal-gate-dev-key-v1` over the ASCII hex from step 4:

```text
c83792f3573514770214c22db83af7fa62d1b90f69755ed1c430350af06462cc
```

This equals the stored `sig`. `tests/test_conformance_spec_v1.py` checks these values against the fixture.

## 13. Minimum conformance fixtures

| Fixture | Mode | Expected |
| :--- | :--- | :--- |
| `fixtures/valid_run.jsonl` | log | pass, exit 0 |
| `fixtures/tamper_replay.jsonl` | log | `SEQ_3_REPLAY_DETECTED`, exit 1 |
| `fixtures/tamper_bad_seq.jsonl` | log | `SEQ_3_BAD_SEQ`, exit 1 |
| `fixtures/tamper_input_hash.jsonl` | log | `SEQ_1_HASH_MISMATCH`, exit 1 |
| `fixtures/tamper_post_abort_exit.jsonl` | log | `SEQ_2_POST_ABORT_EXIT`, exit 1 |
| `fixtures/tamper_bad_sig.jsonl` | log | `SEQ_0_BAD_SIG`, exit 1 |
| `fixtures/empty_log.jsonl` | log | `EMPTY_CHAIN`, exit 1 |
| `fixtures/bom_valid_run.jsonl` | log | `LINE_0_JSON_ERROR`, exit 1 |
| `fixtures/forks/valid_continuation.jsonl` | checkpoint | pass, exit 0 |
| `fixtures/forks/valid_full_log.jsonl` | checkpoint | pass, exit 0 |
| `fixtures/forks/tamper_forked_history.jsonl` | checkpoint | `ERR_FORKED_HISTORY`, exit 2 |
| `fixtures/forks/deep_fork_full_log.jsonl` | checkpoint | `ERR_FORKED_HISTORY`, exit 2 |
| `fixtures/forks/truncated_before_anchor.jsonl` | checkpoint | `ERR_TRUNCATED_LOG`, exit 2 |
| `fixtures/forks/reordered_receipts.jsonl` | checkpoint | `ERR_BAD_SEQ`, exit 2 |
| `fixtures/forks/tamper_continuation_payload.jsonl` | checkpoint | `ERR_HASH_MISMATCH`, exit 2 |
| `fixtures/forks/empty_log.jsonl` | checkpoint | `ERR_EMPTY_LOG`, exit 2 |
| `fixtures/forks/bom_valid_full_log.jsonl` | checkpoint | `ERR_JSON_DECODE`, exit 2 |

All checkpoint rows use `fixtures/forks/checkpoint.json` as the anchor. `python clean_room/cross_check.py` runs both implementations on every row and checks the expected code as well as agreement.
