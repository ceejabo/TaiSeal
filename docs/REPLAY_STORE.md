# Durable replay store

`GateEnvelope.verify` records each consumed `prev_receipt_hash` in the
`seen_receipt_hashes` set it is given. A plain `set` lives in memory, so after a
restart an empty set forgets which parents were already extended.

`taiseal.replay_store.FileReplayStore` is a `set` subclass backed by an
append-only file. Pass it anywhere `seen_receipt_hashes` is accepted:

```python
from taiseal.replay_store import FileReplayStore

store = FileReplayStore("seen_receipts.log")
receipt = envelope.verify(seen_receipt_hashes=store, prev_receipt_hash=prev)
```

## Format

- One lowercase 64-hex receipt hash per line, newline terminated.
- CRLF line endings are accepted on read.
- `add` appends the hash, flushes, and calls `os.fsync` before returning, so a
  successful `verify` has recorded its parent on disk before it returns.
- A missing file is an empty store. The file is created on the first `add`.

## Fail-closed loading

Opening a store rejects the file with `ERR_REPLAY_STORE_CORRUPT` when any line
is not a lowercase 64-hex hash, or when the file does not end with a newline.

A missing final newline means the last line is torn. The store rejects it
instead of ignoring it. Ignoring an incomplete tail would be safe for a crash
during an append, but the same bytes can come from truncating a committed line,
and dropping that line would let a consumed parent be replayed. The two cases
cannot be told apart from the file alone, so the store fails closed.

To repair, truncate the incomplete tail back to the last newline, then reopen.
Lines before that newline are kept. If the torn line was a committed hash whose
newline was lost, repair keeps the hash only when all 64 hex characters remain;
otherwise that parent is forgotten, which is why truncation of the store file
itself must be prevented by the surrounding system.

## Limits

- Single writer only. There is no cross-process lock. Use one store file per
  writer process, and do not share one file between processes.
- The store does not stop an attacker who can delete or replace the file.
  Protect the file with OS permissions or external storage.
- `add` refuses values that are not lowercase 64-hex hashes.
