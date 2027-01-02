#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any

GENESIS_PREV_HASH = "0" * 64
DEFAULT_SECRET = b"orthogonal-gate-dev-key-v1"

REQUIRED_FIELDS = (
    "seq",
    "prev_hash",
    "event",
    "input_hash",
    "state",
    "ts",
    "sig",
    "hash",
)

ALLOWED_TRANSITIONS: dict[tuple[str, str], str] = {
    ("Idle", "Admit"): "Admitted",
    ("Admitted", "Actuate"): "Actuating",
    ("Actuating", "Complete"): "Idle",
    ("Idle", "Abort"): "Abort",
    ("Admitted", "Abort"): "Abort",
    ("Actuating", "Abort"): "Abort",
}

VALID_STATES = {"Idle", "Admitted", "Actuating", "Abort"}


def canonical_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_receipt_hash(entry: dict[str, Any]) -> str:
    body = {
        "seq": entry["seq"],
        "prev_hash": entry["prev_hash"],
        "event": entry["event"],
        "input_hash": entry["input_hash"],
        "state": entry["state"],
        "ts": entry["ts"],
    }
    return hashlib.sha256(canonical_json(body)).hexdigest()


def compute_sig(digest_hex: str, secret: bytes = DEFAULT_SECRET) -> str:
    return hmac.new(secret, digest_hex.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_chain(path: Path, secret: bytes = DEFAULT_SECRET) -> tuple[bool, str]:
    if not path.is_file():
        return False, f"MISSING_FILE: {path}"

    raw_lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not raw_lines:
        return False, "EMPTY_CHAIN: no receipts found"

    expected_seq = 0
    expected_prev_hash = GENESIS_PREV_HASH
    current_state = "Idle"
    seen_input_hashes: set[str] = set()

    for idx, line in enumerate(raw_lines):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, f"LINE_{idx}_JSON_ERROR: {exc}"

        if not isinstance(entry, dict):
            return False, f"LINE_{idx}_SCHEMA_ERROR: entry must be a JSON object"

        missing = [k for k in REQUIRED_FIELDS if k not in entry]
        if missing:
            return False, f"SEQ_{expected_seq}_SCHEMA_ERROR: missing fields {missing}"

        seq = entry["seq"]
        if not isinstance(seq, int) or isinstance(seq, bool):
            return False, f"LINE_{idx}_SEQ_TYPE_ERROR: seq must be strict int"

        if seq != expected_seq:
            return False, f"SEQ_{seq}_BAD_SEQ: expected monotonic seq {expected_seq}, got {seq}"

        if entry["prev_hash"] != expected_prev_hash:
            return (
                False,
                f"SEQ_{seq}_BROKEN_CHAIN: expected prev_hash {expected_prev_hash[:12]}..., "
                f"got {str(entry['prev_hash'])[:12]}...",
            )

        event = entry["event"]
        next_state = entry["state"]

        if not isinstance(next_state, str) or next_state not in VALID_STATES:
            return False, f"SEQ_{seq}_INVALID_STATE: unknown state {next_state!r}"

        if current_state == "Abort":
            return (
                False,
                f"SEQ_{seq}_POST_ABORT_EXIT: Abort is absorbing; rejected event={event!r} -> state={next_state!r}",
            )

        expected_next = ALLOWED_TRANSITIONS.get((current_state, event)) if isinstance(event, str) else None
        if expected_next is None or expected_next != next_state:
            return (
                False,
                f"SEQ_{seq}_ILLEGAL_TRANSITION: {current_state} --{event}--> {next_state} not allowed",
            )

        input_hash = entry["input_hash"]
        if not isinstance(input_hash, str) or len(input_hash) != 64:
            return False, f"SEQ_{seq}_INVALID_INPUT_HASH: must be 64-char hex SHA-256"

        if event == "Admit":
            if input_hash in seen_input_hashes:
                return False, f"SEQ_{seq}_REPLAY_DETECTED: duplicate input_hash {input_hash[:12]}..."
            seen_input_hashes.add(input_hash)

        recomputed_hash = compute_receipt_hash(entry)
        if entry["hash"] != recomputed_hash:
            return (
                False,
                f"SEQ_{seq}_HASH_MISMATCH: expected {recomputed_hash[:12]}..., "
                f"got {str(entry['hash'])[:12]}... (tampered payload or field)",
            )

        expected_sig = compute_sig(recomputed_hash, secret)
        if not hmac.compare_digest(str(entry["sig"]), expected_sig):
            return False, f"SEQ_{seq}_BAD_SIG: signature verification failed"

        expected_seq += 1
        expected_prev_hash = entry["hash"]
        current_state = next_state

    return True, f"PASS: {len(raw_lines)} receipts verified | final_state={current_state} | head={expected_prev_hash[:12]}..."


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python verify.py <path-to-receipts.jsonl>", file=sys.stderr)
        return 2

    target = Path(sys.argv[1])
    ok, msg = verify_chain(target)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())