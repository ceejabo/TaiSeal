#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from verify import GENESIS_PREV_HASH, compute_receipt_hash, compute_sig

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def make_hash(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def build_entry(
    seq: int,
    prev_hash: str,
    event: str,
    input_hash: str,
    state: str,
    ts: str,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "seq": seq,
        "prev_hash": prev_hash,
        "event": event,
        "input_hash": input_hash,
        "state": state,
        "ts": ts,
    }
    digest = compute_receipt_hash(entry)
    entry["hash"] = digest
    entry["sig"] = compute_sig(digest)
    return entry


def write_jsonl(name: str, rows: list[dict[str, Any]]) -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    out = FIXTURES_DIR / name
    with out.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")
    print(f"Wrote {out}")


def main() -> None:
    h0 = make_hash("payload-admit-001")
    e0 = build_entry(0, GENESIS_PREV_HASH, "Admit", h0, "Admitted", "2026-12-26T06:00:00Z")
    e1 = build_entry(1, e0["hash"], "Actuate", h0, "Actuating", "2026-12-26T06:00:01Z")
    e2 = build_entry(2, e1["hash"], "Complete", h0, "Idle", "2026-12-26T06:00:02Z")
    write_jsonl("valid_run.jsonl", [e0, e1, e2])

    r3 = build_entry(3, e2["hash"], "Admit", h0, "Admitted", "2026-12-26T06:00:03Z")
    write_jsonl("tamper_replay.jsonl", [e0, e1, e2, r3])

    b2 = build_entry(3, e1["hash"], "Complete", h0, "Idle", "2026-12-26T06:00:02Z")
    write_jsonl("tamper_bad_seq.jsonl", [e0, e1, b2])

    t1 = dict(e1)
    t1["input_hash"] = make_hash("payload-SWAPPED-ATTACK")
    write_jsonl("tamper_input_hash.jsonl", [e0, t1, e2])

    a1 = build_entry(1, e0["hash"], "Abort", make_hash("fault-seal-invalid"), "Abort", "2026-12-26T06:00:01Z")
    a2 = build_entry(2, a1["hash"], "Admit", make_hash("payload-retry-002"), "Admitted", "2026-12-26T06:00:02Z")
    write_jsonl("tamper_post_abort_exit.jsonl", [e0, a1, a2])


if __name__ == "__main__":
    main()