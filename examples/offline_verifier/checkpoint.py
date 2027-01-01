#!/usr/bin/env python3
"""Minimal pure-Python checkpoint anchor and fork-detection helper."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def canonical_receipt_hash(receipt: dict[str, Any]) -> str:
    """Compute SHA-256 over canonical JSON body excluding outer hash/sig fields."""
    body = {k: v for k, v in receipt.items() if k not in {"hash", "sig"}}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load non-empty JSONL receipt lines."""
    receipts: list[dict[str, Any]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"ERR_JSON_DECODE:{path}:{line_no}:{exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"ERR_SCHEMA_TYPE:{path}:{line_no}:expected object")
        receipts.append(obj)
    if not receipts:
        raise ValueError(f"ERR_EMPTY_LOG:{path}")
    return receipts


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_chain_slice(receipts: list[dict[str, Any]], label: str) -> None:
    """Verify monotonic seq and prev_hash linkage within a receipt slice."""
    first_seq = receipts[0].get("seq")
    if not _is_strict_int(first_seq):
        raise ValueError(f"ERR_BAD_SEQ:{label}:first seq must be strict int, got {first_seq!r}")
    for idx, rec in enumerate(receipts):
        expected_seq = first_seq + idx
        seq = rec.get("seq")
        if not _is_strict_int(seq) or seq != expected_seq:
            raise ValueError(f"ERR_BAD_SEQ:{label}:expected {expected_seq}, got {seq}")
        if not isinstance(rec.get("hash"), str) or len(rec["hash"]) != 64:
            raise ValueError(f"ERR_HASH_FORMAT:{label}:seq={rec.get('seq')}")
        if idx > 0 and rec.get("prev_hash") != receipts[idx - 1]["hash"]:
            raise ValueError(f"ERR_BROKEN_CHAIN:{label}:seq={rec.get('seq')}")
        if canonical_receipt_hash(rec) != rec["hash"]:
            raise ValueError(f"ERR_HASH_MISMATCH:{label}:seq={rec.get('seq')}")


def create_checkpoint(log_path: Path, seq: int | None = None) -> dict[str, Any]:
    """Create a checkpoint anchor at `seq` (defaults to the final receipt in log_path)."""
    receipts = load_jsonl(log_path)
    verify_chain_slice(receipts, log_path.name)

    target_seq = receipts[-1]["seq"] if seq is None else seq
    matches = [r for r in receipts if r.get("seq") == target_seq]
    if not matches:
        raise ValueError(f"ERR_CHECKPOINT_SEQ_MISSING:seq={target_seq}")
    anchor = matches[0]
    return {
        "version": 1,
        "source_log": log_path.name,
        "anchor_seq": anchor["seq"],
        "anchor_hash": anchor["hash"],
        "body_digest": canonical_receipt_hash(anchor),
    }


def verify_continuation(checkpoint_path: Path, continuation_path: Path) -> None:
    """Fail-closed check that continuation_path extends the pinned checkpoint."""
    anchor = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    anchor_seq = int(anchor["anchor_seq"])
    expected_seq = anchor_seq + 1
    expected_prev_hash = str(anchor["anchor_hash"])

    cont = load_jsonl(continuation_path)
    first = cont[0]
    first_seq = first.get("seq")
    if (not _is_strict_int(first_seq) or first_seq != expected_seq) and _starts_at_or_before(first, anchor_seq):
        _verify_full_log(anchor, anchor_seq, expected_prev_hash, cont, continuation_path.name)
        return
    if not _is_strict_int(first_seq) or first_seq != expected_seq:
        raise ValueError(
            f"ERR_FORK_SEQ_MISMATCH:expected seq={expected_seq}, got {first_seq}"
        )
    if first.get("prev_hash") != expected_prev_hash:
        raise ValueError(
            f"ERR_FORKED_HISTORY:prev_hash {first.get('prev_hash')} != anchor {expected_prev_hash}"
        )
    verify_chain_slice(cont, continuation_path.name)


def _starts_at_or_before(first: dict[str, Any], anchor_seq: int) -> bool:
    seq = first.get("seq")
    return isinstance(seq, int) and not isinstance(seq, bool) and seq <= anchor_seq


def _verify_full_log(
    anchor: dict[str, Any],
    anchor_seq: int,
    anchor_hash: str,
    receipts: list[dict[str, Any]],
    label: str,
) -> None:
    """Verify a full log (starting at or before the anchor) against the checkpoint.

    The log must reach the anchor sequence, and the receipt at that sequence must
    carry the pinned anchor hash. A log that ends before the anchor is truncated.
    A different hash at the anchor sequence means the history diverged at or
    before the anchor, however far back the divergence started.
    """
    verify_chain_slice(receipts, label)
    matches = [r for r in receipts if r.get("seq") == anchor_seq]
    if not matches:
        if receipts[-1]["seq"] < anchor_seq:
            raise ValueError(
                f"ERR_TRUNCATED_LOG:log ends at seq={receipts[-1]['seq']} before pinned anchor seq={anchor_seq}"
            )
        raise ValueError(f"ERR_CHECKPOINT_SEQ_MISSING:seq={anchor_seq}")
    observed = matches[0]["hash"]
    if observed != anchor_hash:
        raise ValueError(
            f"ERR_FORKED_HISTORY:seq={anchor_seq} hash {observed} != anchor {anchor_hash}"
        )
    body_digest = anchor.get("body_digest")
    if body_digest is not None and canonical_receipt_hash(matches[0]) != body_digest:
        raise ValueError(f"ERR_FORKED_HISTORY:seq={anchor_seq} body digest differs from checkpoint")


def _make_receipt(
    seq: int,
    prev_hash: str,
    event: str,
    state: str,
    input_hash: str,
    ts: int,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "seq": seq,
        "prev_hash": prev_hash,
        "event": event,
        "input_hash": input_hash,
        "state": state,
        "ts": ts,
    }
    rec["hash"] = canonical_receipt_hash(rec)
    rec["sig"] = "fixture-anchor-sig"
    return rec


def generate_fork_fixtures(base_log: Path, out_dir: Path, anchor_seq: int | None = None) -> dict[str, Path]:
    """Generate checkpoint.json, valid_continuation.jsonl, and tamper_forked_history.jsonl."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base_receipts = load_jsonl(base_log)
    verify_chain_slice(base_receipts, base_log.name)

    if anchor_seq is None:
        anchor_rec = base_receipts[-1]
    else:
        matched = [r for r in base_receipts if r.get("seq") == anchor_seq]
        if not matched:
            raise ValueError(f"ERR_CHECKPOINT_SEQ_MISSING:seq={anchor_seq}")
        anchor_rec = matched[0]

    ckpt = {
        "version": 1,
        "source_log": base_log.name,
        "anchor_seq": anchor_rec["seq"],
        "anchor_hash": anchor_rec["hash"],
        "body_digest": canonical_receipt_hash(anchor_rec),
    }
    ckpt_path = out_dir / "checkpoint.json"
    ckpt_path.write_text(json.dumps(ckpt, indent=2) + "\n", encoding="utf-8")

    next_seq = int(anchor_rec["seq"]) + 1
    raw_ts = anchor_rec.get("ts", "2026-12-26T06:00:02Z")
    if isinstance(raw_ts, (int, float)):
        base_ts = int(raw_ts)
    else:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        base_ts = int(dt.timestamp())

    valid_cont = [
        _make_receipt(
            seq=next_seq,
            prev_hash=anchor_rec["hash"],
            event="actuate",
            state="Actuating",
            input_hash="a" * 64,
            ts=base_ts + 1,
        ),
        _make_receipt(
            seq=next_seq + 1,
            prev_hash="",
            event="complete",
            state="Complete",
            input_hash="b" * 64,
            ts=base_ts + 2,
        ),
    ]
    valid_cont[1]["prev_hash"] = valid_cont[0]["hash"]
    valid_cont[1]["hash"] = canonical_receipt_hash(
        {k: v for k, v in valid_cont[1].items() if k not in {"hash", "sig"}}
    )
    valid_path = out_dir / "valid_continuation.jsonl"
    valid_path.write_text(
        "\n".join(json.dumps(r, separators=(",", ":")) for r in valid_cont) + "\n",
        encoding="utf-8",
    )

    fork_genesis = "f" * 64
    forked_chain = [
        _make_receipt(
            seq=next_seq,
            prev_hash=fork_genesis,
            event="actuate",
            state="Actuating",
            input_hash="c" * 64,
            ts=base_ts + 1,
        ),
        _make_receipt(
            seq=next_seq + 1,
            prev_hash="",
            event="complete",
            state="Complete",
            input_hash="d" * 64,
            ts=base_ts + 2,
        ),
    ]
    forked_chain[1]["prev_hash"] = forked_chain[0]["hash"]
    forked_chain[1]["hash"] = canonical_receipt_hash(
        {k: v for k, v in forked_chain[1].items() if k not in {"hash", "sig"}}
    )
    fork_path = out_dir / "tamper_forked_history.jsonl"
    fork_path.write_text(
        "\n".join(json.dumps(r, separators=(",", ":")) for r in forked_chain) + "\n",
        encoding="utf-8",
    )

    return {
        "checkpoint": ckpt_path,
        "valid_continuation": valid_path,
        "tamper_forked_history": fork_path,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Checkpoint anchor & fork verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pin = sub.add_parser("pin", help="Write checkpoint JSON from a JSONL log")
    p_pin.add_argument("--log", required=True, type=Path)
    p_pin.add_argument("--out", required=True, type=Path)
    p_pin.add_argument("--seq", type=int, default=None)

    p_verify = sub.add_parser("verify", help="Verify continuation extends checkpoint")
    p_verify.add_argument("--checkpoint", required=True, type=Path)
    p_verify.add_argument("--log", required=True, type=Path)

    p_gen = sub.add_parser("generate-forks", help="Generate fork fixtures")
    p_gen.add_argument("--base-log", required=True, type=Path)
    p_gen.add_argument("--out-dir", required=True, type=Path)
    p_gen.add_argument("--anchor-seq", type=int, default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "pin":
            ckpt = create_checkpoint(args.log, args.seq)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(ckpt, indent=2) + "\n", encoding="utf-8")
            print(f"OK: pinned seq={ckpt['anchor_seq']} hash={ckpt['anchor_hash']}")
            return 0
        if args.cmd == "verify":
            verify_continuation(args.checkpoint, args.log)
            print("OK: continuation extends pinned checkpoint")
            return 0
        if args.cmd == "generate-forks":
            paths = generate_fork_fixtures(args.base_log, args.out_dir, args.anchor_seq)
            for name, p in paths.items():
                print(f"WROTE {name}: {p}")
            return 0
    except ValueError as exc:
        code = str(exc).split(":", 1)[0]
        print(f"ERROR_CODE={code} detail={exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())